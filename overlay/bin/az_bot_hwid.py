"""Personal VLESS device control. No administrative device selector crosses this boundary."""
from pathlib import Path
import secrets
import sqlite3
import time

import az_audit
import az_bot_clients as portal
from az_bot_clients import require
from az_bot_reader import Payload
import az_clients as hub
import az_schedule

DAY = 86400


def device_tag(handle: str, client_id: str, device_id: str) -> str:
    return hub.fingerprint(handle, client_id, device_id)[:12]


def tags(card: Payload, handle: str) -> dict[str, str]:
    """Opaque per-binding handles. Never address a device by label or relative position."""
    result = {}
    for did, device in card["devices"].items():
        tag = device_tag(handle, card["client_id"], device["device_id"])
        require(tag not in result)
        result[tag] = did
    return result


def devices(root: Path, db: sqlite3.Connection, row: sqlite3.Row, epoch: str, card: Payload,
            group: Payload, inventory: Payload, quotas: Payload) -> Payload:
    import az_bot_requests as inbox
    handle, client = row["handle"], card["client_id"]
    allowed = bool(db.execute("SELECT 1 FROM hwid_grants WHERE handle=? AND client=?", (handle, client)).fetchone())
    daily = db.execute("SELECT * FROM hwid_resets WHERE client=?", (client,)).fetchone()
    with inbox.queue(root) as queue:
        scope = (row["bot"], row["uid"], handle, epoch)
        reports = """SELECT id, code, state FROM requests WHERE bot=? AND uid=? AND handle=?
                     AND kind='lost'"""
        # A previous session may still have a device revocation in flight.
        # Only a pending request from this session can be shown for cancellation.
        lost = {r["code"]: r["id"] if r["state"] == "pending" else "" for r in queue.execute(
            reports + " AND ((epoch=? AND state='pending') OR state IN ('running','review'))", scope)}
        # A cancelled/declined report must not reactivate an earlier reset confirmation.
        latest = queue.execute(reports + " AND epoch=? ORDER BY rowid DESC LIMIT 1", scope).fetchone()
    items = {}
    now = time.time()
    active = not hub.closed(group, now) and not inventory["issues"] and not card["missing"]
    by_ref = {p["ref"]: p for p in card["profiles"]}
    for tag, did in tags(card, handle).items():
        device = card["devices"][did]
        profiles = [by_ref[ref] for ref in device["refs"] if ref in by_ref]
        matches = [p for p in profiles if p["service"] == "vless"]
        vl = matches[0] if len(matches) == 1 else {}
        status = vl.get("hwid", "")
        safe = bool(active and not device.get("pending") and status == "bound"
                    and len(hub.disabled_modes(group, vl)) < 2
                    and vl["name"] == "azd" + did and vl["device"] == did
                    and (not vl["expires"] or vl["expires"] > now)
                    and quotas.get(vl["traffic_id"]) is False)
        items[tag] = dict(label=device["label"], hwid=status, profiles=[p["label"] for p in profiles],
                          report=bool(device["refs"] and not device.get("pending")),
                          lost="l" + tag in lost, pending_loss=lost.get("l" + tag, ""),
                          reset=bool(allowed and safe and not daily and "l" + tag not in lost))
    result = dict(items=items, name=card["name"], allowed=allowed, until=daily["expires"] if daily else 0,
                  uncertain=bool(daily and not daily["completed"]))
    return dict(result, stamp=hub.fingerprint(row["uid"], handle, epoch, row["revision"], card["revision"],
                                             latest and latest["id"], result))


def notify(root: Path, key: str, name: str, label: str, ticket: str, now: int) -> None:
    if not (portal.az_paths.data(root / portal.CODE) / "bot.env").exists():
        return  # Tokenless node. The local audit remains authoritative.
    from az_bot_components import telegram_store as store
    tasks = az_schedule.Schedules(root / "var/lib/az-hub-schedules")
    body = (f"📱 Клиент {name[:150]} сбросил HWID подписки VLESS\nУстройство · {label[:48]}\n"
            + time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(now)))
    with tasks.connect() as db:
        for uid in store.configured_ids(root / hub.STORE.parent) or ():
            if store.allowed(db, uid, "hwid"):
                db.execute("INSERT OR IGNORE INTO notice_queue VALUES (?,?,?,?,?,?)",
                           (uid, "hwid", hub.fingerprint("hwid", ticket), body, key, now))


def reset(root: Path, bot: int, uid: int, handle: str, tag: str, ticket: str) -> Payload:
    """Only 'reset' is reachable. Keep the action lock across the durable claim and command."""
    owner = portal.identity(root, bot)
    path = root / hub.STORE
    with hub.writer(path) as lock:
        with portal.database(root) as db:
            row = db.execute("""SELECT b.*, p.epoch FROM bindings b JOIN portal p ON p.bot=b.bot
                              WHERE b.bot=? AND b.uid=? AND b.handle=? AND p.enabled=1""",
                             (bot, uid, handle)).fetchone()
            require(row)
            key = row["card"]
            groups = hub.load(path)
            require(portal.active(row, groups.get(key, {})))
            quotas: Payload = {}
            inventory = hub.inspect(root, quota_state=quotas)
            view = hub.cards(inventory, groups)
            require(key in view)
            card = view[key]
            data = devices(root, db, row, row["epoch"], card, groups[key], inventory, quotas)
            require(data["items"].get(tag, {}).get("reset"))
            did = tags(card, handle)[tag]
            device = card["devices"][did]
            arg = did + " reset"
            plan = hub.device_action(root, path, groups, view, "device-hwid", key, arg, "", lock)
            digest = hub.fingerprint(bot, uid, tag, data["stamp"], plan["confirm"])
            now = int(time.time())
            if not ticket:
                nonce = secrets.token_hex(10)
                db.execute("INSERT OR REPLACE INTO hwid_plans VALUES (?,?,?,?)", (handle, nonce, digest, now+120))
                return dict(confirm=nonce, stamp=data["stamp"])
            pending = db.execute("SELECT * FROM hwid_plans WHERE handle=?", (handle,)).fetchone()
            require(pending and secrets.compare_digest(pending["ticket"], ticket)
                    and pending["digest"] == digest and pending["expires"] > now)
            db.execute("DELETE FROM hwid_plans WHERE handle=?", (handle,))
            # Commit before the first side effect. A lost reply or crash cannot replay this operation.
            db.execute("INSERT INTO hwid_resets VALUES (?,?,?,0)", (card["client_id"], now+DAY, device["device_id"]))

        def authorize() -> None:
            # Linking, disabling the portal, withdrawing consent and submitting a loss
            # all take the registry action lock. The bot itself can still be replaced.
            require(portal.identity(root, bot) == owner and time.time() < pending["expires"])

        with az_audit.action(root, uid, "my-hwid", key):
            hub.device_action(root, path, groups, view, "device-hwid", key, arg, plan["confirm"], lock, authorize)
            original = next(p for p in card["profiles"] if p.get("device") == did and p["service"] == "vless")
            require(any(p["ref"] == original["ref"] and p.get("hwid") in ("bound", "waiting")
                        and p["binding_revision"] != original["binding_revision"]
                        for p in hub.inspect(root)["records"]))
            with portal.database(root) as db:
                db.execute("UPDATE hwid_resets SET completed=1 WHERE client=?", (card["client_id"],))
        notify(root, key, card["name"], device["label"], ticket, int(time.time()))
        return dict(saved=True)
