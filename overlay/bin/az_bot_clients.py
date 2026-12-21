"""Client-only projections and one-use invitations, served by the isolated admin worker."""
from contextlib import AbstractContextManager, closing, contextmanager, nullcontext
import fcntl
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time
from typing import Iterator
from urllib.parse import urlsplit

import az_audit
import az_bot_files
import az_clients as registry
import az_paths
import az_share
from az_bot_components import telegram_store
from az_bot_reader import CODE, Payload, fields, grant

TTL = 15 * 60
TAG = re.compile("[0-9a-f]{20}")
INVITE = re.compile("[A-Za-z0-9_-]{32}")
SETTINGS = {"settings", "enable", "disable", "intake-on", "intake-off"}
ADMIN = SETTINGS | {"status", "invite", "approve", "cancel", "unlink", "allow", "deny", "grants", "grant",
                    "hwid-on", "hwid-off"}
READS = {"mine", "card", "page", "files", "file", "devices", "mt"}


def require(ok: object) -> None:
    if not ok:
        raise PermissionError


def validate(op: str, value: object) -> None:
    # Only the actor field identifies a Telegram account. No target user, URL,
    # registry operation, path or arbitrary text may come from an inline button.
    if not isinstance(value, list) or len(value) != 3:
        raise PermissionError
    bot, key, revision = value
    require(type(bot) is int and 0 < bot < 2**52 and type(key) is str and type(revision) is str)
    if op in SETTINGS or op == "mine":
        require(not key)
    elif op == "claim":
        require(INVITE.fullmatch(key))
    else:
        require(op in ADMIN | READS | {"hwid-cancel"} and TAG.fullmatch(key))
    if op == "grant":
        require(re.fullmatch("[0-9a-f]{20}(?::[0-9a-f]{20}){0,32}", revision))
    elif op in ADMIN - {"status", "settings", "grants"} or op in ("file", "hwid-cancel", "mt"):
        require(TAG.fullmatch(revision))
    else:
        require(not revision)


@contextmanager
def database(root: Path) -> Iterator[sqlite3.Connection]:
    # Separate from both the frontend's writable dialogs and restored VPN data.
    folder = root / "var/lib/az-hub-schedules"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    file = folder / "client-telegram.db"
    require(not folder.is_symlink() and folder.stat().st_uid == os.geteuid()
            and not folder.stat().st_mode & 0o077 and not file.is_symlink())
    if file.exists():
        require(file.is_file() and file.stat().st_uid == os.geteuid() and file.stat().st_nlink == 1)
    with closing(sqlite3.connect(file, timeout=3)) as db, db:
        file.chmod(0o600)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS portal (bot INTEGER PRIMARY KEY, enabled INTEGER, epoch TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS intake (bot INTEGER PRIMARY KEY, nonce TEXT)")
        db.execute("""CREATE TABLE IF NOT EXISTS invites (
            bot INTEGER, card TEXT, digest TEXT UNIQUE, issuer INTEGER, acl TEXT,
            snapshot TEXT, expires INTEGER, candidate INTEGER, PRIMARY KEY(bot,card))""")
        db.execute("""CREATE TABLE IF NOT EXISTS bindings (
            bot INTEGER, card TEXT, uid INTEGER, handle TEXT UNIQUE, page TEXT, revision TEXT,
            PRIMARY KEY(bot,card))""")
        db.execute("CREATE INDEX IF NOT EXISTS account ON bindings(bot,uid)")
        db.execute("""CREATE TABLE IF NOT EXISTS client_files (
            handle TEXT, file TEXT, PRIMARY KEY(handle,file))""")
        # A new binding starts without permission. A relink must not reset the daily limit.
        db.execute("""CREATE TABLE IF NOT EXISTS hwid_grants (
            handle TEXT PRIMARY KEY REFERENCES bindings(handle) ON DELETE CASCADE, client TEXT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS hwid_plans (
            handle TEXT PRIMARY KEY REFERENCES bindings(handle) ON DELETE CASCADE,
            ticket TEXT, digest TEXT, expires INTEGER)""")
        db.execute("""CREATE TABLE IF NOT EXISTS hwid_resets (
            client TEXT PRIMARY KEY, expires INTEGER, device TEXT, completed INTEGER)""")
        now = int(time.time())
        db.execute("DELETE FROM hwid_plans WHERE expires<=? OR expires>?", (now, now + 120))
        db.execute("DELETE FROM hwid_resets WHERE expires<=?", (now,))
        db.execute("DELETE FROM invites WHERE expires<=? OR expires>?", (now, now + TTL))
        yield db


def pause_after_rollback(root: Path) -> None:
    """Preserve grants and history, but never silently reopen a retired portal."""
    with database(root) as db:
        db.execute("UPDATE portal SET enabled=0, epoch=lower(hex(randomblob(16)))")
        db.execute("DELETE FROM intake")
        db.execute("DELETE FROM invites")
        db.execute("DELETE FROM hwid_plans")
    # The epoch change is authoritative even if the installer stops before
    # retiring the old inbox. A started operation still needs reconciliation.
    if (root / "var/lib/az-hub-requests/requests.db").exists():
        import az_bot_requests
        with az_bot_requests.queue(root) as queue:
            queue.execute("UPDATE requests SET state='expired', modified=? WHERE state='pending'",
                          (int(time.time()),))
    print("После возврата клиентское меню и первый доступ выключены. Проверьте привязки в Telegram.",
          file=sys.stderr)


def intake(db: sqlite3.Connection, bot: int) -> str:
    row = db.execute("SELECT nonce FROM intake WHERE bot=?", (bot,)).fetchone()
    return row[0] if row else ""


def settings(db: sqlite3.Connection, bot: int, op: str, enabled: bool, epoch: str,
             acl: str, expected: str) -> Payload:
    nonce = intake(db, bot)
    if op != "settings":
        require(expected == registry.fingerprint(bot, acl, epoch, nonce)[:20])
        if op in ("enable", "disable"):
            require(enabled != (op == "enable"))
            epoch, enabled = secrets.token_hex(16), not enabled
            db.execute("INSERT OR REPLACE INTO portal VALUES (?,?,?)", (bot, enabled, epoch))
            db.execute("DELETE FROM hwid_plans WHERE handle IN (SELECT handle FROM bindings WHERE bot=?)", (bot,))
            db.execute("DELETE FROM invites WHERE bot=?", (bot,))
        else:
            require(enabled and bool(nonce) != (op == "intake-on"))
            nonce = secrets.token_hex(16) if not nonce else ""
            db.execute("INSERT OR REPLACE INTO intake VALUES (?,?)", (bot, nonce))
    return dict(enabled=enabled, intake=bool(nonce), revision=registry.fingerprint(bot, acl, epoch, nonce)[:20])


def configured_bot(root: Path) -> tuple[int, int]:
    base = az_paths.data(root / CODE)
    ids = telegram_store.configured_ids(base)
    if not ids:
        raise PermissionError
    grant(root, ids[0])
    env = (base / "bot.env").read_text()
    tokens = re.findall(r"""(?m)^AWG_BOT_TOKEN=['"]?([0-9]+):""", env)
    require(len(tokens) == 1 and env.count("AWG_BOT_TOKEN=") == 1)
    bot = int(tokens[0])
    require(0 < bot < 2**52 and str(bot) == tokens[0])
    return int(ids[0]), bot


def identity(root: Path, bot: int) -> int:
    owner, configured = configured_bot(root)
    require(configured == bot)
    return owner


def snapshot(card: Payload, group: Payload) -> str:
    # Names can change. Membership, not a display name or a reused short ID,
    # determines which exact set of profiles the administrator invited.
    return registry.fingerprint(card["id"], sorted(p["ref"] for p in card["profiles"]),
                                group.get("generation"), group.get("telegram_anchor"))


def page_id(root: Path, group: Payload) -> str:
    share = group.get("share")
    if not share:
        return ""
    try:
        base = az_share.settings(root, bool(share.get("standalone")))[0]
    except az_share.ERRORS:
        return ""
    return registry.fingerprint(base, share)


def active(row: sqlite3.Row | None, group: Payload) -> bool:
    # The random anchor survives normal policy and device edits. Merge, split,
    # forget and deletion rebuild the group without inheriting the old grant.
    return bool(row and row["handle"] == group.get("telegram_anchor") and not group.get("deleting"))


def projection(root: Path, card: Payload, group: Payload, inventory: Payload,
               quotas: Payload, handle: str, shared: bool) -> Payload:
    profiles = []
    for row in card["profiles"]:
        item = fields(row, "service label expires certificate_record limit_bytes")
        item["modes"] = list(registry.profile_modes(row))
        item["disabled_modes"] = registry.disabled_modes(group, row)
        if row["source"] == "vless":
            item["exhausted"] = quotas.get(row["traffic_id"])
        profiles.append(item)
    down, up = registry.speed_module().desired(group) if registry.needs_speed(group) else (0, 0)
    traffic = registry.traffic(root, card, inventory["peer_keys"])
    usage = [info for info in traffic.values() if "up" in info and "down" in info]
    totals = {k: sum(i[k] for i in usage) for k in ("down", "up", "today_down", "today_up")
              if usage and all(k in i for i in usage)}
    rule = group.get("access", {})
    return dict(name=card["name"], handle=handle, profiles=profiles, traffic=totals,
                until=rule.get("until", 0), paused=bool(rule.get("paused")),
                disabled=rule.get("disabled_modes", []),
                budget=fields(card.get("budget", {}), "limit used exhausted slowed throttle period base_limit next_reset"),
                speed=dict(down=down, up=up), device_limit=card["device_limit"],
                devices=[d["label"] for d in card["devices"].values()],
                page=shared and not registry.closed(group))


def _proxy(root: Path, row: sqlite3.Row, card: Payload, epoch: str, expected: str) -> Payload:
    """Keep the live binding and the actual proxy URL out of the card and callback."""
    try:
        import az_mt_delivery
        token = (az_mt_delivery.shared(root, row["card"], "menu", anchor=row["handle"])
                 if not registry.closed(card) and not card.get("missing") else "")
        button = registry.fingerprint(epoch, row["uid"], row["handle"], row["revision"], token)[:20]
        if not expected:
            return {"mtproxy": button} if token else {}
        require(token and secrets.compare_digest(expected, button))
        data = az_mt_delivery.deliver(root, row["card"], "menu", token, anchor=row["handle"])
    except (ImportError, AttributeError, OSError, ValueError):
        if expected:
            raise PermissionError from None
        # A busy or unavailable proxy must not prevent access to the VPN card.
        return {}
    return dict(name=card["name"], link=data["link"],
                stamp=registry.fingerprint(button, card["revision"], card["name"], data["link"]))


def personal(root: Path, db: sqlite3.Connection, bot: int, uid: int, op: str, key: str,
             epoch: str, file: str = "") -> Payload:
    # Resolve exclusively within the caller's grants before opening the inventory.
    rows = db.execute("SELECT * FROM bindings WHERE bot=? AND uid=? AND (?='' OR handle=?) ORDER BY card",
                      (bot, uid, key, key)).fetchall()
    groups = registry.load(root / registry.STORE) if rows else {}
    owned = [r for r in rows if active(r, groups.get(r["card"], {}))]
    if not owned:
        require(op == "mine")
        if not rows and intake(db, bot):
            return dict(cards=[], intake=True, stamp=registry.fingerprint(epoch, uid, intake(db, bot)))
        return {"cards": []}
    quotas: Payload = {}
    inventory = registry.inspect(root, quota_state=quotas, with_peer_keys=op in ("card", "page"))
    view = registry.cards(inventory, groups)
    owned = [r for r in owned if view.get(r["card"], {}).get("profiles")]
    if op == "mine":
        cards = [{"name": view[r["card"]]["name"], "handle": r["handle"]} for r in owned]
        return dict(cards=cards, stamp=registry.fingerprint(epoch, cards))
    require(len(owned) == 1)
    row = owned[0]
    group, card = groups[row["card"]], view[row["card"]]
    if op == "hwid-cancel":
        require(db.execute("DELETE FROM hwid_plans WHERE handle=? AND ticket=?", (key, file)).rowcount == 1)
        return dict(cancelled=True)
    if op == "devices":
        import az_bot_hwid
        return az_bot_hwid.devices(root, db, row, epoch, card, group, inventory, quotas)
    if op in ("files", "file"):
        return az_bot_files.personal(root, db, row, group, card, inventory["issues"], epoch, file)
    if op == "mt":
        return _proxy(root, row, card, epoch, file)
    shared = bool(row["page"] and row["page"] == page_id(root, group))
    if shared:
        # A retained grant may currently have no permitted connections. Check the
        # same live profiles on the card and the button without a second scan.
        share = group["share"]
        try:
            shared = bool(az_share.resolve(root, share["token"], bool(share.get("standalone")),
                                           groups={card["id"]: group}, inventory=inventory))
        except az_share.ERRORS:
            shared = False
    if op == "page":
        require(shared and not registry.closed(group))
        url = az_share.issue(root, groups, card, "link", "", "", inventory["issues"])["url"]
        require(urlsplit(url).scheme == "https" and not urlsplit(url).username)
        result = dict(url=url)
    else:
        result = projection(root, card, group, inventory, quotas, key, shared)
        result.update(_proxy(root, row, card, epoch, ""))
        if az_bot_files.saved(db, key):
            permitted = az_bot_files.personal(root, db, row, group, card, inventory["issues"], epoch)
            result["downloads"] = bool(permitted["files"])
    result["stamp"] = registry.fingerprint(epoch, uid, key, row["revision"], card["revision"], shared,
                                           result.get("url"), result.get("downloads"), result.get("mtproxy"))
    return result


def pending(db: sqlite3.Connection, root: Path, bot: int, key: str, card: Payload,
            group: Payload) -> sqlite3.Row | None:
    row = db.execute("SELECT * FROM invites WHERE bot=? AND card=?", (bot, key)).fetchone()
    if row:
        try:
            acl = registry.fingerprint(grant(root, row["issuer"]))
        except PermissionError:
            acl = ""
        if (row["acl"] != acl or row["snapshot"] != snapshot(card, group)
                or not time.time() < row["expires"] <= time.time() + TTL):
            db.execute("DELETE FROM invites WHERE bot=? AND card=?", (bot, key))
            return None
    return row


def bind(root: Path, db: sqlite3.Connection, bot: int, target: int, groups: Payload, card: Payload) -> str:
    """Caller holds the registry writer locks and verified the ID and exact profiles."""
    handle, key = secrets.token_hex(10), card["id"]
    db.execute("DELETE FROM client_files WHERE handle IN (SELECT handle FROM bindings WHERE bot=? AND card=?)",
               (bot, key))
    db.execute("INSERT OR REPLACE INTO bindings VALUES (?,?,?,?,?,?)",
               (bot, key, target, handle, "", secrets.token_hex(12)))
    db.execute("DELETE FROM invites WHERE bot=? AND card=?", (bot, key))
    group = groups.setdefault(key, dict(refs=[p["ref"] for p in card["profiles"]], description="", public=[]))
    group["telegram_anchor"] = handle
    registry.save(root / registry.STORE, groups)
    return handle


def manage(root: Path, db: sqlite3.Connection, bot: int, uid: int, op: str, key: str,
           expected: str, epoch: str, acl: str) -> Payload:
    if op == "claim":
        digest = registry.fingerprint(key)
        found = db.execute("SELECT card FROM invites WHERE bot=? AND digest=? AND candidate IS NULL",
                           (bot, digest)).fetchone()
        require(found)
        key = found["card"]
    groups = registry.load(root / registry.STORE)
    inventory = registry.inspect(root)
    view = registry.cards(inventory, groups)
    card = view.get(key)
    require(card and not card.get("deleting"))
    group = groups.get(key, {})
    row = db.execute("SELECT * FROM bindings WHERE bot=? AND card=?", (bot, key)).fetchone()
    bound = active(row, group)
    invite = pending(db, root, bot, key, card, group)
    if op == "claim":
        if not invite or bound or not card["profiles"] or card["missing"]:
            raise PermissionError
        db.execute("UPDATE invites SET candidate=? WHERE bot=? AND card=?", (uid, bot, key))
        return dict(issuer=invite["issuer"], key=key)
    page = page_id(root, group)
    reset_allowed = bool(bound and db.execute("SELECT 1 FROM hwid_grants WHERE handle=? AND client=?",
                                               (row["handle"], card["client_id"])).fetchone())
    revision = registry.fingerprint(epoch, uid, acl, snapshot(card, group), page,
                                    tuple(row) if row else None, tuple(invite) if invite else None,
                                    card["client_id"], reset_allowed)[:20]
    if op in ("grant", "grants"):
        require(bound)
        return az_bot_files.edit(root, db, row, group, card, inventory["issues"], revision, expected)
    if op == "status":
        result = dict(name=card["name"], revision=revision, enabled=True,
                      complete=bool(card["profiles"] and not card["missing"]))
        if bound:
            result.update(uid=row["uid"], shared=bool(page), allowed=bool(page and row["page"] == page),
                          hwid_reset=reset_allowed,
                          downloads=bool(az_bot_files.saved(db, row["handle"])))
        elif invite:
            result.update(expires=invite["expires"], candidate=invite["candidate"],
                          issuer=invite["issuer"])
        return result
    require(secrets.compare_digest(expected, revision))
    if op == "invite":
        require(not bound and not invite and card["profiles"] and not card["missing"])
        token = secrets.token_urlsafe(24)
        expires = int(time.time()) + TTL
        db.execute("INSERT INTO invites VALUES (?,?,?,?,?,?,?,NULL)",
                   (bot, key, registry.fingerprint(token), uid, acl, snapshot(card, group), expires))
        return dict(invitation=token, expires=expires)
    if op == "cancel":
        require(invite)
        db.execute("DELETE FROM invites WHERE bot=? AND card=?", (bot, key))
    elif op == "approve":
        if not invite or invite["issuer"] != uid or not invite["candidate"] or bound:
            raise PermissionError
        require(card["profiles"] and not card["missing"] and invite["expires"] > time.time())
        target = invite["candidate"]
        require(registry.fingerprint(grant(root, uid)) == acl)
        bind(root, db, bot, target, groups, card)
        return dict(saved=True, notify=target)
    elif op == "unlink":
        require(bound)
        db.execute("DELETE FROM client_files WHERE handle=?", (row["handle"],))
        db.execute("DELETE FROM bindings WHERE bot=? AND card=?", (bot, key))
    elif op in ("hwid-on", "hwid-off"):
        require(bound and reset_allowed != (op == "hwid-on"))
        db.execute("DELETE FROM hwid_plans WHERE handle=?", (row["handle"],))
        db.execute("DELETE FROM hwid_grants WHERE handle=?", (row["handle"],))
        if op == "hwid-on":
            db.execute("INSERT INTO hwid_grants VALUES (?,?)", (row["handle"], card["client_id"]))
        db.execute("UPDATE bindings SET revision=? WHERE handle=?", (secrets.token_hex(12), row["handle"]))
    else:
        require(bound and op in ("allow", "deny") and (op == "deny" or page))
        db.execute("UPDATE bindings SET page=?,revision=? WHERE bot=? AND card=?",
                   (page if op == "allow" else "", secrets.token_hex(12), bot, key))
    return dict(saved=True)


def console_settings(root: Path, op: str, expected: str) -> Payload:
    """Local settings only. The IPC actor and audit source cannot be supplied by a client."""
    require(op in SETTINGS)
    owner, bot = configured_bot(root)
    return respond(root, owner, op, [bot, "", expected], console=True)


def respond(root: Path, uid: int, op: str, value: list, *, console: bool = False) -> Payload:
    validate(op, value)
    bot, key, expected = value
    owner = identity(root, bot)
    admin = op in ADMIN
    acl = registry.fingerprint(grant(root, uid)) if admin else ""
    path = root / registry.STORE
    # Match the registry lock order. Each socket worker serves a single request.
    with path.with_suffix(".actions.lock").open("a") as actions, path.with_suffix(".lock").open("a") as lock:
        write = op == "approve"
        # A boot-time access reconciliation can briefly own either lock.
        # Wait only for reads, before touching the database or starting an action.
        deadline = time.monotonic() + (0.4 if op in READS or op in ("status", "settings", "grants") else 0)
        while True:
            try:
                for stream in (actions, lock):
                    fcntl.flock(stream, (fcntl.LOCK_EX if write else fcntl.LOCK_SH) | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                fcntl.flock(actions, fcntl.LOCK_UN)
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.025)
        audit: AbstractContextManager[object] = nullcontext()
        if admin and op not in ("status", "settings", "grants"):
            audit = (az_audit.console(root, "tg-" + op) if console
                     else az_audit.action(root, uid, "tg-" + op, key))
        with audit, database(root) as db:
            row = db.execute("SELECT * FROM portal WHERE bot=?", (bot,)).fetchone()
            enabled = bool(row and row["enabled"])
            epoch = row["epoch"] if row else ""
            if op in SETTINGS:
                require(uid == owner)
                result = settings(db, bot, op, enabled, epoch, acl, expected)
            elif not enabled:
                require(op in ("status", "mine"))
                result = dict(enabled=False, cards=[])
            elif op in READS or op == "hwid-cancel":
                result = personal(root, db, bot, uid, op, key, epoch, expected)
            else:
                result = manage(root, db, bot, uid, op, key, expected, epoch, acl)
            require(identity(root, bot) == owner)
            if admin:
                require(registry.fingerprint(grant(root, uid)) == acl)
            return result
