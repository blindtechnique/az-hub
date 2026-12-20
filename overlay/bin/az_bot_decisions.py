"""Apply one client request through the existing profiles or limits worker."""
import json
from pathlib import Path
import sqlite3
import sys
import time
from typing import Any

import az_audit
import az_bot_clients as portal
import az_bot_hwid
from az_bot_clients import require
from az_bot_limits import Authorize, Handler, Outcome, confirmed
from az_bot_reader import Payload
import az_bot_requests as inbox
import az_clients as hub


def target_for(root: Path, row: sqlite3.Row, worker: str, selection: str) -> tuple[Payload, Payload]:
    name, menu = inbox.verify(root, row)
    choice = menu.get(row["code"], {})
    kind = row["kind"]
    require(choice.get("policy") == row["policy"] and choice.get("kind") == kind)
    require(worker == ("profiles" if kind in ("protocol", "new", "lost") else "limits"))
    require(bool(selection) == (kind == "new"))
    detail = dict(inbox.public(row), uid=row["uid"], name=name)
    key = row["card"]
    if kind == "lost":
        detail["protocols"] = choice["protocols"]
        return dict(op="device-revoke", key=key, arg=choice["arg"]), detail
    if worker == "limits":
        op = "access" if kind in ("term", "access") else kind
        return dict(op=op, key=key, arg=choice["arg"]), detail
    if kind == "new":
        svc, term = selection.split(".")
        services = inbox.protocols(root)
        require(svc in services and term in ("0", "7", "30", "90"))
        profile = "client-" + row["id"][:10]
        detail.update(name=profile, protocol=services[svc], days=int(term))
        op = "profile-new"
    else:
        svc, term, profile = choice["arg"], "0", choice["name"]
        op = "profile-attach"
    duration = {"vless": "0", "ovpn": "3650"}.get(svc, "")
    arg = json.dumps([profile, svc, duration, "default", "" if term == "0" else term])
    return dict(op=op, key=key, arg=arg), detail


def bind_new(root: Path, row: sqlite3.Row, saved: Payload, target: Payload, authorize: Authorize) -> tuple[str, str]:
    """Bind only the exact receipt issued by this worker. Never search by name alone."""
    from az_bot_profiles import locked, delivery
    path = root / hub.STORE
    bot, uid, key = row["bot"], row["uid"], saved["id"]
    name, svc = json.loads(target["arg"])[:2]
    with locked(path.with_suffix(".actions.lock")), locked(path.with_suffix(".lock")), portal.database(root) as db:
        groups = hub.load(path)
        card = hub.cards(hub.inspect(root), groups)[key]
        require(not card.get("deleting") and not card["missing"] and not groups.get(key, {}).get("telegram_anchor"))
        require(card["profiles"] and delivery(card["profiles"]) == saved["delivery"])
        require(all(p["name"] == name and p["service"] == svc for p in card["profiles"]))
        active = db.execute("SELECT epoch FROM portal WHERE bot=? AND enabled=1", (bot,)).fetchone()
        nonce = portal.intake(db, bot)
        require(active and nonce and hub.fingerprint(active["epoch"], nonce) == row["epoch"])
        require(not db.execute("SELECT 1 FROM bindings WHERE bot=? AND (uid=? OR card=?)",
                               (bot, uid, key)).fetchone())
        portal.identity(root, bot)
        authorize()
        return portal.bind(root, db, bot, uid, groups, card), active["epoch"]


def change(root: Path, actor: int, request: Payload, token: str, worker: str, writer: Handler) -> Payload:
    bot_text, selection = request["arg"].split(":")
    bot, rid = int(bot_text), request["key"]
    require(0 < bot < 2**52)

    def decide(base: Path, action: Payload, proof: Any, authorize: Authorize | None, directory: Path) -> Outcome:
        with inbox.queue(root) as db:
            row = inbox.ticket(db, bot, rid)
            require(row["state"] == "pending" and row["uid"] != actor)
        target, detail = target_for(root, row, worker, selection)
        if authorize is None:
            preview = writer(root, target, "", None, directory)
            if not isinstance(preview, tuple):
                raise ValueError
            plan, digest = preview
            return dict(detail, plan=plan), dict(target=target, digest=digest)
        require(target == proof["target"])
        with inbox.queue(root) as db:
            authorize()
            claimed = db.execute("""UPDATE requests SET state='running',admin=?,subject=?,modified=?
                                    WHERE id=? AND bot=? AND state='pending'""",
                                 (actor, detail["name"], int(time.time()), rid, bot))
            require(claimed.rowcount == 1)

        # The reservation above is committed BEFORE the first possible side effect.
        # Neither a transport timeout nor an interrupted worker may resubmit it.
        def guard() -> None:
            current = inbox.context(root, bot, row["uid"], row["handle"])
            require(current[:2] == (row["epoch"], row["card"]))
            if row["kind"] == "lost":
                group = current[2][row["card"]]
                did = target["arg"]
                device = group.get("devices", {}).get(did)
                require(device)
                client = hub.az_identity.client_id(row["card"], group)
                device_id = hub.az_identity.device_id(client, did, device)
                require(row["code"] == "l" + az_bot_hwid.device_tag(row["handle"], client, device_id))
            authorize()

        handle, epoch = row["handle"], row["epoch"]
        try:
            with az_audit.action(root, actor, target["op"], target["key"], value=target["arg"]):
                guard()
                saved = writer(root, target, proof["digest"], guard, directory)
                if not isinstance(saved, dict) or not saved.get("saved"):
                    raise ValueError
            key = saved["id"]
            if row["kind"] == "new":
                from az_bot_profiles import audit
                try:
                    audit(root, actor, target, token, key)
                except (OSError, sqlite3.Error, ImportError, ValueError):
                    print("Не удалось записать событие клиента", file=sys.stderr)
                handle, epoch = bind_new(root, row, saved, target, authorize)
            else:
                require(key == row["card"])
        except Exception:
            with inbox.queue(root) as db:
                db.execute("UPDATE requests SET state='review',modified=? WHERE id=? AND state='running'",
                           (int(time.time()), rid))
            raise
        with inbox.queue(root) as db:
            changed = db.execute("""UPDATE requests SET state='done',modified=?,handle=?,epoch=?,card=?
                                    WHERE id=? AND state='running' AND admin=?""",
                                 (int(time.time()), handle, epoch, key, rid, actor))
            require(changed.rowcount == 1)
        authorize()
        result: Payload = dict(saved=True, id=rid, state="done", notify=row["uid"], card=key)
        if row["kind"] == "lost":
            result["revoked"] = True
        if row["kind"] in ("new", "protocol"):
            result["issued"] = json.loads(target["arg"])[:2]
        return result

    return confirmed(root, "rq-" + worker, actor, request, token, decide)
