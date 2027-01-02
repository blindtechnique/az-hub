"""Root side of the isolated bot's administrator and notification service."""
import fcntl
import hashlib
import json
from pathlib import Path
from typing import Any
import pwd
import re
import socket
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from az_bot_components import BASE, manager, require
from az_bot_limits import Authorize, Outcome, confirmed, grant
from az_bot_reader import Payload, serve_request, unique_fields
import az_clients
import az_paths
import az_schedule
import hub_update
import notify_sources as sources
import telegram_store as store

MAX_REQUEST = 4096
ACTIONS = {"add": True, "remove": False, "promote": "promote", "demote": "demote"}


def valid_id(uid: object) -> bool:
    return type(uid) is int and 0 < uid < 2**52


def decode(raw: bytes) -> tuple[int, str, Any, str]:
    require(0 < len(raw) <= MAX_REQUEST)
    data = json.loads(raw.decode(), object_pairs_hook=unique_fields)
    require(type(data) is dict and data.keys() == {"actor", "op", "value", "token"})
    uid, op, value, token = (data[k] for k in ("actor", "op", "value", "token"))
    require(valid_id(uid) and type(op) is str and type(token) is str)
    if op.startswith("tg-help-"):
        import az_bot_support
        require(not token)
        az_bot_support.validate(op[8:], value)
    elif op.startswith("tg-rq-"):
        import az_bot_requests
        require(not token)
        az_bot_requests.validate(op[6:], value)
    elif op.startswith("tg-"):
        import az_bot_clients
        require(not token)
        az_bot_clients.validate(op[3:], value)
    elif op in ACTIONS:
        require(valid_id(value) and (not token or re.fullmatch("[0-9a-f]{64}", token)))
    else:
        require(not token)
        if op == "set":
            require(type(value) is list and len(value) == 2 and type(value[0]) is str
                    and value[0] in store.CATEGORIES and type(value[1]) is bool)
        elif op == "threshold":
            require(value is None or (type(value) is int and 1 <= value <= 99))
        elif op in ("history", "history-export"):
            part = value
            if type(value) is list:
                require(len(value) == 2 and type(value[0]) is str and re.fullmatch("(?:[0-9a-f]{20})?", value[0]))
                part = value[1]
            if op == "history":
                require(type(part) is int and 0 <= part < 2000)
            else:
                require(type(value) is list and type(part) is str and 0 < len(part) <= 32)
        elif op == "take":
            require(type(value) is list and len(value) == 4)
            kind, key, stamp, epoch = value
            require(all(type(s) is str for s in value) and kind in store.CATEGORIES)
            require(re.fullmatch("[a-f0-9]{64}", epoch) and 0 < len(stamp) <= 1024)
            require(re.fullmatch("[a-f0-9]{20}", key) if kind in store.PERSONAL else not key)
        else:
            require(op in ("roster", "options", "server", "clients", "geo", "monitor") and value is None)
    return uid, op, value, token


def roster(root: Path) -> Payload:
    base = az_paths.data(root / BASE)
    ids = store.configured_ids(base)
    require(ids and len(ids) == len(set(ids)) and all(valid_id(x) for x in ids))
    grant(root, ids[0])
    managers = hub_update.managers(base, ids[0], ids)
    for uid in managers - {ids[0]}:
        manager(root, uid)
    fingerprint = hashlib.sha256(json.dumps(generation(base)).encode()).hexdigest()
    return dict(owner=ids[0], admins=ids, managers=sorted(managers), generation=fingerprint)


def generation(base: Path) -> list[list[int] | None]:
    # Replacing a role file and later restoring identical roles also invalidates a preview.
    result: list[list[int] | None] = []
    for name in ("bot.env", "install-state.env", ".bot-superadmins.json"):
        path = base/name
        require(not path.is_symlink())
        try:
            st = path.stat()
        except FileNotFoundError:
            result.append(None)
        else:
            result.append([st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size])
    return result


def roles(root: Path, tasks: az_schedule.Schedules, actor: int, op: str, target: int, ticket: str) -> Payload:
    base = az_paths.data(root / BASE)
    manager(root, actor)

    def commit(root: Path, request: Payload, saved: Any, authorize: Authorize | None, directory: Path) -> Outcome:
        revision = generation(base)
        current = roster(root)
        owner = current["owner"]
        admins = set(current["admins"])
        elevated = current["managers"]
        require(actor in elevated and target not in (owner, actor))
        require((target not in admins) == (op == "add"))
        if op in ("promote", "demote"):
            require((target in elevated) == (op == "demote"))
        if not saved:
            return {}, revision
        require(saved == revision)
        # Keep personal backup schedules and thresholds across role changes.
        # A removed or re-added account never inherits a previous grant.
        with tasks.connect() as db:
            if op in ("remove", "add"):
                db.execute("DELETE FROM jobs WHERE uid=?", (target,))
                tasks.clear_notices(db, target)
            else:
                db.execute("DELETE FROM jobs WHERE uid=? AND kind='report'", (target,))
                tasks.clear_server_notices(db, target)
            if authorize is None:
                raise PermissionError
            authorize()
            manager(root, actor)
            require(generation(base) == saved)
            store.persist(base, owner, admins, actor, target, ACTIONS[op])
        (base/f".release-alerts-{target}.json").unlink(missing_ok=True)
        return roster(root)

    # Same interprocess lock as the console, component installer and updater.
    with (root/"run/az-hub-components.lock").open("a") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for folder in ("var/lib/az-hub/update", "var/lib/az-awg2-update"):
            require(not (root/folder/"pending.json").exists())
        return confirmed(root, "admin-roles", actor, dict(op=op, target=target), ticket, commit)


def epoch(root: Path, uid: int, kind: str) -> str:
    if kind == "load" and uid != roster(root)["owner"]:
        raise PermissionError
    current = grant(root, uid) if kind in store.PERSONAL else manager(root, uid)
    return hashlib.sha256(json.dumps(current).encode()).hexdigest()


def scan(root: Path, tasks: az_schedule.Schedules, uid: int, op: str) -> Payload:
    current = roster(root)
    require(uid == current["owner"])
    now = int(time.time())
    if op == "clients":
        cards = az_clients.request(root, "list")["clients"]
        pending = sources.pending_cards(tasks, cards, current["admins"], now)
        with tasks.connect() as db:
            pending += [(r["uid"], "hwid", r["card"], r["stamp"]) for r in db.execute(
                "SELECT uid,card,stamp FROM notice_queue WHERE kind='hwid' ORDER BY created")
                        if r["uid"] in current["admins"]]
    else:
        recipients = set(current["managers"])
        if root == Path("/"):
            import az_geo
            incident = az_geo.pending_alert()
            if incident is not None:
                with tasks.connect() as db:
                    for recipient in recipients:
                        sources.queue(db, recipient, "geo", str(incident),
                                      "⚠️ Не удалось обновить локальную геобазу. "
                                      "Если база уже была установлена, она продолжает использоваться.")
                az_geo.write(az_geo.DATA/"alerted", incident)
        rows = sources.server_events(tasks, uid, now, recipients, root=root)
        pending = [(r["uid"], r["kind"], "", r["stamp"]) for r in rows if r["kind"] != "hwid"][:30]
    # Queue entries carry no names, addresses or bodies before the last rights check.
    epochs = {}
    batch = []
    for recipient, kind, key, stamp in pending:
        if recipient not in epochs:
            epochs[recipient] = epoch(root, recipient, kind)
        batch.append([recipient, kind, key, stamp, epochs[recipient]])
        if len(batch) >= 512:
            break
    return dict(events=batch)


def take(root: Path, tasks: az_schedule.Schedules, uid: int, value: list[str]) -> Payload:
    kind, key, stamp, expected = value
    require(epoch(root, uid, kind) == expected)
    minimum = None
    queued = kind not in store.PERSONAL or kind == "hwid"
    if queued:
        with tasks.connect() as db:
            row = db.execute("SELECT body,card FROM notice_queue WHERE uid=? AND kind=? AND stamp=?",
                             (uid, kind, stamp)).fetchone()
            if not row:
                return {}
            require(kind != "hwid" or row["card"] == key)
            body, key = row
            require(not key or re.fullmatch("[0-9a-f]{20}", key))
    else:
        card = az_clients.request(root, "show", key)
        event = sources.card_events(card, int(time.time()), 99).get((kind, key))
        if not event or event[0] != stamp:
            return {}
        body = event[1]
        if kind == "warning":
            minimum = sources.minimum_threshold(card)
    if not sources.claim_event(tasks, uid, kind, key, stamp, queued, minimum):
        return {}
    require(epoch(root, uid, kind) == expected)
    import az_bot_outbound as outbound
    import message_format
    text = message_format.headings(f"🖥 AZ Hub · {socket.gethostname()[:64]}\n\n{body}")
    import telegram_policy
    rows = message_format.notice_rows(kind, key)
    digest = telegram_policy.background(text, telegram_policy.buttons(rows) if rows else None, "HTML")
    outbound.issue(root, uid, "notice", [("", digest)])
    return dict(body=body, key=key)


def respond(root: Path, raw: bytes) -> Payload:
    uid, op, value, token = decode(raw)
    if op.startswith("tg-help-"):
        import az_bot_support
        import az_bot_outbound as outbound
        result = az_bot_support.respond(root, uid, op[8:], value, roster)
        for recipient in result.get("notify", []):
            outbound.notify(root, uid, recipient, "tg-help-transfer" if op in ("tg-help-owner", "tg-help-super") else op,
                            [result["id"], result["version"]])
        return result
    if op.startswith("tg-rq-"):
        import az_bot_requests
        import az_bot_outbound as outbound
        result = az_bot_requests.respond(root, uid, op[6:], value)
        if op == "tg-rq-submit":
            for recipient in result["admins"]:
                if recipient != uid:
                    outbound.notify(root, uid, recipient, op, result["id"])
        elif result.get("notify"):
            outbound.notify(root, uid, result["notify"], "decision", result["id"])
        return result
    if op.startswith("tg-"):
        import az_bot_clients
        if op[3:] in az_bot_clients.READS or op == "tg-hwid-cancel":
            import az_nodes_gateway
            return az_nodes_gateway.read(root, uid, op[3:], value)
        result = az_bot_clients.respond(root, uid, op[3:], value)
        import az_bot_outbound as outbound
        if op == "tg-claim":
            outbound.notify(root, uid, result["issuer"], op, result["key"])
        elif result.get("notify"):
            outbound.notify(root, uid, result["notify"], "linked", "")
        if op == "tg-invite":
            outbound.issue(root, uid, "asset", [("invite", outbound.sha(result["invitation"]))])
        return result
    import az_audit
    tasks = az_schedule.Schedules(root/"var/lib/az-hub-schedules")
    if op in ("history", "history-export"):
        access = manager(root, uid)
        key, part = value if isinstance(value, list) else ("", value)
        history: Payload = (dict(az_audit.page(root, part, key)) if op == "history"
                            else dict(az_audit.export(root, key, part)))
        require(manager(root, uid) == access)
        if op == "history-export" and history["count"]:
            import az_bot_outbound as outbound
            from telegram_policy import audit_document
            receipt = audit_document(key, history)
            outbound.issue(root, uid, "audit", [(history["name"], receipt)])
            require(manager(root, uid) == access)
        return history
    if op in ACTIONS:
        return roles(root, tasks, uid, op, value, token)
    if op == "take":
        return take(root, tasks, uid, value)
    if op in ("clients", "server"):
        return scan(root, tasks, uid, op)
    if op in ("roster", "monitor"):
        data = roster(root)
        require(data["owner"] == uid)
        if op == "monitor":
            return dict(enabled=sources.doctor_enabled(tasks, data["managers"]))
        return data
    elevated = op == "geo" or (op == "set" and value[0] not in store.PERSONAL)
    check = manager if elevated else grant
    access = check(root, uid)

    def authorize() -> None:
        if op == "set" and value[0] == "load" and uid != roster(root)["owner"]:
            raise PermissionError
        # A concurrent role change can commit while SQLite waits for BEGIN IMMEDIATE.
        require(check(root, uid) == access)

    if op == "threshold":
        from contextlib import nullcontext
        with az_audit.action(root, uid, "notifications") if value is not None else nullcontext():
            percent, enabled = store.personal_threshold(tasks, uid, value, authorize=authorize)
        result = dict(percent=percent, enabled=enabled)
    elif op == "geo":
        import az_geo
        result = dict(text=az_geo.status())
    else:
        recipients = roster(root)
        allowed = set(store.CATEGORIES if uid in recipients["managers"] else store.PERSONAL)
        if uid != recipients["owner"]:
            allowed.discard("load")
            if op == "set" and value[0] == "load":
                raise PermissionError
        from contextlib import nullcontext
        with az_audit.action(root, uid, "notifications") if op == "set" else nullcontext():
            options = store.options(tasks, uid, *(value or []), authorize=authorize)
        result = dict(settings={k: v for k, v in options.items() if k in allowed})
    authorize()
    return result


if __name__ == "__main__":
    with socket.socket(fileno=0) as accepted:
        serve_request(accepted, pwd.getpwnam("az-hub-bot").pw_uid, Path("/"), respond, MAX_REQUEST)
