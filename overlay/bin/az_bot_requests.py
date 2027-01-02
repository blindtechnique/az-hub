"""Private client requests. Only opaque handles and server-defined choices cross the client UI."""
from contextlib import closing, contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Iterator

import az_audit
import az_bot_clients as portal
import az_bot_hwid
from az_bot_clients import require
from az_bot_reader import Payload, grant
import az_clients as hub
import az_console

ADMIN = {"list", "item", "decline", "done", "skip"}
DECISIONS = {"decline": "declined", "done": "done", "skip": "skipped"}
OPEN = ("pending", "running", "review")
PAGE = 7
NEW = "-"
ID = r"[a-f0-9]{20}"
PUBLIC_PER_USER_DAY = 3
PUBLIC_OPEN = 50
PUBLIC_PER_HOUR = 100


def pending_kinds(root: Path, bot: int, uid: int, handle: str, epoch: str) -> list[str]:
    """Advisory badge only. Do not open a write transaction or build another inventory."""
    folder = root / "var/lib/az-hub-requests"
    file = folder / "requests.db"
    try:
        if (folder.is_symlink() or file.is_symlink() or not file.is_file()
                or file.stat().st_nlink != 1
                or any(p.stat().st_uid != os.geteuid() or p.stat().st_mode & 0o077 for p in (folder, file))):
            return []
        with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True, timeout=0.05)) as db:
            rows = db.execute("""SELECT DISTINCT kind FROM requests
                WHERE bot=? AND uid=? AND handle=? AND epoch=?
                AND (state IN ('running','review') OR (state='pending' AND created>=?)) ORDER BY kind""",
                              (bot, uid, handle, epoch, int(time.time()) - 7*86400))
            return [r[0] for r in rows if r[0] in ("new", "term", "budget", "access", "protocol", "speed", "lost")]
    except (OSError, sqlite3.Error):
        return []  # A busy inbox must not block opening a connection.


def validate(op: str, value: object) -> None:
    if type(value) is not list or len(value) != 3:
        raise PermissionError
    bot, key, arg = value
    require(type(bot) is int and 0 < bot < 2**52 and type(key) is str and type(arg) is str)
    if op in ("menu", "submit"):
        require(key == NEW or re.fullmatch(ID, key))
    elif op == "list":
        require(re.fullmatch(r"[0-9]{1,5}", key))
    else:
        require(op in ADMIN | {"cancel", "result"} and re.fullmatch(ID, key))
    if op == "submit":
        require(re.fullmatch(r"[a-z0-9]{1,14}\.[0-9a-f]{16}", arg))
    elif op in DECISIONS:
        require(re.fullmatch(ID, arg))
    else:
        require(not arg)


@contextmanager
def queue(root: Path) -> Iterator[sqlite3.Connection]:
    """Never keep this transaction open while invoking a profile or limit writer."""
    folder = root / "var/lib/az-hub-requests"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    file = folder / "requests.db"
    require(not folder.is_symlink() and folder.stat().st_uid == os.geteuid()
            and not folder.stat().st_mode & 0o077 and not file.is_symlink())
    if file.exists():
        require(file.is_file() and file.stat().st_uid == os.geteuid() and file.stat().st_nlink == 1)
    with closing(sqlite3.connect(file, timeout=4)) as db, db:
        file.chmod(0o600)
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS requests (
            id TEXT PRIMARY KEY, bot INTEGER, uid INTEGER, handle TEXT, card TEXT, epoch TEXT,
            kind TEXT, code TEXT, title TEXT, policy TEXT, state TEXT, created INTEGER,
            modified INTEGER, admin INTEGER, subject TEXT)""")
        # Older /my builds run CREATE UNIQUE INDEX IF NOT EXISTS pending_kind on
        # every open. Keep that name so a rollback can still read two lost devices.
        if len(db.execute("PRAGMA index_info(pending_kind)").fetchall()) == 4:
            db.execute("DROP INDEX pending_kind")
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS pending_kind ON requests(
                      bot,uid,handle,kind,CASE WHEN kind='lost' THEN code ELSE '' END)
                      WHERE state IN ('pending','running','review')""")
        db.execute("DROP INDEX IF EXISTS pending_action")
        db.execute("CREATE INDEX IF NOT EXISTS inbox ON requests(bot,state,created)")
        db.execute("CREATE INDEX IF NOT EXISTS personal ON requests(bot,uid,handle)")
        db.execute("CREATE INDEX IF NOT EXISTS first_access_time ON requests(bot,created) WHERE kind='new'")
        db.execute("CREATE INDEX IF NOT EXISTS first_access_user ON requests(bot,uid,created) WHERE kind='new'")
        db.execute("CREATE INDEX IF NOT EXISTS closed_time ON requests(modified) "
                   "WHERE state NOT IN ('pending','running','review')")
        db.execute("CREATE INDEX IF NOT EXISTS pending_time ON requests(created) WHERE state='pending'")
        db.execute("CREATE INDEX IF NOT EXISTS running_time ON requests(modified) WHERE state='running'")
        now = int(time.time())
        # Both systemd workers have a shorter hard deadline. A lost result
        # requires human reconciliation, never another invocation of the writer.
        db.execute("UPDATE requests SET state='review' WHERE state='running' AND modified<?", (now-1200,))
        db.execute("UPDATE requests SET state='expired' WHERE state='pending' AND created<?", (now-7*86400,))
        db.execute("""DELETE FROM requests WHERE state NOT IN ('pending','running','review')
                      AND modified<?""", (now-90*86400,))
        yield db


def context(root: Path, bot: int, uid: int, handle: str) -> tuple[str, str, Payload]:
    """A read-only check, including from the limits sandbox. No Telegram ID from a button."""
    portal.identity(root, bot)
    with portal.read_database(root) as db:
        active = db.execute("SELECT epoch FROM portal WHERE bot=? AND enabled=1", (bot,)).fetchone()
        require(active)
        if handle == NEW:
            nonce = portal.intake(db, bot)
            require(nonce and not db.execute("SELECT 1 FROM bindings WHERE bot=? AND uid=?", (bot, uid)).fetchone())
            return hub.fingerprint(active["epoch"], nonce), "", {}
        row = db.execute("SELECT * FROM bindings WHERE bot=? AND uid=? AND handle=?", (bot, uid, handle)).fetchone()
        require(row)
        groups = hub.load(root / hub.STORE)
        require(portal.active(row, groups.get(row["card"], {})))
        return active["epoch"], row["card"], groups


def protocols(root: Path) -> dict[str, str]:
    return {k: v for k, v in az_console.protocols(root).items() if k in (*hub.DEVICE_SERVICES, "vanilla")}


def choices(root: Path, key: str, view: Payload, groups: Payload) -> dict[str, Payload]:
    card, group = view[key], groups[key]
    options = {}
    rule, budget = group.get("access", {}), group.get("budget", {})
    rate = group.get("speed")
    paused = rule.get("paused")
    disabled = rule.get("disabled_modes", [])
    until = rule.get("until", 0)

    def add(code: str, kind: str, title: str, arg: str, original: object) -> None:
        options[code] = dict(kind=kind, title=title, arg=arg,
                             policy=hub.fingerprint(card["id"], code, arg, original))

    for tag, did in az_bot_hwid.tags(card, group["telegram_anchor"]).items():
        device = card["devices"][did]
        if device["refs"] and not device.get("pending"):
            add("l" + tag, "lost", "Потеря устройства · " + device["label"][:48], did,
                [card["client_id"], device["device_id"], sorted(device["refs"]), device["label"]])
            options["l" + tag]["protocols"] = [p["label"] for p in card["profiles"] if p.get("device") == did]
    if paused:
        add("resume", "access", "Снять ручную паузу", "resume", rule)
    modes = (("az", "AntiZapret"), ("vpn", "Полный VPN"))
    if card.get("connection_rules"):
        # Never turn an old card-wide request into permission for a single
        # protocol, or widen a single-cell approval to all other protocols.
        matrix = hub.connection_matrix(card)
        for row in matrix["rows"]:
            for mode, name in modes:
                if row[mode] is False and not card["missing"]:
                    arg = f'matrix:{matrix["revision"]}:{row["id"]}.{mode}.on'
                    add("m" + row["id"] + mode, "access", f'Включить {row["label"]} · {name}',
                        arg, [rule, card["connection_rules"]])
    else:
        present = {m for p in card["profiles"] for m in hub.profile_modes(p)}
        for mode, name in modes:
            if mode in disabled and mode in present:
                add("m"+mode, "access", "Включить " + name, "mode-" + mode + "-on", rule)
    if until:
        for days in (7, 30, 90, 365):
            add("d"+str(days), "term", f"Продлить на {days} дней", "+" + str(days), until)
    if budget.get("limit"):
        for gb in (5, 10, 25, 50, 100):
            if budget["limit"] + gb * 1024**3 < 2**63:
                add("q"+str(gb), "budget", f"Квота · +{gb} ГБ", "+" + str(gb),
                    [budget["limit"], budget.get("next_reset")])
    if rate:
        for delta in (5, 10, 25, 50, 100):
            down, up = rate["down"] + delta, rate["up"] + delta
            if max(down, up) <= 10000:
                add("s"+str(delta), "speed", f"Скорость · ↓ {down} ↑ {up} Мбит/с", f"{down}/{up}", rate)
    if not card["missing"] and not hub.closed(group):
        used = {p["service"] for p in card["profiles"] if p.get("certificate_record", "V") == "V"}
        names = [name for name in card["names"] if re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}", name)]
        for svc, label in protocols(root).items():
            if svc in used:
                continue
            for name in names:
                try:
                    # Check duplicate names on other cards and support for an existing speed policy.
                    hub.attach(groups, view, key, json.dumps([name, svc]), "")
                except (ValueError, OSError):
                    continue
                add("p"+svc, "protocol", "Добавить " + label, svc, [name, label])
                options["p"+svc]["name"] = name
                break
    return options


def options(root: Path, key: str, groups: Payload) -> tuple[str, dict[str, Payload]]:
    if not key:
        return "", {"new": dict(kind="new", title="Первый доступ", policy="new")}
    view = hub.cards(hub.inspect(root), groups)
    card = view.get(key)
    require(card and card["profiles"] and not card.get("deleting"))
    return card["name"][:150], choices(root, key, view, groups)


def ticket(db: sqlite3.Connection, bot: int, key: str) -> sqlite3.Row:
    row = db.execute("SELECT * FROM requests WHERE id=? AND bot=?", (key, bot)).fetchone()
    if not row:
        raise PermissionError
    return row


def verify(root: Path, row: sqlite3.Row) -> tuple[str, dict[str, Payload]]:
    epoch, key, groups = context(root, row["bot"], row["uid"], row["handle"])
    require(epoch == row["epoch"] and key == row["card"])
    return options(root, key, groups)


def public(row: sqlite3.Row) -> Payload:
    return {k: row[k] for k in ("id", "kind", "title", "state", "created")}


def stamped(result: Payload) -> Payload:
    return dict(result, stamp=hub.fingerprint(result))


def intake_limit(db: sqlite3.Connection, bot: int, uid: int, epoch: str, now: int) -> tuple[str, int]:
    """Check under the same BEGIN IMMEDIATE as insertion. Count accepted submissions only."""
    # Reopening intake invalidates pending buttons. Never silently discard an
    # operation that might already have created a profile on a previous epoch.
    db.execute("""UPDATE requests SET state='expired',modified=?
                  WHERE bot=? AND kind='new' AND state='pending' AND epoch<>?""", (now, bot, epoch))
    if db.execute("""SELECT 1 FROM requests WHERE bot=? AND uid=? AND kind='new'
                     AND state IN ('running','review') LIMIT 1""", (bot, uid)).fetchone():
        return "review", 0

    # Approval changes the handle. Unlinking, cancellation, refusal, switching
    # intake and restarting the bot must not replenish the rolling allowance.
    recent = db.execute("""SELECT created FROM requests WHERE bot=? AND uid=? AND kind='new'
                           AND created>? ORDER BY created DESC LIMIT ?""",
                        (bot, uid, now - 86400, PUBLIC_PER_USER_DAY)).fetchall()
    if len(recent) == PUBLIC_PER_USER_DAY:
        return "daily", recent[-1]["created"] + 86400
    if recent and recent[0]["created"] + 60 > now:
        return "cooldown", 0
    if db.execute("""SELECT 1 FROM requests WHERE bot=? AND kind='new'
                     AND state IN ('pending','running','review') LIMIT 1 OFFSET ?""",
                  (bot, PUBLIC_OPEN - 1)).fetchone():
        return "full", 0
    if db.execute("""SELECT 1 FROM requests WHERE bot=? AND kind='new' AND created>?
                     LIMIT 1 OFFSET ?""", (bot, now - 3600, PUBLIC_PER_HOUR - 1)).fetchone():
        return "busy", 0
    return "", 0


def client(root: Path, db: sqlite3.Connection, bot: int, uid: int, op: str, key: str, arg: str) -> Payload:
    if op in ("cancel", "result"):
        row = ticket(db, bot, key)
        require(row["uid"] == uid)
        name, _ = verify(root, row)
        if op == "result":
            require(row["state"] in ("done", "skipped", "declined"))
            return stamped(dict(public(row), name=name))
        require(row["state"] == "pending")
        db.execute("UPDATE requests SET state='cancelled',modified=? WHERE id=?", (int(time.time()), key))
        return dict(handle=row["handle"])

    epoch, card, groups = context(root, bot, uid, key)
    name, menu = options(root, card, groups)
    history = db.execute("""SELECT * FROM requests WHERE bot=? AND uid=? AND handle=? AND epoch=?
                          ORDER BY state IN ('pending','running','review') DESC,
                                   state='pending' AND kind='lost', rowid DESC LIMIT 10""",
                         (bot, uid, key, epoch)).fetchall()
    # Keep the old history private. Started actions still hold their unique
    # slot until reconciled, even after a rollback. intake_limit explains
    # this condition separately for public first access.
    blocked = {r["code"] if r["kind"] == "lost" else r["kind"] for r in db.execute(
        """SELECT kind,code FROM requests WHERE bot=? AND uid=? AND handle=?
           AND state IN ('pending','running','review')
           AND (epoch=? OR (kind<>'new' AND state<>'pending'))""", (bot, uid, key, epoch))}
    now = int(time.time())
    reason, retry_at = intake_limit(db, bot, uid, epoch, now) if key == NEW and not blocked else ("", 0)
    available = {k: dict(kind=v["kind"], title=v["title"]) for k, v in menu.items()
                 if (k if v["kind"] == "lost" else v["kind"]) not in blocked and not reason}
    # A successful first request moves to the new card. Even if it is later
    # unlinked, the original submit button must not become valid again.
    latest = db.execute("SELECT id FROM requests WHERE bot=? AND uid=? ORDER BY rowid DESC LIMIT 1",
                        (bot, uid)).fetchone()
    old = [public(r) for r in history]
    stamp = hub.fingerprint(bot, uid, key, epoch, menu, old, latest and latest["id"])
    rev = hub.fingerprint(stamp, now // 86400)[:16]
    if op == "menu":
        return stamped(dict(name=name, options=available, history=old, revision=rev,
                            cooldown=reason == "cooldown", intake_limit=reason, retry_at=retry_at))
    code, revision = arg.split(".")
    require(revision in (rev, hub.fingerprint(stamp, now // 86400 - 1)[:16]) and code in available)
    choice = menu[code]
    # Disabled/re-enabled portals and replaced bindings must not inherit open requests.
    db.execute("""UPDATE requests SET state='expired' WHERE bot=? AND uid=? AND handle=?
                  AND epoch<>? AND state='pending'""", (bot, uid, key, epoch))
    rid = secrets.token_hex(10)
    db.execute("""INSERT INTO requests VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
               (rid, bot, uid, key, card, epoch, choice["kind"], code, choice["title"], choice["policy"],
                "pending", now, now, None, ""))
    require(context(root, bot, uid, key)[:2] == (epoch, card))
    from az_bot_components import telegram_store
    return dict(id=rid, admins=telegram_store.configured_ids(root / hub.STORE.parent))


def review(root: Path, row: sqlite3.Row, actor: int, acl: list[int]) -> Payload:
    result = dict(public(row), uid=row["uid"], card=row["card"], subject=row["subject"], valid=False)
    try:
        name, menu = verify(root, row)
        result["name"] = name
        result["valid"] = menu.get(row["code"], {}).get("policy") == row["policy"]
    except PermissionError:
        pass  # Keep a stale application visible to administrators for closure.
    result["revision"] = hub.fingerprint(actor, acl, tuple(row))[:20]
    if row["kind"] == "new" and result["valid"]:
        result["protocols"] = protocols(root)
    return result


def respond(root: Path, actor: int, op: str, value: list, *, console: bool = False) -> Payload:
    validate(op, value)
    bot, key, arg = value
    if console:
        require(op in ADMIN and (root != Path("/") or os.geteuid() == 0))
    if op == "submit" and arg.startswith("l"):
        # Serialize a report with reset/withdrawal and evaluate the current binding under this lock.
        with (root / hub.STORE).with_suffix(".actions.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            with queue(root) as db:
                result = client(root, db, bot, actor, op, key, arg)
                with az_audit.action(root, actor, "my-lost", ticket(db, bot, result["id"])["card"]):
                    db.commit()
                return result
    if op not in ADMIN:
        with queue(root) as db:
            return client(root, db, bot, actor, op, key, arg)
    acl = grant(root, actor)
    owner = portal.identity(root, bot)
    if console:
        require(actor == owner)
    with queue(root) as db:
        if op == "list":
            rows = db.execute("""SELECT * FROM requests WHERE bot=? AND state IN ('pending','running','review')
                              ORDER BY created, rowid LIMIT ? OFFSET ?""",
                              (bot, PAGE+1, int(key)*PAGE)).fetchall()
            result = dict(items=[dict(public(r), uid=r["uid"]) for r in rows[:PAGE]], more=len(rows)>PAGE)
        else:
            row = ticket(db, bot, key)
            result = review(root, row, actor, acl)
            if op in DECISIONS:
                require(actor != row["uid"] and arg == result["revision"])
                require(row["state"] == ("pending" if op == "decline" else "review"))
                with (az_audit.console(root, "rq-" + op, row["card"]) if console else
                      az_audit.action(root, actor, "rq-" + op, row["card"])):
                    require(acl == grant(root, actor))
                    db.execute("UPDATE requests SET state=?,admin=?,modified=? WHERE id=?",
                               (DECISIONS[op], 0 if console else actor, int(time.time()), key))
                    require(acl == grant(root, actor))
                result = dict(notify=row["uid"], id=key, state=DECISIONS[op])
        require(acl == grant(root, actor))
        return result
