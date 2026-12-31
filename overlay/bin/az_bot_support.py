"""Private support conversations. Only the admin worker may read or append text."""
from collections.abc import Callable
from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time

import az_audit
import az_bot_clients as portal
from az_bot_clients import require
from az_bot_reader import Payload
import az_clients as hub
import az_identity

READS = {"mine", "list", "view", "read"}
CLIENT = {"mine", "view", "new", "post", "end"}
STAFF = {"list", "read", "take", "reply", "super", "owner", "close"}
WRITE_TEXT = {"new", "post", "reply"}
PAGE = 7
HISTORY = 3
ID = r"[a-f0-9]{20}"
REV = r"[a-f0-9]{16}"


def validate(op: str, value: object) -> None:
    if type(value) is not list or len(value) != 3 or op not in CLIENT | STAFF:
        raise PermissionError
    bot, key, arg = value
    require(type(bot) is int and 0 < bot < 2**52 and type(key) is str and type(arg) is str)
    if op in READS:
        pattern = r"[0-9]{1,5}" if op == "list" else ID + r"(?:\.[0-9]{1,5})?"
        require(not arg and re.fullmatch(pattern, key))
        return
    require(re.fullmatch(ID, key))
    revision, dot, body = arg.partition(".")
    require(re.fullmatch(REV, revision))
    if op in WRITE_TEXT:
        # Even with json.dumps(ensure_ascii=True), the complete envelope fits in 4096 bytes.
        require(dot and body == body.strip() and body and not body.startswith("/"))
        require(not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\ud800-\udfff]", body))
        require(len(body.encode("utf-16-le")) <= 1200)
    else:
        require(not dot)


def schema(db: sqlite3.Connection, bot: int, epoch: str, now: int) -> None:
    # Same transaction and foreign keys as the binding. Unlink also removes the history.
    db.execute("""CREATE TABLE IF NOT EXISTS support_threads (
        id TEXT PRIMARY KEY, bot INTEGER NOT NULL, uid INTEGER NOT NULL,
        handle TEXT NOT NULL REFERENCES bindings(handle) ON DELETE CASCADE,
        client TEXT NOT NULL, epoch TEXT NOT NULL, name TEXT NOT NULL,
        route TEXT NOT NULL, assigned INTEGER, state TEXT NOT NULL,
        created INTEGER NOT NULL, modified INTEGER NOT NULL, version INTEGER NOT NULL)""")
    db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS support_open ON support_threads(handle)
                  WHERE state!='closed'""")
    db.execute("CREATE INDEX IF NOT EXISTS support_queue ON support_threads(bot,modified)")
    db.execute("""CREATE TABLE IF NOT EXISTS support_messages (
        ticket TEXT NOT NULL REFERENCES support_threads(id) ON DELETE CASCADE,
        version INTEGER NOT NULL, staff INTEGER NOT NULL, body TEXT NOT NULL,
        created INTEGER NOT NULL, PRIMARY KEY(ticket,version))""")
    db.execute("DELETE FROM support_threads WHERE bot=? AND state='closed' AND modified<?",
               (bot, now - 90 * 86400))
    # A pause preserves the conversation for the same binding, but invalidates buttons and drafts.
    db.execute("UPDATE support_threads SET epoch=?, version=version+1 WHERE bot=? AND epoch!=?",
               (epoch, bot, epoch))


def recipients(roles: Payload, uid: int, route: str) -> set[int]:
    """Never let an administrator handle their own question or downgrade an escalation."""
    owner = roles["owner"]
    senior = set(roles["managers"]) - {uid}
    ordinary = set(roles["admins"]) - senior - {uid}
    if route == "owner":
        return {owner} - {uid}
    if route == "super":
        return senior - {owner} or senior
    if route == "senior":
        return senior
    require(route == "regular")
    return ordinary or senior


def ticket_key(row: sqlite3.Row, roles: Payload, actor: int) -> str:
    return hub.fingerprint(row["id"], row["version"], actor, roles["generation"])[:16]


def bound(binding: sqlite3.Row, groups: Payload) -> str:
    card = binding["card"]
    group = groups.get(card, {})
    require(portal.active(binding, group))
    return az_identity.client_id(card, group)


def eligible(row: sqlite3.Row, roles: Payload) -> set[int]:
    pool = recipients(roles, row["uid"], row["route"])
    if row["assigned"] in pool:
        return {row["assigned"]}
    return set() if row["state"] == "closed" else pool


def transfers(roles: Payload, actor: int, uid: int) -> list[str]:
    if actor == roles["owner"]:
        return []
    choices = []
    if actor not in roles["managers"] and set(roles["managers"]) - {roles["owner"], uid}:
        choices.append("super")
    if uid != roles["owner"]:
        choices.append("owner")
    return choices


def summary(row: sqlite3.Row) -> Payload:
    return {k: row[k] for k in ("id", "state", "name", "created", "modified")}


def inbox(db: sqlite3.Connection, bot: int, actor: int, roles: Payload, groups: Payload, page: int) -> Payload:
    rows = db.execute("""SELECT t.*, b.card FROM support_threads t JOIN bindings b
                         ON b.handle=t.handle AND b.bot=t.bot AND b.uid=t.uid
                         WHERE t.bot=? AND t.state!='closed'
                         ORDER BY t.state='answered', t.modified, t.rowid""", (bot,))
    items: list[Payload] = []
    skip = page * PAGE
    for row in rows:
        if actor not in eligible(row, roles) or not portal.active(row, groups.get(row["card"], {})):
            continue
        if row["client"] != bound(row, groups):
            continue
        if skip:
            skip -= 1
            continue
        items.append(dict(summary(row), mine=row["assigned"] == actor))
        if len(items) > PAGE:
            break
    return dict(items=items[:PAGE], more=len(items) > PAGE)


def start(root: Path, db: sqlite3.Connection, bot: int, uid: int, roles: Payload, groups: Payload,
          epoch: str, handle: str, page: int, arg: str, now: int) -> Payload:
    binding = db.execute("SELECT * FROM bindings WHERE bot=? AND uid=? AND handle=?", (bot, uid, handle)).fetchone()
    require(binding)
    client = bound(binding, groups)
    card = binding["card"]
    view = hub.cards(hub.inspect(root), groups, only=card).get(card)
    require(view and view["profiles"])
    name = view["name"][:100]
    rows = db.execute("""SELECT * FROM support_threads WHERE bot=? AND uid=? AND handle=? AND client=?
                         ORDER BY state='closed', modified DESC, rowid DESC LIMIT ? OFFSET ?""",
                      (bot, uid, handle, client, PAGE+1, page*PAGE)).fetchall()
    pool = recipients(roles, uid, "regular")
    revision = hub.fingerprint(bot, uid, handle, client, epoch, roles["generation"],
                               rows[0]["id"] if rows else "")[:16]
    allowed = not page and (not rows or rows[0]["state"] == "closed")
    recent = db.execute("SELECT COUNT(*) FROM support_threads WHERE bot=? AND uid=? AND created>?",
                        (bot, uid, now-86400)).fetchone()[0]
    if not arg:
        return dict(name=name, items=[summary(row) for row in rows[:PAGE]], more=len(rows) > PAGE,
                    available=bool(pool), limited=recent >= 3, revision=revision if allowed else "")
    require(pool and allowed and recent < 3 and arg[:16] == revision)
    ticket = secrets.token_hex(10)
    route = "senior" if pool <= set(roles["managers"]) else "regular"
    db.execute("""INSERT INTO support_threads VALUES (?,?,?,?,?,?,?,?,NULL,'waiting',?,?,1)""",
               (ticket, bot, uid, handle, client, epoch, name, route, now, now))
    db.execute("INSERT INTO support_messages VALUES (?,1,0,?,?)", (ticket, arg[17:], now))
    return dict(id=ticket, notify=sorted(pool), version=1)


def detail(db: sqlite3.Connection, row: sqlite3.Row, roles: Payload, actor: int,
           staff: bool, page: int) -> Payload:
    assigned = row["assigned"] == actor
    result = dict(summary(row), revision=ticket_key(row, roles, actor), version=row["version"])
    if staff:
        result["assigned"] = assigned
        if not assigned:
            # Even another eligible administrator must claim the ticket before seeing text.
            return result
        result["transfers"] = transfers(roles, actor, row["uid"])
    else:
        result["handle"] = row["handle"]
    records = db.execute("""SELECT staff,body,created FROM support_messages WHERE ticket=?
                            ORDER BY version DESC LIMIT ? OFFSET ?""",
                         (row["id"], HISTORY+1, page*HISTORY)).fetchall()
    require(records)
    result["messages"] = [dict(item) for item in reversed(records[:HISTORY])]
    result["more"] = len(records) > HISTORY
    return result


def change(db: sqlite3.Connection, row: sqlite3.Row, roles: Payload, actor: int, op: str,
           arg: str, now: int) -> Payload:
    ticket, uid, route = row["id"], row["uid"], row["route"]
    state, assigned, version = row["state"], row["assigned"], row["version"]
    require(state != "closed" and arg[:16] == ticket_key(row, roles, actor))
    notify: set[int] = set()
    if op == "take":
        require(assigned != actor)
        assigned = actor
        if actor == roles["owner"]:
            route = "owner"
        elif actor in roles["managers"]:
            route = "super"
    else:
        require(op in CLIENT or assigned == actor)
        if op in ("owner", "super"):
            require(state == "waiting" and op in transfers(roles, actor, uid))
            route, assigned = op, None
            notify = recipients(roles, uid, route)
        elif op in ("reply", "post"):
            reply = op == "reply"
            require(state == ("waiting" if reply else "answered"))
            state = "answered" if reply else "waiting"
            notify = {uid} if reply else eligible(row, roles)
            require(notify)
            db.execute("INSERT INTO support_messages VALUES (?,?,?,?,?)",
                       (ticket, version+1, int(reply), arg[17:], now))
        else:
            require(op in ("close", "end"))
            state = "closed"
            if op == "close":
                notify = {uid}
    updated = db.execute("""UPDATE support_threads SET route=?,assigned=?,state=?,modified=?,version=version+1
                            WHERE id=? AND version=?""", (route, assigned, state, now, ticket, version))
    require(updated.rowcount == 1)
    return dict(id=ticket, notify=sorted(notify), version=version+1)


def dispatch(root: Path, db: sqlite3.Connection, actor: int, roles: Payload, op: str, value: list,
             event: az_audit.Event | None = None) -> Payload:
    bot, key, arg = value
    staff = op in STAFF
    portal_row = db.execute("SELECT epoch FROM portal WHERE bot=? AND enabled=1", (bot,)).fetchone()
    require(portal_row)
    epoch, now = portal_row["epoch"], int(time.time())
    schema(db, bot, epoch, now)
    groups = hub.load(root / hub.STORE)
    if op == "list":
        return inbox(db, bot, actor, roles, groups, int(key))
    ident, _, index = key.partition(".")
    page = int(index or 0)
    if op in ("mine", "new"):
        return start(root, db, bot, actor, roles, groups, epoch, ident, page, arg, now)
    row = db.execute("""SELECT t.*,b.card FROM support_threads t JOIN bindings b
                        ON b.handle=t.handle AND b.bot=t.bot AND b.uid=t.uid
                        WHERE t.bot=? AND t.id=? AND t.epoch=?""", (bot, ident, epoch)).fetchone()
    require(row and (actor in eligible(row, roles) if staff else actor == row["uid"]))
    require(row["client"] == bound(row, groups))
    if op in READS:
        return detail(db, row, roles, actor, staff, page)
    if event is not None:
        event.bind(row["card"])
    return change(db, row, roles, actor, op, arg, now)


def respond(root: Path, actor: int, op: str, value: list, roster: Callable[[Path], Payload],
            *, console: bool = False) -> Payload:
    validate(op, value)
    bot = value[0]
    # Hold the common role/registry locks and BEGIN IMMEDIATE through the last
    # authorization check. No Telegram I/O occurs inside this transaction.
    with ExitStack() as stack:
        lock = stack.enter_context((root/"run/az-hub-components.lock").open("a"))
        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        stack.enter_context(portal.registry_locks(root, write=False, wait=op in READS))
        roles = roster(root)
        require(portal.identity(root, bot) == roles["owner"])
        if console:
            require(op in STAFF and actor == roles["owner"])
            require(root != Path("/") or os.geteuid() == 0)
        event = None
        if op in STAFF:
            require(actor in roles["admins"])
            if op not in READS:
                # Finalize the audit only after the permission recheck and SQLite commit.
                event = stack.enter_context(az_audit.console(root, "help-"+op) if console else
                                            az_audit.action(root, actor, "help-"+op))
        db = stack.enter_context(portal.database(root))
        result = dispatch(root, db, actor, roles, op, value, event)
        require(roster(root) == roles and portal.identity(root, bot) == roles["owner"])
        if op in READS:
            result["stamp"] = hub.fingerprint(bot, actor, op, value[1], roles["generation"], result)
        return result
