"""Independent, local delivery decisions for the Telegram transport.

Only the gateway sees this socket. A receipt contains a digest and authorization
metadata, never text, credentials, file data or a Telegram chat history.
"""
from collections.abc import Iterable
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import sqlite3
import sys
import time
from typing import Any

# Separate from the token and the frontend's writable directories.
ROOT = Path("run/az-hub/outbound")
READS = {"mine", "card", "page", "files", "file", "mt", "devices",
         "rq-menu", "rq-result", "help-mine", "help-view", "help-list", "help-read"}


def require(ok: object) -> None:
    if not ok:
        raise PermissionError


def sha(value: bytes | str) -> str:
    return hashlib.sha256(value if isinstance(value, bytes) else value.encode()).hexdigest()


def database(root: Path) -> sqlite3.Connection:
    path = root / ROOT / "outbound.sqlite"
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.parent.lstat()
    require(st.st_uid == os.geteuid() and not st.st_mode & 0o077 and not path.parent.is_symlink())
    require(not path.is_symlink())
    conn = sqlite3.connect(path, timeout=2, isolation_level=None)
    conn.execute("PRAGMA secure_delete=ON")
    conn.execute("""CREATE TABLE IF NOT EXISTS permits (
        digest TEXT PRIMARY KEY, expires INTEGER NOT NULL, epoch TEXT NOT NULL, job TEXT NOT NULL)""")
    return conn


def issue(root: Path, uid: int, kind: str, entries: Iterable[tuple[str, str]], job: str = "") -> None:
    """Reserve the specific outputs of a completed worker operation."""
    from az_bot_admin import roster
    state = roster(root)
    require(kind == "event" or uid in state["admins"])
    now = int(time.monotonic())
    conn = database(root)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM permits WHERE expires<=?", (now,))
        require(conn.execute("SELECT COUNT(*) FROM permits").fetchone()[0] < 4096)
        for name, digest in entries:
            key = identity(uid, kind, name, digest)
            conn.execute("INSERT OR REPLACE INTO permits VALUES (?,?,?,?)",
                         (key, now + (3600 if kind == "archive" else 180), state["generation"], job))
        conn.commit()
    finally:
        conn.close()


def identity(uid: int, kind: str, name: str, digest: str) -> str:
    return sha(json.dumps([uid, kind, name, digest], separators=(",", ":")))


def document(name: str, digest: str, caption: str) -> tuple[str, str]:
    return name, sha(json.dumps([digest, caption]))


def assets(root: Path, uid: int, data: dict[str, Any], op: str) -> None:
    """Only material produced by the delivery worker, never arbitrary file paths."""
    from base64 import b64decode
    from urllib.parse import parse_qs, urlsplit
    from telegram_policy import amnezia_qr_parts
    rows: set[tuple[str, str]] = set()

    def photo(value: str, png: str | None = None, document: bool = False) -> None:
        for method in (("sendPhoto", "sendDocument") if document else ("sendPhoto",)):
            if png:
                rows.add((method, sha(b64decode(png, validate=True))))
            else:
                rows.add((method + ":0", sha(value)))

    def link(value: str, png: str | None = None) -> None:
        rows.add(("link", sha(value)))
        photo(value, png)
        if value.startswith("vpn://"):
            rows.add(("sendDocument", sha(value)))
            for i, _ in enumerate(amnezia_qr_parts(value), 1):
                rows.add((f"sendPhoto:{i}", sha(value)))
            for i in range(0, len(value), 3800):
                rows.add(("link", sha(value[i:i+3800])))

    if op == "icon":
        rows.add(("sendPhoto", sha(b64decode(data["icon"], validate=True))))
    elif data.get("files"):
        for item in data["files"]:
            rows.add(("sendDocument", sha(item["text"])))
            if item.get("fmt") in ("awg", "am"):
                photo(item["text"], item.get("qr"), document=True)
            if item.get("uri"):
                link(item["uri"])
    elif data.get("url"):
        link(data["url"], data.get("qr"))
    else:
        if op == "export":
            rows.add(("sendDocument", sha(json.dumps(data, indent=2))))
        for field, value in data.items():
            if field in ("az", "vpn") and not isinstance(value, str):
                rows.add(("sendDocument", sha(json.dumps(value, indent=2))))
            elif isinstance(value, str) and "://" in value:
                link(value, data.get("_qr", {}).get(field) or data.get("qr"))
                if field == "singbox":
                    for url in parse_qs(urlsplit(value).query).get("url", []):
                        rows.add(("link",sha(url)))
    if rows:
        issue(root, uid, "asset", rows)


def notify(root: Path, sender: int, uid: int, event: str, key: object) -> None:
    # The operation has committed. If the receipt cannot be issued, never
    # repeat the operation. Its state remains visible in the recipient's inbox.
    try:
        issue(root, uid, "event", [(event, sha(json.dumps([sender, key])))])
    except (OSError, sqlite3.Error, ValueError):
        print("Уведомление пропущено. Проверьте очередь.", file=sys.stderr)


def take(root: Path, uid: int, state: dict[str, Any], kind: str, name: str, digest: str, interactive: bool) -> None:
    require(kind == "event" or uid in state["admins"])
    require(kind in {"archive", "message", "audit", "asset", "event"})
    if kind == "audit":
        require(interactive and uid in state["managers"])
    require(type(name) is str and len(name) < 256 and re.fullmatch("[a-f0-9]{64}", digest))
    kinds: tuple[str, ...] = ("report", "update", "notice", "job-error") if kind == "message" else (kind,)
    conn = database(root)
    try:
        conn.execute("BEGIN IMMEDIATE")
        for kind in kinds:
            key = identity(uid, kind, name, digest)
            row = conn.execute("SELECT expires,epoch,job FROM permits WHERE digest=?", (key,)).fetchone()
            if row:
                break
        require(row and row[0] > time.monotonic() and state["generation"] == row[1])
        if row[2]:
            import az_schedule
            gen, stamp = row[2].split(":")
            tasks = az_schedule.Schedules(root / "var/lib/az-hub-schedules")
            with tasks.connect() as db:
                task = db.execute("SELECT kind,status FROM jobs WHERE uid=? AND generation=? AND stamp=?",
                                  (uid, gen, int(stamp))).fetchone()
                require(task and task[1] == "запуск без подтверждения")
                require((kind == "job-error" and (task[0] == "personal" or uid in state["managers"])) or
                        (kind == "archive" and task[0] == "personal") or
                        (kind == "report" and task[0] == "report" and uid in state["managers"]))
        else:
            require(kind in {"notice", "update"} or (kind in {"archive", "audit", "asset", "event"} and interactive))
        conn.execute("DELETE FROM permits WHERE digest=?", (key,))
        conn.commit()
    finally:
        conn.close()


def respond(root: Path, raw: bytes) -> dict[str, Any]:
    import az_bot_admin as admin
    import az_bot_clients as clients
    from az_bot_reader import unique_fields
    data = json.loads(raw, object_pairs_hook=unique_fields)
    bot, uid, op, args = data
    require(type(data) is list and admin.valid_id(bot) and admin.valid_id(uid) and type(args) is list)
    clients.identity(root, bot)
    state = admin.roster(root)
    if op == "roles":
        require(not args)
        return state
    if op == "take":
        require(len(args) == 4 and type(args[-1]) is bool)
        take(root, uid, state, *args)
        return {"ok": True}
    if op == "guide":
        require(len(args) == 3 and all(type(i) is str for i in args))
        key, name, stamp = args
        import az_nodes_gateway
        return az_nodes_gateway.read(root, uid, "guide", [bot, key, ""], [name, stamp])
    require(op in READS and len(args) == 2 and all(type(i) is str for i in args))
    # Never relay an arbitrary admin request, in particular writes, decisions or exports.
    request = dict(actor=uid, op="tg-" + op, value=[bot, *args], token="")
    result = admin.respond(root, json.dumps(request).encode())
    require(result.get("stamp"))
    return result


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from az_bot_reader import serve_request
    with socket.socket(fileno=0) as accepted:
        serve_request(accepted, pwd.getpwnam("az-hub-telegram").pw_uid, Path("/"), respond, 4096)
