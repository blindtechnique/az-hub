"""Move one card's Telegram permissions with the registry writer held and bots stopped.

The portable grant references a registry anchor. Portal epochs, bot credentials,
administrator roles, invitations, confirmations and request history stay local.
"""
from contextlib import closing, contextmanager
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Iterator

import az_identity
import az_clients as hub

Record = dict[str, Any]
PORTAL = "var/lib/az-hub-schedules/client-telegram.db"
QUEUE = "var/lib/az-hub-requests/requests.db"


class OpenConversation(ValueError):
    """Safe to show on the controller without exposing the ticket or its author."""


def _require(ok: object, reason: str = "Проверьте привязку Telegram и права карточки") -> None:
    if not ok:
        raise ValueError(reason)


def _hex(value: object, size: int = 20) -> bool:
    return type(value) is str and len(value) == size and bool(re.fullmatch("[0-9a-f]+", value))


@contextmanager
def _database(path: Path, write: bool) -> Iterator[sqlite3.Connection | None]:
    # The normal portal/queue entry points also prune other cards. Do not call
    # them here or create a missing database during planning or rollback.
    for p in (path.parent, path):
        if p.is_symlink():
            raise ValueError("Недопустимый путь к базе Telegram")
        if not p.exists():
            yield None
            return
        info = p.stat()
        _require(info.st_uid == os.geteuid() and not info.st_mode & 0o077)
        _require(p.is_dir() if p == path.parent else p.is_file() and info.st_nlink == 1)
    uri = path.absolute().as_uri() + ("?mode=rw" if write else "?mode=ro")
    with closing(sqlite3.connect(uri, uri=True, timeout=3)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db


def _config(root: Path, db: sqlite3.Connection) -> tuple[int, str]:
    import az_bot_clients as portal
    owner, bot = portal.configured_bot(root)
    row = db.execute("SELECT enabled FROM portal WHERE bot=?", (bot,)).fetchone()
    _require(row and row[0] in (0, 1), "Сначала настройте клиентское меню Telegram")
    return bot, hub.fingerprint(owner, bot, row[0])


def _checked(root: Path, db: sqlite3.Connection | None, key: str, group: Record,
             data: Record, now: int) -> Record:
    _require(type(data) is dict)
    if not data:
        return {}
    if db is None:
        raise ValueError("Сначала настройте клиентское меню Telegram")
    _require(data.keys() == {"card", "client", "binding", "reset"} and data["card"] == key
             and data["client"] == az_identity.client_id(key, group))
    binding, reset = data["binding"], data["reset"]
    _require(type(binding) is dict and type(reset) is dict and (binding or reset))
    if binding:
        import az_bot_clients as portal
        _require(binding.keys() == {"bot", "config", "uid", "handle", "page", "revision", "files", "hwid"})
        _require(type(binding["bot"]) is int and (binding["bot"], binding["config"]) == _config(root, db),
                 "Сверьте ID бота, владельца и состояние клиентского меню на обоих серверах")
        _require(type(binding["uid"]) is int and 0 < binding["uid"] < 2**52
                 and _hex(binding["handle"]) and binding["handle"] == group.get("telegram_anchor")
                 and _hex(binding["revision"], 24) and type(binding["hwid"]) is bool)
        files = binding["files"]
        _require(type(files) is list and all(_hex(f) for f in files) and sorted(set(files)) == files)
        mode = portal.access_mode(binding, data["client"])
        if mode == "legacy":
            page = binding["page"]
            _require(page == "" or page == portal.page_id(root, group),
                     "Не совпадает разрешённая страница подключения Telegram")
        else:
            _require(mode in ("follow", "off") and not files, "Не совпадает доступ Telegram по карточке")
    if reset:
        _require(reset.keys() == {"expires", "device"} and type(reset["expires"]) is int)
        az_identity.checked(reset["device"])
        if reset["expires"] <= now:
            return dict(data, reset={}) if binding else {}
    return data


def _read(root: Path, db: sqlite3.Connection | None, key: str, group: Record, now: int) -> Record:
    client = az_identity.client_id(key, group)
    handle = group.get("telegram_anchor")
    if db is None:
        _require(handle is None, "Не найдена база привязок Telegram")
        return {}
    _require(not db.execute("SELECT 1 FROM invites WHERE card=? AND expires>?", (key, now)).fetchone(),
             "Перед переносом завершите или отмените приглашение Telegram")
    _require(not db.execute("SELECT 1 FROM hwid_plans WHERE handle=? AND expires>?", (handle, now)).fetchone(),
             "Дождитесь завершения подтверждения сброса HWID")
    # Support is created lazily. Do not initialize it or prune any history in a
    # preflight. Recheck under BEGIN IMMEDIATE before DELETE cascades on unlink.
    if handle and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='support_threads'").fetchone():
        if db.execute("SELECT 1 FROM support_threads WHERE handle=? AND state != 'closed'", (handle,)).fetchone():
            raise OpenConversation("Закройте обращение клиента перед переносом карточки")
    rows = db.execute("SELECT * FROM bindings WHERE card=? OR handle=?", (key, handle)).fetchall()
    binding: Record = {}
    if rows:
        _require(len(rows) == 1 and rows[0]["card"] == key and rows[0]["handle"] == handle)
        row = rows[0]
        grant = db.execute("SELECT client FROM hwid_grants WHERE handle=?", (handle,)).fetchone()
        _require(not grant or grant[0] == client)
        files = db.execute("SELECT file FROM client_files WHERE handle=? ORDER BY file", (handle,))
        binding = dict(row, config=_config(root, db)[1], files=[f[0] for f in files], hwid=bool(grant))
        del binding["card"]
    elif handle:
        # client_files has no FK. A newly inserted binding must never inherit
        # orphaned file grants from a previous installation on the destination.
        _require(not db.execute("""SELECT 1 FROM client_files WHERE handle=?
                                   UNION ALL SELECT 1 FROM hwid_grants WHERE handle=?""",
                                (handle, handle)).fetchone())
    daily = db.execute("SELECT * FROM hwid_resets WHERE client=? AND expires>?", (client, now)).fetchone()
    _require(not daily or daily["completed"] == 1, "Уточните результат незавершённого сброса HWID")
    if not binding and not daily:
        return {}
    reset = dict(expires=daily["expires"], device=daily["device"]) if daily else {}
    return _checked(root, db, key, group, dict(card=key, client=client, binding=binding, reset=reset), now)


@contextmanager
def _snapshot(root: Path, key: str, group: Record, write: bool) -> Iterator[tuple[sqlite3.Connection | None, int, Record]]:
    _require(_hex(key) and not group.get("deleting"))
    handle = group.get("telegram_anchor")
    _require(handle is None or _hex(handle))
    # Keep the inbox locked until the binding transaction commits. A decision
    # that has already started must be reconciled on the original node.
    with _database(root / QUEUE, write) as queue, _database(root / PORTAL, write) as db:
        if queue is not None:
            _require(not queue.execute("""SELECT 1 FROM requests WHERE (card=? OR handle=?)
                                          AND state IN ('pending','running','review')""", (key, handle)).fetchone(),
                     "Завершите заявки по карточке перед переносом")
        now = int(time.time())
        yield db, now, _read(root, db, key, group, now)


def export(root: Path, key: str, group: Record) -> Record:
    with _snapshot(root, key, group, False) as (_, _, current):
        return current


def matches(current: Record, planned: Record) -> bool:
    """A completed HWID reset can age out while a transfer is interrupted."""
    if current == planned:
        return True
    reset = planned.get("reset")
    if reset and reset["expires"] <= int(time.time()):
        return current == (dict(planned, reset={}) if planned["binding"] else {})
    return False


def verify(root: Path, key: str, group: Record, expected: Record, desired: Record) -> None:
    """Check the target state before quiescing the source. Never create grants."""
    with _snapshot(root, key, group, False) as (db, now, current):
        _require(current == _checked(root, db, key, group, expected, now), "Конфликт привязок Telegram")
        _checked(root, db, key, group, desired, now)


def replace(root: Path, key: str, group: Record, expected: Record, desired: Record) -> None:
    """Install or withdraw this exact grant atomically, accepting a completed retry."""
    with _snapshot(root, key, group, True) as (db, now, current):
        desired = _checked(root, db, key, group, desired, now)
        if current == desired:
            return
        _require(current == _checked(root, db, key, group, expected, now), "Привязка Telegram изменилась")
        if db is None:
            raise ValueError("Не найдена база привязок Telegram")
        if current.get("binding"):
            old = current["binding"]
            db.execute("DELETE FROM client_files WHERE handle=?", (old["handle"],))
            db.execute("DELETE FROM bindings WHERE card=? AND handle=?", (key, old["handle"]))
        db.execute("DELETE FROM hwid_resets WHERE client=?", (az_identity.client_id(key, group),))
        if b := desired.get("binding"):
            db.execute("INSERT INTO bindings(bot,card,uid,handle,page,revision) VALUES (?,?,?,?,?,?)",
                       (b["bot"], key, b["uid"], b["handle"], b["page"], b["revision"]))
            db.executemany("INSERT INTO client_files VALUES (?,?)", [(b["handle"], f) for f in b["files"]])
            if b["hwid"]:
                db.execute("INSERT INTO hwid_grants VALUES (?,?)", (b["handle"], desired["client"]))
        if reset := desired.get("reset"):
            db.execute("INSERT INTO hwid_resets VALUES (?,?,?,1)", (desired["client"], reset["expires"], reset["device"]))
        _require(_read(root, db, key, group, now) == desired)
