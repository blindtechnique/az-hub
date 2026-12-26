"""Move a card's VLESS history, never a foreign Xray counter baseline.

The caller quiesces writers, takes the final Xray sample and keeps both
registries locked. Each database change is independently safe to retry.
"""
from contextlib import closing, contextmanager
from datetime import date
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, Iterator, Mapping

import az_clients as hub
import az_quota

Users = dict[str, dict[str, Any]]
History = dict[str, dict[str, Any]]
Owners = dict[str, tuple[str, str]]


def _owners(users: Users) -> Owners:
    # Match az_clients.inspect and manage.traffic_snapshot, including devices.
    result: Owners = {}
    for name, user in users.items():
        pair = [user["az"], user["vpn"]]
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name) or not all(isinstance(k, str) and k for k in pair):
            raise ValueError("Повреждён профиль VLESS")
        uid = hashlib.sha256((json.dumps(pair, indent=2) + "\n").encode()).hexdigest()
        if uid in result:
            raise ValueError("Повтор профиля VLESS")
        result[uid] = name, hub.fingerprint("vless", pair)
    return result


def _path(root: Path) -> Path:
    path = root / hub.STORE.parent / "stats.db"
    if path.is_symlink() or not path.is_file():
        raise ValueError("Проверьте базу статистики AZ Hub")
    return path


@contextmanager
def _writer(root: Path) -> Iterator[sqlite3.Connection]:
    path = _path(root)
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True, timeout=4)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        yield db


def _check(ok: bool) -> None:
    if not ok:
        raise ValueError("Проверьте историю трафика переносимой карточки")


def _counter(n: object) -> bool:
    return type(n) is int and 0 <= n < 2**63


def _validate(owners: Owners, history: History) -> None:
    _check(isinstance(history, dict) and history.keys() <= owners.keys())
    for uid, item in history.items():
        _check(isinstance(item, dict) and bool(item) and item.keys() <= {"client", "daily", "last", "carry"})
        _check(item.get("client") == owners[uid][0])
        if "last" in item:
            row = item["last"]
            _check(isinstance(row, list) and len(row) == 3 and isinstance(row[0], str) and all(map(_counter, row[1:])))
            if row[0]:
                ipaddress.ip_address(row[0])
        total = item.get("carry", 0)
        _check(_counter(total))
        if "daily" in item:
            _check(isinstance(item["daily"], list) and bool(item["daily"]))
            previous = ("", "")
            for row in item["daily"]:
                _check(isinstance(row, list) and len(row) == 5)
                mode, day, up, down, activity = row
                _check(mode in ("az", "vpn") and isinstance(day, str) and date.fromisoformat(day).isoformat() == day)
                _check((mode, day) > previous and _counter(up) and _counter(down))
                _check(activity is None or _counter(activity))
                previous = mode, day
                total += up + down
            _check(_counter(total))


def _read(db: sqlite3.Connection, owners: Owners) -> History:
    result: History = {}
    offsets = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='quota_offsets'").fetchone()
    for uid, (name, ref) in owners.items():
        item: dict[str, Any] = {}
        client = db.execute("SELECT name FROM vless_clients WHERE identity=?", (uid,)).fetchone()
        if client:
            _check(client[0] == name)
        days = db.execute("""SELECT mode,day,up,down,activity FROM vless_daily
                             WHERE identity=? ORDER BY mode,day""", (uid,)).fetchall()
        if days:
            item["daily"] = [list(row) for row in days]
        last = db.execute("SELECT ip,seen,checked FROM vless_last WHERE identity=?", (uid,)).fetchone()
        if last:
            item["last"] = list(last)
        if offsets:
            carry = db.execute("SELECT carry FROM quota_offsets WHERE ref=?", (ref,)).fetchone()
            if carry:
                item["carry"] = carry[0]
        if client or item:
            # active and seen belong to the *local* checkpoint. Applying the
            # VLESS roster refreshes both, including for a zero-byte account.
            item["client"] = name
            result[uid] = item
    _validate(owners, result)
    return result


def export(root: Path, users: Users) -> History:
    if not users:
        return {}
    with hub.stats_reader(_path(root)) as db:
        return _read(db, _owners(users))


def replace(root: Path, users: Users, expected: History, desired: History) -> None:
    """Compare and replace only rows owned by these credential pairs."""
    owners = _owners(users)
    _validate(owners, expected)
    _validate(owners, desired)
    if not owners:
        return
    with _writer(root) as db:
        current = _read(db, owners)
        if current == desired and desired:
            return
        # A local checkpoint may have registered the incoming names with no
        # traffic yet. Never ignore even one byte of unplanned usage.
        empty = not expected and all(row.keys() == {"client"} for row in current.values())
        if current != expected and current != desired and not empty:
            raise ValueError("Трафик карточки изменился после проверки")
        for uid, (name, ref) in owners.items():
            if uid not in desired:
                # ingest_vless can use the previous owner for a lingering email
                # after withdrawal. Drop that local fallback with its history.
                db.execute("DELETE FROM vless_cursor WHERE identity=?", (uid,))
                db.execute("DELETE FROM vless_clients WHERE identity=?", (uid,))
            else:
                # Do not report the imported key active before a live sample.
                db.execute("INSERT OR IGNORE INTO vless_clients VALUES(?,?,0,0)", (uid, name))
            db.execute("DELETE FROM vless_daily WHERE identity=?", (uid,))
            db.execute("DELETE FROM vless_last WHERE identity=?", (uid,))
            if "carry" in current.get(uid, {}):
                db.execute("DELETE FROM quota_offsets WHERE ref=?", (ref,))
            item = desired.get(uid, {})
            db.executemany("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)",
                           ((uid, *day) for day in item.get("daily", ())))
            if "last" in item:
                db.execute("INSERT INTO vless_last VALUES(?,?,?,?)", (uid, *item["last"]))
            if "carry" in item:
                az_quota.add_offsets(db, [(ref, item["carry"])])


def _check_owner(db: sqlite3.Connection, email: str, uid: str) -> None:
    row = db.execute("SELECT identity FROM vless_cursor WHERE email=?", (email,)).fetchone()
    if row and row[0] != uid:
        raise ValueError("Счётчик Xray принадлежит другому профилю")


def check_cursors(root: Path, users: Users) -> None:
    """A deleted namesake may still own the destination's counter."""
    with hub.stats_reader(_path(root)) as db:
        for uid, (name, _) in _owners(users).items():
            for mode in ("az", "vpn"):
                _check_owner(db, name + "@" + mode, uid)


def rebase(root: Path, users: Users, sample: tuple[str, Mapping[str, int]]) -> None:
    """Seed each incoming email from *this* Xray before admitting its user.

    The same Xray process may still report totals from a previous visit. Only
    run while the profiles are absent, never when replaying a completed move.
    """
    invocation, counters = sample
    _check(bool(re.fullmatch("[0-9a-f]{32}", invocation)) and int(invocation, 16) != 0)
    with _writer(root) as db:
        for uid, (name, _) in _owners(users).items():
            for mode in ("az", "vpn"):
                email = name + "@" + mode
                values = [counters.get(f"user>>>{email}>>>traffic>>>{d}", 0) for d in ("uplink", "downlink")]
                _check(all(map(_counter, values)))
                _check_owner(db, email, uid)
                db.execute("INSERT OR REPLACE INTO vless_cursor VALUES(?,?,?,?,?)",
                           (email, invocation, uid, *values))
