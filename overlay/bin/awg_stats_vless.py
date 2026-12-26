"""Xray counters, activity and address observations for the shared stats DB.

The facade handles locks, opening the live or staging database, and invoking
the local VLESS CLI. This module never opens a database or runs commands.
"""

import ipaddress
import re
import sqlite3
from collections import namedtuple
from datetime import datetime, timezone


def validate_snapshot(snapshot: dict) -> None:
    generation = snapshot["invocation"]
    users, traffic = snapshot["users"], snapshot["traffic"]
    if not re.fullmatch(r"[0-9a-f]{32}", generation) or not int(generation, 16):
        raise ValueError("invalid invocation")
    if not isinstance(users, dict) or not isinstance(traffic, dict):
        raise ValueError("invalid snapshot")


def record_snapshot(c: sqlite3.Connection, snapshot: dict, now: int) -> None:
    """One atomic checkpoint. Xray counters belong to an invocation and email,
    historical traffic belongs to the credential pair. Never modify AWG rows."""
    generation = snapshot["invocation"]
    users, traffic = snapshot["users"], snapshot["traffic"]
    day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
    c.execute("UPDATE vless_clients SET active=0 WHERE active=1")
    owners = {}
    for name, user in users.items():
        uid = user["identity"]
        if (not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name)
                or not re.fullmatch(r"[0-9a-f]{64}", uid) or type(user["active"]) is not bool):
            raise ValueError("invalid client")
        c.execute("""INSERT INTO vless_clients VALUES(?,?,?,?)
                     ON CONFLICT(identity) DO UPDATE SET name=excluded.name,
                     active=excluded.active,seen=excluded.seen""", (uid, name, user["active"], now))
        for mode in ("az", "vpn"):
            owners[name + "@" + mode] = uid
    previous = {email: (uid, up, down) for email, uid, up, down in c.execute(
        "SELECT email,identity,up,down FROM vless_cursor WHERE invocation=?", (generation,))}
    c.execute("DELETE FROM vless_cursor")
    for email, values in traffic.items():
        old_uid, old_up, old_down = previous.get(email, ("", 0, 0))
        uid = owners.get(email, old_uid)
        if not uid:  # unknown or unrelated Xray account
            continue
        up, down = values.get("uplink", 0), values.get("downlink", 0)
        if any(type(n) is not int or n < 0 for n in (up, down)):
            raise ValueError("invalid counter")
        c.execute("INSERT INTO vless_cursor VALUES(?,?,?,?,?)", (email, generation, uid, up, down))
        du = up - old_up if up >= old_up else up
        dd = down - old_down if down >= old_down else down
        if du or dd:
            c.execute("""INSERT INTO vless_daily VALUES(?,?,?,?,?,?)
                         ON CONFLICT(identity,mode,day) DO UPDATE SET
                         up=up+excluded.up,down=down+excluded.down,activity=excluded.activity""",
                      (uid, email.rsplit("@", 1)[1], day, du, dd, now))


def store_addresses(c: sqlite3.Connection, observations: dict, now: int) -> None:
    for uid, raw in observations.items():
        if not re.fullmatch(r"[0-9a-f]{64}", uid):
            raise ValueError("invalid identity")
        ip = ipaddress.ip_address(raw) if raw else None
        if ip and (not ip.is_global or ip.is_multicast):
            ip = None
        c.execute("""INSERT INTO vless_last VALUES(?,?,?,?)
                     ON CONFLICT(identity) DO UPDATE SET checked=max(checked,excluded.checked),
                     ip=CASE WHEN excluded.seen >= seen THEN excluded.ip ELSE ip END,
                     seen=max(seen,excluded.seen)""", (uid, str(ip) if ip else "", now if ip else 0, now))


def last_address(c: sqlite3.Connection, observations: dict) -> dict | None:
    if len(observations) == 1:
        row = c.execute("SELECT ip,seen FROM vless_last WHERE identity=? AND seen>0",
                        (next(iter(observations)),)).fetchone()
        if row:
            return dict(ip=row[0], seen=row[1])
    return None


def recently_active(c: sqlite3.Connection, now: int) -> dict[str, str]:
    return dict(c.execute("""SELECT name,identity FROM vless_clients
        JOIN vless_daily USING(identity) LEFT JOIN vless_last USING(identity)
        WHERE active=1 AND activity>=? GROUP BY identity
        ORDER BY coalesce(checked,0),max(activity) DESC,identity LIMIT 8""", (now-600,)))


def active_count(c: sqlite3.Connection, now: int, online_window: int) -> int | None:
    if not c.execute("SELECT 1 FROM vless_clients WHERE active=1").fetchone():
        return None
    return c.execute("""SELECT count(DISTINCT identity) FROM vless_daily
        JOIN vless_clients USING(identity) WHERE active=1 AND activity BETWEEN ? AND ?""",
        (now - online_window, now)).fetchone()[0]


VlessRow = namedtuple("VlessRow", "name active seen up down today activity")


def vless_rows(c: sqlite3.Connection, today: str) -> list[VlessRow]:
    rows = c.execute("""SELECT name,active,seen,coalesce(sum(up),0),coalesce(sum(down),0),
                        coalesce(sum(CASE WHEN day=? THEN up+down END),0),max(activity)
                        FROM vless_clients LEFT JOIN vless_daily USING(identity)
                        GROUP BY identity ORDER BY active DESC,seen DESC""", (today,)).fetchall()
    return [VlessRow(*row) for row in rows]
