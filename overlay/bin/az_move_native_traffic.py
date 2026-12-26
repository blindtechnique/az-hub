"""Scoped native traffic transfer for quiescent peers and certificates.

WG counters start at zero on admission. OpenVPN disconnects can be delivered
again, so the certificate's session watermarks travel with its history.
"""
from datetime import date, datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

import awg_stats as stats
import az_clients as hub
import az_move_traffic as traffic
import az_ovpn_events as events
import az_quota

Record = dict[str, Any]
History = dict[str, Record]
LIVE = Path("/")


def _require(ok: object) -> None:
    if not ok:
        raise ValueError("Проверьте привязки и историю трафика WG/AWG и OpenVPN")


def _session_owner(session: str, keys: dict[str, str]) -> str | None:
    if session.startswith("quota:"):
        _require(re.fullmatch(r"quota:[0-9a-f]{64}:[0-9a-f]{64}", session))
        return session.split(":")[1]
    row = json.loads(session)
    _require(isinstance(row, list) and len(row) == 3 and all(isinstance(v, str) for v in row))
    return keys.get(row[0])


def _counters(row: list[Any], size: int) -> bool:
    return len(row) == size and all(map(traffic._counter, row))


def _validate(payload: History) -> None:
    _require(isinstance(payload, dict))
    seen: set[str] = set()
    for ref, item in payload.items():
        _require(re.fullmatch("[0-9a-f]{64}", ref) and isinstance(item, dict))
        _require(set(item) == {"name", "source", "public", "peers", "sessions", "carry"})
        name, source, public = item["name"], item["source"], item["public"]
        _require(hub.SAFE_NAME.fullmatch(name) and isinstance(item["peers"], dict))
        ovpn = source == "openvpn"
        if ovpn:
            _require(public == "")
        else:
            _require(re.fullmatch(r"(wg|awg2|awg3|awg31)/(antizapret|vpn)", source))
            _require(public and not public.startswith("ovpn:") and hub.fingerprint(source, public) == ref)
            _require(set(item["peers"]) <= {public} and public not in seen)
            seen.add(public)
        total = item["carry"] if item["carry"] is not None else 0
        _require(traffic._counter(total))
        for pk, data in item["peers"].items():
            if ovpn:
                _require(pk not in seen and pk in {f"ovpn:{t}:{name}" for t in events.TUNNELS})
                seen.add(pk)
            _require(set(data) == {"profile", "totals", "daily", "samples", "connections", "started"})
            _require(type(data["started"]) is bool and (ovpn or not data["started"]))
            profile = data["profile"]
            if profile is not None:
                _require(profile[0] == name and isinstance(profile[1], str) and _counters(profile[3:], 2))
                origin = source.split("/")[0]
                _require(profile[2] == ("vanilla" if origin == "wg" else origin))
                _require(not ovpn or pk == f"ovpn:{profile[1]}:{name}")
            counters = data["totals"]
            if counters is not None:
                _require(_counters(counters[:-1], 5) and (counters[-1] is None or isinstance(counters[-1], str)))
                _require(ovpn or counters[2:4] == [0, 0])
                total += counters[0] + counters[1]
            for day, rx, tx in data["daily"]:
                _require(date.fromisoformat(day).isoformat() == day and _counters([rx, tx], 2))
            for sample in data["samples"]:
                _require(_counters(sample, 4))
            for ts, ip, rx, tx in data["connections"]:
                _require(isinstance(ip, str) and _counters([ts, rx, tx], 3))
        _require(traffic._counter(total) and isinstance(item["sessions"], list))
        owners = dict.fromkeys(item["peers"], ref)
        for session, rx, tx, cid, ts in item["sessions"]:
            _require(ovpn and _session_owner(session, owners) == ref)
            _require(_counters([ts, rx, tx], 3) and isinstance(cid, str) and re.fullmatch("[0-9]{0,20}", cid))


def _peer(db: sqlite3.Connection, pk: str, ovpn: bool) -> Record:
    def one(sql: str) -> list[Any] | None:
        row = db.execute(sql, (pk,)).fetchone()
        return list(row) if row else None

    def many(sql: str) -> list[list[Any]]:
        return [list(row) for row in db.execute(sql, (pk,))]

    total = one("SELECT rx_life,tx_life,last_rx,last_tx,last_handshake,endpoint FROM totals WHERE pubkey=?")
    if total and not ovpn:
        total[2:4] = [0, 0]
    return dict(
        profile=one("SELECT name,iface,origin,first_seen,last_seen FROM peers WHERE pubkey=?"),
        totals=total,
        daily=many("SELECT day,rx,tx FROM daily WHERE pubkey=? ORDER BY day"),
        samples=many("SELECT ts,rx,tx,handshake FROM samples WHERE pubkey=? ORDER BY ts,rowid"),
        connections=many("SELECT ts,ip,rx_start,tx_start FROM connections WHERE pubkey=? ORDER BY ts,rowid"),
        started=bool(one("SELECT 1 FROM ovpn_started WHERE pubkey=?")),
    )


def _read(db: sqlite3.Connection, scope: History) -> History:
    result: History = {}
    owners: dict[str, str] = {}
    candidates: set[str] = set()
    offsets = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='quota_offsets'").fetchone()
    for ref, entry in scope.items():
        name, source, pk = entry["name"], entry["source"], entry["public"]
        item: Record = dict(name=name, source=source, public=pk, peers={}, sessions=[], carry=None)
        result[ref] = item
        if offsets:
            row = db.execute("SELECT carry FROM quota_offsets WHERE ref=?", (ref,)).fetchone()
            if row:
                item["carry"] = row[0]
        if source == "openvpn":
            # The PKI adapter requires a unique CN across the whole index.
            # Never adopt an unowned legacy row or reuse a former certificate's key.
            owned = {key for key, in db.execute("SELECT pubkey FROM ovpn_owner WHERE ref=?", (ref,))}
            keys = {f"ovpn:{t}:{name}" for t in events.TUNNELS}
            _require(owned <= keys and candidates.isdisjoint(keys))
            candidates.update(keys)
            for key in keys:
                data = _peer(db, key, True)
                if key in owned:
                    owners[key] = ref
                    item["peers"][key] = data
                else:
                    _require(not any(data.values()) and not db.execute(
                        "SELECT 1 FROM ovpn_owner WHERE pubkey=?", (key,)).fetchone())
        else:
            data = _peer(db, pk, False)
            if any(data.values()):
                item["peers"][pk] = data
    if candidates:
        for row in db.execute("SELECT session,rx,tx,cid,seen FROM ovpn_sessions ORDER BY session"):
            owner = _session_owner(row[0], owners)
            if owner is not None and owner in result:
                result[owner]["sessions"].append(list(row))
            elif owner is None:
                _require(json.loads(row[0])[0] not in candidates)
    _validate(result)
    return result


def _empty(payload: History) -> bool:
    return all(not p["peers"] and not p["sessions"] and p["carry"] is None for p in payload.values())


def export(root: Path, rows: list[Record]) -> History:
    if not rows:
        return {}
    inventory = hub.inspect(root, with_peer_keys=True)
    keys = inventory["peer_keys"]
    scope = {}
    for row in rows:
        ref, source = row["ref"], row["source"]
        _require(ref not in scope and source != "vless")
        public = "" if source == "openvpn" else keys[ref]
        _require(not public or list(keys.values()).count(public) == 1)
        scope[ref] = dict(source=source, name=row["name"], public=public)
    with hub.stats_reader(traffic._path(root)) as db:
        return _read(db, scope)


def absent(root: Path, payload: History) -> bool:
    _validate(payload)
    if not payload:
        return True
    with hub.stats_reader(traffic._path(root)) as db:
        return _empty(_read(db, payload))


def check(root: Path, payload: History, *, retry: bool = False) -> None:
    _validate(payload)
    if not payload:
        return
    with hub.stats_reader(traffic._path(root)) as db:
        current = _read(db, payload)
    if not _empty(current) and not (retry and current == payload):
        raise ValueError("Конфликт истории трафика WG/AWG или OpenVPN")


def _insert(db: sqlite3.Connection, ref: str, item: Record) -> None:
    if item["carry"] is not None:
        az_quota.add_offsets(db, [(ref, item["carry"])])
    db.executemany("INSERT INTO ovpn_sessions VALUES(?,?,?,?,?)", item["sessions"])
    for pk, data in item["peers"].items():
        if item["source"] == "openvpn":
            db.execute("INSERT INTO ovpn_owner VALUES(?,?)", (pk, ref))
        if data["started"]:
            db.execute("INSERT INTO ovpn_started VALUES(?)", (pk,))
        if data["profile"]:
            db.execute("INSERT INTO peers(pubkey,name,iface,origin,first_seen,last_seen) VALUES(?,?,?,?,?,?)",
                       (pk, *data["profile"]))
        if data["totals"]:
            db.execute("INSERT INTO totals VALUES(?,?,?,?,?,?,?)", (pk, *data["totals"]))
        db.executemany("INSERT INTO daily VALUES(?,?,?,?)", ((pk, *r) for r in data["daily"]))
        db.executemany("INSERT INTO samples(pubkey,ts,rx,tx,handshake) VALUES(?,?,?,?,?)",
                       ((pk, *r) for r in data["samples"]))
        db.executemany("INSERT INTO connections VALUES(?,?,?,?,?)", ((pk, *r) for r in data["connections"]))


def _remove(db: sqlite3.Connection, ref: str, item: Record) -> None:
    if item["carry"] is not None:
        db.execute("DELETE FROM quota_offsets WHERE ref=?", (ref,))
    db.executemany("DELETE FROM ovpn_sessions WHERE session=?", ((r[0],) for r in item["sessions"]))
    for pk in item["peers"]:
        for table in ("peers", "totals", "daily", "samples", "connections", "ovpn_started", "ovpn_owner"):
            db.execute(f"DELETE FROM {table} WHERE pubkey=?", (pk,))


def replace(root: Path, expected: History, desired: History) -> None:
    """Compare and transfer one complete card in a single SQLite transaction."""
    _require(not (expected and desired))
    scope = expected or desired
    _validate(scope)
    if not scope:
        return
    with traffic._writer(root) as db:
        current = _read(db, scope)
        if current == desired or (not desired and _empty(current)):
            return
        if current != expected and (expected or not _empty(current)):
            raise ValueError("Трафик WG/AWG или OpenVPN изменился после проверки")
        for ref, item in expected.items():
            _remove(db, ref, item)
        for ref, item in desired.items():
            _insert(db, ref, item)
        if desired:
            _require(_read(db, scope) == desired)


def _settle(db: sqlite3.Connection, peer: Record, row: Record, iface: str) -> None:
    """Same reset rule as awg_stats.poll, without sampling unrelated peers."""
    pk, rx, tx = peer["pubkey"], peer["rx"], peer["tx"]
    _require(_counters([rx, tx, peer["handshake"]], 3))
    prior = db.execute("SELECT last_rx,last_tx FROM totals WHERE pubkey=?", (pk,)).fetchone() or (0, 0)
    if prior == (rx, tx):
        return
    up = rx - prior[0] if rx >= prior[0] else rx
    down = tx - prior[1] if tx >= prior[1] else tx
    now = datetime.now(timezone.utc)
    ts = int(now.timestamp())
    origin = row["source"].split("/")[0]
    db.execute("""INSERT INTO peers(pubkey,name,iface,origin,first_seen,last_seen) VALUES(?,?,?,?,?,?)
                  ON CONFLICT(pubkey) DO UPDATE SET last_seen=excluded.last_seen""",
               (pk, row["name"], iface, "vanilla" if origin == "wg" else origin, ts, ts))
    db.execute("""INSERT INTO totals(pubkey,rx_life,tx_life,last_rx,last_tx,last_handshake,endpoint)
                  VALUES(?,?,?,?,?,?,?) ON CONFLICT(pubkey) DO UPDATE SET
                  rx_life=rx_life+excluded.rx_life,tx_life=tx_life+excluded.tx_life,
                  last_rx=excluded.last_rx,last_tx=excluded.last_tx,
                  last_handshake=excluded.last_handshake,endpoint=excluded.endpoint""",
               (pk, up, down, rx, tx, peer["handshake"], peer["endpoint"]))
    if up or down:
        db.execute("""INSERT INTO daily VALUES(?,?,?,?) ON CONFLICT(pubkey,day)
                      DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx""",
                   (pk, now.date().isoformat(), up, down))
    db.execute("INSERT INTO samples(ts,pubkey,rx,tx,handshake) VALUES(?,?,?,?,?)",
               (ts, pk, rx, tx, peer["handshake"]))
    ip = peer["endpoint"].rsplit(":", 1)[0].strip("[]")
    if ip and ip != "(none)":
        last = db.execute("SELECT ip FROM connections WHERE pubkey=? ORDER BY ts DESC,rowid DESC LIMIT 1",
                          (pk,)).fetchone()
        if last != (ip,):
            db.execute("INSERT INTO connections VALUES(?,?,?,?,?)", (pk, ts, ip, rx, tx))


def checkpoint(root: Path, rows: list[Record]) -> None:
    """Require a drained OpenVPN spool and checkpoint outstanding WG bytes once."""
    if root != LIVE or not rows:
        return
    names = {r["name"] for r in rows if r["source"] == "openvpn"}
    if names:
        missing: list[str] = []
        sessions = stats.parse_openvpn_status(missing, readable=[])
        if (missing or any(s["cn"] in names for s in sessions)
                or any(event.get("common_name") in names for _, event in events.pending(audit=True))):
            raise ValueError("Отключите OpenVPN и дождитесь обработки итоговых счётчиков")
    interfaces: dict[str, tuple[str, str]] = {}
    keys = hub.inspect(root, interfaces=interfaces, with_peer_keys=True)["peer_keys"]
    readings = {}
    for row in rows:
        source = row["source"]
        if source == "openvpn":
            continue
        iface, _ = interfaces[source]
        if source not in readings:
            dump = stats.dump_iface(iface, "wg" if source.startswith("wg/") else "awg")
            if not dump and (root / "sys/class/net" / iface).exists():
                raise ValueError("Не удалось сверить текущие счётчики WG/AWG")
            readings[source] = {p["pubkey"]: p for p in stats.parse_dump(dump)}
    with traffic._writer(root) as db:
        for row in rows:
            source = row["source"]
            if source != "openvpn":
                peer = readings[source].get(keys[row["ref"]])
                if peer:
                    _settle(db, peer, row, interfaces[source][0])
