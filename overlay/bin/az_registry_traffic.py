"""Read-only statistics for cards, including clients with several protocols."""
from collections.abc import Iterable, Iterator
import contextlib
from pathlib import Path
import sqlite3

from az_identity import Record

from az_registry_cards import label
from az_registry_inventory import fingerprint, inspect
from az_registry_store import STORE, missing_refs


def missing_peer_labels(root: Path, card: Record, group: Record) -> list[str]:
    """Identify a historical peer by its original credential; names only narrow the search."""
    missing = missing_refs(group, {r["ref"] for r in card["profiles"]})
    names = card["names"]
    if not missing or not names:
        return []
    path = (Path(root) / STORE.parent / "stats.db").resolve()
    versions = {"wg": "", "awg2": "2.0", "awg3": "3.0/3.1", "awg31": "3.1"}
    labels = []
    try:
        with stats_reader(path) as db:
            for name in names:
                for pk, in db.execute("SELECT pubkey FROM peers WHERE name=?", (name,)):
                    for kind, version in versions.items():
                        for mode in ("antizapret", "vpn"):
                            source = f"{kind}/{mode}"
                            ref = fingerprint(source, pk)
                            if ref in missing:
                                labels.append(label(dict(source=source, version=version)))
                                missing.remove(ref)
    except (OSError, sqlite3.Error):
        return []  # Do not publish a label from a changing snapshot.
    return sorted(labels)


@contextlib.contextmanager
def stats_reader(path: Path) -> Iterator[sqlite3.Connection]:
    """Read live WAL first. A sealed mount cannot create SQLite sidecars on idle databases."""
    path = Path(path).resolve()
    uri = path.as_uri() + "?mode=ro"
    def idle_version() -> tuple[int, int, int, int, int]:
        stamp = path.stat()
        if any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-journal", "-shm")):
            raise sqlite3.OperationalError("Active SQLite sidecars")
        return stamp.st_dev, stamp.st_ino, stamp.st_size, stamp.st_mtime_ns, stamp.st_ctime_ns

    with contextlib.ExitStack() as stack:
        def connect(url: str) -> sqlite3.Connection:
            return stack.enter_context(contextlib.closing(sqlite3.connect(url, uri=True, timeout=.5)))
        live = connect(uri)
        try:
            live.execute("BEGIN")
            live.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        except sqlite3.OperationalError as exc:
            code = getattr(exc, "sqlite_errorcode", 0) & 255
            if code not in (sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_READONLY):
                raise
            live.close()
            # Never ignore a WAL, even if it appeared during the read.
            version = idle_version()
            yield connect(uri + "&immutable=1")
            if idle_version() != version:
                raise sqlite3.OperationalError("Statistics changed during snapshot")
        else:
            yield live


def mark_online(root: Path, cards: Iterable[Record], peer_keys: dict[str, str]) -> None:
    """Use a single read-only snapshot for the list. Never probe Xray per card."""
    import time
    path = Path(root) / STORE.parent / "stats.db"
    if not path.is_file():
        return
    now = int(time.time())
    wg: set[str] = set()
    ovpn: set[str] = set()
    vless: set[str] = set()
    try:
        with stats_reader(path) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "totals" in tables:
                wg = {r[0] for r in db.execute(
                    "SELECT pubkey FROM totals WHERE last_handshake BETWEEN ? AND ?", (now-179, now))}
                if "ovpn_owner" in tables:
                    ovpn = {r[0] for r in db.execute(
                        "SELECT ref FROM ovpn_owner JOIN totals USING(pubkey) WHERE last_handshake BETWEEN ? AND ?",
                        (now-89, now))}
            if "vless_last" in tables:
                # A negative observation advances checked but retains the previous IP and seen.
                vless = {r[0] for r in db.execute(
                    "SELECT identity FROM vless_last WHERE checked=seen AND checked BETWEEN ? AND ?", (now-89, now))}
                # The address poll rotates through eight identities per minute.
                # A newer byte delta also covers a short session between polls.
                if "vless_daily" in tables:
                    days = tuple(time.strftime("%Y-%m-%d", time.gmtime(t)) for t in (now-19, now))
                    vless.update(r[0] for r in db.execute("""
                        SELECT identity FROM vless_daily LEFT JOIN vless_last USING(identity)
                        WHERE day IN (?,?) AND activity BETWEEN ? AND ? AND activity > coalesce(checked,0)
                        """, (*days, now-19, now)))
    except (OSError, sqlite3.Error):
        return
    for card in cards:
        card["online"] = any(
            peer_keys.get(p["ref"]) in wg
            or (p.get("certificate_record") == "V" and p["ref"] in ovpn)
            or (p["source"] == "vless" and p.get("traffic_id") in vless)
            for p in card["profiles"])


def traffic(root: Path, card: Record, peer_keys: dict[str, str] | None = None) -> dict[str, Record]:
    """Match counters by credential, even after reissuing the same technical name."""
    import time
    path = Path(root) / STORE.parent / "stats.db"
    result: dict[str, Record] = {}
    if not path.is_file():
        return result
    try:
        with stats_reader(path) as db:
            today = time.strftime("%Y-%m-%d", time.gmtime())
            tables = {name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

            import sys
            here = str(Path(__file__).resolve().parent)
            if here not in sys.path:
                sys.path.insert(0, here)

            def address(ip: str, seen: int) -> Record:
                location = ""
                if (Path(here)/"az_geo.py").is_file():
                    import az_geo
                    geo = az_geo.lookup(ip, db, cached_only=True, config=Path(root)/"etc/az-hub")
                    location = " · ".join(filter(None, (geo["isp"], geo["city"])))
                return dict(ip=ip, seen=seen, location=location)

            profiles = {row["ref"]: row for row in card["profiles"]}
            for ref, row in profiles.items():
                if row["source"] != "vless":
                    continue
                uid = row["traffic_id"]
                info: Record = {}
                if "vless_daily" in tables:
                    up, down, du, dd = db.execute("""
                        SELECT sum(up),sum(down),sum(CASE WHEN day=? THEN up ELSE 0 END),
                               sum(CASE WHEN day=? THEN down ELSE 0 END)
                        FROM vless_daily WHERE identity=?""", (today, today, uid)).fetchone()
                    if up is not None:
                        info.update(total=up+down, up=up, down=down, today_up=du, today_down=dd)
                if "vless_last" in tables:
                    last = db.execute("SELECT ip,seen FROM vless_last WHERE identity=? AND seen>0", (uid,)).fetchone()
                    if last and last[0]:
                        info["recent"] = [address(*last)]
                if info:
                    result[ref] = info
            if {"ovpn_owner","totals","daily"} <= tables:
                for ref,row in profiles.items():
                    if row["source"]!="openvpn":
                        continue
                    up,down,du,dd = db.execute("""
                        SELECT sum(t.rx_life),sum(t.tx_life),sum(d.rx),sum(d.tx)
                        FROM ovpn_owner o JOIN totals t ON t.pubkey=o.pubkey
                        LEFT JOIN daily d ON d.pubkey=t.pubkey AND d.day=? WHERE o.ref=?""",(today,ref)).fetchone()
                    if up is None:
                        continue
                    recent = []
                    if "connections" in tables:
                        for ip,ts in db.execute("""SELECT ip,max(ts) FROM connections JOIN ovpn_owner USING(pubkey)
                                WHERE ref=? AND ip<>'' GROUP BY ip ORDER BY max(ts) DESC LIMIT 5""",(ref,)):
                            recent.append(address(ip,ts))
                    result[ref] = dict(total=up+down,up=up,down=down,today_up=du or 0,today_down=dd or 0,recent=recent)
            if "totals" not in tables:
                return result
            keys: dict[str, str] = peer_keys if peer_keys is not None else inspect(root, with_peer_keys=True)["peer_keys"]
            for ref in profiles.keys() & keys.keys():
                pk = keys[ref]
                counters = db.execute("SELECT rx_life,tx_life,last_handshake,endpoint FROM totals WHERE pubkey=?",
                                      (pk,)).fetchone()
                if counters is None:
                    continue
                rx, tx, hs, endpoint = counters
                # Show the client's perspective. Server RX is the client's upload.
                up, down = rx or 0, tx or 0
                info = dict(total=up+down, up=up, down=down, handshake=hs or 0,
                            online=bool(hs and 0 <= time.time()-hs < 180))
                if "daily" in tables:
                    du, dd = db.execute("SELECT rx,tx FROM daily WHERE pubkey=? AND day=?",
                                        (pk, today)).fetchone() or (0, 0)
                    info.update(today_up=du or 0, today_down=dd or 0)
                ip = (endpoint or "").rsplit(":", 1)[0].strip("[]")
                recent = [address(ip, hs or 0)] if ip and ip != "(none)" else []
                if "connections" in tables:
                    for old, ts in db.execute("SELECT ip,ts FROM connections WHERE pubkey=? "
                                              "ORDER BY ts DESC,rowid DESC LIMIT 12", (pk,)):
                        if old and all(a["ip"] != old for a in recent):
                            recent.append(address(old, ts))
                        if len(recent) >= 5:
                            break
                info.update(recent=recent, ip=recent[0]["ip"] if recent else "",
                            location=recent[0]["location"] if recent else "")
                result[ref] = info
    except (OSError, sqlite3.Error):
        return {}
    return result
