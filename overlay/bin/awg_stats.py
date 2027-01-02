#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
awg_stats.py — сбор и хранение статистики AmneziaWG в SQLite (низкая нагрузка).

Собирает `awg show <iface> dump` по интерфейсам antizapret/vpn, сопоставляет
peer-pubkey с именем клиента (по комментарию '# name' в серверном конфиге) и
ведёт точный учёт трафика с обработкой СБРОСА счётчиков (рестарт интерфейса
обнуляет rx/tx — считаем это новым базовым уровнем, а не отрицательным дельтой).

Схема:
  peers   (pubkey PK, name, iface, first_seen, last_seen)
  totals  (pubkey PK, rx_life, tx_life, last_rx, last_tx, last_handshake, endpoint)
  daily   (pubkey, day, rx, tx, PRIMARY KEY(pubkey, day))
  samples (ts, pubkey, rx, tx, handshake)   — сырьё для графиков, авто-прунинг

Использование:
  awg_stats.py init
  awg_stats.py poll            # один опрос (запускать по таймеру/из бота)
  awg_stats.py ingest-ovpn     # итог одной сессии из доверенного локального JSON на stdin
  awg_stats.py overview        # сводка по всем клиентам
  awg_stats.py client <name>   # детально по клиенту
  awg_stats.py client <name> vless  # оба режима одного клиента VLESS
  awg_stats.py prune [days]    # удалить сырые сэмплы старше N дней (default 14)

Онлайн = последний handshake < 180 секунд назад.
"""

import json
import os
import sqlite3
import subprocess
import sys
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone

# The collector also runs with python -I and under importlib by file path.
# Keep the CLI and the worker-facing API here. Only this module owns paths,
# environment settings, transactions, locks and the order of collection.
_STATS_DIR = os.path.dirname(os.path.realpath(__file__))
if _STATS_DIR not in sys.path:
    sys.path.insert(0, _STATS_DIR)

import awg_stats_ovpn as _ovpn
import awg_stats_views as _views
import awg_stats_vless as _vless
import awg_stats_wg as _wg
from awg_stats_ovpn import (
    adopt_ovpn_owners, apply_ovpn_final, ovpn_status, ovpn_checkpoints as ovpn_checkpoints,
    ovpn_cursor as ovpn_cursor, ovpn_remote as ovpn_remote, ovpn_rows as ovpn_rows,
)
from awg_stats_views import (
    LAYER_TITLE as LAYER_TITLE, ago as ago, dt as dt, human as human,
    telegram_layer as telegram_layer, vless_card as vless_card,
)
from awg_stats_vless import VlessRow as VlessRow, vless_rows as vless_rows
from awg_stats_wg import dump_iface, parse_dump

LEGACY_DB = "/opt/antizapret-awg/stats.db"
OVPN_EVENTS_DB = "/var/lib/az-hub/state/stats.db" if os.path.isfile("/opt/antizapret-awg/.state-v1") else LEGACY_DB
# Older stats units include the previous default as an explicit environment
# variable. Keep user-supplied databases separate from the live OpenVPN spool.
DB_PATH = os.environ.get("AWG_STATS_DB", LEGACY_DB)
if DB_PATH == LEGACY_DB:
    DB_PATH = OVPN_EVENTS_DB
AWG_DIR = os.environ.get("AWG_DIR", "/etc/amnezia/amneziawg")
VLESS = "/usr/local/bin/az-vless"

# ── замок на состояние слоя ──────────────────────────────────────────────────
# Тот же файл, что берут awg-backup.sh и awg-client.sh: flock(1) и fcntl.flock
# — это один и тот же flock(2), они видят друг друга. Нужен, потому что
# восстановление кладёт stats.db поверх живой базы и сносит её журналы -wal
# и -shm; поллер, пишущий в этот момент, получил бы порванную базу.
AWG_LOCK = os.environ.get("AWG_LOCK", "/run/antizapret-awg.lock")


def state_lock():
    """Взять замок неблокирующе. Возвращает открытый файл или None.

    Держать его надо ровно до конца записи, поэтому файл возвращается наружу:
    закроется — отпустится. Обычный тик пропускает занятый замок.
    Для квоты коротким ожиданием управляет snapshot_lock.
    """
    try:
        import fcntl
    except ImportError:          # не Linux — защищать нечего
        return None
    try:
        fh = open(AWG_LOCK, "w")
    except OSError as e:
        print("[awg-stats] не открыть %s: %s" % (AWG_LOCK, e),
              file=sys.stderr)
        return None
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fh.close()
        raise BusyError() from None
    except OSError:
        fh.close()
        raise
    return fh


class BusyError(Exception):
    """Состояние слоя занято другой операцией — тик пропускается."""


@contextmanager
def poll_window(*, transfer=False):
    """Keep automatic peer samples outside a paired snapshot, not out of the preview wait.

    Always take this before the native lock. Final OpenVPN events and Xray
    checkpoints still use the native lock directly, even during a transfer.
    """
    import fcntl
    fd = os.open(os.fspath(AWG_LOCK) + ".poll", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as gate:
        mode = fcntl.LOCK_EX if transfer else fcntl.LOCK_SH
        deadline = None
        while True:
            try:
                fcntl.flock(gate, mode | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if deadline is None:
                    deadline = time.monotonic() + 3
                if time.monotonic() >= deadline:
                    raise BusyError("Сбор статистики занят. Повторите позже.") from None
                time.sleep(0.05)
        yield


def snapshot_lock(wait):
    """Wait only for the writer, never repeat a sample or a quota change."""
    deadline = time.monotonic() + wait
    while True:
        try:
            fh = state_lock()
        except BusyError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(0.05, remaining))
        else:
            if fh is None:
                raise OSError("Не удалось открыть блокировку статистики")
            return fh


def _have(binary: str) -> bool:
    from shutil import which
    return which(binary) is not None


def _ifaces():
    return _wg.interfaces(AWG_DIR, _have)


IFACES = _ifaces()
ONLINE_WINDOW = 180          # сек: свежий handshake = онлайн
SAMPLE_RETENTION_DAYS = 14
MAX_GEO = 4096
MAX_LAST = 4096
MAX_SAMPLES = 250000
MAX_CONNECTIONS = 50000
ADDRESS_DAYS = 90
DEFAULT_DB_MIB = 128

SCHEMA = """
CREATE TABLE IF NOT EXISTS ovpn_owner (pubkey TEXT PRIMARY KEY, ref TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ovpn_ref ON ovpn_owner(ref);
CREATE TABLE IF NOT EXISTS ovpn_started (pubkey TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS ovpn_sessions (session TEXT PRIMARY KEY, rx INTEGER, tx INTEGER, cid TEXT, seen INTEGER);
CREATE TABLE IF NOT EXISTS peers (
    pubkey TEXT PRIMARY KEY, name TEXT, iface TEXT,
    origin TEXT DEFAULT 'awg2',
    first_seen INTEGER, last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS totals (
    pubkey TEXT PRIMARY KEY, rx_life INTEGER DEFAULT 0, tx_life INTEGER DEFAULT 0,
    last_rx INTEGER DEFAULT 0, last_tx INTEGER DEFAULT 0,
    last_handshake INTEGER DEFAULT 0, endpoint TEXT
);
CREATE TABLE IF NOT EXISTS daily (
    pubkey TEXT, day TEXT, rx INTEGER DEFAULT 0, tx INTEGER DEFAULT 0,
    PRIMARY KEY (pubkey, day)
);
CREATE TABLE IF NOT EXISTS samples (
    ts INTEGER, pubkey TEXT, rx INTEGER, tx INTEGER, handshake INTEGER
);
CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);
CREATE TABLE IF NOT EXISTS connections (
    pubkey TEXT, ts INTEGER, ip TEXT, rx_start INTEGER, tx_start INTEGER
);
CREATE INDEX IF NOT EXISTS idx_conn_ts ON connections(ts);
CREATE INDEX IF NOT EXISTS idx_conn_pubkey ON connections(pubkey, ts);
CREATE TABLE IF NOT EXISTS geoip (
    ip TEXT PRIMARY KEY, city TEXT, country TEXT, isp TEXT, ts INTEGER
);
CREATE INDEX IF NOT EXISTS idx_geo_ts ON geoip(ts);
CREATE TABLE IF NOT EXISTS vless_last (
    identity TEXT PRIMARY KEY, ip TEXT NOT NULL, seen INTEGER NOT NULL, checked INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_last_checked ON vless_last(checked);
CREATE TABLE IF NOT EXISTS vless_clients (
    identity TEXT PRIMARY KEY, name TEXT NOT NULL, active INTEGER NOT NULL, seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS vless_cursor (
    email TEXT PRIMARY KEY, invocation TEXT NOT NULL, identity TEXT NOT NULL,
    up INTEGER NOT NULL, down INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS vless_daily (
    identity TEXT, mode TEXT, day TEXT, up INTEGER NOT NULL, down INTEGER NOT NULL, activity INTEGER,
    PRIMARY KEY(identity, mode, day)
);
"""


def db(*, readonly=False, path=None):
    if readonly:
        from az_clients import stats_reader
        return stats_reader(path or DB_PATH)
    conn = sqlite3.connect(path or DB_PATH, timeout=10)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db(*, path=None):
    os.makedirs(os.path.dirname(path or DB_PATH), exist_ok=True)
    with closing(db(path=path)) as c, c:
        c.executescript(SCHEMA)
        # миграция БД прошлых версий: добавить peers.origin, если её нет
        cols = [r[1] for r in c.execute("PRAGMA table_info(peers)").fetchall()]
        if "origin" not in cols:
            c.execute("ALTER TABLE peers ADD COLUMN origin TEXT DEFAULT 'awg2'")


def ingest_vless(snapshot, *, staging=None):
    """Apply one Xray checkpoint atomically, on the live or staging database."""
    _vless.validate_snapshot(snapshot)
    now = int(time.time())
    init_db(path=staging)
    with closing(db(path=staging)) as c, c:
        _vless.record_snapshot(c, snapshot, now)


def trim_addresses(c, now):
    cutoff = now - ADDRESS_DAYS * 86400
    c.execute("DELETE FROM geoip WHERE ts < ?", (cutoff,))
    c.execute("DELETE FROM geoip WHERE rowid IN (SELECT rowid FROM geoip ORDER BY ts DESC,rowid DESC LIMIT -1 OFFSET ?)", (MAX_GEO,))
    c.execute("DELETE FROM vless_last WHERE checked < ? OR (seen > 0 AND seen < ?)", (cutoff, cutoff))
    c.execute("DELETE FROM vless_last WHERE rowid IN (SELECT rowid FROM vless_last ORDER BY checked DESC,rowid DESC LIMIT -1 OFFSET ?)", (MAX_LAST,))


def remember(observations, now):
    with closing(db()) as c, c:
        _vless.store_addresses(c, observations, now)
        trim_addresses(c, now)
        return _vless.last_address(c, observations)


def poll_addresses():
    # Probe only recently active credentials, oldest check first. No network
    # lookup of locations and no SQLite transaction or AWG lock during Xray I/O.
    now = int(time.time())
    try:
        with closing(db()) as c:
            users = _vless.recently_active(c, now)
        if users:
            proc = subprocess.run(vless_args(["observe"]), input=json.dumps(users), text=True,
                                  capture_output=True, timeout=11, check=True)
            observations = json.loads(proc.stdout)
            remember({uid: observations[uid] for uid in users.values() if uid in observations}, now)
    except (OSError, ValueError, TypeError, sqlite3.Error, subprocess.SubprocessError):
        # Older VLESS installations have no observe command.
        pass


def vless_args(args, quota=False):
    if not os.environ.get("AZ_HUB_RESTRICTED_WORKER"):
        return [VLESS, *args]
    from az_job_limits import vless_command
    return vless_command(args, quota=quota)


def refresh_vless(*, quota=False):
    if not os.path.isfile(VLESS):
        return False
    try:
        env = dict(os.environ, AZ_QUOTA_SNAPSHOT="1") if quota else None
        return subprocess.run(vless_args(["stats", "--record"], quota), timeout=10, capture_output=True, env=env).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


WG_DIR = os.environ.get("WG_DIR", "/etc/wireguard")


def _conf_path(iface: str, origin: str) -> str:
    """Наши awg-конфиги лежат в AWG_DIR, ванильные wg — в /etc/wireguard."""
    base = WG_DIR if origin == "vanilla" else AWG_DIR
    return os.path.join(base, f"{iface}.conf")


def load_names() -> dict:
    return _wg.load_names(IFACES, _conf_path)


# ── опрос ────────────────────────────────────────────────────────────────────

def poll(dump_override: dict = None, *, fast=False, activity=None, staging=None):
    """Do not acknowledge live disconnects or prune history in a restore preview."""
    if staging is not None and not fast:
        raise ValueError("Для восстановления нужен быстрый снимок")
    init_db(path=staging)
    names = load_names()
    now = int(time.time())
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    new_ips = set()
    missing = []
    readable = []
    sessions = parse_openvpn_status(missing, readable=readable) if activity is not None else parse_openvpn_status(missing)
    if activity is not None and readable and not missing:
        activity["ovpn"] = len(sessions)
    recent = set()
    with closing(db(path=staging)) as c, c:
        for iface, binary, origin in IFACES:
            text = (dump_override[iface] if dump_override and iface in dump_override
                    else dump_iface(iface, binary))
            if (fast or staging is not None) and not text and os.path.exists(os.path.join("/sys/class/net", iface)):
                raise ValueError("Не удалось сверить текущие счётчики " + iface)
            if activity is not None and text:
                activity.setdefault("wg", 0)
            for p in parse_dump(text):
                pk = p["pubkey"]
                if activity is not None and 0 <= now - p["handshake"] < ONLINE_WINDOW:
                    recent.add(pk)
                    activity["wg"] = len(recent)
                _wg.record_peer(c, p, names, iface, origin, now, day, new_ips)
        if activity is not None:
            active = _vless.active_count(c, now, ONLINE_WINDOW)
            if active is not None:
                activity["vless"] = active
        _ovpn.record_sessions(c, ovpn_samples(c, sessions, now), now, day, new_ips)
    if staging is None and DB_PATH == OVPN_EVENTS_DB:
        collect_ovpn_finals()
    if fast:
        return missing
    for ip in new_ips:      # гео-резолв вне транзакции (свои соединения к БД)
        geoip(ip)
    prune(SAMPLE_RETENTION_DAYS, initialized=True)


OVPN_STATUS_DIR = os.environ.get("AWG_OVPN_STATUS_DIR", "/etc/openvpn/server/logs")
OVPN_READABLE_STATUS = True
OVPN_RUN = "/run/openvpn-server"
OVPN_PKI = "/etc/openvpn/easyrsa3/pki"


def parse_openvpn_status(missing=None, *, readable=None):
    return _ovpn.parse_openvpn_status(OVPN_STATUS_DIR, OVPN_RUN, ovpn_status, missing, readable=readable)


def ovpn_owners(*, require_inventory=False):
    return _ovpn.ovpn_owners(OVPN_PKI, require_inventory=require_inventory)


def ovpn_samples(c, entries, now, *, owners=None):
    live_poll = owners is None
    if live_poll:
        owners = ovpn_owners()
    yield from _ovpn.ovpn_samples(c, entries, now, owners=owners, live_poll=live_poll)


def ingest_ovpn_final(event):
    init_db()
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        owners = ovpn_owners()
        adopt_ovpn_owners(c, owners)
        result = apply_ovpn_final(c, event, owners)
        c.execute("DELETE FROM ovpn_sessions WHERE seen < ?", (int(time.time())-172800,))
        return result


def collect_ovpn_finals(*, checkpoint=False):
    """Called under the usual poll lock. Acknowledge only after SQLite commits."""
    if not os.path.isfile(os.path.join(_STATS_DIR, "az_ovpn_events.py")):
        return 0
    import az_ovpn_events
    if os.environ.get("AZ_HUB_RESTRICTED_WORKER") and DB_PATH == OVPN_EVENTS_DB:
        if not az_ovpn_events.STATE.is_dir():
            return 0
        import az_job_limits
        cmd = az_job_limits.ovpn_finals_command(checkpoint=checkpoint)
        return int(subprocess.check_output(cmd, timeout=9))
    batch = list(az_ovpn_events.pending())
    if not batch:
        return 0
    try:
        owners = ovpn_owners(require_inventory=True)
    except OSError:
        if checkpoint:
            raise
        print("AZ Hub: OpenVPN certificate inventory unavailable, retrying later", file=sys.stderr)
        return 0
    with closing(db()) as c, c:
        c.execute("BEGIN IMMEDIATE")
        adopt_ovpn_owners(c, owners)
        for path, event in batch:
            try:
                apply_ovpn_final(c, event, owners)
            except ValueError:
                print("AZ Hub: invalid, expired or unowned OpenVPN disconnect", file=sys.stderr)
    for path, _ in batch:
        path.unlink(missing_ok=True)
    return len(batch)


def geo_module():
    # The VLESS CLI invokes this script with python -I. Older standalone
    # collectors may have no geo helper at all.
    if not os.path.isfile(os.path.join(_STATS_DIR, "az_geo.py")):
        return None
    import az_geo
    return az_geo


def geoip(ip: str, timeout=4) -> dict:
    geo = geo_module()
    if geo:
        try:
            with db() as c:
                result = geo.lookup(ip, c, timeout)
                if c.total_changes:
                    trim_addresses(c, int(time.time()))
                return result
        except sqlite3.Error:
            pass
    return dict(city="", country="", isp="")


def geo_str(ip: str) -> str:
    g = geoip(ip)
    parts = [x for x in (g.get("city"), g.get("country")) if x]
    loc = ", ".join(parts)
    isp = g.get("isp", "")
    if loc and isp:
        return f"{loc} · {isp}"
    return loc or isp or "?"


def detail_budget_exceeded(c):
    # A hard SQLite max_page_count would also stop accounting and quota updates.
    try:
        limit = int(os.environ.get("AZ_STATS_TARGET_MIB", DEFAULT_DB_MIB))
        if limit < 1:
            limit = DEFAULT_DB_MIB
    except ValueError:
        limit = DEFAULT_DB_MIB
    pages = c.execute("PRAGMA page_count").fetchone()[0] - c.execute("PRAGMA freelist_count").fetchone()[0]
    return pages * c.execute("PRAGMA page_size").fetchone()[0] > limit * 1024 * 1024


def prune(days: int = SAMPLE_RETENTION_DAYS, *, initialized=False):
    if not initialized:
        init_db()
    cutoff = int(time.time()) - days * 86400
    with db() as c:
        c.execute("DELETE FROM samples WHERE ts < ?", (cutoff,))
        trim_addresses(c, int(time.time()))
        # Bound work per poll under disk pressure. Reuse freed pages without
        # exclusive VACUUM. Never trim daily counters, quotas or lifetime totals.
        pressure = detail_budget_exceeded(c)
        count = c.execute("SELECT count(*) FROM samples").fetchone()[0]
        keep = min(MAX_SAMPLES, max(0, count-5000)) if pressure else MAX_SAMPLES
        if count > keep:
            c.execute("""DELETE FROM samples WHERE rowid IN
                         (SELECT rowid FROM samples ORDER BY ts,rowid LIMIT ?)""", (min(10000, count-keep),))
        count = c.execute("SELECT count(*) FROM connections").fetchone()[0]
        if count > MAX_CONNECTIONS or pressure:
            # Always keep the newest endpoint per peer, including offline peers.
            c.execute("""DELETE FROM connections WHERE rowid IN
                         (SELECT a.rowid FROM connections a WHERE a.rowid !=
                          (SELECT b.rowid FROM connections b WHERE b.pubkey=a.pubkey
                           ORDER BY b.ts DESC,b.rowid DESC LIMIT 1)
                          ORDER BY a.ts,a.rowid LIMIT ?)""",
                      (2000 if pressure else min(2000, count-MAX_CONNECTIONS),))


def overview() -> str:
    init_db()
    with closing(db()) as c:
        return _views.overview(c, ONLINE_WINDOW)


def telegram_peers(c, view, name, layer, rows, now, *, readonly=False):
    def lookup(ip):
        return geo_module().lookup(ip, c, cached_only=True) if readonly else geoip(ip)

    return _views.telegram_peers(c, view, name, layer, rows, now, lookup=lookup, online_window=ONLINE_WINDOW)


def client(name: str, origin: str = None, *, view=None, readonly=False) -> str:
    if not readonly:
        init_db()
    now = int(time.time())
    with (db(readonly=True) if readonly else closing(db())) as c:
        return _views.client(c, name, origin, now, view=view, readonly=readonly, load_names=load_names,
                             geo_str=geo_str, telegram_peers=telegram_peers, online_window=ONLINE_WINDOW)


def _cpu_pct():
    try:
        def snap():
            with open("/proc/stat") as stream:
                f = stream.readline().split()[1:]
            v = list(map(int, f)); idle = v[3] + v[4]; return sum(v), idle
        t1, i1 = snap(); time.sleep(0.3); t2, i2 = snap()
        dt = t2 - t1; di = i2 - i1
        return 100.0 * (dt - di) / dt if dt else 0.0
    except Exception:  # noqa: BLE001
        return 0.0


def _mem():
    try:
        m = {}
        with open("/proc/meminfo") as stream:
            for line in stream:
                k, v = line.split(":"); m[k] = int(v.split()[0]) * 1024
        total = m["MemTotal"]; avail = m.get("MemAvailable", m["MemFree"])
        return total, total - avail
    except Exception:  # noqa: BLE001
        return 0, 0


def _uptime():
    try:
        with open("/proc/uptime") as stream:
            s = int(float(stream.read().split()[0]))
        d, s = divmod(s, 86400); h, s = divmod(s, 3600); m = s // 60
        return f"{d}д {h}ч {m}м"
    except Exception:  # noqa: BLE001
        return "?"


def telegram_inventory(c, now, root):
    return _views.telegram_inventory(c, now, root, ONLINE_WINDOW)


def telegram_server(c, view, now, cpu, memory, disk, load):
    from pathlib import Path
    return _views.telegram_server(c, view, now, cpu, memory, disk, load,
                                  inventory=_views.telegram_inventory(c, now, Path("/"), ONLINE_WINDOW, rank=False),
                                  uptime=_uptime, online_window=ONLINE_WINDOW)


def traffic_info(view, *, readonly=False) -> str:
    from pathlib import Path
    if not readonly:
        init_db()
    now = int(time.time())
    with (db(readonly=True) if readonly else closing(db())) as c:
        _, top = telegram_inventory(c, now, Path("/"))
        return view.traffic_report(*_views.traffic_totals(c, now), top)


def server_info(*, view=None, readonly=False) -> str:
    if not readonly:
        init_db()
    now = int(time.time())
    try:
        with open("/proc/loadavg") as stream:
            load = " / ".join(stream.read().split()[:3])
    except (OSError, UnicodeError):
        load = "?"
    except Exception as exc:
        print(f"[awg-stats] ошибка чтения /proc/loadavg ({type(exc).__name__})", file=sys.stderr)
        load = "?"
    cpu = _cpu_pct()
    mtot, muse = _mem()
    try:
        st = os.statvfs("/"); dtot = st.f_blocks * st.f_frsize; dfree = st.f_bfree * st.f_frsize
        dpct = 100.0 * (dtot - dfree) / dtot if dtot else 0
    except Exception:  # noqa: BLE001
        dtot = dpct = 0
    with (db(readonly=True) if readonly else closing(db())) as c:
        if view:
            disk = f"{dpct:.0f}%" if dtot else "—"
            return telegram_server(c, view, now, cpu, (muse, mtot), disk, load)
        return _views.server_info(c, now, cpu, (muse, mtot), dpct, load,
                                  live=load_names(), uptime=_uptime, online_window=ONLINE_WINDOW)


# ── CLI ──────────────────────────────────────────────────────────────────────

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "overview"
    view = None
    if ((cmd in ("server", "traffic") and len(sys.argv) == 3) or (cmd == "client" and len(sys.argv) == 5)) and sys.argv[-1] == "--telegram":
        # Only the bot requests HTML views. Keep standalone CLI installations independent.
        base = os.path.dirname(os.path.realpath(__file__))
        folder = os.path.join(base, "bot")
        if base.endswith("/overlay/bin"):
            folder = os.path.join(os.path.dirname(os.path.dirname(base)), "bot")
        if os.path.isfile(os.path.join(folder, "message_format.py")):
            sys.path[:0] = [folder, base]
            import message_format as view
    warning = ""
    needs_vless = cmd in ("poll", "overview", "server", "traffic") or (
        cmd == "client" and (len(sys.argv) == 3 or sys.argv[3:4] == ["vless"]))
    if needs_vless and os.path.isfile(VLESS):
        if not refresh_vless():
            warning = "⚠️ Нет свежего снимка VLESS. Показаны сохранённые данные. Проверьте az-vless stats --record."
    if cmd == "quota-poll":
        # Xray records into the same DB through a child command taking state_lock.
        # Release that lock before requesting its snapshot.
        with poll_window(), snapshot_lock(3):
            missing = poll(fast=True)
            # Timer ticks stay bounded. A new baseline must not move old
            # disconnects into the next billing period after a timer outage.
            if DB_PATH == OVPN_EVENTS_DB and "--checkpoint" in sys.argv[2:]:
                deadline = time.monotonic() + 5
                while collect_ovpn_finals(checkpoint=True):
                    if time.monotonic() >= deadline:
                        raise SystemExit("OpenVPN disconnect backlog")
        if os.path.isfile(VLESS) and not refresh_vless(quota=True):
            raise SystemExit("VLESS counters unavailable")
        if missing:
            raise SystemExit("OpenVPN counters unavailable")
        return
    if cmd == "last-vless":
        init_db()
        print(json.dumps(remember(json.load(sys.stdin), int(time.time()))))
        return
    if cmd == "geo-batch":
        from concurrent.futures import ThreadPoolExecutor
        addresses = list(dict.fromkeys(json.load(sys.stdin)))[:5]
        with ThreadPoolExecutor(max_workers=5) as pool:
            print(json.dumps(dict(zip(addresses, pool.map(lambda ip: geoip(ip, 1.5), addresses)))))
        return
    if cmd == "ingest-ovpn":
        try:
            raw = sys.stdin.read(8193)
            if len(raw) > 8192:
                raise ValueError("OpenVPN disconnect too large")
            event = json.loads(raw)
            with snapshot_lock(3):
                added = ingest_ovpn_final(event)
        except (ValueError, BusyError, OSError, sqlite3.Error):
            raise SystemExit("OpenVPN disconnect not recorded") from None
        print("saved", added)
        return
    if cmd == "ingest-vless":
        snapshot = json.load(sys.stdin)
        # Only quota-poll requests a brief wait inside the 4s writer timeout.
        # Lifecycle checkpoints and regular timer ticks stay non-blocking.
        with snapshot_lock(0.75 if os.environ.get("AZ_QUOTA_SNAPSHOT") == "1" else 0):
            ingest_vless(snapshot)
        print("saved")
        return
    if cmd == "init":
        init_db(); print(f"DB готова: {DB_PATH}")
    elif cmd == "poll":
        # Пропустить тик безопасно: следующий придёт через минуту, а счётчики
        # берутся из ядра нарастающим итогом, не из разницы с прошлым тиком.
        try:
            with poll_window():
                fh = state_lock()
                try:
                    activity = {}
                    poll(activity=activity)
                finally:
                    if fh is not None:
                        fh.close()
        except BusyError:
            print("[awg-stats] состояние слоя занято — пропускаю тик", file=sys.stderr)
            return
        if os.path.isfile(VLESS) and not warning:
            poll_addresses()
        if os.path.realpath(__file__) == "/opt/antizapret-awg/awg_stats.py":
            try:
                if "/opt/antizapret-awg" not in sys.path:
                    sys.path.insert(0, "/opt/antizapret-awg")
                import az_schedule
                if warning:
                    activity.pop("vless", None)
                az_schedule.tick(activity)
            except (ImportError, OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as exc:
                print("Расписания временно недоступны", type(exc).__name__, file=sys.stderr)
            try:
                geo = geo_module()
                if geo:
                    geo.schedule()
            except (OSError, subprocess.SubprocessError) as exc:
                print("Геолокация временно недоступна", exc, file=sys.stderr)
    elif cmd == "overview":
        print(overview())
    elif cmd == "server":
        print(server_info(view=view))
    elif cmd == "traffic" and view:
        print(traffic_info(view))
    elif cmd == "client":
        if len(sys.argv) > 2:
            org = sys.argv[3] if len(sys.argv) > 3 else None
            print(client(sys.argv[2], org, view=view))
        else:
            print("Укажи имя клиента")
    elif cmd == "prune":
        prune(int(sys.argv[2]) if len(sys.argv) > 2 else SAMPLE_RETENTION_DAYS)
    else:
        print(__doc__)
    if warning:
        print(warning, file=sys.stderr if cmd == "poll" else sys.stdout)


if __name__ == "__main__":
    main()
