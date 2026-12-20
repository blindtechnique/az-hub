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
from html import escape
import os
import re
import sqlite3
import subprocess
import sys
import time
from collections import namedtuple
from contextlib import closing
from datetime import datetime, timezone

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
    """Список опрашиваемых интерфейсов: (iface, binary, origin).

    * наш слой AmneziaWG 2.0 — интерфейсы из services.env, бинарник awg;
    * ванильный WireGuard AntiZapret — antizapret/vpn, бинарник wg.
      В parallel-режиме имена НЕ пересекаются (наши antizapret-awg/vpn-awg),
      так что оба слоя видны одновременно. wg может отсутствовать (на серверах,
      где ваниль ставит только amneziawg-tools) — тогда просто пропускаем.
    """
    env = os.path.join(AWG_DIR, "services.env")
    az, vpn, mode = "antizapret", "vpn", "replace"
    az3, vpn3, layer2 = "antizapret-awg3", "vpn-awg3", "1"
    # None означает «в services.env строки нет» — тогда решаем по факту наличия
    # конфигов. Жёсткий дефолт "0" молча выключал опрос слоя 3.0 на установках,
    # где эта строка почему-либо не записалась: карточки 3.0 оставались пустыми
    # навсегда, и понять почему было невозможно.
    layer31 = False
    layer3 = None
    try:
        with open(env, encoding="utf-8") as settings:
            lines = settings.readlines()
        for line in lines:
            line = line.strip()
            if line.startswith("LAYER31="):
                layer31 = line.split("=", 1)[1].strip().strip("'\"") == "1"
            if line.startswith("AZ_IFACE="):
                az = line.split("=", 1)[1].strip().strip("'\"")
            elif line.startswith("VPN_IFACE="):
                vpn = line.split("=", 1)[1].strip().strip("'\"")
            elif line.startswith("AZ3_IFACE="):
                az3 = line.split("=", 1)[1].strip().strip("'\"")
            elif line.startswith("VPN3_IFACE="):
                vpn3 = line.split("=", 1)[1].strip().strip("'\"")
            elif line.startswith("LAYER2="):
                layer2 = line.split("=", 1)[1].strip().strip("'\"")
            elif line.startswith("LAYER3="):
                layer3 = line.split("=", 1)[1].strip().strip("'\"")
            elif line.startswith("MODE="):
                mode = line.split("=", 1)[1].strip().strip("'\"")
    except OSError:
        pass

    result = [(az, "awg", "awg2"), (vpn, "awg", "awg2")] if layer2 == "1" else []
    # слой 3.0: интерфейсы userspace-датапаса. Счётчики rx/tx/handshake amneziawg-go
    # отдаёт через тот же UAPI, что читает `awg show`, поэтому бинарник тот же.
    if layer3 is None:
        layer3 = "1" if any(os.path.exists(os.path.join(AWG_DIR, i + ".conf"))
                            for i in (az3, vpn3)) else "0"
    if layer3 == "1":
        result += [(az3, "awg", "awg3"), (vpn3, "awg", "awg3")]
    if layer31:
        result += [("az-awg31", "awg", "awg31"), ("vpn-awg31", "awg", "awg31")]
    # ванильные WG-интерфейсы добавляем только когда они НЕ совпадают с нашими
    # (в parallel/keep — не совпадают; в legacy replace наши имена = ванильные,
    #  отдельного ванильного слоя там нет). Опрашиваем через wg, если он есть.
    if mode in ("parallel", "keep") and _have("wg"):
        result += [("antizapret", "wg", "vanilla"), ("vpn", "wg", "vanilla")]
    return result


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
    """One atomic checkpoint. Xray counters belong to an invocation and email,
    historical traffic belongs to the credential pair. Never modify AWG rows."""
    generation = snapshot["invocation"]
    users, traffic = snapshot["users"], snapshot["traffic"]
    if not re.fullmatch(r"[0-9a-f]{32}", generation) or not int(generation, 16):
        raise ValueError("invalid invocation")
    if not isinstance(users, dict) or not isinstance(traffic, dict):
        raise ValueError("invalid snapshot")
    now = int(time.time())
    day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
    init_db(path=staging)
    with closing(db(path=staging)) as c, c:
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


def trim_addresses(c, now):
    cutoff = now - ADDRESS_DAYS * 86400
    c.execute("DELETE FROM geoip WHERE ts < ?", (cutoff,))
    c.execute("DELETE FROM geoip WHERE rowid IN (SELECT rowid FROM geoip ORDER BY ts DESC,rowid DESC LIMIT -1 OFFSET ?)", (MAX_GEO,))
    c.execute("DELETE FROM vless_last WHERE checked < ? OR (seen > 0 AND seen < ?)", (cutoff, cutoff))
    c.execute("DELETE FROM vless_last WHERE rowid IN (SELECT rowid FROM vless_last ORDER BY checked DESC,rowid DESC LIMIT -1 OFFSET ?)", (MAX_LAST,))


def remember(observations, now):
    import ipaddress
    last = None
    with db() as c:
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
        trim_addresses(c, now)
        if len(observations) == 1:
            row = c.execute("SELECT ip,seen FROM vless_last WHERE identity=? AND seen>0",
                            (next(iter(observations)),)).fetchone()
            if row:
                last = dict(ip=row[0], seen=row[1])
    return last


def poll_addresses():
    # Probe only recently active credentials, oldest check first. No network
    # lookup of locations and no SQLite transaction or AWG lock during Xray I/O.
    now = int(time.time())
    try:
        with db() as c:
            users = dict(c.execute("""SELECT name,identity FROM vless_clients
                JOIN vless_daily USING(identity) LEFT JOIN vless_last USING(identity)
                WHERE active=1 AND activity>=? GROUP BY identity
                ORDER BY coalesce(checked,0),max(activity) DESC,identity LIMIT 8""", (now-600,)))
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
    folder = os.path.dirname(os.path.realpath(__file__))
    if folder not in sys.path:
        sys.path.insert(0, folder)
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


VlessRow = namedtuple("VlessRow", "name active seen up down today activity")


def vless_rows(c, today):
    rows = c.execute("""SELECT name,active,seen,coalesce(sum(up),0),coalesce(sum(down),0),
                        coalesce(sum(CASE WHEN day=? THEN up+down END),0),max(activity)
                        FROM vless_clients LEFT JOIN vless_daily USING(identity)
                        GROUP BY identity ORDER BY active DESC,seen DESC""", (today,)).fetchall()
    return [VlessRow(*row) for row in rows]


def vless_card(c, name, view=None):
    row = c.execute("""SELECT identity,active,seen FROM vless_clients WHERE name=?
                       ORDER BY active DESC,seen DESC,rowid DESC LIMIT 1""", (name,)).fetchone()
    if not row:
        return f"📊 <b>{escape(name)}</b> · VLESS\nПока нет сохранённых показаний."
    uid, active, seen = row
    today = datetime.now(timezone.utc).date().isoformat()
    parts = {mode: (up, down, today_up, today_down, ts) for mode, up, down, today_up, today_down, ts in c.execute(
        """SELECT mode,sum(up),sum(down),sum(CASE WHEN day=? THEN up ELSE 0 END),
                  sum(CASE WHEN day=? THEN down ELSE 0 END),max(activity)
           FROM vless_daily WHERE identity=? GROUP BY mode""", (today, today, uid))}
    if view:
        return view.vless(name, active, seen, parts)
    up, down, day_up, day_down = (sum(x[i] for x in parts.values()) for i in range(4))
    day = day_up + day_down
    ts = max((x[4] or 0 for x in parts.values()), default=0)
    lines = [f"📊 <b>{name}</b> · VLESS" + ("" if active else " · архив"),
             f"Всего ↓{human(down)} ↑{human(up)} (Σ {human(up+down)})",
             f"Сегодня (UTC) {human(day)}", "", "↓ скачано · ↑ отправлено клиентом"]
    for mode, label in (("az", "AntiZapret"), ("vpn", "VPN (full)")):
        u, d, *_ = parts.get(mode, (0, 0))
        lines.append(f"{label} ↓{human(d)} ↑{human(u)}")
    lines += ["", "Последний трафик " + dt(ts), "Снимок " + dt(seen)]
    return "\n".join(lines)


# ── маппинг pubkey → имя клиента ─────────────────────────────────────────────

WG_DIR = os.environ.get("WG_DIR", "/etc/wireguard")


def _conf_path(iface: str, origin: str) -> str:
    """Наши awg-конфиги лежат в AWG_DIR, ванильные wg — в /etc/wireguard."""
    base = WG_DIR if origin == "vanilla" else AWG_DIR
    return os.path.join(base, f"{iface}.conf")


def load_names() -> dict:
    """Серверные конфиги: '# name' (наши) или '# Client = name' (ваниль) над каждым
    [Peer] → {pubkey: (name, iface, origin)}. Ключи уникальны, коллизий нет."""
    mapping = {}
    for iface, _bin, origin in IFACES:
        path = _conf_path(iface, origin)
        if not os.path.exists(path):
            continue
        # Имя клиента может стоять ДО [Peer] (ваниль: '# Client = name', затем
        # '# PrivateKey = ...', затем [Peer]) или ПОСЛЕ (наш слой: [Peer], '# name').
        # Поэтому не сбрасываем name на [Peer]; сбрасываем ПОСЛЕ каждого PublicKey.
        name = None
        for line in open(path, encoding="utf-8", errors="ignore"):
            s = line.strip()
            if s.startswith("#") and len(s) > 1:
                c = s[1:].strip()
                low = c.lower()
                if low.startswith("privatekey") or low.startswith("presharedkey"):
                    continue                       # служебные комментарии ванили — не имя
                name = c.split("=", 1)[1].strip() if low.startswith("client =") else c
            elif s.startswith("PublicKey"):
                pk = s.split("=", 1)[1].strip()
                mapping[pk] = (name or pk[:8], iface, origin)
                name = None                        # готово к следующему peer
    return mapping


# ── парсинг awg dump ─────────────────────────────────────────────────────────

def dump_iface(iface: str, binary: str = "awg") -> str:
    try:
        return subprocess.run([binary, "show", iface, "dump"],
                              capture_output=True, text=True, timeout=15).stdout
    except Exception:  # noqa: BLE001
        return ""


def parse_dump(text: str) -> list:
    """Строки peer: pubkey psk endpoint allowed-ips handshake rx tx keepalive.
    Первая строка — сам интерфейс (пропускаем)."""
    peers = []
    for i, line in enumerate(text.splitlines()):
        f = line.split("\t")
        if i == 0 or len(f) < 8:
            continue
        peers.append({
            "pubkey": f[0], "endpoint": f[2],
            "handshake": int(f[4] or 0), "rx": int(f[5] or 0), "tx": int(f[6] or 0),
        })
    return peers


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
            if staging is not None and not text and os.path.exists(os.path.join("/sys/class/net", iface)):
                raise ValueError("Не удалось сверить текущие счётчики " + iface)
            if activity is not None and text:
                activity.setdefault("wg", 0)
            for p in parse_dump(text):
                pk = p["pubkey"]
                if activity is not None and 0 <= now - p["handshake"] < ONLINE_WINDOW:
                    recent.add(pk)
                    activity["wg"] = len(recent)
                name, ifc, org = names.get(pk, (pk[:8], iface, origin))
                c.execute("""INSERT INTO peers(pubkey,name,iface,origin,first_seen,last_seen)
                             VALUES(?,?,?,?,?,?)
                             ON CONFLICT(pubkey) DO UPDATE SET name=?,iface=?,origin=?,last_seen=?""",
                          (pk, name, ifc, org, now, now, name, ifc, org, now))
                row = c.execute("SELECT last_rx,last_tx FROM totals WHERE pubkey=?",
                                (pk,)).fetchone()
                if row is None:
                    c.execute("""INSERT INTO totals(pubkey,rx_life,tx_life,last_rx,last_tx,
                                 last_handshake,endpoint) VALUES(?,?,?,?,?,?,?)""",
                              (pk, p["rx"], p["tx"], p["rx"], p["tx"],
                               p["handshake"], p["endpoint"]))
                    drx, dtx = p["rx"], p["tx"]
                else:
                    last_rx, last_tx = row
                    # сброс счётчика (рестарт iface) → дельта = текущее значение
                    drx = p["rx"] - last_rx if p["rx"] >= last_rx else p["rx"]
                    dtx = p["tx"] - last_tx if p["tx"] >= last_tx else p["tx"]
                    c.execute("""UPDATE totals SET rx_life=rx_life+?, tx_life=tx_life+?,
                                 last_rx=?, last_tx=?, last_handshake=?, endpoint=?
                                 WHERE pubkey=?""",
                              (drx, dtx, p["rx"], p["tx"], p["handshake"],
                               p["endpoint"], pk))
                if drx or dtx:
                    c.execute("""INSERT INTO daily(pubkey,day,rx,tx) VALUES(?,?,?,?)
                                 ON CONFLICT(pubkey,day) DO UPDATE SET rx=rx+?, tx=tx+?""",
                              (pk, day, drx, dtx, drx, dtx))
                c.execute("INSERT INTO samples(ts,pubkey,rx,tx,handshake) VALUES(?,?,?,?,?)",
                          (now, pk, p["rx"], p["tx"], p["handshake"]))
                # событие подключения: смена endpoint-IP или первое появление
                cur_ip = (p["endpoint"] or "").rsplit(":", 1)[0].strip("[]")
                if cur_ip and cur_ip not in ("(none)", ""):
                    last_conn = c.execute(
                        "SELECT ip FROM connections WHERE pubkey=? ORDER BY ts DESC LIMIT 1",
                        (pk,)).fetchone()
                    if last_conn is None or last_conn[0] != cur_ip:
                        c.execute("""INSERT INTO connections(pubkey,ts,ip,rx_start,tx_start)
                                     VALUES(?,?,?,?,?)""", (pk, now, cur_ip, p["rx"], p["tx"]))
                        new_ips.add(cur_ip)
        if activity is not None and c.execute("SELECT 1 FROM vless_clients WHERE active=1").fetchone():
            activity["vless"] = c.execute("""SELECT count(DISTINCT identity) FROM vless_daily
                JOIN vless_clients USING(identity) WHERE active=1 AND activity BETWEEN ? AND ?""",
                (now-ONLINE_WINDOW, now)).fetchone()[0]
        for pk,entry,drx,dtx in ovpn_samples(c,sessions,now):
            now_hs = now                       # активная сессия = «онлайн сейчас»
            c.execute("""INSERT INTO peers(pubkey,name,iface,origin,first_seen,last_seen)
                         VALUES(?,?,?,?,?,?)
                         ON CONFLICT(pubkey) DO UPDATE SET name=?,iface=?,origin=?,last_seen=?""",
                      (pk, entry["cn"], entry["tunnel"], "openvpn", now, now,
                       entry["cn"], entry["tunnel"], "openvpn", now))
            rx,tx = entry["rx"],entry["tx"]
            c.execute("""INSERT INTO totals(pubkey,rx_life,tx_life,last_rx,last_tx,last_handshake,endpoint)
                         VALUES(?,?,?,?,?,?,?) ON CONFLICT(pubkey) DO UPDATE SET
                         rx_life=rx_life+excluded.rx_life,tx_life=tx_life+excluded.tx_life,
                         last_rx=excluded.last_rx,last_tx=excluded.last_tx,
                         last_handshake=excluded.last_handshake,endpoint=excluded.endpoint""",
                      (pk,drx,dtx,rx,tx,now_hs,entry["ip"]))
            if drx or dtx:
                c.execute("""INSERT INTO daily(pubkey,day,rx,tx) VALUES(?,?,?,?)
                             ON CONFLICT(pubkey,day) DO UPDATE SET rx=rx+?, tx=tx+?""",
                          (pk, day, drx, dtx, drx, dtx))
            c.execute("INSERT INTO samples(ts,pubkey,rx,tx,handshake) VALUES(?,?,?,?,?)",
                      (now, pk, rx, tx, now_hs))
            if entry["ip"] and entry["ip"] not in ("(none)", ""):
                last_conn = c.execute(
                    "SELECT ip FROM connections WHERE pubkey=? ORDER BY ts DESC LIMIT 1",
                    (pk,)).fetchone()
                if last_conn is None or last_conn[0] != entry["ip"]:
                    c.execute("""INSERT INTO connections(pubkey,ts,ip,rx_start,tx_start)
                                 VALUES(?,?,?,?,?)""", (pk, now, entry["ip"], rx, tx))
                    new_ips.add(entry["ip"])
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


def ovpn_remote(value):
    # OpenVPN 2.7 includes the transport in Real Address, unlike earlier
    # status files and the trusted_ip / trusted_port disconnect fields.
    return re.sub(r"^(?:tcp[46]?(?:-server)?|udp[46]?):", "", value, flags=re.I)


def ovpn_rows(tunnel, text):
    import csv
    header = {}
    legacy = False
    for line in text.splitlines():
        if line.startswith("OpenVPN CLIENT LIST"):
            legacy = True
        if line.startswith(("ROUTING TABLE", "GLOBAL STATS", "END")):
            legacy = False
        fields = next(csv.reader([line], delimiter="\t" if "\t" in line else ","), [])
        if fields[:2] == ["HEADER", "CLIENT_LIST"]:
            header = {name: i+1 for i,name in enumerate(fields[2:])}
            continue
        try:
            if fields[:1] == ["CLIENT_LIST"]:
                cn, remote, rx, tx, since = (fields[header[k]] for k in
                    ("Common Name","Real Address","Bytes Received","Bytes Sent","Connected Since"))
                epoch = fields[header["Connected Since (time_t)"]] if "Connected Since (time_t)" in header else ""
                cid = fields[header["Client ID"]] if "Client ID" in header else ""
            elif legacy and len(fields) >= 5:
                cn, remote, rx, tx, since = fields[:5]
                epoch = cid = ""
            else:
                continue
            rx, tx = int(rx), int(tx)
            if min(rx,tx)<0 or cn in ("", "UNDEF"):
                continue
            if not epoch:
                for fmt in ("%Y-%m-%d %H:%M:%S", "%a %b %d %H:%M:%S %Y"):
                    try:
                        epoch = str(int(time.mktime(time.strptime(since,fmt))))
                        break
                    except ValueError:
                        continue
            yield dict(tunnel=tunnel,cn=cn,ip=ovpn_remote(remote).rsplit(":",1)[0].strip("[]"),remote=remote,
                       rx=rx,tx=tx,since=epoch or since,cid=cid)
        except (KeyError,IndexError,ValueError,OverflowError):
            continue


def ovpn_status(path):
    import socket
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(.45)
        sock.connect(str(path))
        sock.sendall(b"status 3\n")
        data = bytearray()
        deadline = time.monotonic()+1
        while len(data)<8388608 and time.monotonic()<deadline:
            part = sock.recv(65536)
            if not part:
                break
            data.extend(part)
            if data.endswith((b"\nEND\r\n", b"\nEND\n")):
                return data.decode("utf-8","replace")
        raise OSError("incomplete OpenVPN status")


def parse_openvpn_status(missing=None, *, readable=None):
    from pathlib import Path
    files = {path.name.removesuffix("-status.log"):path for path in Path(OVPN_STATUS_DIR).glob("*-status.log")}
    sockets = {p.stem:p for p in Path(OVPN_RUN).glob("*.sock")
               if re.fullmatch(r"(antizapret|vpn)-(tcp|udp)",p.stem) and p.is_socket()}
    out = []
    for tunnel in sorted(files.keys() | sockets.keys()):
        try:
            if tunnel not in sockets:
                raise OSError
            text = ovpn_status(sockets[tunnel])
        except OSError:
            if tunnel not in files:
                if missing is not None:
                    missing.append(tunnel)
                continue
            try:
                text = files[tunnel].read_text(errors="replace")
            except OSError:
                if missing is not None:
                    missing.append(tunnel)
                continue
        if readable is not None:
            if re.search(r"(?m)^(?:OpenVPN CLIENT LIST|HEADER[,\t]CLIENT_LIST[,\t])", text):
                readable.append(tunnel)
            elif missing is not None:
                missing.append(tunnel)
        out.extend(ovpn_rows(tunnel,text))
    return out


def ovpn_owners(*, require_inventory=False):
    # Match the inventory's CA + certificate serial, never bind an old CN to a new key.
    from pathlib import Path
    import hashlib
    try:
        issuer = (Path(OVPN_PKI)/"ca.crt").read_text()
        lines = (Path(OVPN_PKI)/"index.txt").read_text().splitlines()
    except OSError:
        if require_inventory:
            raise
        return {}
    owners, seen = {}, {}
    for line in lines:
        fields = line.split("\t")
        if len(fields)!=6:
            continue
        match = re.search(r"(?:^|/)CN=([^/]+)",fields[5])
        if not match:
            continue
        name = match[1]
        seen[name] = seen.get(name,0)+1
        if fields[0]=="V":
            raw = json.dumps(["openvpn",[issuer,fields[3]]],separators=(",",":"))
            owners.setdefault(name,[]).append((hashlib.sha256(raw.encode()).hexdigest(), fields[3]))
    return {name:(refs[0][0],seen[name]==1,refs[0][1]) for name,refs in owners.items() if len(refs)==1}


def adopt_ovpn_owners(c, owners):
    # Adopt existing lifetime rows only when the certificate history is unambiguous.
    for pk, name in c.execute("SELECT pubkey,name FROM peers WHERE origin='openvpn' AND pubkey NOT IN (SELECT pubkey FROM ovpn_owner)"):
        if name in owners and owners[name][1]:
            c.execute("INSERT OR IGNORE INTO ovpn_owner VALUES(?,?)",(pk,owners[name][0]))


def ovpn_cursor(ref, pk, remote, since):
    """Same identity for a management sample and its final disconnect."""
    import hashlib
    identity = json.dumps([pk.split(":")[1], ovpn_remote(remote), since])
    return "quota:" + ref + ":" + hashlib.sha256(identity.encode()).hexdigest()


def ovpn_checkpoints(c, refs, now):
    """Mirror only recent metered cursors. No addresses or client names enter the registry."""
    owners = {pk: ref for pk, ref in c.execute("SELECT pubkey,ref FROM ovpn_owner") if ref in refs}
    out = {}
    # A restored cursor supersedes an older raw session in the archived DB
    # until the first matching live sample or disconnect consumes it.
    for session, rx, tx, cid, seen in c.execute(
            "SELECT session,rx,tx,cid,seen FROM ovpn_sessions WHERE seen>=? ORDER BY session LIKE 'quota:%', seen",
            (now - 172800,)):
        if session.startswith("quota:"):
            _, ref, token = session.split(":")
            if ref not in refs:
                continue
        else:
            pk, remote, since = json.loads(session)
            if pk not in owners:
                continue
            ref = owners[pk]
            token = ovpn_cursor(ref, pk, remote, since).rsplit(":", 1)[1]
        # Avoid rewriting the registry every idle poll. The disconnect
        # acceptance window is 24 h, well inside the two-day retention.
        out.setdefault(ref, {})[token] = [rx, tx, cid or "", seen - seen % 300]
    return out


def ovpn_samples(c, entries, now, *, owners=None):
    live_poll = owners is None
    if live_poll:
        owners = ovpn_owners()
        adopt_ovpn_owners(c, owners)
    seen = set()
    for entry in entries:
        name = entry["cn"]
        pk = f"ovpn:{entry['tunnel']}:{name}"
        if name in owners:
            ref, unique, _ = owners[name]
            old = c.execute("SELECT ref FROM ovpn_owner WHERE pubkey=?",(pk,)).fetchone()
            if (old and old[0]!=ref) or (not old and not unique):
                pk += ":"+ref
            c.execute("INSERT OR IGNORE INTO ovpn_owner VALUES(?,?)",(pk,ref))
        raw_remote = entry.get("remote", entry["ip"])
        remote = ovpn_remote(raw_remote)
        session = json.dumps([pk, remote, entry["since"]])
        cid = entry.get("cid","")
        if session in seen:
            continue
        seen.add(session)
        rx,tx = entry["rx"],entry["tx"]
        old = c.execute("SELECT rx,tx,cid FROM ovpn_sessions WHERE session=?",(session,)).fetchone()
        if old is None:
            # First read after upgrading a live 2.7 session. A disconnect
            # record can arrive before the first new management snapshot.
            family = "6" if ":" in entry["ip"] else "4"
            prefix = "tcp"+family+"-server:" if entry["tunnel"].endswith("-tcp") else "udp"+family+":"
            legacy = json.dumps([pk, raw_remote if raw_remote != remote else prefix+remote, entry["since"]])
            old = c.execute("SELECT rx,tx,cid FROM ovpn_sessions WHERE session=?", (legacy,)).fetchone()
            if old:
                c.execute("DELETE FROM ovpn_sessions WHERE session=?", (legacy,))
        if name in owners:
            saved = ovpn_cursor(ref, pk, remote, entry["since"])
            cursor = c.execute("SELECT rx,tx,cid FROM ovpn_sessions WHERE session=?", (saved,)).fetchone()
            if cursor:
                old = cursor
                c.execute("DELETE FROM ovpn_sessions WHERE session=?", (saved,))
        if old is None:
            # One-time handover of the last pre-upgrade snapshot. A new session starts at zero.
            prior = c.execute("SELECT last_rx,last_tx,last_handshake,endpoint FROM totals WHERE pubkey=?",(pk,)).fetchone()
            if prior and not c.execute("SELECT 1 FROM ovpn_started WHERE pubkey=?",(pk,)).fetchone():
                since = str(entry["since"])
                if ovpn_remote(prior[3] or "")==entry["ip"] and (not since.isdigit() or int(since)<=prior[2]):
                    old = (*prior[:2],"")
            c.execute("INSERT OR IGNORE INTO ovpn_started VALUES(?)",(pk,))
        if old and cid and old[2] and cid!=old[2]:
            old = None
        before_rx,before_tx,previous_id = old or (0,0,"")
        # A stale fallback file can lag the socket. Never count that regression as a restart.
        c.execute("INSERT OR REPLACE INTO ovpn_sessions VALUES(?,?,?,?,?)",
                  (session,max(rx,before_rx),max(tx,before_tx),cid or previous_id,now))
        yield pk,entry,max(0,rx-before_rx),max(0,tx-before_tx)
    if live_poll:
        c.execute("DELETE FROM ovpn_sessions WHERE seen < ?",(now-172800,))


def apply_ovpn_final(c, event, owners):
    """Reconcile a trusted disconnect with the last poll, never mark it online."""
    import ipaddress

    def number(field, maximum=2**63-1):
        value = str(event.get(field, ""))
        if not re.fullmatch("[0-9]{1,19}", value) or int(value) > maximum:
            raise ValueError("Invalid OpenVPN counter")
        return int(value)

    if not isinstance(event, dict):
        raise ValueError("Invalid OpenVPN record")
    name, tunnel = event.get("common_name"), event.get("dev")
    if (not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", name)
            or not isinstance(tunnel, str) or not re.fullmatch(r"(antizapret|vpn)-(tcp|udp)", tunnel)):
        raise ValueError("Invalid OpenVPN profile")
    serial = event.get("tls_serial_hex_0")
    if (name not in owners or not isinstance(serial, str)
            or not re.fullmatch(r"[a-fA-F0-9]{1,64}", serial.replace(":", ""))
            or int(serial.replace(":", ""), 16) != int(owners[name][2], 16)):
        raise ValueError("OpenVPN certificate mismatch")
    ip = ipaddress.ip_address(str(event.get("trusted_ip") or event.get("trusted_ip6")))
    port = number("trusted_port", 65535)
    start = number("time_unix")
    end = start + number("time_duration")
    now = int(time.time())
    # Never replay an event after the two-day session checkpoint retention.
    if not port or not start or not now-86400 <= end <= now+5:
        raise ValueError("Invalid OpenVPN disconnect time or port")
    remote = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    entry = dict(tunnel=tunnel, cn=name, ip=str(ip), remote=remote, since=str(start),
                 rx=number("bytes_received"), tx=number("bytes_sent"))
    day = datetime.fromtimestamp(end, timezone.utc).strftime("%Y-%m-%d")
    (pk, _, rx, tx), = ovpn_samples(c, [entry], now, owners=owners)
    if not (rx or tx):
        return 0
    c.execute("""INSERT INTO peers(pubkey,name,iface,origin,first_seen,last_seen)
                 VALUES(?,?,?,'openvpn',?,?) ON CONFLICT(pubkey) DO UPDATE SET
                 last_seen=max(last_seen,excluded.last_seen)""", (pk,name,tunnel,start,end))
    c.execute("""INSERT INTO totals(pubkey,rx_life,tx_life) VALUES(?,?,?)
                 ON CONFLICT(pubkey) DO UPDATE SET rx_life=rx_life+excluded.rx_life,
                 tx_life=tx_life+excluded.tx_life""", (pk,rx,tx))
    c.execute("""INSERT INTO daily(pubkey,day,rx,tx) VALUES(?,?,?,?)
                 ON CONFLICT(pubkey,day) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx""",
              (pk,day,rx,tx))
    if not c.execute("SELECT 1 FROM connections WHERE pubkey=? AND ip=? AND ts>=? LIMIT 1",
                     (pk,str(ip),start)).fetchone():
        c.execute("INSERT INTO connections(pubkey,ts,ip,rx_start,tx_start) VALUES(?,?,?,?,?)",
                  (pk,start,str(ip),0,0))
    return rx + tx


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
    folder = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(folder, "az_ovpn_events.py")):
        return 0
    if folder not in sys.path:
        sys.path.insert(0, folder)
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
    folder = os.path.dirname(os.path.abspath(__file__))
    if not os.path.isfile(os.path.join(folder, "az_geo.py")):
        return None
    if folder not in sys.path:
        sys.path.insert(0, folder)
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


# ── форматирование ───────────────────────────────────────────────────────────

def human(n: int) -> str:
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f}{u}" if u != "B" else f"{int(n)}B"
        n /= 1024
    return f"{n:.1f}PB"


def ago(ts: int) -> str:
    if not ts:
        return "никогда"
    d = int(time.time()) - ts
    if d < 60:
        return f"{d}с назад"
    if d < 3600:
        return f"{d//60}м назад"
    if d < 86400:
        return f"{d//3600}ч назад"
    return f"{d//86400}д назад"


# ── запросы ──────────────────────────────────────────────────────────────────

def overview() -> str:
    init_db()
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    now = int(time.time())
    with db() as c:
        rows = c.execute("""
            SELECT p.name, p.iface, p.origin, t.rx_life, t.tx_life, t.last_handshake, p.pubkey
            FROM peers p LEFT JOIN totals t ON p.pubkey=t.pubkey
            ORDER BY (t.rx_life+t.tx_life) DESC""").fetchall()
        vl = vless_rows(c, today)
        if not rows and not vl:
            return "Пока нет данных (клиенты не подключались)."
        ranked = []
        online = 0
        for name, iface, origin, rxl, txl, hs, pk in rows:
            is_on = hs and (now - hs) < ONLINE_WINDOW
            online += 1 if is_on else 0
            dot = "🟢" if is_on else "⚪️"
            # 🅰️ ваниль AntiZapret · 🅾️ наш слой 2.0 · 🅾️³ наш слой 3.0
            tag = {"vanilla": "🅰️", "awg31": "🅾️³·¹", "awg3": "🅾️³"}.get(origin, "🅾️")
            drow = c.execute("SELECT rx,tx FROM daily WHERE pubkey=? AND day=?",
                             (pk, today)).fetchone()
            td = human((drow[0] if drow else 0) + (drow[1] if drow else 0))
            ranked.append(((rxl or 0)+(txl or 0), f"{dot}{tag} {name} [{iface}]  ↓{human(rxl)} ↑{human(txl)} "
                           f"· сегодня {td} · {ago(hs)}"))
        for name, active, seen, up, down, day, ts in vl:
            label = "VLESS" if active else "VLESS · архив"
            ranked.append((up+down, f"{name} [{label}] ↓{human(up)} ↑{human(down)} "
                           f"· сегодня {human(day)} · трафик {ago(ts)}"))
        out = ["👥 Клиенты (по объёму трафика):", ""]
        if vl:
            out.append("На сервере ↓ получено от клиента, ↑ отправлено клиенту")
        out.extend(line for _, line in sorted(ranked, key=lambda row: -row[0]))
        tot = c.execute("SELECT SUM(rx_life),SUM(tx_life) FROM totals").fetchone()
        # Existing totals use the server perspective (RX from the client).
        rx = (tot[0] or 0) + sum(r.up for r in vl)
        tx = (tot[1] or 0) + sum(r.down for r in vl)
        out += ["", f"Онлайн: {online}/{len(rows)}" + (" (без VLESS)" if vl else "") +
                f" · всего ↓{human(rx)} ↑{human(tx)}"]
        if vl:
            out.append(f"VLESS · клиентов {sum(r.active for r in vl)} · снимок {dt(max(r.seen for r in vl))}")
        return "\n".join(out)


def dt(ts: int) -> str:
    """Точные дата и время (до минуты), локальное время сервера."""
    if not ts:
        return "—"
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except Exception:  # noqa: BLE001
        return "—"


# как подписывать слой клиента в карточке
LAYER_TITLE = {"vanilla": "стоковый WG", "awg2": "AmneziaWG 2.0",
               "awg31": "AmneziaWG 3.1", "awg3": "AmneziaWG 3.x", "openvpn": "OpenVPN"}


def telegram_layer(origin):
    return "WireGuard / AWG 1.5" if origin == "vanilla" else LAYER_TITLE.get(origin, "WG/AWG")


def telegram_peers(c, view, name, layer, rows, now, *, readonly=False):
    marks = ",".join("?" for _ in rows)
    keys = tuple(row[6] for row in rows)
    day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
    today = c.execute(f"""SELECT coalesce(sum(tx),0),coalesce(sum(rx),0)
                          FROM daily WHERE day=? AND pubkey IN ({marks})""", (day, *keys)).fetchone()
    history = c.execute(f"""SELECT ts,ip FROM connections WHERE pubkey IN ({marks})
                            ORDER BY ts DESC LIMIT 10""", keys).fetchall()
    latest = max(rows, key=lambda row: row[4])
    session = c.execute("""SELECT ts,ip,rx_start,tx_start FROM connections WHERE pubkey=?
                           ORDER BY ts DESC LIMIT 1""", (latest[6],)).fetchone()

    from functools import lru_cache

    @lru_cache(maxsize=12)
    def location(ip):
        geo = geo_module().lookup(ip, c, cached_only=True) if readonly else geoip(ip)
        return " · ".join(filter(None, (geo.get("isp"), geo.get("city") or geo.get("country"))))

    return view.peers(name, layer, rows, today, history, location, now, ONLINE_WINDOW, session)


def client(name: str, origin: str = None, *, view=None, readonly=False) -> str:
    """Карточка клиента: сводка по ВСЕМ его интерфейсам внутри слоя.

    Одно имя — это, как правило, несколько peer'ов с разными ключами. У
    ванильного AntiZapret их сразу два (antizapret и vpn), у нашего слоя тоже
    может быть два. Раньше здесь стоял `LIMIT 1` без сортировки, то есть бралась
    произвольная строка — фактически первая по rowid. Если человек ходил через
    полный VPN, а первой оказывалась запись antizapret, карточка показывала
    нули при живом трафике: ровно то, что выглядит как «статистика не работает».
    Топ-5 в информации о сервере этим не страдал, потому что считает JOIN'ом по
    всем строкам сразу.
    """
    if not readonly:
        init_db()
    now = int(time.time())
    with (db(readonly=True) if readonly else db()) as c:
        if origin == "vless":
            return vless_card(c, name, view)
        if origin:
            prows = c.execute("""SELECT pubkey,iface,origin FROM peers
                                 WHERE name=? AND origin=? ORDER BY iface""",
                              (name, origin)).fetchall()
        else:
            prows = c.execute("""SELECT pubkey,iface,origin FROM peers
                                 WHERE name=? ORDER BY origin, iface""",
                              (name,)).fetchall()
        if not prows:
            if origin is None and c.execute("SELECT 1 FROM vless_clients WHERE name=?", (name,)).fetchone():
                return vless_card(c, name, view)
            # клиент может существовать в серверном конфиге, но ещё ни разу
            # не подключался — тогда его нет в БД статистики
            for pk2, (nm, ifc, org2) in load_names().items():
                if nm == name and (origin is None or org2 == origin):
                    layer2 = LAYER_TITLE.get(org2, "AmneziaWG 2.0")
                    if view:
                        return f"📊 <b>{escape(name)}</b> · {layer2}\nПока нет сохранённых показаний."
                    return (f"📊 <b>{name}</b> [{ifc} · {layer2}] ⚪️\n"
                            "Клиент создан, но ещё ни разу не подключался —\n"
                            "статистика появится после первого handshake.")
            return f"Клиент '{name}' не найден."

        # Отсеиваем peer'ов, которых уже нет в серверных конфигах. del_client
        # не трогает stats.db, поэтому клиент, пересозданный под тем же именем,
        # тащил бы в сумму трафик своего удалённого предшественника. Если живых
        # не осталось вовсе — показываем что есть, чтобы история не пропала.
        live = set(load_names())
        alive = [p for p in prows if p[0] in live]
        if alive:
            prows = alive

        # по каждому peer'у собираем итоги, потом складываем
        per = []          # (iface, origin, rx, tx, hs, endpoint, pubkey)
        for pk, ifc, org in prows:
            r = c.execute("""SELECT rx_life,tx_life,last_handshake,endpoint
                             FROM totals WHERE pubkey=?""", (pk,)).fetchone() or (0, 0, 0, "")
            per.append((ifc, org, r[0] or 0, r[1] or 0, r[2] or 0, r[3] or "", pk))

        rx = sum(p[2] for p in per)
        tx = sum(p[3] for p in per)
        hs = max(p[4] for p in per)
        is_on = hs and (now - hs) < ONLINE_WINDOW
        # адрес и слой берём у самого свежего peer'а — именно через него человек
        # ходит сейчас (или ходил последним)
        live = max(per, key=lambda p: p[4])
        cur_ip = (live[5] or "").rsplit(":", 1)[0].strip("[]")
        layer = LAYER_TITLE.get(live[1], "AmneziaWG 2.0")
        if view:
            return telegram_peers(c, view, name, telegram_layer(live[1]), per, now, readonly=readonly)
        ifaces = "+".join(dict.fromkeys(p[0] for p in per))

        out = [f"📊 <b>{name}</b> [{ifaces} · {layer}] {'🟢 онлайн' if is_on else '⚪️ офлайн'}",
               f"Последняя активность: {dt(hs)} ({ago(hs)})",
               f"Всего трафика: ↓{human(rx)} ↑{human(tx)} (Σ {human(rx + tx)})"]

        # разбивка по интерфейсам — без неё непонятно, каким конфигом человек
        # реально пользуется, а какой лежит мёртвым грузом
        if len(per) > 1:
            out.append("По интерфейсам:")
            for ifc, org, prx, ptx, phs, _ep, _pk in sorted(per, key=lambda p: -(p[2] + p[3])):
                mark = "🟢" if phs and (now - phs) < ONLINE_WINDOW else ("·" if phs else "⚪️")
                tail = "" if phs else " — ни разу не подключался"
                out.append(f"  {mark} {ifc}: ↓{human(prx)} ↑{human(ptx)}{tail}")

        conn = c.execute("""SELECT ts,ip,rx_start,tx_start FROM connections
                            WHERE pubkey=? ORDER BY ts DESC LIMIT 1""", (live[6],)).fetchone()
        if conn and is_on:
            srx = max(0, live[2] - conn[2]); stx = max(0, live[3] - conn[3])
            out.append(f"Сессия с {dt(conn[0])}: ↓{human(srx)} ↑{human(stx)}")
        if cur_ip:
            out.append(f"IP сейчас: <code>{cur_ip}</code> · {escape(geo_str(cur_ip))}")

        # история подключений — общая по всем ключам клиента
        marks = ",".join("?" for _ in per)
        conns = c.execute(f"""SELECT ts,ip FROM connections WHERE pubkey IN ({marks})
                              ORDER BY ts DESC LIMIT 10""",
                          tuple(p[6] for p in per)).fetchall()
        if conns:
            out.append("\n🔌 Подключения (последние 10):")
            for ts, ip in conns:
                out.append(f"  {dt(ts)} · <code>{ip}</code> · {escape(geo_str(ip))}")
        return "\n".join(out)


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
    """Match the report's credential ownership, never merge people by display name."""
    from collections import Counter, defaultdict
    try:
        from az_reports import inventory
        data, cards = inventory(root)
    except (ImportError, OSError, ValueError, KeyError):
        return None, []
    refs = {p["ref"]: key for key, card in cards.items() for p in card["profiles"]
            if p.get("certificate_record", "V") == "V"}
    owners = {pk: refs[ref] for ref, pk in data["peer_keys"].items() if ref in refs}
    owners.update({pk: refs[ref] for pk, ref in c.execute("SELECT pubkey,ref FROM ovpn_owner") if ref in refs})
    identities = {p["traffic_id"]: key for key, card in cards.items()
                  for p in card["profiles"] if p["source"] == "vless"}
    online = set()
    totals, labels, names = Counter(), defaultdict(set), {}

    def add(owner, name, proto, amount, archived):
        if not amount:
            return
        key = owner if owner is not None else (proto, name)
        names[key] = cards[owner]["name"] if owner is not None else name
        totals[key] += amount
        labels[key].add(proto + (" · архив" if archived else ""))

    for pk, name, origin, amount, last in c.execute("""
            SELECT p.pubkey,p.name,p.origin,t.rx_life+t.tx_life,t.last_handshake
            FROM peers p JOIN totals t USING(pubkey)"""):
        key = owners.get(pk)
        if key is not None and last and 0 <= now-last < ONLINE_WINDOW:
            online.add(key)
        add(key, name or "Без имени", telegram_layer(origin), amount, key is None)
    for uid, name, active, amount in c.execute("""
            SELECT identity,name,active,sum(up+down) FROM vless_clients
            JOIN vless_daily USING(identity) GROUP BY identity"""):
        add(identities.get(uid), name, "VLESS", amount, not active)
    ranking = [(names[k], ", ".join(sorted(labels[k])), n) for k, n in totals.most_common(5)]
    counts = None if data["issues"] else (len(cards), len(refs), len(online))
    return counts, ranking


def telegram_server(c, view, now, cpu, memory, disk, load):
    from pathlib import Path
    counts, ranking = telegram_inventory(c, now, Path("/"))
    day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
    vl = vless_rows(c, day)
    total = c.execute("SELECT sum(rx_life+tx_life) FROM totals").fetchone()[0]
    today = c.execute("SELECT sum(rx+tx) FROM daily WHERE day=?", (day,)).fetchone()[0]
    stats = None
    if vl:
        active = [r for r in vl if r.active]
        recent = sum(bool(r.activity and 0 <= now-r.activity < ONLINE_WINDOW) for r in active)
        volume, daily = sum(r.up+r.down for r in vl), sum(r.today for r in vl)
        stats = len(active), recent, daily, volume, max(r.seen for r in vl)
        total, today = (total or 0) + volume, (today or 0) + daily
    elif total is not None and today is None:
        today = 0
    return view.server(cpu, memory, disk, _uptime(), load, counts, today, total, stats, ranking)


def server_info(*, view=None, readonly=False) -> str:
    if not readonly:
        init_db()
    now = int(time.time())
    load = "?"
    try:
        with open("/proc/loadavg") as stream:
            load = " / ".join(stream.read().split()[:3])
    except Exception:  # noqa: BLE001
        pass
    cpu = _cpu_pct()
    mtot, muse = _mem()
    try:
        st = os.statvfs("/"); dtot = st.f_blocks * st.f_frsize; dfree = st.f_bfree * st.f_frsize
        dpct = 100.0 * (dtot - dfree) / dtot if dtot else 0
    except Exception:  # noqa: BLE001
        dtot = dpct = 0
    with (db(readonly=True) if readonly else db()) as c:
        if view:
            disk = f"{dpct:.0f}%" if dtot else "—"
            return telegram_server(c, view, now, cpu, (muse, mtot), disk, load)
        # Считаем людей и конфиги отдельно, и только тех, кто реально есть в
        # серверных конфигах. Раньше здесь стоял COUNT(*) по peers: он считал
        # строки, а строк у одного человека несколько (ваниль заводит клиента
        # сразу в antizapret и vpn), да ещё и удалённые клиенты остаются в базе
        # навсегда — del_client её не чистит. На сервере с 85 людьми выходило 126.
        live = load_names()                      # pubkey -> (name, iface, origin)
        total_configs = len(live)
        total_clients = len({v[0] for v in live.values()})
        if live:
            marks = ",".join("?" for _ in live)
            online = len({live[pk][0] for (pk,) in c.execute(
                f"SELECT pubkey FROM totals WHERE last_handshake > ? "
                f"AND pubkey IN ({marks})",
                (now - ONLINE_WINDOW, *live)).fetchall()})
        else:
            # конфиги не прочитались — честнее показать счётчик по базе, чем ноль
            total_configs = total_clients = c.execute(
                "SELECT COUNT(*) FROM peers").fetchone()[0]
            online = c.execute("SELECT COUNT(*) FROM totals WHERE last_handshake > ?",
                               (now - ONLINE_WINDOW,)).fetchone()[0]
        tot = c.execute("SELECT SUM(rx_life),SUM(tx_life) FROM totals").fetchone()
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        d24 = c.execute("SELECT SUM(rx),SUM(tx) FROM daily WHERE day=?", (day,)).fetchone()
        top = c.execute("""SELECT p.name, (t.rx_life+t.tx_life) tot FROM peers p
                           JOIN totals t ON p.pubkey=t.pubkey ORDER BY tot DESC LIMIT 5""").fetchall()
        vl = vless_rows(c, day)
    active = [r for r in vl if r.active]
    recent = sum(bool(r.activity and now-r.activity < ONLINE_WINDOW) for r in active)
    total_clients += len(active)
    total_configs += 2 * len(active)
    volume = sum(r.up+r.down for r in vl)
    vl_today = sum(r.today for r in vl)
    tot_all = human(sum(n or 0 for n in tot) + volume)
    d24_all = human(sum(n or 0 for n in d24) + vl_today)
    top += [(r.name + (" · VLESS" if r.active else " · VLESS, архив"), r.up+r.down)
            for r in vl if r.up+r.down]
    top = sorted(top, key=lambda r: -r[1])[:5]
    count = f"👥 Клиентов: {total_clients}"
    if total_configs != total_clients:
        count += f" ({total_configs} конфигов)"
    out = [
        "🖥 <b>Сервер</b>",
        f"CPU {cpu:.1f}% · RAM {100.0*muse/mtot if mtot else 0:.0f}% "
        f"({human(muse)} / {human(mtot)})",
        f"Диск {dpct:.0f}% · аптайм {_uptime()}",
        f"Load avg: {load}",
        "",
        count + f" · онлайн {online}" + (" (без VLESS)" if vl else ""),
        f"Сегодня (UTC) {d24_all} · всего {tot_all}",
    ]
    if vl:
        out += [f"VLESS · клиентов {len(active)} · активны за 3 мин {recent}",
                f"Сегодня {human(vl_today)} · всего {human(volume)}",
                f"Последний снимок VLESS {dt(max(r.seen for r in vl))}"]
    if top:
        out.append("\n🔝 Топ-5 по трафику:")
        for nm, tt in top:
            out.append(f"  {nm} — {human(tt)}")
    return "\n".join(out)


# ── CLI ──────────────────────────────────────────────────────────────────────

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "overview"
    view = None
    if ((cmd == "server" and len(sys.argv) == 3) or (cmd == "client" and len(sys.argv) == 5)) and sys.argv[-1] == "--telegram":
        # Only the bot requests HTML views. Keep standalone CLI installations independent.
        base = os.path.dirname(os.path.realpath(__file__))
        folder = os.path.join(base, "bot")
        if base.endswith("/overlay/bin"):
            folder = os.path.join(os.path.dirname(os.path.dirname(base)), "bot")
        if os.path.isfile(os.path.join(folder, "message_format.py")):
            sys.path[:0] = [folder, base]
            import message_format as view
    warning = ""
    needs_vless = cmd in ("poll", "overview", "server") or (
        cmd == "client" and (len(sys.argv) == 3 or sys.argv[3:4] == ["vless"]))
    if needs_vless and os.path.isfile(VLESS):
        if not refresh_vless():
            warning = "⚠️ Нет свежего снимка VLESS. Показаны сохранённые данные. Проверьте az-vless stats --record."
    if cmd == "quota-poll":
        # Xray records into the same DB through a child command taking state_lock.
        # Release that lock before requesting its snapshot.
        with snapshot_lock(3):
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
            fh = state_lock()
        except BusyError:
            print("[awg-stats] состояние слоя занято — пропускаю тик", file=sys.stderr)
            return
        try:
            activity = {}
            poll(activity=activity)
        finally:
            if fh is not None:
                fh.close()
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
