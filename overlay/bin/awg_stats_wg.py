"""WireGuard and AmneziaWG interface discovery, configuration and peer counters.

No per-installation settings are cached here. A poll uses the caller's
configuration and the same SQLite transaction as OpenVPN.
"""

import os
import sqlite3
import subprocess
from collections.abc import Callable, Iterable

Interface = tuple[str, str, str]
PeerNames = dict[str, tuple[str, str, str]]


def interfaces(awg_dir: str, have: Callable[[str], bool]) -> list[Interface]:
    """Список опрашиваемых интерфейсов: (iface, binary, origin).

    * наш слой AmneziaWG 2.0 — интерфейсы из services.env, бинарник awg;
    * ванильный WireGuard AntiZapret — antizapret/vpn, бинарник wg.
      В parallel-режиме имена НЕ пересекаются (наши antizapret-awg/vpn-awg),
      так что оба слоя видны одновременно. wg может отсутствовать (на серверах,
      где ваниль ставит только amneziawg-tools) — тогда просто пропускаем.
    """
    env = os.path.join(awg_dir, "services.env")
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
        layer3 = "1" if any(os.path.exists(os.path.join(awg_dir, i + ".conf"))
                            for i in (az3, vpn3)) else "0"
    if layer3 == "1":
        result += [(az3, "awg", "awg3"), (vpn3, "awg", "awg3")]
    if layer31:
        result += [("az-awg31", "awg", "awg31"), ("vpn-awg31", "awg", "awg31")]
    # ванильные WG-интерфейсы добавляем только когда они НЕ совпадают с нашими
    # (в parallel/keep — не совпадают; в legacy replace наши имена = ванильные,
    #  отдельного ванильного слоя там нет). Опрашиваем через wg, если он есть.
    if mode in ("parallel", "keep") and have("wg"):
        result += [("antizapret", "wg", "vanilla"), ("vpn", "wg", "vanilla")]
    return result


def load_names(ifaces: Iterable[Interface], conf_path: Callable[[str, str], str]) -> PeerNames:
    """Серверные конфиги: '# name' (наши) или '# Client = name' (ваниль) над каждым
    [Peer] → {pubkey: (name, iface, origin)}. Ключи уникальны, коллизий нет."""
    mapping = {}
    for iface, _bin, origin in ifaces:
        path = conf_path(iface, origin)
        if not os.path.exists(path):
            continue
        # Имя клиента может стоять ДО [Peer] (ваниль: '# Client = name', затем
        # '# PrivateKey = ...', затем [Peer]) или ПОСЛЕ (наш слой: [Peer], '# name').
        # Поэтому не сбрасываем name на [Peer]; сбрасываем ПОСЛЕ каждого PublicKey.
        name = None
        with open(path, encoding="utf-8", errors="ignore") as stream:
            for line in stream:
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


def record_peer(c: sqlite3.Connection, p: dict, names: PeerNames, iface: str, origin: str,
                now: int, day: str, new_ips: set[str]) -> None:
    """Apply one peer delta. A smaller kernel counter starts a new baseline."""
    pk = p["pubkey"]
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
