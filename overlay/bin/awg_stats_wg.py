"""WireGuard and AmneziaWG interface discovery, configuration and peer counters.

No per-installation settings are cached here. A poll uses the caller's
configuration and the same SQLite transaction as OpenVPN.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Mapping
from typing import Any

Interface = tuple[str, str, str]
PeerNames = dict[str, tuple[str, str, str]]


def interfaces(awg_dir: str, have: Callable[[str], bool]) -> list[Interface]:
    """Список опрашиваемых интерфейсов: (iface, binary, origin).

    * наш слой AmneziaWG 2.0 — интерфейсы из services.env, бинарник awg;
    * ванильный WireGuard AntiZapret — antizapret/vpn, бинарник wg.
      В parallel-режиме имена НЕ пересекаются (наши antizapret-awg/vpn-awg),
      так что оба слоя видны одновременно. wg может отсутствовать (на серверах,
      где ваниль ставит только amneziawg-tools). Активный интерфейс всё равно
      нужно проверить, иначе квота может пропустить расход.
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
    except FileNotFoundError:
        # A stock installation (including VLESS tools) has no services.env.
        # Old replace installations can still have AWG under the stock names.
        # Never count the same device as both WG and AWG.
        if os.path.lexists(env):
            raise
        layer31 = any(os.path.exists(os.path.join(awg_dir, i + ".conf")) for i in ("az-awg31", "vpn-awg31"))
        if not any(os.path.exists(os.path.join(awg_dir, i + ".conf")) for i in (az, vpn)):
            mode, layer2 = "keep", "0"
            if any(os.path.exists(os.path.join(awg_dir, i + ".conf"))
                   for i in ("antizapret-awg", "vpn-awg")):
                az, vpn, layer2 = "antizapret-awg", "vpn-awg", "1"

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
    if mode in ("parallel", "keep") and (have("wg") or any(
            os.path.exists(os.path.join("/sys/class/net", name)) for name in ("antizapret", "vpn"))):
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


class CallCounters:
    """Keep only the userspace part of a stock WG device's counters in /run.

    The controller and the collector share this format. Kernel RX/TX survive a
    rename, including traffic during fallback. An engine starts at zero every
    time. Never feed an engine's own checkpoint back into the same generation.
    """

    def __init__(self, iface: str, index: int, runtime: Path = Path("/run")) -> None:
        if iface not in ("antizapret", "vpn") or type(index) is not int or index <= 0:
            raise ValueError("Invalid WG device")
        self.path = runtime / ("az-hub-wg-" + iface + ".counters")
        self.index = index
        self.saved: dict[str, list[int]] = {}
        try:
            data = json.loads(self.path.read_bytes())
        except FileNotFoundError:
            return
        if data["version"] != 1:
            raise ValueError("Unknown WG counter format")
        # /run ends at reboot. A new kernel interface is a real reset.
        if data["index"] == index:
            self.saved = data["peers"]
            if not isinstance(self.saved, dict) or any(
                not isinstance(v, list) or len(v) != 5 or
                any(type(x) is not int or not 0 <= x < 2**64 for x in v)
                for v in self.saved.values()
            ):
                raise ValueError("Invalid WG counters")

    @staticmethod
    def tag(public: bytes) -> str:
        return hashlib.sha256(public).hexdigest()

    def resume(self, tag: str, rx: int, tx: int, hs: int) -> tuple[int, int, int]:
        old = self.saved.get(tag)
        if old is None or rx < old[0] or tx < old[1]:
            return rx, tx, hs
        return rx + old[2], tx + old[3], max(hs, old[4])

    def attach(self, peers: Mapping[str, dict[str, Any]]) -> None:
        """One immutable baseline per engine, read after the kernel device is down."""
        for key, peer in peers.items():
            rx, tx = int(peer["rx_bytes"]), int(peer["tx_bytes"])
            peer["kernel"] = rx, tx
            totals = self.resume(self.tag(bytes.fromhex(key)), rx, tx, int(peer["hs"]))
            peer["rx_bytes"], peer["tx_bytes"], peer["hs"] = map(str, totals)

    def checkpoint(self, peers: Mapping[str, dict[str, Any]], readings: Mapping[str, Mapping[str, Any]]) -> None:
        """Publish before replying to a stats poll, including the last handshake."""
        if peers.keys() != readings.keys():
            raise ValueError("Incomplete WG snapshot")
        values = {}
        for key, row in readings.items():
            kr, kt = peers[key].get("kernel", (0, 0))
            rx, tx = int(row["rx_bytes"]), int(row["tx_bytes"])
            if rx < kr or tx < kt:
                raise ValueError("WG counter below kernel baseline")
            values[self.tag(bytes.fromhex(key))] = [
                kr, kt, rx - kr, tx - kt, int(row["last_handshake_time_sec"])]
        if self.saved == values and self.path.exists():
            return
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=self.path.name + ".")
        try:
            with os.fdopen(fd, "w", encoding="ascii") as out:
                json.dump(dict(version=1, index=self.index, peers=values), out, separators=(",", ":"))
            os.replace(tmp, self.path)
        finally:
            Path(tmp).unlink(missing_ok=True)
        self.saved = values

    def kernel_dump(self, text: str) -> str:
        """Only native wg dumps need the offset. The TUN already reports totals."""
        if not self.saved or not text:
            return text
        lines = text.splitlines()
        for i in range(1, len(lines)):
            fields = lines[i].split("\t")
            tag = self.tag(base64.b64decode(fields[0], validate=True))
            rx, tx, hs = self.resume(tag, int(fields[5]), int(fields[6]), int(fields[4]))
            fields[4:7] = map(str, (hs, rx, tx))
            lines[i] = "\t".join(fields)
        return "\n".join(lines) + "\n"


def dump_iface(iface: str, binary: str = "awg") -> str:
    try:
        stock = binary == "wg" and iface in ("antizapret", "vpn")
        if stock:
            index = Path("/sys/class/net") / iface / "ifindex"
            before = int(index.read_text())
        proc = subprocess.run([binary, "show", iface, "dump"],
                              capture_output=True, text=True, timeout=15)
        if proc.returncode:
            return ""
        if not stock:
            return proc.stdout
        carry = CallCounters(iface, before)
        # A concurrent handover can swap the device between the two reads.
        if int(index.read_text()) != before:
            return ""
        return carry.kernel_dump(proc.stdout)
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
