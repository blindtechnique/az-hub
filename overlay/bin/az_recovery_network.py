"""Opt-in local AWG continuity. No edits to vendor tables, routes, DNS, keys or profile files."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time
from typing import Any

import az_move as agent
import az_nodes as nodes
from az_recovery_address import ipv4

Record = dict[str, Any]
CONFIG = nodes.CATALOG.parent / "recovery-awg.json"
TABLE = "ip azhub_recovery"
FAKE = ipaddress.IPv4Network("10.30.0.0/15")
TTL = 300
MAX = 512
require = agent.require


def nft(*args: str, script: str = "") -> list[Record]:
    cmd = ["nft", "-f", "-"] if script else ["nft", "-j", *args]
    try:
        raw = subprocess.run(cmd, input=script, check=True, capture_output=True,
                             text=True, timeout=6).stdout
        return [] if script else json.loads(raw)["nftables"]
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise agent.Conflict("Проверьте правила резерва AWG в консоли.") from exc


def config(iface: str, port: int, ip: str) -> Record:
    require(re.fullmatch(r"antizapret-awg(?:3|31)?", iface) and type(port) is int and 0 < port < 65536)
    return dict(iface=iface, port=port, ip=ipv4(ip))


def local(root: Path) -> Record:
    try:
        return config(**nodes.read_private(root / CONFIG))
    except FileNotFoundError:
        return {}


def tag(cfg: Record) -> str:
    return "AZ Hub reserve v1 " + agent.digest(cfg)[:16]


def rules(cfg: Record) -> str:
    # Observe only native translations. Use fallback strictly between the vendor's
    # mapping (-50) and its unmatched Fake IP drop (-40). No ACCEPT or route changes.
    config(**cfg)
    return f"""create table ip azhub_recovery {{ comment "{tag(cfg)}"; }}
table ip azhub_recovery {{
 set via {{ type ipv4_addr . inet_service . inet_service; flags dynamic,timeout; timeout 180s; size 8192; }}
 set seen {{ type ipv4_addr . ipv4_addr . ipv4_addr; flags dynamic,timeout; timeout 300s; size 32768; }}
 map cached {{ type ipv4_addr . ipv4_addr : ipv4_addr; flags timeout; size 32768; }}
 chain observe {{
  type filter hook prerouting priority -49; policy accept;
  iifname "{cfg['iface']}" ct state new ct status dnat ct original ip daddr 10.30.0.0/15 update @seen {{ ip saddr . ct original ip daddr . ip daddr }}
 }}
 chain fallback {{
  type nat hook prerouting priority -48; policy accept;
  iifname "{cfg['iface']}" ip daddr 10.30.0.0/15 dnat to ip saddr . ip daddr map @cached
 }}
 chain remember {{
  type filter hook input priority 5; policy accept;
  udp dport {cfg['port']} ip daddr {cfg['ip']} update @via {{ ip saddr . udp sport . udp dport }}
  udp dport {cfg['port']} ip daddr != {cfg['ip']} delete @via {{ ip saddr . udp sport . udp dport }}
 }}
 chain reply {{
  type filter hook output priority mangle; policy accept;
  udp sport {cfg['port']} ip daddr . udp dport . udp sport @via ip saddr set {cfg['ip']}
 }}
}}
"""


def listeners() -> dict[str, int]:
    raw = subprocess.check_output(["awg", "show", "all", "listen-port"], timeout=5,
                                  stderr=subprocess.DEVNULL, text=True)
    return {name: int(port) for name, port in (line.split() for line in raw.splitlines())
            if re.fullmatch(r"antizapret-awg(?:3|31)?", name) and port.isdigit() and int(port)}


def present() -> bool:
    tables = [t["table"] for t in nft("list", "tables") if "table" in t]
    return any(t["family"] == "ip" and t["name"] == "azhub_recovery" for t in tables)


def installed(cfg: Record) -> bool:
    if not present():
        return False
    table = nft("-t", "list", "table", *TABLE.split())
    require(any(t.get("table", {}).get("comment") == tag(cfg) for t in table),
            "Чужая таблица резерва. Изменения не внесены.")
    require({t["chain"]["name"] for t in table if "chain" in t} == {"observe", "fallback", "remember", "reply"}
            and {t["set"]["name"] for t in table if "set" in t} == {"via", "seen"}
            and {t["map"]["name"] for t in table if "map" in t} == {"cached"}
            and len([t for t in table if "rule" in t]) == 5,
            "Неполные правила резерва AWG.")
    return True


def compatible() -> None:
    items = nft("-t", "list", "chain", "ip", "antizapret", "mapping_hook")
    require(any(t.get("chain", {}).get("prio") == -50 for t in items)
            and any(e.get("match", {}).get("right") == {"prefix": {"addr": str(FAKE.network_address),
                                                                   "len": FAKE.prefixlen}}
                    for t in items for e in t.get("rule", {}).get("expr", ())),
            "Нужна штатная карта nftables AntiZapret с диапазоном 10.30.0.0/15.")
    api = Path("/opt/antizapret-vless/current/upstream.py")
    if api.exists():
        require(b"def recovery_aliases(" in api.read_bytes(),
                "Сначала обновите проверку портов VLESS на этом VPS.")


def ensure(cfg: Record, *, apply: bool = False) -> None:
    require(listeners().get(cfg["iface"]) == cfg["port"], "Сменился порт или недоступен интерфейс AWG.")
    if not installed(cfg):
        require(apply, "Восстановите правила плавающего IP в az-hub --nodes.")
        compatible()
        nft(script=rules(cfg))
        require(installed(cfg))


def restore_missing(root: Path) -> None:
    """Recreate only an explicitly enabled, missing table after boot or a firewall reload."""
    if root == agent.LIVE and not present():
        with nodes.exclusive(root):
            if cfg := local(root):
                ensure(cfg, apply=True)


def configure(root: Path, cfg: Record, enable: bool) -> None:
    previous = local(root)
    require(root == agent.LIVE and (previous == cfg or (enable and not previous)))
    if enable:
        ensure(cfg, apply=True)
        try:
            if not previous:
                nodes.write_private(root / CONFIG, cfg)
        except OSError:
            if not (root / CONFIG).exists() and installed(cfg):
                nft(script="delete table " + TABLE)
            raise
    else:
        if installed(cfg):
            nft(script="delete table " + TABLE)
        (root / CONFIG).unlink()


def peers(payload: Record, cfg: Record) -> dict[str, str]:
    return {str(ipaddress.IPv4Interface(row["ip"]).ip): ref
            for ref, row in payload.get("native", {}).get("wg", {}).items()
            if row["iface"] == cfg["iface"] and row["source"].endswith("/antizapret")}


def elements(kind: str, name: str) -> list:
    data = nft("list", kind, *TABLE.split(), name)
    return next(t[kind] for t in data if kind in t).get("elem", [])


def allowed(fake: str, real: str) -> bool:
    if not isinstance(fake, str) or not isinstance(real, str):
        return False
    target = ipaddress.IPv4Address(real)
    return (ipaddress.IPv4Address(fake) in FAKE and target.is_global
            and not target.is_multicast and not target.is_reserved)


def observed(owners: dict[str, str], now: int) -> list:
    # Do not export the server-wide AntiZapret map. Keep an inherited timeout absolute.
    values: dict[tuple[str, str], tuple[str, int]] = {}
    conflicts = set()
    for entry in elements("set", "seen") + elements("map", "cached"):
        if isinstance(entry, list):
            item, real = entry
            peer, fake = item["elem"]["val"]["concat"]
        else:
            item = entry
            peer, fake, real = item["elem"]["val"]["concat"]
        expires = item["elem"].get("expires", 0)
        if peer not in owners or not 0 < expires <= TTL or not allowed(fake, real):
            continue
        key = (owners[peer], fake)
        if key in values:
            if values[key][0] != real:
                conflicts.add(key)
            expires = min(expires, values[key][1] - now)
        values[key] = (real, now + expires)
    rows = [[*key, *value] for key, value in values.items() if key not in conflicts]
    return sorted(rows, key=lambda row: (-row[3], row[0], row[1]))[:MAX]


def snapshot(root: Path, payload: Record, *, refresh: bool = False) -> Record:
    if root == agent.LIVE and (cfg := local(root)) and (owners := peers(payload, cfg)):
        ensure(cfg, apply=refresh)
        return dict(payload, route_cache=dict(config=tag(cfg), rows=observed(owners, int(time.time()))))
    return payload


def checked(root: Path, payload: Record) -> dict[tuple[str, str], tuple[str, int]]:
    cache = payload.get("route_cache")
    if cache is None:
        return {}
    cfg = local(root)
    require(root == agent.LIVE and cfg and cache["config"] == tag(cfg),
            "Сверьте плавающий IP, интерфейс и порт AWG на обоих VPS.")
    ensure(cfg)
    by_ref = {ref: peer for peer, ref in peers(payload, cfg).items()}
    require(by_ref and type(cache["rows"]) is list and len(cache["rows"]) <= MAX)
    now = int(time.time())
    result = {}
    for ref, fake, real, until in cache["rows"]:
        require(ref in by_ref and allowed(fake, real) and type(until) is int and until <= now + TTL + 5)
        key = (by_ref[ref], fake)
        require(key not in result)
        if until > now:
            result[key] = real, min(until, now + TTL)
    return result


def apply_cache(root: Path, payload: Record, *, remove: bool = False) -> None:
    if root != agent.LIVE or not (cfg := local(root)) or not (owners := peers(payload, cfg)):
        return
    wanted = {} if remove else checked(root, payload)
    if not installed(cfg):
        return
    commands = []
    for item, _ in elements("map", "cached"):
        peer, fake = item["elem"]["val"]["concat"]
        if peer in owners:
            commands.append(f"delete element {TABLE} cached {{ {ipv4(peer)} . {ipv4(fake)} }}")
    if remove:
        for item in elements("set", "seen"):
            peer, fake, real = item["elem"]["val"]["concat"]
            if peer in owners and allowed(fake, real):
                commands.append(f"delete element {TABLE} seen {{ {ipv4(peer)} . {ipv4(fake)} . {ipv4(real)} }}")
    now = int(time.time())
    for (peer, fake), (real, until) in wanted.items():
        if until > now:
            commands.append(f"add element {TABLE} cached {{ {peer} . {fake} timeout {until-now}s : {real} }}")
    if commands:
        nft(script="\n".join(commands) + "\n")
