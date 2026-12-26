"""Read-only live indicators for the registry socket. No bot or Telegram imports."""
from concurrent.futures import Future, ThreadPoolExecutor, wait
import importlib.util
import ipaddress
import json
import logging
from pathlib import Path
from types import ModuleType
from typing import Any, Callable
import re
import subprocess
import time

import az_clients

Payload = dict[str, Any]
OpenVPN = tuple[list[Payload], bool]


PROBE_BUDGET = 1.5
OPENVPN_BUDGET = 0.65
MAX_SESSIONS = 8


def public_ip(value: str) -> str:
    ip = ipaddress.ip_address(value)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_global and not ip.is_multicast and "%" not in str(ip):
        return str(ip)
    return ""


def xray_online(email: str) -> Payload:
    # PID 1 joins the namespace before dropping privileges. Xray's loopback
    # firewall requires UID 0, but the query needs no capabilities or secrets.
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}@(az|vpn)", email):
        raise ValueError("Invalid activity identifier")
    properties = (
        "NetworkNamespacePath=/run/netns/az-vless", "CapabilityBoundingSet=", "NoNewPrivileges=yes",
        "RestrictNamespaces=yes", "RestrictAddressFamilies=AF_INET AF_UNIX",
        "IPAddressDeny=any", "IPAddressAllow=localhost", "ProtectSystem=strict", "ProtectHome=yes",
        "PrivateDevices=yes", "PrivateTmp=yes", "LockPersonality=yes", "RestrictSUIDSGID=yes",
        "ProtectKernelModules=yes", "ProtectKernelTunables=yes", "ProtectControlGroups=yes",
        "InaccessiblePaths=-/opt/antizapret-awg -/etc/antizapret-vless -/etc/az-hub -/var/lib/az-hub "
        "-/etc/amnezia -/etc/openvpn -/etc/wireguard -/etc/letsencrypt -/etc/shadow -/etc/gshadow "
        "-/run/systemd/private -/run/dbus -/run/az-hub-bot-ipc -/var/lib/az-hub-schedules -/var/backups",
        "RuntimeMaxSec=3s", "LimitCORE=0", "UMask=0077", "TasksMax=32", "MemoryMax=128M",
    )
    result = subprocess.run(
        ["/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--pipe",
         # Otherwise systemd logs the full command, including the client name.
         "--description=AZ Hub VLESS activity",
         *("--property=" + p for p in properties), "--", "/opt/antizapret-vless/current/xray",
         "api", "statsonlineiplist", "--server=127.0.0.1:10085", "-email=" + email],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=2,
    )
    if result.returncode:
        if b"code = NotFound" in result.stderr + result.stdout:
            return {}
        raise ValueError("Xray activity unavailable")
    data = json.loads(result.stdout)
    if not isinstance(data, dict) or data.get("name") != f"user>>>{email}>>>online" or not isinstance(data.get("ips", {}), dict):
        raise ValueError("Invalid activity response")
    return data.get("ips", {})


def vless_current(name: str) -> Payload:
    # Reuse the installed parser, but never call online.client(): that path
    # updates last-seen and can initiate external geolocation requests.
    current = Path("/opt/antizapret-vless/current")
    policy = json.loads(Path("/etc/antizapret-vless/server.json").read_bytes())["policy"]
    if policy["levels"]["0"].get("statsUserOnline") is not True:
        raise ValueError("VLESS activity unavailable")
    online = online_module(current / "online.py")
    return online.current(xray_online, name)


def online_module(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location("az_vless_online", path)
    if spec is None or spec.loader is None:
        raise ValueError("VLESS activity module unavailable")
    online = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(online)
    return online


def openvpn_current() -> OpenVPN:
    import awg_stats
    readable: list[str] = []
    missing: list[str] = []
    rows = awg_stats.parse_openvpn_status(missing, readable=readable)
    return rows, bool(readable and not missing)


def vless_result(data: Payload) -> Payload:
    if type(data["online"]) is not bool:
        raise ValueError
    live = []
    if data["online"]:
        for row in data["addresses"][:5]:
            ip = public_ip(row["ip"])
            if ip:
                modes = [m for m in ("az", "vpn") if m in row["modes"]]
                live.append(dict(ip=ip, live=True, modes=modes))
    return dict(online=data["online"], live=live, address_count=max(len(live), int(data["total"])))


def openvpn_result(result: OpenVPN, name: str) -> Payload:
    rows, complete = result
    sessions = [r for r in rows if r["cn"] == name]
    if not sessions:
        return dict(online=False if complete else None, live=[])
    visible: list[list[str | int]] = []
    live: list[Payload] = []
    for row in sessions[:MAX_SESSIONS]:
        ip = str(ipaddress.ip_address(row["ip"]))
        tunnel, since = str(row["tunnel"]), str(row["since"])
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,45}", tunnel):
            tunnel = "OpenVPN"
        if not re.fullmatch(r"[0-9]{1,10}|[A-Za-z0-9: -]{1,32}", since):
            since = "—"
        visible.append([tunnel, ip, since, int(row["tx"]), int(row["rx"])])
        if not any(item["ip"] == ip for item in live):
            live.append(dict(ip=ip, live=True))
    return dict(online=True, live=live, sessions=visible, session_count=len(sessions),
                session_down=sum(int(r["tx"]) for r in sessions), session_up=sum(int(r["rx"]) for r in sessions))


def check_bindings(root: Path, profiles: list[Payload]) -> set[str]:
    """Do not attach a reused common name to an archived or replaced credential."""
    current: dict[tuple[str, str], list[str]] = {}
    for row in az_clients.inspect(root)["records"]:
        if row["source"] in ("vless", "openvpn") and row.get("certificate_record", "V") == "V":
            current.setdefault((row["source"], row["name"]), []).append(row["ref"])
    return {p["ref"] for p in profiles if current.get((p["source"], p["name"])) == [p["ref"]]}


def live_sources(root: Path) -> tuple[Callable[[], OpenVPN], Callable[[str], Payload]] | None:
    # Non-system inventories must never contact host management sockets or Xray.
    return (openvpn_current, vless_current) if root == Path("/") else None


def probe(root: Path, profiles: list[Payload]) -> dict[str, Payload]:
    sources = live_sources(root)
    if not sources or not profiles:
        return {}
    results = {}
    pool = ThreadPoolExecutor(max_workers=3)
    try:
        queries: dict[str, Future[Any]] = {}
        if any(p["service"] == "ovpn" for p in profiles):
            queries["ovpn"] = pool.submit(sources[0])
        for row in profiles:
            if row["service"] == "vless":
                queries[row["ref"]] = pool.submit(sources[1], row["name"])
        # A VLESS profile queries two modes through separate transient units.
        # Give all profiles ONE shared deadline. A slow OpenVPN socket alone
        # must not extend the wait, even on a mixed card.
        end = time.monotonic() + PROBE_BUDGET
        _, pending = wait(queries.values(), timeout=min(OPENVPN_BUDGET, PROBE_BUDGET))
        if "ovpn" in queries:
            pending.discard(queries["ovpn"])
        if pending:
            wait(pending, timeout=max(0.0, end - time.monotonic()))
        # OpenVPN may have finished while waiting for Xray.
        done = {job for job in queries.values() if job.done()}
        if not done:
            return {}
        bound = check_bindings(root, profiles)
        warned: set[str] = set()
        for row in profiles:
            ref = row["ref"]
            ovpn = row["service"] == "ovpn"
            future = queries["ovpn" if ovpn else ref]
            if ref not in bound or future not in done:
                continue
            try:
                raw = future.result()
                results[ref] = openvpn_result(raw, row["name"]) if ovpn else vless_result(raw)
            except (ImportError, OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
                # One unavailable backend must not hide another protocol or the card.
                continue
            except Exception as exc:
                # All OpenVPN profiles share one future. Never log the payload or client.
                source = "OpenVPN" if ovpn else "VLESS"
                if source not in warned:
                    logging.getLogger(__name__).warning("Ошибка проверки активности %s (%s)", source, type(exc).__name__)
                    warned.add(source)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return results


def locations(root: Path, ips: set[str]) -> dict[str, str]:
    # Only local files and existing cache entries. Never trigger an HTTPS query.
    if not ips or root != Path("/"):
        return {}
    import contextlib
    import sqlite3
    try:
        import az_geo
        path = root / az_clients.STORE.parent / "stats.db"
        with contextlib.ExitStack() as stack:
            db = None
            if path.is_file():
                db = stack.enter_context(az_clients.stats_reader(path))
            result = {}
            for ip in ips:
                geo = az_geo.lookup(ip, db, cached_only=True, config=root / "etc/az-hub")
                result[ip] = " · ".join(filter(None, (geo["isp"], geo["city"])))
            return result
    except (ImportError, OSError, ValueError, sqlite3.Error):
        return {}


def attach(root: Path, card: Payload, view: Payload) -> Payload:
    profiles = [p for p in card["profiles"] if p["service"] in ("ovpn", "vless") and p["name"]
                and p.get("certificate_record", "V") == "V"]
    try:
        observed = probe(root, profiles)
    except (OSError, RuntimeError, KeyError, TypeError, ValueError):
        observed = {}
    geo = locations(root, {item["ip"] for r in observed.values() for item in r["live"]})
    now = time.time()
    for profile in card["profiles"]:
        ref = profile["ref"]
        info = view["traffic"][ref[:20]]
        recent = info["recent"]
        if profile["service"] not in ("vless", "ovpn"):
            # Only the current public key's counters are selected by az_clients.traffic.
            hs = card.get("traffic", {}).get(ref, {}).get("handshake")
            info["online"] = (0 < hs <= now and now - hs < 180) if type(hs) is int else None
            if info["online"] and recent and recent[0].get("seen") == hs:
                recent[0]["live"] = True
            continue
        result = observed.get(ref, {})
        info["online"] = result.get("online")
        live = result.get("live", [])
        for item in live:
            old: Payload = next((a for a in recent if a.get("ip") == item["ip"]), {})
            item["location"] = geo.get(item["ip"]) or old.get("location", "")
            item["seen"] = int(now)
        info["recent"] = (live + [a for a in recent if not any(a["ip"] == i["ip"] for i in live)])[:5]
        for field in ("address_count", "sessions", "session_count", "session_down", "session_up"):
            if field in result:
                info[field] = result[field]
    return view
