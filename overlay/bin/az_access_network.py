"""Apply per-profile network restrictions to WireGuard peers and OpenVPN sessions."""
from collections.abc import Callable, Collection, Iterator
import ipaddress
import os
from pathlib import Path
import re
import socket
import tempfile
import time
from typing import Any

import az_clients as registry

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Peer = tuple[str, Network]
Target = tuple[str, int, str]
TABLE = "az_hub_access"
MARK = "# AZ Hub temporary hold "


def peer_networks(source: str, iface: str, text: str, blocked: Collection[str] = ()) -> list[Peer]:
    entries: list[Peer] = []
    for section in re.split(r"(?im)^\s*\[peer\]\s*(?:#.*)?$", text)[1:]:
        pairs = re.findall(r"(?im)^[ \t]*(publickey|allowedips)[ \t]*=[ \t]*([^#\n]+)", section)
        keys = [v.strip() for k,v in pairs if k.lower() == "publickey"]
        addresses = [a.strip() for k,v in pairs if k.lower() == "allowedips" for a in v.split(",")]
        if len(keys) != 1:
            raise ValueError("Неоднозначный ключ " + iface)
        ref = registry.fingerprint(source, keys[0])
        if ref in blocked and not addresses:
            raise ValueError("Нет адреса " + iface)
        entries.extend((ref, ipaddress.ip_network(a, strict=False)) for a in addresses)
    return entries


def single_address(iface: str, ref: str, net: Network, entries: list[Peer]) -> Target:
    if net.num_addresses != 1 or any(other != ref and n.version == net.version and n.overlaps(net)
                                     for other, n in entries):
        raise ValueError("Пересечение адресов " + iface)
    return iface, net.version, str(net.network_address)


def networks(interfaces: dict[str, tuple[str, str]], blocked: set[str]) -> list[Target]:
    targets = set()
    for source, (iface, text) in interfaces.items():
        entries = peer_networks(source, iface, text, blocked)
        for ref, net in entries:
            if ref in blocked:
                targets.add(single_address(iface, ref, net, entries))
    return sorted(targets)


def firewall(targets: list[Target], command: Callable[..., str]) -> None:
    tables = command("nft", "list", "tables").splitlines()
    exists = "table inet " + TABLE in tables
    tag = "AZ-Hub-access-v1-" + registry.fingerprint(targets)
    lines = []
    if exists:
        current = command("nft", "list", "table", "inet", TABLE)
        if not re.search(r'^\s*comment "AZ-Hub-access-v1-[0-9a-f]{64}"', current, re.M):
            raise ValueError("Чужая таблица nft")
        expected = [f'{direction} "{iface}" {"ip" if version == 4 else "ip6"} {address} {ip} drop'
                    for iface, version, ip in targets
                    for direction,address in (("iifname","saddr"),("oifname","daddr"))]
        if (targets and tag in current and current.count(" drop") == len(expected)
                and all(line in current for line in expected)
                and "hook prerouting" in current and "hook postrouting" in current):
            return
        lines.append("delete table inet " + TABLE)
    if targets:
        lines.append('create table inet ' + TABLE + ' { comment "' + tag + '"; }')
        for chain, interface, addr, priority in (("prerouting","iifname","saddr",-310),
                                                  ("postrouting","oifname","daddr",-150)):
            lines.append(f"add chain inet {TABLE} {chain} {{ type filter hook {chain} priority {priority}; }}")
            for iface, version, ip in targets:
                family = "ip" if version == 4 else "ip6"
                lines.append(f'add rule inet {TABLE} {chain} {interface} "{iface}" {family} {addr} {ip} drop')
    if lines:
        command("nft", "-f", "-", data="\n".join(lines)+"\n")


def disconnect(path: Path, denied: set[str]) -> None:
    if not denied or not path.exists():
        return
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(2)
        sock.connect(str(path))
        with sock.makefile("rb") as stream:
            def lines() -> Iterator[str]:
                deadline = time.monotonic()+4
                while time.monotonic() < deadline:
                    line = stream.readline(65536)
                    if not line:
                        break
                    yield line.decode(errors="replace").strip()
                raise ValueError("Нет ответа OpenVPN")
            sock.sendall(b"status 3\n")
            active = set()
            for line in lines():
                if line == "END":
                    break
                if line.startswith("CLIENT_LIST\t"):
                    active.add(line.split("\t")[1])
                if line.startswith("ERROR:"):
                    raise ValueError("Ошибка статуса OpenVPN")
            for name in sorted(denied & active):
                sock.sendall(("kill "+name+"\n").encode())
                for line in lines():
                    if line.startswith("SUCCESS:"):
                        break
                    if line.startswith("ERROR:"):
                        raise ValueError("Не отключена сессия OpenVPN")


def marker(ref: str) -> bytes:
    return (MARK + ref + "\ndisable\n").encode()


def owned(path: Path) -> bool:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 128:
        return False
    return bool(re.fullmatch(re.escape(MARK.encode()) + rb"[0-9a-f]{64}\ndisable\n", path.read_bytes()))


def ccd(directory: Path, denied: dict[str, str]) -> None:
    if directory.resolve() != directory or not directory.is_dir():
        raise ValueError("Недоступен " + directory.name)
    # Publish a complete file exclusively. A pre-existing file always wins.
    conflicts = []
    for name, ref in denied.items():
        path = directory / name
        if owned(path) and path.read_bytes() == marker(ref):
            continue
        # OpenVPN falls back to DEFAULT only when there is no per-name file.
        # A denied client receives no routes. Removing our file restores that fallback.
        if path.exists() or path.is_symlink():
            conflicts.append(name)
            continue
        with tempfile.NamedTemporaryFile(dir=directory) as tmp:
            tmp.write(marker(ref))
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o644)
            os.link(tmp.name, path)
    for path in directory.iterdir():
        if path.name not in denied and owned(path):
            path.unlink()
    if conflicts:
        raise ValueError("Свои настройки OpenVPN в " + directory.name + ". Запрет применён не полностью")


def openvpn(root: Path, rows: list[dict[str, Any]], blocked: set[str], policies: dict | None,
            *, run: Callable[..., str], disconnect: Callable[[Path, set[str]], None]) -> None:
    base = root / "etc/openvpn/server"
    if base.resolve() != base:
        raise ValueError("Нестандартный путь OpenVPN")
    valid = [r for r in rows if r["source"] == "openvpn" and r["certificate_record"] == "V"]
    denied_by_mode: dict[str, dict[str, str]] = {"az": {}, "vpn": {}}
    for r in valid:
        for key in registry.profile_modes(r):
            if r["ref"] in blocked or key in ((policies or {}).get(r["ref"]) or {}).get("disabled_modes", []):
                name = r["name"]
                if (not name or name == "DEFAULT" or not re.fullmatch(r"[a-zA-Z0-9_.@-]+", name)
                        or sum(x["name"] == name for x in valid) != 1):
                    raise ValueError("Неоднозначное имя OpenVPN")
                denied_by_mode[key][name] = r["ref"]
    sockets = []
    errors = []
    for key, mode, folder in (("az","antizapret","ccd"), ("vpn","vpn","ccd2")):
        denied = denied_by_mode[key]
        if denied and not any((base/(mode+"-"+p+".conf")).exists() for p in ("udp","tcp")):
            errors.append("Нет штатных конфигураций OpenVPN " + mode)
        try:
            ccd(base / folder, denied)
        except (ValueError, OSError) as exc:
            errors.append(str(exc))
        for proto in ("udp","tcp"):
            unit = mode+"-"+proto
            config = base/(unit+".conf")
            if not config.exists() or not denied:
                continue
            lines = [line.split("#")[0].split() for line in config.read_text().splitlines()]
            address = "/run/openvpn-server/"+unit+".sock"
            if ([x[1:] for x in lines if x[:1] == ["client-config-dir"]] not in
                    ([[folder]], [["/etc/openvpn/server/"+folder]])
                    or ["management", address, "unix"] not in lines):
                errors.append("Нестандартный OpenVPN " + unit)
                continue
            path = root/address[1:]
            if not path.exists() and root == Path("/") and (root/"run/systemd/system").is_dir():
                try:
                    run("systemctl", "is-active", "openvpn-server@"+unit)
                except ValueError:
                    continue
                errors.append("Нет сокета " + unit)
            sockets.append((path, base / folder, denied))
    for path, directory, denied in sockets:
        try:
            # Never disconnect a name we cannot safely keep suspended.
            effective = {name for name, ref in denied.items()
                         if directory.resolve() == directory and owned(directory/name)
                         and (directory/name).read_bytes() == marker(ref)}
            disconnect(path, effective)
        except (OSError, ValueError):
            errors.append("Проверьте сокет " + path.name)
    if errors:
        raise ValueError(", ".join(errors))
