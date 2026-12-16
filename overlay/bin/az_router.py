"""Read-only router exports. Input credentials are always verified by az_share."""
import ipaddress
import re
from collections.abc import Callable
from pathlib import Path

Reader = Callable[[Path, str], bytes]

VENDORS = {"mikrotik": "MikroTik / RouterOS", "openwrt": "OpenWrt", "tplink": "TP-Link"}
GATEWAY = ("route 0.0.0.0 128.0.0.0 net_gateway", "route 128.0.0.0 128.0.0.0 net_gateway")


def compatible(vendor: str, version: str) -> bool:
    return vendor in VENDORS and (version in ("wg", "ovpn") or
                                  vendor == "openwrt" and version in ("1.5", "2.0", "3.1"))


def hint(vendor: str, version: str, mode: str) -> str:
    if vendor == "mikrotik":
        if version == "ovpn":
            return "RouterOS 7.19/7.20+ · импорт UDP с сертификатами, peer DNS и маршрутами сервера"
        return "RouterOS 7 с wg-import · проверьте peer, DNS, статические маршруты и NAT"
    if vendor == "openwrt":
        if version == "ovpn":
            return "LuCI · luci-app-openvpn и openvpn-openssl · проверьте DNS и зону файрвола"
        if version == "wg":
            return "LuCI · luci-proto-wireguard · маршруты AllowedIPs и DNS"
        return f"LuCI · нужен совместимый с AWG {version} модуль ядра, tools и luci-proto-amneziawg"
    if version == "ovpn" and mode == "az":
        return "VPN Client · OpenVPN UDP с поддержкой net_gateway · выберите устройства LAN"
    if version == "wg":
        return "VPN Client · WireGuard IPv4 · проверьте PresharedKey, DNS и маршруты AllowedIPs"
    return "VPN Client · проверьте поддержку протокола в вашей прошивке и выберите устройства LAN"


def tplink_routes(root: Path, read: Reader) -> list[str]:
    """Use only the current server's routes. Never paste arbitrary file contents."""
    az = "root/antizapret/"
    setup = read(root, az + "setup").decode()

    def setting(key: str, default: str = "") -> str:
        values = re.findall(r"(?m)^" + key + r"=(.*)$", setup)
        if len(values) > 1 or (not values and not default):
            raise ValueError("Проверьте подсети AntiZapret")
        return (values[0].strip().strip("'\"") if values else "") or default

    client, fake = (setting("ALTERNATIVE_"+k+"_IP") for k in ("CLIENT", "FAKE"))
    if client not in ("y", "n") or fake not in ("y", "n"):
        raise ValueError("Неизвестный вариант подсети")
    first = setting("CLIENT_IP", "172") if client == "y" else "10"
    prefix = setting("FAKE_IP", "198.18") if fake == "y" else first+".30"
    network = ipaddress.IPv4Network(prefix+".0.0/15")
    gateway = ipaddress.IPv4Address(first+".29.0.1")
    if any(ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_reserved or ip.is_link_local
           for ip in (gateway, network.network_address)):
        raise ValueError("Проверьте адреса AntiZapret")
    try:
        server = read(root, "etc/openvpn/server/antizapret-udp.conf").decode()
    except FileNotFoundError:
        pass
    else:
        if (re.findall(r"(?m)^\s*server\s+(\S+)", server) != [first+".29.0.0"] or
                re.findall(r'(?m)^\s*push\s+"dhcp-option DNS ([^"]+)"', server) != [str(gateway)]):
            raise ValueError("Подсеть или DNS OpenVPN не совпадают с настройками AntiZapret")
    head = [*GATEWAY, f"route {gateway} 255.255.255.255",
            f"route {first}.29.16.1 255.255.255.255", f"route {network.network_address} {network.netmask}"]
    try:
        lines = read(root, az+"result/tp-link-openvpn-routes.txt").decode("ascii").splitlines()
    except FileNotFoundError:
        # Compact variant documented by AntiZapret for firmware supporting server routes.
        return [*GATEWAY, f"route {first}.29.0.0 255.255.0.0", head[-1]]
    if lines[:len(head)] != head:
        raise ValueError("Маршруты TP-Link не совпадают с настройками AntiZapret")
    extra = []
    for line in lines[len(head):]:
        match = re.fullmatch(r"route ([0-9.]+) ([0-9.]+)", line)
        if not match:
            raise ValueError("Некорректный маршрут TP-Link")
        net = ipaddress.IPv4Network(match.groups())
        if net.prefixlen < 2 or str(net.netmask) != match[2]:
            raise ValueError("Недопустимый маршрут TP-Link")
        extra.append(net)
    if any(n.prefixlen < 2 for n in ipaddress.collapse_addresses(extra)):
        raise ValueError("Проверьте маршруты по умолчанию")
    return lines


def ovpn(vendor: str, mode: str, udp: bytes, root: Path, read: Reader) -> bytes:
    """Adapt only the verified UDP sibling, preserving embedded certificates."""
    lines = udp.decode("utf-8-sig").splitlines()
    if vendor == "mikrotik":
        # RouterOS uses a single remote. Keep its hostname and exact port.
        def directive(line: str) -> str:
            return (line.split() or [""])[0].removeprefix("--").lower()

        remote = next((line for line in lines if directive(line) == "remote"), None)
        if not remote:
            raise ValueError("Нет адреса сервера UDP")
        lines = ["proto udp", " ".join(remote.split()[:3])] + [
            line for line in lines if directive(line) not in ("remote", "proto", "server-poll-timeout")
            and line.split()[:2] != ["setenv", "FRIENDLY_NAME"]]
    if vendor == "tplink" and mode == "az":
        lines = tplink_routes(root, read) + lines
    if vendor == "openwrt":
        lines.insert(0, "pull-filter ignore block-outside-dns")
    return ("\n".join(lines)+"\n").encode()


def wg(vendor: str, raw: bytes) -> bytes:
    if vendor != "tplink":
        return raw
    # TP-Link's native importer is IPv4-only. Never strip a required PSK.
    lines = []
    for line in raw.decode().splitlines():
        key, _, value = line.partition(" = ")
        if key == "MTU":
            continue
        if key in ("AllowedIPs", "DNS"):
            addresses = [s for s in value.split(", ") if ":" not in s]
            if not addresses:
                raise ValueError("Нужен IPv4")
            line = key + " = " + ", ".join(addresses)
        if key == "Endpoint" and value.count(":") != 1:
            raise ValueError("Не поддерживается IPv6")
        lines.append(line)
    return ("\n".join(lines)+"\n").encode()


MIKROTIK_ROUTES = "mikrotik-routes"


def mikrotik_routes(root: Path, read: Reader, wg: bytes) -> bytes | None:
    """Return canonical split routes only when the server table matches this WG key's network."""
    try:
        table = read(root, "root/antizapret/result/mikrotik-wireguard-routes.txt").decode("ascii")
        values = dict(line.split(" = ", 1) for line in wg.decode().splitlines() if " = " in line)
        gateway = ipaddress.IPv4Address(values["DNS"])
        interface = ipaddress.IPv4Interface(values["Address"])
        if gateway == interface.ip:
            return None
        peer = ipaddress.IPv4Network(f"{interface.ip}/24", strict=False)
        if gateway != peer.network_address + 1:
            return None
        routes = {ipaddress.IPv4Network(s) for s in values["AllowedIPs"].split(", ")}
        if not any(gateway in n for n in routes):
            return None
        expected = {net for net in routes if not net.subnet_of(peer)}
        if not expected or any(n.prefixlen < 2 for n in ipaddress.collapse_addresses(expected)):
            return None
        result = []
        for line in table.splitlines():
            match = re.fullmatch(r'/ip route add dst-address=([0-9./]+) gateway=([0-9.]+) '
                                 r'distance=1 comment="antizapret-wireguard"', line)
            if not match or match[2] != str(gateway):
                return None
            net = ipaddress.IPv4Network(match[1])
            expected.remove(net)
            result.append(f'/ip route add dst-address={net} gateway={gateway} distance=1 comment="antizapret-wireguard"')
        if not expected:
            return ("\n".join(result)+"\n").encode("ascii")
    except (OSError, KeyError, ValueError):
        pass
    return None
