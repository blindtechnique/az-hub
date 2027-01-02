"""Reviewed AntiZapret transition. Recovery also runs from a private, standalone copy."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import sys
import tempfile
import time

OLD = "caee9eb71f15b3ad6beba5a7a82769faa658e33f"
EARLIER = "f85b39f23fccbe03b1cbe18770a20479a466b49f"
PREVIOUS = "57031f4245e82c53e20c1438b50f8e28c0e8fb32"
REDIRECT_REV = "9e3a6261e2b40e37f8edd8df42ea037a6a13f9c4"
IPV6_REV = "52666ec856656ab6be36fa7147116dd1b8fd2dd1"
NEW = "8ebf3cfee61efd5b990b65d8458c22d9d23c8da3"
ROUTE_WARNING = ("⚠️ Ручное обновление AntiZapret может нарушить маршрутизацию. "
                 "Сохраните прежние подсети CLIENT IP и FAKE IP, DNS клиентов и настройки WARP.")
HOME = Path("/opt/antizapret-awg")
STATE = Path("var/lib/az-hub-base-update")
WATCH = "az-hub-base-recover.service"
WORKER = "az-hub-base-update"
BIN = HOME / "az_base_update.py"
AZ = "root/antizapret/"
RECEIPT = AZ + ".az-hub-managed"
DNS = "etc/knot-resolver/kresd.conf"
UNIT = "etc/systemd/system/antizapret.service"
WATCHDOG, CLIENT, PARSE, UPDATE = (AZ+k+".sh" for k in ("watchdog", "client", "parse", "update"))
OVPN = "etc/openvpn/server/"
CONNECT = OVPN+"scripts/client-connect.sh"
AZ_SERVERS = (OVPN+"antizapret-tcp.conf", OVPN+"antizapret-udp.conf")
IPV6_MARKER = b"setenv AZ_HUB_IPV6_PUSH 1\n"
IPV6_ADDRESS = b'push "ifconfig-ipv6 fdea:dead::2/64 fdea:dead::1"\n'
IPV6_ONLY = b'push "redirect-gateway ipv6 !ipv4"\n'
IPV6_ROUTES = (b'push "route-ipv6 ::/3"\n'
               b'push "route-ipv6 2000::/4"\n'
               b'push "route-ipv6 3000::/4"\n'
               b'push "route-ipv6 fc00::/7"\n')
VPN_ROUTE = b'push "redirect-gateway def1 bypass-dhcp"\n'
VPN_DUAL = b'push "redirect-gateway def1 bypass-dhcp ipv6"\n'
OVPN_CIPHERS = b'data-ciphers "AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305:AES-128-CBC:AES-192-CBC:AES-256-CBC"\n'
OVPN_DCO_ON = b'data-ciphers "AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305"\n'
OVPN_DCO_OFF = OVPN_CIPHERS + b"disable-dco\n"
# Initial installation and current target, before local DNS and WARP preservation.
# Keep the order stable: the standalone recovery journal numbers files in this order.
PINS = {
    WATCHDOG: (None, "95d5fa904820eefb552e259da0c51ccef7a5fd62c9376a8430c9d217936d4435"),
    CLIENT: ("36ffa9695057a26cfab52a09499afed4c5cc9ed5308e2f8526beac960f4c8c03",
             "b57838eef1856fd0b6124574582a24ebc95d897b57d86f2036c7541209019abf"),
    UPDATE: ("e3f8460ee1926913308de20120dfb8e011e61594e879b6216b01dafb785d257b",
             "e3f8460ee1926913308de20120dfb8e011e61594e879b6216b01dafb785d257b"),
    PARSE: ("b0b2cb36facb98edfabe4c4a31a2de69dec0f9df0364f642b95b7519250345ce",
            "1d48327cc5805854a85a4f48b47549017519e59491e51bd7ee0db0913a670a6f"),
    DNS: ("114356e23388b991066c1eea9defd8930d3df26c660a8e0749d2bffaafbc8931",
          "dc906b2bb527092f84ec85a08dc7235834cd32df308e15fdcb73b074e90b76fb"),
    UNIT: ("ce6f8b495dde6b8246e89f83793aab0f615cac38073ee2f14d5542cf3a1ba45f",
           "7c67349fd0ff4804a9cb4d8f0efa87ed9e45754e3de8100b93f50861ca05d5d7"),
    # Install the dual-generation hook before editing the server configurations.
    CONNECT: ("1a9def30b7d4d95f12967297e8b99464da699bb69599218eca54a4a59433e314",
        "cc5126616c7ae057b66faa0dc11c49eea3074b3bf5f2bc006dd125a37006486a"),
    OVPN+"antizapret-tcp.conf": ("1964fbbd2b0a3bc1c938bb86e3bcad1979282d7201977cb5c4bca75204e15b2b",
        "089d35b0ba0e6bcf105722629b33bc69971ec8284b8739f88d603f0380b45ade"),
    OVPN+"antizapret-udp.conf": ("253d1ee6ae72b41f800d963be6bd4d4f30d707b2452c1fb5b6374fb6b9d605bb",
        "4e08ba38638041e2d34915b63ad06cb3670bd9c68061b145ae921a7d94227bfb"),
    OVPN+"vpn-tcp.conf": ("8389ea37632623bd7fec85476ad178b76c5f14713a1c0ae2c3ed3df9b8600ec2",
        "ab79b43cfc859ed8840851b800948c754f74a7a89012d3f5ab81d2d8c2b28bc5"),
    OVPN+"vpn-udp.conf": ("ed8b393b3d6313261d9b7be977408504cf2966e32523876e22853f293b7d1223",
        "9b7311ec2427bd5753a0ad2d4b4c1e9d084a2d6ad632849ad7c3c37e17b334ad"),
}
LOCAL = {UPDATE: "3939fe51c316b80107ceb9b78a197f10d88582397697cb4129bce0c02e0b8d81",
         CONNECT: "9b442d5133f9a0a69e208bd567d32a48f76e0a061223bd474eed1f69f1f0eaef",
         PARSE: "cf1193d2ab3bbf44301043c6ccb5fc43c7ff189e72a058e346c8b15e4ec2dbda"}
# A stock list refresh can advance parse.sh independently of the rest of the base.
EARLIER_PARSE = "f20c7c3bd2e06deca529e9e82e21e764f71e97f9053b5f1c38d6d04bb63979f3"
EARLIER_LOCAL_PARSE = "cc7fcacd3595edd2958c1eb6fcb21b93a3e4d4c061d4732213614d1bdaec0082"
PREVIOUS_PARSE = "91720483d85d3685f577563fec0fef5610d7e9e024db825e011f3f324d6c4415"
PREVIOUS_LOCAL_PARSE = "b482dc439dd5bb720d17dd835764f77b52e2ab61612805823cd3c81248908136"
GUARDED_UPDATE = "99fc22ea323f3e24658b150b062f44640becd6a6d5b1e1de7764a3d2a6936d2d"
PRIOR_GUARDED_INITIAL = "2c8eabd375478277061edec4772b44b081332dd1b5f17f408424504f7d3c4ee4"
PRIOR_GUARDED_PARSE = "c9660a8dcdb05aa7c7b4e97e6fa207554fa06165e02cffe8b1edd7ba3507104a"
GUARDED_INITIAL_PARSE = "0a26ce45b0408a1788f83c05fa1d7a81acf5b79a0c6fedbf5a961c701452cd98"
IPV6_WATCHDOG = "6982a197c67b39b9bea1b87ad5d73aa703f325bd731f7c3ddfd597b4d348db52"
IPV6_PARSE = "4098c9335450ea3739e57b1e1eec006c6243ee2782795b1f071f34dfaaf7b497"
IPV6_LOCAL_PARSE = "a7f3aa8d2ed1c030635922b612ed82f229c371ad369698e041bf085b6a04a0cd"
IPV6_GUARDED_PARSE = "14ee877c830f433aaedd93c163df68c935502379c00dc0dce21e95db0c5ffd42"
GUARDED_PARSE = "61a2bd3eeab4d6a582c6db82a012aa531ff6d64a7042c25f126c4018e1de24cd"
OLD_RESOLVERS = "28d3848079db20191ae0a3d81852324c34139dd911cfbced0c1c919ef2832b37"
NEW_RESOLVERS = "3b813a07cbec122a87940ca13124e58a036b7be30b959d341f52dc7e2f817273"
# The stock global 10. -> 172. substitution also rewrote a public
# Control D upstream. Recognize only the two exact installer outputs.
OLD_ALT_RESOLVERS = "69d2a9a75af91ae53b3f81096a617f603eed814023bdd594b07852744e472381"
NEW_ALT_RESOLVERS = "34693c94fc3f161185b4f15ee3a5b8424cf005ce12103c103090302d59735212"
PASS_RULE = b"policy.PASS = function(state, _)\n\treturn nil\nend"
COMMON = {"up.sh": "03269e69693f3fe9cb233190665c81a08ad08ad9d3d7467f5f0fbe0e427df157",
          "down.sh": "207b12d1821ffecc2b75ae9cf262e5ca8d6cacfd6cd5f8cd6f0bad8361853a18",
          "doall.sh": "0aae03bf23ca959318eaabe58a6d656e4186e0fa9a4768286a0fea1337f85489"}
LIMIT = 2 * 1024 * 1024
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "LC_ALL": "C.UTF-8"}


class Stop(ValueError):
    """Only operator-facing messages. Never include the contents of a file."""


def check(ok, text="Проверка обновления AntiZapret не пройдена."):
    if not ok:
        raise Stop(text)


def digest(raw):
    return hashlib.sha256(raw).hexdigest() if raw is not None else None


def read(path):
    check(path.resolve() == path, "Небезопасный путь к файлу.")
    if not path.exists():
        return None
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= LIMIT
          and info.st_uid == os.geteuid() and not info.st_mode & 0o7022,
          "Проверьте права файла " + path.name)
    return path.read_bytes()


def sync(folder):
    fd = os.open(folder, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, raw, mode=0o600, gid=None):
    if raw is None:
        path.unlink()
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            try:
                tmp.write(raw)
                tmp.flush()
                if gid is not None:
                    os.fchown(tmp.fileno(), -1, gid)
                os.fchmod(tmp.fileno(), mode)
                os.fsync(tmp.fileno())
                os.replace(tmp.name, path)
            finally:
                Path(tmp.name).unlink(missing_ok=True)
    sync(path.parent)


def snapshot(path):
    raw = read(path)
    if raw is None:
        return None, [None, 0o755, os.getegid()]
    info = path.stat()
    return raw, [digest(raw), stat.S_IMODE(info.st_mode), info.st_gid]


def dns_bindings(raw):
    """Preserve resolver selectors, listeners and client views, including their order."""
    return [line.strip() for line in raw.splitlines() if re.match(
        rb"^\s*(?:local\s+\w*dns\w*\s*=|net\.listen\s*\(|view:addr\s*\()", line, re.I)]


ALT_SELECTOR = re.compile(rb"(?m)^(local alternative_dns = )7( -- Alternative DNS)$")


def resolver_block(raw: bytes) -> bytes:
    """Only migrate the reviewed upstream() function, never individual address matches."""
    blocks = re.findall(rb"(?ms)^local function upstream\(dns\)\n.*?^end\n", raw)
    check(len(blocks) == 1 and digest(blocks[0]) in
          (OLD_RESOLVERS, NEW_RESOLVERS, OLD_ALT_RESOLVERS, NEW_ALT_RESOLVERS),
          "Список резолверов Knot Resolver изменён вручную. Сверьте функцию upstream в kresd.conf.")
    if digest(blocks[0]) in (OLD_RESOLVERS, OLD_ALT_RESOLVERS):
        # 7 previously meant OpenNIC. A custom binding of 7 must never
        # silently start using Dagami. Only migrate the stock selector.
        rest = ALT_SELECTOR.sub(b"", raw)
        check(len(ALT_SELECTOR.findall(raw)) == 1 and not re.search(
            rb"(?i)(?:\w*dns\w*\s*=\s*[78]\b|upstream\s*\(\s*[78]\s*\))", rest),
            "Нестандартный выбор DNS. Проверьте прежний номер OpenNIC в kresd.conf.")
    else:
        check(not ALT_SELECTOR.search(raw), "Проверьте номер DNS альтернативных зон в kresd.conf.")
    return blocks[0]


def upgrade_dns(root: Path, directory: Path, before: bytes, stock: bytes) -> bytes:
    """Apply the exact resolver change, then merge earlier additions if still missing."""
    target = resolver_block(stock)
    check(digest(target) == NEW_RESOLVERS and PASS_RULE in stock)

    def migrate(raw: bytes) -> bytes:
        block = resolver_block(raw)
        if block == target:
            return raw
        return ALT_SELECTOR.sub(rb"\g<1>8\g<2>", raw.replace(block, target, 1))

    current = migrate(before)
    if PASS_RULE in current:
        return current
    old = migrate(fetch(root, DNS, 0))
    for key, value in (("current", current), ("old", old), ("new", stock)):
        atomic(directory/key, value)
    merged = sp.run(["git", "merge-file", "-p", "current", "old", "new"], cwd=directory,
                    stdout=sp.PIPE, env=ENV, timeout=15)
    lines = iter(merged.stdout.splitlines())
    check(not merged.returncode and PASS_RULE in merged.stdout
          and all(line in lines for line in current.splitlines()), "Конфликт настроек DNS. Установка отменена.")
    check(dns_bindings(current) == dns_bindings(merged.stdout),
          "При обновлении изменятся адреса или правила DNS. Установка отменена.")
    return merged.stdout


def ovpn_template(name: str, data: bytes) -> bytes:
    """Reverse installer options for read-only comparisons, preserving the actual IPv6 generation."""
    # Never use the normalized bytes as the file to install.
    port = b"50443" if Path(name).name.startswith("antizapret-") else b"50080"
    template = re.sub(rb"(?m)^port [0-9]{1,5}$", b"port "+port, data)
    template = re.sub(rb"(?m)^tun-mtu [0-9]{3,4}$", b"tun-mtu 1420", template)
    template = re.sub(rb"(?m)^#duplicate-cn$", b"duplicate-cn", template)
    template = re.sub(rb"(?m)^(verb |log-append |status )", rb"#\1", template)
    template = re.sub(rb"\b172\.(2[89])\.", rb"10.\1.", template)
    # Upstream openvpn-dco.sh rewrites the tail of all four configs.
    # Accept only its exact outputs for identification. The original bytes
    # remain part of the plan stamp, settings check and installed file.
    for tail in (OVPN_DCO_ON, OVPN_DCO_OFF):
        if template.endswith(tail):
            template = template.removesuffix(tail) + OVPN_CIPHERS
            break
    return template.replace(IPV6_MARKER + IPV6_ADDRESS, IPV6_ADDRESS, 1)


def uses_redirect(name: str, data: bytes | None) -> bool:
    return name in AZ_SERVERS and data is not None and IPV6_ONLY in data


def ovpn_generation(name: str, data: bytes | None) -> str:
    """Recognize only reviewed templates, including the stock installer's local substitutions."""
    if data is None:
        return "absent"
    if name == CONNECT:
        if digest(data) == LOCAL[CONNECT]:
            return "managed"
        template = data
    else:
        template = ovpn_template(name, data)
        # 9e3a626 differs from the target only in this exact push line.
        # Check the whole resulting template against the pinned target.
        if uses_redirect(name, template):
            template = template.replace(IPV6_ONLY, IPV6_ROUTES, 1)
        if IPV6_MARKER in data:
            check(digest(template) == PINS[name][1], "Проверьте настройки OpenVPN · " + Path(name).name)
            return "managed"
    sha = digest(template)
    check(sha in PINS[name], "Неизвестная версия или локальная правка OpenVPN · " + Path(name).name)
    return "old" if sha == PINS[name][0] else "stock"


def ovpn_settings(data: bytes) -> bytes:
    """Keep the original IPv4 routing, DNS, MTU, logging and access policy byte-for-byte."""
    return (data.replace(b"mode server\n", b"").replace(b"group nogroup\n", b"")
            .replace(IPV6_MARKER, b"").replace(IPV6_ADDRESS, b"").replace(IPV6_ONLY, b"")
            .replace(IPV6_ROUTES, b"").replace(VPN_DUAL, VPN_ROUTE))


def ovpn_upgrade(name: str, before: bytes, stock: bytes) -> bytes:
    generation = ovpn_generation(name, before)
    check(digest(stock) == PINS[name][1])
    if generation != "old":
        # Both stock and AZ Hub installations already have the correct hook.
        # Keep the running daemon's marker, DCO choice and all local options.
        check(uses_redirect(name, before))
        result = before.replace(IPV6_ONLY, IPV6_ROUTES, 1)
        check(ovpn_generation(name, result) == generation and not uses_redirect(name, result))
        check(ovpn_settings(result) == ovpn_settings(before), "Изменятся настройки OpenVPN.")
        return result
    if name == CONNECT:
        # Existing daemons read the hook on every connection, but their push
        # rules only at startup. The marker is local to each new server process.
        header, modern, custom = stock.split(b"\n\n")
        legacy = before.split(b"\n\n")[1]
        result = (header + b"\n\nif [[ $AZ_HUB_IPV6_PUSH == 1 ]]; then\n" + modern
                  + b"\nelse\n" + legacy + b"\nfi\n\n" + custom)
    else:
        anchor = b'push "block-outside-dns"\n'
        route = VPN_DUAL if VPN_ROUTE in before else IPV6_ROUTES
        result = (before.replace(b"mode server\n", b"").replace(VPN_ROUTE, b"")
                  .replace(anchor, anchor + IPV6_MARKER + IPV6_ADDRESS + route)
                  .replace(b"user nobody\n", b"user nobody\ngroup nogroup\n"))
        check(ovpn_settings(result) == ovpn_settings(before), "Изменятся настройки OpenVPN.")
    check(ovpn_generation(name, result) == "managed")
    return result


def client_dns(root, resolver, keep):
    """Check stored profiles against the local gateways before issuing an update ticket."""
    gateways = set()
    for path in keep:
        if path.startswith(("etc/wireguard/", "etc/amnezia/amneziawg/")) and path.endswith(".conf"):
            data = read(root/path) or b""
            for addr in re.findall(rb"(?im)^[ \t]*Address[ \t]*=[ \t]*([0-9.]+)", data):
                gateways.add(addr.decode())
    views = {v.decode() for v in re.findall(
        rb"""(?m)^[ \t]*view:addr\([^\n]*?kres\.str2ip\(['"]([0-9.]+)['"]\)""", resolver)}
    local, external = set(), set()
    count = 0

    def verify(value, routes=None):
        try:
            ip = ipaddress.ip_address(value.strip().decode("ascii"))
        except ValueError:
            raise Stop("Не удалось проверить адрес DNS в конфигурации клиента.") from None
        if not ip.is_private:
            external.add(str(ip))
            return
        check(str(ip) in gateways and str(ip) in views,
              "DNS клиента не совпадает с адресами серверных интерфейсов и правилами Knot Resolver.")
        if routes is not None:
            try:
                routed = any(ip in ipaddress.ip_network(cidr.strip().decode("ascii"), strict=False)
                             for line in routes for cidr in line.split(b",") if cidr.strip())
            except ValueError:
                routed = False
            check(routed, "В профиле WG/AWG нет маршрута к внутреннему DNS. Проверьте AllowedIPs.")
        local.add(str(ip))

    for path in sorted((root/"etc/openvpn/server").glob("*.conf")):
        if not re.fullmatch(r"(antizapret|vpn)-(tcp|udp)\.conf", path.name):
            continue
        data, meta = snapshot(path)
        keep[str(path.relative_to(root))] = [digest(ovpn_settings(data or b"")), *meta[1:]]
        for address, mask in re.findall(rb"(?m)^[ \t]*server[ \t]+([\d.]+)[ \t]+([\d.]+)", data or b""):
            try:
                gateways.add(str(ipaddress.ip_network((address.decode(), mask.decode()))[1]))
            except (ValueError, IndexError):
                raise Stop("Не удалось сверить подсеть OpenVPN для DNS.") from None
        for value in re.findall(rb"""(?im)^[ \t]*push\s+["']dhcp-option\s+DNS\s+([^"'\s]+)""", data or b""):
            verify(value)
    import az_paths
    clients = az_paths.data(root / "opt/antizapret-awg") / "clients"
    for folder in (AZ+"client/wireguard", AZ+"client/amneziawg", clients):
        for path in sorted((root/folder).glob("*/*.conf")):
            data, meta = snapshot(path)
            check(data, "Не удалось прочитать профиль WG/AWG для сверки DNS.")
            keep[str(path.relative_to(root))] = meta
            addresses = re.findall(rb"(?im)^[ \t]*DNS[ \t]*=[ \t]*([^#;\r\n]+)", data)
            routes = re.findall(rb"(?im)^[ \t]*AllowedIPs[ \t]*=[ \t]*([^#;\r\n]+)", data)
            check(addresses, "В выданном профиле WG/AWG не указан DNS. Проверьте настройки вручную.")
            for line in addresses:
                for value in set(line.split(b",")):
                    verify(value, routes)
            count += 1
    return f"DNS · профилей WG/AWG {count} · внутренних адресов {len(local)} · внешних {len(external)}"


def protected(root):
    paths = [AZ+"setup", "etc/amnezia/amneziawg/services.env", OVPN+"scripts/custom-client-connect.sh"]
    for directory in ("etc/wireguard", "etc/amnezia/amneziawg"):
        paths += sorted(str(p.relative_to(root)) for p in (root/directory).glob("*.conf"))
    return {key: snapshot(root/key)[1] for key in paths}


def identity(root):
    directory = root/AZ
    info = directory.lstat()
    check(directory.resolve() == directory and stat.S_ISDIR(info.st_mode)
          and info.st_uid == os.geteuid() and not info.st_mode & 0o022,
          "Проверьте владельца и права каталога AntiZapret.")
    return f"AZ Hub v1 {info.st_ino} ".encode()


def register(root, origin):
    check(origin in ("install", "adopt"))
    check(read(root/CLIENT) and read(root/AZ/"setup"), "Установка AntiZapret не завершена.")
    atomic(root/RECEIPT, identity(root) + origin.encode() + b"\n")


def installed_here(root: Path) -> bool:
    """Adoption grants the reviewed update only, never installation privileges."""
    marker = read(root/RECEIPT)
    return bool(marker and marker == identity(root) + b"install\n")


def guarded_update(data: bytes) -> bytes:
    """Keep the upstream list choices, not its destructive download directory reset."""
    check(digest(data) in (PINS[UPDATE][1], LOCAL[UPDATE]))
    choices = data[data.index(b"DO_IP="):data.index(b"echo 'Update AntiZapret")]
    sources = data[data.index(b"DOMAIN_LINK="):data.index(b"function download")]
    rules = data[data.index(b'if [[ -n "$DO_HOST"'):data.index(b"./custom-update.sh")]
    selection = (choices + sources + b'source ../setup\n'
                 + b"""function download { printf '%s\\0%s\\0' "$1" "$2"; }\n""" + rules)
    # Keep the resulting script standalone across reboots, uninstall and rollback.
    helper = Path(__file__).with_name("az_list_guard.py").read_bytes().replace(b"\r\n", b"\n")
    return (b"#!/bin/bash\nset -e\nexport LC_ALL=C\ncd /root/antizapret\n"
            b"echo 'Update AntiZapret VPN files:'\n"
            b"/usr/bin/python3 -IB - \"$@\" <<'AZ_LIST_GUARD'\n" + helper
            + b'\nmain(r"""\n' + selection + b'""")\n'
            + b'AZ_LIST_GUARD\n./custom-update.sh "$@" || true\n')


def dns_helper() -> bytes:
    return Path(__file__).with_name("az_dns_guard.py").read_bytes().replace(b"\r\n", b"\n")


def guarded_parser(data: bytes) -> bytes:
    """Keep list generation and WARP intact. Publish all six zones after validation."""
    check(digest(data) in (PINS[PARSE][0], LOCAL[PARSE]))
    pattern = (rb"(?m)^\t# [^\n]+\n\tif \[\[ -f result/([a-z0-9]+)\.rpz \]\] && ! diff -q [^\n]+\n"
               rb"\t\tcp [^\n]+\n\t\tmv [^\n]+\n\t\tsleep 5\n\tfi\n\n")
    check(re.findall(pattern, data) == [b"deny", b"deny2", b"deny3", b"proxy", b"warp", b"warp2"])
    data = re.sub(pattern, b"", data)
    start = data.rindex(b"\n\t# ", 0, data.index(b'\tif [[ "$CLEAR_DNS_CACHE"'))
    end = data.index(b"\nfi\n", start)
    return (data[:start] + b'\n\t/usr/bin/python3 -IB - "$CLEAR_DNS_CACHE" <<\'AZ_DNS_GUARD\' || exit 1\n'
            + dns_helper() + b"\nmain(sys.argv[1])\nAZ_DNS_GUARD" + data[end:])


def verified_parser(data: bytes) -> bytes:
    sha = digest(data)
    if sha in (GUARDED_INITIAL_PARSE, IPV6_GUARDED_PARSE, GUARDED_PARSE):
        return data
    expected = GUARDED_INITIAL_PARSE if sha in (PINS[PARSE][0], PRIOR_GUARDED_INITIAL) else GUARDED_PARSE
    if sha == PRIOR_GUARDED_PARSE:
        expected = IPV6_GUARDED_PARSE
    if sha in (PRIOR_GUARDED_INITIAL, PRIOR_GUARDED_PARSE):
        # A reviewed script already contains the guard. Replace only its body.
        marker = b"<<'AZ_DNS_GUARD' || exit 1\n"
        start = data.index(marker) + len(marker)
        end = data.index(b"\nmain(sys.argv[1])\nAZ_DNS_GUARD", start)
        result = data[:start] + dns_helper() + data[end:]
    else:
        result = guarded_parser(data)
    check(digest(result) == expected, "Не совпала проверенная версия защиты DNS.")
    sp.run(["bash", "-n"], input=result, check=True, env=ENV, timeout=10)
    return result


def verified_guard(data: bytes) -> bytes:
    if digest(data) == GUARDED_UPDATE:
        return data
    result = guarded_update(data)
    check(digest(result) == GUARDED_UPDATE, "Не совпала проверенная версия защиты списков.")
    sp.run(["bash", "-n"], input=result, check=True, env=ENV, timeout=10)
    return result


def inspect(root):
    marker = read(root/RECEIPT)
    check(marker and marker in (identity(root)+b"install\n", identity(root)+b"adopt\n"),
          "AntiZapret вне управления AZ Hub. Проверка версий и обновление списков доступны. "
          "Владелец сервера может проверить и принять базу через az-hub --base-update adopt.")
    return _review(root)


def needs_update(name: str, data: bytes | None, *, guarded: bool = False) -> bool:
    if name.startswith(OVPN):
        return ovpn_generation(name, data) == "old" or uses_redirect(name, data)
    if name == UPDATE and guarded:
        return digest(data) != GUARDED_UPDATE
    if name == PARSE and guarded:
        return digest(data) != GUARDED_PARSE
    if name == DNS:
        return not data or digest(resolver_block(data)) != NEW_RESOLVERS or PASS_RULE not in data
    return digest(data) != LOCAL.get(name, PINS[name][1])


def activation(changed) -> str:
    messages = []
    if any(name.startswith(OVPN) for name in changed):
        messages.append("Новые правила IPv6 вступят в силу при следующем запуске OpenVPN.")
    if any(name in changed for name in (DNS, UNIT, WATCHDOG)):
        messages.append("DNS и сторож WARP вступят в силу при следующей перезагрузке.")
    return " ".join(messages) or "Для этого обновления перезагрузка не нужна."


def _review(root):
    import az_setup_runner as review
    guarded = installed_here(root)
    keep = protected(root)
    check(keep[AZ+"setup"][0], "Файл настроек AntiZapret не найден.")
    cfg = review._local(root)
    check(not cfg.get("mismatch"), "Подсети AWG и AntiZapret не совпадают. Сначала проверьте настройки.")
    flags = [cfg.get("ALTERNATIVE_"+k+"_IP") for k in ("CLIENT", "FAKE")]
    check(all(f in ("y", "n") for f in flags), "Не удалось определить обе подсети AntiZapret.")
    setup = read(root/AZ/"setup")
    mtu = re.findall(rb"(?m)^WARP_MTU=([0-9]{4})[ \t]*$", setup)
    check(len(mtu) == 1 and 1280 <= int(mtu[0]) <= 1420, "Проверьте MTU WARP в настройках базы.")
    for name, sha in COMMON.items():
        check(digest(read(root/AZ/name)) == sha, "Непроверенная версия " + name)
    proxy = read(root/AZ/"proxy.py")
    check(proxy is not None and review._proxy_blob(proxy, cfg) == "d40b6ed4d868aec49e1444448417d015aa39667c", "Проверьте proxy.py и подсеть Fake IP.")
    raw, meta, changed = {}, {}, []
    repair_public_dns = False
    generations = set()
    for name, pins in PINS.items():
        raw[name], meta[name] = snapshot(root/name)
        sha = meta[name][0]
        if name.startswith(OVPN):
            generations.add(ovpn_generation(name, raw[name]))
            if name == CONNECT and raw[name] is not None:
                check(meta[name][1] & 0o001, "Скрипт подключения OpenVPN недоступен для исполнения.")
        elif name == DNS:
            check(raw[name] and b"local antizapret_dns" in raw[name] and b"view:addr(" in raw[name],
                  "Неизвестный формат kresd.conf.")
            repair_public_dns = digest(resolver_block(raw[name])) in (OLD_ALT_RESOLVERS, NEW_ALT_RESOLVERS)
            check(not repair_public_dns or flags[0] == "y", "Сверьте подсети и адреса резолверов в kresd.conf.")
        else:
            accepted = (*pins, LOCAL.get(name, pins[1]))
            if name == WATCHDOG:
                accepted += (IPV6_WATCHDOG,)
            if name == UPDATE and guarded:
                accepted += (GUARDED_UPDATE,)
            if name == PARSE:
                accepted += (EARLIER_PARSE, EARLIER_LOCAL_PARSE, PREVIOUS_PARSE, PREVIOUS_LOCAL_PARSE,
                             IPV6_PARSE, IPV6_LOCAL_PARSE)
                if guarded:
                    accepted += (PRIOR_GUARDED_INITIAL, PRIOR_GUARDED_PARSE, GUARDED_INITIAL_PARSE,
                                 IPV6_GUARDED_PARSE, GUARDED_PARSE)
            check(sha in accepted, "Неизвестная версия или локальная правка " + Path(name).name)
        if needs_update(name, raw[name], guarded=guarded):
            changed.append(name)
    redirects = {uses_redirect(name, raw[name]) for name in AZ_SERVERS}
    check(len(generations) == 1 and len(redirects) == 1,
          "Неполный комплект или разные версии файлов OpenVPN. Проверьте конфигурацию.")
    dns_line = client_dns(root, raw[DNS], keep)
    # A previous plan for the same upstream revision did not authorize a DNS guard.
    target = GUARDED_PARSE if guarded and PARSE in changed else None
    stamp = digest(json.dumps([NEW, meta, keep, digest(proxy), guarded, target], sort_keys=True).encode())
    lines = ["AntiZapret · " + NEW[:12], "CLIENT IP / FAKE IP · " + " / ".join(
        "альтернативный" if x == "y" else "стандартный" for x in flags), "MTU WARP · " + mtu[0].decode(), dns_line]
    if changed:
        if guarded and UPDATE in changed:
            lines.append("Защита списков · проверка загрузки до замены, в том числе по таймеру.")
        if guarded and PARSE in changed:
            lines.append("Защита DNS · проверка и поэтапная загрузка правил без перезапуска Knot Resolver.")
        if DNS in changed:
            lines.append("DNS · обновятся адреса RTComm и GeoHide. Выбор DNS сохранится. "
                         "OpenNIC для альтернативных зон теперь №8, Dagami автоматически не включается.")
            if repair_public_dns:
                lines.append("Исправление адреса Control D после замены подсети · 76.76.172.0 → 76.76.10.0.")
        if WATCHDOG in changed:
            lines.append("При потере связи сторож WARP попробует поднять интерфейс даже при ошибке отключения.")
        lines += ["Файлы · " + ", ".join(Path(k).name for k in changed),
                  "Сначала проверим два зашифрованных архива. Клиенты и настройки сохранятся.",
                  "Списки продолжат обновляться. Код скриптов будет обновляться отдельно через AZ Hub.",
                  "Без перезапуска туннелей. " + activation(changed)]
    else:
        lines.append("Проверенное обновление уже применено.")
    return stamp if changed else None, lines, raw, meta, keep


def plan(root):
    stamp, lines = _plan(root)
    return stamp, [*lines, ROUTE_WARNING]


def _plan(root):
    if (root/STATE/"pending.json").exists():
        return None, ["Обновление не завершено. Проверьте результат восстановления."]
    try:
        return inspect(root)[:2]
    except Stop as exc:
        return None, [str(exc)]
    except OSError:
        return None, ["Не удалось прочитать файлы установленной базы."]


def fetch(root, name, index):
    sha = PINS[name][index]
    data = read(root/"var/cache/az-hub-base"/sha)
    if data is None:
        url = "https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/" + (OLD, NEW)[index] + "/setup/" + name
        data = sp.check_output(["curl", "-q", "-fsS", "--max-time", "25", "--max-filesize", str(LIMIT), url],
                               env=ENV, timeout=30)
    check(digest(data) == sha, "Контрольная сумма файла не совпала.")
    return data


def prepare(root, raw, directory):
    after = {}
    guarded = (UPDATE in raw or PARSE in raw) and installed_here(root)
    for name, before in raw.items():
        if not needs_update(name, before, guarded=guarded):
            after[name] = before
            continue
        if name == UPDATE and guarded:
            after[name] = verified_guard(before)
            continue
        if name == PARSE and guarded and digest(before) == LOCAL[PARSE]:
            after[name] = verified_parser(before)
            continue
        data = before if digest(before) == PINS[name][1] else fetch(root, name, 1)
        if name.startswith(OVPN):
            data = ovpn_upgrade(name, before, data)
        elif name == DNS:
            data = upgrade_dns(root, directory, before, data)
        elif name == PARSE:
            data = re.sub(rb"(?m)^sed -i .*WARP_MTU=.*1280.*\n", b"", data)
        elif name == UPDATE:
            data = re.sub(rb"(?m)^download \$(UPDATE|PARSE|DOALL)_PATH .*\n", b"", data)
        if name in LOCAL:
            check(digest(data) == LOCAL[name])
        if name == PARSE and guarded:
            data = verified_parser(data)
        if name.endswith(".sh"):
            sp.run(["bash", "-n"], input=data, check=True, env=ENV, timeout=10)
        after[name] = data
    return after


def save(directory, name, obj):
    data = json.dumps(obj, sort_keys=True).encode()
    check(len(data) <= LIMIT, "Журнал слишком велик.")
    atomic(directory/name, data)


def stage(root, directory, raw, meta, after, backup):
    # All undo bytes and the boot guard are durable before the first replacement.
    records = {}
    for i, key in enumerate(PINS):
        if raw[key] == after[key]:
            continue
        if raw[key] is not None:
            atomic(directory/str(i), raw[key])
        records[key] = [meta[key], [digest(after[key]), *meta[key][1:]]]
    check(records, "Нет изменений для установки.")
    save(directory, "pending.json", dict(files=records, backup=str(backup), target=NEW))


def replace(root, key, expected, raw):
    path = root/key
    check(snapshot(path)[1] == expected, "Файл изменился во время обновления · " + path.name)
    atomic(path, raw, *expected[1:])


def rollback(root):
    directory = root/STATE
    pending = read(directory/"pending.json")
    if not pending:
        return
    journal = json.loads(pending)
    records = journal["files"]
    check(journal["target"] in (EARLIER, PREVIOUS, REDIRECT_REV, IPV6_REV, NEW)
          and records and records.keys() <= PINS.keys())
    todo = []
    for i, key in reversed(list(enumerate(PINS))):
        if key not in records:
            continue
        old, new = records[key]
        current = snapshot(root/key)[1]
        if current == old:
            continue
        check(current == new, "Обнаружена сторонняя правка · " + Path(key).name)
        raw = read(directory/str(i)) if old[0] else None
        check(digest(raw) == old[0] and (raw or key == WATCHDOG), "Повреждена копия для отката.")
        todo.append((key, new, raw))
    for key, new, raw in todo:
        replace(root, key, new, raw)
    check(all(snapshot(root/k)[1] == old for k, (old, _) in records.items()))
    if root == Path("/"):
        reload_units()
    finish(directory, "Откат выполнен. Исходные файлы восстановлены.", journal["backup"])


def finish(directory, message, backup):
    report(directory, message, backup)
    atomic(directory/"pending.json", None)


def report(directory, message, backup=""):
    save(directory, "status.json", dict(message=message, backup=str(backup), time=int(time.time()),
                                        boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()))


def status(root):
    directory = root/STATE
    data = json.loads(read(directory/"status.json") or b"{}")
    if not data:
        if (directory/"pending.json").exists():
            return "Обнаружен незавершённый журнал. Проверьте восстановление."
        return "Обновление базы ещё не запускалось."
    message = data["message"]
    if data.get("boot") != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        if message.endswith("…") and not (directory/"pending.json").exists():
            message = "Подготовка прервана до изменения базы."
        elif " · установлено." in message:
            message = message.partition(" · установлено.")[0] + " · установлено. Сервер перезагружен."
    lines = [message, time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(data["time"]))]
    if data["backup"]:
        lines.append("Резервная копия · " + data["backup"])
    if (directory/"pending.json").exists():
        lines.append("Есть незавершённый журнал. При ошибке проверьте journalctl -u az-hub-base-update.")
    return "\n".join(lines)


def reload_units():
    sp.run(["systemctl", "daemon-reload"], check=True, timeout=45, env=ENV)


def guard(root, enable):
    units = root/"etc/systemd/system"
    unit = units/WATCH
    link = units/"sysinit.target.wants"/WATCH
    limits = """NoNewPrivileges=yes
ReadOnlyPaths=-/opt/antizapret-awg
LimitCORE=0
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectClock=yes
LockPersonality=yes
RestrictNamespaces=yes
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID
"""
    definition = f"""[Unit]
Description=AZ Hub - restore interrupted AntiZapret update
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target antizapret.service
ConditionPathExists=/{STATE}/pending.json

[Service]
Type=oneshot
UMask=0077
{limits}ExecStart=/usr/bin/python3 -IB /{STATE}/recover.py --recover
""".encode()
    # A previous release can leave its exact watcher during an interrupted update.
    legacy = definition.replace(limits.encode(), b"")
    previous = definition.replace(b"ReadOnlyPaths=-/opt/antizapret-awg\n", b"")
    check(read(unit) in (None, definition, previous, legacy), "Найден чужой файл службы восстановления.")
    check(not os.path.lexists(link) or (link.is_symlink() and link.readlink() == unit))
    if enable:
        atomic(root/STATE/"recover.py", Path(__file__).read_bytes())
        atomic(unit, definition, 0o644)
        link.parent.mkdir(exist_ok=True)
        if not link.is_symlink():
            link.symlink_to(unit)
        sync(link.parent)
        sync(units)
        reload_units()
    else:
        if link.is_symlink():
            atomic(link, None)
        if unit.exists():
            atomic(unit, None)
            reload_units()


def epoch(root, actor):
    if not actor:
        return "cli"
    from az_bot_components import manager
    return digest(json.dumps(manager(root, actor)).encode())


def launch(stamp, actor=0, grant="cli", *, wait=False):
    check(re.fullmatch("[0-9a-f]{64}", stamp))
    check((not actor and grant == "cli") or (actor > 0 and re.fullmatch("[0-9a-f]{64}", grant)))
    import hub_update

    cmd = ["systemd-run", "--quiet", "--collect", "--unit="+WORKER,
           "-p", "Type=exec", *hub_update.job_properties("base"), "-p", "TimeoutStopSec=150",
           "-p", f"ExecStopPost=/usr/bin/python3 -IB {BIN} --recover",
           *(["--wait"] if wait else []), "--", "/usr/bin/python3", "-IB", str(BIN),
           "--run", stamp, str(actor), grant, str(int(time.time()))]
    return sp.run(cmd, env=ENV, stdin=sp.DEVNULL, timeout=1200 if wait else 30).returncode


def idle():
    for unit in ("antizapret-update", "az-doall", "az-awg-update"):
        answer = sp.check_output(["systemctl", "show", "-p", "ActiveState", "--value", unit],
                                 env=ENV, timeout=10).strip()
        check(answer in (b"inactive", b"failed"), "Проверьте состояние службы " + unit + ".")
    check(not Path("/var/lib/az-hub/update/pending.json").exists(), "Завершите восстановление AZ Hub.")
    # Stock proxy.py uses python3 with the root user site enabled. -P excludes
    # the current directory while retaining the stock --user installation.
    check(not sp.run(["/usr/bin/python3", "-PB", "-c", "import dnslib"],
                     timeout=10, env=ENV).returncode, "AntiZapret не видит dnslib.")


def backup(lock):
    # Use the same encrypted pair and restore.txt verifier as the AZ Hub updater.
    try:
        path = sp.check_output(["/usr/bin/python3", "-IB", HOME/"components.pyz", "maintenance", "base-backup"],
                               env=ENV, timeout=600, pass_fds=(lock.fileno(),), text=True).strip()
    except sp.CalledProcessError as exc:
        if exc.returncode == os.EX_TEMPFAIL:
            raise Stop("Не удалось создать резервную копию. Другая операция удерживает блокировку. "
                       "Дождитесь её завершения, откройте план заново и повторите обновление AntiZapret.") from exc
        raise
    folder = Path(path)
    check(folder.parent == Path("/var/backups/az-hub") and folder.name.startswith("set-")
          and folder.is_dir() and not folder.is_symlink(), "Проверка комплекта резервных копий не прошла.")
    return folder


def run(root, lock, stamp, uid, grant, started):
    directory = root/STATE
    actor = int(uid)
    check(0 <= time.time()-int(started) <= 90 and epoch(root, actor) == grant, "Права или план устарели.")
    idle()
    token, _, raw, meta, keep = inspect(root)
    check(token and token == stamp, "Настройки изменились. Откройте план заново.")
    report(directory, "Проверка файлов AntiZapret…")
    after = prepare(root, raw, directory)
    check(epoch(root, actor) == grant, "Права изменились.")
    report(directory, "Создание резервных копий…")
    folder = backup(lock)
    report(directory, "Проверка настроек перед применением…", folder)
    with (root/"run/antizapret-client.lock").open("a") as clients:
        try:
            fcntl.flock(clients, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Stop("Резервная копия готова. Файлы клиентов AntiZapret заняты другой операцией. "
                       "Дождитесь её завершения, откройте план заново и повторите обновление.") from exc
        idle()
        check(inspect(root)[0] == stamp, "Настройки изменились. Откройте план заново.")
        guard(root, True)
        idle()
        check(epoch(root, actor) == grant, "Права изменились.")
        stage(root, directory, raw, meta, after, folder)
        report(directory, "Установка обновления AntiZapret…", folder)
        for key in PINS:
            if after[key] != raw[key]:
                check(epoch(root, actor) == grant, "Права изменились.")
                replace(root, key, meta[key], after[key])
        reload_units()
        check(all(snapshot(root/k) == (v, [digest(v), *meta[k][1:]]) for k, v in after.items()))
        final = inspect(root)
        check(final[4] == keep and final[0] is None, "Изменились настройки или конфиги.")
        check(epoch(root, actor) == grant, "Права изменились.")
        changed = {key for key in PINS if after[key] != raw[key]}
        finish(directory, "AntiZapret · " + NEW[:12] + " · установлено. " + activation(changed), folder)


def worker(root, args):
    directory = root/STATE
    directory.mkdir(mode=0o700, exist_ok=True)
    check(directory.resolve() == directory and directory.stat().st_uid == os.geteuid()
          and not directory.stat().st_mode & 0o077)
    sync(directory.parent)
    pending = directory/"pending.json"
    with (root/"run/az-hub-components.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args == ["--recover"]:
            if pending.exists():
                rollback(root)
            else:
                previous = json.loads(read(directory/"status.json") or b"{}")
                if previous.get("message", "").endswith("…"):
                    report(directory, "Операция прервана до изменения базы.", previous["backup"])
            guard(root, False)
            return
        check(len(args) == 5 and args[0] == "--run" and not pending.exists())
        report(directory, "Подготовка обновления…")
        try:
            run(root, lock, *args[1:])
        except Exception as exc:
            if pending.exists():
                rollback(root)
            else:
                previous = json.loads(read(directory/"status.json"))
                reason = str(exc) if isinstance(exc, Stop) else "Проверьте журнал az-hub-base-update."
                report(directory, "База не изменена. " + reason, previous["backup"])
            raise
        finally:
            if not pending.exists():
                guard(root, False)


def adopt(root):
    check(os.geteuid() == 0 and sys.stdin.isatty(), "Нужны root и интерактивный терминал.")
    check(not (root/STATE/"pending.json").exists(), "Сначала завершите восстановление AntiZapret.")
    current = identity(root)
    marker = read(root/RECEIPT)
    if marker in (current+b"install\n", current+b"adopt\n"):
        print("AntiZapret уже под управлением AZ Hub.")
        return
    review = _review(root)
    print("\n".join(review[1][:4]))
    print("Разрешить обновления кода AntiZapret через AZ Hub владельцу и суперадминам. "
          "Сейчас код и настройки базы останутся прежними.")
    started = time.monotonic()
    check(input("Для подтверждения введите ПРИНЯТЬ · ").strip() == "ПРИНЯТЬ", "Отменено.")
    with (root/"run/az-hub-components.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check(time.monotonic()-started <= 120 and not (root/STATE/"pending.json").exists()
              and current == identity(root) and marker == read(root/RECEIPT) and _review(root) == review,
              "План устарел или база изменилась. Повторите проверку.")
        register(root, "adopt")
    print("AntiZapret принят под управление AZ Hub. Обновление запускается отдельно.")


def cli(root, action):
    if action == "status":
        print(status(root))
        return
    if action == "recover":
        worker(root, ["--recover"])
        print(status(root))
        return
    check(not (root/STATE/"pending.json").exists(), "Проверьте az-hub --base-update status.")
    print(ROUTE_WARNING)
    if action == "adopt":
        return adopt(root)
    stamp, lines = inspect(root)[:2]
    print("\n".join(lines))
    if action == "apply" and stamp:
        started = time.monotonic()
        if not sys.stdin.isatty() or input("Введите ОБНОВИТЬ для продолжения · ").strip() != "ОБНОВИТЬ":
            raise SystemExit("Отменено.")
        check(time.monotonic()-started <= 120, "План устарел.")
        rc = launch(stamp, wait=True)
        print(status(root))
        raise SystemExit(rc)


if __name__ == "__main__":
    os.umask(0o077)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    worker(Path("/"), sys.argv[1:])
