"""Read verified profile material and build representations without changing a grant."""
import base64
from datetime import datetime, timezone
import hashlib
import ipaddress
import re
import secrets
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

import az_clients as registry
import az_router

Record = dict[str, Any]
MODES = {"az": "AntiZapret", "vpn": "Полный VPN", "both": "AntiZapret + полный VPN"}
LIMIT = 2 * 1024 * 1024
ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RuntimeError, subprocess.SubprocessError)


def require(ok: object, message: str = "Профиль недоступен или изменился") -> None:
    if not ok:
        raise ValueError(message)


def read(root: Path, path: str | Path, limit: int = LIMIT) -> bytes:
    path = root / path
    require(path.resolve() == path and stat.S_ISREG(path.stat().st_mode))
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    require(0 < len(value) <= limit)
    return value


PRESET_FILES = {"default": "standard", "testa": "quic", "testb": "dns", "testc": "random"}
AWG_FORMATS = ("am", "awg")
PRESET_VERSIONS = ("2.0", "3.1")
AWG_APPS = ("both", "awg", "amnezia")
WG_FORMATS = ("wg", *AWG_FORMATS)


def openssl(data: bytes, *args: str) -> bytes:
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True, timeout=2).stdout


def check_wg(text: str, row: Record, mode: str) -> None:
    # Derive the public key from the exact bytes being served. Never trust a filename.
    require(len(re.findall(r"(?im)^\s*\[peer\]\s*$", text)) == 1)
    keys = re.findall(r"(?im)^\s*PrivateKey\s*=\s*(\S+)[ \t]*$", text)
    require(len(keys) == 1)
    private = base64.b64decode(keys[0], validate=True)
    require(len(private) == 32)
    der = bytes.fromhex("302e020100300506032b656e04220420") + private
    pub = openssl(der, "pkey", "-inform", "DER", "-pubout", "-outform", "DER")
    key = base64.b64encode(pub[-32:]).decode()
    require(registry.fingerprint(row["source"], key) == row["ref"])
    routes = re.findall(r"(?im)^[ \t]*AllowedIPs[ \t]*=(.+)$", text)
    require(routes)
    if mode == "az":
        networks = [ipaddress.ip_network(v.strip(), strict=False)
                    for route in routes for v in route.split(",") if v.strip()]
        require(networks)
        v4 = (n for n in networks if isinstance(n, ipaddress.IPv4Network))
        v6 = (n for n in networks if isinstance(n, ipaddress.IPv6Network))
        require(all(n.prefixlen for n in ipaddress.collapse_addresses(v4)))
        require(all(n.prefixlen for n in ipaddress.collapse_addresses(v6)))


def public_ip(value: str) -> str:
    """Keep the same address rules in the controller and the isolated page service."""
    ip = ipaddress.IPv4Address(value)
    require(str(ip) == value and not ip.is_multicast and not ip.is_reserved
            and (ip.is_global or any(ip in ipaddress.ip_network(net) for net in
                                     ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))))
    return str(ip)


def _reserve_timeouts(lines: list[bytes], options: dict[bytes, list[int]], host: bytes) -> bool:
    """Shorten only the stock client defaults on the copy with a usable second address."""
    if options.keys() & {b"config", b"connect-timeout", b"connect-retry", b"connect-retry-max",
                         b"remote-random", b"management-query-remote", b"auth-retry"}:
        return False
    expected = (b"client", b"dev tun", b"nobind", b"remote-cert-tls server",
                b"server-poll-timeout 10", b"resolv-retry infinite")
    for default in expected:
        indexes = options.get(default.split()[0], [])
        if len(indexes) != 1 or lines[indexes[0]].strip().split() != default.split():
            return False
    poll = options[b"server-poll-timeout"][0]
    lines[poll] = lines[poll].replace(b"10", b"2")
    if not re.fullmatch(rb"[0-9.]+", host):
        dns = options[b"resolv-retry"][0]
        lines[dns] = lines[dns].replace(b"infinite", b"3")
    return True


def with_reserve(raw: bytes, group: Record, ref: str, *, root: Path | None = None) -> bytes:
    """Render a copy after validating the original file and its grant. Never change inline blocks."""
    via = None
    if root is not None:
        import az_entrypoints
        via = az_entrypoints.relay(root)
    policy = group.get("reserve_dial") or {}
    standby = None
    if policy and policy.get("client") == group.get("client_id") and ref in policy.get("refs", ()):
        try:
            standby = public_ip(policy["ip"]).encode("ascii")
        except (ValueError, TypeError, KeyError):
            pass
    # A relay reaches the same server. An inactive standby can reject authentication,
    # so it must remain behind every route to the primary.
    if via and via["host"].encode("ascii") != standby:
        raw = _extra(raw, via["host"].encode("ascii"), via["ports"])
    return _extra(raw, standby) if standby else raw


def _extra(raw: bytes, ip: bytes, ports: Record | None = None) -> bytes:
    if ports is not None and re.search(rb"(?im)^[ \t]*(?:--)?(?:config|management-query-remote|remote-random)\b", raw):
        return raw
    # Do not reinterpret per-connection scripts, client proxies or non-stock syntax.
    if re.search(rb"(?im)^[ \t]*(?:<connection>|(?:http-proxy|socks-proxy|remote-random-hostname)\b)", raw):
        return raw
    block = b""
    endpoints = []
    options: dict[bytes, list[int]] = {}
    lines = raw.splitlines(keepends=True)
    for index, line in enumerate(lines):
        text = line.removeprefix(b"\xef\xbb\xbf").strip()
        if block:
            if text.lower() == block:
                block = b""
            continue
        if re.fullmatch(rb"<[a-zA-Z0-9_-]+>", text):
            block = b"</" + text[1:].lower()
            continue
        if not text or text.startswith((b"#", b";")):
            continue
        options.setdefault(text.split(None, 1)[0].removeprefix(b"--").lower(), []).append(index)
        # remote-cert-tls and remote-cert-ku are distinct directives.
        if not re.match(rb"(?i)remote(?:\s|$)", text):
            continue
        cmd = re.fullmatch(rb"(?i)remote\s+([a-z0-9_.-]+)(?:\s+([0-9]{1,5})(?:\s+(udp[46]?|tcp[46]?(?:-client)?))?)?(?:\s+[#;].*)?", text)
        if not cmd:
            return raw
        host, port, proto = cmd.groups()
        if port and not 1 <= int(port) <= 65535:
            return raw
        endpoints.append((index, host, port, proto))
    if block or not endpoints:
        return raw
    default_proto = b""
    if ports is not None and b"proto" in options:
        if len(options[b"proto"]) != 1:
            return raw
        match = re.fullmatch(rb"(?i)(?:--)?proto\s+(udp4?|tcp4?(?:-client)?)(?:\s+[#;].*)?",
                             lines[options[b"proto"][0]].strip())
        if match:
            default_proto = match[1]
    existing = {(port, proto) for _, host, port, proto in endpoints if host == ip}
    extra = []
    for port, proto in dict.fromkeys((p, t) for _, _, p, t in endpoints):
        if (port, proto) in existing:
            continue
        if ports is not None:
            transport = proto or default_proto
            if not port or not transport or b"6" in transport or int(port) not in ports[transport[:3].decode().lower()]:
                continue
        extra.append(b" ".join(part for part in (b"remote", ip, port, proto) if part))
    if not extra:
        return raw
    host = endpoints[0][1]
    stock = (len(options[b"remote"]) == len(endpoints)
             and all(h == host and port and proto in (b"udp4", b"tcp4") for _, h, port, proto in endpoints)
             and _reserve_timeouts(lines, options, host))

    def insert_after(index: int, added: list[bytes]) -> None:
        newline = b"\r\n" if lines[index].endswith(b"\r\n") else b"\n"
        lines[index] = lines[index].rstrip(b"\r\n") + newline + newline.join(added) + newline

    if ports is not None and stock:
        # Try one confirmed relay immediately after the first direct attempt.
        insert_after(endpoints[0][0], [extra.pop(0)])
    if extra:
        insert_after(endpoints[-1][0], extra)
    return b"".join(lines)


def check_openvpn(root: Path, text: str, row: Record) -> None:
    def block(tag: str) -> bytes:
        found = re.findall(r"(?is)<" + tag + r">\s*(.*?)\s*</" + tag + ">", text)
        require(len(found) == 1)
        return found[0].encode() + b"\n"

    ca = read(root, "etc/openvpn/easyrsa3/pki/ca.crt")
    cert = block("cert")
    require(text.count("-----BEGIN CERTIFICATE-----") == 2)
    require(len(re.findall(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----", text)) == 1)
    serial = openssl(cert, "x509", "-noout", "-serial").decode().strip().split("=")[1]
    require(int(serial, 16) == int(row["serial"], 16))
    require(openssl(cert, "x509", "-noout", "-pubkey") ==
            openssl(block("key"), "pkey", "-passin", "pass:", "-pubout"))
    require(openssl(block("ca"), "x509", "-outform", "DER") == openssl(ca, "x509", "-outform", "DER"))
    openssl(cert, "verify", "-purpose", "sslclient", "-trusted", str(root / "etc/openvpn/easyrsa3/pki/ca.crt"))


def stock_file(root: Path, tree: str, mode: str, name: str, suffix: str, *, udp: bool = False) -> bytes:
    service = "antizapret" if mode == "az" else "vpn"
    stem = service + "-" + name.removeprefix("antizapret-").removeprefix("vpn-")
    folder = root / "root/antizapret/client" / tree / service
    if udp:
        require(tree == "openvpn" and mode in ("az", "vpn"))
        folder = folder.with_name(service + "-udp")
        suffix = "-udp" + suffix
    paths = [p for p in folder.glob(stem + "*" + suffix)
             if re.fullmatch(re.escape(stem) + r"(?:-\([^/]+\))?" + re.escape(suffix), p.name)]
    if tree == "wireguard":
        paths += [p for p in folder.glob(stem + "*-wg.conf")
                  if re.fullmatch(re.escape(stem) + r"(?:-\([^/]+\))?-wg\.conf", p.name)]
    require(len(paths) == 1)
    return read(root, paths[0])


KEENETIC = "keenetic"
KEENETIC_HEADER = ("pull-filter ignore block-outside-dns", "route 1.1.1.1", "route 8.8.8.8")


ROUTER_VERSION = {"wg": "WG", "1.5": "AWG 1.5", "2.0": "AWG 2.0", "3.1": "AWG 3.1"}
ROUTER_OS = {"wg": "WireGuard", "1.5": "5.1.1+ · ASC", "2.0": "5.1.1+ · ASC", "3.1": "5.2 Beta 1+ · ASC 3.1"}


def router_wg(row: Record, fmt: str, mode: str, raw: bytes) -> tuple[str, bytes]:
    """Normalize one verified WG or AWG profile for import on a router."""
    version = {"wg": "wg", "am": "1.5"}.get(fmt, row.get("version"))
    require(fmt in WG_FORMATS and version in ROUTER_VERSION and mode in ("az", "vpn"))
    if not isinstance(version, str):
        raise ValueError("Неизвестная версия профиля")
    interface: dict[str, str] = {}
    peer: dict[str, str] = {}
    section = None
    for line in raw.decode("utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[Interface]" and section is None:
            section = interface
        elif line == "[Peer]" and section is interface:
            section = peer
        else:
            k, sep, v = line.partition("=")
            k, v = k.strip(), v.strip()
            if section is None:
                raise ValueError("Профиль недоступен или изменился")
            require(sep and k not in section and v and v.isprintable())
            section[k] = v

    fields = {"Address", "PrivateKey", "DNS"}
    require(fields <= interface.keys())
    allowed_fields = fields | {"MTU"}
    if version != "wg":
        asc = set("Jc Jmin Jmax S1 S2 H1 H2 H3 H4".split())
        if version != "1.5":
            asc.update(("S3", "S4"))
        require(asc <= interface.keys())
        allowed_fields |= asc | {"I1", "I2", "I3", "I4", "I5"}
        if version == "3.1":
            allowed_fields.update(("HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime",
                                   "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout",
                                   "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"))
            require("RandomTrailers" in interface or "DisableCookies" in interface)
    require(interface.keys() <= allowed_fields)
    require({"Endpoint", "PublicKey", "AllowedIPs"} <= peer.keys() <=
            {"Endpoint", "PublicKey", "AllowedIPs", "PresharedKey", "PersistentKeepalive"})
    for key in (interface["PrivateKey"], peer["PublicKey"], peer.get("PresharedKey")):
        if key is not None:
            require(len(base64.b64decode(key, validate=True)) == 32)
    require(ipaddress.ip_interface(interface["Address"]).version == 4)
    host, _, port = peer["Endpoint"].rpartition(":")
    require(host and not any(c.isspace() for c in host) and port.isdecimal() and 0 < int(port) <= 65535)
    # The mobile importer wants a DNS pair. NDMS only needs each address once.
    dns = list(dict.fromkeys(ipaddress.ip_address(s.strip()) for s in interface["DNS"].split(",")))
    routes = list(dict.fromkeys(ipaddress.ip_network(s.strip(), strict=False)
                                for s in peer["AllowedIPs"].split(",")))
    require(all(any(ip in route for route in routes) for ip in dns))
    require(any(str(route) == "0.0.0.0/0" for route in routes) == (mode == "vpn"))
    interface["DNS"] = ", ".join(map(str, dns))
    peer["AllowedIPs"] = ", ".join(map(str, routes))

    def block(section: str, values: dict[str, str]) -> str:
        return "[" + section + "]\n" + "".join(f"{k} = {v}\n" for k, v in values.items())
    return version, (block("Interface", interface) + "\n" + block("Peer", peer)).encode()


def udp_copy(root: Path, row: Record, original: bytes, mode: str) -> bytes:
    """Match the stock UDP sibling to the already verified grant."""
    require(row["source"] == "openvpn")
    raw = stock_file(root, "openvpn", mode, row["name"], ".ovpn", udp=True)
    text = raw.decode("utf-8-sig")

    def comparable(body: str, udp: bool) -> list[str]:
        lines = []
        remotes = 0
        for line in body.splitlines():
            fields = line.split()
            if not fields:
                continue
            directive = fields[0].removeprefix("--").lower()
            if directive == "remote":
                require(len(fields) == 4 and fields[2].isdigit() and 0 < int(fields[2]) <= 65535)
                if not udp and fields[3] in ("tcp", "tcp4", "tcp-client", "tcp4-client"):
                    continue
                require(fields[3] in ("udp", "udp4"))
                remotes += 1
            elif directive == "proto":
                require(fields[1:] in (["udp"], ["udp4"]))
            elif directive in ("redirect-gateway", "redirect-private", "route", "route-nopull",
                               "route-noexec", "pull-filter", "config", "<connection>", "connection"):
                raise ValueError("Нестандартные маршруты или параметры OpenVPN")
            elif udp and fields[:2] == ["setenv", "FRIENDLY_NAME"]:
                line = line.replace(" UDP [", " [", 1)
            lines.append(line)
        require(remotes and "client" in lines and "dev tun" in lines)
        return lines

    # Compare keys, certificates, endpoints and all other directives. A different
    # UDP file must never let a previous download token reveal another profile.
    require(comparable(text, True) == comparable(original.decode("utf-8-sig"), False))
    return text.encode()


def keenetic_copy(root: Path, row: Record, original: bytes) -> bytes:
    text = udp_copy(root, row, original, "az").decode()
    newline = "\r\n" if "\r\n" in text else "\n"
    return (newline.join(KEENETIC_HEADER) + newline + text).encode()


def router_files(root: Path, row: Record, fmt: str, mode: str, content: bytes,
                 *, only: str | None = None) -> dict[str, bytes]:
    """Derive variants of this file only. A dedicated device never implies another mode."""
    if fmt == KEENETIC:
        if row["source"] == "openvpn":
            head = "\n".join(KEENETIC_HEADER) + "\n"
            normalized = content.decode().replace("\r\n", "\n")
            require(mode == "az" and normalized.startswith(head))
            version, original = "ovpn", normalized[len(head):].encode()
        else:
            version, original = row["version"], content
    elif fmt == "ovpn":
        version, original = "ovpn", udp_copy(root, row, content, mode)
    else:
        version, original = router_wg(row, fmt, mode, content)
    result = {}
    for vendor in az_router.VENDORS:
        if (only and vendor != only) or not az_router.compatible(vendor, version):
            continue
        try:
            result[vendor] = (az_router.ovpn(vendor, mode, original, root, read)
                              if version == "ovpn" else az_router.wg(vendor, original))
        except ERRORS:
            continue
    return result


def router_tokens(item: Record, row: Record, root: Path, content: bytes) -> dict[str, str]:
    try:
        available = router_files(root, row, item["fmt"], item["mode"], content)
    except ERRORS:
        return {}
    tokens = {vendor: registry.fingerprint(vendor, item["file"]) for vendor in available}
    if item["fmt"] == "wg" and item["mode"] == "az" and "mikrotik" in available:
        if az_router.mikrotik_routes(root, read, available["mikrotik"]):
            key = az_router.MIKROTIK_ROUTES
            tokens[key] = registry.fingerprint(key, item["file"])
    return tokens


def allowed(row: dict[str, Any], issues: list[str]) -> bool:
    origin = row["source"].partition("/")[0]
    if "duplicate:" + row["source"] in issues:
        return False
    if origin.startswith("awg"):
        return not set(issues).intersection({"invalid:expiry", "duplicate:expiry", "unreadable:expiry.tsv", "outside-root:expiry.tsv"})
    return True


def source(root: Path, row: Record, fmt: str, mode: str,
           pages: dict[str, Record]) -> tuple[str, bytes | Record, int]:
    name = row["name"]
    require(name and registry.SAFE_NAME.fullmatch(name) and mode in MODES)
    origin, _, tunnel = row["source"].partition("/")
    if fmt == KEENETIC:
        if origin.startswith("awg"):
            digest, original, expiry = source(root, row, "awg", mode, pages)
            if not isinstance(original, bytes):
                raise ValueError("Нет файла AWG")
            return digest, router_wg(row, "awg", mode, original)[1], expiry
        require(origin == "openvpn" and mode == "az")
        _, original, expiry = source(root, row, "ovpn", mode, pages)
        if not isinstance(original, bytes):
            raise ValueError("Нет файла OpenVPN")
        raw = keenetic_copy(root, row, original)
        return hashlib.sha256(raw).hexdigest(), raw, expiry
    expiry = row.get("expires", 0)
    if origin == "openvpn":
        require(row["certificate_record"] == "V" and fmt == "ovpn")
        stamp: str = row["expires"]
        expiry = int(datetime.strptime(stamp, "%y%m%d%H%M%SZ" if len(stamp)==13 else
                                       "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc).timestamp())
    require(not expiry or expiry > time.time())
    if origin == "vless":
        require(fmt == "vless")
        found = [(k, p) for k, p in pages.items() if p.get("_ref") == row["ref"]
                 and p["client"] == name and (p["_scope"] == mode if "_scope" in p else
                     ((mode == "both" and any(r[2] == "both" for r in p["choices"])) or
                      {r[2] for r in p["choices"]} == {mode}))
                 and (not p["expires"] or p["expires"] > time.time())]
        require(len(found) == 1)
        path, page = found[0]
        return registry.fingerprint(path), page, expiry
    require(mode != "both")
    if origin == "openvpn":
        raw = stock_file(root, "openvpn", mode, name, ".ovpn")
        text = raw.decode("utf-8-sig")
        check_openvpn(root, text, row)
        # Certificate validity is checked above. Only the card can set an access term.
        expiry = 0
        if mode == "az":
            require(not re.search(r"(?im)^\s*redirect-gateway\b", text))
    else:
        require(tunnel == ("antizapret" if mode == "az" else "vpn"))
        if origin == "wg":
            require(fmt in ("wg", "am"))
            raw = stock_file(root, "wireguard" if fmt == "wg" else "amneziawg",
                             mode, name, ".conf" if fmt == "wg" else "-am.conf")
        else:
            require(origin.startswith("awg") and fmt == "awg")
            svc = row["service"]
            raw = read(root, registry.STORE.parent / "clients" / svc / f"{svc}-{name}-am.conf")
        check_wg(raw.decode("utf-8-sig").replace("\r\n", "\n"), row, mode)
    return hashlib.sha256(raw).hexdigest(), raw, expiry


def formats(row: dict[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    origin, _, tunnel = row["source"].partition("/")
    if origin == "wg":
        return ("wg", "am"), ("az" if tunnel == "antizapret" else "vpn",)
    if tunnel:
        return ("awg",), ("az" if tunnel == "antizapret" else "vpn",)
    return (row["service"],), tuple(MODES) if origin == "vless" else ("az", "vpn")


def alternatives(root: Path, row: Record, raw: bytes, only: str | None = None) -> dict[str, Record]:
    """Only change client padding, initial packets and MTU. Keep the issued file intact."""
    if row.get("version") not in PRESET_VERSIONS:
        return {}
    try:
        import client_testa
    except ImportError:
        return {}
    lines = raw.decode("utf-8-sig").splitlines()
    active = client_testa.saved_preset(lines) or "default"
    result = {}
    for preset in ("default", *client_testa.PRESETS):
        if preset == active or (only and preset != only):
            continue
        try:
            if preset == "default":
                import shlex
                suffix = "" if row["version"] == "2.0" else ("31" if row["source"].startswith("awg31/") else "3")
                def values(filename: str) -> dict[str, str]:
                    env = {}
                    for line in read(root, "etc/amnezia/amneziawg/" + filename).decode().splitlines():
                        key, sep, value = line.partition("=")
                        if sep:
                            parts = shlex.split(value, comments=True)
                            if len(parts) == 1:
                                env[key] = parts[0]
                    return env
                layer = values("obfuscation" + suffix + ".env")
                services = values("services.env")
                params = {"MTU": services.get("MTU"+suffix) or ("1380" if suffix else "1320")}
                for field in ("Jc", "Jmin", "Jmax", "I1", "I2", "I3", "I4", "I5"):
                    src = layer
                    prefix = "AWG_"
                    if suffix and field.startswith("I") and services.get("AWG_MIMIC"+suffix+"_HOST"):
                        src, prefix = services, "AWG_MIMIC"+suffix+"_"
                    if src.get(prefix+field):
                        params[field] = src[prefix+field]
                require(all(k in params for k in ("Jc","Jmin","Jmax")))
            else:
                params = {"MTU":"1280"}
                for line in client_testa.render("", preset).splitlines():
                    if "=" in line:
                        k,v = line.split("=",1)
                        params[k.strip()] = v.strip()
            result[preset] = dict(token=secrets.token_hex(32), params=params)
        except ERRORS + (ImportError,) as exc:
            if preset == "testa":
                raise ValueError("Не удалось подготовить имитацию QUIC. Проверьте python3-cryptography.") from exc
            continue
    return result


def variant(raw: bytes, preset: str, params: dict[str, str]) -> bytes:
    fields = {"MTU","Jc","Jmin","Jmax","I1","I2","I3","I4","I5"}
    require(set(params) <= fields and all("\n" not in v and "\r" not in v for v in params.values()))
    header, peer = raw.decode("utf-8-sig").split("[Peer]")
    lines = [line for line in header.splitlines() if line.partition("=")[0].strip() not in fields
             and not line.strip().startswith("# awg-client-preset")]
    if preset != "default":
        lines.append("# awg-client-preset = " + preset)
    lines.extend(f"{k} = {v}" for k,v in params.items())
    return ("\n".join(lines) + "\n\n[Peer]" + peer).encode()


def mobile_copy(raw: bytes) -> bytes:
    import importlib
    return importlib.import_module("awg-export").mobile_copy(raw)


def amnezia(content: bytes, name: str, stock: bool) -> tuple[str, bytes]:
    import importlib
    export = importlib.import_module("awg-export")
    text = content.decode("utf-8-sig").replace("\r\n", "\n")
    conf = export.parse_conf(text)
    require(conf["peer"].get("Endpoint") and conf["peer"].get("PublicKey"))
    uri = export.build_vpn_uri(conf, name, stock_15=stock)
    export.verify_uri(uri, text, name)
    return name + ".vpn", uri.encode("ascii")
