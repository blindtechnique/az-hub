"""Portable installation hints. Never source the stock setup file or copy its secrets."""
import hashlib
import json
import re
from urllib.parse import urlsplit

import awg_archive as awg
from awg_archive import require

BASE_FIELDS = set("""
OPENVPN_UDP_ENABLE OPENVPN_TCP_ENABLE WIREGUARD_ENABLE ALTERNATIVE_CLIENT_IP
ALTERNATIVE_FAKE_IP VPN_DNS ANTIZAPRET_DNS WIREGUARD_HOST OPENVPN_HOST
OPENVPN_BACKUP_TCP OPENVPN_BACKUP_UDP WIREGUARD_BACKUP WARP_ENABLE
OPENVPN_UDP_PORT OPENVPN_TCP_PORT WIREGUARD_PORT WIREGUARD_MTU OPENVPN_MTU
MTU WARP_MTU OPENVPN_PATCH OPENVPN_DCO ANTIZAPRET_WARP VPN_WARP DNS_WARP
ANTIZAPRET_ADBLOCK VPN_ADBLOCK OPENVPN_DUPLICATE OPENVPN_LOG SSH_PROTECTION
ATTACK_PROTECTION SCAN_PROTECTION FLOOD_PROTECTION TORRENT_GUARD RESTRICT_FORWARD
CLIENT_ISOLATION RECONNECT_WARP ROUTE_ALL ANTIZAPRET_OUT_IP VPN_OUT_IP
""".split())
IDENTITY = {"easyrsa3/pki/ca.crt": "etc/openvpn/easyrsa3/pki/ca.crt",
            "wireguard/key": "etc/wireguard/key"}


def hashes(root):
    return {name: hashlib.sha256((root / path).read_bytes()).hexdigest()
            for name, path in IDENTITY.items() if (root / path).is_file()}


def load(path):
    return json.loads(path.read_bytes()) if path.is_file() else {}


def write(path, obj):
    awg.atomic(path, (json.dumps(obj, ensure_ascii=False) + "\n").encode())


def save(hub, stage):
    setup = hub.root / "root/antizapret/setup"
    base = {}
    if setup.is_file():
        for line in setup.read_text(errors="replace").splitlines():
            key, _, value = line.strip().partition("=")
            value = value.strip().strip("\"'")
            if key in BASE_FIELDS and re.fullmatch(r"[\w.:, /-]{1,253}", value, re.ASCII):
                base[key] = value
    marker = hub.root / "etc/az-subscription/base"
    url = marker.read_text().strip() if marker.is_file() else ""
    if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(:[0-9]+)?/(az|connect)/?", url):
        url = ""
    write(stage / "hub/recovery.json", dict(version=1, base=base, identity=hashes(hub.root),
                                          https=url, bot=(hub.dest / "bot.env").is_file()))


def mapping(items):
    import client_endpoints as ce
    result = {}
    for pair in items:
        old, sep, new = pair.partition("=")
        old, new = ce.validate(old).lower(), ce.validate(new).lower()
        require(sep and old and new and old not in result, "Ожидается однозначная замена OLD=NEW")
        result[old] = new
    require(not result.keys() & set(result.values()), "Цепочки замен адресов недопустимы")
    return result


def mapped(obj, changes, keep):
    result = dict(obj)
    host = obj.get("host", "").lower()
    if host in changes:
        result["host"] = changes[host]
    for key in ("base", "https"):
        if not isinstance(obj.get(key), str):
            continue
        url = urlsplit(obj[key])
        if url.hostname in changes:
            require(not keep, "При смене домена выдачи нужны новые ссылки")
            require(url.scheme == "https" and not url.username and not url.password, "Проверьте HTTPS")
            netloc = changes[url.hostname] + (f":{url.port}" if url.port else "")
            result[key] = url._replace(netloc=netloc).geturl()
    return result


def remap(stage, changes, dest, keep, *, preview=False):
    """Only modify verified temporary input. Stock, REALITY target and credentials stay intact."""
    import client_endpoints as ce
    used = set()
    for name in ("state.json", "page.json", "recovery.json"):
        path = stage / "hub" / name
        obj = load(path)
        updated = mapped(obj, changes, keep)
        if updated != obj:
            used.update(k for k in changes if mapped(obj, {k: changes[k]}, keep) != obj)
            if not preview:
                write(path, updated)
    etc = stage / "amneziawg"
    env = etc / "services.env"
    if env.is_file():
        fields = {}
        for key, value in awg.env(env).items():
            if re.fullmatch(r"AWG_ENDPOINT(2|3|31)|ENDPOINT", key) and value.lower() in changes:
                fields[key] = changes[value.lower()]
                used.add(value.lower())
        if fields and not preview:
            awg.update(env, fields)
        host = etc / "server_host"
        old = host.read_text().strip().lower() if host.is_file() else ""
        if old in changes:
            if not preview:
                awg.atomic(host, (changes[old] + "\n").encode())
            used.add(old)
    def replace(_, path, data):
        if data is None:
            path.unlink(missing_ok=True)
        else:
            awg.atomic(path, data)
    def transform(data):
        match = re.search(rb"(?im)^\s*Endpoint\s*=\s*([^:\s]+):", data)
        old = match[1].decode().lower() if match else ""
        if old not in changes:
            return data
        used.add(old)
        return ce.change_endpoint(data, host=changes[old])
    clients = (stage / "awgstate/clients").glob("*/*-am.conf")
    if preview:
        for path in clients:
            transform(path.read_bytes())
    else:
        ce.rewrite_clients(clients, dest, None, replace, transform)
    require(used == changes.keys(), "Адрес для замены отсутствует в данных AZ-Hub")
