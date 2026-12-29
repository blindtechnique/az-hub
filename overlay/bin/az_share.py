"""Explicit, revocable grants for the combined connection page. No key copies."""
import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import stat
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import az_clients as registry
import az_guide
import az_incy
import az_router

MODES = {"az": "AntiZapret", "vpn": "Полный VPN", "both": "AntiZapret + полный VPN"}
PROXY_LABEL = "Прокси для Telegram"
LIMIT = 2 * 1024 * 1024
ERRORS = (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RuntimeError, subprocess.SubprocessError)


def require(ok, message="Профиль недоступен или изменился"):
    if not ok:
        raise ValueError(message)


def read(root, path, limit=LIMIT):
    path = root / path
    require(path.resolve() == path and stat.S_ISREG(path.stat().st_mode))
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    require(0 < len(value) <= limit)
    return value


PAGE = Path("etc/az-hub/page.json")


def preferences(root):
    return json.loads(read(root, PAGE)) if (root / PAGE).exists() else {}


def settings(root, standalone=None, *, snapshot=None):
    config = preferences(root)
    if standalone is None:
        standalone = bool(config.get("base"))
    state, feed = {}, {}
    try:
        state = json.loads(read(root, "etc/antizapret-vless/state.json", 32*LIMIT))
        feed = json.loads(read(root, "etc/antizapret-vless/feed.json", 128*LIMIT))
    except ERRORS as exc:
        if not standalone:
            raise ValueError("Настройте страницу через bash install.sh --page") from exc
    base = state.get("base", "").rstrip("/")
    if snapshot is not None and feed.get("groups"):
        directory = root / "etc/antizapret-vless"
        ready = not (directory / "pending.json").exists()
        if standalone:
            # /connect is also available before VLESS has recovered after a reboot.
            # The isolated /my worker has no VLESS code on its import path.
            try:
                boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                active = json.loads(read(root, "etc/antizapret-vless/active.json"))
                ready = ready and bool(boot) and active.get("boot") == boot
            except ERRORS:
                ready = False
        snapshot.update(feed=feed, users=state.get("users", {}), ready=ready)
    if standalone and base:
        # VLESS JSON is served by the subscription handler even for /connect pages.
        downloads = ("https://" + urlsplit(base).hostname + "/az"
                     if state.get("shared_443") in ("on", "only") else base)
        for page in feed.get("pages", {}).values():
            for entry in page.get("amneziaKeys", []):
                entry[2] = downloads + "/" + entry[2]
            for key, token in page.get("amneziaFiles", {}).items():
                page["amneziaFiles"][key] = downloads + "/" + token
            for row in page.get("combined", []):
                for file in row[4]:
                    file[2] = downloads + "/" + file[2]
            for files in page.get("files", {}).values():
                for mode, token in files.items():
                    files[mode] = downloads + "/" + token
    if standalone:
        base = config.get("base", "")
        if config.get("managed"):
            marker = read(root, "etc/az-subscription/base").decode().strip()
            base = marker.removesuffix("/az") + "/connect"
    if state.get("shared_443") in ("on", "only") and (not standalone or config.get("managed")):
        base = "https://" + urlsplit(state["base"]).hostname + ("/connect" if standalone else "/az")
    url = urlsplit(base)
    require(url.scheme == "https" and url.hostname and not url.query and not url.fragment,
            "Настройте страницу через bash install.sh --page")
    if snapshot is not None:
        # Page branding remains independent. Use the same title as Happ even
        # if this particular grant contains only an AWG profile.
        snapshot["server"] = (state.get("title") or urlsplit(state.get("base", "")).hostname
                              or config.get("title") or url.hostname)
    return base, config.get("title") or state.get("title") or url.hostname, feed.get("pages", {})


def openssl(data, *args):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True, timeout=2).stdout


def check_wg(text, row, mode):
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
        for version in (4, 6):
            merged = ipaddress.collapse_addresses(n for n in networks if n.version == version)
            require(all(n.prefixlen for n in merged))


def check_openvpn(root, text, row):
    def block(tag):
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


def stock_file(root, tree, mode, name, suffix, *, udp=False):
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


def router_wg(row, fmt, mode, raw):
    """Normalize one verified WG or AWG profile for import on a router."""
    version = {"wg": "wg", "am": "1.5"}.get(fmt, row.get("version"))
    require(fmt in WG_FORMATS and version in ROUTER_VERSION and mode in ("az", "vpn"))
    interface, peer = {}, {}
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
            require(section is not None and sep and k not in section and v and v.isprintable())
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

    def block(section, values):
        return "[" + section + "]\n" + "".join(f"{k} = {v}\n" for k, v in values.items())
    return version, (block("Interface", interface) + "\n" + block("Peer", peer)).encode()


def udp_copy(root, row, original, mode):
    """Match the stock UDP sibling to the already verified grant."""
    require(row["source"] == "openvpn")
    raw = stock_file(root, "openvpn", mode, row["name"], ".ovpn", udp=True)
    text = raw.decode("utf-8-sig")

    def comparable(body, udp):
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


def keenetic_copy(root, row, original):
    text = udp_copy(root, row, original, "az").decode()
    newline = "\r\n" if "\r\n" in text else "\n"
    return (newline.join(KEENETIC_HEADER) + newline + text).encode()


def router_files(root, row, fmt, mode, content, *, only=None):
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


def router_tokens(item, row, root, content):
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


def allowed(row, issues):
    origin = row["source"].partition("/")[0]
    if "duplicate:" + row["source"] in issues:
        return False
    if origin.startswith("awg"):
        return not set(issues).intersection({"invalid:expiry", "duplicate:expiry", "unreadable:expiry.tsv", "outside-root:expiry.tsv"})
    return True


def source(root, row, fmt, mode, pages):
    name = row["name"]
    require(name and registry.SAFE_NAME.fullmatch(name) and mode in MODES)
    origin, _, tunnel = row["source"].partition("/")
    if fmt == KEENETIC:
        if origin.startswith("awg"):
            digest, original, expiry = source(root, row, "awg", mode, pages)
            return digest, router_wg(row, "awg", mode, original)[1], expiry
        require(origin == "openvpn" and mode == "az")
        _, original, expiry = source(root, row, "ovpn", mode, pages)
        raw = keenetic_copy(root, row, original)
        return hashlib.sha256(raw).hexdigest(), raw, expiry
    expiry = row.get("expires", 0)
    if origin == "openvpn":
        require(row["certificate_record"] == "V" and fmt == "ovpn")
        expiry = int(datetime.strptime(expiry, "%y%m%d%H%M%SZ" if len(expiry)==13 else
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


def formats(row):
    origin, _, tunnel = row["source"].partition("/")
    if origin == "wg":
        return ("wg", "am"), ("az" if tunnel == "antizapret" else "vpn",)
    if tunnel:
        return ("awg",), ("az" if tunnel == "antizapret" else "vpn",)
    return (row["service"],), tuple(MODES) if origin == "vless" else ("az", "vpn")


def vless_mode(page, issued, disabled):
    """The scope identifies a stable URL. The live feed may grant less."""
    modes = {row[2] for field in ("choices", "combined") for row in page.get(field, [])}
    for kind, mode, token in page.get("amneziaKeys", []):
        if (kind not in ("tcp", "xhttp", "tls") or mode not in ("az", "vpn")
                or not re.fullmatch("[a-f0-9]{64}", urlsplit(token).path.rsplit("/", 1)[-1])):
            return None
        modes.add(mode)
    if not modes or not modes.issubset(MODES):
        return None
    if "both" in modes:
        modes = {"az", "vpn"}
    # A stale download map must not expose the other mode on a narrowed URL.
    files = [entry for row in page.get("combined", []) if len(row) > 4 for entry in row[4]]
    tokens = {urlsplit(entry[2]).path.rsplit("/", 1)[-1] for entry in files}
    if (any(entry[1] not in modes for entry in files)
            or any(not modes.issuperset(group) for group in page.get("files", {}).values())
            or not tokens.issuperset(page.get("amneziaFiles", {}))):
        return None
    # Fail closed while the feed still contains the just-disabled mode.
    if modes.intersection(disabled) or (issued != "both" and modes != {issued}):
        return None
    return "both" if len(modes) == 2 else next(iter(modes))


def _vless_resuming(root, group, row, item):
    """A fully disabled user has no page in the last published VLESS feed."""
    directory = Path("etc/antizapret-vless")
    state_bytes = read(root, directory / "state.json", 32*LIMIT)
    state = json.loads(state_bytes)
    user = state["users"][row["name"]]
    rule = user.get("hub_access", {})
    quota = user.get("quota", {})
    if (registry.fingerprint("vless", [user["az"], user["vpn"]]) != row["ref"]
            or rule.get("paused") or any(t and t <= time.time() for t in (user["expires"], rule.get("until")))
            or (quota.get("limit") and quota["up"] + quota["down"] >= quota["limit"])):
        return False
    if rule.get("disabled_modes") != ["az", "vpn"]:
        # publish_users writes the same generation to pending and state
        # before replacing the feed. A pending marker alone proves nothing.
        pending = directory / "pending.json"
        if (not (root / pending).is_file() or read(root, pending, 32*LIMIT) != state_bytes
                or user.get("hub_access") != registry.profile_access(group, row)):
            return False
    # Verify the original page-both identity even while it has no published
    # URL. Match subscription_links.mobile_path, including imported links.
    token = user.get("legacy_links", {}).get("page-both")
    if not token:
        message = "\0".join(("az-mobile-v1", "page-both", user["token"], user["az"], user["vpn"]))
        secret = state.get("subscription_key", state["private"])
        token = hmac.digest(secret.encode(), message.encode(), "sha256").hex()
    return registry.fingerprint("/" + token) == item["digest"]


def proxy_only_ready(root, group, profiles, issues):
    """Under the registry lock, distinguish a VLESS mode change from a broken export."""
    grant = group["share"]
    pages = None
    for row in profiles:
        disabled = registry.disabled_modes(group, row)
        if set(registry.profile_modes(row)).issubset(disabled):
            continue
        if row["source"] != "vless" or not allowed(row, issues):
            return False
        # Check the combined grant's identity without exporting stale modes.
        item, = (i for i in grant["items"] if i["ref"] == row["ref"] and i["fmt"] == "vless")
        if item["mode"] != "both":
            return False
        if pages is None:
            feed = json.loads(read(root, "etc/antizapret-vless/feed.json", 128*LIMIT))
            pages = feed.get("pages", {})
        if not any(p.get("_ref") == row["ref"] for p in pages.values()):
            if not _vless_resuming(root, group, row, item):
                return False
            continue
        if not disabled:
            return False
        digest, page, _ = source(root, row, "vless", "both", pages)
        if digest != item["digest"] or vless_mode(page, "both", ()) not in ("both", *disabled):
            return False
    return True


def choices(root, card, pages, issues, *, live=None, snapshot=None, incy_vless=None, vl_apps=None, catalog=None):
    result = {}
    for row in card["profiles"]:
        if not allowed(row, issues):
            continue
        disabled = registry.disabled_modes(card, row)
        if row.get("device"):
            # Device credentials are private by default. Only the router export
            # may be explicitly granted, never a sibling file or mode.
            if row["source"] == "openvpn":
                modes = ("az",)
            elif row["source"].startswith("awg") and row.get("version") in ("2.0", "3.1"):
                modes = formats(row)[1]
            else:
                continue
            formats_here = (KEENETIC,)
        else:
            formats_here, modes = formats(row)
        for fmt in formats_here:
            for mode in modes:
                # Keep resolving old grants, but don't grant a disabled mode on a new URL.
                if mode in disabled and (catalog is None or row.get("device")):
                    continue
                try:
                    digest, content, _ = source(root, row, fmt, mode, pages)
                    actual = vless_mode(content, mode, disabled) if fmt == "vless" else mode
                except ERRORS:
                    continue
                if live is not None and actual and mode not in disabled:
                    live[row["ref"], fmt, mode, digest] = actual
                if actual != mode and catalog is None:
                    continue
                label = {"wg":"WireGuard", "am":"AmneziaWG 1.5", "ovpn":"OpenVPN",
                         "vless":"VLESS"}.get(fmt, row["label"].split(" · ")[0])
                key = registry.fingerprint(row["ref"], fmt, mode, digest)[:20]
                caption = f'{row["name"]} · {label} · {MODES[mode]}'
                if fmt == KEENETIC:
                    device = card["devices"][row["device"]]["label"]
                    proto = "OpenVPN UDP" if row["source"] == "openvpn" else ROUTER_VERSION[row["version"]]
                    caption = f'{card["name"]} · {device} · {proto} · {MODES[mode]}'
                item = dict(ref=row["ref"], fmt=fmt, mode=mode, digest=digest, label=caption)
                if catalog is not None:
                    catalog[key] = item
                if mode in disabled or actual != mode:
                    continue
                result[key] = item
                if fmt == "vless" and vl_apps is not None:
                    enabled = {o["app"] for o in az_guide.vless(dict(content, hwid=row.get("hwid")), 0)}
                    labels = [title for app, title in az_guide.JSON_APPS.items() if app in enabled]
                    if "amnezia" in enabled:
                        labels.append("AmneziaVPN")
                    vl_apps[key] = labels
                if fmt == "vless" and snapshot and incy_vless is not None:
                    try:
                        if az_incy.vless(snapshot, row, content, mode):
                            incy_vless.append(key)
                    except ERRORS:
                        # An incomplete optional subscription must not hide a working profile.
                        continue
    return result


PRESET_FILES = {"default": "standard", "testa": "quic", "testb": "dns", "testc": "random"}
AWG_FORMATS = ("am", "awg")
AWG_APPS = ("both", "awg", "amnezia")
WG_FORMATS = ("wg", *AWG_FORMATS)


def policy_apps(policy):
    """A legacy INCY grant existed only when the AWG file itself was allowed."""
    apps = set(policy["apps"])
    if policy.get("incy", "awg" in apps and policy["conf"]) is True:
        apps.add("incy")
    return apps


def delivery_apps(item, standalone, rule):
    """Intersect the profile policy with the representations granted by this URL."""
    fmt = item["fmt"]
    apps = {"wg"} if fmt == "wg" else {"awg", "amnezia", "incy"}
    grant = item.get("awg_apps", "both")
    if fmt in AWG_FORMATS and grant != "both":
        apps.intersection_update({"awg", "incy"} if grant == "awg" else {grant})
    if not standalone:
        apps.discard("amnezia")
    for policy in (item.get("issued_policy"), rule):
        if policy is not None:
            apps.intersection_update(policy_apps(policy))
            if not policy["conf"]:
                apps.intersection_update({"amnezia", "incy"})
    return apps


def wg_policy(root, groups, card, arg, confirm, issues):
    ref, *change = arg.split(":")
    row = next((r for r in card["profiles"] if r["ref"] == ref and r.get("wg_delivery")), None)
    require(row is not None, "Откройте действующий профиль WG или AWG заново")
    group = groups.get(card["id"], {})
    old = group.get("wg_delivery", {}).get(ref)
    items = choices(root, dict(profiles=[row]), {}, issues).values()
    standalone = bool(preferences(root).get("base"))
    supported = sorted({app for item in items for app in delivery_apps(item, standalone, None)})
    available = {(item["fmt"], item["mode"], item["digest"]) for item in items}
    grant = group.get("share", {})
    def published(rule):
        if registry.closed(group) or set(registry.profile_modes(row)).intersection(registry.disabled_modes(group, row)):
            return []
        return sorted({app for item in grant.get("items", []) if item["ref"] == ref
                       and (item["fmt"], item["mode"], item["digest"]) in available
                       for app in delivery_apps(item, grant.get("standalone", False), rule) if app in supported})
    if not change:
        return dict(supported=supported, apps=sorted(policy_apps(old)) if old is not None else supported,
                    conf=old["conf"] if old is not None else True, published=published(old))
    require(len(change) >= 2 and change[2:] in ([], ["v2"]) and change[1] in ("on", "off"),
            "Проверьте параметры выдачи")
    apps = sorted(change[0].split(",")) if change[0] else []
    require(len(set(apps)) == len(apps) and set(apps) <= set(supported), "Доступные приложения изменились")
    # Store the switch separately. Older releases validate the app names
    # strictly, and must not mistake an INCY-only grant for an AWG download.
    policy = dict(apps=[a for a in apps if a != "incy"], conf=change[1] == "on")
    if len(change) == 3 or "incy" in apps:
        policy["incy"] = "incy" in apps
    elif old and "incy" in old:
        policy["incy"] = old["incy"]
    elif old and "incy" in policy_apps(policy) - policy_apps(old):
        # A legacy edit cannot opt a previously excluded profile into INCY.
        policy["incy"] = False
    token = registry.fingerprint("wg-policy", card["revision"], ref, old, policy, supported)[:24]
    if not confirm:
        return dict(confirm=token, before=published(old), after=published(policy),
                    follows_card=grant.get("follows_card") is True)
    require(token == confirm, "План изменился. Откройте настройки профиля заново")
    group = groups.setdefault(card["id"], dict(refs=[r["ref"] for r in card["profiles"]], description="", public=[]))
    group.setdefault("wg_delivery", {})[ref] = policy
    group["generation"] = secrets.token_hex(12)
    return dict(saved=True, id=card["id"], wg_ref=ref)


def router_policy(root, groups, card, arg, confirm, issues):
    """Keep router downloads separate from generic files and personal device keys."""
    import az_registry_page as card_page
    key = card["id"]
    group = groups.get(key, {})
    grant = group.get("share") or {}
    rules = group.get("router_policy", {})
    rows = [r for r in card["profiles"] if r.get("device")]
    available = choices(root, dict(card, profiles=rows), {}, issues)
    options = {k: v["label"] for k, v in available.items() if v["fmt"] == KEENETIC}
    old = card_page.approved_keys(group, available, set(options))
    follows = grant.get("follows_card") is True
    info = dict(shared=bool(grant), follows_card=follows)
    if not arg:
        require(not confirm)
        return dict(**info, router_files=rules.get("files", True), router_options=options, router_selected=old)
    flag, _, values = arg.partition(":")
    keys = values.split(",") if values else []
    require((arg == "off" or flag == "on" and not arg.endswith(":"))
            and len(keys) <= 32 and len(keys) == len(set(keys)) and set(keys) <= set(options),
            "Проверьте выбранные ключи роутеров.")
    policy = dict(files=flag == "on", devices=sorted(keys))
    token = registry.fingerprint("router-policy", key, card["revision"], rules, grant, options, policy)[:24]
    if not confirm:
        return dict(**info, confirm=token, router_files=policy["files"], labels=[options[k] for k in keys])
    require(token == confirm, "Список ключей изменился. Откройте настройки заново.")
    group = groups.setdefault(key, dict(refs=[r["ref"] for r in card["profiles"]], description="", public=[]))
    if grant:
        items = [i for i in grant["items"] if i["fmt"] != KEENETIC]
        previous = {device_token(i): i for i in grant["items"] if i["fmt"] == KEENETIC}
        for k in keys:
            if k in previous:
                items.append(previous[k])
            elif follows:
                items.append(dict(available[k], file=secrets.token_hex(32)))
        require(len(items) <= 32, "Слишком много подключений для одной страницы.")
        grant["items"] = items
    group.update(router_policy=policy, generation=secrets.token_hex(12))
    return dict(saved=True, id=key)


def device_token(item):
    return registry.fingerprint(item["ref"], item["fmt"], item["mode"], item["digest"])[:20]


def extend_card(root, group, issued):
    """Pin only the newly confirmed main credentials in the same registry transaction."""
    import az_registry_page as card_page
    grant = group.get("share")
    if not grant or not grant.get("follows_card"):
        return
    bound = {item["ref"] for item in grant["items"]}
    profiles = [dict(row, service=registry.service(row), label=registry.label(row)) for row in issued
                if row["ref"] in group["refs"] and row["ref"] not in bound and not row.get("device")]
    if not profiles:
        return
    try:
        pages = settings(root, bool(grant.get("standalone")))[2] if any(
            row["source"] == "vless" for row in profiles) else {}
        catalog = {}
        active = choices(root, dict(profiles=profiles), pages, [], catalog=catalog)
        items = card_page.bound_items(catalog, list(active.values()), set())
        require(len(grant["items"]) + len(items) <= 32)
        for item in items:
            if item["fmt"] != "vless":
                item["file"] = secrets.token_hex(32)
            if item["fmt"] == "awg":
                row = next(r for r in profiles if r["ref"] == item["ref"])
                if row.get("version") == "3.1":
                    digest, raw, _ = source(root, row, "awg", item["mode"], {})
                    require(digest == item["digest"])
                    item["variants"] = alternatives(root, row, raw)
    except ERRORS:
        # A temporarily unavailable file/feed must never abort registration of
        # a freshly issued key. Once ready, offer an explicit preview to sync.
        return
    grant["items"].extend(items)


def repair_quic(root, groups, inventory):
    """Fill the missing variant on an existing AWG grant without rotating any URL."""
    rows = {r["ref"]: dict(r, service=registry.service(r)) for r in inventory["records"]
            if r.get("version") == "3.1" and allowed(r, inventory["issues"])}
    count = 0
    for group in groups.values():
        for item in group.get("share", {}).get("items", []):
            if (not isinstance(item, dict) or item.get("fmt") != "awg" or not item.get("file")
                    or not isinstance(item.get("variants"), dict) or "testa" in item["variants"]):
                continue
            ref = item.get("ref")
            if not isinstance(ref, str) or ref not in rows or ref not in group["refs"]:
                continue
            try:
                digest, raw, _ = source(root, rows[ref], "awg", item["mode"], {})
            except ERRORS:
                continue
            if digest != item.get("digest"):
                continue
            extra = alternatives(root, rows[ref], raw, only="testa")
            if extra:
                item["variants"].update(extra)
                count += 1
    return count


def alternatives(root, row, raw, only=None):
    """Only change client padding, initial packets and MTU. Keep the issued file intact."""
    if row.get("version") != "3.1":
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
                suffix = "31" if row["source"].startswith("awg31/") else "3"
                def values(filename):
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
                params = {"MTU": services.get("MTU"+suffix, "1380")}
                for field in ("Jc", "Jmin", "Jmax", "I1", "I2", "I3", "I4", "I5"):
                    src = layer
                    prefix = "AWG_"
                    if field.startswith("I") and services.get("AWG_MIMIC"+suffix+"_HOST"):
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


def variant(raw, preset, params):
    fields = {"MTU","Jc","Jmin","Jmax","I1","I2","I3","I4","I5"}
    require(set(params) <= fields and all("\n" not in v and "\r" not in v for v in params.values()))
    header, peer = raw.decode("utf-8-sig").split("[Peer]")
    lines = [line for line in header.splitlines() if line.partition("=")[0].strip() not in fields
             and not line.strip().startswith("# awg-client-preset")]
    if preset != "default":
        lines.append("# awg-client-preset = " + preset)
    lines.extend(f"{k} = {v}" for k,v in params.items())
    return ("\n".join(lines) + "\n\n[Peer]" + peer).encode()


def published_selection(grant, live, policies, available):
    """Match the live grant by profile, format, scope and content, never by label."""
    labels, selected = [], []
    current_apps = set()
    index = {(v["ref"], v["fmt"], v["mode"]): key for key, v in available.items()}
    for item in grant.get("items", []):
        ref, fmt, mode = item["ref"], item["fmt"], item["mode"]
        actual = live.get((ref, fmt, mode, item["digest"]))
        if not actual:
            continue
        standalone = grant.get("standalone", False)
        if fmt in AWG_FORMATS:
            apps = delivery_apps(item, standalone, policies.get(ref))
            if not apps or not item.get("file"):
                continue
        elif fmt != "vless" and not downloads(item, standalone, policies.get(ref)):
            continue
        label = item["label"]
        if actual != mode:
            label = label.rsplit(" · ", 1)[0] + " · " + MODES[actual]
        if fmt in AWG_FORMATS:
            native = apps - {"incy"}
            if len(native) == 1:
                label += " · " + ("AmneziaVPN" if "amnezia" in native else "AmneziaWG")
            elif not native:
                label += " · INCY"
            current_apps.update(apps)
        labels.append(label)
        # live checked the original digest. A broad VLESS URL can currently
        # resolve to just one mode with its own distinct URL in the editor.
        key = index.get((ref, fmt, actual))
        if key and (actual != mode or available[key]["digest"] == item["digest"]):
            selected.append(key)
    return labels, selected, current_apps


def retain_policy(item, prior, policies):
    """Keep the original ceiling for this profile, independently of other AWG profiles."""
    if item["fmt"] not in WG_FORMATS:
        return item
    old = prior.get((item["ref"], item["fmt"], item["mode"]))
    if old is not None:
        return dict(item, **{k:old[k] for k in ("awg_apps", "issued_policy") if k in old})
    if item["ref"] in policies:
        return dict(item, issued_policy=policies[item["ref"]])
    return item


def preview(ids, items, standalone, policies, vl_apps, incy_vless):
    """Project only display labels, never subscription URLs or profile identifiers."""
    lines = []
    vless = awg = has_awg = can_export = False
    for key, item in zip(ids, items, strict=True):
        labels = []
        if item["fmt"] == "vless":
            labels = vl_apps.get(key, [])
            if key in incy_vless:
                labels = [*labels, "INCY"]
                vless = True
        elif item["fmt"] in AWG_FORMATS:
            has_awg = True
            rule = policies.get(item["ref"])
            allowed = delivery_apps(item, standalone, rule)
            awg |= "incy" in allowed
            can_export |= "incy" in delivery_apps(dict(fmt=item["fmt"]), standalone, rule)
            labels = [name for app, name in (("awg", "AmneziaWG"), ("amnezia", "AmneziaVPN"), ("incy", "INCY"))
                      if app in allowed]
        lines.append(item["label"] + (" · " + ", ".join(labels) if labels else ""))
    hint = ""
    if awg:
        hint = "INCY · " + ("VLESS и AWG в одной подписке" if vless else "подписка AWG")
    elif has_awg:
        reason = ("Для AWG выберите «Синхронизировать с карточкой» на странице подключения." if can_export else
                  "Включите INCY в приложениях профиля AWG.")
        hint = "INCY · " + ("только VLESS. " if vless else "") + reason
    elif vless:
        hint = "INCY · подписка VLESS"
    return dict(summary=lines, incy_hint=hint)


def incy_targets(old, ids, available, policies, standalone, incy_vless):
    """Only add a representation to an intact, already shared AWG 2/3 profile.

    The WG 1.5 profile shares a file switch with plain WireGuard. Never
    change it here, nor a VLESS policy, missing key, device or scope.
    """
    items = (old or {}).get("items", [])
    if (not standalone or not old or not old.get("standalone") or len(items) != len(ids)
            or not set(ids).intersection(incy_vless)):
        return []
    targets = []
    for key, item in zip(ids, items):
        if any(available[key][field] != item[field] for field in ("ref", "fmt", "mode", "digest")):
            return []
        apps = delivery_apps(item, True, policies.get(item["ref"])) if item["fmt"] in WG_FORMATS else set()
        if item["fmt"] != "vless" and (not item.get("file") or item["fmt"] in WG_FORMATS and not apps):
            return []
        if item["fmt"] in AWG_FORMATS and "incy" in apps:
            return []  # Already mixed, no implicit expansion to another profile.
        if item["fmt"] == "awg" and apps:
            targets.append(item["ref"])
    return targets


def proxy_rights(root, key, group):
    """Return card policy, existing URL policy and the confirmation revision, never the secret."""
    path = root / "var/lib/az-hub/components/mt-users.json"
    if not (path.exists() or path.is_symlink() or path.with_suffix(".pending").exists()):
        return False, False, ""
    import az_identity
    import az_mt_delivery
    client = az_identity.client_id(key, group)
    grant = group.get("share") or {}
    enabled, revision = az_mt_delivery.card_access(root, client)
    inherited = enabled and grant.get("follows_card") is True
    legacy = bool(not inherited and grant and az_mt_delivery.page_access(root, client, grant["token"]))
    return enabled, inherited or legacy, revision


def issue(root, groups, card, op, arg, confirm, issues):
    import az_registry_page as card_page
    key = card["id"]
    group = groups.get(key, {})
    old = group.get("share")
    keep = op == "share-keep"
    follow = op in ("share", "share-keep") and arg == "card"
    catalog = {} if follow else None
    targets = []
    proxy_enabled = proxy_visible = False
    proxy_revision = ""
    proxy_unavailable = False
    if op in ("options", "share", "share-keep"):
        try:
            proxy_enabled, proxy_visible, proxy_revision = proxy_rights(root, key, group)
        except (ValueError, OSError):
            # Keep the read-only VPN summary and revocation available during a
            # pending proxy operation. Issuing or sharing an URL must fail closed.
            if op != "options":
                raise
            proxy_unavailable = True
    if op == "unshare":
        require(old, "Общая ссылка уже отключена")
        selected = old["items"]
        base = ""
    else:
        config = preferences(root)
        if config.get("enabled") is False and op != "link":
            if op == "options" and old:
                return dict(options={}, shared=True, current=[v["label"] for v in old["items"]])
            raise ValueError("Выдача новых страниц отключена")
        standalone = bool(old.get("standalone")) if op == "link" and old else bool(config.get("base"))
        snapshot = {}
        try:
            base, _, pages = settings(root, standalone, snapshot=snapshot)
        except ERRORS:
            if op == "options" and old:
                return dict(options={}, shared=True, current=[v["label"] for v in old["items"]])
            raise
        if op == "link":
            require(old, "Сначала создайте страницу")
            return dict(url=base + "/" + old["token"], name=card["name"])
        live = {} if op == "options" else None
        incy_vless, vl_apps = [], {}
        available = {} if registry.closed(group) else choices(
            root, card, pages, issues, live=live, snapshot=snapshot, incy_vless=incy_vless, vl_apps=vl_apps,
            catalog=catalog)
        policies = group.get("wg_delivery", {})
        devices = {k for k, item in available.items() if item["fmt"] == KEENETIC}
        approved = card_page.approved_keys(group, available, devices)
        if follow or "router_policy" in group:
            available = {k: v for k, v in available.items() if k not in devices or k in approved}
        available = {k:v for k,v in available.items() if v["fmt"] not in WG_FORMATS
                     or delivery_apps(v, standalone, policies.get(v["ref"]))}
        prior = {(v["ref"], v["fmt"], v["mode"]): v for v in (old or {}).get("items", [])}
        if op == "options":
            scopes_by_ref = {}
            for token, item in available.items():
                if item["fmt"] == "vless":
                    scopes_by_ref.setdefault(item["ref"], []).append(token)
            visible, selected, current_apps = published_selection(old or {}, live, policies, available)
            # A grant can be narrower than today's profile defaults even if it
            # was issued with "both". Reopening must keep that narrower choice.
            native = current_apps - {"incy"}
            current_app = next(iter(native)) if len(native) == 1 else "both"
            retained = {k:retain_policy(item, prior, policies) for k,item in available.items()}
            issued = bool((old or {}).get("standalone"))
            details = preview(selected, [retained[k] for k in selected], issued, policies, vl_apps, incy_vless)
            if len(selected) != len(visible):
                details["summary"] = visible
            if proxy_visible and (details["summary"] or (
                    proxy_enabled and old and old.get("follows_card") and _page_proxy(root, key, old["token"], None))):
                details["summary"] = [*details["summary"], PROXY_LABEL]
            if proxy_unavailable:
                details["proxy_unavailable"] = True
            old_items = (old or {}).get("items", [])
            # A profile policy can leave an intact URL with no common app.
            # Only an explicit sync may restore such a row. Do not recover
            # expired, missing, replaced or narrowed credentials this way.
            index = {(v["ref"], v["fmt"], v["mode"], v["digest"]): k for k,v in available.items()}
            issued_ids = [index.get((v["ref"], v["fmt"], v["mode"], v["digest"])) for v in old_items]
            exact = (issued == standalone and all(issued_ids) and
                     all(v["fmt"] == "vless" or v.get("file") for v in old_items))
            grants = {k:delivery_apps(v, standalone, policies.get(v["ref"]))
                      for k,v in retained.items() if v["fmt"] in WG_FORMATS}
            sync = exact and any(k in grants and grants[k] < delivery_apps(
                available[k], standalone, policies.get(available[k]["ref"])) for k in issued_ids)
            restrictions = []
            if exact and selected == issued_ids and standalone:
                active = [grants[k] - {"incy"} for k in selected if available[k]["fmt"] in AWG_FORMATS]
                if any(len(apps) > 1 for apps in active):
                    restrictions = sorted(set.intersection(*active))
            enable = bool(incy_targets(old, selected, available, policies, standalone, incy_vless))
            if enable:
                details["incy_hint"] = "INCY · пока только VLESS. Можно добавить AWG в ту же подписку."
            incy_awg = [k for k,apps in grants.items() if "incy" in apps]
            narrower = any(k in grants and grants[k] < delivery_apps(
                available[k], standalone, policies.get(available[k]["ref"])) for k in selected)
            controls = card_page.menus(available, devices, selected, old, narrower, standalone,
                                       approved, group.get("router_policy", {}).get("files", True))
            shared_refs = {i["ref"] for i in old_items if i["fmt"] == "vless"}
            if registry.closed(group):
                access = group.get("access", {})
                if access.get("paused"):
                    details["blocked_reason"] = "Доступ приостановлен администратором."
                elif access.get("until") and access["until"] <= time.time():
                    details["blocked_reason"] = "Общий срок доступа истёк."
                else:
                    details["blocked_reason"] = "Общая квота исчерпана."
            elif any(r.get("hwid") and r["ref"] in shared_refs for r in card["profiles"]):
                details["delivery_note"] = "Для VLESS с привязкой устройства доступен только Happ."
            return dict(options={k:v["label"] for k,v in available.items()}, shared=bool(old), **controls,
                        device_options=sorted(devices.intersection(available)),
                        client=card["name"], retain_grants=True, sync_apps=sync, enable_incy=enable, **details,
                        sync_selection=issued_ids if sync else [], restrict_apps=restrictions,
                        hidden=len(old_items)-len(visible),
                        configurable=any(not r.get("device") and (r.get("wg_delivery") or r["service"] == "vless")
                                         for r in card["profiles"]),
                        selected=selected, incy_vless=incy_vless, incy_awg=incy_awg,
                        shared_incy_awg="incy" in current_apps, incy_independent=True,
                        selection_revision=registry.fingerprint("page-selection", card["revision"], selected,
                                                                current_app, standalone, old, {k:sorted(v) for k,v in grants.items()},
                                                                vl_apps, incy_vless, proxy_revision, proxy_visible,
                                                                proxy_unavailable)[:20],
                        vless_groups=[ids for ids in scopes_by_ref.values() if len(ids) > 1],
                        awg_options=[k for k,v in available.items() if standalone and v["fmt"] in AWG_FORMATS],
                        awg_allowed={k:sorted(grants[k] - {"incy"}) for k,v in available.items() if v["fmt"] in AWG_FORMATS},
                        awg_apps=current_app,
                        visible=visible,
                        current=[v["label"] for v in old["items"]] if old else [])
        ids, sep, apps = arg.partition(":")
        apps = apps if sep else "both"
        ids = list(dict.fromkeys(ids.split(",")))
        if follow:
            ids = card_page.regular(available)
            apps = "both"
        require(1 <= len(ids) <= 32 and all(i in available for i in ids),
                "Выберите доступные профили заново")
        if apps == "incy":
            targets = incy_targets(old, ids, available, policies, standalone, incy_vless)
            require(targets and (keep or not confirm), "Откройте страницу заново и проверьте доступность INCY.")
        limit = apps in ("only-awg", "only-amnezia")
        retain = apps in ("retain", "incy") or limit
        selected = ([dict(available[i]) for i in ids] if follow else
                    [retain_policy(available[i], prior if retain else {}, policies) for i in ids])
        if targets:
            policies = policies.copy()
            for item in selected:
                ref = item["ref"]
                if item["fmt"] != "awg" or ref not in targets:
                    continue
                if ref in policies:
                    policies[ref] = dict(policies[ref], incy=True)
                if "issued_policy" in item or "awg_apps" in item:
                    # Preserve the URL's own ceiling even when the profile
                    # permits more, including the original QR restriction.
                    ceiling = delivery_apps(item, standalone, None)
                    item.pop("awg_apps", None)
                    item["issued_policy"] = dict(apps=sorted(ceiling - {"incy"}), incy=True,
                                                 conf=item.get("issued_policy", {}).get("conf", True))
        if retain:
            apps = apps.removeprefix("only-") if limit else "both"
            require(all(delivery_apps(item, standalone, policies.get(item["ref"]))
                        for item in selected if item["fmt"] in WG_FORMATS),
                    "Приложения профиля и ссылки не совпадают. Проверьте раздел «Приложения».")
        require(apps in AWG_APPS, "Выберите AmneziaWG, AmneziaVPN или оба приложения")
        if apps != "both":
            require(standalone and any(v["fmt"] in AWG_FORMATS for v in selected),
                    "Выбор приложений доступен на отдельной странице с профилем AmneziaWG")
            for item in selected:
                if item["fmt"] in AWG_FORMATS:
                    if limit:
                        require(apps in delivery_apps(item, standalone, policies.get(item["ref"])),
                                "Приложение отключено в настройках выдачи профиля")
                    item["awg_apps"] = apps
                    require(delivery_apps(item, standalone, policies.get(item["ref"])),
                            "Приложение отключено в настройках выдачи профиля")
        vl = [v["ref"] for v in selected if v["fmt"] == "vless"]
        require(len(vl) == len(set(vl)), "Для двух режимов VLESS выберите один пункт «AntiZapret + полный VPN»")
    can_keep = bool(old and op != "unshare" and bool(old.get("standalone")) == standalone)
    if keep:
        require(can_keep, "Нет действующей страницы по этому адресу. Создайте новую ссылку.")
    # Bind reuse to this exact previous grant. A rotation or a different selection
    # invalidates the approval, even when both operations target the same card.
    details = {} if op == "unshare" else preview(ids, selected, standalone, policies, vl_apps, incy_vless)
    if targets:
        details["enable_incy"] = [v["label"] for v in selected if v["ref"] in targets]
    visible_labels = [v["label"] for v in selected]
    if follow:
        details["follows_card"] = True
        if proxy_enabled:
            details["summary"].append(PROXY_LABEL)
        if can_keep and proxy_visible and not proxy_enabled:
            details["legacy_proxy"] = True
        selected = card_page.bound_items(catalog, selected, devices)
        # A combined address must currently resolve to exactly the previewed
        # scope. During access reconciliation only the single-mode feed may
        # already be usable. Never silently publish a page missing VLESS.
        scopes = {available[k]["ref"]: available[k]["mode"] for k in ids if available[k]["fmt"] == "vless"}
        for item in selected:
            if item["fmt"] == "vless" and item["ref"] in scopes:
                row = next(r for r in card["profiles"] if r["ref"] == item["ref"])
                _, page, _ = source(root, row, "vless", item["mode"], pages)
                require(vless_mode(page, item["mode"], registry.disabled_modes(card, row)) == scopes[item["ref"]],
                        "VLESS ещё применяет режимы доступа. Откройте страницу через несколько секунд.")
    keep_token = (registry.fingerprint("share-keep", key, card["revision"], base, old["token"], selected,
                                       details, proxy_revision, proxy_visible)[:24]
                  if can_keep else None)
    token = keep_token if keep else registry.fingerprint(op, key, card["revision"], base, selected, details,
                                                       proxy_revision, proxy_visible)[:24]
    if not confirm:
        return dict(action=op, confirm=token, replacing=bool(old), keep_confirm=keep_token, incy_independent=True, **details,
                    profile_rules=op != "unshare" and any("issued_policy" in v for v in selected),
                    awg_apps=apps if op != "unshare" and standalone and any(v["fmt"] in AWG_FORMATS for v in selected) else None,
                    labels=visible_labels,
                    description=card["description"] if op != "unshare" and card["public"] else "")
    require(confirm == token, "План изменился. Проверьте его заново")
    if not group:
        group = groups[key] = dict(refs=[r["ref"] for r in card["profiles"]], description="", public=[])
    group["generation"] = secrets.token_hex(12)
    if op == "unshare":
        del group["share"]
        group["public"] = [r["ref"] for r in card["profiles"]
                           if r["source"] == "vless" and r["ref"] in group["public"]]
        return dict(saved=True, id=key)
    if targets and "wg_delivery" in group:
        group["wg_delivery"] = policies
    for item in selected:
        if targets:
            # incy_targets matched every row by identity, digest and scope.
            # Keep all original URLs irrespective of order or display label.
            previous = prior[item["ref"], item["fmt"], item["mode"]]
            item.update({k:previous[k] for k in ("file", "variants") if k in previous})
        elif item["fmt"] != "vless":
            if keep:
                # Only unchanged content, mode and delivery permissions may keep
                # a download URL. Never copy entries omitted from the new selection.
                previous = prior.get((item["ref"], item["fmt"], item["mode"]))
                if (previous and previous.get("file") and
                        {k:val for k,val in previous.items() if k not in ("file", "variants", "label")} ==
                        {k:val for k,val in item.items() if k != "label"}):
                    item.update({k:previous[k] for k in ("file", "variants") if k in previous})
                    continue
            item["file"] = secrets.token_hex(32)
            row = next(r for r in card["profiles"] if r["ref"] == item["ref"])
            if item["fmt"] == "awg" and row.get("version") == "3.1":
                digest, raw, _ = source(root, row, item["fmt"], item["mode"], pages)
                require(digest == item["digest"])
                item["variants"] = alternatives(root, row, raw)
    group["share"] = dict(token=old["token"] if keep else secrets.token_hex(32),
                          items=selected, standalone=standalone)
    if follow or (targets and old.get("follows_card")):
        group["share"]["follows_card"] = True
    return dict(saved=True, id=key, name=card["name"], url=base + "/" + group["share"]["token"])


def downloads(item, standalone, rule=None):
    """Map opaque URLs to a single preset and representation of the same grant."""
    if "file" not in item:
        return {}
    files = {item["file"]: ("", False)}
    routers = {registry.fingerprint(vendor, item["file"]): (vendor, False) for vendor in az_router.VENDORS}
    if item["fmt"] in ("ovpn", KEENETIC):
        files.update(routers)
    if item["fmt"] == "ovpn" and item["mode"] == "az":
        files[registry.fingerprint(KEENETIC, item["file"])] = (KEENETIC, False)
    files.update({v["token"]: (k, False) for k,v in item.get("variants", {}).items()})
    if item["fmt"] not in WG_FORMATS:
        return files
    apps = delivery_apps(item, standalone, rule)
    keys = {registry.fingerprint("amnezia", key): (preset, True) for key,(preset,_) in files.items()
            if "amnezia" in apps}
    if az_guide.permits_conf(apps):
        keys.update(files)
        keys.update(routers)
        if item["fmt"] == "wg" and item["mode"] == "az":
            key = az_router.MIKROTIK_ROUTES
            keys[registry.fingerprint(key, item["file"])] = (key, False)
        keys[registry.fingerprint(KEENETIC, item["file"])] = (KEENETIC, False)
    return keys


def mobile_copy(raw):
    import importlib
    return importlib.import_module("awg-export").mobile_copy(raw)


def amnezia(content, name, stock):
    import importlib
    export = importlib.import_module("awg-export")
    text = content.decode("utf-8-sig").replace("\r\n", "\n")
    conf = export.parse_conf(text)
    require(conf["peer"].get("Endpoint") and conf["peer"].get("PublicKey"))
    uri = export.build_vpn_uri(conf, name, stock_15=stock)
    export.verify_uri(uri, text, name)
    return name + ".vpn", uri.encode("ascii")


def account_summary(root, group, inventory=None):
    """Expose only the card's deadline and byte counters. Never include sibling grants."""
    budget = group.get("budget", {})
    summary = dict(until=group.get("access", {}).get("until", 0), limit=budget.get("limit", 0))
    if summary["limit"]:
        summary["used"] = budget["used"]
        if budget.get("next_reset"):
            summary["next_reset"] = budget["next_reset"]
        if budget.get("throttle") and registry.exhausted(group):
            summary["throttle"] = budget["throttle"]
    elif (root / registry.STORE.parent / "stats.db").is_file():
        if inventory is None:
            inventory = registry.inspect(root, with_peer_keys=True)
        try:
            sums, _ = registry.quota_module().totals(
                root, {"card": {"refs": group["refs"], "budget": {"vless": {}}}}, inventory, display_only=True)
            summary["used"] = sum(sums.values())
        except (OSError, ValueError):
            pass  # The statistics database may still be initializing.
    return summary


def resolve(root, token, standalone=False, *, groups=None, inventory=None):
    """Only an exact random capability can select a grant. Never accept a path."""
    require(re.fullmatch("[0-9a-f]{64}", token))
    retry = groups is None and inventory is None
    if groups is None:
        groups = registry.load(root / registry.STORE)
    for key, group in groups.items():
        grant = group.get("share")
        if not grant or bool(grant.get("standalone")) != standalone:
            continue
        subscription = secrets.compare_digest(az_incy.token(grant), token)
        landing = subscription or secrets.compare_digest(grant["token"], token)
        policies = group.get("wg_delivery", {})
        items = grant["items"] if landing else [
            i for i in grant["items"] if token in downloads(i, standalone, policies.get(i["ref"]))]
        if not items and not (landing and not subscription and grant.get("follows_card") is True):
            continue
        require(not registry.closed(group))
        snapshot = {}
        _, title, pages = settings(root, standalone, snapshot=snapshot if landing else None)
        if subscription and snapshot.get("ready") is False and any(i["fmt"] == "vless" for i in items):
            # A partial 200 would make the client remove profiles during a reboot.
            return "retry", b""
        incy = az_incy.Subscription()
        admitted = []
        if inventory is None:
            inventory = registry.inspect(root, with_peer_keys=landing)
        current = {r["ref"]:dict(r, service=registry.service(r)) for r in inventory["records"]
                   if allowed(r, inventory["issues"])}
        bundles = []
        names = []
        for item in items:
            try:
                ref, fmt, mode = item["ref"], item["fmt"], item["mode"]
                router = group.get("router_policy")
                router_enabled = router is None or router.get("files") is True
                if fmt == KEENETIC and router is not None and (
                        not router_enabled or device_token(item) not in router["devices"]):
                    continue
                require(ref in group["refs"])
                row = current[ref]
                disabled = registry.disabled_modes(group, row)
                if mode in disabled or len(disabled) == 2:
                    continue
                digest, content, expiry = source(root, row, fmt, mode, pages)
                require(digest == item["digest"])
                rule = policies.get(ref)
                allow_incy = fmt in AWG_FORMATS and "incy" in delivery_apps(item, standalone, rule)
                if not landing:
                    preset, app = downloads(item, standalone, rule)[token]
                    if not router_enabled and preset in (*az_router.VENDORS, az_router.MIKROTIK_ROUTES, KEENETIC):
                        continue
                    if preset == az_router.MIKROTIK_ROUTES:
                        conf = router_wg(row, fmt, mode, content)[1]
                        routes = az_router.mikrotik_routes(root, read, conf)
                        require(routes)
                        return f'az-wg-{row["name"]}-mikrotik-routes.txt', routes
                    if preset in az_router.VENDORS:
                        if fmt == KEENETIC:
                            require(any(ref in d["refs"] for d in group.get("devices", {}).values()))
                            if row["source"].startswith("awg"):
                                require(not rule or (rule["conf"] and "awg" in rule["apps"]))
                        raw = router_files(root, row, fmt, mode, content, only=preset)[preset]
                        ovpn = row["source"] == "openvpn"
                        kind = "ovpn" if ovpn else row["source"].split("/")[0] if fmt in ("awg", KEENETIC) else fmt
                        suffix = "-udp.ovpn" if ovpn else ".conf"
                        return f'{mode}-{kind}-{row["name"]}-{preset}{suffix}', raw
                if fmt == KEENETIC:
                    device = next((d for d in group.get("devices", {}).values() if ref in d["refs"]), None)
                    require(device)
                    if row["source"].startswith("awg"):
                        require(not rule or (rule["conf"] and "awg" in rule["apps"]))
                        if not landing:
                            return f'{mode}-awg-{row["name"]}-keenetic.conf', content
                        bundles.append(dict(format=KEENETIC, mode=mode, keenetic=item["file"],
                                            routers=router_tokens(item, row, root, content),
                                            label=item["label"].split(" · ", 1)[-1], routerWG=row["version"],
                                            expires=group.get("access", {}).get("until", 0)))
                        names.append(group.get("owner_name") or "AWG")
                        continue
                    require(mode == "az")
                    if not landing:
                        return f'az-ovpn-{row["name"]}-keenetic-udp.ovpn', content
                    bundles.append(dict(format=KEENETIC, mode=mode, keenetic=item["file"],
                                        routers=router_tokens(item, row, root, content),
                                        label=item["label"].split(" · ", 1)[-1],
                                        expires=group.get("access", {}).get("until", 0)))
                    names.append(group.get("owner_name") or "OpenVPN")
                    continue
                if not landing:
                    ext = "ovpn" if fmt == "ovpn" else "conf"
                    kind = row["source"].split("/")[0] if fmt == "awg" else fmt
                    filename = f'{mode}-{kind}-{row["name"]}.{ext}'
                    if preset == KEENETIC:
                        if fmt in WG_FORMATS:
                            _, raw = router_wg(row, fmt, mode, content)
                            return f'{mode}-{kind}-{row["name"]}-keenetic.conf', raw
                        return f'az-ovpn-{row["name"]}-keenetic-udp.ovpn', keenetic_copy(root, row, content)
                    if preset:
                        content = variant(content, preset, item["variants"][preset]["params"])
                        filename = filename[:-5]+"-"+PRESET_FILES[preset]+".conf"
                    if app:
                        return amnezia(content, filename[:-5], fmt == "am")
                    return filename, content
                if fmt == "vless":
                    bundle = {k:content[k] for k in ("expires", "usage", "choices", "files", "combined",
                                                     "amneziaFiles", "amneziaKeys") if k in content}
                    if row.get("hwid"):
                        bundle.pop("amneziaKeys", None)
                    mode = vless_mode(bundle, mode, disabled)
                    if not mode:
                        continue
                    if row.get("hwid"):
                        bundle["hwid"] = True
                        bundle.pop("amneziaFiles", None)
                else:
                    bundle = dict(expires=expiry, file=item["file"], format=fmt, mode=mode,
                                  variants={k:v["token"] for k,v in item.get("variants",{}).items()})
                    if fmt == "awg" and row.get("version") in ("2.0", "3.1"):
                        bundle["version"] = row["version"]
                    if router_enabled and (fmt == "ovpn" or (fmt in WG_FORMATS and item["file"] in downloads(item, standalone, rule))):
                        routers = router_tokens(item, row, root, content)
                        if routers:
                            bundle["routers"] = routers
                    if router_enabled and fmt == "ovpn" and mode == "az":
                        try:
                            keenetic_copy(root, row, content)
                        except ERRORS:
                            pass  # A missing or mismatched UDP sibling never hides the original.
                        else:
                            bundle[KEENETIC] = registry.fingerprint(KEENETIC, item["file"])
                    if bundle["variants"]:
                        markers = {line.strip() for line in content.decode("utf-8-sig").splitlines()}
                        bundle["issued"] = next((k for k in PRESET_FILES
                            if "# awg-client-preset = " + k in markers), "default")
                    if fmt in WG_FORMATS:
                        permitted = downloads(item, standalone, rule)
                        if not permitted:
                            if not allow_incy:
                                continue
                            bundle.update(incyOnly=True, qr=False)
                            bundle.pop("issued", None)
                        if not (rule or {}).get("conf", True) or not item.get("issued_policy", {}).get("conf", True):
                            bundle["qr"] = False
                        keys = {preset:key for key,(preset,app) in permitted.items() if app}
                        if keys:
                            bundle["amnezia"] = keys
                        if router_enabled and item["file"] in permitted:
                            try:
                                version, _ = router_wg(row, fmt, mode, content)
                            except ERRORS:
                                pass  # Router compatibility never blocks the original.
                            else:
                                bundle.update(routerWG=version, keenetic=registry.fingerprint(KEENETIC, item["file"]))
                        if item["file"] not in permitted:
                            del bundle["file"]
                            bundle["variants"] = {k:v for k,v in keys.items() if k}
                bundle["label"] = item["label"].split(" · ", 1)[-1]
                if fmt == "vless" and mode != item["mode"]:
                    bundle["label"] = "VLESS · " + MODES[mode]
                if any(other["ref"] != ref and other["label"].endswith(" · " + bundle["label"])
                       for other in items):
                    bundle["label"] += " (" + row["name"] + ")"
                end = group.get("access", {}).get("until")
                if end:
                    bundle["expires"] = min(bundle.get("expires") or end, end)
                bundles.append(bundle)
                names.append(row["name"])
                if incy.add(snapshot, row, bundle, mode, content, allow_awg=allow_incy):
                    admitted.append((len(bundles) - 1, mode))
            except ERRORS:
                continue
        proxy = None
        client = " / ".join(dict.fromkeys(names)) if bundles else None
        if landing and not subscription and (bundles or grant.get("follows_card") is True):
            try:
                proxy = _page_proxy(root, key, token, client, retry=retry)
            except _RefreshPage:
                # Discard all pre-edit bundles, including files and newly revoked modes.
                return resolve(root, token, standalone, groups=registry.load(root / registry.STORE))
            if not bundles and proxy and proxy.get("name"):
                page = dict(title=title, client=proxy["name"], bundles=[], mtproxy=dict(proxy, only=True),
                            account=account_summary(root, group, inventory))
                return "", json.dumps(page).encode()
        if landing and bundles:
            if subscription:
                if not incy:
                    return None
                account = account_summary(root, group, inventory)
                return "incy", json.dumps(incy.response(snapshot, account)).encode()
            page = dict(title=title, client=client, bundles=bundles,
                        account=account_summary(root, group, inventory))
            if proxy:
                page["mtproxy"] = proxy
            if incy and incy.awg:
                page["incy"] = az_incy.token(grant)
                page["incyVless"] = bool(incy.vless)
            page["guide"] = az_guide.page(bundles, admitted if "incy" in page else [])
            if group["public"]:
                page["description"] = group["description"]
            return "", json.dumps(page).encode()
        break
    return None


class _RefreshPage(Exception):
    """The registry writer finished. Re-read the grant once before responding."""


def _page_proxy(root: Path, key: str, token: str, name: str | None, *, retry: bool = False) -> dict[str, str] | None:
    # The public template and optional helpers may be upgraded separately.
    try:
        if (root / "var/lib/az-hub/components/mt-users.json").is_file():
            import az_mt_delivery
            try:
                return az_mt_delivery.page(root, key, token, name)
            except BlockingIOError:
                if retry and az_mt_delivery.wait_registry(root):
                    raise _RefreshPage from None
    except (ImportError, OSError, AttributeError, ValueError):
        return None
    return None
