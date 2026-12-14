#!/usr/bin/python3
"""Local administration. All mutable data belongs exclusively to az-vless."""
import argparse
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import socket
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, quote, urlsplit

import android_profile
import disconnect
import feed as delivery
import options
import network as net
import online
import upstream
import profiles as p
import subscription_port
import units

ETC = Path(units.ETC)
STATE = ETC / "state.json"
SERVER = ETC / "server.json"
FEED = ETC / "feed.json"
CURRENT = Path(units.ROOT)
CTL = Path(units.CTL)
UNIT = Path("/etc/systemd/system")
XR = CURRENT / "xray"
SRC = Path(__file__).resolve().parent
FILES = ("manage.py", "profiles.py", "network.py", "units.py", "feed.py", "ports.py", "probe.py", "upstream.py",
         "android_profile.py", "singbox.py", "options.py", "disconnect.py", "setup_vless.py", "online.py", "entry.py",
         "subscription_port.py", "subscription-tls.conf.in", "connect.html", "lean-qr.js", "page_style.py")
SUBSCRIPTIONS = (*android_profile.TARGETS, "singbox")
LINK_KEYS = (*SUBSCRIPTIONS, "happ-az", "vpn", *p.XHTTP_LINKS, *p.PAGE_KEYS, *p.APP_KEYS)
CORE = "az-vless.service"
NETWORK = "az-vless-net.service"
ENTRY = "az-vless-entry.socket"
PROXY = "az-vless-entry.service"
SUB = "az-vless-feed.socket"
TIMER = "az-vless-sync.timer"
CONFIRM = Path("/run/az-vless-confirm")


def encode(x):
    return (json.dumps(x, sort_keys=True, indent=2) + "\n").encode()


def durable(path):
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, data, mode=0o600):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        durable(path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def point(path, target):
    if target is None:
        path.unlink(missing_ok=True)
        return
    tmp = path.with_name("." + path.name + secrets.token_hex(8))
    tmp.symlink_to(target)
    os.replace(tmp, path)
    durable(path)


def system(*args):
    return net.run("systemctl", *args)


def live(name):
    return subprocess.run(["systemctl", "is-active", "--quiet", name]).returncode == 0


def read():
    c = json.loads(STATE.read_bytes())
    p.validate(c)
    return c


def check_dns_unit():
    path = UNIT / units.DNS
    p.require(not path.is_symlink() and (not path.exists() or
              (path.is_file() and path.read_bytes().startswith(units.DNS_OWNER.encode()))),
              "Чужой файл службы " + units.DNS)


def prepare_dns():
    # Only the binary package. Never install or enable the host dnsmasq service.
    check_dns_unit()
    binary = "/usr/sbin/dnsmasq"
    if not Path(binary).is_file():
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="l")
        for args in (["update"], ["install", "-y", "--no-remove", "--no-install-recommends", "dnsmasq-base"]):
            subprocess.run(["apt-get", *args], env=env, check=True, stdout=sys.stderr, timeout=300)
    net.run(binary, *units.DNS_ARGS, "--test")


def stage(binary, digest):
    binary = Path(binary).read_bytes()
    p.require(hashlib.sha256(binary).hexdigest() == digest.lower(), "SHA-256 Xray не совпадает")
    prepare_dns()
    files = {f: (SRC / f).read_bytes() for f in FILES}
    files["xray"] = binary
    # Capability belongs to this immutable release. Rollback switches it with Xray.
    if digest.lower() == disconnect.BINARY:
        # This upstream revision dropped the vnext client JSON used by installed
        # apps. Validate exported files with the pinned client, never run it as a service.
        for candidate in (CURRENT/"client-check", XR):
            if candidate.is_file():
                validator = candidate.read_bytes()
                if hashlib.sha256(validator).hexdigest() == disconnect.CLIENT:
                    break
        else:
            import setup_vless
            with tempfile.TemporaryDirectory() as tmp:
                validator = setup_vless.download(Path(tmp)).read_bytes()
            p.require(hashlib.sha256(validator).hexdigest() == disconnect.CLIENT, "Проверьте версию валидатора")
        files["client-check"] = validator
        files["disconnect.sha256"] = (disconnect.BINARY + "\n").encode()
    CURRENT.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    CURRENT.parent.chmod(0o755)
    release = Path(tempfile.mkdtemp(prefix="release-", dir=CURRENT.parent))
    for f, data in files.items():
        write(release / f, data, 0o755 if f in ("manage.py", "xray", "client-check") else 0o644)
    release.chmod(0o755)
    net.run(release / "xray", "version")
    return release


def keypair(binary):
    keys = dict(line.split(":", 1) for line in net.run(binary, "x25519").splitlines() if ":" in line)
    return dict(private=keys["PrivateKey"].strip(), public=keys["Password (PublicKey)"].strip())


def initial(args, binary):
    return dict(version=1, host=args.host, port=args.port, sni=args.sni, base=args.base.rstrip("/"),
                **keypair(binary), subscription_key=secrets.token_hex(32), sid=secrets.token_hex(8), users={})


def check(binary, cfg):
    if any("vnext" in outbound.get("settings", {}) for outbound in cfg.get("outbounds", [])):
        sibling = Path(binary).with_name("client-check")
        if sibling.with_name("disconnect.sha256").is_file():
            binary = sibling
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.json"
        write(path, encode(cfg))
        net.run(binary, "run", "-test", "-c", path)


def mobile_path(c, user, target):
    # A classic URL already contains user["token"]. Never derive the more
    # privileged two-profile link from that public-to-the-holder value alone.
    message = "\0".join(("az-mobile-v1", target, user["token"], user["az"], user["vpn"]))
    key = user.get("legacy_links", {}).get(target)
    if not key:
        secret = c.get("subscription_key", c["private"])
        key = hmac.digest(secret.encode(), message.encode(), "sha256").hex()
    # Existing nginx accepts bare 64-hex paths. The HMAC still binds the format.
    if target in ("singbox", "vpn", *p.PAGE_KEYS) or target.startswith(("xhttp-", "tls-", "app-")):
        return "/" + key
    prefix = "happ" if target == "happ-az" else target
    return "/" + prefix + "-" + key


def rotate_keys(c, now):
    # Pre-upgrade URLs were HMACs keyed by the REALITY private key. Preserve
    # only their final opaque suffixes, never the retired private key.
    if "subscription_key" not in c:
        for user in c["users"].values():
            user["legacy_links"] = {t: mobile_path(c, user, t).lstrip("/").rsplit("-", 1)[-1]
                                    for t in LINK_KEYS}
        c["subscription_key"] = secrets.token_hex(32)
    c.update(keypair(XR))
    if c.get("key_days"):
        c["key_due"] = now + c["key_days"] * 86400
    p.validate(c)


def happ_az_path(c, user):
    # Separate HMAC domain, same public prefix for existing nginx installations.
    # Never reuse the older URL: it already grants both credentials.
    return mobile_path(c, user, "happ-az")


def subscriptions(c, name, happ="az", *, vpn_only=False, xhttp=None, tls=False, v2rayng="az"):
    if xhttp is None and not vpn_only:
        tls = tls or p.primary(c) == "tls"
        xhttp = p.primary(c) == "xhttp"
    xhttp = xhttp or tls
    p.require(v2rayng == "az" or (xhttp and v2rayng in ("both", "vpn") and happ == "az"),
              "Для полной подписки v2rayNG выберите XHTTP Reality или XHTTP TLS")
    p.require(xhttp or c["port"], "TCP Reality выключен")
    if xhttp:
        p.require(c.get("tls_port" if tls else "xhttp_port") and not vpn_only, "Нужен включённый XHTTP и подписка Happ или v2rayNG")
    user = c["users"][name]
    p.require(p.active(user), "Проверьте паузу в карточке, срок и лимит трафика")
    if not c["base"]:
        return {}
    published = json.loads(FEED.read_bytes())
    return published_links(c, user, published, happ, vpn_only, xhttp, tls, v2rayng)


def published_links(c, user, published, happ="az", vpn_only=False, xhttp=False, tls=False, v2rayng="az"):
    c = p.advertised(c)
    if v2rayng != "az":
        path = mobile_path(c, user, ("tls-" if tls else "xhttp-") + "v2rayng-" + v2rayng)
        if published.get(path, {}).get("scope") != v2rayng:
            return {}
        title = p.titles(c, xhttp=True, tls=tls)[v2rayng]
        return {"v2rayng": c["base"] + path + "#" + quote(title, safe="")}
    if vpn_only:
        path = mobile_path(c, user, "vpn")
        if published.get(path, {}).get("target") != "vpn":
            return {}
        return {"vpn": c["base"] + path + "#" + quote(p.titles(c)["vpn"], safe="")}
    links = {}
    for target in SUBSCRIPTIONS:
        path = mobile_path(c, user, target)
        if target == "happ" and happ == "az":
            path = happ_az_path(c, user)
        if xhttp:
            if target not in p.XHTTP_TARGETS:
                continue
            scope = "happ-az" if target == "happ" and happ == "az" else target
            path = mobile_path(c, user, ("tls-" if tls else "xhttp-") + scope)
        if path in published:
            links[target] = c["base"] + path
            # v2rayNG 2.4.5 initializes the local group from URI.fragment.
            # HTTP never sends this suffix, so existing URLs stay valid.
            if target in ("v2rayng", "v2rayng-tun"):
                links[target] += "#" + quote(p.titles(c, xhttp=xhttp, tls=tls)["az"], safe="")
            elif target == "singbox":
                links[target] = ("sing-box://import-remote-profile?url=" + quote(links[target], safe="")
                                 + "#" + quote(p.titles(c)["az"], safe=""))
    return links


def app_link(c, user, data, app, scope="az"):
    base = p.advertised(c)["base"]
    if not base:
        return {}
    if app == "singbox":
        if scope != "az" or not c["port"]:
            return {}
        url = published_links(c, user, data).get(app)
        return {app: url} if url else {}
    path = mobile_path(c, user, f"app-{app}-{scope}")
    if path not in data.get("groups", {}):
        return {}
    suffix = "#" + quote(p.titles(c)[scope], safe="") if app == "v2rayng" else ""
    return {app: base + path + suffix}


def app_groups(c, data):
    # Independent grants. Neither a URL nor a profile contains the other scope's token.
    groups = {}
    ports = p.inputs(p.advertised(c))
    order = sorted(ports, key=lambda k: k != p.primary(c))
    if "ng_vpn" not in data:
        data["ng_vpn"] = ng_vpn(c, {"vpn": ""})
    if "mobile" not in data:
        data["happ_vpn"] = android_profile.happ_vpn(p.client(c, {"vpn": ""}, "vpn", []), options.flags(c)["vpn"])
    for user in c["users"].values():
        if not p.active(user):
            continue
        for app in ("happ", "v2rayng"):
            for scope, modes in (("az", ["az"]), ("both", ["az", "vpn"]), ("vpn", ["vpn"])):
                # Keep the original URL but never widen a single-mode subscription.
                modes = [mode for mode in modes if mode in p.enabled_modes(user)]
                if not modes:
                    continue
                if "az" in modes and "mobile" not in data:
                    continue
                group = dict(target=app, scope=modes[0] if len(modes) == 1 else scope, expires=p.deadline(user),
                             profiles=[], **profile_options(user))
                if "quota" in user:
                    group["usage"] = usage(user["quota"])
                for mode in modes:
                    # Match the per-client settings used by each individual export.
                    key = app if mode == "az" or app == "happ" else "vpn"
                    pair = user.get("transport", {}).get(key)
                    for kind in order:
                        group["profiles"].append(dict(kind=kind, mode=mode, uid=user[mode],
                            transport=pair, port=ports[kind],
                            host=urlsplit(c["base"]).hostname if kind == "tls" else "",
                            happ_fp=user.get("happ_fingerprint", "firefox")))
                groups[mobile_path(c, user, f"app-{app}-{scope}")] = group
    if groups:
        data["groups"] = groups


def restrict_modes(c, user, data):
    """Narrow legacy URLs in place. Never return the disabled UUID, even in a download."""
    modes = p.enabled_modes(user)
    if modes == p.MODES or not modes:
        return
    mode, = modes
    if mode == "vpn":
        data.pop("/" + user["token"], None)
        data.pop(mobile_path(c, user, "singbox"), None)
    else:
        data.pop(mobile_path(c, user, "vpn"), None)
    for prefix in ("", "xhttp-", "tls-"):
        if mode == "vpn":
            for key in ("happ-az", "v2rayng", "v2rayng-tun"):
                data.pop(mobile_path(c, user, prefix + key), None)
        happ = data.get(mobile_path(c, user, prefix + "happ"))
        if happ:
            if mode == "az":
                happ.pop("vpn")
                happ.setdefault("happ_fingerprint", "firefox")
            else:
                happ.pop("uid")
        if prefix:
            both = mobile_path(c, user, prefix + "v2rayng-both")
            single = mobile_path(c, user, prefix + ("v2rayng" if mode == "az" else "v2rayng-vpn"))
            if both in data:
                data[both] = dict(data[single])
            if mode == "az":
                data.pop(mobile_path(c, user, prefix + "v2rayng-vpn"), None)


def restrict_feeds(c, data):
    groups = data.get("groups", {})
    for user in c["users"].values():
        restrict_modes(c, user, data)
        apps, _ = p.effective_page_policy(user)
        if apps == list(p.PAGE_APPS):
            continue
        # Classic JSON and the universal full-VPN URI have no application identity.
        data.pop("/" + user["token"], None)
        for key in LINK_KEYS:
            path = mobile_path(c, user, key)
            item = groups.get(path) or data.get(path)
            if item and item["target"].removesuffix("-tun") not in apps:
                data.pop(path, None)
                groups.pop(path, None)


def connection_pages(c, feed):
    # Build the grant on the server. Never send a broader menu and hide it in JS.
    transports = sorted(p.inputs(c), key=lambda key: key != p.primary(c))
    pages = {}
    downloads = {}
    for name, user in c["users"].items():
        if not p.active(user):
            continue
        apps, json_files = p.effective_page_policy(user)
        modes = p.enabled_modes(user)
        choices = []
        for kind in transports:
            opts = dict(xhttp=kind != "tcp", tls=kind == "tls")
            def links(**kw):
                return published_links(c, user, feed, **opts, **kw)

            limited = links()
            for app in ("happ", "v2rayng", "singbox"):
                if app in limited:
                    choices.append([app, kind, "az", limited[app]])
            pair = links(happ="both").get("happ")
            if pair and modes == p.MODES:
                choices.append(["happ", kind, "both", pair])
            if kind == "tcp":
                vpn = links(vpn_only=True).get("vpn")
                if vpn:
                    for app in ("happ", "v2rayng"):
                        choices.append([app, kind, "vpn", vpn])
            else:
                for scope in ("both", "vpn"):
                    link = links(v2rayng=scope).get("v2rayng")
                    if link:
                        choices.append(["v2rayng", kind, scope, link])
        for scope in ("az", "both", "vpn"):
            if scope != "both" and scope not in modes:
                continue
            allowed = [row for row in choices if scope == "both" or row[2] == scope]
            if modes == p.MODES and apps == list(p.PAGE_APPS) and (
                    not allowed or (scope == "both" and not any(row[2] == "both" for row in allowed))):
                continue
            page = dict(_scope=scope, _ref=hashlib.sha256(json.dumps(["vless", [user["az"], user["vpn"]]],
                                                      separators=(",", ":")).encode()).hexdigest(),
                        title=c.get("title") or urlsplit(c["base"]).hostname,
                        client=name, expires=p.deadline(user), choices=allowed)
            if "quota" in user:
                page["usage"] = usage(user["quota"])
            path = mobile_path(c, user, "page-" + scope)
            pages[path] = page
            page["combined"] = []
            for app in ("happ", "v2rayng"):
                for grant in (("both", "az", "vpn") if scope == "both" else (scope,)):
                    if grant == "both" and modes != p.MODES:
                        continue
                    url = app_link(c, user, feed, app, grant).get(app)
                    if not url:
                        continue
                    source = mobile_path(c, user, f"app-{app}-{grant}")
                    files = []
                    for spec in (feed["groups"][source]["profiles"] if json_files else ()):
                        kind, mode = spec["kind"], spec["mode"]
                        token = hashlib.sha256(encode(["app-download", path, source, kind, mode])).hexdigest()
                        files.append([kind, mode, token])
                        downloads["/" + token] = dict(page=path, group=source, kind=kind, mode=mode,
                                                      filename=f"{mode}-{app}-{kind}-{name}.json")
                    page["combined"].append([app, "all", grant, url, files])
            page["files"] = {}
            if not json_files:
                continue
            for app, kind, grant, link in allowed:
                if app == "singbox":
                    link = parse_qs(urlsplit(link).query)["url"][0]
                source = "/" + urlsplit(link).path.rsplit("/", 1)[1]
                item = feed[source]
                if item.get("target") == "vpn":
                    if "ng_vpn" not in feed:
                        feed["ng_vpn"] = ng_vpn(c, {"vpn": ""})
                    item["download_full"] = dict(uid=user["vpn"], transport=p.transports(user)["vpn"],
                                                 **profile_options(user))
                key = "-".join((app, kind, grant))
                files = page["files"][key] = {}
                for mode in (("az", "vpn") if grant == "both" else (grant,)):
                    token = hashlib.sha256(encode(["download", path, key, mode])).hexdigest()
                    files[mode] = token
                    downloads["/" + token] = dict(page=path, source=source, mode=mode,
                                                  index=int(grant == "both" and mode == "vpn"),
                                                  filename=f"{mode}-{app}-{kind}-{name}.json")
    feed.pop("downloads", None)
    if downloads:
        feed["downloads"] = downloads
    feed.pop("pages", None)
    if pages:
        feed["pages"] = pages


def page_link(c, name, scope):
    policy = Path("/etc/az-hub/page.json")
    if policy.exists() and not json.loads(policy.read_bytes()).get("enabled"):
        return {}
    user = c["users"][name]
    p.require(p.active(user), "Проверьте паузу в карточке, срок и лимит трафика")
    if not c["base"]:
        return {}
    path = mobile_path(c, user, "page-" + scope)
    if path not in json.loads(FEED.read_bytes()).get("pages", {}):
        return {}
    return {"page": p.advertised(c)["base"] + path}


def mobile_feed(c, classic, feed):
    # Store a fixed number of templates. Never put server keys in feed.json.
    try:
        flags = options.flags(c)
        templates = {t: android_profile.android(classic, t, flags["az"]) for t in android_profile.TARGETS}
    except android_profile.PoolConflict:
        # An incompatible route list must not stop existing AZ/VPN service.
        return
    templates["vpn"] = android_profile.happ_vpn(p.client(c, {"vpn": ""}, "vpn", []), flags["vpn"])
    feed["mobile"] = templates
    for user in c["users"].values():
        if "/" + user["token"] not in feed:
            continue
        for target in SUBSCRIPTIONS:
            item = dict(target=target, expires=p.deadline(user), uid=user["az"])
            item.update(profile_options(user))
            key = "v2rayng" if target == "v2rayng-tun" else target
            if key in user.get("transport", {}):
                item["transport"] = user["transport"][key]
            if target == "happ":
                feed[happ_az_path(c, user)] = dict(item, happ_fingerprint=user.get("happ_fingerprint", "firefox"))
                item["vpn"] = user["vpn"]
                # Old accounts and their URLs retain their original TLS settings.
                if "happ_fingerprint" in user:
                    item["happ_fingerprint"] = user["happ_fingerprint"]
            feed[mobile_path(c, user, target)] = item
        if c.get("xhttp_port"):
            for target in p.XHTTP_TARGETS:
                original = feed[mobile_path(c, user, target)]
                feed[mobile_path(c, user, "xhttp-" + target)] = dict(original, xhttp_port=c["xhttp_port"])
        if c.get("tls_port"):
            for target in p.XHTTP_TARGETS:
                original = feed[mobile_path(c, user, target)]
                feed[mobile_path(c, user, "tls-" + target)] = dict(
                    original, xhttp_port=c["tls_port"], tls_host=urlsplit(c["base"]).hostname)


def ng_vpn(c, user):
    # v2rayNG requires routing to recognize a standalone Xray profile.
    # Empty rules keep all destinations on the first outbound (proxy).
    return dict(p.client(c, user, "vpn", []), remarks="VPN (full)", routing={"rules": []})


def ng_xhttp_feed(c, feed):
    # Separate tokens keep previously shared AZ links permanently AZ-only.
    # Full VPN also works when the local FakeDNS pool is unavailable.
    for prefix, port in (("xhttp-", c.get("xhttp_port")), ("tls-", c.get("tls_port"))):
        if not port:
            continue
        feed["ng_vpn"] = ng_vpn(c, {"vpn": ""})
        for user in c["users"].values():
            if "/" + user["token"] not in feed:
                continue
            vpn = dict(uid=user["vpn"], transport=user.get("transport", {}).get("vpn"), **profile_options(user))
            item = dict(target="v2rayng", scope="vpn", expires=p.deadline(user), xhttp_port=port, full=vpn)
            if prefix == "tls-":
                item["tls_host"] = urlsplit(c["base"]).hostname
            if "quota" in user:
                item["usage"] = usage(user["quota"])
            feed[mobile_path(c, user, prefix + "v2rayng-vpn")] = item
            az = feed.get(mobile_path(c, user, prefix + "v2rayng"))
            if az:
                feed[mobile_path(c, user, prefix + "v2rayng-both")] = dict(az, scope="both", full=vpn)


def profile_options(user):
    result = {}
    if user.get("fingerprint", "chrome") != "chrome":
        result["fingerprint"] = user["fingerprint"]
    if user.get("sniffing", "auto") != "auto":
        result.update(sniff=p.sniff(user["sniffing"]), fake_sniff=p.sniff(user["sniffing"], fake=True))
    return result



def device_ref(user):
    return hashlib.sha256(json.dumps(["vless", [user["az"], user["vpn"]]], separators=(",", ":")).encode()).hexdigest()


def protect_subscriptions(c, feed):
    rules = {}
    for user in c["users"].values():
        binding = user.get("device_binding")
        if not binding or not p.active(user):
            continue
        paths = ["/" + user["token"]] + [mobile_path(c, user, k) for k in LINK_KEYS]
        for path in paths:
            if path in feed or path in feed.get("groups", {}):
                rules[path] = binding
    if rules:
        feed["_bindings"] = rules


def binding_snapshot(c, folder=delivery.BINDINGS):
    import copy
    saved = copy.deepcopy(c)
    for user in saved["users"].values():
        rule = user.get("device_binding")
        if rule:
            path = folder / rule["nonce"]
            if "digest" not in rule and path.exists():
                digest = path.read_text()
                p.require(re.fullmatch("[a-f0-9]{64}", digest), "Повреждена привязка устройства")
                rule["digest"] = digest
    return saved


def forward_hwid():
    # Existing managed sites include this folder in the subscription location only.
    if not options.MANAGED.exists():
        return
    p.require(b"include /etc/az-subscription/guard/*.conf;" in subscription_port.SITE.read_bytes(),
              "Обновите HTTPS подписки для передачи X-HWID")
    guard = Path("/etc/az-subscription/guard/hub-device.conf")
    content = b"proxy_set_header X-HWID $http_x_hwid;\n"
    if guard.exists():
        p.require(guard.read_bytes() == content, "Проверьте настройку передачи X-HWID")
        return
    guard.parent.mkdir(mode=0o700, exist_ok=True)
    write(guard, content)
    try:
        net.run("nginx", "-t")
        system("reload", "nginx")
    except Exception:
        guard.unlink(missing_ok=True)
        raise

def build(c, nets, binary, verify=True):
    p.validate(c)
    server = p.server(c)
    if verify:
        check(binary, server)
    feed = {}
    sample = next((u for u in c["users"].values() if p.active(u)), None) or p.new_user()
    if verify:
        for mode in p.MODES:
            if c["port"]:
                check(binary, p.client(c, sample, mode, nets))
            if c.get("xhttp_port"):
                check(binary, p.xhttp_profile(p.client(c, sample, mode, nets), c["xhttp_port"]))
            if c.get("tls_port"):
                check(binary, p.xhttp_profile(p.client(c, sample, mode, nets), c["tls_port"], urlsplit(c["base"]).hostname))
    if c["base"]:
        for u in c["users"].values():
            if p.active(u):
                feed["/" + u["token"]] = dict(expires=p.deadline(u), uid=u["az"], **profile_options(u))
                if not c["port"]:
                    continue
                # Independent of FakeDNS pool availability and all AZ URLs.
                item = dict(target="vpn", expires=p.deadline(u), uri=p.link(c, u))
                if "quota" in u:
                    item["usage"] = usage(u["quota"])
                feed[mobile_path(c, u, "vpn")] = item
        if feed:
            feed["titles"] = dict(p.titles(c), update_hours=c.get("update_hours", 6))
            if c.get("xhttp_port"):
                feed["xhttp_titles"] = dict(p.titles(c, xhttp=True), update_hours=c.get("update_hours", 6))
            if c.get("tls_port"):
                feed["tls_titles"] = dict(p.titles(c, tls=True), update_hours=c.get("update_hours", 6))
            # Store one route list regardless of the number of subscribers.
            feed["template"] = p.client(c, {"az": ""}, "az", nets)
            mobile_feed(p.advertised(c), feed["template"], feed)
            ng_xhttp_feed(p.advertised(c), feed)
            if not c["port"]:
                # Only publish XHTTP tokens. The shared templates are converted at request time.
                feed = {k: v for k, v in feed.items() if not k.startswith("/") or v.get("xhttp_port")}
            quotas = {u["az"]: u["quota"] for u in c["users"].values() if "quota" in u}
            for path, item in feed.items():
                if not path.startswith("/"):
                    continue
                q = quotas.get(item.get("uid"))
                if q:
                    item["usage"] = usage(q)
            app_groups(c, feed)
            restrict_feeds(c, feed)
            connection_pages(c, feed)
            protect_subscriptions(c, feed)
    return {SERVER: encode(server), FEED: encode(feed), STATE: encode(c),
            ETC / "resolv.conf": b"nameserver 127.0.0.1\n"}


def ready():
    for _ in range(20):
        try:
            if live(CORE):
                return counters()
        except ValueError:
            pass
        time.sleep(.25)
    raise ValueError("Xray не ответил на локальный Stats API")


def api(command, *args, data=None):
    return net.run("ip", "netns", "exec", net.NS, XR, "api", command,
                   "--server=127.0.0.1:10085", *args, data=data)


def accounts(server, tag=p.INBOUND):
    inbound, = [i for i in server["inbounds"] if i["tag"] == tag]
    return {u["email"]: (u["id"], u.get("flow") or None) for u in inbound["settings"]["clients"]}


def running_accounts(tag=p.INBOUND):
    # Never log API output. It contains credentials for both profiles.
    rows = json.loads(api("inbounduser", "-tag=" + tag)).get("users") or []
    result = {u["email"]: (u["account"]["id"], u["account"].get("flow") or None) for u in rows}
    p.require(len(result) == len(rows), "Повтор учётной записи Xray")
    return result


def verify_accounts():
    server = json.loads(SERVER.read_bytes())
    for inbound in server["inbounds"]:
        tag = inbound["tag"]
        p.require(running_accounts(tag) == accounts(server, tag),
                  f"Список клиентов Xray на входе {tag} расходится с server.json")


def reconcile(server):
    changed = []
    # Withdraw on every transport before granting on any of them.
    for inbound in server["inbounds"]:
        tag = inbound["tag"]
        wanted, current = accounts(server, tag), running_accounts(tag)
        if current == wanted:
            continue
        remove = [name for name in current if current[name] != wanted.get(name)]
        add = [u for u in inbound["settings"]["clients"] if current.get(u["email"]) != wanted[u["email"]]]
        for i in range(0, len(remove), 100):
            api("rmu", "-tag=" + tag, "--", *remove[i:i + 100])
        changed.append((tag, inbound["port"], wanted, add))
    for tag, port, wanted, add in changed:
        if add:
            inbound = dict(tag=tag, protocol="vless", port=port, settings=dict(decryption="none", clients=add))
            api("adu", "stdin:", data=json.dumps(dict(inbounds=[inbound])))
        p.require(running_accounts(tag) == wanted, f"Xray не подтвердил состав клиентов на входе {tag}")


def counters():
    raw = api("statsquery")
    return {r["name"]: int(r.get("value", 0)) for r in json.loads(raw).get("stat") or []}


def usage(q):
    return {k: q[k] for k in ("up", "down", "limit")}


def quota_sample():
    def invocation():
        return system("show", "--property=InvocationID", "--value", CORE).strip()
    run = invocation()
    raw = counters()
    p.require(re.fullmatch("[0-9a-f]{32}", run) and int(run, 16) and invocation() == run,
              "Не удалось подтвердить запуск Xray для учёта лимитов")
    return run, raw


def meter(name, limit, sample, previous=None):
    # Xray counters are shared with statistics. Never read with reset=true.
    run, raw = sample
    values = [raw.get(f"user>>>{name}@{mode}>>>traffic>>>{direction}", 0)
              for mode in p.MODES for direction in ("uplink", "downlink")]
    p.require(all(type(v) is int and v >= 0 for v in values), "Некорректные счётчики Xray")
    up = down = 0
    if previous:
        old = previous["raw"] if previous["run"] == run else [0] * 4
        delta = [v - b if v >= b else v for v, b in zip(values, old)]
        up = previous["up"] + sum(delta[::2])
        down = previous["down"] + sum(delta[1::2])
    return dict(limit=limit, run=run, raw=values, up=up, down=down)


def collect_quotas(c):
    limited = [(name, u) for name, u in c["users"].items() if "quota" in u]
    if limited:
        sample = quota_sample()
        for name, u in limited:
            u["quota"] = meter(name, u["quota"]["limit"], sample, u["quota"])


def access_policy(u):
    # Ignore moving cursors when comparing an archive or confirming a change.
    return dict(u, quota=u.get("quota", {}).get("limit"), active=p.active(u))


def parse_limit(text):
    # Bare numbers in the bot and CLI are GiB. Support smaller units for testing.
    match = re.fullmatch(r"([0-9]{1,10})(?:[.,]([0-9]{1,3}))?\s*(B|KB|MB|GB|TB)?", text.strip().upper())
    p.require(match, "Укажите объём в ГБ или 0 для снятия лимита")
    whole, fraction, unit = match.groups()
    size = 1024 ** ("B", "KB", "MB", "GB", "TB").index(unit or "GB")
    milli = int(whole)*1000 + int((fraction or "").ljust(3, "0"))
    value, rest = divmod(milli * size, 1000)
    value += bool(rest)
    p.require(value < 2**63, "Слишком большой лимит")
    return value


def change_access(c, name, action, value, now):
    user = c["users"][name]
    if action == "page-policy":
        names, _, download = value.partition(":")
        p.require(download in ("on", "off"), "Укажите приложения и :on или :off для JSON")
        apps, files = p.page_policy(dict(page_apps=names.split(","), page_json=download == "on"))
        user["page_apps"], user["page_json"] = apps, files
    elif action == "transport":
        key, choice = value.split(":", 1)
        p.require(key in p.transports(user), "Неизвестный формат")
        overrides = dict(user.get("transport", {}))
        if choice == "default":
            overrides.pop(key, None)
        else:
            fp, split = choice.split(":")
            p.require(split in ("on", "off"), "Укажите on или off")
            overrides[key] = [fp, split == "on"]
        p.transports(dict(user, transport=overrides))
        if overrides:
            user["transport"] = overrides
        else:
            user.pop("transport", None)
    elif action == "renew":
        days = int(value)
        p.require(0 <= days <= 36500, "Срок от 0 до 36500 дней")
        user["expires"] = max(now, user["expires"]) + days * 86400 if days else 0
    elif action in ("quota", "reset-quota"):
        old = user.get("quota")
        reset = action == "reset-quota"
        p.require(not reset or old, "Лимит не установлен")
        limit = old["limit"] if reset else parse_limit(value)
        if limit:
            user["quota"] = meter(name, limit, quota_sample(), None if reset else old)
        else:
            user.pop("quota", None)
    else:
        raise ValueError("Неизвестное изменение доступа")


STATS = Path("/opt/antizapret-awg/awg_stats.py")


def traffic_snapshot(c, invocation, raw):
    # Xray keys its counters by email. Reissuing the same name can reuse
    # the counter, but must not transfer the previous owner's lifetime total.
    users = {}
    for name, user in c["users"].items():
        identity = hashlib.sha256(encode([user[m] for m in p.MODES])).hexdigest()
        users[name] = dict(identity=identity, active=p.active(user))
    traffic = {}
    for key, value in raw.items():
        match = re.fullmatch(r"user>>>(" + p.NAME + r"@(az|vpn))>>>traffic>>>(uplink|downlink)", key)
        if match:
            traffic.setdefault(match[1], {})[match[3]] = value
    return dict(invocation=invocation, users=users, traffic=traffic)


def record_traffic(c, retiring=False):
    # Called under the VLESS lock. Only quota snapshots allow a short
    # wait for AWG. Never reset Xray counters or pass credentials to the writer.
    def query(*args):
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL, timeout=3).strip()

    def invocation():
        return query("systemctl", "show", "--property=InvocationID", "--value", CORE)

    run = invocation()
    p.require(re.fullmatch("[0-9a-f]{32}", run) and int(run, 16), "Нет запуска Xray")
    raw = json.loads(query("ip", "netns", "exec", net.NS, XR, "api", "statsquery",
                           "--server=127.0.0.1:10085"))
    p.require(invocation() == run, "Xray перезапустился во время опроса")
    snapshot = traffic_snapshot(c, run, {r["name"]: int(r.get("value", 0)) for r in raw.get("stat") or []})
    if retiring:
        for user in snapshot["users"].values():
            user["active"] = False
    result = subprocess.run([sys.executable, "-I", STATS, "ingest-vless"], input=encode(snapshot),
                            capture_output=True, timeout=4)
    p.require(result.returncode == 0 and result.stdout.strip() == b"saved",
              "Не удалось сохранить статистику VLESS. Проверьте версию слоя AWG и доступ к базе")


def checkpoint_traffic(c, retiring=False):
    if c is None or not STATS.is_file():
        return
    try:
        record_traffic(c, retiring)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        # Accounting must never prevent expiry, rollback or a service restart.
        print("Пропущен снимок статистики VLESS", file=sys.stderr)


def optional_units():
    return [name for name in (units.XSOCKET, units.XPROXY)
            if (UNIT / name).is_file() and not (UNIT / name).is_symlink()
            and (UNIT / name).read_bytes().startswith(units.OWNED.encode())]


def installed(*names):
    return [name for name in names if (UNIT / name).is_file()]


def guarded_feed():
    # The previous release may have been restored after a failed upgrade.
    # Its worker reads feed.json immediately and must not start at boot.
    worker = UNIT / "az-vless-feed@.service"
    return worker.is_file() and b"/feed.py --wait-ready\n" in worker.read_bytes()


def close_access(*, keep_waiting_feed=False):
    # Stop listeners first, including active proxy connections. Stopping only
    # the socket would leave existing connections and the old UUIDs alive.
    sockets = [] if keep_waiting_feed else [SUB]
    system("stop", *installed(ENTRY), *sockets, *installed(PROXY), *optional_units(), CORE)


def generation():
    invocation = system("show", "--property=InvocationID", "--value", CORE).strip()
    p.require(re.fullmatch("[0-9a-f]{32}", invocation) and int(invocation, 16), "Нет идентификатора запуска Xray")
    return config_generation(SERVER.read_bytes(), invocation, str(CURRENT.readlink()))


def config_generation(data, invocation, release):
    marker = dict(invocation=invocation, release=release, config=hashlib.sha256(data).hexdigest())
    if guarded_feed():
        marker["boot"] = delivery.boot_id()
    static = json.loads(data)
    # Preserve the old marker format when rolling back the first upgrade.
    if "HandlerService" in static.get("api", {}).get("services", []):
        for inbound in static["inbounds"]:
            inbound["settings"]["clients"] = []
        marker["static"] = hashlib.sha256(encode(static)).hexdigest()
    return marker


def serving(c):
    return (live(CORE) and live(units.DNS) and live(ENTRY) == bool(p.entry_ports(c)) and live(TIMER) and live(SUB) == bool(c["base"])
            and (not c.get("xhttp_port") or live(units.XSOCKET)))


def applied(c):
    marker = ETC / "active.json"
    return marker.exists() and serving(c) and marker.read_bytes() == encode(generation())


def hot_generation(c, files, recovering):
    marker = ETC / "active.json"
    if not marker.exists() or not SERVER.exists() or not serving(c):
        return None
    previous = json.loads(marker.read_bytes())
    disk = generation()
    target = config_generation(files[SERVER], disk["invocation"], disk["release"])
    # A killed hot writer may already have replaced server.json. Only the
    # membership digest can differ, never the running service or its routing.
    if not recovering and previous != disk:
        return None
    for key in ("invocation", "release", "static"):
        if key not in disk or previous.get(key) != disk[key] or disk[key] != target.get(key):
            return None
    return target


def speed_lock(lock, timeout=5.0):
    """Wait out a periodic sync without waiting indefinitely under Hub locks."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            left = deadline - time.monotonic()
            if left <= 0:
                raise
            time.sleep(min(left, 0.1))


def speed_refs():
    registry = ETC.parent.parent / "opt/antizapret-awg/client-registry.json"
    try:
        data = json.loads(registry.read_bytes())
        if data.get("version") == 1:
            return {ref for g in data["groups"].values() if (g.get("speed") or g.get("budget", {}).get("throttle")) and not g.get("deleting")
                    for ref in g["refs"]}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        pass
    return set()


def speed_outbounds(out):
    def current():
        return {o["tag"]: o for o in json.loads(api("lso"))["outbounds"]}

    installed = current()
    missing = [o for o in out if o["tag"] not in installed]
    if missing:
        api("ado", "stdin:", data=json.dumps(dict(outbounds=missing)))
        installed = current()
    for expected in out:
        actual = installed.get(expected["tag"], {})
        p.require(actual.get("senderSettings", {}).get("via") == expected["sendThrough"]
                  and actual.get("proxySettings", {}).get("_TypedMessage_") == "xray.proxy.freedom.Config",
                  "Не подтверждён исходящий адрес Xray")


def speed_routes(c, server, marker, requested=(), *, boot=False):
    """Only steer proven UUID pairs. Never match a public IP or a display name."""
    owner = json.loads(net.OWNER.read_bytes())
    users = {device_ref(u): name for name, u in c["users"].items()}
    p.require(set(requested) <= users.keys(), "Профиль VLESS изменился")
    known = owner.get("speed_slots", {})
    wanted = (set(requested) | known.keys()) & users.keys()
    if boot:
        available = max(0, 252 - len(known))
        wanted.update(sorted((speed_refs() & users.keys()) - known.keys())[:available])
    old = owner.get("speed_active", {})
    if not wanted and not old:
        return
    p.require("RoutingService" in server["api"]["services"], "Обновите модуль VLESS")
    net.speed_addresses(c, owner, wanted)
    active = {ref: users[ref] for ref in sorted(wanted)}
    invocation = marker["invocation"]
    if old == active and owner.get("speed_run") == invocation:
        return
    template = {o["tag"]: o for o in server["outbounds"]}
    rules = list(server["routing"]["rules"])
    tags = [i["tag"] for i in server["inbounds"]]
    routes, out = [], []
    for ref, name in active.items():
        slot = owner["speed_slots"][ref]
        for mode in p.MODES:
            tag = f"azhub-{slot}-{mode}"
            out.append(dict(template[mode], tag=tag, sendThrough=p.addr(c, mode, slot)))
            routes.append(p.rule(tag, inboundTag=tags, user=[f"regexp:^{name}@{mode}$"]))
    # Add new freedom handlers before changing routes. Retain the resolver and
    # fallback rules verbatim. Existing connections never have to be recycled.
    speed_outbounds(out)
    rules[1:1] = routes
    api("adrules", "stdin:", data=json.dumps(dict(routing=dict(rules=rules))))
    actual = [r["tag"] for r in json.loads(api("lsrules"))["rules"]]
    p.require(actual == [r["outboundTag"] for r in rules], "Не подтверждены маршруты скорости Xray")
    p.require(system("show", "--property=InvocationID", "--value", CORE).strip() == invocation,
              "Сменился запуск Xray")
    owner.update(speed_active=active, speed_run=invocation)
    net.save_owner(owner, "ready")


def publish_users(c, files, changed, target, pending):
    # Persist intent before editing the live ACL. A service starting mid-write
    # must load the target credentials. Publish subscription links last.
    write(pending, encode(c))
    if SERVER in changed:
        write(SERVER, files[SERVER])
    server = json.loads(files[SERVER])
    if "RoutingService" in server.get("api", {}).get("services", []):
        speed_routes(c, server, target)
    reconcile(server)
    p.require(generation() == target and serving(c), "Во время применения сменился запуск Xray")
    if STATE in changed:
        write(STATE, files[STATE])
    if FEED in changed:
        write(FEED, files[FEED])
    write(ETC / "active.json", encode(target))
    pending.unlink()
    durable(pending)


def path_check(c, domain="", port=443, checked=False):
    p.require(checked or net.healthy(c), "Нарушены адреса, маршрут или изоляция VLESS")
    try:
        for backend in p.backends(c).values():
            with socket.create_connection((p.addr(c, "transit"), backend), timeout=2,
                                          source_address=(p.addr(c, "transit", 1), 0)):
                pass
    except OSError as exc:
        raise ValueError("Хост не может подключиться к входу Xray") from exc
    if domain:
        p.hostname(domain)
        p.require(1 <= port <= 65535, "Неверный порт проверки")
    result = json.loads(net.run("ip", "netns", "exec", net.NS, "/usr/bin/python3", "-I",
                                CURRENT / "probe.py", p.addr(c, "az"), p.addr(c, "az", 1),
                                c["fake"], domain, str(port)))
    if "error" in result:
        raise ValueError(result["error"])
    p.require(result.get("dns") == "udp+tcp" and result.get("mapping") == ("tcp-ok" if domain else "not-probed"),
              "Неполный результат проверки VLESS")
    return result


def configure_boot(c):
    # Only the guarded loopback listener may start before reconciliation.
    # daemon-reload already loaded the units. Only configure next boot.
    disabled = [CORE, *installed(ENTRY)]
    if c["base"] and guarded_feed():
        system("enable", "--no-reload", SUB)
    else:
        disabled.append(SUB)
    system("disable", "--no-reload", *disabled)


def activate(c, rebuild=False):
    system("daemon-reload")
    configure_boot(c)
    if not live(TIMER):
        system("enable", "--now", TIMER)
    if rebuild or not net.healthy(c):
        system("stop", NETWORK)
        net.down()
        system("start", NETWORK)
    system("restart", CORE)
    ready()
    # Rollback to an older release can legitimately restore a unit without DNS.
    if installed(units.DNS):
        p.require(live(units.DNS), "Не запустился DNS внутри сети VLESS")
    # After rollback this process still imports the rejected release. Verify
    # with the same installed code that actually built the namespace.
    net.run(CTL, "net-check")
    marker = generation()
    if "static" in marker:
        verify_accounts()
        server = json.loads(SERVER.read_bytes())
        if "RoutingService" in server.get("api", {}).get("services", []):
            # An optional limiter failure must not block startup for other users.
            try:
                speed_routes(c, server, marker, boot=True)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                print("Подготовка скорости VLESS отложена до сверки AZ Hub", file=sys.stderr)
    write(ETC / "active.json", encode(marker))
    if p.entry_ports(c):
        system("start", ENTRY)
    if c.get("xhttp_port"):
        system("start", units.XSOCKET)
    if c["base"]:
        system("start", SUB)
    p.require(applied(c), "Не подтверждён запуск VLESS")


def file_mode(path):
    return 0o644 if path.parent == UNIT or path.name == "resolv.conf" or path == subscription_port.SITE else 0o600


def reserve(c):
    # Shared only while choosing/reserving addresses. Never wait for systemd
    # while holding the AWG lock. AWG needs only these two public subnet names.
    with net.allocation_lock():
        nets = net.discover(c)
        write(ETC / "reserved.json", encode([c["az"], c["vpn"]]))
        return nets


def release_reservation():
    with net.allocation_lock():
        (ETC / "reserved.json").unlink(missing_ok=True)


def withdrawn(old, new):
    # Replacing a token also withdraws access, even when the UUIDs stay unchanged.
    return sorted(name for name, user in old.get("users", {}).items()
                  if any(new["users"].get(name, {}).get(k) != user[k] for k in ("az", "vpn", "token"))
                  or (p.active(user) and not p.active(new["users"][name]))
                  or set(p.enabled_modes(user)) - set(p.enabled_modes(new["users"][name]))
                  or (new["users"][name]["expires"] and
                      (not user["expires"] or new["users"][name]["expires"] < user["expires"])))


def restores_client(current, restored, name, user):
    old = current["users"].get(name)
    if not old or not p.active(old):
        return True
    if any(user[k] != old[k] for k in ("az", "vpn", "token")):
        return True
    if set(p.enabled_modes(user)) - set(p.enabled_modes(old)):
        return True
    if old["expires"] and (not user["expires"] or user["expires"] > old["expires"]):
        return True
    if not restored["base"]:
        return False
    old_apps, old_files = p.effective_page_policy(old)
    new_apps, new_files = p.effective_page_policy(user)
    if set(new_apps) - set(old_apps) or (new_files and not old_files):
        return True
    return current["base"] != restored["base"] or any(
        mobile_path(restored, user, t) != mobile_path(current, old, t)
        for t in LINK_KEYS if restored.get("xhttp_port") or not t.startswith("xhttp-"))


def restore_report(current, restored):
    """Compare effective access, including derived URLs. Never print credentials."""
    shared = []
    if current:
        if current["private"] != restored["private"]:
            shared.append("ключ REALITY")
        if set(p.short_ids(restored)) - set(p.short_ids(current)):
            shared.append("Short ID")
        if set(p.public_ports(restored)) - set(p.public_ports(current)):
            shared.append("порты")
        if set(p.listeners(restored)) - set(p.listeners(current)):
            shared.append("вход TCP Reality")
        if restored.get("xhttp_port") and restored.get("xhttp_port") != current.get("xhttp_port"):
            shared.append("вход XHTTP")
        if restored.get("tls_port") and restored.get("tls_port") != current.get("tls_port"):
            shared.append("вход XHTTP TLS")
        if restored.get("shared_443") != current.get("shared_443"):
            shared.append("общий HTTPS на 443")
        if {restored["sni"], *restored.get("old_sni", [])} - {current["sni"], *current.get("old_sni", [])}:
            shared.append("SNI")
    elif restored["users"]:
        shared.append("нет текущего состояния для сравнения")

    grants = [name for name, user in restored["users"].items()
              if p.active(user) and (shared or restores_client(current, restored, name, user))]
    return dict(withdraw=withdrawn(current, restored) if current else [],
                grant_or_restore=sorted(grants), server_changes=shared)


def review_restore(current, restored, args):
    report = restore_report(current, restored)
    if report["grant_or_restore"] or report["server_changes"]:
        report["warning"] = ("Архив может вернуть доступ по отозванным ссылкам, UUID или ключам REALITY. "
                             "Проверьте список клиентов и изменения сервера. "
                             "Для подтверждения добавьте --accept-clients.")
    print(json.dumps(report, ensure_ascii=False), file=sys.stderr, flush=True)
    p.require("warning" not in report or args.plan or args.accept_clients,
              "Восстановление не выполнено. Сначала проверьте --plan.")
    return report


def project_access(c, path=None):
    """Match both immutable credentials. Keep a prior hold if metadata is unavailable."""
    if path is None:
        path = ETC.parent.parent / "opt/antizapret-awg/client-registry.json"
    try:
        data = json.loads(path.read_bytes())
        if data.get("version") != 1:
            return
        rules = {}
        for group in data["groups"].values():
            rule = group.get("access")
            budget = group.get("budget", {})
            throttle = budget.get("throttle")
            if (budget.get("limit") and budget["used"] >= budget["limit"]
                    and not (type(throttle) is int and 1 <= throttle <= 10000)):
                rule = dict(rule or {"until":0}, paused=True)
            if rule is not None and (type(rule["paused"]) is not bool or type(rule["until"]) is not int
                                     or rule.get("disabled_modes", []) not in ([], ["az"], ["vpn"], ["az","vpn"])
                                     or not 0 <= rule["until"] <= 253402300799):
                return
            for ref in group["refs"]:
                if ref in rules:
                    return
                rules[ref] = rule
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return
    for user in c["users"].values():
        raw = json.dumps(["vless", [user["az"], user["vpn"]]], separators=(",", ":"))
        ref = hashlib.sha256(raw.encode()).hexdigest()
        if ref in rules:
            if rules[ref] is None:
                user.pop("hub_access", None)
            else:
                user["hub_access"] = rules[ref]


def apply(c, release=None, fresh=False, recovering=False, periodic=False):
    old = None if fresh or recovering else read()
    project_access(c)
    if not fresh and not recovering:
        # Also checkpoint before a planned Xray restart. A missed sample must
        # not prevent revocation or recovery of other accounts.
        try:
            collect_quotas(c)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            print("Пропущен опрос лимитов VLESS. Повтор при следующей синхронизации.", file=sys.stderr)
    if any("quota" in u for u in c["users"].values()):
        # Keep confirmation tickets valid across counter-only writes.
        if (not periodic and c != old) or "policy_revision" not in c:
            c["policy_revision"] = secrets.token_hex(16)
    else:
        c.pop("policy_revision", None)
    p.validate(c)
    import page_style
    page_style.check_shared(c)
    if not periodic and any(u.get("device_binding") and
                            (not old or old["users"].get(name, {}).get("device_binding") != u["device_binding"])
                            for name, u in c["users"].items()):
        forward_hwid()
    pending = ETC / "pending.json"
    revoking = bool(old and withdrawn(old, c))
    if old and SERVER.exists() and any(not p.active(u) for u in c["users"].values()):
        # Expiry is time-based, so even the old state now evaluates inactive.
        server = json.loads(SERVER.read_bytes())
        live_emails = {email for i in server["inbounds"] for email in accounts(server, i["tag"])}
        revoking |= any(not p.active(u) and any(name+"@"+mode in live_emails for mode in p.MODES)
                        for name, u in c["users"].items())
    if revoking or recovering:
        # A failed DNS/NAT preflight must not silently keep withdrawn credentials
        # live. Persist the new ACL before doing any fallible network work.
        write(pending, encode(c))
    try:
        _apply(c, old, release, fresh, recovering, periodic, revoking, pending)
    except BaseException:
        if revoking or recovering:
            # Never report or leave a failed withdrawal as a successful grant.
            # The timer retries the persisted target with the listener closed.
            close_access()
        raise


def _apply(c, old, release, fresh, recovering, periodic, revoking, pending):
    nets = net.discover(c, check_port=fresh or (not recovering and set(p.public_ports(c)) - set(p.public_ports(old))))
    binary = (release or CURRENT) / "xray"
    files = build(c, nets, binary, verify=not periodic)
    site = subscription_port.SITE
    # A custom nginx edit must not take unrelated REALITY clients offline during quota sync.
    # Also migrate the managed nginx header on upgrade. Doctor checks drift separately.
    switching = c.get("shared_443") != (old or {}).get("shared_443")
    if switching or c.get("tls_port") != (old or {}).get("tls_port") or ((release or recovering) and c.get("tls_port")):
        releasing = p.public_ports(old) if old else ()
        files[site] = subscription_port.transport(c, releasing)[1]
    check_dns_unit()
    files.update({UNIT / name: content.encode() for name, content in units.units(c).items()})
    owned = optional_units()
    # These two units predate ownership markers. Only retire our own legacy files.
    for name, prefix in ((ENTRY, (b"[Unit]\nDescription=Public Reality TCP listener\n", b"[Unit]\nDescription=AZ Hub HTTPS listener\n")),
                         (PROXY, b"[Unit]\nRequires=az-vless.service\nAfter=az-vless.service\n")):
        path = UNIT / name
        if path not in files and (path.exists() or path.is_symlink()):
            p.require(not path.is_symlink() and path.read_bytes().startswith(prefix), "Чужой файл службы " + name)
            files[path] = None
    for name in (units.XSOCKET, units.XPROXY):
        path = UNIT / name
        if name in owned:
            files.setdefault(path, None)  # disabling XHTTP, also covered by rollback
        elif path in files:
            p.require(not path.exists() and not path.is_symlink(), "Чужой файл службы " + name)
    before = {path: path.read_bytes() if path.exists() else None for path in files}
    changed = [path for path in files if files[path] != before[path]]
    previous = CURRENT.readlink() if CURRENT.is_symlink() else None
    if fresh:
        p.require(not any(path.exists() or path.is_symlink() for path in files if path not in (STATE, site))
                  and not CTL.exists() and not CTL.is_symlink()
                  and not previous and not any(net.present()), "Уже есть файлы или сеть VLESS")
    else:
        p.require(previous and CTL.is_symlink() and CTL.readlink() == CURRENT / "manage.py",
                  "Повреждена установка VLESS")
    if fresh or release or recovering or switching or UNIT / PROXY in changed:
        subscription_port.prepare_private()
    if switching and old and not recovering and c.get("shared_443") == "only":
        subscription_port.verify_switch(old)
    if (switching and old and not release and not recovering and not revoking
            and set(changed) <= {STATE, FEED, site} and applied(old)):
        # No inbound or ACL changes. Verify HTTPS before advertising it.
        write(pending, encode(c))
        try:
            if site in changed:
                write(site, files[site], 0o644)
                subscription_port.reload_site()
            subscription_port.verify_switch(c)
            write(FEED, files[FEED])
            write(STATE, files[STATE])
        except BaseException:
            write(pending, encode(old))
            write(FEED, before[FEED])
            write(STATE, before[STATE])
            if site in changed:
                write(site, before[site], 0o644)
                subscription_port.reload_site()
            pending.unlink()
            raise
        pending.unlink()
        durable(pending)
        return
    target = None
    if not fresh and not release and set(changed) <= {STATE, SERVER, FEED}:
        target = hot_generation(c, files, recovering)
    if target:
        net.recover_speed(c)
    if target and net.healthy(c):
        reservation = ETC / "reserved.json"
        if not reservation.exists() or reservation.read_bytes() != encode([c["az"], c["vpn"]]):
            reserve(c)
        path_check(c, checked=True)
        if periodic and SERVER in changed:
            check(binary, json.loads(files[SERVER]))
        if recovering or revoking or STATE in changed or SERVER in changed:
            if SERVER in changed:
                checkpoint_traffic(old)
            publish_users(c, files, changed, target, pending)
            if SERVER in changed:
                checkpoint_traffic(c)
        else:
            # Repair out-of-band membership drift without recycling the listener.
            reconcile(json.loads(files[SERVER]))
            if FEED in changed:
                write(FEED, files[FEED])
        return

    if periodic:
        build(c, nets, binary)
    reserve(c)
    # Record intent before publishing any file. A killed writer leaves the
    # desired state available to sync. A revocation is never rolled back.
    write(pending, encode(c))
    try:
        if not fresh:
            checkpoint_traffic(old)
            # During first sync keep requests already queued by systemd. The
            # worker cannot read any credentials until pending.json is gone.
            waiting = (periodic and bool(c["base"]) and guarded_feed()
                       and not delivery.boot_checked(ETC, delivery.boot_id()) and not live(CORE))
            close_access(keep_waiting_feed=waiting)
            if release:
                system("stop", NETWORK)
        if release:
            point(CURRENT, release)
        if fresh:
            point(CTL, CURRENT / "manage.py")
        for path in changed:
            if files[path] is None:
                path.unlink()
            else:
                write(path, files[path], file_mode(path))
        if site in changed or (recovering and site in files):
            subscription_port.reload_site()
        activate(c, rebuild=bool(release))
        if site in changed and c.get("tls_port"):
            if switching or c.get("shared_443"):
                subscription_port.verify_switch(c)
            else:
                subscription_port.check_tls(c)
        pending.unlink()
        durable(pending)
        checkpoint_traffic(c)
    except BaseException:
        with contextlib.suppress(Exception):
            close_access()
        if recovering or revoking:
            raise
        if fresh:
            with contextlib.suppress(Exception):
                system("disable", "--now", TIMER, *installed(ENTRY), SUB, CORE)
        if release:
            with contextlib.suppress(Exception):
                system("stop", NETWORK)
                net.down()
        for path in changed:
            if before[path] is None:
                path.unlink(missing_ok=True)
            else:
                write(path, before[path], file_mode(path))
        if release:
            point(CURRENT, previous)
        if site in changed:
            try:
                subscription_port.reload_site()
            except (ValueError, OSError, subprocess.SubprocessError):
                print("Файл nginx восстановлен. Проверьте nginx -t и перечитайте настройки.", file=sys.stderr)
        if fresh:
            CTL.unlink(missing_ok=True)
            (ETC / "active.json").unlink(missing_ok=True)
            release_reservation()
            system("daemon-reload")
        else:
            write(pending, encode(old))
            # Pre-transit releases cannot safely reopen with the old topology.
            if "transit" in old:
                activate(old, rebuild=bool(release))
            else:
                system("daemon-reload")
                system("disable", "--now", CORE, ENTRY, SUB, TIMER)
        pending.unlink(missing_ok=True)
        durable(pending)
        raise


def remove(c):
    import page_style
    check_dns_unit()
    p.require(not c.get("shared_443"), "Сначала отключите общий HTTPS 443")
    page_style.check_shared({})
    p.require(CTL.is_symlink() and CTL.readlink() == CURRENT / "manage.py", "Чужой az-vless")
    if c.get("tls_port"):
        original, updated = subscription_port.transport(dict(c, tls_port=0))
        write(subscription_port.SITE, updated, 0o644)
        try:
            subscription_port.reload_site()
        except BaseException:
            write(subscription_port.SITE, original, 0o644)
            subscription_port.reload_site()
            raise
    checkpoint_traffic(c, retiring=True)
    system("disable", "--now", TIMER, *installed(ENTRY), SUB, CORE)
    system("stop", *installed(PROXY), *optional_units(), NETWORK)
    net.down()
    # Retained state must never resurrect an interrupted withdrawal on reinstall.
    pending = ETC / "pending.json"
    if pending.exists():
        desired = json.loads(pending.read_bytes())
        p.validate(desired)
        write(STATE, encode(desired))
    for name in set(units.units(dict(c, xhttp_port=0))) | set(optional_units()):
        (UNIT / name).unlink(missing_ok=True)
    CTL.unlink()
    point(CURRENT, None)
    release_reservation()
    for path in (SERVER, FEED, ETC / "resolv.conf", ETC / "active.json", ETC / "pending.json"):
        path.unlink(missing_ok=True)
    system("daemon-reload")
    print("VLESS отключён. Сохранены закрытое состояние и версии модуля. Для возврата используйте install --restore.")


def export(c, name):
    u = c["users"][name]
    p.require(p.active(u), "Проверьте паузу в карточке, срок и лимит трафика")
    nets = net.discover(c)
    return dict(az=p.client(c, u, "az", nets), vpn=ng_vpn(c, u),
                link=p.link(c, u, name) if c["port"] else "",
                subscription=c["base"] + "/" + u["token"] if c["base"] and c["port"] and "az" in p.enabled_modes(u)
                and p.effective_page_policy(u)[0] == list(p.PAGE_APPS) else "")


def admin_file(c, name, app, kind, mode):
    """Render one file locally for the administrator without publishing any URL."""
    user = c["users"][name]
    p.require(p.eligible(user), "Проверьте срок и доступ клиента")
    ports = p.inputs(p.advertised(c))
    p.require(kind in ports and (app != "singbox" or kind == "tcp")
              and (mode == "az" or app in ("happ", "v2rayng")), "Этот вариант недоступен")
    classic = p.client(c, {"az": ""}, "az", net.discover(c))
    flags = options.flags(c)
    if mode == "vpn":
        data = {"ng_vpn": ng_vpn(c, {"vpn": ""}),
                "happ_vpn": android_profile.happ_vpn(p.client(c, {"vpn": ""}, "vpn", []), flags["vpn"])}
    else:
        target = "v2rayng" if app == "singbox" else app
        data = {"template": classic, "mobile": {target: android_profile.android(classic, target, flags["az"])}}
    key = "v2rayng" if app == "v2rayng-tun" else "vpn" if mode == "vpn" and app != "happ" else app
    pair = user.get("transport", {}).get(key)
    if app == "singbox":
        item = dict(target=app, uid=user["az"], **profile_options(user))
        if pair:
            item["transport"] = pair
        return delivery.render(data, item)
    spec = dict(uid=user[mode], kind=kind, mode=mode, port=ports[kind],
                transport=pair, happ_fp=user.get("happ_fingerprint", "firefox"),
                host=urlsplit(c["base"]).hostname if kind == "tls" else "")
    return delivery.app_profile(data, dict(target=app, **profile_options(user)), spec)


def sync():
    try:
        pending = ETC / "pending.json"
        c = json.loads(pending.read_bytes()) if pending.exists() else read()
        p.validate(c)
        # Retain credentials for renewal. The generated ACL and feeds exclude
        # suspended users.
        if c.get("sid_due") and c["sid_due"] <= time.time():
            options.rotate(c, int(time.time()))
        apply(c, recovering=pending.exists(), periodic=True)
    except Exception:
        close_access()
        raise
    # Expiry and pending withdrawals have already been enforced. A failed
    # key generation must leave the working pair available until the retry.
    if c.get("key_due") and c["key_due"] <= time.time():
        rotate_keys(c, int(time.time()))
        apply(c)


def ticket(c, action, name, admin, value=None):
    p.require(name in c["users"], "Клиент не найден")
    if action in ("renew", "quota", "reset-quota", "transport", "page-policy"):
        p.require(action == "reset-quota" or value, "Укажите значение")
        change_access({"users": {name: dict(c["users"][name])}}, name, action, value, int(time.time()))
    return dict(action=action, name=name, admin=admin, value=value, revision=revision(c))


def confirmation(c, a):
    directory = CONFIRM
    directory.mkdir(mode=0o700, exist_ok=True)
    now = time.time()
    for path in directory.glob("*.json"):
        if now - path.stat().st_mtime > 120:
            path.unlink(missing_ok=True)
    if a.cmd == "prepare":
        nonce = secrets.token_hex(16)
        write(directory / (nonce + ".json"), encode(dict(
            ticket(c, a.action, a.name, a.admin, getattr(a, "value", None)), until=now+120)))
        print(json.dumps(nonce))
        return
    p.require(re.fullmatch("[0-9a-f]{32}", a.nonce), "Неверное подтверждение")
    path = directory / (a.nonce + ".json")
    saved = json.loads(path.read_bytes())
    path.unlink()
    p.require(saved.pop("until") >= now and saved == ticket(c, saved["action"], saved["name"], a.admin, saved.get("value")),
              "Подтверждение устарело")
    a.cmd, a.name = saved["action"], saved["name"]
    a.value = saved["value"]


def revision(c):
    if "policy_revision" in c:
        users = {n: access_policy(u) for n, u in c["users"].items()}
        return hashlib.sha256(encode(dict(c, users=users))).hexdigest()
    stat = STATE.stat() if STATE.exists() else None
    return [stat.st_ino if stat else None, stat.st_ctime_ns if stat else None, hashlib.sha256(encode(c)).hexdigest()]


def settings(c, a):
    # Telegram stores only the proposed arguments, bound to this administrator
    # and state revision. Recheck network availability at confirmation time.
    confirmed = False
    if a.confirm:
        p.require(not a.plan and not a.prepare, "Подтверждение нельзя совместить с планом")
        p.require(a.admin and re.fullmatch("[0-9a-f]{32}", a.confirm), "Неверное подтверждение")
        path = CONFIRM / ("settings-" + a.confirm + ".json")
        saved = json.loads(path.read_bytes())
        path.unlink()
        p.require(saved["until"] >= time.time() and saved["admin"] == a.admin
                  and saved["revision"] == revision(c), "Подтверждение устарело")
        a = argparse.Namespace(**saved["args"])
        confirmed = True
    target = options.change(c, a, int(time.time()))
    https = getattr(a, "subscription_port", None)
    if https is not None:
        p.require(target == c and not a.rotate_keys and not a.certificate and a.base is None,
                  "Меняйте HTTPS-порт отдельно от остальных настроек")
        target["base"], _, _, retained = subscription_port.plan(c, https)
        p.validate(target)
    import page_style
    page_style.check_shared(target)
    report = options.summary(target)
    if a.certificate:
        p.require(c == target and not a.rotate_keys, "Проверяйте HTTPS отдельно")
        report["certificate"] = options.certificate(c)
    elif target != c or a.rotate_keys:
        if (target["port"] or target.get("xhttp_port")) and (target["sni"] != c["sni"] or not (c["port"] or c.get("xhttp_port"))):
            report["target_check"] = options.check_sni(target["sni"], target.get("old_sni", []))
        ports = [https] if https is not None else []
        if c.get("tls_port") or target.get("tls_port"):
            subscription_port.transport(dict(target, base=c["base"]) if https is not None else target, p.public_ports(c))
            if target.get("tls_port"):
                ports.append(target["tls_port"])
        extra = {"extra_ports": ports} if ports else {}
        nets = net.discover(target, check_port=set(p.public_ports(target)) - set(p.public_ports(c)), **extra)
        build(target, nets, XR)
        report.update(options.impact(c, target, a))
        if https is not None:
            report["notes"] = ["nginx сохранит HTTPS-порты " + ", ".join(map(str, retained)) + ".",
                               "Старые ссылки продолжат работать. Для новых ссылок откройте TCP " + str(https)
                               + " во внешнем firewall. Проверьте доступ с телефона."]
        report["notes"].extend(report.get("target_check", {}).get("warnings", []))
    else:
        print(json.dumps(report))
        return
    if a.rotate_keys:
        report["public_key"] = "будет создан при применении"
    if a.rotate_sid and (a.plan or (a.prepare and not confirmed) or (not a.yes and not confirmed)):
        report["sid_label"] = "новый при применении"
    if a.certificate == "status" or a.plan:
        pass
    elif a.prepare and not confirmed:
        CONFIRM.mkdir(mode=0o700, exist_ok=True)
        for path in CONFIRM.glob("settings-*.json"):
            if time.time() - path.stat().st_mtime > 120:
                path.unlink(missing_ok=True)
        nonce = secrets.token_hex(16)
        write(CONFIRM / ("settings-" + nonce + ".json"), encode(dict(
            admin=a.prepare, revision=revision(c), args=vars(a), until=time.time()+120)))
        report["nonce"] = nonce
    else:
        if report["confirm"] and not (a.yes or confirmed):
            print(json.dumps(report, ensure_ascii=False, indent=2), file=sys.stderr)
            raise ValueError("Проверьте план и повторите с --yes")
        if a.rotate_keys:
            rotate_keys(target, int(time.time()))
            report.update(options.summary(target))
        if https is None:
            apply(target)
        else:
            # The page embeds absolute subscription URLs, including the HTTPS port.
            p.require(target == dict(c, base=target["base"]) and applied(c), "Сначала проверьте az-vless doctor")
            def commit_port():
                previous = FEED.read_bytes()
                data = json.loads(previous)
                connection_pages(target, data)
                write(FEED, encode(data))
                try:
                    write(STATE, encode(target))
                except BaseException:
                    write(FEED, previous)
                    raise
            subscription_port.publish(c, https, write, commit_port)
        report["result"] = "Настройки сохранены."
    print(json.dumps(report, ensure_ascii=False, indent=2))


def parser():
    ap = argparse.ArgumentParser(description="Локальный модуль AntiZapret VLESS")
    ap.add_argument("--device-key", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("speed-prepare").add_argument("refs", nargs="+")
    for cmd in ("install", "update", "settings"):
        a = sub.add_parser(cmd)
        if cmd != "settings":
            a.add_argument("--xray", required=cmd == "update")
            a.add_argument("--sha256", required=cmd == "update", help="SHA-256 распакованного бинарника")
        if cmd != "update":
            options.arguments(a, install=cmd == "install")
        if cmd == "install":
            a.add_argument("--restore", type=Path)
            a.add_argument("--accept-clients", action="store_true", help="Подтвердить возврат доступа из архива")
            a.add_argument("--download", action="store_true", help="Скачать проверенный Xray для Linux amd64")
    a = sub.add_parser("device-binding")
    a.add_argument("name")
    a.add_argument("value", choices=("bind","reset","off"))
    for cmd in ("add", "delete", "export", "subscriptions", "rotate", "renew", "quota", "reset-quota", "transport", "page-policy"):
        a = sub.add_parser(cmd)
        a.add_argument("name")
        if cmd == "add":
            a.add_argument("--days", type=int, default=0)
            a.add_argument("--quota", help="Общий лимит обоих режимов в ГБ, например 10 или 500MB")
        if cmd in ("renew", "quota"):
            a.add_argument("value", help="Дни" if cmd == "renew" else "Объём в ГБ. 0 снимает лимит")
        if cmd == "transport":
            a.add_argument("value", help="Формат:uTLS:on|off или формат:default. Форматы happ, v2rayng, singbox, vpn")
        if cmd == "page-policy":
            a.add_argument("value", nargs="?", help="Например happ,v2rayng:off. on/off разрешает или запрещает клиентское скачивание JSON")
        if cmd in ("subscriptions", "export"):
            transport = a.add_mutually_exclusive_group()
            transport.add_argument("--xhttp", action="store_true", default=None, help="Профили XHTTP Reality")
            transport.add_argument("--tcp", dest="xhttp", action="store_false", default=None, help="Профили TCP Reality")
            transport.add_argument("--xhttp-tls", action="store_true", help="XHTTP с собственным сертификатом")
        if cmd == "subscriptions":
            scope = a.add_mutually_exclusive_group()
            scope.add_argument("--app", choices=("happ", "v2rayng", "singbox"), help="Одна подписка со всеми совместимыми транспортами")
            a.add_argument("--access", choices=("az", "both", "vpn"), help="Для --app по умолчанию только AntiZapret")
            scope.add_argument("--page", choices=("az", "both", "vpn"),
                               help="Страница подключения для всех включённых входов")
            scope.add_argument("--happ", choices=("az", "both"), default="az",
                               help="Happ выдаёт только AntiZapret. Для отдельной ссылки с полным VPN выберите both.")
            scope.add_argument("--vpn-only", action="store_true", help="Только полный VPN, подписка Base64 с одной ссылкой VLESS")
            scope.add_argument("--v2rayng", choices=("az", "both", "vpn"), default="az",
                               help="Подписка v2rayNG для XHTTP. az — AntiZapret, both — оба профиля, vpn — только полный VPN")
        if cmd == "export":
            formats = a.add_mutually_exclusive_group()
            formats.add_argument("--android", choices=android_profile.TARGETS,
                           help="Только экспериментальный JSON AntiZapret с локальным FakeDNS")
            formats.add_argument("--file-app", choices=(*p.PAGE_APPS, "v2rayng-tun"),
                                 help="Файл для администратора, независимо от публичной выдачи")
            a.add_argument("--mode", choices=p.MODES, help="Режим для --file-app")
    for cmd in ("backup", "restore"):
        a = sub.add_parser(cmd)
        a.add_argument("file", type=Path)
        if cmd == "restore":
            a.add_argument("--plan", action="store_true")
            a.add_argument("--active-only", action="store_true")
            a.add_argument("--accept-clients", action="store_true", help="Подтвердить возврат доступа из архива")
    a = sub.add_parser("prepare")
    a.add_argument("action", choices=("delete", "rotate", "renew", "quota", "reset-quota", "transport", "page-policy"))
    a.add_argument("name")
    a.add_argument("admin", type=int)
    a.add_argument("value", nargs="?")
    a = sub.add_parser("confirm")
    a.add_argument("nonce")
    a.add_argument("admin", type=int)
    addresses = sub.add_parser("online")
    addresses.add_argument("name")
    addresses.add_argument("--last", action="store_true")
    sub.add_parser("observe")
    sub.add_parser("geo-update")
    a = sub.add_parser("doctor")
    a.add_argument("--domain", default="")
    a.add_argument("--require-warp-route", choices=p.MODES,
                   help="Проверить выбор таблицы и NAT для заданной политики. Фактический внешний IP проверяется отдельно")
    a.add_argument("--probe-port", type=int, default=443)
    sub.add_parser("stats").add_argument("--record", action="store_true",
                                         help="Сохранить показания в общей статистике без сброса счётчиков")
    sub.add_parser("list").add_argument("--all", action="store_true", help="Включить отключённых, показать сроки и лимиты")
    for cmd in ("sync", "remove", "net-up", "net-down", "net-check"):
        sub.add_parser(cmd)
    return ap


def main(a):
    cmd = a.cmd
    expected = getattr(a, "device_key", None)
    if expected is not None:
        p.require((cmd == "add" and expected == "new") or
                  (cmd in ("delete", "device-binding") and re.fullmatch("[a-f0-9]{64}",expected)),
                  "Проверьте операцию и отпечаток ключа устройства")
    if cmd == "install":
        p.require(not CURRENT.exists() and (not STATE.exists() or a.restore), "Уже есть состояние VLESS")
        if a.restore:
            p.require(a.xhttp_port is None and a.xhttp_tls_port is None and a.primary is None and a.port is None,
                      "При восстановлении входы берутся из архива")
            c = json.loads(a.restore.read_bytes())
            p.validate(c)
        else:
            p.require(a.host, "Укажите --host")
            a.sni = a.sni or options.DEFAULT_SNI
            a.port = (443 if a.download else 8443) if a.port is None else a.port
            a.base = a.base or ""
            c = dict(host=a.host, sni=a.sni, port=a.port, base=a.base.rstrip("/"), title=(a.title or "").strip())
            if a.xhttp_tls_port:
                c["tls_port"] = a.xhttp_tls_port
            if a.xhttp_port:
                c["xhttp_port"] = a.xhttp_port
            if a.primary:
                c["primary"] = a.primary
            options.set_flags(c, a)
            p.require(len(c["title"]) <= 25 and (not c["title"] or c["title"].isprintable()), "Проверьте название подписки")
            p.hostname(a.host)
            p.hostname(a.sni)
            p.public_ports(c)
            if a.update_hours is not None:
                p.require(1 <= a.update_hours <= 8760, "Интервал обновления от 1 до 8760 часов")
                c["update_hours"] = a.update_hours
            c.update({k: getattr(a, k) for k in p.DEFAULTS if getattr(a, k) is not None})
            options.schedule(c, a.sid_days or 0, int(time.time()))
            options.key_schedule(c, a.key_days or 0, int(time.time()))
        report = {}
        extra = {"extra_ports": [c["tls_port"]]} if c.get("tls_port") else {}
        net.discover(c, fresh=not a.restore, check_port=set(p.public_ports(c)), report=report if a.plan else None, **extra)
        if a.restore:
            # Disaster recovery must still work during DNS or upstream outages.
            previous = None
            if STATE.exists():
                with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                    previous = read()
            report["restore"] = review_restore(previous, c, a)
        elif c["port"] or c.get("xhttp_port"):
            report["target_check"] = options.check_sni(c["sni"])
        if a.plan:
            report["xhttp_port"] = c.get("xhttp_port", 0)
            report["primary"] = p.primary(c)
            report["tls_port"] = c.get("tls_port", 0)
            report.update({k: c[k] for k in ("host", "sni", "port", "az", "vpn", "transit", "fake")})
            report.update(options.defaults(c), happ_flags=options.flags(c), update_hours=c.get("update_hours", 6), titles=p.titles(dict(c, base=c.get("base", a.base))), sid_days=c.get("sid_days", 0), key_days=c.get("key_days", 0), download=a.download)
            print(json.dumps(report))
            return
        if a.download:
            p.require(not a.xray and not a.sha256, "Выберите загрузку или локальный Xray")
            import setup_vless
            with tempfile.TemporaryDirectory() as tmp:
                release = stage(setup_vless.download(Path(tmp)), setup_vless.BINARY)
        else:
            p.require(a.xray and a.sha256, "Укажите --download или --xray и --sha256")
            release = stage(a.xray, a.sha256)
        if not a.restore:
            c.update(initial(a, release / "xray"))
        ETC.mkdir(mode=0o700, exist_ok=True)
        p.require(not ETC.is_symlink() and ETC.stat().st_mode & 0o077 == 0, "Нужен закрытый каталог состояния")
        apply(c, release, fresh=True)
        return
    if cmd == "sync":
        sync()
        return
    pending = ETC / "pending.json"
    recovering = pending.exists()
    if recovering:
        p.require(cmd in ("remove", "update"), "Применение не завершено. Выполните az-vless sync")
        c = json.loads(pending.read_bytes())
        p.validate(c)
    else:
        c = read()
    if cmd == "speed-prepare":
        net.recover_speed(c)
        p.require(applied(c) and net.healthy(c), "Сначала дождитесь готовности VLESS")
        speed_routes(c, json.loads(SERVER.read_bytes()), generation(), a.refs)
        return
    if cmd in ("prepare", "confirm"):
        confirmation(c, a)
        if cmd == "prepare":
            return
        cmd = a.cmd
    if cmd == "update":
        apply(c, stage(a.xray, a.sha256), recovering=recovering)
    elif cmd == "settings":
        settings(c, a)
    elif cmd == "remove":
        remove(c)
    elif cmd == "backup":
        with a.file.open("xb") as f:
            f.write(encode(binding_snapshot(c)))
    elif cmd == "restore":
        restored = json.loads(a.file.read_bytes())
        p.validate(restored)
        p.require(all(c[k] == restored[k] for k in ("az", "vpn", "fake")), "Несовместимая сеть архива")
        restored.setdefault("transit", c["transit"])
        p.require(c["transit"] == restored["transit"], "Несовместимая транзитная сеть архива")
        if a.active_only:
            restored["users"] = {k: u for k, u in restored["users"].items()
                                 if k in c["users"] and p.active(u)
                                 and access_policy(c["users"][k]) == access_policy(u)}
        # Do not roll back usage when restoring an older snapshot of the same account.
        for name, user in restored["users"].items():
            current = c["users"].get(name, {})
            if "quota" in current and all(current[k] == user[k] for k in p.MODES):
                user["quota"] = current["quota"]
        review_restore(c, restored, a)
        nets = net.discover(restored, check_port=set(p.public_ports(restored)) - set(p.public_ports(c)))
        build(restored, nets, XR)
        if a.plan:
            return
        apply(restored)
    elif cmd == "doctor":
        report = {}
        nets = net.discover(c, report=report)
        p.require(applied(c), "Не подтверждено поколение Xray")
        ready()
        verify_accounts()
        checks = path_check(c, a.domain, a.probe_port)
        upstream.check_routes(net.run, c, net.DEV, report["warp"], a.require_warp_route)
        for path, data in build(c, nets, XR).items():
            p.require(path.read_bytes() == data, "Устарел " + path.name)
        if c.get("tls_port"):
            original, expected = subscription_port.transport(c)
            p.require(original == expected, "Проверьте конфигурацию XHTTP TLS в nginx")
            subscription_port.verify_switch(c)
        print(json.dumps(dict(checks, **report,
                              selective_disconnect=hashlib.sha256(XR.read_bytes()).hexdigest() == disconnect.BINARY,
                              primary=p.primary(c), tls_port=c.get("tls_port", 0), xhttp_port=c.get("xhttp_port", 0),
                              advertised_tls_port=p.advertised(c).get("tls_port", 0),
                              **{k: c[k] for k in ("host", "sni", "port", "az", "vpn", "transit", "fake")})))
    elif cmd in ("online", "observe"):
        def identity(name):
            return hashlib.sha256(encode([c["users"][name][m] for m in p.MODES])).hexdigest()

        def query(email):
            return online.query(net.NS, XR, email)

        p.require(json.loads(SERVER.read_bytes())["policy"]["levels"]["0"].get("statsUserOnline"),
                  "Передача адресов ещё не включена")
        if cmd == "observe":
            wanted = json.load(sys.stdin)
            users = {name: uid for name, uid in wanted.items()
                     if name in c["users"] and identity(name) == uid}
            print(json.dumps(online.observe(query, users)))
        else:
            p.require(a.name in c["users"], "Неизвестный клиент")
            print(json.dumps(online.client(query, a.name, identity(a.name) if a.last else None)))
    elif cmd == "page-policy" and a.value is None:
        apps, files = p.page_policy(c["users"][a.name])
        print(json.dumps(dict(apps=apps, json=files)))
    elif cmd == "list":
        print(json.dumps({n: dict(p.status(u), transport=p.transports(u), custom=list(u.get("transport", {})),
                                  pages=bool(c["base"]), page_policy=p.page_policy(u), hwid=bool(u.get("device_binding")),
                                  file_transports=list(p.inputs(c)), enabled_modes=p.enabled_modes(u),
                                  primary=p.primary(c), tcp=bool(c["port"]))
                          if a.all else u["expires"] for n, u in c["users"].items()
                          if a.all or p.active(u)}))
    elif cmd == "stats":
        if a.record:
            record_traffic(c)
        else:
            print(json.dumps(counters()))
    elif cmd == "subscriptions":
        if a.app:
            p.require(a.xhttp is None and not a.xhttp_tls, "Приложение получает все доступные транспорты")
            user = c["users"][a.name]
            p.require(p.active(user), "Проверьте паузу в карточке, срок и лимит трафика")
            print(json.dumps(app_link(c, user, json.loads(FEED.read_bytes()), a.app, a.access or "az")))
            return
        p.require(not a.access, "Для --access укажите --app")
        if a.page:
            p.require(a.xhttp is None and not a.xhttp_tls, "Страница уже включает все доступные транспорты")
            print(json.dumps(page_link(c, a.name, a.page)))
            return
        print(json.dumps(subscriptions(c, a.name, a.happ, vpn_only=a.vpn_only, xhttp=a.xhttp,
                                       tls=a.xhttp_tls, v2rayng=a.v2rayng)))
    elif cmd == "export":
        tls = a.xhttp_tls or (a.xhttp is None and p.primary(c) == "tls")
        a.xhttp = tls or (p.primary(c) == "xhttp" if a.xhttp is None else a.xhttp)
        port = p.advertised(c).get("tls_port" if tls else "xhttp_port")
        host = urlsplit(c["base"]).hostname if tls else None
        p.require(a.xhttp or c["port"], "TCP Reality выключен")
        if a.file_app:
            print(json.dumps(admin_file(c, a.name, a.file_app, "tls" if tls else "xhttp" if a.xhttp else "tcp", a.mode or "az")))
            return
        p.require(not a.mode, "Для --mode укажите --file-app")
        data = export(c, a.name)
        if a.xhttp:
            p.require(port, "XHTTP выключен")
            data = {mode: data[mode] for mode in p.MODES}
        if a.android:
            data = android_profile.android(data["az"], a.android, options.flags(c)["az"])
            key = "happ" if a.android == "happ" else "v2rayng"
            delivery.transport(data, c["users"][a.name].get("transport", {}).get(key))
            if a.xhttp:
                delivery.as_xhttp(data, port, c["users"][a.name].get("transport", {}).get(key), host)
            check(XR, data)
        elif a.xhttp:
            for mode, profile in data.items():
                key = "vpn" if mode == "vpn" else "v2rayng"
                pair = c["users"][a.name].get("transport", {}).get(key)
                delivery.as_xhttp(delivery.transport(profile, pair), port, pair, host)
                check(XR, profile)
        print(json.dumps(data))
    else:
        previous = None
        if cmd in ("delete", "device-binding"):
            user = c["users"][a.name]
            ref = device_ref(user)
            p.require(not expected or expected == ref, "Ключ устройства изменился")
            previous = user.get("device_binding")
        if cmd == "device-binding":
            p.require(expected and re.fullmatch("azd[a-f0-9]{12}", a.name), "Используйте карточку устройства")
            if a.value == "off":
                user.pop("device_binding", None)
            else:
                p.require(a.value != "bind" or not previous, "Для смены используйте сброс")
                user["device_binding"] = dict(nonce=secrets.token_hex(32))
        elif cmd == "add":
            p.require(all(a.name.lower() != n.lower() for n in c["users"]), "Имя уже занято")
            c["users"][a.name] = dict(p.new_user(a.days), **options.defaults(c))
            if a.quota:
                change_access(c, a.name, "quota", a.quota, int(time.time()))
        elif cmd in ("renew", "quota", "reset-quota", "transport", "page-policy"):
            change_access(c, a.name, cmd, getattr(a, "value", None), int(time.time()))
        elif cmd == "delete":
            del c["users"][a.name]
        elif cmd == "rotate":
            c["users"][a.name].pop("legacy_links", None)
            c["users"][a.name]["token"] = secrets.token_hex(32)
        else:
            raise ValueError("Неизвестная команда")
        apply(c)
        if cmd == "add" and expected == "new":
            user = c["users"][a.name]
            print("AZ_DEVICE_REF=" + device_ref(user))
        if previous:
            (delivery.BINDINGS / previous["nonce"]).unlink(missing_ok=True)


if __name__ == "__main__":
    os.umask(0o077)
    args = parser().parse_args()
    try:
        p.require(os.geteuid() == 0, "Нужен root")
        # systemd invokes network lifecycle while the administrator holds the lock.
        if args.cmd == "geo-update":
            print("Геолокацией управляет AZ-Hub. Для обновления локальных баз используйте "
                  "«Информация → Геолокация → Обновить базы» или "
                  "python3 -IB /opt/antizapret-awg/az_geo.py update")
        elif args.cmd in ("online", "observe"):
            # External lookups must not hold the configuration lock.
            main(args)
        elif args.cmd == "net-up":
            with net.allocation_lock():
                net.up(read())
        elif args.cmd == "net-down":
            net.down()
        elif args.cmd == "net-check":
            path_check(read())
        elif args.cmd == "install" and args.plan:
            main(args)
        else:
            with open("/run/az-vless.lock", "a") as lock:
                if args.cmd == "speed-prepare":
                    try:
                        speed_lock(lock)
                    except BlockingIOError:
                        print("Выполняется другая операция VLESS", file=sys.stderr)
                        sys.exit(os.EX_TEMPFAIL)
                else:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                main(args)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc) if isinstance(exc, ValueError) else "Ошибка VLESS: " + type(exc).__name__)
