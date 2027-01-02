"""One request per systemd socket activation, or an explicit local phone preview."""
import base64
import copy
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
from pathlib import Path
import secrets
import socket
import sys
import time
from urllib.parse import urlsplit


ETC = Path("/etc/antizapret-vless")
TOOLS = Path("/opt/antizapret-awg")


def registry_path(root):
    # VLESS can run without the management package. Never import from the
    # registry's writable directory, even when both services use the same DB.
    code = root / "opt/antizapret-awg"
    data = root / "var/lib/az-hub/state" if (code / ".state-v1").is_file() else code
    return data / "client-registry.json"


REGISTRY = registry_path(Path("/"))


def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def boot_checked(directory, boot):
    try:
        active = json.loads((directory / "active.json").read_bytes())
        return bool(boot) and isinstance(active, dict) and active.get("boot") == boot
    except (OSError, ValueError):
        return False


def wait_ready(directory, timeout=8):
    # Only the loopback socket starts early. Never load a previous boot's feed
    # or a snapshot while a withdrawal is pending. nginx waits up to 10 s.
    boot = boot_id()
    end = time.monotonic() + timeout
    while True:
        if boot_checked(directory, boot):
            if not (directory / "pending.json").exists():
                return True
            # Keep the HTTPS self-check inside its two-second deadline.
            end = min(end, time.monotonic() + .5)
        if time.monotonic() >= end:
            return False
        time.sleep(.1)


def reserve_index(groups):
    """Only hashes of opted-in VLESS IDs, never the customer catalogue in the unprivileged process."""
    result = {}
    for group in groups:
        policy = group.get("reserve_dial")
        if not policy or not group.get("client_id") or group["client_id"] != policy.get("client"):
            continue
        if group.get("retired") or group.get("deleting"):
            continue
        for uid in policy["ids"]:
            result[uid] = policy["ip"] if uid not in result else ""
    return result


def with_reserve(item, index):
    # The existing subscription already determined all allowed modes, transports
    # and apps. No additional UUID or profile from any other URL is consulted.
    if not index or item.get("target") not in ("happ", "singbox") or "subscription_points" in item:
        return item
    ids = {spec["uid"] for spec in item.get("profiles", [])}
    ids.update(item[k] for k in ("uid", "vpn") if item.get(k))
    hosts = {index.get(hashlib.sha256(uid.encode()).hexdigest()) for uid in ids}
    if len(hosts) != 1 or not (ip := hosts.pop()):
        return item
    try:
        import ipaddress
        from subscription_points import check_host
        check_host(str(ipaddress.IPv4Address(ip)))
    except (ImportError, ValueError, TypeError):
        return item
    return dict(item, subscription_points=dict(via=[dict(label="Резерв", host=ip)], auto=True))


def page_descriptions(data, registry=REGISTRY):
    """Only explicitly published text crosses into the public response."""
    pages = data.get("pages", {})
    data.pop("_reserve_dials", None)
    data.pop("_nginx_stream", None)
    if registry == REGISTRY and TOOLS.is_dir():
        # Read only the published relay before dropping privileges. Standalone
        # VLESS must also work without the optional management package.
        try:
            sys.path.insert(0, str(TOOLS))
            import az_entrypoints
            via = az_entrypoints.relay(Path("/"))
            if via:
                data["_nginx_stream"] = via
        except (ImportError, OSError, ValueError):
            pass
        finally:
            sys.path.pop(0)
    for page in pages.values():
        page.pop("description", None)
    try:
        if registry.is_symlink():
            return
        saved = json.loads(registry.read_bytes())
        if saved["version"] != 1:
            return
        visible = {}
        for group in saved["groups"].values():
            text = group["description"]
            if not isinstance(text, str) or not 0 < len(text) <= 400:
                continue
            for ref in group["public"]:
                if ref in group["refs"]:
                    visible[ref] = text
        for page in pages.values():
            if page.get("_ref") in visible:
                page["description"] = visible[page["_ref"]]
        if points := reserve_index(saved["groups"].values()):
            data["_reserve_dials"] = points
        return any(group.get("share") for group in saved["groups"].values())
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        # An unavailable registry must not break existing links.
        return


def experiments(az, vpn):
    # Keep both originals intact, including their credentials and route order.
    tcp = copy.deepcopy(az)
    tcp["remarks"] = "AntiZapret TCP (test)"
    tcp["routing"]["rules"].insert(0, dict(type="field", network="udp", port=443, outboundTag="deny"))
    mobile = copy.deepcopy(vpn)
    mobile["remarks"] = "VPN Mobile (test)"
    stream = mobile["outbounds"][0]["streamSettings"]
    stream.setdefault("sockopt", {})["dialerProxy"] = "mobile-tls"
    mobile["outbounds"].append(dict(
        tag="mobile-tls", protocol="freedom",
        settings=dict(fragment=dict(packets="tlshello", length="400-600", interval="10-20"))))
    return [tcp, mobile]


def reality(profile):
    return profile["outbounds"][0]["streamSettings"]["realitySettings"]


def transport(profile, pair):
    if pair:
        fingerprint, split = pair
        reality(profile)["fingerprint"] = fingerprint
        if split:
            stream = profile["outbounds"][0]["streamSettings"]
            stream.setdefault("sockopt", {})["dialerProxy"] = "client-hello"
            profile["outbounds"].append(dict(tag="client-hello", protocol="freedom",
                settings=dict(fragment=dict(packets="tlshello", length="400-600", interval="10-20"))))
    return profile


def tls_trials(az, vpn, mode="on"):
    """Compare bundled TLS implementations without changing the two originals."""
    result = []
    choices = ("firefox",) if mode == "firefox" else ("chrome", "firefox", "safari")
    for fingerprint in choices:
        if fingerprint == reality(az)["fingerprint"]:
            continue
        for original, title in ((az, "AntiZapret"), (vpn, "VPN")):
            profile = copy.deepcopy(original)
            profile["remarks"] = f"{title} {fingerprint.title()} (test)"
            reality(profile)["fingerprint"] = fingerprint
            result.append(profile)
    return result


def selector(path):
    return hashlib.sha256(path.encode()).hexdigest()


def select_experiments(data, folder):
    # Empty markers contain no subscription URLs. Rotation changes the path.
    enabled = {p.name for p in folder.glob("*") if p.is_file()}
    for path, item in data.items():
        if item.get("target") == "happ" and "vpn" in item and "uid" in item and not item.get("xhttp_port"):
            key = selector(path)
            item["experiments"] = key in enabled
            item["tls_trial"] = "firefox" if key + ".firefox" in enabled else key + ".tls" in enabled


def toggle(name, action, *, tls=False):
    import subprocess
    from urllib.parse import urlsplit

    links = json.loads(subprocess.check_output(["az-vless", "subscriptions", name, "--happ", "both"]))
    if not links.get("happ"):
        raise SystemExit("No active Happ subscription")
    path = "/" + urlsplit(links["happ"]).path.rsplit("/", 1)[-1]
    folder = ETC / "happ-experiments"
    key = selector(path)
    if action not in ("on", "off") and not (tls and action == "firefox"):
        raise SystemExit("Unknown Happ selection")
    suffixes = (".tls", ".firefox") if tls else ("",)
    selected = ".firefox" if action == "firefox" else suffixes[0]
    if action != "off":
        folder.mkdir(mode=0o700, exist_ok=True)
        (folder / (key + selected)).touch(mode=0o600)
    for suffix in suffixes:
        if action == "off" or suffix != selected:
            (folder / (key + suffix)).unlink(missing_ok=True)
    print("Happ TLS" if tls else "Happ experiments", action)


def with_id(template, uid, item):
    profile = copy.deepcopy(template)
    profile["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] = uid
    if "fingerprint" in item:
        reality(profile)["fingerprint"] = item["fingerprint"]
    analysis = item.get("fake_sniff" if "fakedns" in profile else "sniff")
    if analysis is not None:
        for inbound in profile["inbounds"]:
            inbound["sniffing"] = analysis
    return profile


def as_xhttp(profile, port, pair, tls_host=None):
    import profiles
    reality(profile)["fingerprint"] = pair[0] if pair else "firefox"
    return profiles.xhttp_profile(profile, port, tls_host)


def app_profile(data, group, spec):
    app, mode, kind = group["target"], spec["mode"], spec["kind"]
    if mode == "az":
        template = data["mobile"][app]
    elif app == "happ":
        template = data["mobile"]["vpn"] if "mobile" in data else data["happ_vpn"]
    else:
        template = data["ng_vpn"]
    profile = with_id(template, spec["uid"], group)
    if app == "happ":
        reality(profile)["fingerprint"] = spec["happ_fp"]
    pair = spec["transport"]
    transport(profile, pair)
    if kind != "tcp":
        as_xhttp(profile, spec["port"], pair, spec["host"] or None)
    label = {"tcp": "TCP REALITY", "xhttp": "XHTTP REALITY", "tls": "XHTTP TLS"}[kind]
    profile["remarks"] += " · " + label
    return profile


def render(data, item):
    if "profiles" in item:
        return [app_profile(data, item, spec) for spec in item["profiles"]]
    if item.get("scope") == "vpn":
        return render_full(data, item)
    result = render_base(data, item)
    if item.get("xhttp_port"):
        for profile in result if isinstance(result, list) else [result]:
            as_xhttp(profile, item["xhttp_port"], item.get("transport"), item.get("tls_host"))
    if item.get("scope") == "both":
        return [result, render_full(data, item)]
    return result


def render_subscription(data, item, *, user_agent=""):
    item = with_reserve(item, data.get("_reserve_dials"))
    profile = render(data, item)
    originals = profile
    if "subscription_points" in item:
        from subscription_points import expand
        profile = expand(profile, item)
    via = data.get("_nginx_stream")
    if via and item.get("target") == "happ":
        from subscription_points import alternate
        # Preserve manual entries and Auto's selected set. Only duplicate an
        # already authorized transport when that exact TCP port is forwarded.
        existing = item.get("subscription_points", {}).get("via", [])
        if not any(point["host"] == via["host"] or point["label"].casefold() == "nginx" for point in existing):
            extra = []
            for base in originals:
                endpoint = base["outbounds"][0]["settings"]["vnext"][0]
                if endpoint["address"] != via["host"] and endpoint["port"] in via["ports"]["vless"]:
                    extra.append(alternate(base, dict(host=via["host"], label="Через ретранслятор")))
            profile = [*profile, *extra]
    # OneXray's default UA starts with v2rayN and also names OneXray.
    # This is content negotiation *after* authorization, not an app grant.
    if item.get("target") == "happ" and re.search(r"(?:^|\s)OneXray(?:/|\s|$)", user_agent, re.I):
        for config in profile:
            for out in config["outbounds"]:
                if out["protocol"] == "vless":
                    dest, = out["settings"]["vnext"]
                    account, = dest["users"]
                    out["settings"] = dict(address=dest["address"], port=dest["port"], **account)
    return profile


def render_full(data, item):
    full = item["full"]
    pair = full.get("transport")
    profile = transport(with_id(data["ng_vpn"], full["uid"], full), pair)
    return as_xhttp(profile, item["xhttp_port"], pair, item.get("tls_host"))


def render_base(data, item):
    target = item.get("target")
    if not target:
        return with_id(data["template"], item["uid"], item)
    if target == "vpn":
        return item["uri"]
    templates = data["mobile"]
    if target == "singbox":
        import singbox
        pool = templates["v2rayng"]["fakedns"][0]["ipPool"]
        return singbox.config(with_id(data["template"], item["uid"], item), pool, *item.get("transport", []))
    if target == "happ" and "uid" not in item:
        vpn = with_id(templates["vpn"], item["vpn"], item)
        if "happ_fingerprint" in item:
            reality(vpn)["fingerprint"] = item["happ_fingerprint"]
        return [transport(vpn, item.get("transport"))]
    az = with_id(templates[target], item["uid"], item)
    if target == "happ":
        # No full credential in this entry. Even experimental switches must
        # never turn an already shared AZ link into a two-profile subscription.
        if "vpn" not in item:
            reality(az)["fingerprint"] = item["happ_fingerprint"]
            return [transport(az, item.get("transport"))]
        vpn = with_id(templates["vpn"], item["vpn"], item)
        result = [az, vpn]
        if "happ_fingerprint" in item:
            for profile in result:
                reality(profile)["fingerprint"] = item["happ_fingerprint"]
        if item.get("experiments"):
            result.extend(experiments(az, vpn))
        if item.get("tls_trial"):
            result.extend(tls_trials(az, vpn, item["tls_trial"]))
        for profile in result[:2]:
            transport(profile, item.get("transport"))
        return result
    return transport(az, item.get("transport"))


class Response(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.do_GET()

    def send_profile(self, profile, target, expires, titles=None, usage=None, scope=None, *, client="", kind=""):
        plain = target == "vpn"
        body = base64.b64encode(profile.encode()) if plain else json.dumps(profile).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8" if plain else "application/json")
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Content-Length", str(len(body)))
        if target or titles:
            both = target == "happ" and len(profile) > 1
            names = titles or {"az": "AntiZapret", "both": "AntiZapret + VPN", "vpn": "VPN"}
            if client and target in ("happ", "incy"):
                from profiles import titles as client_titles
                names = client_titles({"title": names["az"]}, client=client, xhttp=kind == "xhttp", tls=kind == "tls")
            title = names[scope or ("vpn" if plain else "both" if both else "az")]
            if not title.isascii() or title.lower().startswith("base64:"):
                title = "base64:" + base64.b64encode(title.encode()).decode("ascii")
            self.send_header("Profile-Title", title)
            self.send_header("Profile-Update-Interval", str((titles or {}).get("update_hours", 6)))
        fields = []
        if usage:
            fields.extend([f"upload={usage['up']}", f"download={usage['down']}", f"total={usage['limit']}"])
        if expires and (target or usage):
            fields.append(f"expire={expires}")
        if fields:
            self.send_header("Subscription-Userinfo", "; ".join(fields))
        if target in ("happ", "incy"):
            self.send_header("Content-Disposition", 'attachment; filename="antizapret.json"')
            self.send_header("dns-from-json-enable", "true")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def retry_later(self):
        self.send_response(503)
        self.send_header("Retry-After", "3")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()


class Starting(Response):
    def do_GET(self):
        # verify_switch probes this invalid token before committing a port
        # change. Acknowledge only that negative check, without opening feed.json.
        if self.server.get("_boot_checked") and self.path == "/" + "0" * 64:
            return self.send_error(404)
        return self.retry_later()


class Feed(Response):
    def end_headers(self):
        if self.server.get("_standalone"):
            self.send_header("X-AZ-Page", "1")
        super().end_headers()

    def send_page(self, page):
        # No external scripts, fonts, analytics, remote QR service or referrers.
        root = Path(__file__).resolve().parent
        nonce = secrets.token_hex(16)
        public = {k: page[k] for k in ("title", "client", "expires", "choices", "usage", "description", "files",
                                       "combined", "bundles", "account", "incy", "incyVless", "amneziaFiles",
                                       "amneziaKeys", "mtproxy", "guide") if k in page}
        bindings = self.server.get("_bindings", {})
        if bindings and any("/" + urlsplit(row[3]).path.split("/")[-1] in bindings
                            for rows in ("choices", "combined") for row in page.get(rows, []) if row[0] == "happ"):
            public["hwid"] = True
            public.pop("amneziaFiles", None)
            public.pop("amneziaKeys", None)
        template = root.joinpath("connect.html").read_text(encoding="utf-8")
        if "_appearance" in self.server:
            import page_style
            template = page_style.decorate(template, public, self.server["_appearance"])
        payload = json.dumps(public, ensure_ascii=True).replace("<", "\\u003c")
        body = (template
                .replace("@NONCE@", nonce)
                .replace("/*@QR@*/", root.joinpath("lean-qr.js").read_text(encoding="utf-8"))
                .replace("/*@PAGE@*/null", payload)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
        connect = "connect-src 'self'; " if public.keys() & {"bundles", "amneziaFiles", "amneziaKeys"} else ""
        self.send_header("Content-Security-Policy", connect + "default-src 'none'; img-src data:; base-uri 'none'; frame-ancestors 'none'; "
                         f"form-action 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_download(self, grant):
        page = self.server["pages"].get(grant["page"])
        grouped = "group" in grant
        item = self.server.get("groups", {}).get(grant["group"]) if grouped else self.server.get(grant["source"])
        if grouped and grant.get("amnezia") and not item:
            item = self.server.get("_amnezia_groups", {}).get(grant["group"])
        if not page or not item or any(x["expires"] and x["expires"] <= time.time() for x in (page, item)):
            return self.send_error(404)
        if grouped:
            spec = next((s for s in item["profiles"] if s["kind"] == grant["kind"] and s["mode"] == grant["mode"]), None)
            if not spec:
                return self.send_error(404)
            profile = app_profile(self.server, item, spec)
        elif item.get("target") == "vpn":
            full = item["download_full"]
            profile = transport(with_id(self.server["ng_vpn"], full["uid"], full), full["transport"])
        else:
            profile = render(self.server, item)
            if isinstance(profile, list):
                profile = profile[grant["index"]]
        if grant.get("amnezia"):
            if not grouped or item.get("target") != "happ":
                return self.send_error(404)
            from amnezia import export_uri
            body = export_uri(profile, grant["filename"].removesuffix(".vpn")).encode("ascii")
            mime = "text/plain; charset=utf-8"
        else:
            body = json.dumps(profile, ensure_ascii=False, indent=2).encode()
            mime = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Disposition", 'attachment; filename="' + grant["filename"] + '"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        group = self.server.get("groups", {}).get(self.path)
        if group:
            if group["expires"] and group["expires"] <= time.time():
                return self.send_error(404)
            if not authorized(self):
                return self.send_error(404)
            result = render_subscription(self.server, group, user_agent=self.headers.get("User-Agent", ""))
            return self.send_profile(result, group["target"], group["expires"],
                                     self.server["titles"], group.get("usage"), group["scope"], client=group.get("client", ""))
        download = self.server.get("downloads", {}).get(self.path)
        if download:
            if download.get("group", download.get("source")) in self.server.get("_bindings", {}):
                return self.send_error(404)
            return self.send_download(download)
        page = self.server.get("pages", {}).get(self.path)
        if page and (not page["expires"] or page["expires"] > time.time()):
            channel = self.server.get("_account_channel")
            if channel and re.fullmatch("/[a-f0-9]{64}", self.path):
                try:
                    channel.sendall(b"@" + self.path[1:].encode("ascii"))
                    with channel.makefile("rb") as stream:
                        summary = stream.read()
                except OSError:
                    return self.send_error(503)
                if summary == b"closed":
                    return self.send_error(404)
                if summary:
                    page = dict(page, account=json.loads(summary))
            return self.send_page(page)
        channel = self.server.get("_share_channel")
        if channel and re.fullmatch("/[a-f0-9]{64}", self.path) and self.path not in self.server:
            channel.sendall(self.path[1:].encode("ascii"))
            with channel.makefile("rb") as stream:
                name = stream.readline(256)
                body = stream.read()
            if name == b"retry\n":
                return self.retry_later()
            if not body:
                return self.send_error(404)
            if name == b"page\n":
                return self.send_page(json.loads(body))
            if name == b"incy\n":
                result = json.loads(body)
                if not result["profiles"] or (result["expires"] and result["expires"] <= time.time()):
                    return self.send_error(404)
                return self.send_profile(result["profiles"], "incy", result["expires"],
                                         {"az": result.get("server") or "AZ Hub · INCY",
                                          "update_hours": result["update_hours"]},
                                         result["usage"], result.get("scope"), client=result.get("client", ""))
            if not re.fullmatch(rb"[A-Za-z0-9_.@-]+(?:\.(?:conf|ovpn|vpn)|-mikrotik-routes\.txt)\n", name):
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", 'attachment; filename="' + name.strip().decode() + '"')
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "private, no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            return
        item = self.server.get(self.path) if self.path.startswith("/") else None
        if (not item or item.get("target") not in (None, "happ", "v2rayng", "v2rayng-tun", "singbox", "vpn")
                or (item["expires"] and item["expires"] <= time.time())):
            self.send_error(404)
            return
        if not authorized(self):
            return self.send_error(404)
        kind = "tls" if item.get("tls_host") else "xhttp" if item.get("xhttp_port") else ""
        client = item.get("client", "") if item.get("target") == "happ" else ""
        titles = self.server.get("titles" if client or not kind else kind + "_titles")
        scope = "vpn" if item.get("target") == "happ" and "uid" not in item else item.get("scope")
        # A second dial address does not turn an AZ-only URL into a VPN grant.
        if item.get("target") == "happ" and scope is None:
            scope = "both" if "vpn" in item else "az"
        result = render_subscription(self.server, item, user_agent=self.headers.get("User-Agent", ""))
        self.send_profile(result, item.get("target"), item["expires"], titles,
                          item.get("usage"), scope, client=client, kind=kind)


def preview(path):
    """Temporary Termux import. Only one selected file, no directory serving."""
    profiles = json.loads(path.read_bytes())
    if not isinstance(profiles, list) or len(profiles) != 2:
        raise SystemExit("Expected the two-profile Happ JSON array")
    token = "/" + secrets.token_hex(32)

    class Preview(Response):
        timeout = 5

        def do_GET(self):
            if not secrets.compare_digest(self.path.encode(), token.encode()):
                self.send_error(404)
                return
            self.send_profile(profiles, "happ", 0)

    with HTTPServer(("127.0.0.1", 0), Preview) as server:
        server.timeout = 1
        print("Private local import URL (10 minutes, Ctrl+C to stop):", flush=True)
        print(f"http://127.0.0.1:{server.server_port}{token}", flush=True)
        until = time.monotonic() + 600
        while time.monotonic() < until:
            server.handle_request()



BINDINGS = Path("/var/lib/az-hub-hwid")


def bind_once(rule, digest, register):
    """Atomic first writer wins, even across concurrent socket activations."""
    nonce = rule["nonce"]
    if not re.fullmatch("[a-f0-9]{64}", nonce) or not re.fullmatch("[a-f0-9]{64}", digest):
        return False
    if "digest" in rule:
        return secrets.compare_digest(rule["digest"], digest)
    path = BINDINGS / nonce
    if register and not path.exists():
        import tempfile
        with tempfile.NamedTemporaryFile(dir=BINDINGS, delete=False) as tmp:
            try:
                tmp.write(digest.encode("ascii"))
                tmp.flush()
                os.fsync(tmp.fileno())
                try:
                    os.link(tmp.name, path)
                except FileExistsError:
                    pass
            finally:
                Path(tmp.name).unlink(missing_ok=True)
    return path.is_file() and secrets.compare_digest(path.read_bytes(), digest.encode("ascii"))


def authorized(handler):
    rule = handler.server.get("_bindings", {}).get(handler.path)
    if not rule:
        return True
    headers = handler.headers.get_all("X-HWID", [])
    if len(headers) != 1 or not re.fullmatch(r"[A-Za-z0-9._:@+/=-]{1,256}", headers[0]):
        return False
    nonce = rule["nonce"]
    digest = hashlib.sha256((nonce + "\0" + headers[0]).encode("ascii")).hexdigest()
    channel = handler.server.get("_binding_channel")
    if not channel:
        return False
    try:
        channel.sendall((("!" if handler.command == "GET" else "?") + nonce + digest).encode("ascii"))
        return channel.recv(1) == b"1"
    except OSError:
        return False

def share_worker(channel, standalone=False, bindings=None, shared=True, pages=None):
    # The privileged side accepts an opaque ID or a known binding and digest. HTTP parsing and responses
    # stay in the unprivileged child. No request-controlled filename or command.
    with channel:
        channel.settimeout(6)
        try:
            with channel.makefile("rb") as stream:
                first = stream.read(1)
                if first in (b"!", b"?"):
                    rule = (bindings or {}).get(stream.read(64).decode("ascii"))
                    digest = stream.read(64).decode("ascii")
                    if rule and bind_once(rule, digest, first == b"!"):
                        channel.sendall(b"1")
                    return
                if first == b"@":
                    page = (pages or {}).get("/" + stream.read(64).decode("ascii"))
                    if not page or not page.get("_ref") or (page["expires"] and page["expires"] <= time.time()):
                        return
                    sys.path.insert(0, str(TOOLS))
                    import az_share
                    groups = az_share.registry.load(REGISTRY)
                    ref = page["_ref"]
                    group = next((g for g in groups.values() if ref in g["refs"]), {"refs": [ref]})
                    if az_share.registry.closed(group):
                        channel.sendall(b"closed")
                    else:
                        channel.sendall(json.dumps(az_share.account_summary(Path("/"), group)).encode())
                    return
                if not shared:
                    return
                raw = first + stream.read(63)
            if not re.fullmatch(b"[a-f0-9]{64}", raw):
                return
            if not standalone:
                sys.path.insert(0, str(TOOLS))
            import az_share
            result = az_share.resolve(Path("/"), raw.decode("ascii"), standalone=standalone)
            if result:
                name, body = result
                channel.sendall((name or "page").encode("ascii") + b"\n" + body)
        except Exception:
            # Fail closed. Exceptions can include private paths or credentials.
            return


class _PeerClosed(Exception):
    """The HTTP peer disconnected. Internal worker failures must still fail the unit."""


class _RequestSocket(socket.socket):
    def recv_into(self, *args, **kwargs):
        try:
            return super().recv_into(*args, **kwargs)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError) as exc:
            raise _PeerClosed from exc

    def sendall(self, *args, **kwargs):
        try:
            return super().sendall(*args, **kwargs)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError) as exc:
            raise _PeerClosed from exc


def _isolate_response():
    # systemd can duplicate the connected socket onto stdout and stderr. Only
    # the HTTP handler may write to it, never tracebacks or interpreter flushes.
    # Leave a separate journal/pipe alone, including during local diagnostics.
    incoming = os.fstat(sys.stdin.fileno())
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and os.path.samestat(incoming, os.fstat(stream.fileno())):
            with open(os.devnull, "wb") as sink:
                os.dup2(sink.fileno(), stream.fileno())


def serve(data, shared, standalone=False, *, starting=False):
    import pwd
    _isolate_response()
    rules = {r["nonce"]: r for r in data.get("_bindings", {}).values()}
    pages = data.get("pages", {})
    if shared or rules or pages:
        reader, writer = socket.socketpair()
        child = os.fork()
        if child:
            reader.close()
            share_worker(writer, standalone, rules, shared, pages)
            _, status = os.waitpid(child, 0)
            return os.waitstatus_to_exitcode(status)
        writer.close()
        reader.settimeout(7)
        data["_standalone"] = standalone
        if shared:
            data["_share_channel"] = reader
        if rules:
            data["_binding_channel"] = reader
        if pages:
            data["_account_channel"] = reader
    if not starting:
        import page_style
        data["_appearance"] = page_style.for_request()
    nobody = pwd.getpwnam("nobody")
    os.setgroups([])
    os.setgid(nobody.pw_gid)
    os.setuid(nobody.pw_uid)
    try:
        with _RequestSocket(fileno=sys.stdin.fileno()) as conn:
            conn.settimeout(1 if starting else 5)
            handler = Starting if starting else Feed
            handler(conn, ("127.0.0.1", 0), data)
    except _PeerClosed:
        pass
    finally:
        if shared or rules or pages:
            reader.close()
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] in ("--happ-experiments", "--happ-tls"):
        toggle(sys.argv[2], sys.argv[3], tls=sys.argv[1] == "--happ-tls")
        sys.exit(0)
    if len(sys.argv) == 3 and sys.argv[1] == "--preview":
        try:
            preview(Path(sys.argv[2]))
        except KeyboardInterrupt:
            pass
        sys.exit(0)
    if sys.argv[1:] == ["--wait-ready"]:
        if not wait_ready(ETC):
            # Use the normal privilege drop even when returning a temporary error.
            sys.exit(serve({"_boot_checked": boot_checked(ETC, boot_id())}, False, starting=True))
    elif len(sys.argv) != 1:
        raise SystemExit("Usage: feed.py --happ-experiments NAME on|off or --happ-tls NAME on|firefox|off")
    # Isolated mode (-I) omits the root-owned release directory.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    data = json.loads((ETC / "feed.json").read_bytes())
    select_experiments(data, ETC / "happ-experiments")
    sys.exit(serve(data, page_descriptions(data)))
