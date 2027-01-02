"""Build published links and filter subscription contents. No file or service access."""
from functools import partial
import hashlib
import hmac
import json
from urllib.parse import parse_qs, quote, urlsplit

from access_policy import usage
import android_profile
import options
import profiles as p


SUBSCRIPTIONS = (*android_profile.TARGETS, "singbox")
LINK_KEYS = (*SUBSCRIPTIONS, "happ-az", "vpn", *p.XHTTP_LINKS, *p.PAGE_KEYS, *p.APP_KEYS)


def encode(x):
    return (json.dumps(x, sort_keys=True, indent=2) + "\n").encode()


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


def happ_az_path(c, user):
    # Separate HMAC domain, same public prefix for existing nginx installations.
    # Never reuse the older URL: it already grants both credentials.
    return mobile_path(c, user, "happ-az")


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
    if app == "incy":
        # A VLESS-only INCY import uses exactly the published Happ group.
        # Never hand out a suspended dual-mode URL as a single-mode grant.
        path = mobile_path(c, user, f"app-happ-{scope}")
        group = data.get("groups", {}).get(path, {})
        modes = set(p.MODES if scope == "both" else (scope,))
        if (not p.active(user) or user.get("device_binding") or path in data.get("_bindings", {})
                or "happ" not in p.effective_page_policy(user)[0] or not modes.issubset(p.enabled_modes(user))
                or group.get("target") != "happ" or group.get("scope") != scope
                or {(s["mode"], s["uid"]) for s in group.get("profiles", [])} != {(m, user[m]) for m in modes}):
            return {}
        return {app: base + path}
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
    for name, user in c["users"].items():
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
                if app == "happ":
                    group["client"] = name
                    if "subscription_points" in user:
                        group["subscription_points"] = user["subscription_points"]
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
                # The Amnezia key needs the Xray render parameters, never a public
                # subscription endpoint. Keep them out of the routable groups.
                if path in groups and item["target"] == "happ" and p.allow_amnezia(user):
                    data.setdefault("_amnezia_groups", {})[path] = item
                data.pop(path, None)
                groups.pop(path, None)


def _page_ref(user):
    return hashlib.sha256(json.dumps(["vless", [user["az"], user["vpn"]]],
                                     separators=(",", ":")).encode()).hexdigest()


def _app_token(prefix, path, source, kind, mode):
    return hashlib.sha256(encode([prefix, path, source, kind, mode])).hexdigest()


def _page_grants(scope, modes):
    if scope != "both":
        return (scope,)
    return ("both", *modes) if modes == p.MODES else modes


def _issued_group(c, user, feed, path, grant):
    source = mobile_path(c, user, "app-happ-" + grant)
    group = feed["groups"][source]
    page = feed["pages"][path]
    if (group["target"] != "happ" or group["scope"] != grant or group["expires"] != page["expires"]
            or source in feed.get("_bindings", {})):
        return False
    link = p.advertised(c)["base"] + source
    listed = [entry for app, _, scope, url, files in page["combined"]
              if app == "happ" and scope == grant and url == link for entry in files]
    for mode in p.MODES if grant == "both" else (grant,):
        for kind in p.inputs(c):
            token = _app_token("app-download", path, source, kind, mode)
            key = _app_token("amnezia-vpn", path, source, kind, mode)
            if [kind, mode, token] not in listed or page["amneziaFiles"].get(token) != key:
                return False
            for target, native in ((token, False), (key, True)):
                item = feed["downloads"]["/" + target]
                if (item.get("amnezia", False) is not native or item["page"] != path
                        or item["group"] != source or item["kind"] != kind or item["mode"] != mode):
                    return False
            spec = next((s for s in group["profiles"] if s["kind"] == kind and s["mode"] == mode), None)
            if not spec or spec["uid"] != user[mode]:
                return False
    return True


def issued_amnezia(c, name, user, feed, key_pages):
    """Only the old alpha issued a key alongside each downloadable Happ profile."""
    modes = p.enabled_modes(user)
    paths = {scope: mobile_path(c, user, "page-" + scope) for scope in (*modes, "both")}
    pages = feed.get("pages", {})
    if not any(path in key_pages or pages.get(path, {}).get("amneziaFiles") for path in paths.values()):
        return False
    # A single profile-wide switch cannot represent a partially published set.
    # Abort before switching releases rather than adding or dropping working URLs.
    for scope, path in paths.items():
        page = pages[path]
        p.require(page["client"] == name and page["_ref"] == _page_ref(user) and page["_scope"] == scope
                  and page["expires"] == p.deadline(user)
                  and all(_issued_group(c, user, feed, path, grant) for grant in _page_grants(scope, modes)),
                  "Не совпадают ранее выданные ссылки AmneziaVPN. Проверьте конфигурацию VLESS")
    return True


def connection_pages(c, feed):
    # Build the grant on the server. Never send a broader menu and hide it in JS.
    transports = sorted(p.inputs(c), key=lambda key: key != p.primary(c))
    pages = {}
    downloads = {}
    for name, user in c["users"].items():
        if not p.active(user):
            continue
        apps, json_files = p.effective_page_policy(user)
        amnezia = p.allow_amnezia(user)
        modes = p.enabled_modes(user)
        choices = []
        for kind in transports:
            links = partial(published_links, c, user, feed, xhttp=kind != "tcp", tls=kind == "tls")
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
            page = dict(_scope=scope, _ref=_page_ref(user),
                        title=c.get("title") or urlsplit(c["base"]).hostname,
                        client=name, expires=p.deadline(user), choices=allowed)
            if "quota" in user:
                page["usage"] = usage(user["quota"])
            path = mobile_path(c, user, "page-" + scope)
            pages[path] = page
            page["combined"] = []
            for app in ("happ", "v2rayng"):
                for grant in _page_grants(scope, modes):
                    url = app_link(c, user, feed, app, grant).get(app)
                    source = mobile_path(c, user, f"app-{app}-{grant}")
                    if not url and not (app == "happ" and amnezia):
                        continue
                    group = feed.get("groups", {}).get(source) or feed.get("_amnezia_groups", {}).get(source)
                    if not group:
                        continue
                    files = []
                    for spec in group["profiles"]:
                        kind, mode = spec["kind"], spec["mode"]
                        if mode not in modes or (scope != "both" and mode != scope):
                            continue
                        token = _app_token("app-download", path, source, kind, mode)
                        if json_files and url:
                            files.append([kind, mode, token])
                            downloads["/" + token] = dict(page=path, group=source, kind=kind, mode=mode,
                                                          filename=f"{mode}-{app}-{kind}-{name}.json")
                        if app == "happ" and amnezia:
                            key = _app_token("amnezia-vpn", path, source, kind, mode)
                            if json_files and url:
                                page.setdefault("amneziaFiles", {})[token] = key
                            elif grant != "both":
                                page.setdefault("amneziaKeys", []).append([kind, mode, key])
                            downloads["/" + key] = dict(page=path, group=source, kind=kind, mode=mode,
                                                        amnezia=True, filename=f"{mode}-amnezia-{kind}-{name}.vpn")
                    if url:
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
    for name, user in c["users"].items():
        if "/" + user["token"] not in feed:
            continue
        for target in SUBSCRIPTIONS:
            item = dict(target=target, expires=p.deadline(user), uid=user["az"])
            item.update(profile_options(user))
            if target in ("happ", "singbox") and "subscription_points" in user:
                item["subscription_points"] = user["subscription_points"]
            key = "v2rayng" if target == "v2rayng-tun" else target
            if key in user.get("transport", {}):
                item["transport"] = user["transport"][key]
            if target == "happ":
                item["client"] = name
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
