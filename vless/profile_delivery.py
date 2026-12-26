"""Build the VLESS feed and render only the profiles permitted by the caller."""
from collections.abc import Callable
import json
from pathlib import Path
from urllib.parse import urlsplit

from access_policy import Config, usage
import android_profile
import feed as delivery
import network as net
import options
import profiles as p
from subscription_links import (app_groups, connection_pages, issued_amnezia, mobile_feed, mobile_path, ng_vpn,
                                ng_xhttp_feed, profile_options, protect_subscriptions, published_links,
                                restrict_feeds)


def subscriptions(c: Config, name: str, happ: str, *, feed: Path, vpn_only: bool,
                  xhttp: bool | None, tls: bool, v2rayng: str) -> Config:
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
    published = json.loads(feed.read_bytes())
    return published_links(c, user, published, happ, vpn_only, xhttp, tls, v2rayng)


def page_link(c: Config, name: str, scope: str, *, feed: Path) -> dict[str, str]:
    policy = Path("/etc/az-hub/page.json")
    if policy.exists() and not json.loads(policy.read_bytes()).get("enabled"):
        return {}
    user = c["users"][name]
    p.require(p.active(user), "Проверьте паузу в карточке, срок и лимит трафика")
    if not c["base"]:
        return {}
    path = mobile_path(c, user, "page-" + scope)
    if path not in json.loads(feed.read_bytes()).get("pages", {}):
        return {}
    return {"page": p.advertised(c)["base"] + path}


def legacy_key_users(c: Config, *, feed: Path) -> list[str]:
    """Verify every old grant before letting the updater commit any permission."""
    candidates = {}
    for name, user in c["users"].items():
        if "page_amnezia" not in user and p.active(user):
            apps, files = p.effective_page_policy(user)
            if files and "happ" in apps:
                candidates[name] = user
    if not c["base"] or not candidates:
        return []
    try:
        previous = json.loads(feed.read_bytes())
        key_pages = {g["page"] for g in previous.get("downloads", {}).values() if g.get("amnezia")}
        return [name for name, user in candidates.items()
                if issued_amnezia(c, name, user, previous, key_pages)]
    except FileNotFoundError:
        return []
    except (KeyError, TypeError, AttributeError, json.JSONDecodeError) as exc:
        raise ValueError("Не удалось сверить прежние ссылки AmneziaVPN. Проверьте данные VLESS") from exc


def build(c: Config, nets: list[str], binary: Path,
          check: Callable[[Path, Config], None] | None) -> tuple[Config, Config]:
    p.validate(c)
    server = p.server(c)
    if check is not None:
        check(binary, server)
        sample = next((u for u in c["users"].values() if p.active(u)), None) or p.new_user()
        for mode in p.MODES:
            if c["port"]:
                check(binary, p.client(c, sample, mode, nets))
            if c.get("xhttp_port"):
                check(binary, p.xhttp_profile(p.client(c, sample, mode, nets), c["xhttp_port"]))
            if c.get("tls_port"):
                check(binary, p.xhttp_profile(p.client(c, sample, mode, nets), c["tls_port"], urlsplit(c["base"]).hostname))
    return server, render_feed(c, nets)


def render_feed(c: Config, nets: list[str]) -> Config:
    feed: Config = {}
    if not c["base"]:
        return feed
    for u in c["users"].values():
        if not p.active(u):
            continue
        feed["/" + u["token"]] = dict(expires=p.deadline(u), uid=u["az"], **profile_options(u))
        if not c["port"]:
            continue
        # Independent of FakeDNS pool availability and all AZ URLs.
        vpn_item: Config = dict(target="vpn", expires=p.deadline(u), uri=p.link(c, u))
        if "quota" in u:
            vpn_item["usage"] = usage(u["quota"])
        feed[mobile_path(c, u, "vpn")] = vpn_item
    if not feed:
        return feed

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
    return feed


def export(c: Config, name: str) -> Config:
    u = c["users"][name]
    p.require(p.active(u), "Проверьте паузу в карточке, срок и лимит трафика")
    nets = net.discover(c)
    return dict(az=p.client(c, u, "az", nets), vpn=ng_vpn(c, u),
                link=p.link(c, u, name) if c["port"] else "",
                subscription=c["base"] + "/" + u["token"] if c["base"] and c["port"] and "az" in p.enabled_modes(u)
                and p.effective_page_policy(u)[0] == list(p.PAGE_APPS) else "")


def admin_file(c: Config, name: str, app: str, kind: str, mode: str) -> Config | str:
    """Render one file locally for the administrator without publishing any URL."""
    user = c["users"][name]
    p.require(p.eligible(user), "Проверьте срок и доступ клиента")
    amnezia_key = app == "amnezia"
    if amnezia_key:
        p.require(p.allow_amnezia(user) and mode in p.enabled_modes(user),
                  "Разрешите AmneziaVPN в приложениях VLESS и проверьте режим и HWID")
        app = "happ"
    ports = p.inputs(p.advertised(c))
    p.require(kind in ports and (app != "singbox" or kind == "tcp")
              and (mode == "az" or app in ("happ", "v2rayng")), "Этот вариант недоступен")
    classic = p.client(c, {"az": ""}, "az", net.discover(c))
    flags = options.flags(c)
    if mode == "vpn":
        data: Config = {"ng_vpn": ng_vpn(c, {"vpn": ""}),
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
    profile = delivery.app_profile(data, dict(target=app, **profile_options(user)), spec)
    if amnezia_key:
        from amnezia import export_uri
        return export_uri(profile, f"{name} · {profile['remarks']}")
    return profile
