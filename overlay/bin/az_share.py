"""Explicit, revocable grants for the combined connection page. No key copies."""
from dataclasses import dataclass
import hmac
import json
import re
import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any

import az_clients as registry
from az_connections import router_scope
import az_guide
import az_incy
import az_entrypoints
import az_router
from az_share_files import (
    AWG_APPS, AWG_FORMATS, ERRORS, KEENETIC, LIMIT, MODES, PRESET_FILES, PRESET_VERSIONS,
    ROUTER_VERSION, WG_FORMATS, allowed, alternatives, amnezia, formats, keenetic_copy,
    mobile_copy as mobile_copy, read, require, router_files, router_tokens, router_wg, source, variant,
)
from az_share_policy import (
    delivery_apps, downloads, incy_targets, policy_apps, preview, published_selection,
    narrow_vless, retain_policy, vless_mode,
)

# Preserve the public helpers used by older CLI, router and page integrations.
from az_share_files import (
    KEENETIC_HEADER as KEENETIC_HEADER, ROUTER_OS as ROUTER_OS, check_openvpn as check_openvpn,
    check_wg as check_wg, openssl as openssl, stock_file as stock_file, udp_copy as udp_copy,
    with_reserve as with_reserve,
)

Record = dict[str, Any]
Catalog = dict[str, Record]
LiveModes = dict[tuple[str, str, str, str], str]
Prior = dict[tuple[str, str, str], Record]

PROXY_LABEL = "Прокси для Telegram"
PAGE = Path("etc/az-hub/page.json")


def preferences(root: Path) -> Record:
    return json.loads(read(root, PAGE)) if (root / PAGE).exists() else {}


def settings(root: Path, standalone: bool | None = None, *, snapshot: Record | None = None) -> tuple[str, str, Catalog]:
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
        hostname = urlsplit(state["base"]).hostname
        if not hostname:
            raise ValueError("Проверьте адрес страницы подключения")
        base = "https://" + hostname + ("/connect" if standalone else "/az")
    url = urlsplit(base)
    require(url.scheme == "https" and url.hostname and not url.query and not url.fragment,
            "Настройте страницу через bash install.sh --page")
    if snapshot is not None:
        # Page branding remains independent. Use the same title as Happ even
        # if this particular grant contains only an AWG profile.
        snapshot["server"] = (state.get("title") or urlsplit(state.get("base", "")).hostname
                              or config.get("title") or url.hostname)
    return base, config.get("title") or state.get("title") or url.hostname, feed.get("pages", {})


def _vless_resuming(root: Path, group: Record, row: Record, item: Record) -> bool:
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


def proxy_only_ready(root: Path, group: Record, profiles: list[Record], issues: list) -> bool:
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


def choices(root: Path, card: Record, pages: Catalog, issues: list, *,
            live: LiveModes | None = None, snapshot: Record | None = None, incy_vless: list[str] | None = None,
            vl_apps: dict[str, list[str]] | None = None, catalog: Catalog | None = None) -> Catalog:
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
                    actual = vless_mode(narrow_vless(content, mode, disabled), mode, disabled) if fmt == "vless" else mode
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


def wg_policy(root: Path, groups: Catalog, card: Record, arg: str, confirm: str, issues: list) -> Record:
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
    def published(rule: Record | None) -> list[str]:
        if registry.closed(group) or set(registry.profile_modes(row)).intersection(registry.disabled_modes(group, row)):
            return []
        return sorted({app for item in grant.get("items", []) if item["ref"] == ref
                       and (item["fmt"], item["mode"], item["digest"]) in available
                       for app in delivery_apps(item, grant.get("standalone", False), rule) if app in supported})
    if not change:
        return dict(supported=supported, apps=sorted(policy_apps(old)) if old is not None else supported,
                    conf=old["conf"] if old is not None else True, published=published(old))
    require(not set(registry.profile_modes(row)).issubset(registry.disabled_modes(group, row)),
            "Профиль выключен в «Подключениях».")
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


def router_policy(root: Path, groups: Catalog, card: Record, arg: str, confirm: str, issues: list) -> Record:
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
    # A stale preview must never enable downloads for a dormant connection.
    # Explicit revocation remains available even after the last profile is gone.
    require(arg == "off" or router_scope(card) == "on", "Профили для роутера выключены в «Подключениях».")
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


def device_token(item: Record) -> str:
    return registry.fingerprint(item["ref"], item["fmt"], item["mode"], item["digest"])[:20]


def extend_card(root: Path, group: Record, issued: list[Record]) -> None:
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
        catalog: Catalog = {}
        active = choices(root, dict(profiles=profiles), pages, [], catalog=catalog)
        items = card_page.bound_items(catalog, list(active.values()), set())
        require(len(grant["items"]) + len(items) <= 32)
        for item in items:
            if item["fmt"] != "vless":
                item["file"] = secrets.token_hex(32)
            if item["fmt"] == "awg":
                row = next(r for r in profiles if r["ref"] == item["ref"])
                if row.get("version") in PRESET_VERSIONS:
                    digest, raw, _ = source(root, row, "awg", item["mode"], {})
                    require(digest == item["digest"])
                    item["variants"] = alternatives(root, row, raw)
    except ERRORS:
        # A temporarily unavailable file/feed must never abort registration of
        # a freshly issued key. Once ready, offer an explicit preview to sync.
        return
    grant["items"].extend(items)


def repair_quic(root: Path, groups: Catalog, inventory: Record) -> int:
    """Only legacy AWG 3.1 selectors could miss QUIC at launch. Leave 2.0 grants as issued."""
    rows = {r["ref"]: dict(r, service=registry.service(r)) for r in inventory["records"]
            if r.get("version") == "3.1" and allowed(r, inventory["issues"])}
    count = 0
    for group in groups.values():
        for item in group.get("share", {}).get("items", []):
            if not isinstance(item, dict) or item.get("fmt") != "awg" or not item.get("file"):
                continue
            ref = item.get("ref")
            if not isinstance(ref, str) or ref not in rows or ref not in group["refs"]:
                continue
            variants = item.get("variants")
            if not isinstance(variants, dict) or not variants or "testa" in variants:
                continue
            try:
                digest, raw, _ = source(root, rows[ref], "awg", item["mode"], {})
                if digest != item.get("digest"):
                    continue
                extra = alternatives(root, rows[ref], raw, only="testa")
            except ERRORS:
                continue
            if extra:
                variants.update(extra)
                count += 1
    return count


def proxy_rights(root: Path, key: str, group: Record) -> tuple[bool, bool, str]:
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


@dataclass(frozen=True)
class _PageScope:
    available: Catalog
    policies: Catalog
    devices: set[str]
    approved: list[str]
    prior: Prior
    standalone: bool
    vl_apps: dict[str, list[str]]
    incy_vless: list[str]


def _page_scope(root: Path, card: Record, group: Record, pages: Catalog, issues: list, standalone: bool,
                snapshot: Record, live: LiveModes | None, catalog: Catalog | None) -> _PageScope:
    import az_registry_page as card_page
    old, follow = group.get("share"), catalog is not None
    incy_vless: list[str] = []
    vl_apps: dict[str, list[str]] = {}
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
    return _PageScope(available, policies, devices, approved, prior, standalone, vl_apps, incy_vless)


def _page_options(root: Path, card: Record, group: Record, scope: _PageScope, live: LiveModes,
                  proxy: tuple[bool, bool, str, bool]) -> Record:
    """Report only the intersection of the previous grant and today's policy."""
    import az_registry_page as card_page
    key, old = card["id"], group.get("share")
    available, policies, devices, approved = scope.available, scope.policies, scope.devices, scope.approved
    prior, standalone, vl_apps, incy_vless = scope.prior, scope.standalone, scope.vl_apps, scope.incy_vless
    proxy_enabled, proxy_visible, proxy_revision, proxy_unavailable = proxy
    scopes_by_ref: dict[str, list[str]] = {}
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


def _select_items(scope: _PageScope, old: Record | None, arg: str, follow: bool, keep: bool,
                  confirm: str) -> tuple[list[str], str, list[Record], list[str], Catalog]:
    import az_registry_page as card_page
    available, policies, prior = scope.available, scope.policies, scope.prior
    standalone, incy_vless = scope.standalone, scope.incy_vless
    targets: list[str] = []
    raw_ids, sep, apps = arg.partition(":")
    apps = apps if sep else "both"
    ids = list(dict.fromkeys(raw_ids.split(",")))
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
    return ids, apps, selected, targets, policies


def _bind_items(root: Path, card: Record, pages: Catalog, catalog: Catalog, scope: _PageScope,
                ids: list[str], selected: list[Record]) -> list[Record]:
    import az_registry_page as card_page
    available, devices = scope.available, scope.devices
    selected = card_page.bound_items(catalog, selected, devices)
    # A combined address must currently resolve to exactly the previewed
    # scope. During access reconciliation only the single-mode feed may
    # already be usable. Never silently publish a page missing VLESS.
    scopes = {available[k]["ref"]: available[k]["mode"] for k in ids if available[k]["fmt"] == "vless"}
    for item in selected:
        if item["fmt"] == "vless" and item["ref"] in scopes:
            row = next(r for r in card["profiles"] if r["ref"] == item["ref"])
            _, page, _ = source(root, row, "vless", item["mode"], pages)
            disabled = registry.disabled_modes(card, row)
            require(vless_mode(narrow_vless(page, item["mode"], disabled), item["mode"], disabled) == scopes[item["ref"]],
                    "VLESS ещё применяет режимы доступа. Откройте страницу через несколько секунд.")
    return selected


def _publish_items(root: Path, card: Record, pages: Catalog, selected: list[Record], prior: Prior,
                   targets: list[str], keep: bool) -> None:
    for item in selected:
        if targets:
            # incy_targets matched every row by identity, digest and scope.
            # Keep all original URLs irrespective of order or display label.
            original = prior[item["ref"], item["fmt"], item["mode"]]
            item.update({k:original[k] for k in ("file", "variants") if k in original})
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
            if item["fmt"] == "awg" and row.get("version") in PRESET_VERSIONS:
                digest, raw, _ = source(root, row, item["fmt"], item["mode"], pages)
                require(digest == item["digest"])
                item["variants"] = alternatives(root, row, raw)


def issue(root: Path, groups: Catalog, card: Record, op: str, arg: str, confirm: str, issues: list) -> Record:
    key = card["id"]
    group = groups.get(key, {})
    old = group.get("share")
    keep = op == "share-keep"
    follow = op in ("share", "share-keep") and arg == "card"
    catalog: Catalog | None = {} if follow else None
    targets: list[str] = []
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
        if not old:
            raise ValueError("Общая ссылка уже отключена")
        selected = old["items"]
        base = ""
    else:
        config = preferences(root)
        if config.get("enabled") is False and op != "link":
            if op == "options" and old:
                return dict(options={}, shared=True, current=[v["label"] for v in old["items"]])
            raise ValueError("Выдача новых страниц отключена")
        standalone = bool(old.get("standalone")) if op == "link" and old else bool(config.get("base"))
        snapshot: Record = {}
        try:
            base, _, pages = settings(root, standalone, snapshot=snapshot)
        except ERRORS:
            if op == "options" and old:
                return dict(options={}, shared=True, current=[v["label"] for v in old["items"]])
            raise
        if op == "link":
            if not old:
                raise ValueError("Сначала создайте страницу")
            return dict(url=base + "/" + old["token"], name=card["name"])
        live: LiveModes | None = {} if op == "options" else None
        scope = _page_scope(root, card, group, pages, issues, standalone, snapshot, live, catalog)
        if live is not None:
            return _page_options(root, card, group, scope, live,
                                 (proxy_enabled, proxy_visible, proxy_revision, proxy_unavailable))
        ids, apps, selected, targets, policies = _select_items(scope, old, arg, follow, keep, confirm)
    can_keep = bool(old and op != "unshare" and bool(old.get("standalone")) == standalone)
    if keep and (not can_keep or not old):
        raise ValueError("Нет действующей страницы по этому адресу. Создайте новую ссылку.")
    # Bind reuse to this exact previous grant. A rotation or a different selection
    # invalidates the approval, even when both operations target the same card.
    details = {} if op == "unshare" else preview(ids, selected, standalone, policies, scope.vl_apps, scope.incy_vless)
    if targets:
        details["enable_incy"] = [v["label"] for v in selected if v["ref"] in targets]
    visible_labels = [v["label"] for v in selected]
    if catalog is not None:
        details["follows_card"] = True
        if proxy_enabled:
            details["summary"].append(PROXY_LABEL)
        if can_keep and proxy_visible and not proxy_enabled:
            details["legacy_proxy"] = True
        selected = _bind_items(root, card, pages, catalog, scope, ids, selected)
    keep_token = (registry.fingerprint("share-keep", key, card["revision"], base, old["token"], selected,
                                       details, proxy_revision, proxy_visible)[:24]
                  if can_keep and old else None)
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
    _publish_items(root, card, pages, selected, scope.prior, targets, keep)
    group["share"] = dict(token=old["token"] if keep and old else secrets.token_hex(32),
                          items=selected, standalone=standalone)
    if follow or (targets and old and old.get("follows_card")):
        group["share"]["follows_card"] = True
    return dict(saved=True, id=key, name=card["name"], url=base + "/" + group["share"]["token"])


def account_summary(root: Path, group: Record, inventory: Record | None = None) -> Record:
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


def landing(root: Path, key: str, group: Record, inventory: Record) -> Record:
    """Use the same grant and inventory for the client and the administrator's preview."""
    share = group.get("share")
    if share:
        try:
            resolved = resolve(root, share["token"], bool(share.get("standalone")),
                               groups={key: group}, inventory=inventory)
            if resolved and resolved[0] == "":
                return json.loads(resolved[1])
        except ERRORS:
            return {}
    return {}


def resolve(root: Path, token: str, standalone: bool = False, *, groups: Catalog | None = None,
            inventory: Record | None = None) -> tuple[str, bytes] | None:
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
        snapshot: Record = {}
        _, title, pages = settings(root, standalone, snapshot=snapshot if landing else None)
        if subscription and snapshot.get("feed") and (via := az_entrypoints.relay(root)):
            snapshot["feed"] = dict(snapshot["feed"], _nginx_stream=via)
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
                if fmt in WG_FORMATS:
                    content = az_entrypoints.wireguard(root, content)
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
                    if fmt == "ovpn":
                        content = with_reserve(content, group, row["ref"], root=root)
                    return filename, content
                if fmt == "vless":
                    content = narrow_vless(content, mode, disabled)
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
                    if fmt == "awg" and row.get("version") in PRESET_VERSIONS:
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
                # The remote /my agent can inspect a landing page without the
                # VLESS renderer. Only the subscription response needs dial addresses.
                if incy.add(snapshot, row, bundle, mode, content, allow_awg=allow_incy,
                            card=group if subscription else None):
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
                page: Record = dict(title=title, client=proxy["name"], bundles=[], mtproxy=dict(proxy, only=True),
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
