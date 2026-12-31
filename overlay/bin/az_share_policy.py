"""Intersect permissions on existing links with current profile and application rights."""
from collections.abc import Collection
import re
from typing import Any
from urllib.parse import urlsplit

import az_clients as registry
import az_guide
import az_router
from az_share_files import AWG_FORMATS, KEENETIC, MODES, WG_FORMATS

Record = dict[str, Any]


def vless_mode(page: Record, issued: str, disabled: Collection[str]) -> str | None:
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


def narrow_vless(page: Record, issued: str, disabled: Collection[str]) -> Record:
    """During ACL projection, retain only existing single-mode grants of this exact page."""
    if (issued != "both" or page.get("_scope") != "both" or len(disabled) != 1
            or vless_mode(page, issued, ()) != "both"):
        return page
    # Never borrow a sibling URL, synthesize a token, or return a dual-mode
    # subscription with just the title changed. Revalidate the subset at use.
    allowed = set(("az", "vpn")).difference(disabled)
    choices = [r for r in page.get("choices", []) if r[2] in allowed]
    combined = [r for r in page.get("combined", []) if r[2] in allowed]
    groups = {"-".join(r[:3]) for r in choices}
    tokens = {urlsplit(file[2]).path.rsplit("/", 1)[-1]
              for r in combined if len(r) > 4 for file in r[4]}
    result = dict(page, choices=choices, combined=combined,
                  files={k:v for k,v in page.get("files", {}).items() if k in groups})
    if "amneziaKeys" in result:
        result["amneziaKeys"] = [r for r in result["amneziaKeys"] if r[1] in allowed]
    if "amneziaFiles" in result:
        result["amneziaFiles"] = {k:v for k,v in result["amneziaFiles"].items() if k in tokens}
    return result


def policy_apps(policy: Record) -> set[str]:
    """A legacy INCY grant existed only when the AWG file itself was allowed."""
    apps = set(policy["apps"])
    if policy.get("incy", "awg" in apps and policy["conf"]) is True:
        apps.add("incy")
    return apps


def delivery_apps(item: Record, standalone: bool, rule: Record | None) -> set[str]:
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


def downloads(item: Record, standalone: bool, rule: Record | None = None) -> dict[str, tuple[str, bool]]:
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


def published_selection(grant: Record, live: dict[tuple[str, ...], str], policies: dict[str, Record],
                        available: dict[str, Record]) -> tuple[list[str], list[str], set[str]]:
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


def retain_policy(item: Record, prior: dict[tuple[str, str, str], Record], policies: dict[str, Record]) -> Record:
    """Keep the original ceiling for this profile, independently of other AWG profiles."""
    if item["fmt"] not in WG_FORMATS:
        return item
    old = prior.get((item["ref"], item["fmt"], item["mode"]))
    if old is not None:
        return dict(item, **{k:old[k] for k in ("awg_apps", "issued_policy") if k in old})
    if item["ref"] in policies:
        return dict(item, issued_policy=policies[item["ref"]])
    return item


def preview(ids: list[str], items: list[Record], standalone: bool, policies: dict[str, Record],
            vl_apps: dict[str, list[str]], incy_vless: Collection[str]) -> Record:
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
        reason = ("Для AWG выберите «Применить настройки клиента» на странице подключения." if can_export else
                  "Включите INCY в приложениях профиля AWG.")
        hint = "INCY · " + ("только VLESS. " if vless else "") + reason
    elif vless:
        hint = "INCY · подписка VLESS"
    return dict(summary=lines, incy_hint=hint)


def incy_targets(old: Record | None, ids: list[str], available: dict[str, Record],
                 policies: dict[str, Record], standalone: bool, incy_vless: Collection[str]) -> list[str]:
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


def landing_summary(page: Record) -> list[str]:
    """Project the resolved page into display labels. No URLs, keys, IDs or free text."""
    if not page:
        return ["Сейчас страница недоступна."]
    protocols = {"wg": "WireGuard", "awg": "AmneziaWG", "awg15": "AmneziaWG 1.5",
                 "awg2": "AmneziaWG 2.0", "awg31": "AmneziaWG 3.1", "ovpn": "OpenVPN", "vless": "VLESS"}
    apps = {**az_guide.JSON_APPS, "incy": "INCY", "unified": "INCY", "amnezia": "AmneziaVPN",
            "awg": "AmneziaWG", "wg": "WireGuard", "ovpn": "OpenVPN Connect"}
    groups: dict[tuple[str, str], list[str]] = {}
    files: list[str] = []
    routers = False
    for offer in page.get("guide", []):
        proto, mode, app = offer["proto"], offer["mode"], offer["app"]
        if proto in protocols and mode in MODES and app in apps:
            group = groups.setdefault((proto, mode), [])
            if apps[app] not in group:
                group.append(apps[app])
    for item in page["bundles"]:
        fmt = item.get("format")
        if fmt in WG_FORMATS and item.get("file"):
            files.append(".conf")
        if fmt == "ovpn" and item.get("file"):
            files.append(".ovpn")
        if not fmt and item.get("files") and not item.get("hwid"):
            files.append(".json")
        routers |= bool(fmt == KEENETIC or item.get("routers") or item.get(KEENETIC) or item.get("routerWG"))
    lines = [protocols[p] + " · " + MODES[m] + " · " + ", ".join(names)
             for (p, m), names in groups.items()]
    if groups and not any(mode == "vpn" for _, mode in groups):
        lines.append("Полный VPN · нет")
    lines.append("Скачивание файлов · " + (", ".join(dict.fromkeys(files)) or "нет"))
    lines.append("Файлы для роутера · " + ("доступны" if routers else "нет"))
    lines.append("Прокси Telegram · " + ("доступен" if page.get("mtproxy") else "нет"))
    return lines
