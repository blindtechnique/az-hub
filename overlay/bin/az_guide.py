"""Project already authorized delivery options. Never mint or store capabilities here."""
from typing import Any
from urllib.parse import urlsplit

Offer = dict[str, Any]
JSON_APPS = {"happ": "Happ", "v2rayng": "v2rayNG", "singbox": "sing-box"}
NATIVE = {"am": "awg", "awg": "awg", "wg": "wg", "ovpn": "ovpn"}
MODES = ("az", "vpn")
TRANSPORTS = ("all", "tls", "xhttp", "tcp")
# A unified subscription includes AWG. Desktop builds differ in their AWG
# support, so leave that manual import available but don't recommend it.
PLATFORMS = {"v2rayng": ["Android"], "unified": ["Android", "iOS"]}


def permits_conf(apps: set[str]) -> bool:
    """INCY and AmneziaVPN can import without granting a raw configuration."""
    return bool(apps.intersection({"wg", "awg"}))


def offer(fmt: str, mode: str, app: str, *, version: str = "", kind: str = "",
          **target: Any) -> Offer:
    """Rank methods of import, never modes of access. Lower is preferred."""
    protocol = {"am": "awg15", "awg": {"2.0": "awg2", "3.1": "awg31"}.get(version, "awg")}.get(fmt, fmt)
    # Prefer the subscription or app key to a manual file on the same protocol.
    extra = (10 if "file" in target else 0) + (
        {"happ": 0, "amnezia": 1, "incy": 2, "v2rayng": 3, "singbox": 4,
         "unified": 0, "awg": 2}.get(app, 0))
    rank = {"awg31": 20, "vless": 40, "awg2": 60, "wg": 80, "awg": 100,
            "awg15": 100, "ovpn": 120}.get(protocol, 140)
    if app in PLATFORMS:
        target["platforms"] = PLATFORMS[app]
    return dict(proto=protocol, mode=mode, app=app, kind=kind, wifi=rank + extra,
                mobile=(0 if protocol == "vless" else rank) + extra, **target)


def vless(bundle: Offer, slot: int) -> list[Offer]:
    """Use only the representations present in this particular feed snapshot."""
    usage = bundle.get("usage") or {}
    if usage.get("limit") and usage.get("up", 0) + usage.get("down", 0) >= usage["limit"]:
        return []
    methods: dict[tuple[str, str], str] = {}

    def add(app: str, kind: str, scope: str) -> None:
        if app not in (*JSON_APPS, "incy", "amnezia") or kind not in TRANSPORTS:
            return
        if bundle.get("hwid") and app != "happ":
            return
        if scope in (*MODES, "both"):
            key = app, scope
            if key not in methods or TRANSPORTS.index(kind) < TRANSPORTS.index(methods[key]):
                methods[key] = kind

    for app, kind, scope, link, *rest in (*bundle.get("combined", []), *bundle.get("choices", [])):
        if not link:
            continue
        add(app, kind, scope)
        if app == "happ" and kind == "all" and link.startswith("https://"):
            add("incy", kind, scope)
            for transport, mode, token in rest[0] if rest else ():
                ident = urlsplit(token).path.rsplit("/", 1)[-1]
                if scope in (mode, "both") and bundle.get("amneziaFiles", {}).get(ident):
                    add("amnezia", transport, mode)
    for kind, mode, token in bundle.get("amneziaKeys", []):
        if token:
            add("amnezia", kind, mode)
    result = []
    for (app, scope), kind in methods.items():
        for mode in MODES if scope == "both" else (scope,):
            if scope == "both" and (app, mode) in methods:
                continue  # An exact mode is preferable to importing both profiles.
            result.append(offer("vless", mode, app, kind=kind, slot=slot, scope=scope))
    return result


def page(bundles: list[Offer], admitted: list[tuple[int, str]]) -> list[Offer]:
    """Slot refers to the original bundle order, before platform or router filtering."""
    result = []
    for slot, bundle in enumerate(bundles):
        fmt = bundle.get("format")
        if not fmt:
            result.extend(vless(bundle, slot))
        elif fmt in NATIVE and not bundle.get("incyOnly") and bundle.get("mode") in MODES:
            for app, allowed in ((NATIVE[fmt], bundle.get("file")), ("amnezia", bundle.get("amnezia", {}).get(""))):
                if allowed:
                    result.append(offer(fmt, bundle["mode"], app, version=bundle.get("version", ""), slot=slot))
    modes = {m for _, scope in admitted for m in MODES if scope in (m, "both")}
    for slot, scope in admitted:
        bundle = bundles[slot]
        for mode in MODES:
            if scope in (mode, "both"):
                result.append(offer(bundle.get("format", "vless"), mode, "unified", slot=slot,
                                    version=bundle.get("version", ""), scope="both" if len(modes) > 1 else mode))
    return result
