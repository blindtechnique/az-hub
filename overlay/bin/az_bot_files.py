"""Per-binding file permissions. No keys, URLs or document bodies in the grant database."""
import base64
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import sys
import time
from typing import Any

import az_clients as hub
import az_guide
import az_share as share
from az_bot_reader import Payload

APPS = az_guide.JSON_APPS
KINDS = {"tcp": "TCP", "xhttp": "XHTTP", "tls": "XHTTP TLS"}
MAX_FILE = 700 * 1024  # base64 payload and header must fit a 1 MiB IPC response
PRESET_NAMES = {"default": "Стандартный", "testa": "Имитация QUIC", "testb": "Имитация DNS",
                "testc": "Случайный пакет"}


def require(ok: object) -> None:
    if not ok:
        raise PermissionError


def renderer() -> tuple[Any, Any]:
    # Only the installed VLESS service provides these pure renderers. Never import
    # a path from a request, a backup or a client profile. One worker per socket.
    base = Path("/opt/antizapret-vless")
    current = (base / "current").resolve(strict=True)
    require(current.parent == base)
    for path in (base, current):
        require(path.stat().st_uid == 0 and not (path.stat().st_mode & 0o022))
    for name in ("feed.py", "profiles.py", "singbox.py"):
        path = current / name
        require(not path.is_symlink() and path.is_file() and path.stat().st_uid == 0
                and not (path.stat().st_mode & 0o022))
    if sys.path[0] != str(current):
        sys.path.insert(0, str(current))
    import feed
    import profiles
    require(Path(feed.__file__) == current / "feed.py" and Path(profiles.__file__) == current / "profiles.py")
    return feed, profiles


def vless_data(root: Path) -> tuple[Payload, Payload]:
    directory = Path("etc/antizapret-vless")
    require(not (root / directory / "pending.json").exists())
    state = json.loads(share.read(root, directory / "state.json", 32 * share.LIMIT))
    data = json.loads(share.read(root, directory / "feed.json", 128 * share.LIMIT))
    return state["users"], data


def json_choices(data: Payload, page: Payload, user: Payload, mode: str, profiles: Any) -> dict[str, Payload]:
    apps, allowed = profiles.effective_page_policy(user)
    if not allowed or not profiles.active(user) or mode not in profiles.enabled_modes(user):
        return {}
    # Use only the download grants on this exact, single-mode client page.
    # An administrator's unrestricted export is deliberately never called.
    available: dict[str, Payload] = {}
    candidates = [(app, kind, token) for app, _, scope, _, files in page.get("combined", []) if scope == mode
                  for kind, requested, token in files if requested == mode]
    candidates += [(app, kind, page.get("files", {}).get(f"{app}-{kind}-{scope}", {}).get(mode))
                   for app, kind, scope, _ in page.get("choices", []) if scope == mode]
    for app, kind, token in candidates:
        if not token or app not in apps or app not in APPS or kind not in KINDS:
            continue
        grant = data.get("downloads", {}).get("/" + token)
        if not grant or grant["mode"] != mode or data["pages"].get(grant["page"]) is not page:
            continue
        item = data["groups"].get(grant["group"]) if "group" in grant else data.get(grant["source"])
        if not item or (item["expires"] and item["expires"] <= time.time()):
            continue
        ident = f"{app}-{kind}"
        available.setdefault(ident, dict(label=APPS[app] + " · " + KINDS[kind],
                                          grant=grant, token=token, app=app, kind=kind))
    return available


def render_json(module: Any, data: Payload, user: Payload, variant: Payload) -> bytes:
    grant = variant["grant"]
    mode = grant["mode"]
    grouped = "group" in grant
    item = data["groups"][grant["group"]] if grouped else data[grant["source"]]
    require(not item["expires"] or item["expires"] > time.time())
    if grouped:
        require(grant["kind"] == variant["kind"] and item["target"] == variant["app"])
        spec, = (s for s in item["profiles"] if s["kind"] == grant["kind"] and s["mode"] == mode)
        require(spec["uid"] == user[mode])
        profile = module.app_profile(data, item, spec)
    elif item.get("target") == "vpn":
        full = item["download_full"]
        require(mode == "vpn" and full["uid"] == user["vpn"])
        profile = module.transport(module.with_id(data["ng_vpn"], full["uid"], full), full["transport"])
    else:
        require(user[mode] in (item.get("uid"), item.get("vpn"), item.get("full", {}).get("uid")))
        profile = module.render(data, item)
        if isinstance(profile, list):
            profile = profile[grant["index"]]
    require(isinstance(profile, dict))
    raw = json.dumps(profile, ensure_ascii=False, indent=2).encode()
    require(user[mode].encode() in raw and user["vpn" if mode == "az" else "az"].encode() not in raw)
    return raw


def awg_presets(group: Payload, choice: Payload, fid: str) -> Payload:
    """Reuse an exact issued file's parameters. Telegram receives no page or download token."""
    page = group.get("share") or {}
    if not page.get("follows_card"):
        return {}
    for item in page.get("items", ()):
        if all(item.get(k) == choice[k] for k in ("ref", "fmt", "mode", "digest")):
            return {hub.fingerprint(fid, name, data)[:20]: (name, data["params"])
                    for name, data in item.get("variants", {}).items() if name in PRESET_NAMES}
    return {}


def catalog(root: Path, group: Payload, card: Payload, issues: Any, handle: str,
            requested: str = "", *, guide: Payload | None = None,
            presets: Payload | None = None) -> tuple[Payload, Payload, Payload]:
    """Opaque option IDs are shared with the page picker, grants are independent."""
    options: Payload = {}
    defaults: Payload = {}
    files: Payload = {}
    if hub.closed(group) or card.get("deleting"):
        return options, defaults, files
    pages: Payload = {}
    users: Payload = {}
    data: Payload = {}
    if any(p["source"] == "vless" for p in card["profiles"]):
        try:
            users, data = vless_data(root)
            pages = data.get("pages", {})
        except share.ERRORS:
            pass  # Unavailable VLESS must not suppress a valid WireGuard file.
    rows = {r["ref"]: r for r in card["profiles"] if not r.get("device")}
    choices = share.choices(root, dict(card, profiles=list(rows.values())), pages, issues)
    for code, choice in choices.items():
        row = rows[choice["ref"]]
        fmt, mode = choice["fmt"], choice["mode"]
        if mode == "both":
            continue
        if mode == "az":
            defaults[code] = [row["name"], row["service"]]
        label = choice["label"]
        if fmt in share.WG_FORMATS:
            rule = group.get("wg_delivery", {}).get(row["ref"])
            if not az_guide.permits_conf(share.delivery_apps(choice, True, rule)):
                continue
        try:
            if fmt == "vless":
                module, profiles = renderer()
                _, page, _ = share.source(root, row, fmt, mode, pages)
                user = users[row["name"]]
                if hub.fingerprint("vless", [user["az"], user["vpn"]]) != row["ref"]:
                    continue
                variants = json_choices(data, page, user, mode, profiles)
            elif fmt in (*share.WG_FORMATS, "ovpn"):
                variants = {fmt: {}}
            else:
                continue
            for tag, variant in variants.items():
                fid = hub.fingerprint(handle, code, tag, variant.get("token"))[:20]
                ext = "json" if fmt == "vless" else "ovpn" if fmt == "ovpn" else "conf"
                caption = label + (" · " + variant["label"] if variant else "")
                options[code] = label + " (." + ext + ")"
                files[fid] = dict(option=code, label=caption)
                if guide is not None:
                    app = variant["app"] if variant else az_guide.NATIVE[fmt]
                    guide[fid] = az_guide.offer(fmt, mode, app, version=row.get("version", ""),
                                                kind=variant.get("kind", ""), file=fid)
                if variant:
                    files[fid]["app"] = APPS[variant["app"]]
                alternate = None
                if presets is not None and fmt == "awg" and row.get("version") in share.PRESET_VERSIONS:
                    available = awg_presets(group, choice, fid)
                    if available:
                        presets[fid] = {token: PRESET_NAMES[entry[0]] for token, entry in available.items()}
                        alternate = available.get(requested)
                if alternate:
                    fid = requested
                    files[fid] = dict(option=code, label=caption + " · " + PRESET_NAMES[alternate[0]])
                if requested == fid:
                    if fmt == "vless":
                        raw = render_json(module, data, user, variant)
                    else:
                        digest, raw, _ = share.source(root, row, fmt, mode, pages)
                        require(digest == choice["digest"])
                        if fmt == "ovpn":
                            raw = share.with_reserve(raw, group, row["ref"], root=root)
                        elif fmt in share.WG_FORMATS:
                            raw = share.az_entrypoints.wireguard(root, raw)
                        if alternate:
                            raw = share.variant(raw, *alternate)
                    require(0 < len(raw) <= MAX_FILE)
                    variant_name = tag if fmt != "awg" else row["service"]
                    if alternate:
                        variant_name += "-" + share.PRESET_FILES[alternate[0]]
                    filename = f"{mode}-{variant_name}-{row['name']}.{ext}"
                    files[fid].update(filename=filename, content=base64.b64encode(raw).decode("ascii"),
                                      digest=hashlib.sha256(raw).hexdigest())
        except (*share.ERRORS, ImportError):
            if requested in files:
                raise
    return options, defaults, files


def summary(options: Payload, files: Payload) -> list[str]:
    """Include the allowed JSON clients once, even when several transports are available."""
    apps: dict[str, set[str]] = {}
    for item in files.values():
        if "app" in item:
            apps.setdefault(item["option"], set()).add(item["app"])
    return ["Файл · " + label + (" · " + ", ".join(sorted(apps[key])) if key in apps else "")
            for key, label in options.items()]


def saved(db: sqlite3.Connection, handle: str) -> set[str]:
    return {r[0] for r in db.execute("SELECT file FROM client_files WHERE handle=?", (handle,))}


def edit(root: Path, db: sqlite3.Connection, row: sqlite3.Row, group: Payload, card: Payload,
         issues: Any, base: str, change: str) -> Payload:
    handle = row["handle"]
    options, defaults, files = catalog(root, group, card, issues, handle)
    old = saved(db, handle)
    revision = hub.fingerprint(base, sorted(old), options, files)[:20]
    if not change:
        selected = sorted({f["option"] for k, f in files.items() if k in old})
        return dict(options=options, defaults=defaults, selected=selected, stored=bool(old),
                    name=card["name"], uid=row["uid"], revision=revision)
    version, *items = change.split(":")
    require(version == revision and len(items) == len(set(items)) and set(items) <= options.keys())
    allowed = [k for k, f in files.items() if f["option"] in items]
    db.execute("DELETE FROM client_files WHERE handle=?", (handle,))
    db.executemany("INSERT INTO client_files VALUES (?,?)", [(handle, fid) for fid in allowed])
    db.execute("UPDATE bindings SET revision=? WHERE handle=?", (secrets.token_hex(12), handle))
    return dict(saved=True, count=len(allowed))


def personal(root: Path, db: sqlite3.Connection, binding: sqlite3.Row, group: Payload, card: Payload,
             issues: Any, epoch: str, file: str = "", *, follows_card: bool = False,
             guide: list[Payload] | None = None) -> Payload:
    handle = binding["handle"]
    stamp = [epoch, binding["uid"], handle, binding["revision"], card["revision"]]
    grants: set[str] = set()
    if follows_card:
        # A callback from a prior grant, binding or portal activation cannot
        # select a file from a freshly confirmed card.
        scope = hub.fingerprint("card-files", *stamp)
    else:
        grants = saved(db, handle)
        require(grants and (not file or file in grants))
        scope = handle
    methods: Payload = {}
    presets: Payload = {}
    _, _, files = catalog(root, group, card, issues, scope, file, guide=methods if guide is not None else None,
                          presets=presets if follows_card and guide is None else None)
    if file:
        data = files.get(file, {})
        require(data.get("content"))
        return dict(filename=data["filename"], content=data["content"], label=data["label"],
                    stamp=hub.fingerprint(*stamp, file, data["digest"]))
    choices = {k: v["label"] for k, v in files.items() if follows_card or k in grants}
    if guide is not None:
        guide.extend(methods[k] for k in choices)
    return dict(name=card["name"], files=choices, presets=presets, stamp=hub.fingerprint(*stamp, choices, presets))
