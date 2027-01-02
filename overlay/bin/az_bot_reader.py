"""Read-only registry endpoint for a socket-activated process."""
import json
import os
from pathlib import Path
from typing import Any, Callable
import pwd
import re
import signal
import socket
import struct
import stat
import sys

# Keep dependencies independent of Telegram, its credentials and writable directories.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import az_clients
import az_bot_presence
import az_mtproxyl
import az_paths

# Validated JSON objects have operation-specific fields. Keep transport,
# identity, ACL revisions and callback signatures typed independently.
Payload = dict[str, Any]


MAX_REQUEST = 256
MAX_REPLY = 1024 * 1024
CODE = Path("opt/antizapret-awg")


def unique_fields(pairs: list[tuple[str, Any]]) -> Payload:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def grant(root: Path, actor: int) -> list[int]:
    # Telegram identifies the actor to the frontend. Independently require active
    # membership in the root-managed ACL and invalidate plans across ACL rewrites.
    path = az_paths.data(root / CODE) / "bot.env"
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_size > 65536):
            raise PermissionError
        text = stream.read(65537)
    ids = re.findall(r"""(?m)^AWG_BOT_ADMINS=(['"]?)([0-9, ]+)\1$""", text)
    if (len(ids) != 1 or text.count("AWG_BOT_ADMINS=") != 1
            or str(actor) not in [s.strip() for s in ids[0][1].split(",")]):
        raise PermissionError
    # Reject an ACL atomically replaced while we were reading its old inode.
    def revision(st: os.stat_result) -> list[int]:
        return [st.st_dev, st.st_ino, st.st_ctime_ns, st.st_mtime_ns, st.st_size]
    if revision(path.lstat()) != revision(info):
        raise PermissionError
    return revision(info)


def decode(raw: bytes) -> tuple[int, str, str]:
    if not 0 < len(raw) <= MAX_REQUEST:
        raise ValueError
    req = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(req, dict):
        raise ValueError
    actor = req.pop("actor", None)
    if type(actor) is not int or not 0 < actor < 2**52:
        raise ValueError
    for op in ("list", "features", "vless", "overview", "traffic", "versions"):
        if req == {"op": op}:
            return actor, op, ""
    if (isinstance(req, dict) and req.keys() == {"op", "key"} and req["op"] in ("show", "profile")
            and isinstance(req["key"], str) and re.fullmatch("[0-9a-f]{20}", req["key"])):
        return actor, req["op"], req["key"]
    raise ValueError


def fields(obj: Payload, names: str) -> Payload:
    # A new field added to the CLI must not silently become part of this protocol.
    return {name: obj[name] for name in names.split() if name in obj and
            (obj[name] is None or type(obj[name]) in (str, bool, int))}


def card_view(card: Payload) -> Payload:
    out = fields(card, "id name description missing shared follows_card router_capable router_files router_disabled "
                       "mode_access delete_at deleting delete_pending temporary speed_warning quota_checked")
    out["public"] = bool(card.get("public"))
    out["names"] = list(card["names"])
    if card.get("missing_labels"):
        out["missing_labels"] = [s for s in card["missing_labels"] if isinstance(s, str)]
    if card.get("access_warning"):
        out["access_warning"] = "Проверьте применение доступа в диагностике."
    if card.get("speed_unavailable"):
        import az_queues as queues
        reason = card["speed_unavailable"]
        public = (queues.CERTIFICATE_ERROR, queues.OPENVPN_SETUP, queues.VLESS_SETUP, queues.MISSING_PROFILES)
        out["speed_unavailable"] = (reason if reason in public else
                                    "Ограничитель скорости недоступен. Проверьте диагностику.")
    out["device_limit"] = int(card.get("device_limit") or 0)
    out["devices"] = {key: dict(fields(dev, "label"), profile_count=len(dev["refs"]),
                                pending=bool(dev.get("pending")))
                      for key, dev in card.get("devices", {}).items()}
    rule = card.get("access", {})
    out["access"] = fields(rule, "until paused")
    out["access"]["disabled_modes"] = [m for m in ("az", "vpn") if m in rule.get("disabled_modes", ())]
    if "connections" in card:
        matrix = card["connections"]
        out["connections"] = dict(revision=matrix["revision"],
                                  rows=[fields(row, "id label az vpn") for row in matrix["rows"]])
    out["budget"] = fields(card.get("budget", {}), "limit used exhausted slowed throttle period base_limit next_reset")
    for field in ("speed", "normal_speed"):
        if card.get(field):
            out[field] = fields(card[field], "up down")
    profiles, traffic = [], {}
    for row in card["profiles"]:
        view = fields(row, "name label service version device expires certificate_record limit_bytes exhausted wg_delivery")
        if row.get("app_scope") in ("az", "vpn", "off"):
            view["app_scope"] = row["app_scope"]
        if "disabled_modes" in row:
            view["disabled_modes"] = [m for m in ("az", "vpn") if m in row["disabled_modes"]]
        if row.get("source") in ("wg/antizapret", "wg/vpn"):
            view["router_mode"] = "vpn" if row["source"] == "wg/vpn" else "az"
        if row.get("hwid") in ("bound", "waiting"):
            view["hwid"] = row["hwid"]
        ref = row["ref"][:20]
        if ref in traffic:
            raise ValueError
        view["ref"] = ref
        profiles.append(view)
        info = card.get("traffic", {}).get(row["ref"], {})
        traffic[ref] = fields(info, "total up down today_up today_down online")
        traffic[ref]["recent"] = [fields(addr, "ip location seen") for addr in info.get("recent", [])[:5]]
    out.update(profiles=profiles, traffic=traffic)
    return out


def config(path: Path) -> Payload:
    try:
        data = json.loads(path.read_bytes())
        return data if isinstance(data, dict) else {}
    except (ValueError, OSError):
        return {}


def features(root: Path) -> Payload:
    """Report capabilities and public AWG hosts only, never raw configs or URLs."""
    etc = root / "etc"
    base = root / CODE
    state_dir = az_paths.data(base)
    page = config(etc / "az-hub/page.json")
    style = config(etc / "az-hub/appearance.json")
    folder = etc / "amnezia/amneziawg"
    def settings(path: Path) -> dict[str, str]:
        try:
            return {k:v.strip().strip("'\"") for k, _, v in
                    (line.partition("=") for line in path.read_text().splitlines())}
        except OSError:
            return {}
    layer = settings(folder / "services.env")
    endpoints = {}
    if layer:
        default = settings(root / "root/antizapret/setup").get("WIREGUARD_HOST")
        candidates = {"default": default or socket.gethostname(),
                      **{slot: layer.get("AWG_ENDPOINT" + slot) for slot in ("2", "3", "31")}}
        endpoints = {k: v for k, v in candidates.items() if v and re.fullmatch(r"[a-zA-Z0-9._:\[\]-]{1,253}", v)}
    third = settings(folder / "obfuscation3.env")
    delegated = state_dir / ".bot-superadmins.json"
    roles = {}
    if delegated.is_file() and not delegated.is_symlink() and not delegated.stat().st_mode & 0o077:
        roles = config(delegated)
    managers = roles.get("ids")
    owner = roles.get("owner")
    ovpn = etc / "openvpn/server"
    state = config(etc/"antizapret-vless/state.json")
    inputs = {k:bool(state.get(k)) for k in ("port", "xhttp_port", "tls_port")}
    inputs["base"] = bool(state.get("base"))
    inputs["app_subscriptions"] = inputs["base"]
    if state.get("primary") in ("tcp", "tls", "xhttp"):
        inputs["primary"] = state["primary"]
    resumable = [int(m[1]) for path in (root/"var/backups/az-hub").glob(".resume-*.tar.gz")
                 if (m := re.fullmatch(r"\.resume-([0-9]{1,16})\.tar\.gz", path.name))
                 and not path.is_symlink() and path.is_file()]
    pending = (state_dir/".isolated-update-results.json").is_file() or az_paths.late_receipt(base, state_dir)
    return dict(inputs=inputs, endpoints=endpoints, update_pending=pending,
                controller=(root / "var/lib/az-hub/controller-only").is_file(),
                selftest=(base/"awg-selftest.py").is_file(), resumable=resumable, bundle=(base/"components.pyz").is_file(), geo=(base/"az_geo.py").is_file(),
                page=bool(page.get("enabled") and page.get("base")),
                page_configured=(etc/"az-hub/page.json").is_file(),
                existing_https=bool(page.get("base") or (etc/"az-subscription/base").is_file()),
                home=bool(style.get("site") or style.get("public")),
                mtproxyl=az_mtproxyl.present(root),
                mtproxyl_managed=(root/az_mtproxyl.MARKER).is_file(),
                standalone=(base/".vless-tools").is_file() and not (base/".layer-branch").exists() and not layer,
                awg2=bool(layer and layer.get("LAYER2", "1")=="1"),
                third_version=("3.1" if third.get("AWG_RandomTrailers")=="on" else "3.0")
                              if layer.get("LAYER3")=="1" else "",
                parallel31=layer.get("LAYER31")=="1",
                wireguard=any((etc / "wireguard"/f"{m}.conf").is_file() for m in ("antizapret","vpn")),
                openvpn=any(any(ovpn.glob(m+"-*.conf")) for m in ("antizapret","vpn")),
                vless=os.access(root/"usr/local/bin/az-vless", os.X_OK), hub=True,
                role_owner=owner if type(owner) is int else None,
                delegates=[x for x in managers if type(x) is int] if isinstance(managers, list) else [])


def vless_profiles(root: Path) -> Payload:
    from az_bot_presence import online_module
    # Pure builders from the installed release. Do not run manage.py or expose state.
    profiles = online_module(root/"opt/antizapret-vless/current/profiles.py")
    state = config(root/"etc/antizapret-vless/state.json")
    native_apps = (root/"opt/antizapret-vless/current/amnezia.py").is_file()
    def modes(user: Payload) -> list[str]:
        disabled = user.get("hub_access", {}).get("disabled_modes", [])
        return [mode for mode in ("az", "vpn") if mode not in disabled]

    return {name: dict(profiles.status(user), transport=profiles.transports(user),
                       custom=list(user.get("transport", {})), pages=bool(state.get("base")),
                       page_policy=profiles.page_policy(user), hwid=bool(user.get("device_binding")), native_apps=native_apps,
                       file_transports=list(profiles.inputs(state)), enabled_modes=modes(user),
                       primary=profiles.primary(state), tcp=bool(state["port"]),
                       **({"page_amnezia": profiles.page_amnezia(user)}
                          if native_apps and hasattr(profiles, "page_amnezia") else {}))
            for name, user in state["users"].items()}


def versions(root: Path) -> dict[str, str]:
    import subprocess
    base = root / CODE
    # No release checks or GitHub lookups in the privileged reader.
    from datetime import datetime, timezone
    marker = base / (".layer-rev" if (root/"etc/amnezia/amneziawg/services.env").is_file() else ".hub-rev")
    if not marker.is_file():
        marker = base / ".layer-rev"
    version = "не определена"
    if marker.is_file():
        rev = marker.read_text().strip()
        if re.fullmatch("[0-9a-f]{7,40}", rev):
            import az_console_info
            version = az_console_info.version(root)
        else:
            version = datetime.fromtimestamp(marker.stat().st_mtime, timezone.utc).strftime("%Y%m%d%H%M UTC")
    rows = ["AZ-Hub · " + version]
    binary = root/"opt/antizapret-vless/current/xray"
    if root == Path("/") and binary.is_file():
        try:
            result = subprocess.run([binary, "version"], capture_output=True, timeout=1, text=True)
            match = re.match(r"Xray ([\w.-]+)", result.stdout)
            if match:
                rows.append("Xray · " + match[1])
        except (OSError, subprocess.SubprocessError):
            pass
    return dict(text="\n".join(rows))


def report(root: Path, key: str, *, traffic: bool = False) -> dict[str, str]:
    if root != Path("/"):
        raise ValueError
    import awg_stats
    sys.path.insert(0, str(root / CODE / "bot"))
    import message_format
    if traffic:
        return dict(text=awg_stats.traffic_info(message_format, readonly=True))
    if not key:
        return dict(text=awg_stats.server_info(view=message_format, readonly=True))
    row, = [r for r in az_clients.inspect(root)["records"] if r["ref"].startswith(key)]
    origin = row["source"].split("/")[0]
    return dict(text=awg_stats.client(row["name"], "vanilla" if origin=="wg" else origin,
                                     view=message_format, readonly=True))


def read_view(root: Path, raw: bytes) -> Payload:
    actor, op, key = decode(raw)
    epoch = grant(root, actor)
    result = view(root, op, key)
    if op == "features" and result.get("controller"):
        import az_nodes
        try:
            az_nodes.scope(root, az_nodes.load(root), actor)
            result["server_access"] = True
        except (ValueError, OSError):
            result["server_access"] = False
    # Live probes can outlast the grant that started the request.
    if grant(root, actor) != epoch:
        raise PermissionError
    return result


def view(root: Path, op: str, key: str) -> Payload:
    if op == "versions":
        return versions(root)
    if op == "features":
        return features(root)
    if op == "vless":
        return vless_profiles(root)
    if op in ("overview", "traffic", "profile"):
        return report(root, key, traffic=op == "traffic")
    if op == "list":
        inventory = az_clients.request(root, "list", list_presence=True)
        # These fields support search by description and same-name suggestions.
        # Legacy protocol buttons carry a technical name, never a command or path.
        def summary(row: Payload) -> Payload:
            profiles = [dict(service=p["service"], name=p["name"], ref=p["ref"][:20])
                        for p in row["profiles"] if p.get("certificate_record", "V") == "V"]
            return dict(fields(row, "id name description missing revision temporary delete_at online follows_card"),
                        access=fields(row.get("access", {}), "until paused"),
                        budget=fields(row.get("budget", {}), "exhausted slowed"),
                        devices={did: fields(dev, "label") for did, dev in row.get("devices", {}).items()},
                        names=list(row["names"]), profiles=profiles)
        return dict(clients=[summary(row) for row in inventory["clients"]], issues=bool(inventory["issues"]))
    card = az_clients.request(root, "show", key)
    return az_bot_presence.attach(root, card, card_view(card))


def serve(conn: socket.socket, uid: int, root: Path = Path("/")) -> None:
    serve_request(conn, uid, root, read_view, MAX_REQUEST)


def serve_request(
    conn: socket.socket, uid: int, root: Path, handler: Callable[[Path, bytes], Payload],
    max_request: int, *, root_only: bool = False,
) -> None:
    """One bounded JSON request per accepted Unix stream. No caller-supplied UID or paths."""
    if conn.family != socket.AF_UNIX or (uid != 0 if root_only else uid <= 0):
        return
    _, peer, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if peer != uid:
        return
    conn.settimeout(3)
    try:
        raw = bytearray()
        while len(raw) <= max_request:
            chunk = conn.recv(max_request + 1 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        if len(raw) > max_request:
            raise ValueError
        reply = json.dumps(handler(root, bytes(raw)), ensure_ascii=False, separators=(",", ":")).encode()
        if len(reply) > MAX_REPLY:
            raise ValueError
    except Exception:
        # CLI errors may contain private paths, operator notes or identifiers.
        reply = b'{"error":"unavailable"}'
    try:
        conn.sendall(reply)
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        return


if __name__ == "__main__":
    # A trusted supervisor passes a connected socket, never a path from the request.
    signal.alarm(15)
    with socket.socket(fileno=0) as accepted:
        serve(accepted, pwd.getpwnam("az-hub-bot").pw_uid)
