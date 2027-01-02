"""Private socket for exports, connection pages and individual VLESS settings."""
import base64
import io
import json
from pathlib import Path
from typing import Any
import pwd
import re
import socket
import subprocess
import sys

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import az_clients as hub
import az_share
import az_router
from az_bot_components import manager
from az_bot_limits import Authorize, Outcome, confirmed, grant
from az_bot_reader import CODE, Payload, fields, serve_request, unique_fields


NO_VENDOR = "Нет совместимого файла. Проверьте протокол, UDP-профиль, DNS и маршруты сервера."
NO_ROUTER_WG = "Нет совместимого файла для Keenetic / Netcraze. Проверьте версию AWG, DNS и маршруты. Обычная выдача доступна отдельно."
NO_KEENETIC = "Проверьте штатный UDP-файл AntiZapret для этого профиля OpenVPN. Обычная выдача доступна отдельно."
MAX_REQUEST = 7 * 1024 * 1024  # only for a base64-encoded icon, up to 5 MiB
NAME = r"[A-Za-z0-9_][A-Za-z0-9_-]{0,31}"
KEY = "[0-9a-f]{20}"
PAGE_ARGS = {
    "options": "(?:preview)?", "link": "", "unshare": "", "publish": "", "hide": "",
    "describe": r"[\s\S]{0,400}",
    "share": (KEY + "(?:," + KEY + "){0,31}(?::(?:both|(?:only-)?(?:awg|amnezia)|retain|incy))?"
              "|card"),
    "router-policy": "(?:off|on(?::" + KEY + "(?:," + KEY + "){0,31})?)?",
    "wg-policy": KEY + "(?::(?:(?:wg|awg|amnezia|incy)(?:,(?:wg|awg|amnezia|incy)){0,3})?:(?:on|off)(?::v2)?)?",
}
PAGE_ARGS["share-keep"] = PAGE_ARGS["share"]
APPS = ("happ", "v2rayng", "singbox")
TRANSPORTS = ("--tcp", "--xhttp", "--xhttp-tls")
ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}


def require(ok: object) -> None:
    if not ok:
        raise ValueError


VLESS_CHANGES = {"rotate", "page-policy", "renew", "quota", "reset-quota", "transport"}


def validate_change(op: str, arg: str) -> None:
    if op in ("rotate", "reset-quota"):
        require(not arg)
    elif op == "page-policy":
        require(arg == ":off:amnezia=on" or re.fullmatch(
            "(?:happ|v2rayng|singbox)(?:,(?:happ|v2rayng|singbox)){0,2}:(?:on|off)(?::amnezia=(?:on|off))?", arg))
    elif op == "renew":
        require(re.fullmatch("[0-9]{1,5}", arg) and int(arg) <= 36500)
    elif op == "quota":
        # Telegram takes GiB only. The CLI also accepts units for manual use.
        require(re.fullmatch("[0-9]{1,10}(?:[.,][0-9]{1,3})?", arg))
        require(int(arg.replace(",", ".").partition(".")[0]) < 2**33)
    else:
        require(op == "transport" and re.fullmatch(
            "(?:happ|v2rayng|singbox|vpn):(?:default|(?:chrome|firefox|safari|ios|android|edge):(?:on|off))", arg))
        require(not (arg.startswith("vpn:") and arg.endswith(":on")))


def flags(op: str, arg: str) -> list[str]:
    # Match the entire invocation, including legacy buttons. No generic CLI proxy.
    args = json.loads(arg)
    require(type(args) is list and all(type(v) is str for v in args))
    transport = args.pop(0) if args and args[0] in TRANSPORTS else None
    if op == "export":
        ok = (not args or
              (transport in TRANSPORTS[1:] and args in (["--android", "happ"], ["--android", "v2rayng"])) or
              (transport and len(args) == 4 and args[0] == "--file-app" and args[2] == "--mode"
               and (args[1] in (*APPS, "v2rayng-tun", "amnezia") and args[3] == "az"
                    or args[1] in (*APPS[:2], "amnezia") and args[3] == "vpn")))
    else:
        ok = (not args or (not transport and args == ["--vpn-only"]) or
              (len(args) == 2 and args[0] == "--happ" and args[1] in ("az", "both")) or
              (transport in TRANSPORTS[1:] and len(args) == 2 and args[0] == "--v2rayng"
               and args[1] in ("both", "vpn")) or
              (not transport and len(args) == 4 and args[0] == "--app" and args[1] in (*APPS, "incy")
               and args[2] == "--access" and args[3] in ("az", "vpn", "both")))
    require(ok)
    return ([transport] if transport else []) + args


def decode(raw: bytes) -> tuple[int, Payload, str]:
    require(0 < len(raw) <= MAX_REQUEST)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    require(type(data) is dict and data.keys() == {"actor", "op", "key", "arg", "confirm"})
    actor = data.pop("actor")
    require(type(actor) is int and 0 < actor < 2**52 and all(type(x) is str for x in data.values()))
    token = data.pop("confirm")
    require(re.fullmatch("(?:[0-9a-f]{64})?", token))
    op, key, arg = data["op"], data["key"], data["arg"]
    require(len(raw) <= 16384 or op in ("appearance", "icon"))
    if op == "recheck":
        require(not token and not arg and re.fullmatch("[a-f0-9]{64}", key))
    elif op in PAGE_ARGS:
        require(re.fullmatch(KEY, key) and re.fullmatch(PAGE_ARGS[op], arg))
        require(op != "share-keep" or token)
    elif op == "first":
        require(re.fullmatch(NAME, key))
        svc, *refs = arg.split(":")
        require(svc in ("vanilla", *hub.DEVICE_SERVICES))
        require(len(refs) == (2 if svc == "vanilla" else 1) and all(re.fullmatch(KEY, r) for r in refs))
    elif op in VLESS_CHANGES or op in ("files", "export", "subscriptions"):
        require(re.fullmatch(NAME, key))
        if op == "files":
            svc, sep, variant = arg.partition(":")
            require(svc in ("vanilla", *hub.DEVICE_SERVICES) and svc != "vless")
            if variant.removesuffix("-vpn") in az_router.VENDORS:
                require(not variant.endswith("-vpn") or svc == "vanilla")
                require(svc in ("vanilla", "ovpn") or variant == "openwrt")
            else:
                require(not sep or variant == "keenetic" or arg == "vanilla:keenetic-vpn"
                        or (variant == "mobile" and svc not in ("ovpn","vanilla")))
        elif op in VLESS_CHANGES:
            validate_change(op, arg)
        else:
            flags(op, arg)
    elif op == "appearance":
        require(key in ("", "heading", "tab", "accent", "reset", "icon", "support"))
        require(len(arg) <= (256 * 1024 if key == "icon" else 1024 if key == "support" else 512))
        if key == "reset":
            require(arg == "false")
        elif not key:
            require(not arg)
    else:
        require(op == "icon" and not key and 0 < len(arg) <= 6990508)
    return actor, data, token


def qr(text: str) -> str | None:
    try:
        import segno
        image = io.BytesIO()
        segno.make(text, error="m", micro=False).save(image, kind="png", scale=8, border=4)
        return base64.b64encode(image.getvalue()).decode("ascii")
    except (ImportError, OSError, ValueError):
        return None  # The frontend can still render the approved payload.


def vless(*args: str) -> Payload | str | None:
    from az_job_limits import vless_command
    proc = subprocess.run(vless_command(list(args)), check=True, timeout=60, env=ENV,
                          stdin=subprocess.DEVNULL, capture_output=True)
    return json.loads(proc.stdout) if proc.stdout.strip() else None


def vless_data(*args: str) -> Payload:
    result = vless(*args)
    if not isinstance(result, dict):
        raise ValueError
    return result


def current(root: Path, name: str, svc: str) -> list[Payload]:
    inventory = hub.inspect(root)
    rows = [dict(r, service=svc) for r in inventory["records"] if r["name"] == name and hub.service(r) == svc
            and r.get("certificate_record", "V") == "V"]
    require(rows and all(az_share.allowed(r, inventory["issues"]) for r in rows))
    require(len(rows) == len(set(r["source"] for r in rows)) and (svc == "vanilla" or len(rows) == 1))
    return sorted(rows, key=lambda r: r["source"])


def initial_vless(name: str) -> Payload:
    for args in (("--app", "happ", "--access", "az"), ("--happ", "az")):
        try:
            link = vless_data("subscriptions", name, *args).get("happ")
        except subprocess.CalledProcessError:
            continue
        if link:
            return dict(happ=link, qr=qr(link))
        break
    data = vless_data("export", name)
    link = data.get("subscription")
    return dict(az=data["az"], subscription=link, qr=qr(link) if link else None)


def audit_owner(root: Path, rows: list[Payload]) -> str:
    """Names, including hex-looking usernames, are never registry IDs."""
    try:
        refs = {r["ref"] for r in rows}
        if not refs or not all(re.fullmatch("[0-9a-f]{64}", ref) for ref in refs):
            return ""
        views = hub.cards(dict(records=rows), hub.load(root / hub.STORE))
        matches = [key for key, card in views.items() if refs == {r["ref"] for r in card["profiles"]}]
        return matches[0] if len(matches) == 1 else ""
    except az_share.ERRORS:
        # A missing/ambiguous association only belongs to the general journal.
        return ""


def export(root: Path, op: str, key: str, arg: str) -> tuple[Payload, str]:
    svc, *refs = arg.split(":") if op in ("files", "first") else ["vless"]
    rows = current(root, key, svc)
    if op == "first":
        require(sorted(r["ref"][:20] for r in rows) == refs)
    if svc != "vless":
        variant = refs[0] if op == "files" and refs else ""
        vendor = variant.removesuffix("-vpn")
        result = files(root, key, svc, rows, vendor=vendor if vendor in az_router.VENDORS else "", mobile=op == "files" and refs == ["mobile"],
                       keenetic=op == "files" and refs in (["keenetic"], ["keenetic-vpn"]),
                       full=variant.endswith("-vpn") or svc.startswith("vpn"))
        if not result["files"] and vendor in az_router.VENDORS:
            raise ValueError(NO_VENDOR)
        if not result["files"] and arg == "ovpn:keenetic":
            raise ValueError(NO_KEENETIC)
        if not result["files"] and op == "files" and refs in (["keenetic"], ["keenetic-vpn"]):
            raise ValueError(NO_ROUTER_WG)
        require(result["files"])
    elif op == "first":
        result = initial_vless(key)
    else:
        args = flags(op, arg)
        if args[1:3] == ["--file-app", "amnezia"]:
            # The CLI returns a JSON string for this one-shot key. Keep the
            # authenticated socket's payload a mapping, as for other exports.
            uri = vless(op, key, *args)
            if not isinstance(uri, str) or not re.fullmatch(r"vpn://[A-Za-z0-9_-]+={0,2}", uri):
                raise ValueError
            result = {"amnezia": uri}
        else:
            result = vless_data(op, key, *args)
        if op == "subscriptions":
            names = (args[1],) if args[:1] == ["--app"] else (*APPS, "v2rayng-tun", "vpn")
            result = {k:result[k] for k in names if isinstance(result.get(k), str)}
        elif "--file-app" not in args and "--android" not in args:
            result = {k:result[k] for k in ("az", "vpn", "link", "subscription") if k in result}
        if op == "subscriptions" or ("--file-app" not in args and "--android" not in args):
            result["_qr"] = {k:qr(v) for k,v in result.items() if isinstance(v, str)}
    require([r["ref"] for r in rows] == [r["ref"] for r in current(root, key, svc)])
    return result, audit_owner(root, rows)


def page(root: Path, request: Payload, token: str, actor: int) -> Payload:
    op, key, arg = request["op"], request["key"], request["arg"]

    def proxy_scope() -> object:
        if op not in ("share", "share-keep", "link"):
            return None
        group = hub.load(root / hub.STORE).get(key, {})
        enabled, visible, revision = az_share.proxy_rights(root, key, group)
        if visible or (enabled and arg == "card"):
            return manager(root, actor), revision, visible, group.get("share", {}).get("token")
        return None

    scope = proxy_scope()

    def check_proxy() -> None:
        if scope != proxy_scope():
            raise PermissionError

    if op == "wg-policy":
        short, sep, policy = arg.partition(":")
        card = hub.request(root, "show", key)
        row, = [r for r in card["profiles"] if r["ref"].startswith(short)]
        request = dict(request, arg=row["ref"] + sep + policy)
        if not sep:
            require(not token)
            policy = hub.request(root, **request)
            policy["draft"] = hub.fingerprint("delivery", card["revision"])[:20]
            return policy
    if op in ("options", "link") or (op == "router-policy" and not arg):
        require(not token)
        result = hub.request(root, **request)
        check_proxy()
        return result

    def perform(root: Path, intent: Payload, digest: Any, authorize: Authorize | None, directory: Path) -> Outcome:
        def verify() -> None:
            if authorize:
                authorize()
            check_proxy()

        result = hub.request(root, **intent, confirm=digest, authorize=verify if authorize else None)
        if not digest:
            check_proxy()
        if digest:
            require(result.get("saved") is True and result["id"] == key)
            saved = fields(result, "saved id name url")
            if "wg_ref" in result:
                saved["wg_ref"] = result["wg_ref"][:20]
            return saved
        if op in ("describe", "hide", "publish"):
            result["profiles"] = [fields(r, "name label certificate_record") for r in result["profiles"]]
        digest = result.pop("confirm")
        return result, digest

    return confirmed(root, "delivery", actor, request, token, perform,
                     alternative=("share-keep", "keep_confirm") if op == "share" else None)


def vless_change(root: Path, actor: int, request: Payload, token: str) -> Payload:
    profile = request["key"]
    try:
        key = audit_owner(root, current(root, profile, "vless"))
    except az_share.ERRORS:
        key = ""

    def perform(root: Path, intent: Payload, digest: Any, authorize: Authorize | None, directory: Path) -> Outcome:
        if not digest:
            args = [intent["arg"]] if intent["arg"] else []
            nonce = vless("prepare", intent["op"], intent["profile"], str(actor), *args)
            require(isinstance(nonce, str) and re.fullmatch("[0-9a-f]{32}", nonce))
            return {}, nonce
        if authorize is None:
            raise PermissionError
        authorize()
        vless("confirm", digest, str(actor))
        return {"saved": True}

    return confirmed(root, "delivery", actor, dict(request, key=key, profile=profile), token, perform)


def files(
    root: Path, name: str, svc: str, rows: list[Payload], *, mobile: bool = False,
    keenetic: bool = False, full: bool = False, vendor: str = "",
) -> Payload:
    files = []
    for row in rows:
        formats, modes = az_share.formats(row)
        for mode in modes:
            if (keenetic or (vendor and svc != "ovpn")) and mode != ("vpn" if full else "az"):
                continue
            for fmt in formats:
                try:
                    _, raw, _ = az_share.source(root, row, fmt, mode, {})
                    if vendor:
                        version = {"wg": "wg", "am": "1.5", "ovpn": "ovpn"}.get(fmt, row.get("version", ""))
                        if not az_router.compatible(vendor, version):
                            continue
                        config = az_share.router_files(root, row, fmt, mode, raw, only=vendor)[vendor]
                        files.append(dict(mode=mode, fmt=fmt, text=config.decode(), vendor=vendor,
                                          routerName=az_router.VENDORS[vendor], version=version,
                                          firmware=az_router.hint(vendor, version, mode)))
                        if vendor == "mikrotik" and fmt == "wg" and mode == "az":
                            routes = az_router.mikrotik_routes(root, az_share.read, config)
                            if routes:
                                files.append(dict(mode=mode, fmt="routes", text=routes.decode()))
                        continue
                    if keenetic and fmt in az_share.WG_FORMATS:
                        version, router = az_share.router_wg(row, fmt, mode, raw)
                        files.append(dict(mode=mode, fmt=fmt, text=router.decode(), routerWG=version,
                                          firmware=az_share.ROUTER_OS[version]))
                        continue
                    if keenetic:
                        raw = az_share.keenetic_copy(root, row, raw)
                except az_share.ERRORS:
                    continue
                if mobile:
                    require(fmt == "awg" and row.get("version") in ("2.0", "3.1"))
                    original = raw
                    raw = az_share.mobile_copy(original)
                item = dict(mode=mode, fmt=fmt, text=raw.decode("utf-8"))
                if keenetic:
                    item["keenetic"] = True
                if mobile:
                    item.update(mobile=True, unchanged=raw == original)
                if fmt in ("awg", "am"):
                    item["qr"] = qr(item["text"])
                    try:
                        label = f"{svc}-{name}" + ("-mobile" if mobile else "")
                        item["uri"] = az_share.amnezia(raw, label, fmt == "am")[1].decode("ascii")
                    except (*az_share.ERRORS, ImportError):
                        pass
                files.append(item)
    return dict(files=files)


def appearance(root: Path, actor: int, request: Payload, token: str) -> Payload:
    epoch = manager(root, actor)

    def check() -> None:
        if manager(root, actor) != epoch:
            raise PermissionError

    def call(**params: object) -> Payload:
        check()
        bundle = root / CODE / "components.pyz"
        proc = subprocess.run(["/usr/bin/python3", "-IB", str(bundle)], env=ENV, check=True, timeout=40,
                              input=json.dumps(dict(params, op=request["op"])).encode(), capture_output=True)
        check()
        data = json.loads(proc.stdout)
        require(type(data) is dict)
        if "error" in data:
            raise ValueError(data["error"])
        return data

    key, value = request["key"], request["arg"]
    if key == "support" and not value:
        require(not token)
        return call(key=key, value="")
    if not key:
        require(not token)
        return call(value=value) if request["op"] == "icon" else call()

    def perform(root: Path, intent: Payload, digest: Any, authorize: Authorize | None, directory: Path) -> Outcome:
        params = dict(key=key, value=json.loads(value) if key == "reset" else value)
        if not digest:
            data = call(**params)
            revision = data.pop("revision")
            return data, revision
        if authorize is None:
            raise PermissionError
        authorize()
        return call(**params, apply=True, revision=digest)

    result = confirmed(root, "appearance", actor, dict(request, epoch=epoch), token, perform)
    if not token:
        result["revision"] = result.pop("confirm")
    return result


def respond(root: Path, raw: bytes) -> Payload:
    actor, request, token = decode(raw)
    epoch = grant(root, actor)
    op = request["op"]
    stamp = hub.fingerprint("delivery-acl", actor, epoch)
    if op == "recheck":
        return {"valid": request["key"] == stamp}
    audit_key = ""
    if op in PAGE_ARGS:
        audit_key = request["key"]
        result = page(root, request, token, actor)
        if result.get("url"):
            result["qr"] = qr(result["url"])
    elif op in VLESS_CHANGES:
        result = vless_change(root, actor, request, token)
    elif op in ("appearance", "icon"):
        result = appearance(root, actor, request, token)
    else:
        require(not token)
        result, audit_key = export(root, **request)
    if grant(root, actor) != epoch:
        raise PermissionError
    from az_bot_outbound import assets
    if op == "icon" and result.get("icon"):
        assets(root, actor, result, op)
    if op in ("first", "files", "export", "subscriptions") or result.get("url"):
        assets(root, actor, result, op)
        if grant(root, actor) != epoch:
            raise PermissionError
        if not token:
            import az_audit
            with az_audit.action(root, actor, "link" if result.get("url") else "export", audit_key):
                return {"payload":result, "grant":stamp}
        return {"payload":result, "grant":stamp}
    return result


def public_reply(root: Path, raw: bytes) -> Payload:
    try:
        return respond(root, raw)
    except ValueError as exc:
        # Keep actionable validation errors, never CLI output, paths or secret URLs.
        if str(exc) in {
            NO_KEENETIC, NO_ROUTER_WG, NO_VENDOR,
            "Укажите публичный @username или HTTPS-ссылку на поддержку без логина, пароля и ключей.",
            "Проверьте файл support-url. Нужен обычный файл с одной публичной HTTPS-ссылкой.",
            "Введите цвет в формате #2563EB.", "Нужна одна строка до 80 символов.",
            "Нужен обычный PNG, JPEG или WebP без анимации, до 16 мегапикселей.",
            "Для иконок установите python3-pil на сервере и повторите загрузку.",
            "Отправьте изображение до 5 МБ.", "Настройки изменились. Откройте меню заново.",
            "Нужны описание и страница подключения", "Описание должно содержать не более 400 символов",
            "Выберите доступные профили заново", "Доступные приложения изменились",
            "Приложение отключено в настройках выдачи профиля", "План изменился. Проверьте его заново",
            "Общая ссылка уже отключена", "Выдача новых страниц отключена", "Сначала создайте страницу",
            "Нет действующей страницы по этому адресу. Создайте новую ссылку.",
            "Откройте страницу заново и проверьте доступность INCY.",
            "Приложения профиля и ссылки не совпадают. Проверьте раздел «Приложения».",
        }:
            return dict(error="validation", message=str(exc))
        raise


def serve(conn: socket.socket, uid: int, root: Path = Path("/")) -> None:
    serve_request(conn, uid, root, public_reply, MAX_REQUEST)


if __name__ == "__main__":
    with socket.socket(fileno=0) as accepted:
        serve(accepted, pwd.getpwnam("az-hub-bot").pw_uid)
