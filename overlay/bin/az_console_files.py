"""Root-only file exports and explicit display of credentials in the console."""
import importlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
from urllib.parse import urlsplit

import az_clients as hub
import az_console as ui
import az_share as share
import az_router
from az_console_common import PRESETS, fresh
from az_console_delivery import APPS, VL, info, vless

TRANSPORTS = {"tcp": ("TCP REALITY", "--tcp"), "xhttp": ("XHTTP REALITY", "--xhttp"),
              "tls": ("XHTTP TLS", "--xhttp-tls")}
FILES = {**APPS, "v2rayng-tun": "v2rayNG · TUN Xray"}


def save(root, filename, data):
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,215}", filename) or not data:
        raise ValueError("Проверьте имя и содержимое файла.")
    home = root / "root"
    if home.is_symlink() or not home.is_dir():
        raise ValueError("Каталог /root недоступен.")
    directory = Path(tempfile.mkdtemp(prefix="az-hub-", dir=home))
    path = directory / filename
    try:
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "wb") as stream:
            stream.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        directory.rmdir()
        raise
    return path


def qr(payload):
    """Return a matrix with quiet zone and a PNG, never truncate a profile."""
    buf = io.BytesIO()
    variants = [[payload]]
    if len(payload.encode()) > 2953 and "[Interface]" in payload:
        try:
            export = importlib.import_module("awg-export")
        except ImportError:
            pass
        else:
            variants.extend(parts for parts in (export.qr_segments(payload), export.compact_segments(payload))
                            if parts)
    try:
        import segno
    except ImportError:
        try:
            import qrcode
        except ImportError:
            raise ValueError("Для QR установите python3-segno.") from None
        for parts in variants:
            symbol = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, border=4)
            try:
                for part in parts:
                    symbol.add_data(part, optimize=0 if len(parts) > 1 else 20)
                symbol.make(fit=True)
            except (qrcode.exceptions.DataOverflowError, ValueError):
                continue
            symbol.make_image().save(buf)
            return symbol.get_matrix(), buf.getvalue()
        return None
    for parts in variants:
        try:
            symbol = segno.make(parts, error="l", micro=False)
            break
        except segno.DataOverflowError:
            continue
    else:
        return None
    symbol.save(buf, kind="png", scale=6, border=4)
    return list(symbol.matrix_iter(border=4)), buf.getvalue()


def display(matrix, *, allow_save=True):
    width, height = shutil.get_terminal_size((80, 24))
    n = len(matrix)
    rows = (n+1)//2
    if width <= n or height < rows+1:
        tip = "Уменьшите шрифт терминала и повторите показ"
        return (f"Окно {width} × {height}. Для QR нужно {n+1} × {rows+1}.\n"
                + tip + (" или сохраните PNG." if allow_save else "."))
    blank = [0]*n
    lines = []
    for i in range(0, n, 2):
        below = matrix[i+1] if i+1 < n else blank
        lines.append(ui.paint("".join(" ▀▄█"[int(a)+2*int(b)] for a,b in zip(matrix[i], below)), "30;107"))
    if ui.terminal():
        print("\033[H" + "\033[K\n".join(lines) + "\033[J", flush=True)
    else:
        print("\n".join(lines), flush=True)
    input("  Enter · Назад ")
    return ""


def output(root, title, filename, raw, *, address=False, show_qr=False):
    """Do not print secrets as part of normal navigation or diagnostics."""
    opts = {"show": "Показать ссылку"} if address else {"save": "Сохранить файл"}
    if address or filename.endswith(".conf") or (filename.endswith(".vpn") and raw.startswith(b"vpn://")):
        opts.update(qr="Показать QR", png="Сохранить QR в PNG")
    if filename.endswith(".vpn") and raw.startswith(b"vpn://"):
        opts["show"] = "Показать ключ"
    hint = "Ссылка даёт доступ к конфигам. Показывайте её только в личном терминале." if address else (
        "Файлы с ключами останутся в /root до удаления.")
    pos = 1
    while True:
        if show_qr and "qr" in opts:
            pos = list(opts).index("qr") + 1
            show_qr = False
        else:
            pos = ui.choose(title, list(opts.values()), hint, default=pos)
        if not pos:
            return
        action = list(opts)[pos-1]
        if action == "show":
            print("\n" + raw.decode() + "\n", flush=True)
            input("  Enter · Назад ")
            continue
        dest, content = filename, raw
        if action in ("qr", "png"):
            encoded = qr(raw.decode("utf-8-sig"))
            if not encoded:
                hint = "Конфиг слишком большой для QR. Сохраните файл."
                continue
            if action == "qr":
                hint = display(encoded[0]) or hint
                continue
            dest, content = filename + ".png", encoded[1]
        path = save(root, dest, content)
        hint = "Сохранено только для root\n" + ui.clean(path) + "\nУдалите файл после передачи."
        pos = 0


def link(root, title, url):
    parsed = urlsplit(url) if isinstance(url, str) and url.isprintable() else None
    if not parsed or parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Нет действующей HTTPS-ссылки.")
    output(root, title, "az-hub-link", url.encode(), address=True)


def native_access(state, app="incy"):
    if not state.get("native_apps") or state.get("hwid") is not False:
        return False
    if any(state.get(k) for k in ("paused", "expired", "exhausted")):
        return False
    apps, files = state["page_policy"]
    if app == "amnezia" and "page_amnezia" in state:
        return state["page_amnezia"] is True
    return bool("happ" in apps and (app != "amnezia" or files))


def subscriptions(root, card, row):
    name = row["name"]
    state = info(root, name)
    allowed, _ = state["page_policy"]
    modes = state["enabled_modes"]
    items = [(app, mode) for app in VL if app in allowed and (not state["hwid"] or app == "happ")
             for mode in ("az", "both", "vpn") if (mode in modes or mode == "both" and len(modes) == 2)
             and (app != "singbox" or mode == "az" and state["tcp"])]
    if native_access(state):
        items.extend(("incy", mode) for app, mode in tuple(items) if app == "happ")
    if not items or not state["pages"]:
        raise ValueError("Нет доступных подписок. Проверьте права клиента и режимы.")
    hint = "Все совместимые транспорты." + (" Включена привязка HWID." if state["hwid"] else "")
    if native_access(state):
        hint += "\nВ INCY здесь только VLESS. Для общей подписки с AWG откройте страницу подключения."
    pos = ui.choose("Подписки · " + name, [APPS[a] + " · " + share.MODES[m] for a,m in items], hint)
    if pos:
        app, mode = items[pos-1]
        result = vless(root, "subscriptions", name, "--app", app, "--access", mode)
        fresh(root, card)
        link(root, name + " · " + APPS[app] + " · " + share.MODES[mode], result.get(app))


def vless_file(root, card, row):
    name = row["name"]
    state = info(root, name)
    transports = [k for k in TRANSPORTS if k in state["file_transports"]]
    while True:
        pos = ui.choose("Все конфиги · " + name, [TRANSPORTS[k][0] for k in transports],
                        "Файл для администратора. Права страницы не изменятся.")
        if not pos:
            return
        kind = transports[pos-1]
        selected = vless_format(state, kind)
        if selected:
            break
    app, mode = selected
    data = vless(root, "export", name, TRANSPORTS[kind][1], "--file-app", app, "--mode", mode)
    if app == "amnezia":
        if not isinstance(data, str) or not re.fullmatch(r"vpn://[A-Za-z0-9_-]+={0,2}", data):
            raise ValueError("Не удалось подготовить ключ AmneziaVPN.")
        fresh(root, card)
        filename = f"{mode}-{kind}-{app}-{name}.vpn"
        return output(root, filename, filename, data.encode("ascii"))
    if not isinstance(data, (dict, list)) or not data:
        raise ValueError("Не удалось подготовить JSON.")
    fresh(root, card)
    filename = f"{mode}-{kind}-{app}-{name}.json"
    output(root, filename, filename, (json.dumps(data, ensure_ascii=False, indent=2)+"\n").encode())


def vless_format(state, kind):
    items = [(a, m) for a in (*VL, "v2rayng-tun") if a != "singbox" or kind == "tcp"
             for m in (("az", "vpn") if a in ("happ", "v2rayng") else ("az",))]
    if native_access(state, "amnezia"):
        items.extend(("amnezia", m) for m in state["enabled_modes"])
    labels = [FILES[a] + " · " + share.MODES[m] + ("" if m in state["enabled_modes"] else " · выключен")
              for a,m in items]
    hint = "Экспорт JSON не включает отключённый режим."
    if any(a == "amnezia" for a, _ in items):
        hint += "\nКлюч AmneziaVPN импортируется один раз и не обновляется автоматически."
    pos = ui.choose(TRANSPORTS[kind][0], labels, hint)
    return items[pos-1] if pos else None


def local_file(root, card, row, *, mobile=False, show_qr=False):
    if mobile and row.get("version") not in ("2.0", "3.1"):
        raise ValueError("Мобильная копия доступна для AWG 2.0 и 3.1.")
    if not share.allowed(row, hub.inspect(root)["issues"]):
        raise ValueError("Профиль неоднозначен или его срок недоступен. Проверьте конфигурацию.")
    formats, modes = share.formats(row)
    items = []
    routers = []
    for fmt in formats:
        for mode in modes:
            try:
                raw = share.source(root, row, fmt, mode, {})[1]
            except share.ERRORS:
                continue
            title = {"wg": "WireGuard", "am": "AmneziaWG 1.5", "ovpn": "OpenVPN"}.get(fmt, row["label"].split(" · ")[0])
            ext = "ovpn" if fmt == "ovpn" else "conf"
            label = title + " · " + share.MODES[mode]
            items.append((f"{label} · .{ext}", fmt, mode, ext, raw))
            if fmt == "ovpn" and mode == "az":
                try:
                    router = share.keenetic_copy(root, row, raw)
                except share.ERRORS:
                    pass
                else:
                    items.append(("Keenetic / Netcraze · AntiZapret · OpenVPN UDP", "keenetic", mode, "ovpn", router))
            if not mobile and fmt in share.WG_FORMATS:
                try:
                    version, router = share.router_wg(row, fmt, mode, raw)
                except share.ERRORS:
                    pass
                else:
                    items.append((f"Keenetic / Netcraze · {label} · {share.ROUTER_OS[version]}",
                                  "router-" + fmt, mode, "conf", router))
            if fmt in share.AWG_FORMATS:
                items.append((label + " · AmneziaVPN .vpn", fmt, mode, "vpn", raw))
            if not mobile and not show_qr:
                try:
                    variants = share.router_files(root, row, fmt, mode, raw)
                except share.ERRORS:
                    continue
                for vendor, data in variants.items():
                    title = az_router.VENDORS[vendor] + " · " + label + (" UDP" if fmt == "ovpn" else "")
                    routers.append((title, vendor + "-" + fmt, mode, ext, data))
                    if vendor == "mikrotik" and fmt == "wg" and mode == "az":
                        routes = az_router.mikrotik_routes(root, share.read, data)
                        if routes:
                            routers.append((title+" · маршруты .txt", "mikrotik-wg", mode, "txt", routes))
    items.extend(sorted(routers))
    if not items:
        raise ValueError("Нет проверенных файлов для профиля. Проверьте ключ и срок действия.")
    title = "Мобильный профиль" if mobile else "Все конфиги"
    hint = ("MTU до 1280. Ключ общий с исходным профилем. Включайте только один."
            if mobile else "Только для администратора. Доступ клиента не изменится.")
    preset = None
    if show_qr:
        items = [item for item in items if item[1] == "awg" and item[3] == "conf"]
        if len(items) != 1:
            raise ValueError("Откройте «Все конфиги» и выберите нужный файл.")
        pos = 1
    else:
        while True:
            pos = ui.choose(title + " · " + row["name"], [i[0] for i in items], hint)
            if not pos:
                return
            label, fmt = items[pos-1][:2]
            if mobile or fmt != "awg" or row.get("version") not in share.PRESET_VERSIONS:
                break
            n = ui.choose(label, ["Текущий вариант", *PRESETS.values()],
                          "Варианты используют один ключ. Подключайте только один.")
            if n:
                preset = [None, *PRESETS][n-1]
                break
    label, fmt, mode, ext, raw = items[pos-1]
    vendor, _, original_fmt = fmt.partition("-")
    if vendor in az_router.VENDORS:
        fmt = original_fmt
        version = {"wg": "wg", "am": "1.5", "ovpn": "ovpn"}.get(fmt, row.get("version"))
        label += " · тот же ключ · " + az_router.hint(vendor, version, mode)
    else:
        vendor = ""
    router_wg = fmt.startswith("router-")
    fmt = fmt.removeprefix("router-")
    kind = row["source"].partition("/")[0] if fmt == "awg" else fmt
    name = f'{mode}-{kind}-{row["name"]}'
    if fmt == "keenetic":
        name = f'az-ovpn-{row["name"]}-keenetic-udp'
        label += " · тот же ключ · DNS 1.1.1.1 и 8.8.8.8 · включите получение маршрутов"
    if router_wg:
        name += "-keenetic"
        label += " · тот же ключ · проверьте DNS и маршруты из AllowedIPs"
    if vendor:
        name += "-" + vendor + ("-udp" if fmt == "ovpn" else "")
    fresh(root, card)
    current_raw = share.source(root, row, "ovpn" if fmt == "keenetic" else fmt, mode, {})[1]
    if fmt == "keenetic":
        current_raw = share.keenetic_copy(root, row, current_raw)
    if router_wg:
        current_raw = share.router_wg(row, fmt, mode, current_raw)[1]
    if vendor:
        current_raw = share.router_files(root, row, fmt, mode, current_raw, only=vendor).get(vendor)
    if ext == "txt":
        current_raw = current_raw and az_router.mikrotik_routes(root, share.read, current_raw)
        name += "-routes"
        label = "MikroTik · перед импортом проверьте шлюз и пересечения с LAN"
    if raw != current_raw:
        raise ValueError("Файл изменился. Откройте профиль заново.")
    if fmt == "ovpn" and not vendor:
        group = hub.load(root / hub.STORE).get(card["id"], {})
        raw = share.with_reserve(raw, group, row["ref"], root=root)
    elif fmt in share.WG_FORMATS and not vendor:
        raw = share.az_entrypoints.wireguard(root, raw)
    if preset:
        try:
            import client_testa
        except ImportError:
            raise ValueError("Модуль вариантов AWG не установлен. Выберите текущий вариант.") from None
        current = client_testa.saved_preset(raw.decode("utf-8-sig").splitlines()) or "default"
        if current != preset:
            variant = share.alternatives(root, row, raw, only=preset).get(preset)
            if not variant:
                raise ValueError("Вариант недоступен. Проверьте настройки AWG.")
            raw = share.variant(raw, preset, variant["params"])
        name += "-" + share.PRESET_FILES[preset]
    if mobile:
        original = raw
        raw = share.mobile_copy(original)
        name += "-mobile"
        label += " · MTU уже 1280 или ниже" if raw == original else " · Мобильный · MTU 1280"
    if ext == "vpn":
        try:
            _, raw = share.amnezia(raw, name, fmt == "am")
        except (ValueError, KeyError, TypeError, RuntimeError, ImportError) as exc:
            raise ValueError("Не удалось подготовить файл AmneziaVPN.") from exc
    output(root, label, name + "." + ext, raw, show_qr=show_qr)


def profile(root, card, row, title, hint, *, can_remove=False, delivery_only=False):
    from az_console_delivery import configurable, policy
    if not row.get("name"):
        ui.choose(title, [], hint + "\nПроверьте имя профиля.")
        return
    options = {"files": "Все конфиги"}
    if row.get("version") in ("2.0", "3.1"):
        options["mobile"] = "Мобильный профиль · MTU до 1280"
    if row["source"] == "vless":
        options["link"] = "Подписки и QR"
    if not delivery_only and "connections" not in card and configurable(row):
        options["policy"] = "Приложения на странице подключения"
    if row["source"].startswith("awg"):
        options["qr"] = "Показать QR · текущий .conf"
    if can_remove:
        options["delete"] = "Удалить профиль"
    note = ""
    pos = 1
    while True:
        pos = ui.choose(title, list(options.values()), hint + ("\n" + note if note else ""), default=pos)
        if not pos:
            return
        action = list(options)[pos-1]
        note = ""
        try:
            fresh(root, card)
            if action == "delete":
                return "delete"
            if action == "policy":
                note = policy(root, card, row)
                card = hub.request(root, "show", card["id"])
                row = next((r for r in card["profiles"] if r["ref"] == row["ref"]), None)
                if not row:
                    return
            elif action == "link":
                subscriptions(root, card, row)
            elif row["source"] == "vless":
                vless_file(root, card, row)
            else:
                local_file(root, card, row, mobile=action == "mobile", show_qr=action == "qr")
        except ui.ERRORS as exc:
            note = ui.paint(ui.message(exc), "31")
