"""Telegram delivery of VLESS profiles, subscriptions and connection pages."""
import asyncio
import html
import base64
import io
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import parse_qs, urlsplit

from aiogram.types import FSInputFile
from aiogram.exceptions import TelegramAPIError
from bot_keyboard import back, kb
from message_format import heading


VL_PAGES = {"az": "AntiZapret", "both": "AntiZapret + полный VPN", "vpn": "Только полный VPN"}


VL_APPS = {"happ": "Happ", "v2rayng": "v2rayNG", "singbox": "sing-box"}
JSON_BIT = 8
AMNEZIA_BIT = 16
SUBSCRIPTION_APPS = {**VL_APPS, "incy": "INCY"}
FILE_APPS = {**VL_APPS, "v2rayng-tun": "v2rayNG · TUN Xray"}
TRANSPORTS = {"tcp": ("TCP REALITY", "--tcp"), "xhttp": ("XHTTP REALITY", "--xhttp"),
              "tls": ("XHTTP TLS", "--xhttp-tls")}


VL_XHTTP_LINKS = {
    "xhapp": ("Happ · AntiZapret", "happ", "az"),
    "xboth": ("Happ · AntiZapret + полный VPN", "happ", "both"),
    "xng": ("v2rayNG · AntiZapret", "v2rayng", "az"),
    "xngboth": ("v2rayNG · AntiZapret + полный VPN", "v2rayng", "both"),
    "xngvpn": ("v2rayNG · Только полный VPN", "v2rayng", "vpn"),
    "xtun": ("v2rayNG · AntiZapret с TUN Xray", "v2rayng-tun", "az"),
}
VL_XHTTP_FILES = {
    "xfileh": ("JSON · Happ · AntiZapret", "happ"),
    "xfileng": ("JSON · v2rayNG · AntiZapret", "v2rayng"),
    "xfilevpn": ("JSON · полный VPN", "vpn"),
}


TCP_ACTIONS = {"tcp", "vpnsub", "vpnlink", "send", "sendvpn", "happ", "happfull",
               "v2rayng", "v2rayng-tun", "singbox"}
XHTTP_ACTIONS = {"xhttp", *VL_XHTTP_LINKS, *VL_XHTTP_FILES}


def handles(op):
    return (op in TCP_ACTIONS or op in XHTTP_ACTIONS or op in {"appfull", "download", "separate", "amnezia"}
            or op.startswith("app-")
            or (op.startswith("tls-") and op[4:] in XHTTP_ACTIONS))


def native_access(info):
    """INCY uses Happ. On legacy servers only, a static key needs both Happ and JSON."""
    apps, files = info.get("page_policy", ([], False))
    available = (info.get("native_apps") and info.get("hwid") is False
                 and not any(info.get(k) for k in ("paused", "expired", "exhausted")))
    key = info.get("page_amnezia", "happ" in apps and files) is True
    return bool(available and "happ" in apps and info.get("pages")), bool(available and key and info.get("file_transports"))


def qr_png(value):
    import segno
    image = io.BytesIO()
    segno.make(value, error="m", micro=False).save(image, kind="png", scale=8, border=4)
    return image.getvalue()


async def send_result(message, field, label, result, key=None):
    value = result[key or field]
    png = result.get("qr") if field == "page" else result.get("_qr", {}).get(field)
    if png:
        return await send_link(message, field, label, value, png=png)
    return await send_link(message, field, label, value)


async def send_link(message, field, label, value, *, png=None):
    # Telegram keeps the copyable code span when the admin forwards the link.
    text = f"{html.escape(label)}\n<code>{html.escape(value)}</code>"
    if field == "page":
        text = f"{html.escape(label)}\n{html.escape(value)}"
    if field == "incy":
        text += ("\n\nДобавьте подписку в INCY из буфера обмена. Здесь только VLESS."
                 " Для общей подписки с AWG откройте страницу подключения клиента.")
    if field == "singbox":
        url = parse_qs(urlsplit(value).query)["url"][0]
        text = f"{html.escape(label)}\n<code>{html.escape(url)}</code>\n\nОтсканируйте QR-код или добавьте подписку по ссылке."
    await message.answer(text, parse_mode="HTML",
                         disable_web_page_preview=True, protect_content=False)
    with tempfile.TemporaryDirectory() as td:
        path = Path(td, field + ".png")
        try:
            path.write_bytes(base64.b64decode(png, validate=True) if png else await asyncio.to_thread(qr_png, value))
        except (ImportError, OSError, ValueError):
            await message.answer("QR недоступен. Ссылка отправлена выше.")
        else:
            from telegram_policy import qr_file
            photo = qr_file(FSInputFile(str(path)), "" if png else value)
            await message.answer_photo(photo, caption=label, protect_content=False)


async def send_document(message, filename, profile, caption):
    with tempfile.TemporaryDirectory() as td:
        path = Path(td, filename)
        path.write_text(json.dumps(profile, indent=2), encoding="utf-8")
        await message.answer_document(FSInputFile(str(path)), caption=caption, protect_content=False)


async def send_amnezia(message, name, kind, mode, result):
    # The isolated delivery service wraps the CLI string in its authenticated payload.
    uri = result.get("amnezia") if isinstance(result, dict) else result
    if not isinstance(uri, str) or not re.fullmatch(r"vpn://[A-Za-z0-9_-]+={0,2}", uri):
        raise ValueError("Ключ AmneziaVPN недоступен.")
    label = f"{name} · AmneziaVPN · {TRANSPORTS[kind][0]} · {VL_PAGES[mode]}"
    note = "Скопируйте ключ целиком в AmneziaVPN. Для обновления получите новый ключ."
    text = f"{html.escape(label)}\n<code>{uri}</code>\n\n{note}"
    if len(text) <= 4096:
        return await message.answer(text, parse_mode="HTML", disable_web_page_preview=True, protect_content=False)
    with tempfile.TemporaryDirectory() as td:
        path = Path(td, f"{mode}-amnezia-{kind}-{name}.txt")
        path.write_text(uri, encoding="ascii")
        await message.answer_document(FSInputFile(str(path)), caption=f"{label}\n{note}", protect_content=False)


async def finish_delivery(message, home):
    try:
        await message.delete()
    except TelegramAPIError:
        # Telegram may refuse to delete an older menu but still allow keyboard edits.
        try:
            await message.edit_reply_markup(reply_markup=None)
        except TelegramAPIError:
            pass
    await home(message)


class Downloads:
    def __init__(self, call, show, home):
        self.call = call
        self.show = show
        self.home = home

    async def policy(self, c, op, name, info, *, target=None):
        nav = back(target or "vl:user:" + name)
        if info.get("enabled_modes") == []:
            return await self.show(c, "VLESS выключен в «Подключениях». Настройки приложений сохранены.", kb([nav]))
        apps, files = info["page_policy"]
        labels = dict(VL_APPS)
        recommended = info.get("native_apps") and info.get("hwid") is False
        separate = "page_amnezia" in info
        can_select_key = separate and recommended
        if recommended:
            labels["happ"] = "Happ и INCY"

        def amnezia_status(mask):
            if not info.get("native_apps"):
                return ""
            if info.get("hwid"):
                return "\nAmneziaVPN недоступен при привязке HWID."
            if separate:
                return "\nКлюч AmneziaVPN выдаётся отдельно от подписок и JSON." if mask & AMNEZIA_BIT else ""
            missing = [label for bit, label in ((1, "Happ"), (JSON_BIT, "«Скачивание JSON»")) if not mask & bit]
            if missing:
                return "\nAmneziaVPN скрыт. Чтобы выдать ключ, включите " + " и ".join(missing) + "."
            return "\nAmneziaVPN · разрешён импорт по ключу."

        def selected_labels(mask):
            names = [labels[a] for i, a in enumerate(VL_APPS) if mask & (1 << i)]
            if can_select_key and mask & AMNEZIA_BIT:
                names.append("AmneziaVPN")
            return ", ".join(names) or "нет"

        current = sum(1 << i for i, app in enumerate(VL_APPS) if app in apps) | (JSON_BIT if files else 0)
        if info.get("page_amnezia") is True:
            current |= AMNEZIA_BIT
        # Old keyboards cannot express an independent key permission. Require a fresh
        # preview after an upgrade or HWID change, even if the lower bits still match.
        original = current
        if separate:
            original |= 32 if can_select_key else 64
        mask = current
        if op != "policy":
            _, revision, draft = op.split("-")
            mask = int(draft)
            if (int(revision) != original or not 0 <= mask < 32
                    or (not can_select_key and (mask ^ current) & AMNEZIA_BIT)):
                return await self.show(c, "Настройки изменились. Откройте их заново.", kb([nav]))
        selected = [a for i, a in enumerate(VL_APPS) if mask & (1 << i)]
        warning = ""
        if not selected:
            if not (can_select_key and mask & AMNEZIA_BIT):
                warning = "Выберите хотя бы одно приложение."
            elif mask & JSON_BIT:
                warning = "Снимите отметку «Скачивание JSON» или выберите приложение для JSON."
        if op.startswith("savepolicy-") and not warning and current != mask:
            value = ",".join(selected) + (":on" if mask & JSON_BIT else ":off")
            if separate:
                value += ":amnezia=" + ("on" if mask & AMNEZIA_BIT else "off")
            nonce = await self.call("prepare", "page-policy", name, str(c.from_user.id), value)
            text = (heading("📱", "Применить настройки выдачи?", name)
                    + "\n\nПриложения · " + selected_labels(mask)
                    + "\nСкачивание JSON: " + ("разрешено" if mask & JSON_BIT else "запрещено")
                    + amnezia_status(mask)
                    + "\nИзменения затронут все действующие страницы этого профиля и /my."
                    + "\nПрежние ссылки на исключённые форматы перестанут работать.")
            return await self.show(c, text, kb([[("Применить", "vl:confirm:" + nonce)], nav]))
        rows = []
        choices = {1 << i: label for i, label in enumerate(labels.values())}
        if can_select_key:
            choices[AMNEZIA_BIT] = "AmneziaVPN"
        choices[JSON_BIT] = "Скачивание JSON"
        for bit, label in choices.items():
            rows.append([(("✅ " if mask & bit else "▫️ ") + label, f"vl:policy-{original}-{mask ^ bit}:{name}")])
        text = (heading("📱", "VLESS · Приложения и JSON", name)
                + "\n\nСохранено · " + selected_labels(current)
                + "\nСкачивание JSON · " + ("разрешено" if files else "запрещено"))
        text += "\nОграничения действуют на странице и в /my."
        if len(info.get("enabled_modes", ())) == 1:
            text += "\nАктивный режим · " + VL_PAGES[info["enabled_modes"][0]]
        if recommended and mask != 1:
            rows.insert(0, [("Рекомендуемые · Happ и INCY", f"vl:policy-{original}-1:{name}")])
            text += "\nНабор «Рекомендуемые» снимет остальные отметки, включая скачивание."
        if info.get("hwid"):
            text += "\nПривязка HWID допускает только Happ и закрывает скачивание JSON."
        text += amnezia_status(mask)
        if warning:
            text += "\n" + warning
        elif current != mask:
            text += "\nГалочками отмечен новый выбор. После сохранения потребуется подтверждение."
            rows.append([("Сохранить", f"vl:savepolicy-{original}-{mask}:{name}")])
        return await self.show(c, text, kb(rows + [nav]))

    async def admin_files(self, c, op, name, info):
        parts = op.split(".")
        flags = info["file_transports"]
        modes = info.get("enabled_modes", ["az", "vpn"])
        if len(parts) == 1:
            rows = [[(TRANSPORTS[k][0], f"vl:files.{k}:{name}")] for k in flags]
            return await self.show(c, "Все конфиги · " + name, kb(rows + [back("vl:download:" + name)]))
        kind = parts[1]
        if kind not in flags:
            raise ValueError("Транспорт выключен")
        if len(parts) == 2:
            rows = [[(("" if mode in modes else "⏸ ") + "JSON · " + label + " · " + VL_PAGES[mode], f"vl:files.{kind}.{app}.{mode}:{name}")]
                    for app, label in FILE_APPS.items() if app != "singbox" or kind == "tcp"
                    for mode in (("az", "vpn") if app in ("happ", "v2rayng") else ("az",))]
            apps, _ = info.get("page_policy", (list(VL_APPS), True))
            if info.get("hwid"):
                apps = [app for app in apps if app == "happ"]
            if info.get("pages"):
                if kind == "tcp":
                    links = [("Happ · AntiZapret", "happ", "happ"), ("Happ · AntiZapret + полный VPN", "happfull", "happ"),
                             ("v2rayNG · AntiZapret", "v2rayng", "v2rayng"), ("v2rayNG · TUN Xray", "v2rayng-tun", "v2rayng"),
                             ("sing-box · AntiZapret", "singbox", "singbox")]
                else:
                    prefix = "tls-" if kind == "tls" else ""
                    links = [(label, prefix + action, app.removesuffix("-tun"))
                             for action, (label, app, _) in VL_XHTTP_LINKS.items()]
                for label, action, app in links:
                    scope = VL_XHTTP_LINKS[action.removeprefix("tls-")][2] if kind != "tcp" else (
                        "both" if action == "happfull" else "az")
                    if app in apps and (scope in modes or scope == "both" and len(modes) == 2):
                        rows.append([("Подписка · " + label, f"vl:{action}:{name}")])
            if kind == "tcp" and set(apps) == set(VL_APPS):
                if "vpn" in modes:
                    rows.append([("Полный VPN · vless://", "vl:vpnlink:" + name)])
                if info.get("pages") and "vpn" in modes:
                    rows.append([("Полный VPN · универсальная подписка", "vl:vpnsub:" + name)])
                if info.get("pages") and "az" in modes:
                    rows.append([("AntiZapret · JSON и ссылка", "vl:send:" + name)])
            hint = "\n⏸ Файл можно скачать. Подключение выключено на сервере." if len(modes) < 2 else ""
            return await self.show(c, TRANSPORTS[kind][0] + " · " + name + hint, kb(rows + [back("vl:files:" + name)]))
        _, _, app, mode = parts
        if app == "amnezia" and (not native_access(info)[1] or mode not in modes):
            return await self.show(c, "Ключ AmneziaVPN недоступен. Проверьте права и режим доступа.",
                                   kb([back("vl:download:" + name)]))
        profile = await self.call("export", name, TRANSPORTS[kind][1], "--file-app", app, "--mode", mode)
        if app == "amnezia":
            await send_amnezia(c.message, name, kind, mode, profile)
            return await finish_delivery(c.message, self.home)
        await send_document(c.message, f"{mode}-{app}-{kind}-{name}.json", profile,
                            f"{name} · {FILE_APPS[app]} · {TRANSPORTS[kind][0]} · {VL_PAGES[mode]}")
        return await finish_delivery(c.message, self.home)

    async def export(self, message, name, mode="az", *, flags=()):
        data = await self.call("export", name, *flags)
        await send_document(message, f"{mode}-{name}.json", data[mode], f"{name} · {VL_PAGES[mode]}")
        field, label = ("link", "Полный VLESS") if mode == "vpn" else ("subscription", "Подписка AZ")
        if data.get(field):
            await send_result(message, field, f"{name} · {label}", data)

    async def app_link(self, message, name, app, scope="az"):
        links = await self.call("subscriptions", name, "--app", app, "--access", scope)
        if not links.get(app):
            return False
        if app == "incy":
            # A bare VLESS URI loses the subscription's routing and DNS policy.
            value = links[app]
            parsed = urlsplit(value) if isinstance(value, str) and value.isprintable() else None
            if not parsed or parsed.scheme != "https" or not parsed.hostname:
                return False
        await send_result(message, app, f"{name} · {SUBSCRIPTION_APPS[app]} · {VL_PAGES[scope]}", links)
        return True

    async def default(self, message, name):
        try:
            return await self.app_link(message, name, "happ")
        except RuntimeError:
            # Tools can be upgraded before the server module.
            return await self.happ(message, name)

    async def happ(self, message, name, *, both=False, flags=()):
        # An older CLI rejects this flag instead of exposing its combined feed as AZ.
        links = await self.call("subscriptions", name, *flags, "--happ", "both" if both else "az")
        if not links.get("happ"):
            return False
        label = "Happ · AntiZapret и полный VPN" if both else "Happ · только AntiZapret"
        await send_result(message, "happ", f"{name} · {label}", links)
        return True

    async def xhttp(self, c, op, name, info=None, *, tls=False, parent=None):
        nav = kb([back("vl:download:" + name)])
        info = info or await self.call("settings")
        flag, prefix, title = ("--xhttp-tls", "tls-", "XHTTP TLS") if tls else ("--xhttp", "", "XHTTP Reality")
        if not info.get("tls_port" if tls else "xhttp_port"):
            return await self.show(c, "XHTTP выключен. Откройте «Настройки VLESS», чтобы включить его.", nav)
        if op == "xhttp":
            rows = []
            if info.get("base"):
                rows.extend([(label, f"vl:{key}:{name}")] for key, (label, _, _) in VL_XHTTP_LINKS.items())
            rows.extend([(label, f"vl:{key}:{name}")] for key, (label, _) in VL_XHTTP_FILES.items())
            rows = [[(label, action.replace("vl:", "vl:" + prefix, 1)) for label, action in row] for row in rows]
            text = heading("🔐", title, name)
            if not info.get("base"):
                text += "\nДля подписок настройте HTTPS. Сейчас доступны файлы JSON."
            parent = parent or "vl:download:" + name
            return await self.show(c, text, kb(rows + [back(parent)]))
        if op in VL_XHTTP_LINKS:
            label, target, scope = VL_XHTTP_LINKS[op]
            option = "--v2rayng" if target == "v2rayng" and scope != "az" else "--happ"
            links = await self.call("subscriptions", name, flag, option, scope)
            if not links.get(target):
                return await self.show(c, "Подписка XHTTP недоступна. Проверьте HTTPS и пул FakeDNS.", nav)
            await send_result(c.message, target, f"{name} · {label} · {title}", links)
        else:
            _, target = VL_XHTTP_FILES[op]
            if target == "vpn":
                profile = (await self.call("export", name, flag))["vpn"]
            else:
                profile = await self.call("export", name, flag, "--android", target)
            await send_document(c.message, f"xhttp-{prefix}{target}-{name}.json", profile,
                                f"{name} · {title} · {VL_XHTTP_FILES[op][0]}")
        return await finish_delivery(c.message, self.home)

    async def menu(self, c, op, name, info, *, modern, nav):
        apps, _ = info.get("page_policy", (list(VL_APPS), True))
        modes = info.get("enabled_modes", ["az", "vpn"])
        if info.get("hwid"):
            apps = [app for app in apps if app == "happ"]
        incy, amnezia = native_access(info)
        if incy:
            apps = [*apps, "incy"]
        if op == "amnezia":
            rows = [[(TRANSPORTS[k][0] + " · " + VL_PAGES[mode], f"vl:files.{k}.amnezia.{mode}:{name}")]
                    for k in info.get("file_transports", ()) for mode in modes if amnezia]
            hint = ("Выберите транспорт и режим. Ключ импортируется один раз и не обновляется автоматически."
                    if rows else "Ключ недоступен. Проверьте права и режим доступа.")
            return await self.show(c, f"AmneziaVPN · {name}\n{hint}", kb(rows + [back("vl:download:" + name)]))
        if op.startswith("tls-") and op[4:] in XHTTP_ACTIONS:
            return await self.xhttp(c, op[4:], name, tls=True)
        if op in XHTTP_ACTIONS:
            return await self.xhttp(c, op, name)
        tcp_flags = ("--tcp",) if "primary" in info else ()
        if not info.get("tcp", True) and op in TCP_ACTIONS:
            return await self.show(c, "TCP Reality выключен. Откройте список доступных конфигов.", nav)
        if op == "appfull":
            rows = [[(f"{SUBSCRIPTION_APPS[app]} · {VL_PAGES[scope]}", f"vl:app-{app}-{scope}:{name}")]
                    for scope in ("both", "vpn") for app in ("happ", "v2rayng", "incy") if app in apps
                    and "vpn" in modes and (scope == "vpn" or "az" in modes)]
            return await self.show(c, f"Полный VPN · {name}\nВыберите приложение и доступ.",
                              kb(rows + [back("vl:download:" + name)]))
        if op.startswith("app-"):
            app, _, scope = op[4:].partition("-")
            if (app not in SUBSCRIPTION_APPS or scope not in VL_PAGES or (app == "singbox" and scope != "az")
                    or app == "incy" and (not incy or not (scope in modes or scope == "both" and len(modes) == 2))):
                return await self.show(c, "Выберите приложение заново.", nav)
            if not await self.app_link(c.message, name, app, scope):
                return await self.show(c, "Подписка недоступна. Проверьте HTTPS и включённые входы.", nav)
            return await finish_delivery(c.message, self.home)
        if op in ("download", "separate", "tcp"):
            parent = ("vl:download:" if op == "separate" else "vl:user:") + name
            xhttp = False
            settings = {}
            if op in ("download", "separate") and modern:
                try:
                    settings = await self.call("settings")
                    xhttp = bool(settings.get("xhttp_port") or settings.get("tls_port"))
                except RuntimeError:
                    # Keep the original downloads available with older CLI versions.
                    pass
            if op == "download" and (info.get("file_transports") or (settings.get("app_subscriptions") and settings.get("base"))):
                scope = "az" if "az" in modes else "vpn"
                rows = [[(label + " · " + VL_PAGES[scope], f"vl:app-{app}-{scope}:{name}")]
                        for app, label in SUBSCRIPTION_APPS.items() if modes and settings.get("base") and settings.get("app_subscriptions")
                        and app in apps and (app != "singbox" or scope == "az" and settings.get("port"))]
                if rows and len(modes) == 2 and ("happ" in apps or "v2rayng" in apps):
                    rows.append([("С полным VPN", "vl:appfull:" + name)])
                if amnezia and modes:
                    rows.append([("AmneziaVPN · ключ", "vl:amnezia:" + name)])
                if info.get("file_transports"):
                    rows.append([("Все конфиги", "vl:files:" + name)])
                elif len(apps) == len(VL_APPS):
                    rows.append([("Все конфиги", "vl:separate:" + name)])
                rows.append(back(parent))
                return await self.show(c, f"Скачать конфиг · {name}", kb(rows))
            if xhttp:
                choices = [("tcp", "TCP Reality", "tcp", settings.get("port", 1)),
                           ("xhttp", "XHTTP Reality", "xhttp", settings.get("xhttp_port")),
                           ("tls", "XHTTP TLS", "tls-xhttp", settings.get("tls_port"))]
                choices.sort(key=lambda item: item[0] != settings.get("primary"))
                rows = [[(label, f"vl:{action}:{name}")] for _, label, action, enabled in choices if enabled]
                if len(rows) == 1:
                    return await self.xhttp(c, "xhttp", name, settings, tls=bool(settings.get("tls_port")), parent=parent)
                return await self.show(c, f"Скачать конфиг · {name}\nВыберите транспорт. Срок и лимит общие.",
                                  kb(rows + [back(parent)]))
            if op == "tcp":
                parent = "vl:download:" + name
            return await self.show(c, f"Скачать конфиг · {name}\nПодписку можно обновлять в приложении. Ссылка vless:// добавляет один профиль.", kb([
                [("Happ · AntiZapret", "vl:happ:" + name)],
                [("Happ · AntiZapret + полный VPN", "vl:happfull:" + name)],
                [("v2rayNG · AntiZapret", "vl:v2rayng:" + name)],
                [("v2rayNG · AntiZapret с TUN Xray", "vl:v2rayng-tun:" + name)],
                [("sing-box · AntiZapret", "vl:singbox:" + name)],
                [("JSON и ссылка · AntiZapret", "vl:send:" + name)],
                [("Подписка · только полный VPN", "vl:vpnsub:" + name)],
                [("vless:// · полный VPN", "vl:vpnlink:" + name)],
                [("JSON и ссылка · полный VPN", "vl:sendvpn:" + name)],
                back(parent)]))
        if op == "vpnsub":
            links = await self.call("subscriptions", name, "--vpn-only")
            if not links.get("vpn"):
                return await self.show(c, "Подписка недоступна. Проверьте HTTPS-адрес подписок.", nav)
            await send_result(c.message, "vpn", f"{name} · Подписка · полный VPN", links)
            return await finish_delivery(c.message, self.home)
        if op == "vpnlink":
            data = await self.call("export", name, *tcp_flags)
            await send_result(c.message, "link", "Полный VPN · vless://", data)
            return await finish_delivery(c.message, self.home)
        if op in ("send", "sendvpn"):
            await self.export(c.message, name, "vpn" if op == "sendvpn" else "az", flags=tcp_flags)
            return await finish_delivery(c.message, self.home)
        if op in ("happ", "happfull"):
            if not await self.happ(c.message, name, both=op == "happfull", flags=tcp_flags):
                return await self.show(c, "Подписка недоступна. Проверьте HTTPS-адрес --base и пул FakeDNS.", nav)
            return await finish_delivery(c.message, self.home)
        if op in ("v2rayng", "v2rayng-tun", "singbox"):
            links = await self.call("subscriptions", name, *tcp_flags)
            if not links.get(op):
                return await self.show(c, "Подписка недоступна. Проверьте HTTPS-адрес --base и пул FakeDNS.", nav)
            label = {"v2rayng": "v2rayNG · AntiZapret",
                     "singbox": "sing-box · AntiZapret",
                     "v2rayng-tun": "v2rayNG · AntiZapret с TUN Xray"}[op]
            await send_result(c.message, op, f"{name} · {label}", links)
            return await finish_delivery(c.message, self.home)
