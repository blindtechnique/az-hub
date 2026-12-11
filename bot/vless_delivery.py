"""Telegram delivery of VLESS profiles, subscriptions and connection pages."""
import asyncio
import html
import io
import json
from pathlib import Path
import tempfile
from urllib.parse import parse_qs, urlsplit

from aiogram.types import FSInputFile
from bot_keyboard import back, kb


VL_PAGES = {"az": "AntiZapret", "both": "AntiZapret + полный VPN", "vpn": "Только полный VPN"}


VL_APPS = {"happ": "Happ", "v2rayng": "v2rayNG", "singbox": "sing-box"}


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
    return (op in TCP_ACTIONS or op in XHTTP_ACTIONS or op in {"connect", "appfull", "download", "separate"}
            or op.startswith("app-") or (op.startswith("connect-") and op[8:] in VL_PAGES)
            or (op.startswith("tls-") and op[4:] in XHTTP_ACTIONS))


def qr_png(value):
    import segno
    image = io.BytesIO()
    segno.make(value, error="m", micro=False).save(image, kind="png", scale=8, border=4)
    return image.getvalue()


async def send_link(message, field, label, value):
    # Telegram keeps the copyable code span when the admin forwards the link.
    text = f"{label}\n<code>{html.escape(value)}</code>"
    if field == "page":
        text = f"{label}\n{html.escape(value)}"
    if field == "singbox":
        url = parse_qs(urlsplit(value).query)["url"][0]
        text = f"{label}\n<code>{html.escape(url)}</code>\n\nОтсканируйте QR-код или добавьте подписку по ссылке."
    await message.answer(text, parse_mode="HTML",
                         disable_web_page_preview=True, protect_content=False)
    with tempfile.TemporaryDirectory() as td:
        path = Path(td, field + ".png")
        try:
            path.write_bytes(await asyncio.to_thread(qr_png, value))
        except (ImportError, OSError, ValueError):
            await message.answer("QR недоступен. Ссылка отправлена выше.")
        else:
            await message.answer_photo(FSInputFile(str(path)), caption=label, protect_content=False)


async def send_document(message, filename, profile):
    with tempfile.TemporaryDirectory() as td:
        path = Path(td, filename)
        path.write_text(json.dumps(profile, indent=2), encoding="utf-8")
        await message.answer_document(FSInputFile(str(path)), protect_content=False)


class Downloads:
    def __init__(self, call, show, home, page_enabled):
        self.call = call
        self.show = show
        self.home = home
        self.page_enabled = page_enabled

    async def page_link(self, message, name, scope):
        if not self.page_enabled():
            return False
        links = await self.call("subscriptions", name, "--page", scope)
        if not links or not links.get("page"):
            return False
        await send_link(message, "page", "Подключение · " + VL_PAGES[scope], links["page"])
        return True

    async def export(self, message, name, mode="az", *, flags=()):
        data = await self.call("export", name, *flags)
        await send_document(message, f"{mode}-{name}.json", data[mode])
        field, label = ("link", "Полный VLESS") if mode == "vpn" else ("subscription", "Подписка AZ")
        if data.get(field):
            await send_link(message, field, label, data[field])

    async def app_link(self, message, name, app, scope="az"):
        links = await self.call("subscriptions", name, "--app", app, "--access", scope)
        if not links.get(app):
            return False
        await send_link(message, app, VL_APPS[app] + " · " + VL_PAGES[scope], links[app])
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
        await send_link(message, "happ", label, links["happ"])
        return True

    async def xhttp(self, c, op, name, info=None, *, tls=False):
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
            text = f"{title} · {name}"
            if not info.get("base"):
                text += "\nДля подписок настройте HTTPS. Сейчас доступны файлы JSON."
            parent = "vl:user:" if sum(bool(info.get(k)) for k in ("port", "xhttp_port", "tls_port")) == 1 and info.get("port") == 0 else "vl:download:"
            return await self.show(c, text, kb(rows + [back(parent + name)]))
        if op in VL_XHTTP_LINKS:
            label, target, scope = VL_XHTTP_LINKS[op]
            option = "--v2rayng" if target == "v2rayng" and scope != "az" else "--happ"
            links = await self.call("subscriptions", name, flag, option, scope)
            if not links.get(target):
                return await self.show(c, "Подписка XHTTP недоступна. Проверьте HTTPS и пул FakeDNS.", nav)
            await send_link(c.message, target, label + " · " + title, links[target])
        else:
            _, target = VL_XHTTP_FILES[op]
            if target == "vpn":
                profile = (await self.call("export", name, flag))["vpn"]
            else:
                profile = await self.call("export", name, flag, "--android", target)
            await send_document(c.message, f"xhttp-{prefix}{target}-{name}.json", profile)
        return await self.home(c.message)

    async def menu(self, c, op, name, info, *, modern, nav):
        if op == "connect":
            rows = [[(label, f"vl:connect-{scope}:{name}")] for scope, label in VL_PAGES.items()]
            return await self.show(c, f"Подключение · {name}\nВыберите доступ для получателя ссылки.",
                              kb(rows + [back("vl:user:" + name)]))
        if op.startswith("connect-") and op[8:] in VL_PAGES:
            if not await self.page_link(c.message, name, op[8:]):
                return await self.show(c, "Этот вариант недоступен. Проверьте HTTPS и включённые входы.",
                                  kb([back("vl:connect:" + name)]))
            return await self.home(c.message)
        if op.startswith("tls-") and op[4:] in XHTTP_ACTIONS:
            return await self.xhttp(c, op[4:], name, tls=True)
        if op in XHTTP_ACTIONS:
            return await self.xhttp(c, op, name)
        tcp_flags = ("--tcp",) if "primary" in info else ()
        if not info.get("tcp", True) and op in TCP_ACTIONS:
            return await self.show(c, "TCP Reality выключен. Откройте список доступных конфигов.", nav)
        if op == "appfull":
            rows = [[(f"{VL_APPS[app]} · {VL_PAGES[scope]}", f"vl:app-{app}-{scope}:{name}")]
                    for scope in ("both", "vpn") for app in ("happ", "v2rayng")]
            return await self.show(c, f"Полный VPN · {name}\nВыберите приложение и доступ.",
                              kb(rows + [back("vl:download:" + name)]))
        if op.startswith("app-"):
            app, _, scope = op[4:].partition("-")
            if app not in VL_APPS or scope not in VL_PAGES or (app == "singbox" and scope != "az"):
                return await self.show(c, "Выберите приложение заново.", nav)
            if not await self.app_link(c.message, name, app, scope):
                return await self.show(c, "Подписка недоступна. Проверьте HTTPS и включённые входы.", nav)
            return await self.home(c.message)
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
            if op == "download" and settings.get("app_subscriptions") and settings.get("base"):
                rows = [[(label + " · AntiZapret", f"vl:app-{app}-az:{name}")]
                        for app, label in VL_APPS.items() if app != "singbox" or settings.get("port")]
                rows += [[("С полным VPN", "vl:appfull:" + name)],
                         [("Отдельный транспорт и файлы", "vl:separate:" + name)], back(parent)]
                return await self.show(c, f"Подписка · {name}\nВыберите приложение. Транспорт можно переключать внутри подписки.", kb(rows))
            if xhttp:
                choices = [("tcp", "TCP Reality", "tcp", settings.get("port", 1)),
                           ("xhttp", "XHTTP Reality", "xhttp", settings.get("xhttp_port")),
                           ("tls", "XHTTP TLS", "tls-xhttp", settings.get("tls_port"))]
                choices.sort(key=lambda item: item[0] != settings.get("primary"))
                rows = [[(label, f"vl:{action}:{name}")] for _, label, action, enabled in choices if enabled]
                if len(rows) == 1:
                    return await self.xhttp(c, "xhttp", name, settings, tls=bool(settings.get("tls_port")))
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
            await send_link(c.message, "vpn", "Подписка · полный VPN", links["vpn"])
            return await self.home(c.message)
        if op == "vpnlink":
            data = await self.call("export", name, *tcp_flags)
            await send_link(c.message, "link", "Полный VPN · vless://", data["link"])
            return await self.home(c.message)
        if op in ("send", "sendvpn"):
            await self.export(c.message, name, "vpn" if op == "sendvpn" else "az", flags=tcp_flags)
            return await self.home(c.message)
        if op in ("happ", "happfull"):
            if not await self.happ(c.message, name, both=op == "happfull", flags=tcp_flags):
                return await self.show(c, "Подписка недоступна. Проверьте HTTPS-адрес --base и пул FakeDNS.", nav)
            return await self.home(c.message)
        if op in ("v2rayng", "v2rayng-tun", "singbox"):
            links = await self.call("subscriptions", name, *tcp_flags)
            if not links.get(op):
                return await self.show(c, "Подписка недоступна. Проверьте HTTPS-адрес --base и пул FakeDNS.", nav)
            label = {"v2rayng": "v2rayNG · AntiZapret",
                     "singbox": "sing-box · AntiZapret",
                     "v2rayng-tun": "v2rayNG · AntiZapret с TUN Xray"}[op]
            await send_link(c.message, op, label, links[op])
            return await self.home(c.message)
