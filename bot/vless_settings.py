"""VLESS server settings and administrator-bound previews."""
import html
import re
from urllib.parse import urlsplit
from dataclasses import dataclass
from typing import Callable

import bot_jobs
from bot_keyboard import back, kb


ACTIONS = ("settings", "inputs", "primary", "shared", "save", "field", "keys", "newkeys", "newid", "history", "retire", "cert", "choice", "scope", "future", "everyone")
VL_FIELDS = {
    "xhttp-tls-port": "XHTTP TLS использует домен и сертификат штатной HTTPS-подписки. Укажите её порт или отдельный свободный порт. Для отключения отправьте 0",
    "only-tls": "Порт XHTTP TLS. Можно указать порт штатной подписки. Оба входа REALITY отключатся, прежние профили REALITY перестанут работать",
    "subscription-port": "HTTPS-порт штатной подписки. Прежние порты и ссылки сохранятся",
    "only-tcp": "Порт TCP Reality. После подтверждения XHTTP Reality отключится",
    "only-xhttp": "Порт XHTTP Reality, например 443. После подтверждения все входы TCP Reality отключатся",
    "both-tcp": "Два порта через пробел, сначала TCP Reality, затем XHTTP. Например 443 24443",
    "both-xhttp": "Два порта через пробел, сначала XHTTP, затем TCP Reality. Например 24443 443",
    "xhttp-port": "Укажите отдельный TCP-порт для XHTTP, например 24443. Для отключения отправьте 0. "
                  "После подтверждения VLESS переподключится",
    "happ-az-flag": "Значок AntiZapret в Happ. Отправьте код страны (EE), флаг (🇪🇪) или минус для отключения",
    "happ-vpn-flag": "Значок полного VPN в Happ, подписке и ссылке vless://. Отправьте код страны (RU), флаг (🇷🇺) или минус для отключения",
    "key-days": "Смена ключей REALITY в днях от 1 до 3650, либо 0 для отключения",
    "update-hours": "Интервал обновления подписок в целых часах от 1 до 8760",
    "title": ("Введите новое название до 25 символов. Имя клиента добавится автоматически. "
              "Для возврата к домену отправьте «-»."),
    "host": "Публичный адрес выдачи", "port": "TCP-порт REALITY", "sni": "Домен SNI",
    "sid-days": "Интервал смены Short ID в днях от 1 до 3650, либо 0 для отключения",
}
VL_CLIENT = {"fingerprint": "uTLS обычных профилей", "happ-fingerprint": "uTLS Happ", "sniffing": "Sniffing"}
VL_BACK = "vl:settings"
TRANSPORTS = {"tcp": "TCP REALITY", "xhttp": "XHTTP REALITY", "tls": "XHTTP TLS"}
SHARED = {"on": "выдача на 443, прежние порты работают", "only": "HTTPS только на 443",
          "keep": "раздельная выдача, 443 сохранён", "off": "раздельные порты"}
SNIFFING = {"auto": "Штатный режим", "on": "Включено", "route": "Только маршрутизация", "off": "Выключено"}


def current_value(info, field):
    if field in ("happ-az-flag", "happ-vpn-flag"):
        return info.get("happ_flags", {}).get(field.split("-")[1]) or "нет"
    if field == "subscription-port":
        base = info.get("base")
        return str(urlsplit(base).port or 443) if base else "не настроен"
    if field.startswith(("only-", "both-")):
        return " · ".join(f"{label} {info.get(key) or 'выкл.'}" for label, key in
                          (("TCP", "port"), ("XHTTP", "xhttp_port"), ("TLS", "tls_port")))
    key = "tls_port" if field == "xhttp-tls-port" else field.replace("-", "_")
    value = info.get(key)
    if value is None:
        return "не определено"
    if field in ("sid-days", "key-days"):
        return f"каждые {value} дн." if value else "автосмена выключена"
    if field == "update-hours":
        return f"каждые {value} ч"
    if field == "sniffing":
        return SNIFFING.get(value, "не определено")
    return str(value or "выключен")


def vl_overview(info):
    def names(values):
        return ", ".join(map(str, values)) or "нет"

    reality = bool(info["port"] or info.get("xhttp_port"))
    lines = [f"REALITY · {info['host']} · SNI {info['sni']}" if reality else "REALITY выключен",
             f"TCP Reality · {info['port'] or 'выключен'}",
             f"Прежние порты · {names(info['old_ports'])}",
             f"Прежние SNI · {names(info['old_sni'])}",
             "Happ и INCY" + (" (авто)" if info["automatic_title"] else "") + " · " + info["titles"]["az"] + " · имя клиента",
             "Значок AntiZapret · " + (info.get("happ_flags", {}).get("az") or "нет"),
             "Значок VPN (full) · " + (info.get("happ_flags", {}).get("vpn") or "нет"),
             "v2rayNG с полным VPN · " + info["titles"]["both"],
             f"Обновление подписок · каждые {info['update_hours']} ч",
             f"Клиентов · {info['clients']}",
             "", "Публичный ключ REALITY", info["public_key"],
             (f"Смена ключей каждые {info['key_days']} дн. · {info['next_keys']}" if info["key_days"]
              else "Автосмена ключей выключена"),
             "", "Для новых клиентов",
             f"uTLS · {info['fingerprint']} · Happ {info['happ_fingerprint']}",
             f"Sniffing · {info['sniffing']}", "",
             f"Метка Short ID · {info['sid_label']} · прежних {info['old_ids']} · запас {info['reserve']}",
             (f"Смена каждые {info['sid_days']} дн. · {info['next_rotation']}" if info["sid_days"]
              else "Автосмена Short ID выключена")]
    cert = info.get("certificate")
    if "primary" in info:
        lines.insert(1, "Основной транспорт · " + TRANSPORTS[info["primary"]])
        lines.append("HTTPS подписки · " + (info.get("advertised_base") or info.get("base") or "не настроен"))
    if info.get("base") and info.get("shared_443") in SHARED:
        lines.append("Общий порт · " + SHARED[info["shared_443"]])
    if info.get("tls_port"):
        lines.insert(1, f"XHTTP TLS · TCP {info.get('advertised_tls_port', info['tls_port'])} · домен подписки")
    elif "tls_port" in info and info.get("base"):
        lines.insert(1, "XHTTP TLS · выключен")
    if "xhttp_port" in info:
        port = info["xhttp_port"]
        lines.insert(1, f"XHTTP REALITY · TCP {port}" if port else "XHTTP REALITY · выключен")
    if cert:
        lines.extend(["", "HTTPS подписки · " + (cert["domain"] or "не настроен")])
        if cert["managed"]:
            lines.extend(["Срок · " + (cert["expires"] or "не определён"),
                          "Автопродление · " + ("включено" if cert["automatic"] else "проверьте Certbot")])
        else:
            lines.append("Нет сертификата под управлением установщика.")
    lines.extend(info.get("notes", []))
    if info.get("result"):
        lines.append(info["result"])
    return html.escape("\n".join(lines))


@dataclass(frozen=True)
class Settings:
    call: Callable
    show: Callable
    field_state: object
    hub: bool

    async def preview(self, message, *args):
        report = await self.call("settings", *args, "--prepare", str(message.chat.id))
        rows = []
        if report.get("nonce"):
            rows.append([("Применить в течение 2 минут", "vl:save:" + report["nonce"])])
        else:
            report["result"] = "Изменений нет."
        await message.answer("<b>План VLESS</b>\n" + vl_overview(report), parse_mode="HTML",
                             reply_markup=kb(rows + [back(VL_BACK)]))

    async def input(self, m, state):
        key = (await state.get_data()).get("field")
        await state.clear()
        if key not in VL_FIELDS:
            return
        try:
            value = m.text.strip()
            if key == "only-tls":
                if not 1 <= int(value) <= 65535:
                    raise ValueError("Проверьте порт")
                return await self.preview(m, "--port", "0", "--xhttp-port", "0", "--xhttp-tls-port", str(int(value)), "--primary", "tls")
            if key.startswith(("only-", "both-")):
                primary = key.split("-")[1]
                ports = list(map(int, value.split()))
                if len(ports) != (2 if key.startswith("both-") else 1) or not all(1 <= n <= 65535 for n in ports):
                    raise ValueError("Проверьте порты")
                tcp, xp = (ports + [0])[:2]
                if primary == "xhttp":
                    tcp, xp = xp, tcp
                return await self.preview(m, "--port", str(tcp), "--xhttp-port", str(xp), "--primary", primary)
            await self.preview(m, "--" + key + "=" + ("" if key == "title" and value == "-" else value))
        except (ValueError, RuntimeError, OSError):
            await m.answer("Введите код страны, флаг или минус." if key in ("happ-az-flag", "happ-vpn-flag") else
                           "План не готов. Проверьте значение, доступность SNI и занятость порта.",
                           reply_markup=kb([back(VL_BACK)]))

    async def menu(self, c, state, op, value):
        nav = kb([back(VL_BACK)])
        if op == "settings":
            info = await bot_jobs.shared_read(self.call, "settings")
            xhttp = []
            if "xhttp_port" in info:
                status = f"порт {info['xhttp_port']}" if info["xhttp_port"] else "выключен"
                xhttp = [[("XHTTP · " + status, "vl:field:xhttp-port")]]
            if "primary" in info:
                xhttp.insert(0, [("Входы и основной транспорт", "vl:inputs")])
                if info.get("base"):
                    if "shared_443" in info:
                        xhttp.append([("Общий порт 443", "vl:shared")])
                    xhttp.append([("Порт HTTPS-подписки", "vl:field:subscription-port")])
                    if "tls_port" in info:
                        xhttp.append([("XHTTP TLS · свой домен", "vl:field:xhttp-tls-port")])
            return await self.show(c, "<b>Настройки VLESS</b>\n" + vl_overview(info), kb([
                [("Адрес", "vl:field:host"), ("Порт TCP Reality", "vl:field:port"), ("SNI", "vl:field:sni")],
                *xhttp,
                [("uTLS", "vl:choice:fingerprint"), ("uTLS Happ", "vl:choice:happ-fingerprint")],
                [("Sniffing", "vl:choice:sniffing")],
                [("Новый Short ID", "vl:newid"), ("Автосмена", "vl:field:sid-days")],
                [("Ключи REALITY", "vl:keys")],
                [("Значок AntiZapret", "vl:field:happ-az-flag"), ("Значок VPN", "vl:field:happ-vpn-flag")],
                [("Название сервера", "vl:field:title"), ("Интервал", "vl:field:update-hours")],
                [("Статус HTTPS подписки", "vl:cert:status")],
                [("Отключить прежние значения", "vl:history")],
                [("🩺 Диагностика", "vl:doctor")], back("component:list") if self.hub else back("vl:menu")]))
        if op == "inputs":
            if value == "disable-reality":
                return await self.preview(c.message, "--disable-reality")
            info = await bot_jobs.shared_read(self.call, "settings")
            rows = []
            for key, field, title in (("tcp", "port", "TCP Reality"), ("xhttp", "xhttp_port", "XHTTP Reality"),
                                      ("tls", "tls_port", "XHTTP TLS")):
                if info.get(field) and info["primary"] != key:
                    rows.append([("Сделать основным " + title + " без смены портов", "vl:primary:" + key)])
            if info.get("can_disable_reality") and info.get("tls_port") and (info["port"] or info.get("xhttp_port")):
                rows.append([("Отключить REALITY · оставить XHTTP TLS", "vl:inputs:disable-reality")])
            elif "tls_port" in info and info.get("base") and (info["port"] or info.get("xhttp_port")):
                rows.append([("Перейти на XHTTP TLS без REALITY", "vl:field:only-tls")])
            return await self.show(c, "Основной транспорт · " + TRANSPORTS[info["primary"]] + "\n"
                              "Он используется при создании клиента. "
                              "Перед отключением REALITY проверьте XHTTP TLS на своём домене.\n"
                              f"TCP Reality · {info['port'] or 'выключен'}\nXHTTP Reality · {info['xhttp_port'] or 'выключен'}"
                              f"\nXHTTP TLS · {info.get('tls_port') or 'выключен'}\nНастройки REALITY ниже сохраняют вход TLS.",
                              kb(rows + [[("REALITY · только TCP", "vl:field:only-tcp")],
                                         [("REALITY · только XHTTP", "vl:field:only-xhttp")],
                                         [("Оба · основной TCP Reality", "vl:field:both-tcp")],
                                         [("Оба · основной XHTTP", "vl:field:both-xhttp")], back(VL_BACK)]))
        if op == "shared":
            if value in ("on", "only", "keep", "off"):
                return await self.preview(c.message, "--shared-443", value)
            info = await bot_jobs.shared_read(self.call, "settings")
            mode = SHARED.get(info.get("shared_443"), "не определено")
            return await self.show(c, f"Сейчас · {mode}\n\nДля совместной работы с REALITY нужен TCP REALITY на 443 и штатная HTTPS-подписка. Если XHTTP TLS выключен, первый вариант включит его и на порту подписки. "
                              "Домен подписки должен отличаться от всех SNI REALITY. "
                              "Для перехода выберите первый вариант. Закрывайте прежние порты только после обновления клиентов.",
                              kb([[("Выдавать 443 и сохранить старые порты", "vl:shared:on")],
                                  [("Разнести порты и сохранить ссылки на 443", "vl:shared:keep")],
                                  [("Закрыть прежние HTTPS-порты", "vl:shared:only")],
                                  [("Убрать HTTPS-выдачу с 443", "vl:shared:off")], back(VL_BACK)]))
        if op == "primary" and value in ("tcp", "xhttp", "tls"):
            return await self.preview(c.message, "--primary", value)
        if op == "save" and re.fullmatch("[a-f0-9]{32}", value):
            report = await self.call("settings", "--confirm", value, "--admin", str(c.from_user.id))
            bot_jobs.invalidate_reads()
            return await self.show(c, vl_overview(report), nav)
        if op == "field" and value in VL_FIELDS:
            info = await bot_jobs.shared_read(self.call, "settings")
            if value == "title":
                titles = info["titles"]
                current = html.escape(titles.get("current") or titles["az"])
                auto = " (авто)" if info.get("automatic_title") else ""
                prompt = f"<b>Название сервера</b>\nСейчас · <code>{current}</code>{auto}"
                if titles.get("example"):
                    prompt += "\nПример в Happ и INCY · <code>" + html.escape(titles["example"]) + "</code>"
                prompt += "\n\n" + VL_FIELDS[value]
            else:
                prompt = f"Сейчас · <code>{html.escape(current_value(info, value))}</code>\n\n" + VL_FIELDS[value] + ". Введите новое значение."
            await state.set_state(self.field_state)
            await state.update_data(field=value)
            return await self.show(c, prompt, nav)
        if op == "newid":
            return await self.preview(c.message, "--rotate-sid")
        if op == "history":
            info = await bot_jobs.shared_read(self.call, "settings")
            counts = (f"Прежние порты · {len(info.get('old_ports', []))} · SNI · {len(info.get('old_sni', []))} "
                      f"· Short ID · {int(info.get('old_ids', 0))}")
            return await self.show(c, counts + "\nСначала обновите подписки и файлы. Какую группу прежних значений отключить?",
                              kb([[("Порты", "vl:retire:ports"), ("SNI", "vl:retire:sni"),
                                   ("Short ID", "vl:retire:ids")], back(VL_BACK)]))
        if op == "retire" and value in ("ports", "sni", "ids"):
            return await self.preview(c.message, "--retire", value)
        if op == "cert" and value == "status":
            info = await self.call("settings", "--certificate", "status")
            return await self.show(c, vl_overview(info), nav)
        if op == "keys":
            info = await bot_jobs.shared_read(self.call, "settings")
            text = ("<b>Ключи REALITY · X25519</b>\nПубличный ключ\n<code>" + html.escape(info["public_key"])
                    + "</code>\n\nПриватный ключ остаётся на сервере. После смены обновите подписки "
                      "и заново выдайте отдельные файлы. Старые профили перестанут подключаться.")
            return await self.show(c, text, kb([[("Создать новую пару", "vl:newkeys")],
                                           [("Автосмена ключей", "vl:field:key-days")], back(VL_BACK)]))
        if op == "newkeys":
            return await self.preview(c.message, "--rotate-keys")
        field, _, option = value.partition(":")
        if field in VL_CLIENT:
            choices = (("auto", "on", "route", "off") if field == "sniffing"
                       else ("chrome", "firefox", "safari", "ios", "android", "edge"))
            if op == "choice":
                info = await bot_jobs.shared_read(self.call, "settings")
                labels = {"auto": "Штатный режим", "on": "Включить", "route": "Только маршрутизация",
                          "off": "Выключить анализ"}
                buttons = [(labels.get(x, x), "vl:scope:" + field + ":" + x) for x in choices]
                note = " · Android сохраняет восстановление FakeDNS" if field == "sniffing" else ""
                return await self.show(c, VL_CLIENT[field] + note + "\nСейчас · " + html.escape(current_value(info, field)),
                                  kb([buttons[i:i+2] for i in range(0, len(buttons), 2)] + [back(VL_BACK)]))
            if option in choices:
                if op == "scope":
                    return await self.show(c, VL_CLIENT[field] + " · " + option, kb([
                        [("Только новые клиенты", "vl:future:" + value)],
                        [("Новые и существующие", "vl:everyone:" + value)], back(VL_BACK)]))
                if op in ("future", "everyone"):
                    return await self.preview(c.message, "--" + field, option, *(["--existing"] if op == "everyone" else []))
        return await self.show(c, "Откройте настройки заново.", nav)
