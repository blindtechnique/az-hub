"""Telegram menus for installed components and optional component installation."""
import asyncio
from dataclasses import dataclass
import html
import json
from pathlib import Path
import re
import secrets
import subprocess
import time

from bot_keyboard import approval_hint, back, kb


COMPONENTS = {
    "awg2": "AmneziaWG 2.0",
    "awg31": "AmneziaWG 3.1",
    "vless": "VLESS Reality",
    "page": "Страница подключения",
    "home": "Заглушка",
}


def page_has_base():
    try:
        return bool(json.loads(Path("/etc/az-hub/page.json").read_bytes()).get("base"))
    except (OSError, ValueError, AttributeError):
        return False


def home_installed():
    try:
        style = json.loads(Path("/etc/az-hub/appearance.json").read_bytes())
        return bool(style.get("site") or style.get("public"))
    except (OSError, ValueError):
        return False


@dataclass(frozen=True)
class Inventory:
    standalone: bool
    awg2: bool
    third_version: str
    parallel31: bool
    vless: bool
    hub: bool
    page: bool
    page_configured: bool
    home: bool
    wireguard: bool
    openvpn: bool
    existing_https: bool = False
    mtproxyl: bool = False

    def buttons(self):
        entries = []
        if not self.standalone:
            entries.append(("⚙️ AntiZapret", "azcfg:menu"))
            if self.openvpn:
                entries.append(("🔒 OpenVPN", "azcfg:openvpn"))
        if self.awg2:
            entries.append(("🛡 AmneziaWG 2.0", "component:2"))
        if self.third_version:
            entries.append(("🛡 AmneziaWG " + self.third_version, "component:3"))
        if self.parallel31:
            entries.append(("🛡 AmneziaWG 3.1", "parallel31:show"))
        if self.vless:
            entries.append(("🔐 VLESS", "vl:settings" if self.hub else "vl:menu"))
        if self.mtproxyl is True:
            entries.append(("✈️ MTProxyL", "component:mtproxyl"))
        if self.page or self.page_configured:
            entries.append(("🌐 Страница подключения", "component:page"))
        if self.home:
            entries.append(("🏠 Заглушка", "component:home"))
        return entries

    def missing(self):
        present = dict(awg2=self.awg2, awg31=self.parallel31 or self.third_version == "3.1",
                       vless=self.vless, page=self.page, home=self.home)
        return [kind for kind in COMPONENTS if not present[kind]]


_mtproxyl_claim = asyncio.Lock()


async def mtproxyl(c, state, action, installed, *, call, show):
    target = "component:mtproxyl"
    nav = back("component:list")
    title = "✈️ <b>MTProxyL</b>\n\n"
    if installed.mtproxyl is not True:
        await state.clear()
        return await show(c, title + "Компонент недоступен.", kb([nav]))
    refresh = [("🔄 Обновить статус", target)]
    site = target + ":site"
    mode = ""
    nonce = secrets.token_hex(12)
    applying = action.startswith(target + ":apply:")
    # Consume the previous ticket before starting any I/O with the worker.
    async with _mtproxyl_claim:
        data = await state.get_data()
        if applying and data.get("mtproxyl_applying") == action:
            return
        pending = data.get("mtproxyl_pending")
        await state.clear()
        await state.update_data(mtproxyl_visit=nonce, mtproxyl_applying=action if applying else None)

    try:
        if action == target:
            result = await call("mtproxyl")
        elif action in (site, site + ":on", site + ":off"):
            mode = action[len(site) + 1:]
            result = await call("mt_selfmask", mode=mode, confirm="")
        elif action == target + ":plan":
            result = await call("adopt_mtproxyl", confirm="")
        elif applying:
            if (not pending or len(pending) != 5 or pending[0] != c.from_user.id or action != target + ":apply:" + pending[1]
                    or time.monotonic() >= pending[2]):
                raise ValueError("Подтверждение устарело. Откройте план заново.")
            mode = pending[4]
            if mode:
                result = await call("mt_selfmask", mode=mode, confirm=pending[3])
            else:
                result = await call("adopt_mtproxyl", confirm=pending[3])
        else:
            raise ValueError("Кнопка устарела. Обновите статус.")
        if (await state.get_data()).get("mtproxyl_visit") != nonce:
            return
        text = html.escape(result["text"])
        if action == site:
            dest = site + ":" + result["mode"] if result["mode"] else site
            rows = [[(result["button"], dest)], back(target)]
        elif applying and mode:
            rows = [back(target)]
        elif action == target + ":plan" or mode:
            ticket = result.get("confirm")
            if not isinstance(ticket, str) or not re.fullmatch("[0-9a-f]{64}", ticket):
                raise ValueError("План недоступен. Обновите статус.")
            text += "\n\nПодтверждение действует 2 минуты." + approval_hint(result.get("approval"))
            await state.update_data(mtproxyl_pending=(c.from_user.id, nonce, time.monotonic() + 120, ticket, mode))
            rows = [[("Подтвердить", target + ":apply:" + nonce)],
                    [("Отмена", site if mode else target)]]
        else:
            rows = [refresh, nav]
            if result.get("can_adopt") is True:
                rows.insert(0, [("Подключить к AZ Hub", target + ":plan")])
            elif result.get("state") == "managed":
                rows.insert(0, [("🌐 Selfmask · заглушка AZ Hub", site)])
    except ValueError as exc:
        if (await state.get_data()).get("mtproxyl_visit") != nonce:
            return
        text, rows = html.escape(str(exc)), [refresh, nav]
    if applying:
        await state.clear()
    return await show(c, title + text, kb(rows))


async def whatsapp(c, state, action, *, call, show):
    target = "component:whatsapp"
    title = "📞 <b>Звонки WhatsApp</b>\n\n"
    nav = [[("Обновить статус", target)], back("component:list")]
    buttons = {"on": "Включить", "off": "Отключить", "prepare": "Скачать пакет"}
    pending = (await state.get_data()).get("calls_pending")
    nonce = secrets.token_hex(8)
    await state.clear()
    await state.update_data(calls_visit=nonce)
    try:
        if action == target:
            result = await call("whatsapp", mode="", confirm="")
            mode = result.get("mode")
            text = html.escape(result["text"])
            if mode in buttons:
                nav.insert(0, [(buttons[mode], target + ":" + mode)])
            if result.get("addon"):
                nav.insert(0, [("Скачать пакет для UDP /21", target + ":prepare")])
        elif action in (target + ":" + mode for mode in buttons):
            mode = action.rsplit(":", 1)[-1]
            result = await call("whatsapp", mode=mode, confirm="")
            ticket = result.get("confirm")
            if not isinstance(ticket, str) or not re.fullmatch("[0-9a-f]{64}", ticket):
                raise ValueError("Нет подтверждения. Обновите статус.")
            if (await state.get_data()).get("calls_visit") != nonce:
                return
            await state.update_data(calls_pending=(c.from_user.id, nonce, time.monotonic() + 120, mode, ticket))
            text = html.escape(result["text"]) + "\n\nПлан действует 2 минуты." + approval_hint(result.get("approval"))
            nav = [[("Подтвердить", target + ":apply:" + nonce)], [("Отмена", target)]]
        else:
            if (not pending or len(pending) != 5 or pending[0] != c.from_user.id
                    or action != target + ":apply:" + pending[1] or time.monotonic() >= pending[2]):
                raise ValueError("Подтверждение устарело. Откройте план заново.")
            loading = pending[3] == "prepare"
            progress = "Скачиваю и проверяю пакет…" if loading else "Переключаю службы и проверяю DCO…"
            await show(c, title + progress, kb([back(target)]))
            result = await call("whatsapp", mode=pending[3], confirm=pending[4])
            text = html.escape(result["text"])
            if loading:
                status = await call("whatsapp", mode="", confirm="")
                text += "\n\n" + html.escape(status["text"])
                if status.get("mode") == "on":
                    nav.insert(0, [(buttons["on"], target + ":on")])
    except ValueError as exc:
        text = html.escape(str(exc))
    if (await state.get_data()).get("calls_visit") == nonce:
        return await show(c, title + text, kb(nav))


async def call_installer(bundle, op, **params):
    def call():
        proc = subprocess.run(
            ["/usr/bin/python3", "-IB", str(bundle)],
            input=json.dumps(dict(params, op=op)),
            text=True,
            capture_output=True,
            check=True,
            timeout=195,
            env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
        )
        return json.loads(proc.stdout)

    try:
        data = await asyncio.to_thread(call)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError("Установщик не ответил. Проверьте результат в разделе «Компоненты».") from None
    if data.get("error"):
        raise ValueError(data["error"])
    return data


async def preview(message, state, kind, value, *, call):
    await state.clear()
    nav = back("component:list")
    nonce = secrets.token_hex(12)
    await state.update_data(component_preview=nonce)
    try:
        plan = await call("plan", kind=kind, value=value)
    except ValueError as exc:
        if (await state.get_data()).get("component_preview") != nonce:
            return
        return await message.answer(html.escape(str(exc)), reply_markup=kb([nav]))
    if (await state.get_data()).get("component_preview") != nonce:
        return
    text = plan.pop("text")
    hint = approval_hint(plan.pop("approval", None))
    await state.update_data(component_pending=(nonce, int(time.time()), plan))
    return await message.answer(
        "🧩 <b>План установки</b>\n\n"
        + html.escape(text)
        + "\n\nДействующие профили сохранятся. При ошибке установленные пакеты и выпущенный сертификат могут остаться."
        + hint,
        parse_mode="HTML",
        reply_markup=kb(
            [
                [("Установить в течение 2 минут", "component:apply:" + nonce)],
                [("Отмена", "component:list")],
            ]
        ),
    )


ENTRY = "component:ingress"
ENTRY_TITLE = "🛡 Ретранслятор и антисканер"
ENTRY_INPUTS = {
    "relay": "Введите публичный IPv4 готового ретранслятора nginx-stream. "
             "Вторым адресом через пробел можно указать IP этого VPN (IPv4 или IPv6).",
    "exclude": "Введите IP, который не нужно учитывать в отчёте. Он заменит прежнее исключение.",
}


async def entry_screen(uid, state, call, mode, value="", ticket=""):
    await state.clear()
    visit = secrets.token_hex(8)
    await state.update_data(entry_visit=visit)
    rows = [back(ENTRY if mode else "component:list")]
    try:
        result = await call("ingress", mode=mode, value=value, confirm=ticket)
        if (await state.get_data()).get("entry_visit") != visit:
            return
        text = html.escape("\n".join(result["lines"]))
        if not mode:
            rows = [[(label, ENTRY + ":" + key)] for key, label in result["choices"]] + rows
        elif mode not in ("report", "ports") and not ticket:
            token = result.get("confirm")
            if not isinstance(token, str) or not re.fullmatch("[0-9a-f]{64}", token):
                raise ValueError("Нет подтверждения. Откройте настройки заново.")
            await state.update_data(entry_plan=(uid, visit, time.monotonic() + 120, mode, value, token))
            text += "\n\nПлан действует 2 минуты." + approval_hint(result.get("approval"))
            rows = [[("Подтвердить", ENTRY + ":apply:" + visit)], [("Отмена", ENTRY)]]
    except ValueError as exc:
        text = html.escape(str(exc))
    if (await state.get_data()).get("entry_visit") == visit:
        return f"<b>{ENTRY_TITLE}</b>\n\n" + text, kb(rows)


async def ingress(c, state, action, *, call, show, input_state):
    uid = c.from_user.id
    mode = "" if action == ENTRY else action.removeprefix(ENTRY + ":")
    if mode in ENTRY_INPUTS:
        await state.clear()
        await state.set_state(input_state)
        await state.update_data(entry_input=(uid, mode, time.monotonic() + 120))
        return await show(c, ENTRY_INPUTS[mode], kb([back(ENTRY)]))
    value = ticket = ""
    if mode.startswith("apply:"):
        plan = (await state.get_data()).get("entry_plan")
        if (not plan or plan[0] != uid or mode != "apply:" + plan[1] or time.monotonic() >= plan[2]):
            return await show(c, "План устарел. Откройте настройки заново.", kb([back(ENTRY)]))
        mode, value, ticket = plan[3:]
    screen = await entry_screen(uid, state, call, mode, value, ticket)
    if screen:
        return await show(c, *screen)


async def typed_input(message, state, *, call, entry_owner=False):
    data = await state.get_data()
    prompt = data.get("entry_input")
    if prompt:
        uid = message.from_user.id
        await state.clear()
        if not entry_owner or uid != prompt[0]:
            return
        value = message.text.strip()
        if not value or len(value) > 64 or not value.isprintable() or time.monotonic() >= prompt[2]:
            return await message.answer("Откройте ввод адреса заново.", reply_markup=kb([back(ENTRY)]))
        screen = await entry_screen(uid, state, call, prompt[1], value)
        if screen:
            return await message.answer(screen[0], parse_mode="HTML", reply_markup=screen[1])
        return
    kind = data.get("component_kind")
    if kind in COMPONENTS:
        value = message.text.strip()
        if kind == "vless":
            if "--disconnect" in value.lower().split():
                return await message.answer("Укажите только адрес и порты. Сборка выбирается отдельно.")
            if data.get("component_selective"):
                value += " --disconnect"
        return await preview(message, state, kind, value, call=call)


def install_action(action):
    return action.startswith(("component:add:", "component:apply:")) or action in (
        "component:status", "component:xray:stable", "component:xray:selective")


async def install(c, state, action, *, owner, inventory, input_state, call, show):
    if not owner:
        return await show(c, "Устанавливать компоненты может владелец или суперадмин.", kb([back()]))
    pending = (await state.get_data()).get("component_pending")
    await state.clear()
    nav = back("component:list")
    try:
        if action.startswith("component:add:") or action in ("component:xray:stable", "component:xray:selective"):
            kind = "vless" if action.startswith("component:xray:") else action.split(":")[-1]
            installed = inventory()
            if kind not in installed.missing():
                raise ValueError("Компонент уже установлен или недоступен.")
            if kind in ("page", "home") and (installed.existing_https or installed.page):
                return await preview(c.message, state, kind, "", call=call)
            if kind == "home":
                prompt = "Введите домен заглушки, например site.example.org. Нужны свободные TCP 443 и TCP 80. Проверю имеющийся сертификат."
            elif kind == "page":
                prompt = (
                    "Введите домен страницы. Порт HTTPS по умолчанию 8443. Пример · vpn.example.org 8443"
                )
            elif kind == "vless":
                if action == "component:add:vless":
                    return await show(c, "🧩 <b>Отзыв доступа VLESS</b>\n\n"
                                      "Штатная сборка запрещает новые подключения. Открытые потоки могут остаться.\n\n"
                                      "Адресная завершает и текущие потоки отозванного клиента. "
                                      "Это предварительная версия, для сборки нужны время и место в /tmp.",
                                      kb([[("Штатная сборка", "component:xray:stable")],
                                          [("Адресное отключение", "component:xray:selective")], nav]))
                await state.update_data(component_selective=action == "component:xray:selective")
                nav = back("component:add:vless")
                prompt = (
                    "Введите домен или IPv4 входа. Порт TCP REALITY по умолчанию 443. "
                    "Действующий HTTPS будет использован автоматически.\n\n"
                    "Пример без нового сайта · vpn.example.org 443\n"
                    "Создать также HTTPS-подписки на своём домене · vpn.example.org 443 8443"
                )
            else:
                prompt = (
                    "Введите домен или IPv4 входа. Два свободных UDP-порта подберутся автоматически. "
                    "Можно указать свои, сначала AntiZapret, затем полный VPN.\n\nПример · vpn.example.org 25001 25002"
                )
            await state.set_state(input_state)
            await state.update_data(component_kind=kind)
            return await show(c, "🧩 <b>" + COMPONENTS[kind] + "</b>\n\n" + prompt, kb([nav]))
        if action.startswith("component:apply:"):
            if (
                not pending
                or action != "component:apply:" + pending[0]
                or not 0 <= time.time() - pending[1] <= 120
            ):
                raise ValueError("Подтверждение устарело. Откройте план заново.")
            await call("start", issued=pending[1], **pending[2])
        elif action != "component:status":
            return
        result = await call("status")
        icon = {"running": "⏳", "ok": "✅", "error": "⚠️"}.get(result["state"], "ℹ️")
        return await show(
            c,
            icon + " " + html.escape(result["message"]),
            kb([[("🔄 Обновить статус", "component:status")], nav]),
        )
    except ValueError as exc:
        return await show(c, html.escape(str(exc)), kb([nav]))


async def menu(c, action, installed, *, owner, bundle, show, home_menu, available=None, portal_settings=False,
               calls_available=False, profile=None, entry_available=False):
    entries = installed.buttons()
    if not owner:
        if action != "component:list":
            return
        rows = [[entry] for entry in entries if entry[1] == "azcfg:menu"]
        return await show(c, "🧩 <b>Компоненты</b>", kb(rows + [back()]))
    if action == "component:list":
        stock = [
            name
            for name, present in (
                ("WireGuard / AmneziaWG 1.5", installed.wireguard),
                ("OpenVPN", installed.openvpn),
            )
            if present
        ]
        text = ["🧩 <b>Компоненты</b>"]
        if stock:
            text.append("Штатные протоколы · " + ", ".join(stock))
        rows = [[entry] for entry in entries]
        if calls_available:
            rows.append([("📞 Звонки WhatsApp", "component:whatsapp")])
        if entry_available:
            rows.append([(ENTRY_TITLE, ENTRY)])
        if portal_settings:
            rows.append([("👤 Клиентское меню", "admins:portal")])
        if available is None:
            available = bundle.is_file()
        if available:
            missing = installed.missing()
            text.append(
                "Перед установкой бот покажет план." if missing else "Все компоненты установлены."
            )
            rows.extend([("➕ " + COMPONENTS[k], "component:add:" + k)] for k in missing)
            rows.append([("📋 Результат установки", "component:status")])
        else:
            text.append(
                "Обновите инструменты из каталога AZ-Hub · <code>bash install.sh --page-tools</code>"
            )
        return await show(c, "\n".join(text), kb(rows + [back()]))
    if action not in {cb for _, cb in entries}:
        return await show(c, "Компонент недоступен.", kb([back("component:list")]))
    if action == "component:home":
        return await home_menu(c)
    if action == "component:page":
        status = "🟢 Выдача включена" if installed.page else "⚪ Новая выдача недоступна"
        text = (
            "🌐 <b>Страница подключения</b>\n"
            + status
            + "\n\nВ карточке клиента откройте «Выдать доступ». "
            "В ссылку войдут только выбранные подключения."
            "\n\nНастройка на сервере из каталога AZ-Hub\n<code>bash install.sh --page</code>"
            "\n\nОтключить новую выдачу и сохранить прежние ссылки\n<code>bash install.sh --page --off</code>"
        )
        rows = [[("🎨 Оформление", "style:menu")], [("💬 Поддержка", "style:support")]]
        return await show(c, text, kb(rows + [back("component:list")]))
    third = action == "component:3"
    suffix = ":3" if third else ""
    version = installed.third_version if third else "2.0"
    rows = [
        [("👁 Текущая обфускация", "obf:show" + suffix)],
        [("🛠 Сменить пресет", "reconf3:preset" if third else "reconf:preset:2")],
        [("🎲 Новые сигнатуры", "obf:regen" + suffix)],
    ]
    if third and version == "3.0" and not installed.parallel31:
        rows.append([("Перейти на 3.1 с заменой конфигов", "obf:31:on")])
    text = "🛡 <b>AmneziaWG " + version + "</b>"
    if profile:
        text += "\n" + html.escape(await profile("3" if third else "2"))
    return await show(c, text, kb(rows + [back("component:list")]))
