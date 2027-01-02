"""Private client views and requests. The admin dispatcher stays admin-only."""
import asyncio
from collections import OrderedDict
from contextvars import ContextVar
from html import escape
import re
import time

from aiogram.exceptions import TelegramAPIError

import bot_admins
import bot_jobs
import quick_keyboard
import registry_reader
from bot_keyboard import back, kb
from client_card import access_reason, access_text, budget_text, card_access, card_bytes, remaining_text, speed_text
from message_format import traffic, utc

_reply = ContextVar("client_reply", default=None)
UNAVAILABLE = "Доступ не подтверждён или данные изменились. Откройте /my или обратитесь к администратору."
EMPTY = "Нет подтверждённых привязок. Попросите приглашение у администратора."
PARTIAL = "Не все серверы ответили. Обновите /my через минуту."
LOCAL_HELP = "💬 Поддержка\n\nПо профилю на другом сервере обратитесь к своему администратору."
LINKED = "✅ Привязка подтверждена. Откройте /my."
BUSY = "Повторите через несколько секунд."
SUPPORT_STALE = ("Обращение недоступно или уже изменилось. Проверьте историю через /my или «Заявки» "
                 "перед повторной отправкой.")
BATCH = 7
# One polling process per bot. Keep the keyboard in sync with /my without
# reading the protected settings database on every admin navigation event.
# This flag only controls visibility. Each operation is authorized by its worker.
_enabled = False


def menu_enabled():
    return bot_admins.isolated() and _enabled


def commands(enabled):
    from aiogram.types import BotCommand
    result = [BotCommand(command="start", description="Меню")]
    if enabled:
        result.append(BotCommand(command="my", description="Мой доступ"))
    result.append(quick_keyboard.command())
    return result


async def startup_commands(bot, owner):
    global _enabled
    try:
        policy = await _read(bot, owner, "settings")
    except (OSError, ValueError):
        policy = {}
    _enabled = policy.get("enabled") is True
    return commands(_enabled)


def _pending(uid):
    return (f"⏳ Приглашение принято. Ваш Telegram ID · <code>{uid}</code>\n"
            "Ожидаем подтверждения администратора.")


CHECK = [[("🔄 Проверить статус", "mine:list:0")]]


async def _read(bot, uid, op, key="", argument=""):
    return await asyncio.to_thread(bot_admins.exchange, uid, "tg-" + op, [bot.id, key, argument])


async def authorized(bot, method):
    """No global allowlist for clients. Permit just this one Telegram method object."""
    if quick_keyboard.authorized(bot, method):
        return True
    scope = _reply.get()
    if scope is None or scope[0] is not method:
        return False
    _, uid, proof = scope
    attachment = {"sendDocument": "file", "sendPhoto": "mt"}.get(method.__api_method__)
    if method.chat_id != uid or (not attachment and method.__api_method__ not in ("sendMessage", "editMessageText")):
        raise bot_admins.Revoked()
    if proof is not None:
        op, key, stamp, *args = proof
        if attachment:
            if op != attachment or len(args) != 1:
                raise bot_admins.Revoked()
        elif op not in ("mine", "card", "devices", "page", "files", "rq-menu", "rq-result",
                         "help-mine", "help-view", "help-list", "help-read") or args:
            raise bot_admins.Revoked()
        current = await _read(bot, uid, op, key, *args)
        if op == "file":
            from client_downloads import matches
            if not matches(method, current):
                raise bot_admins.Revoked()
        if op == "mt":
            from client_downloads import matches_proxy
            if not await asyncio.to_thread(matches_proxy, method, current):
                raise bot_admins.Revoked()
        if not stamp or current.get("stamp") != stamp or not bot_jobs.current_visit():
            raise bot_admins.Revoked()
    else:
        if attachment or method.text not in (UNAVAILABLE, EMPTY, LINKED, BUSY, SUPPORT_STALE, _pending(uid)):
            raise bot_admins.Revoked()
        if method.reply_markup and method.reply_markup != kb(CHECK if method.text == _pending(uid)
                                                              else [back("mine:list:0")]):
            raise bot_admins.Revoked()
    return True


async def _reply_to(bot, uid, text, rows=None, *, message_id=None, proof=None, prompt=False):
    from aiogram.methods import EditMessageText, SendMessage
    from aiogram.types import ForceReply, LinkPreviewOptions

    options = dict(chat_id=uid, text=text, parse_mode="HTML", reply_markup=kb(rows) if rows else None,
                   link_preview_options=LinkPreviewOptions(is_disabled=True))
    if prompt:
        if message_id or rows or not proof or proof[0] not in ("help-mine", "help-view", "help-read"):
            raise bot_admins.Revoked()
        options["reply_markup"] = ForceReply(force_reply=True, input_field_placeholder="Введите сообщение")
    method = (EditMessageText(message_id=message_id, **options) if message_id else
              SendMessage(protect_content=True, **options))
    token = _reply.set((method, uid, proof))
    try:
        result = await bot(method)
        if prompt:
            return result
    finally:
        _reply.reset(token)


def _pages(items, index, prefix):
    start = index * BATCH
    if start >= len(items) and index:
        raise ValueError
    nav = []
    if index:
        nav.append(("←", prefix + str(index - 1)))
    if start + BATCH < len(items):
        nav.append(("→", prefix + str(index + 1)))
    return items[start:start + BATCH], [nav] if nav else []


def _home_buttons(data, hold):
    key = data["handle"]
    inbox = "mine:q:m:" + key
    active = data.get("requests", [])
    devices = ("📱 Устройства", f"mine:devices:{key}:0")
    pending = ("⏳ Посмотреть заявку", inbox)
    maximum = data["device_limit"]
    full = maximum and len(data["devices"]) >= maximum
    rows = []
    if hold:
        kind, label = (("access", "Запросить возобновление") if data.get("paused") else
                       ("term", "Запросить продление") if hold == "общий срок истёк" else
                       ("budget", "Запросить дополнительный трафик"))
        if not data.get("remote"):
            rows.append([pending if kind in active else ("📝 " + label, f"mine:q:k:{key}:{kind}")])
    else:
        if full:
            rows.append([("📱 Управление устройствами", devices[1])])
        # Older readers have no page_proxy flag. Keep the existing page shortcut
        # alongside the proxy when there are no other setup actions.
        setup = (data.get("guide") or data.get("downloads") or data.get("page_router")
                 or (data["page"] and not data.get("page_proxy", data.get("mtproxy"))))
        if setup:
            rows.append([("🚀 Подключиться", "mine:connect:" + key)])
        if data.get("mtproxy"):
            rows.append([("✈️ Прокси для Telegram", f"mine:mt:{key}:{data['mtproxy']}")])
            if data["page"] and not setup:
                rows.append([("🔗 Страница подключения", "mine:page:" + key)])
        elif data.get("page_proxy"):
            rows.append([("✈️ Прокси для Telegram", "mine:proxy:" + key)])
    usage = ("📊 Расход", "mine:usage:" + key)
    rows.append([usage] if full and not hold else [devices, usage])
    if not data.get("remote"):
        if not any(cb == inbox for row in rows for _, cb in row):
            rows.append([pending if active else ("📝 Мои заявки", inbox)])
        rows.append([("💬 Поддержка", "mine:s:mine:" + key)])
    rows.append([("⚙️ Подробнее", "mine:details:" + key), ("🔄 Обновить", "mine:card:" + key)])
    if "menu_index" in data:
        rows.append([("👤 Сменить профиль", "mine:list:" + str(data["menu_index"] // BATCH))])
    return rows


def _card(data, view, index):
    handle = data["handle"]
    title = "👤 <b>" + escape(data["name"][:200]) + "</b>"
    now = time.time()
    budget = data["budget"]
    hold = access_reason(data, now) or ("квота исчерпана" if budget.get("exhausted") and not budget.get("slowed") else "")
    details, states = [], []
    for profile in data["profiles"]:
        reason, date, limit = card_access(profile, now)
        for mode in profile["modes"]:
            disabled = profile.get("disabled_modes", data["disabled"])
            status = hold or reason or ("режим выключен" if mode in disabled else "")
            states.append(status)
            label = profile["label"]
            if len(profile["modes"]) > 1:
                label += " · " + ("AntiZapret" if mode == "az" else "Полный VPN")
            line = ("⏸ " if status else "✅ ") + escape(label)
            if status:
                line += " · " + status
            if profile.get("expires") and profile["service"] != "ovpn":
                line += "\n" + date
            if profile.get("limit_bytes"):
                line += "\n" + limit
            details.append(line)
    if view == "profiles":
        shown, rows = _pages(details, index, f"mine:{view}:{handle}:")
        return "\n\n".join([title, *shown]), rows + [back("mine:details:" + handle)]
    status = ("⏸ Доступ приостановлен · " + hold if hold else
              "❔ Статус части подключений неизвестен" if "статус неизвестен" in states else
              "🟢 Доступен только прокси для Telegram" if all(states) and (data.get("mtproxy") or data.get("page_proxy")) else
              "⏸ Доступ приостановлен" if all(states) else
              "🟡 Доступ открыт частично" if any(states) else "🟢 Доступ открыт")
    count, maximum = len(data["devices"]), data["device_limit"]
    deadline = access_text(data)
    if not data["until"] and any(p.get("expires") and p["service"] != "ovpn" for p in data["profiles"]):
        deadline = "Сроки указаны у протоколов"
    limit = budget.get("limit")
    balance = ("Осталось " + remaining_text(limit, budget.get("used", 0)) + " из " + card_bytes(limit)
               if limit else "Трафик без лимита")
    lines = [title, "", status, "📅 " + deadline, "📊 " + balance,
             f"📱 Устройства · {count}" + (f" из {maximum}" if maximum else "")]
    if budget.get("slowed"):
        lines.append("🚦 Скорость снижена до " + str(budget["throttle"]) + " Мбит/с")
    if view == "card":
        return "\n".join(lines), _home_buttons(data, hold)
    if view == "details":
        lines.append("🚦 " + speed_text(data["speed"]))
        return "\n".join(lines), [[("🔌 Протоколы", "mine:profiles:" + handle + ":0")],
                                  back("mine:card:" + handle)]
    lines = [title, "", budget_text(budget, data.get("quota_checked"))]
    totals = data["traffic"]
    if "down" in totals:
        lines.extend(["", "📊 <b>Трафик</b>", "Всего    " + traffic(totals["down"], totals["up"])])
        if "today_down" in totals and "today_up" in totals:
            lines.append("Сегодня    " + traffic(totals["today_down"], totals["today_up"]))
    return "\n".join(lines), [[("🔄 Обновить", "mine:usage:" + handle)], back("mine:card:" + handle)]


async def _page(bot, uid, key, fragment=""):
    data = await _read(bot, uid, "page", key)
    url = data["url"]
    if fragment and "#" not in url:
        url += "#azhub=" + fragment
        link = f'<a href="{escape(url)}">Открыть страницу подключения</a>'
    else:
        link = "<b>Страница подключения</b>\n" + escape(url)
    return await _reply_to(bot, uid, "🔗 " + link,
                           proof=("page", key, data["stamp"]))


def choices(data, help_menu):
    cards = data["cards"]
    return [card for card in cards if not card.get("remote")] if help_menu else cards


def choose_text(data):
    text = "👤 <b>Мой доступ</b>\n\nВыберите профиль."
    return text + ("\n\n" + PARTIAL if data.get("partial") else "")


async def _client(bot, uid, action, message_id, *, start=False, sender_name="", shortcuts=None):
    if action.startswith(("mine:g:", "mine:connect:", "mine:ways:", "mine:router:", "mine:manual:", "mine:proxy:")):
        import client_guide
        return await client_guide.client(bot, uid, action, message_id)
    if action.startswith("mine:s:"):
        import client_support
        return await client_support.menu(bot, uid, action, message_id, staff=False)
    if action.startswith(("mine:devices:", "mine:h:")):
        import client_hwid
        return await client_hwid.client(bot, uid, action, message_id)
    if action.startswith(("mine:file:", "mine:files:", "mine:mt:")):
        import client_downloads
        return await client_downloads.client(bot, uid, action, message_id)
    if action.startswith("mine:q:"):
        import client_requests
        return await client_requests.menu(bot, uid, action, message_id, sender_name=sender_name)
    if match := re.fullmatch(r"mine:(list|help):([0-9]{1,5})", action):
        result = await _read(bot, uid, "mine")
        if result.get("enabled") is False:
            if start:
                return
            return await _reply_to(bot, uid, UNAVAILABLE, message_id=message_id)
        if not result["cards"] and result.get("partial"):
            return await _reply_to(bot, uid, PARTIAL, CHECK, message_id=message_id, proof=("mine", "", result["stamp"]))
        if not result["cards"] and result.get("waiting"):
            return await _reply_to(bot, uid, "⏳ Администратор ещё не подтвердил привязку.", CHECK,
                                   message_id=message_id, proof=("mine", "", result["stamp"]))
        if not result["cards"] and result.get("intake"):
            if result.get("requests"):
                return await _reply_to(bot, uid, "⏳ Заявка на доступ отправлена.",
                                       [[("Посмотреть заявку", "mine:q:m:-")]], message_id=message_id,
                                       proof=("mine", "", result["stamp"]))
            return await _reply_to(bot, uid, "👤 <b>Мой доступ</b>\n\nМожно запросить первый доступ. "
                                   "Если у вас уже есть профиль, попросите приглашение у администратора.",
                                   [[("📝 Заявка на доступ", "mine:q:m:-")]], message_id=message_id,
                                   proof=("mine", "", result["stamp"]))
        if not result["cards"]:
            return await _reply_to(bot, uid, EMPTY, message_id=message_id)
        if match[1] == "list" and len(result["cards"]) == 1 and not result.get("partial"):
            return await _client(bot, uid, "mine:card:" + result["cards"][0]["handle"], message_id,
                                 shortcuts=shortcuts)
        cards = choices(result, match[1] == "help")
        if not cards:
            return await _reply_to(bot, uid, LOCAL_HELP, [back("mine:list:0")], message_id=message_id,
                                   proof=("mine", "", result["stamp"]))
        page = min(int(match[2]), (len(cards) - 1) // BATCH)
        part, nav = _pages(cards, page, f"mine:{match[1]}:")
        if match[1] == "help":
            if len(cards) == 1:
                import client_support
                return await client_support.menu(bot, uid, "mine:s:mine:" + part[0]["handle"], message_id, staff=False)
            rows = [[(item["name"][:60], "mine:s:mine:" + item["handle"])] for item in part]
            return await _reply_to(bot, uid, "💬 <b>Поддержка</b>\n\nПо какой карточке вопрос?",
                                   rows + nav + [back("mine:list:0")], message_id=message_id,
                                   proof=("mine", "", result["stamp"]))
        rows = [[(item["name"][:60], "mine:card:" + item["handle"])] for item in part]
        if shortcuts:
            nav.append([await shortcuts.button_for(uid, page=page)])
        return await _reply_to(bot, uid, choose_text(result), rows + nav,
                               message_id=message_id, proof=("mine", "", result["stamp"]))
    match = re.fullmatch(r"mine:(card|page|profiles|details|usage):([0-9a-f]{20})(?::([0-9]{1,5}))?", action)
    if not match:
        raise ValueError
    view, key, index = match.groups()
    if view == "page":
        return await _page(bot, uid, key)
    data = await _read(bot, uid, "card", key)
    text, rows = _card(data, view, int(index or 0))
    if view == "card" and shortcuts and "menu_index" not in data:
        rows.append([await shortcuts.button_for(uid, page=0)])
    return await _reply_to(bot, uid, text, rows, message_id=message_id, proof=("card", key, data["stamp"]))


async def _claim(bot, uid, secret):
    result = await _read(bot, uid, "claim", secret)
    try:
        await bot.send_message(result["issuer"], "Клиент открыл приглашение. Сверьте Telegram ID перед подтверждением.",
                               reply_markup=kb([[("Проверить привязку", "hub:tg:" + result["key"])]]))
    except (TelegramAPIError, OSError):
        pass  # The pending request is also visible in the administrator's card.
    await _reply_to(bot, uid, _pending(uid), CHECK)


async def _visit(bot, event, uid, claim, callback, start, *, shortcuts=None):
    message_id = event.message.message_id if callback else None
    if callback:
        await event.answer()
    async with bot_jobs.navigation(uid):
        try:
            if claim:
                return await _claim(bot, uid, claim[1])
            text = "" if callback else (event.text or "").strip()
            if shortcuts and text == "/keyboard":
                return await shortcuts.request(uid)
            if shortcuts and (control := quick_keyboard.CLIENT_ACTION.fullmatch(callback or "")):
                await shortcuts.request(uid, action=control[1])
                if bot_jobs.current_visit():
                    return await _client(bot, uid, "mine:list:" + (control[2] or "0"), message_id,
                                         shortcuts=shortcuts)
                return
            if shortcuts and text in (quick_keyboard.HOME, quick_keyboard.CLIENTS, quick_keyboard.REQUESTS):
                return await shortcuts.unavailable(uid)
            action = "mine:help:0" if text == quick_keyboard.SUPPORT else "mine:list:0"
            return await _client(bot, uid, callback or action, message_id, start=start,
                                 sender_name=event.from_user.full_name, shortcuts=shortcuts)
        except (ValueError, KeyError, OSError):
            if bot_jobs.current_visit():
                await _reply_to(bot, uid, UNAVAILABLE, [back("mine:list:0")] if callback else None,
                                message_id=message_id)


def install(dp, bot, is_admin, *, shortcuts=None, reset=None):
    # Only intercept the narrow personal namespace before the original private_admin filters.
    import client_support
    prompts = client_support.Prompts()
    recent = OrderedDict()
    slots = asyncio.Semaphore(2)

    async def route(handler, event, data):
        callback = getattr(event, "data", None)
        message = getattr(event, "message", None) or event
        user = getattr(event, "from_user", None)
        chat = getattr(message, "chat", None)
        if not user or not chat or chat.type != "private" or user.id != chat.id:
            return
        uid = user.id
        text = (getattr(event, "text", None) or "").strip()
        claim = re.fullmatch(r"/start\s+tg_([A-Za-z0-9_-]{32})", text)
        quick = callback is None and (text in quick_keyboard.BUTTONS or text == "/keyboard")
        if quick and (user.is_bot or getattr(message, "business_connection_id", None)
                      or getattr(message, "forward_origin", None) or getattr(message, "via_bot", None)):
            return
        personal = quick and (text in (quick_keyboard.MINE, quick_keyboard.SUPPORT) or not is_admin(uid))
        replying = (callback is None and not quick and text not in ("/my", "/start") and not claim
                    and client_support.is_reply(bot, message))
        if callback is not None and callback.startswith(("mine:", "rq:s:")):
            if (getattr(getattr(message, "from_user", None), "id", None) != bot.id
                    or not any(b.callback_data == callback for row in getattr(
                        getattr(message, "reply_markup", None), "inline_keyboard", []) for b in row)):
                return
        elif not personal and not replying and text != "/my" and not claim and not (text == "/start" and not is_admin(uid)):
            if ((quick or callback or text.startswith("/")) and text != "/keyboard"
                    and callback not in (quick_keyboard.ADMIN_SHOW, quick_keyboard.ADMIN_HIDE)):
                prompts.cancel(uid)
            if is_admin(uid):
                return await handler(event, data)
            return
        if (user.is_bot or getattr(message, "business_connection_id", None)
                or getattr(message, "forward_origin", None) or getattr(message, "via_bot", None)):
            return
        if not replying and text != "/keyboard" and not quick_keyboard.CLIENT_ACTION.fullmatch(callback or ""):
            prompts.cancel(uid)
        if callback and callback.startswith("rq:s:"):
            if is_admin(uid):
                with prompts.active():
                    return await handler(event, data)
            return
        now = time.monotonic()
        update_id = getattr(data.get("event_update"), "update_id", None)
        last, since, count = recent.get(uid, (None, now, 0))
        if now - since >= 3:
            since, count = now, 0
        if (update_id is not None and last == update_id) or count >= 10:
            return
        recent[uid] = (update_id, since, count + 1)
        recent.move_to_end(uid)
        if len(recent) > 1024:
            recent.popitem(last=False)
        try:
            try:
                await asyncio.wait_for(slots.acquire(), timeout=3)
            except TimeoutError:
                if callback:
                    await event.answer(BUSY)
                elif claim or text == "/my":
                    await _reply_to(bot, uid, BUSY)
                return
            try:
                if replying:
                    async with bot_jobs.navigation(uid):
                        await prompts.receive(bot, uid, message, is_admin)
                else:
                    if reset and is_admin(uid) and (personal or text == "/my"):
                        await reset(uid, data["state"])
                    with prompts.active():
                        await _visit(bot, event, uid, claim, callback, text == "/start", shortcuts=shortcuts)
            finally:
                slots.release()
        except (TelegramAPIError, OSError):
            return  # Do not retry a claim or a send with an unknown outcome.

    dp.message.outer_middleware(route)
    dp.callback_query.outer_middleware(route)


async def _admin(c, panel, op, key="", rev=""):
    return await asyncio.to_thread(bot_admins.personal, c.from_user.id, "tg-" + op,
                                   [panel.bot.id, key, rev])


def approval_hint(policy):
    missing = policy.get("approval_missing")
    if missing is None:
        return "\n\nПроверьте подтверждения в консоли сервера через <code>az-hub --approval status</code>."
    if not missing:
        return "\n\nПодтверждение через SSH включено для всех категорий."
    commands = [f"<code>az-hub --approval {alias}:on</code>" for alias in ("roles", "restore") if alias in missing]
    if commands:
        tip = ("Рекомендуем подтверждать смену ролей и восстановление через SSH. "
               "Выполните на сервере от root\n" + "\n".join(commands))
    else:
        tip = ("Смена ролей и восстановление уже защищены. Можно добавить обновления и установку компонентов "
               "командой <code>az-hub --approval on</code> от root.")
    return ("\n\n🔐 " + tip + "\nДля выбранных действий из Telegram понадобится доступ к консоли. "
            "Обычные заявки клиентов не изменятся.")


async def settings(c, action, panel):
    global _enabled
    if c.from_user.id != panel.owner or not panel.private_admin(c):
        return
    try:
        if action != "admins:portal":
            match = re.fullmatch(r"admins:portal:(enable|disable|intake-on|intake-off):([0-9a-f]{20})", action)
            if not match:
                raise ValueError
            policy = await _admin(c, panel, match[1], rev=match[2])
        else:
            policy = await _admin(c, panel, "settings")
    except (OSError, ValueError):
        return await panel.show(c, "Откройте настройки заново.", kb([back("component:list")]))
    _enabled = enabled = policy["enabled"]
    warning = ""
    if action.startswith(("admins:portal:enable:", "admins:portal:disable:")):
        try:
            await panel.bot.set_my_commands(commands(enabled))
        except (OSError, TelegramAPIError):
            warning = "\n\nНастройки сохранены. Telegram не обновил меню команд. Повторим при запуске бота."
    label, op = ("Выключить", "disable") if enabled else ("Включить", "enable")
    text = ("👤 <b>Клиентское меню</b> · " + ("включено" if enabled else "выключено") +
            "\n\nВ карточке клиента откройте «Telegram» и передайте приглашение лично. "
            "После вашей проверки клиент увидит свой доступ через /my. Права администраторов сохраняются."
            "\n\nПри выключении приглашения отменяются. Подтверждённые привязки сохраняются до повторного включения.")
    rows = [[(label, f"admins:portal:{op}:" + policy["revision"])]]
    if not enabled or action.startswith("admins:portal:enable:"):
        text += approval_hint(policy)
    if enabled:
        intake = policy["intake"]
        text += ("\n\nПервый доступ без приглашения · " + ("включён" if intake else "выключен") +
                 "\nЕсли включить, любой пользователь сможет подать заявку через /start в личном чате. "
                 "Профиль создаётся только после одобрения администратором. "
                 "Привязанные клиенты могут подавать заявки независимо от этой настройки.")
        rows.append([(("✅" if intake else "⬜") + " Первый доступ",
                      "admins:portal:intake-" + ("off:" if intake else "on:") + policy["revision"])])
    return await panel.show(c, text + warning, kb(rows + [back("component:list")]))


async def typed_id(m, state, draft, panel):
    if not panel.private_admin(m) or bot_admins.request_actor() != m.from_user.id:
        return
    key, revision = draft
    base = "hub:tg:" + key
    value = m.text.strip()
    if (not re.fullmatch("[1-9][0-9]{0,15}", value) or int(value) >= 2**52 or int(value) == panel.bot.id):
        return await m.answer("Введите числовой Telegram ID человека. @Имя, номер телефона и ID группы не подходят.",
                              reply_markup=kb([back(base)]))
    try:
        plan = await _admin(m, panel, "id-plan", key, revision + ":" + value)
    except (ValueError, OSError):
        await state.clear()
        return await m.answer("Права или карточка изменились. Проверьте привязку заново.",
                              reply_markup=kb([back(base)]))
    target = plan["uid"]
    label = await panel.label(target)
    if (await state.get_data()).get("telegram_target") != draft:
        return
    known = "\n" + escape(label[:120]) if label != f"Telegram ID {target}" else ""
    text = (f"💬 <b>{escape(plan['name'][:200])}</b> · Telegram\n\nTelegram ID · <code>{target}</code>{known}"
            "\n\nСверьте ID с клиентом. В /my будут видны карточка, расход, заявки и поддержка."
            " Страницу, файлы и прокси можно выдать отдельно после привязки."
            "\n\nПодтвердите в течение 2 минут.")
    callback = key + ":id-bind:" + plan["ticket"]
    await state.clear()
    await state.update_data(telegram_confirm=callback)
    return await m.answer(text, parse_mode="HTML", disable_web_page_preview=True,
                          reply_markup=kb([[("Привязать по ID", "hub:tg:" + callback)], [("Отмена", base)]]))


async def visible_delivery(c, panel, key):
    if not panel.private_admin(c):
        raise PermissionError
    data = await _admin(c, panel, "status", key, "preview")
    return data["visible"] if data.get("enabled") else ["Клиентское меню выключено."]


async def admin_card(c, key, arg, panel, *, approved_uid=None, state=None, input_state=None):
    if not panel.private_admin(c):
        return
    base = "hub:tg:" + key
    to_card = back("hub:give:" + key)
    if arg == "give":
        arg = ""
    action, _, revision = arg.partition(":")
    if action == "id":
        info = await _admin(c, panel, "status", key)
        if (state is None or not info.get("complete") or info.get("uid") or info.get("expires")
                or info["revision"] != revision):
            raise ValueError("Карточка изменилась. Откройте Telegram заново.")
        await state.set_state(input_state)
        await state.update_data(telegram_target=(key, revision))
        return await panel.show(c, "Пришлите числовой Telegram ID клиента для карточки «"
                                + escape(info["name"][:200]) + "». Сначала сверьте ID с клиентом.",
                                kb([back(base)]))
    if action == "invite":
        try:
            name = (await panel.bot.me()).username
        except (TelegramAPIError, OSError):
            name = None
        if not name or not re.fullmatch("[a-zA-Z0-9_]+", name):
            raise ValueError("Не удалось получить имя бота. Повторите позже.")
        invite = await _admin(c, panel, action, key, revision)
        url = f"https://t.me/{name}?start=tg_" + invite["invitation"]
        text = ("💬 <b>Одноразовое приглашение</b>\n\n" + url + "\n\nДо " + utc(invite["expires"]) +
                "\nПередайте клиенту только ссылку. После запуска бота сверьте Telegram ID и подтвердите привязку.")
        return await panel.show(c, text, kb([[("Проверить привязку", base)], to_card]))
    previews = ("ask-unlink", "ask-follow", "ask-unfollow", "ask-hwid")
    if action and action not in previews:
        # A stale per-page consent must never become consent to the whole card.
        if action not in ("approve", "approve-follow", "follow", "unfollow", "id-bind",
                          "unlink", "cancel", "hwid-on", "hwid-off"):
            raise ValueError("Откройте карточку заново.")
        result = await _admin(c, panel, action, key, revision)
        if result.get("notify"):
            try:
                await _reply_to(panel.bot, result["notify"], LINKED)
            except (OSError, TelegramAPIError):
                pass  # The account is already linked. Do not retry the operation.
    info = await _admin(c, panel, "status", key)
    if not info.get("enabled"):
        return await panel.show(c, "Клиентское меню выключено. Владелец может включить его "
                                "в «Компоненты → Клиентское меню».", kb([to_card]))
    if approved_uid is not None:
        if info.get("uid") != approved_uid:
            raise ValueError("Привязка изменилась. Откройте карточку заново.")
        if info.get("can_follow") and not info.get("follows_card"):
            action, revision = "ask-follow", info["revision"]
    lines = ["💬 <b>" + escape(info["name"][:200]) + "</b> · Telegram", ""]
    rows = []

    def button(title, op):
        rows.append([(title, f"{base}:{op}:" + info["revision"])])

    uid = info.get("uid") or info.get("candidate")
    if uid:
        # Never use the displayed name to choose the account.
        label = await panel.label(uid)
        lines.append(f"Telegram ID · <code>{uid}</code>")
        if label.startswith("@") and re.fullmatch("@[A-Za-z0-9_]+", label):
            lines.append(label)
    candidate = not info.get("uid") and info.get("candidate") and info["issuer"] == c.from_user.id
    current = [label for field, label in (("allowed", "страница"), ("downloads", "файлы"),
                                          ("mtproxy", "прокси")) if info.get(field)]
    if action in previews:
        page = 0
        if action == "ask-follow" and ":" in revision:
            revision, _, index = revision.partition(":")
            if not re.fullmatch(r"[0-9]{1,4}", index):
                raise ValueError("Откройте карточку заново.")
            page = int(index)
        if revision != info["revision"] or not (info.get("uid") or (action == "ask-follow" and candidate)):
            raise ValueError("Привязка изменилась. Откройте карточку заново.")
        if action == "ask-hwid":
            lines.append("\nРазрешить сброс HWID подписки VLESS в /my? Один сброс за 24 часа на всю карточку. "
                         "Следующее приложение с прежней ссылкой сможет занять привязку. "
                         "Скачанные ключи продолжат работать.")
            button("Разрешить сброс HWID", "hwid-on")
        elif action == "ask-unlink":
            lines.append("\nЗакрыть доступ через бота? Уже полученные ссылки и ключи продолжат работать.")
            button("Подтвердить отвязку", "unlink")
        elif action == "ask-unfollow":
            lines.append("\nЗакрыть выдачу в /my? Привязка, статистика и заявки сохранятся. "
                         "Уже полученные ссылки и ключи продолжат работать.")
            button("Подтвердить закрытие", "unfollow")
        elif info.get("can_follow") and not info.get("follows_card"):
            lines.append("\n<b>Что получит клиент</b>")
            if candidate:
                lines.append("Сверьте Telegram ID с клиентом перед привязкой.")
            if current:
                lines.append("Сейчас в /my · " + ", ".join(current))
            # Never truncate a grant list at Telegram's message limit.
            summary = info["access_summary"]
            parts, nav = _pages(summary, page, f"{base}:ask-follow:{revision}:")
            lines.extend(escape(item) for item in parts)
            rows.extend(nav)
            if (page + 1) * BATCH < len(summary):
                lines.append("\nПроверьте остальные права на следующем экране.")
            else:
                lines.append("\nИзменения подключений и приложений в карточке будут действовать и в /my.")
                button("Привязать и выдать доступ" if candidate else "Подтвердить выдачу",
                       "approve-follow" if candidate else "follow")
        else:
            raise ValueError("Доступ изменился. Откройте карточку заново.")
        return await panel.show(c, "\n".join(lines), kb(rows + [back(base)]))
    if info.get("access_unavailable"):
        lines.append("\nНе удалось проверить выдачу. Откройте карточку позже.")
    elif info.get("manager_required"):
        lines.append("\nДоступ с прокси может выдать владелец или суперадминистратор.")
    if info.get("uid"):
        lines.append("\n✅ Привязка подтверждена · /my")
        if info.get("follows_card"):
            lines.append("Доступ по карточке включён.")
            if not info.get("access_unavailable") and not info.get("manager_required"):
                if info.get("sync_required"):
                    lines.append("Для выдачи страницы в /my синхронизируйте её с карточкой. "
                                 "Права прежней ссылки сохранены.")
                    rows.append([("🔗 Страница подключения", "hub:sharing:" + key + ":tg")])
                elif not info.get("shared") and registry_reader.features().get("page"):
                    lines.append("Для импорта в приложения создайте страницу подключения.")
                    rows.append([("🔗 Страница подключения", "hub:sharing:" + key + ":tg")])
        elif not info.get("access_unavailable"):
            if info.get("legacy_access"):
                lines.append("Прежняя выдача в /my · " + (", ".join(current) or "временно недоступна"))
            else:
                lines.append("Выдача в /my выключена.")
            if info.get("can_follow"):
                button("Доступ по карточке", "ask-follow")
        if info.get("follows_card") or info.get("legacy_access"):
            button("Закрыть выдачу в /my", "ask-unfollow")
        if info.get("hwid_reset"):
            button("✅ Сброс HWID · разрешён", "hwid-off")
        else:
            button("⬜ Сброс HWID · запрещён", "ask-hwid")
        button("Отвязать аккаунт Telegram", "ask-unlink")
    elif info.get("expires"):
        lines.append("⏳ Приглашение до " + utc(info["expires"]))
        if candidate:
            lines.append("Сверьте ID с клиентом по известному каналу связи. Имя в Telegram может измениться.")
            if info.get("can_follow"):
                button("Доступ по карточке", "ask-follow")
            button("Привязать без выдачи", "approve")
        elif uid:
            lines.append("Подтвердить может только администратор, выдавший приглашение.")
        else:
            lines.append("Клиент ещё не открыл приглашение.")
        rows.append([("🔄 Проверить", base)])
        button("Отменить приглашение", "cancel")
    elif not info["complete"]:
        lines.append("Проверьте отсутствующие профили перед выдачей приглашения.")
    else:
        lines.append("Аккаунт не привязан. Укажите известный Telegram ID или отправьте приглашение на 15 минут."
                     " В обоих случаях вы подтверждаете привязку.")
        button("Привязать по ID", "id")
        button("Создать приглашение", "invite")
    return await panel.show(c, "\n".join(lines), kb(rows + [to_card]))
