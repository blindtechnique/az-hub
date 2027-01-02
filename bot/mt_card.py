"""Manager-only Telegram controls for a single card's MTProxyL account."""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import html
import re
import secrets
import time
from typing import Any

from aiogram.exceptions import TelegramAPIError
from aiogram.types import BufferedInputFile

import bot_jobs
from bot_keyboard import approval_hint, back, kb
from vless_delivery import qr_png

Payload = dict[str, Any]
Handler = Callable[..., Awaitable[Any]]
# The only private value here is the short-lived worker confirmation ticket.
# Do not keep a URL, a QR image or a reply in the FSM, even temporarily.
Step = tuple[str, str, str]
Button = tuple[str, str]
_TITLE = "✈️ <b>MTProxyL</b>\n\n"
_USER = re.compile("[0-9a-f]{16}")
_PAGE = 6
_claim = asyncio.Lock()


def _rows(data: Payload, key: str, nonce: str, *, page: int | None = None,
          planned: Step | None = None, parent: str = "card") -> tuple[str, list[list[Button]], list[Step]]:
    target = "hub:mtp:" + key
    refresh = target if parent == "card" else target + ":" + parent
    steps: list[Step] = []

    def button(label: str, command: str, user: str = "", confirm: str = "") -> Button:
        steps.append((command, user, confirm))
        return label, f"{target}:{nonce}.{len(steps)}"

    text = _TITLE + html.escape(data["text"])
    if planned:
        if not re.fullmatch("[0-9a-f]{64}", planned[2]):
            raise ValueError("План недоступен. Обновите карточку.")
        text += "\n\nПодтверждение действует 2 минуты." + approval_hint(data.get("approval"))
        return text, [[button("Подтвердить", *planned)], [("Отмена", refresh)]], steps

    rows: list[list[Button]] = []
    actions = set(data["actions"])
    if page is not None:
        choices = data["choices"] if "bind" in actions else []
        pages = max(1, (len(choices) + _PAGE - 1) // _PAGE)
        page = min(page, pages - 1)
        if choices:
            text += f"\n\nВыберите пользователя · {page + 1}/{pages}"
        else:
            text += "\n\nСвободных пользователей нет."
        for item in choices[page * _PAGE:(page + 1) * _PAGE]:
            if not _USER.fullmatch(item["id"]):
                raise ValueError("Обновите список пользователей.")
            rows.append([button(item["name"], "bind", item["id"])])
        nav = []
        if page:
            nav.append(button("◀️ Ранее", "choose", str(page - 1)))
        if page + 1 < pages:
            nav.append(button("Далее ▶️", "choose", str(page + 1)))
        if nav:
            rows.append(nav)
        return text, [*rows, back(refresh)], steps

    binding = data.get("binding")
    if binding:
        if not _USER.fullmatch(binding):
            raise ValueError("Обновите привязку пользователя.")
        if "link" in actions:
            text += "\n\nСсылка и QR-код дают доступ к прокси. Отправьте их только этому клиенту."
            rows.append([button("🔗 Ссылка", "link", binding), button("📱 QR-код", "qr", binding)])
        legacy = data.get("legacy")
        for command, label in (("card-on", "Добавить в доступ клиента" if legacy else "⬜ В доступе клиента"),
                               ("card-off", "Скрыть прокси" if legacy else "✅ В доступе клиента"),
                               ("policy-on", "⬜ Срок и блокировки карточки"),
                               ("policy-off", "✅ Срок и блокировки карточки"),
                               ("disable", "⏸ Приостановить доступ"), ("enable", "▶️ Возобновить доступ"),
                               ("unbind", "Отвязать от карточки"), ("delete", "Удалить пользователя")):
            if command in actions:
                rows.append([button(label, command, binding)])
    else:
        if "create" in actions:
            rows.append([button("➕ Создать пользователя", "create")])
        if "bind" in actions and data["choices"]:
            rows.append([button("🔗 Привязать существующего", "choose", "0")])
    rows.extend([[("🔄 Обновить", refresh)], back(f"hub:{parent}:{key}")])
    return text, rows, steps


def _url(link: str) -> str:
    # Match the worker's canonical link verbatim, including an IPv6 server.
    match = re.fullmatch(r"https://t\.me/proxy\?server=[A-Za-z0-9.:-]{1,253}"
                         r"&port=([0-9]{1,5})&secret=[a-fA-F0-9]{32,540}", link)
    if not match or not 1 <= int(match[1]) <= 65535:
        raise ValueError("Некорректная ссылка MTProxyL. Проверьте пользователя.")
    return link


async def menu(c: Any, state: Any, key: str, arg: str, *, call: Handler, show: Handler,
               manager: Callable[[int], bool]) -> Any:
    actor = c.from_user.id
    if not re.fullmatch("[0-9a-f]{20}", key):
        raise ValueError("Откройте карточку заново.")
    target = "hub:mtp:" + key
    parent = arg if arg in ("matrix", "extra") else "card"
    nonce = secrets.token_hex(12)
    # Bind every action to this screen, manager and card. Claim before worker I/O.
    step: Step | None = ("view", "", "")
    async with _claim:
        saved = await state.get_data()
        if arg and parent == "card":
            match = re.fullmatch(r"([0-9a-f]{24})\.([1-9][0-9]?)", arg)
            current = saved.get("mt_screen")
            if (not match or not current or current[:3] != (actor, key, match[1])
                    or current[3] <= time.monotonic() or int(match[2]) > len(current[4])):
                if saved.get("mt_busy") == (actor, key, arg):
                    return
                step = None
            else:
                step = current[4][int(match[2]) - 1]
                if len(current) > 5 and current[5] in ("matrix", "extra"):
                    parent = current[5]
        if step:
            await state.clear()
            await state.update_data(mt_visit=nonce, mt_busy=(actor, key, arg))
    retry = target if parent == "card" else target + ":" + parent
    refresh = kb([[("🔄 Обновить", retry)], back(f"hub:{parent}:{key}")])
    if not step:
        return await show(c, _TITLE + "Кнопка устарела. Обновите статус.", refresh)
    command, user, confirm = step

    async def active() -> bool:
        return (await state.get_data()).get("mt_visit") == nonce and manager(actor)

    async def request(op: str, who: str = "", token: str = "") -> Payload:
        return await call("mt_user", key=key, command=op, user=who, confirm=token)

    page = None
    planned = None
    try:
        if command in ("link", "qr"):
            result = await request("link", user)
            link = _url(result["link"])
            photo = None
            if command == "qr":
                try:
                    from telegram_policy import qr_file
                    photo = qr_file(BufferedInputFile(await asyncio.to_thread(qr_png, link), filename="mtproxyl.png"), link)
                except (ImportError, OSError, ValueError):
                    raise ValueError("Не удалось создать QR-код. Ссылка не отправлена.") from None
            # Recheck the live manager and binding after image generation, before delivery.
            data = await request("view")
            if data.get("binding") != user or "link" not in data["actions"]:
                raise ValueError("Доступ изменился. Обновите карточку.")
            if not await active() or not bot_jobs.current_visit(manager):
                return
            label = "✈️ MTProxyL" + (" · " + result["name"] if result.get("name") else "")
            try:
                if photo is not None:
                    await c.message.answer_photo(photo, caption=label)
                else:
                    await c.message.answer(html.escape(label) + "\n" + html.escape(link), parse_mode="HTML",
                                           disable_web_page_preview=True)
            except (OSError, TelegramAPIError, ValueError):
                raise ValueError("Telegram не подтвердил отправку. Проверьте чат перед повтором.") from None
        elif command == "choose":
            page = int(user)
            data = await request("view")
        else:
            data = await request(command, user, confirm)
            if command != "view" and not confirm:
                planned = command, user, data["confirm"]
        text, rows, steps = _rows(data, key, nonce, page=page, planned=planned, parent=parent)
        async with _claim:
            if not await active():
                return
            await state.update_data(mt_busy=None, mt_screen=(actor, key, nonce, time.monotonic() + 120, steps, parent))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        notice = str(exc) if type(exc) is ValueError else "Не удалось получить ответ. Обновите статус."
        async with _claim:
            if not await active():
                return
            await state.clear()
        return await show(c, _TITLE + html.escape(notice), refresh)
    return await show(c, text, kb(rows))
