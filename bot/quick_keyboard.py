"""Private reply keyboard. Buttons are plain text and carry no authority."""
from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
import logging
import sqlite3
from typing import Any

from aiogram.exceptions import TelegramAPIError

import bot_jobs
from dialog_storage import DialogStorage

CLIENTS = "👥 Клиенты"
REQUESTS = "📨 Заявки"
HOME = "🏠 Главное меню"
MINE = "👤 Мой доступ"
SUPPORT = "💬 Поддержка"
BUTTONS = (CLIENTS, REQUESTS, HOME, MINE, SUPPORT)
Layout = tuple[tuple[str, ...], ...]
_notice: ContextVar[tuple[Any, int, Any] | None] = ContextVar("keyboard_notice", default=None)


def button(message: Any) -> bool:
    return (message.text or "").strip() in BUTTONS


def command() -> Any:
    from aiogram.types import BotCommand
    return BotCommand(command="keyboard", description="Показать или скрыть клавиатуру")


def authorized(bot: Any, method: Any) -> bool:
    """Only our own fixed, private service message, never another send to this chat."""
    scope = _notice.get()
    return bool(scope and scope[0] is bot and scope[2] is method and scope[1] == method.chat_id)


def layout(*, admin: bool, clients: bool, portal: bool, linked: bool) -> Layout:
    if not admin:
        return ((MINE, SUPPORT),) if portal and linked else ()
    first = ((CLIENTS, REQUESTS) if portal else (CLIENTS,)) if clients else ()
    last = (HOME, MINE) if portal and linked else (HOME,)
    return (first, last) if first else (last,)


class Keyboard:
    def __init__(self, bot: Any, storage: DialogStorage, is_admin: Callable[[int], bool],
                 has_clients: Callable[[], bool]) -> None:
        self.bot = bot
        self.storage = storage
        self.is_admin = is_admin
        self.has_clients = has_clients
        self.awaiting_reply: Callable[[int], bool] = lambda uid: False
        # None means temporarily suspended for input. Empty means removed.
        self.sent: OrderedDict[int, Layout | None] = OrderedDict()

    async def _send(self, uid: int, rows: Layout | None, text: str, *, force: bool = False) -> None:
        from aiogram.methods import SendMessage
        from aiogram.types import KeyboardButton, ReplyKeyboardMarkup, ReplyKeyboardRemove

        if not force and uid in self.sent and self.sent[uid] == rows:
            return
        if not bot_jobs.current_visit():
            return
        markup = (ReplyKeyboardMarkup(keyboard=[[KeyboardButton(text=s) for s in row] for row in rows],
                                      resize_keyboard=True, is_persistent=True)
                  if rows else ReplyKeyboardRemove(remove_keyboard=True))
        method = SendMessage(chat_id=uid, text=text, reply_markup=markup, disable_notification=True,
                             protect_content=True)
        # Admin messages still take the normal admin grant check. A client keyboard
        # contains no personal data, links, callbacks, or text supplied by a user.
        token = _notice.set(None if self.is_admin(uid) else (self.bot, uid, method))
        try:
            await self.bot(method, request_timeout=5)
        except (OSError, TelegramAPIError):
            # Never repeat a Telegram send or the action which led to this screen.
            self.sent.pop(uid, None)
            logging.getLogger(__name__).warning("Telegram не подтвердил смену клавиатуры")
            return
        finally:
            _notice.reset(token)
        self.sent[uid] = rows
        self.sent.move_to_end(uid)
        if len(self.sent) > 2048:
            self.sent.popitem(last=False)

    async def pause(self, uid: int) -> None:
        if uid not in self.sent or self.sent[uid]:
            await self._send(uid, None, "⌨️ На время ввода клавиатура скрыта.")

    def paused(self, uid: int) -> bool:
        return uid in self.sent and self.sent[uid] is None

    async def sync(self, uid: int, *, linked: bool | None = None, toggle: bool = False,
                   stale: bool = False, during_input: bool = False) -> None:
        import client_portal
        admin = self.is_admin(uid)
        enabled = client_portal.menu_enabled()
        if linked is None and enabled:
            try:
                personal = await asyncio.wait_for(client_portal._read(self.bot, uid, "mine"), timeout=2)
                linked = bool(personal.get("cards"))
            except (OSError, ValueError):
                # Optional navigation must not block the ordinary management menu.
                linked = False
        if admin != self.is_admin(uid) or not bot_jobs.current_visit():
            return
        rows = layout(admin=admin, clients=admin and self.has_clients(), portal=enabled, linked=bool(linked))
        if not rows:
            if stale or uid in self.sent:
                await self._send(uid, (), "⌨️ Быстрые переходы недоступны. Откройте /start.", force=toggle)
            return
        if not toggle and self.sent.get(uid) == rows:
            return
        try:
            hidden = await self.storage.keyboard_hidden(self.bot.id, uid, toggle=toggle)
        except (OSError, sqlite3.Error):
            logging.getLogger(__name__).warning("Не удалось прочитать или сохранить настройку клавиатуры")
            await self._send(uid, (), "⌨️ Настройка недоступна. Повторите /keyboard позже.", force=toggle)
            return
        if admin != self.is_admin(uid):
            return
        if not hidden and (during_input or self.awaiting_reply(uid)):
            return await self._send(uid, None, "⌨️ Клавиатура появится после ввода.", force=toggle)
        text = ("⌨️ Клавиатура скрыта. Показать — /keyboard" if hidden
                else "⌨️ Быстрые переходы. Скрыть — /keyboard")
        await self._send(uid, () if hidden else rows, text, force=toggle)

    async def middleware(self, handler: Callable[..., Awaitable[Any]], event: Any, data: dict[str, Any]) -> Any:
        """Runs inside the private admin grant and registry feature context."""
        uid = event.from_user.id
        data["shortcuts"] = self
        result = await handler(event, data)
        if not self.is_admin(uid) or not bot_jobs.current_visit():
            return result
        if self.awaiting_reply(uid):
            return result  # The support ForceReply prompt owns the next input.
        if await data["state"].get_state():
            await self.pause(uid)
        elif (self.paused(uid) or getattr(event, "data", "") == "menu:main"
              or (getattr(event, "data", "") or "").startswith("admins:portal:")):
            await self.sync(uid)
        return result
