"""Manual, private reply keyboard. Buttons are plain text and carry no authority."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from contextvars import ContextVar
import logging
import re
import sqlite3
from typing import Any
from weakref import WeakValueDictionary

from aiogram.exceptions import TelegramAPIError

import bot_jobs
from dialog_storage import DialogStorage

CLIENTS = "👥 Клиенты"
REQUESTS = "📨 Заявки"
HOME = "🏠 Главное меню"
MINE = "👤 Мой доступ"
SUPPORT = "💬 Поддержка"
BUTTONS = (CLIENTS, REQUESTS, HOME, MINE, SUPPORT)
SHOW = "⌨️ Показать клавиатуру"
HIDE = "⌨️ Скрыть клавиатуру"
ADMIN_SHOW = "menu:keyboard"
ADMIN_HIDE = "menu:keyboard:hide"
CLIENT_SHOW = "mine:keyboard"
CLIENT_HIDE = "mine:keyboard:hide"
CLIENT_ACTION = re.compile(r"(mine:keyboard(?::hide)?)(?::([0-9]{1,5}))?")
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
        self._changes: WeakValueDictionary[int, asyncio.Lock] = WeakValueDictionary()

    async def button_for(self, uid: int, *, page: int | None = None) -> tuple[str, str]:
        try:
            hidden = await self.storage.keyboard_hidden(self.bot.id, uid)
        except (OSError, sqlite3.Error):
            logging.getLogger(__name__).warning("Не удалось прочитать настройку клавиатуры")
            hidden = True  # Explicit show is safe even if already visible.
        if page is None:
            return (SHOW, ADMIN_SHOW) if hidden else (HIDE, ADMIN_HIDE)
        action = CLIENT_SHOW if hidden else CLIENT_HIDE
        return (SHOW if hidden else HIDE, action + (f":{page}" if page else ""))

    async def admin_menu(self, make_request: Any, bot: Any, method: Any) -> Any:
        """Resolve the shared synchronous main menu for its actual recipient."""
        markup = getattr(method, "reply_markup", None)
        rows = getattr(markup, "inline_keyboard", None)
        uid = getattr(method, "chat_id", None)
        if (markup is not None and isinstance(uid, int) and rows and len(rows[-1]) == 1
                and rows[-1][0].callback_data in (ADMIN_SHOW, ADMIN_HIDE)):
            text, action = await self.button_for(uid)
            control = rows[-1][0].model_copy(update=dict(text=text, callback_data=action))
            method.reply_markup = markup.model_copy(update=dict(inline_keyboard=[*rows[:-1], [control]]))
        return await make_request(bot, method)

    async def request(self, uid: int, *, action: str | None = None) -> None:
        """Only explicit requests send markup. Native input and ForceReply need no bot messages."""
        import client_portal
        async with self._changes.setdefault(uid, asyncio.Lock()):
            if not bot_jobs.current_visit():
                return
            admin = self.is_admin(uid)
            enabled = client_portal.menu_enabled()
            linked = False
            if enabled:
                try:
                    personal = await asyncio.wait_for(client_portal._read(self.bot, uid, "mine"), timeout=2)
                    linked = bool(personal.get("cards"))
                except (OSError, ValueError):
                    # An optional client lookup must not block an administrator's own shortcuts.
                    pass
            if admin != self.is_admin(uid) or not bot_jobs.current_visit():
                return
            rows = layout(admin=admin, clients=admin and self.has_clients(), portal=enabled, linked=linked)
            if not rows:
                return await self.unavailable(uid)
            try:
                hidden = await self.storage.keyboard_hidden(
                    self.bot.id, uid, toggle=action is None,
                    show=action in (ADMIN_SHOW, CLIENT_SHOW), hide=action in (ADMIN_HIDE, CLIENT_HIDE))
            except (OSError, sqlite3.Error):
                logging.getLogger(__name__).warning("Не удалось прочитать или сохранить настройку клавиатуры")
                return await self._send(uid, (), "⌨️ Настройка недоступна. Повторите /keyboard позже.")
            if admin != self.is_admin(uid) or not bot_jobs.current_visit():
                return
            text = ("⌨️ Клавиатура скрыта. Показать — /keyboard" if hidden
                    else "⌨️ Быстрые переходы. Скрыть — /keyboard")
            await self._send(uid, () if hidden else rows, text)

    async def unavailable(self, uid: int) -> None:
        await self._send(uid, (), "⌨️ Быстрые переходы недоступны. Откройте /start.")

    async def _send(self, uid: int, rows: Layout, text: str) -> None:
        from aiogram.methods import SendMessage
        from aiogram.types import KeyboardButton, ReplyKeyboardMarkup, ReplyKeyboardRemove

        markup = (ReplyKeyboardMarkup(keyboard=[[KeyboardButton(text=s) for s in row] for row in rows],
                                      resize_keyboard=True, is_persistent=True)
                  if rows else ReplyKeyboardRemove(remove_keyboard=True))
        method = SendMessage(chat_id=uid, text=text, reply_markup=markup, disable_notification=True,
                             protect_content=True)
        # Bind the exception to the exact non-admin keyboard response, never to the chat.
        token = _notice.set(None if self.is_admin(uid) else (self.bot, uid, method))
        try:
            await self.bot(method, request_timeout=5)
        except (OSError, TelegramAPIError):
            logging.getLogger(__name__).warning("Telegram не подтвердил смену клавиатуры")
        finally:
            _notice.reset(token)
