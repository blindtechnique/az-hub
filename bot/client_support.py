"""Private Telegram support. A free-text message is only consumed as an explicit reply."""
import asyncio
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from html import escape
import re
import time
from typing import Any

from aiogram.exceptions import TelegramAPIError

import bot_admins
import bot_jobs
from bot_keyboard import back
import client_portal as portal
from message_format import utc

Rows = list[list[tuple[str, str]]]
Data = dict[str, Any]
CLIENT = "mine:s:"
STAFF = "rq:s:"
PROMPT = "💬 Сообщение по обращению"
STATUS = {"waiting": "⏳ Ожидает ответа", "answered": "✅ Есть ответ", "closed": "Закрыто"}
LABEL = {"super": "Передать суперадмину", "owner": "Передать владельцу"}
TOKEN = r"[a-f0-9]{20}"
REVISION = r"[a-f0-9]{16}"


@dataclass(frozen=True)
class Pending:
    message_id: int
    expires: float
    op: str
    key: str
    revision: str
    context: str = ""


_active: ContextVar["Prompts"] = ContextVar("support_prompts")


def is_reply(bot: Any, message: Any) -> bool:
    parent = getattr(message, "reply_to_message", None)
    return bool(parent and getattr(parent.from_user, "id", None) == bot.id
                and parent.chat.id == message.chat.id and (parent.text or "").startswith(PROMPT))


def prompt_text(value: Data, key: str, op: str, context: str, invalid: bool, target: str) -> str:
    text = PROMPT + (f" №{key[:6]}" if op != "new" else " · "+escape(value["name"]))
    limit = 600
    if context:
        if op != "new":
            raise ValueError
        limit -= len(context.encode("utf-16-le")) // 2 + 1
        text += "\n\nК сообщению будет добавлено\n" + escape(context)
    if invalid:
        text += "\n\nНужен текст без команд и вложений."
    home = "/start" if op == "reply" else "/my"
    text += (f"\n\nОтветьте на это сообщение, чтобы отправить текст {target}. "
             f"До {limit} символов. Не отправляйте пароли, ключи и личные ссылки."
             f"\n\nНа ответ есть 5 минут. Для отмены откройте {home}.")
    return text


class Prompts:
    """Keep only short-lived routing metadata. A restart invalidates all drafts."""

    def __init__(self) -> None:
        self.waiting: OrderedDict[int, Pending] = OrderedDict()

    @contextmanager
    def active(self) -> Iterator[None]:
        token = _active.set(self)
        try:
            yield
        finally:
            _active.reset(token)

    def cancel(self, uid: int) -> None:
        self.waiting.pop(uid, None)

    async def ask(self, bot: Any, uid: int, op: str, key: str, revision: str, *,
                  invalid: bool = False, context: str = "") -> None:
        source = {"new": "mine", "post": "view", "reply": "read"}[op]
        value = await read(bot, uid, source, key)
        if value["revision"] != revision or not revision:
            raise ValueError
        if op == "new":
            if value["limited"] or not value["available"]:
                raise ValueError
            target = "администраторам"
        elif op == "reply":
            if not value["assigned"] or value["state"] != "waiting":
                raise ValueError
            target = "клиенту " + escape(value["name"])
        else:
            if value["state"] != "answered":
                raise ValueError
            target = "администратору"
        text = prompt_text(value, key, op, context, invalid, target)
        sent = await portal._reply_to(bot, uid, text, prompt=True, proof=("help-"+source, key, value["stamp"]))
        if bot_jobs.current_visit():
            self.waiting[uid] = Pending(sent.message_id, time.monotonic()+300, op, key, revision, context)
            self.waiting.move_to_end(uid)
            if len(self.waiting) > 1024:
                self.waiting.popitem(last=False)

    async def receive(self, bot: Any, uid: int, message: Any, is_admin: Callable[[int], bool]) -> None:
        pending = self.waiting.get(uid)
        if not pending or pending.message_id != message.reply_to_message.message_id:
            return await portal._reply_to(bot, uid, portal.SUPPORT_STALE)
        self.cancel(uid)  # Claim before the first await. The worker also consumes the revision.
        staff = pending.op == "reply"
        if pending.expires <= time.monotonic() or (staff and not is_admin(uid)):
            return await portal._reply_to(bot, uid, portal.SUPPORT_STALE)
        body = (message.text or "").strip()
        try:
            content = pending.context + "\n" + body if pending.context else body
            if (not body or body.startswith("/") or len(content.encode("utf-16-le")) > 1200
                    or re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", body)):
                return await self.ask(bot, uid, pending.op, pending.key, pending.revision, invalid=True,
                                      context=pending.context)
            result = await read(bot, uid, pending.op, pending.key, pending.revision+"."+content)
            await notify(bot, result, pending.op)
            if bot_jobs.current_visit():
                await show(bot, uid, staff, "read" if staff else "view", result["id"], None)
        except (OSError, ValueError, KeyError):
            if bot_jobs.current_visit():
                await portal._reply_to(bot, uid, portal.SUPPORT_STALE)


async def with_context(bot: Any, uid: int, handle: str, message_id: int, context: str) -> None:
    """Only an explicit reply to the preview can submit a ticket."""
    data = await read(bot, uid, "mine", handle)
    if not data["available"] or data["limited"] or not data["revision"]:
        return await show(bot, uid, False, "mine", handle, message_id)
    await _active.get().ask(bot, uid, "new", handle, data["revision"], context=context)


async def read(bot: Any, uid: int, op: str, key: str, arg: str = "") -> Data:
    return await portal._read(bot, uid, "help-"+op, key, arg)


async def notify(bot: Any, result: Data, op: str) -> None:
    """Never forward user messages or send private text to every eligible administrator."""
    ticket = result["id"]
    client = op in ("reply", "close")
    view = "view" if client else "read"
    callback = (CLIENT if client else STAFF) + view + ":" + ticket

    async def send(recipient: int) -> None:
        try:
            data = await read(bot, recipient, view, ticket)
            if data["version"] != result["version"]:
                return
            title = {"reply": "Администратор ответил", "close": "Обращение закрыто",
                     "new": "Новое обращение", "post": "Клиент дополнил обращение"}.get(op, "Вам передано обращение")
            text = f"💬 <b>{title}</b> · №{ticket[:6]}\n" + escape(data["name"])
            await portal._reply_to(bot, recipient, text, [[("Открыть обращение", callback)]],
                                   proof=("help-"+view, ticket, data["stamp"]))
        except (OSError, ValueError, TelegramAPIError):
            return  # The committed conversation is available from the inbox. Never resend on timeout.

    await asyncio.gather(*(send(uid) for uid in result["notify"]))


def page_key(key: str, page: int) -> str:
    return key + (f".{page}" if page else "")


def listing(data: Data, key: str, staff: bool) -> tuple[str, Rows]:
    handle, _, index = key.partition(".")
    page = int(key if staff else index or 0)
    prefix = STAFF if staff else CLIENT
    text = "💬 <b>Обращения клиентов</b>" if staff else "💬 <b>Связь с администратором</b>"
    rows: Rows = []
    if not staff:
        text += " · " + escape(data["name"])
        if not data["available"]:
            text += "\n\nНет другого администратора, который мог бы принять вопрос."
        elif data["revision"]:
            if data["limited"]:
                text += "\n\nМожно открыть до трёх обращений за 24 часа."
            else:
                rows.append([("✍️ Задать вопрос", CLIENT+"new:"+handle+":"+data["revision"])])
        elif not page:
            text += "\n\nОткройте текущее обращение, чтобы продолжить переписку."
    elif not data["items"]:
        text += "\n\nНет открытых обращений."
    for item in data["items"]:
        number = item["id"][:6]
        if staff:
            state = ("🆕" if not item["mine"] else "✍️" if item["state"] == "waiting" else "✅")
            label = f"{state} {item['name'][:35]} · №{number}"
        else:
            label = f"{STATUS[item['state']]} · №{number}"
        rows.append([(label, prefix+("read:" if staff else "view:")+item["id"]+(f"@{page}" if page else ""))])
    nav = []
    for label, target in (("←", page-1), ("→", page+1)):
        if target >= 0 and (target < page or data["more"]):
            nav.append((label, STAFF+f"list:{target}" if staff else CLIENT+"mine:"+page_key(handle, target)))
    if nav:
        rows.append(nav)
    rows.append([("🔄 Обновить", prefix+("list:" if staff else "mine:")+key)])
    rows.append(back("rq:list:0" if staff else "mine:card:"+handle))
    return text, rows


def conversation(data: Data, page: int, origin: int, staff: bool) -> tuple[str, Rows]:
    ticket, status = data["id"], data["state"]
    prefix = STAFF if staff else CLIENT
    suffix = f"@{origin}" if origin else ""
    route = prefix+("read:" if staff else "view:")+ticket
    lines = [f"💬 <b>Обращение №{ticket[:6]}</b> · " + escape(data["name"]), STATUS[status]]
    rows: Rows = []

    def button(label: str, op: str) -> None:
        rows.append([(label, f"{prefix}{op}:{ticket}:"+data["revision"]+suffix)])

    if staff and not data["assigned"]:
        lines += ["", "После принятия вам откроется переписка."]
        button("Взять в работу", "take")
    else:
        for record in data["messages"]:
            # A transferred conversation can include replies by a previous assignee.
            author = "Администратор" if record["staff"] else ("Клиент" if staff else "Вы")
            lines += ["", f"<b>{author}</b> · " + utc(record["created"]), escape(record["body"])]
        nav = []
        if data["more"]:
            nav.append(("← Раньше", f"{route}.{page+1}"+suffix))
        if page:
            nav.append(("Позже →", page_key(route, page-1)+suffix))
        if nav:
            rows.append(nav)
        if not page and status != "closed":
            if staff and status == "waiting":
                button("✍️ Ответить", "reply")
                for target in data["transfers"]:
                    button(LABEL[target], target)
            if not staff and status == "answered":
                button("✍️ Продолжить", "post")
            rows.append([("🔄 Обновить", route+suffix)])
            button("Закрыть обращение", "close" if staff else "end")
    rows.append(back(STAFF+f"list:{origin}" if staff else CLIENT+"mine:"+page_key(data["handle"], origin)))
    return "\n".join(lines), rows


async def show(bot: Any, uid: int, staff: bool, op: str, key: str, message_id: int | None,
               origin: int = 0, info: str = "") -> None:
    value = await read(bot, uid, op, key)
    if op in ("list", "mine"):
        text, rows = listing(value, key, staff)
    else:
        text, rows = conversation(value, int(key.partition(".")[2] or 0), origin, staff)
    await portal._reply_to(bot, uid, info+text, rows, message_id=message_id, proof=("help-"+op, key, value["stamp"]))


async def menu(bot: Any, uid: int, action: str, message_id: int | None, *, staff: bool) -> None:
    prefix = STAFF if staff else CLIENT
    if not action.startswith(prefix) or (staff and bot_admins.request_actor() != uid):
        return
    command = action[len(prefix):]
    try:
        if match := re.fullmatch(r"([a-z]+):([0-9a-f.]+)(?::("+REVISION+r"))?(?:@([0-9]{1,5}))?", command):
            op, key, revision, index = match.groups()
        else:
            raise ValueError
        origin = int(index or 0)
        if op in (("list", "read") if staff else ("mine", "view")) and not revision:
            return await show(bot, uid, staff, op, key, message_id, origin)
        if not revision or not re.fullmatch(TOKEN, key):
            raise ValueError
        if op in (("reply",) if staff else ("new", "post")):
            return await _active.get().ask(bot, uid, op, key, revision)
        if op not in (("take", "super", "owner", "close") if staff else ("end",)):
            raise ValueError
        result = await read(bot, uid, op, key, revision)
        await notify(bot, result, op)
        if op in LABEL:
            target = "суперадмину" if op == "super" else "владельцу"
            return await show(bot, uid, staff, "list", "0", message_id, info=f"✅ Обращение передано {target}.\n\n")
        await show(bot, uid, staff, "read" if staff else "view", key, message_id, origin)
    except TelegramAPIError:
        return  # Do not retry a callback when Telegram may have accepted the send.
    except (OSError, ValueError, KeyError):
        if bot_jobs.current_visit():
            if staff:
                # The worker may also have revoked the caller since the callback.
                try:
                    await show(bot, uid, staff, "list", "0", message_id, info="Обращение изменилось или недоступно.\n\n")
                except (OSError, ValueError, TelegramAPIError):
                    return
                return
            await portal._reply_to(bot, uid, portal.SUPPORT_STALE, [back("mine:list:0")], message_id=message_id)
