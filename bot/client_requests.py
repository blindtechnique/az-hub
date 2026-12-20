"""Client-side request menu. No registry IDs, administrative actions or arbitrary input."""
import asyncio
from html import escape
import re

from aiogram.exceptions import TelegramAPIError
from aiogram.types import LinkPreviewOptions

import bot_admins
from bot_keyboard import back, kb
import client_portal as portal
from message_format import utc

KINDS = {"new": "Запросить доступ", "access": "Открыть доступ", "protocol": "Добавить протокол",
         "budget": "Увеличить квоту", "speed": "Повысить скорость", "term": "Продлить срок"}
STATES = {"pending": "⏳ Ожидает решения", "running": "⚙️ Выполняется", "review": "🔎 На проверке",
          "done": "✅ Выполнена", "declined": "Отклонена", "cancelled": "Отменена",
          "skipped": "Не применена", "expired": "Срок заявки истёк"}


def admin_notice(rid, data, sender_name):
    """Keep the private registry key out of the client flow. Resolve it on admin click."""
    rows = [[("Открыть заявку", "rq:view:" + rid)]]
    item = next((i for i in data["history"] if i["id"] == rid), None)
    if not item:
        return "📨 Новая заявка клиента", rows
    if item["kind"] == "new":
        name = " ".join(sender_name.split())[:100]
        who = "Telegram · " + escape(name) if name else "Клиент без карточки"
    else:
        who = escape(data["name"])
        rows.append([("👤 Карточка клиента", "rq:card:" + rid)])
    return f"📨 <b>Новая заявка</b>\n👤 {who}\n{escape(item['title'])}", rows


async def notify_admin(bot, admin, text, rows):
    try:
        await bot.send_message(admin, text, parse_mode="HTML", link_preview_options=LinkPreviewOptions(is_disabled=True),
                               reply_markup=kb(rows))
    except (OSError, TelegramAPIError):
        pass  # The worker already saved it in the inbox.


async def notify_client(bot, decision):
    uid, rid = decision["notify"], decision["id"]
    try:
        result = await portal._read(bot, uid, "rq-result", rid)
        name = " · " + escape(result["name"]) if result["name"] else ""
        text = ("📝 <b>" + escape(result["title"]) + "</b>" + name + "\n" + STATES[result["state"]] +
                "\n\nПроверить доступ · /my")
        await portal._reply_to(bot, uid, text, proof=("rq-result", rid, result["stamp"]))
    except (OSError, ValueError, TelegramAPIError):
        pass  # Do not retry a decision when the account or delivery changed.


def render(data, handle, step, arg):
    opts = data["options"]
    home = "mine:q:m:" + handle
    title = "📝 <b>Заявки</b>" + (" · " + escape(data["name"]) if data["name"] else "")
    if step == "p":
        item = opts[arg]
        text = title + "\n\n" + escape(item["title"])
        if item["kind"] == "new":
            text += "\nАдминистратор увидит ваш Telegram ID и выберет протокол и срок."
        text += "\nИзменения вступят в силу только после одобрения."
        if sum(v["kind"] == item["kind"] for v in opts.values()) > 1:
            home = f"mine:q:k:{handle}:" + item["kind"]
        return text, [[("Отправить заявку", f"mine:q:s:{handle}:{arg}:" + data["revision"])], back(home)]
    if step == "k":
        rows = [[(v["title"], f"mine:q:p:{handle}:{k}")] for k, v in opts.items() if v["kind"] == arg]
        if not rows:
            raise ValueError
        return title + "\n\n" + KINDS[arg], rows + [back(home)]
    lines, rows = [title], []
    if data["cooldown"]:
        lines += ["", "Подать новую заявку можно через минуту после отправки предыдущей."]
    for kind, label in KINDS.items():
        codes = [k for k, v in opts.items() if v["kind"] == kind]
        if codes:
            callback = f"mine:q:p:{handle}:{codes[0]}" if len(codes) == 1 else f"mine:q:k:{handle}:{kind}"
            rows.append([(label, callback)])
    for item in data["history"]:
        lines += ["", escape(item["title"]), STATES[item["state"]] + " · " + utc(item["created"])]
        if item["state"] == "pending":
            rows.append([("Отменить · " + item["title"], "mine:q:c:" + item["id"])])
    if not data["history"]:
        lines.extend(["", "Администратор выберет протокол и срок." if handle == "-" else
                      "Выберите, что хотите изменить." if opts else "Сейчас нет доступных изменений."])
    else:
        rows.append([("🔄 Обновить", home)])
    rows.append(back("mine:card:" + handle if handle != "-" else "mine:list:0"))
    return "\n".join(lines), rows


async def menu(bot, uid, action, message_id, *, sender_name=""):
    # The worker resolves the user again on every read, submission and cancellation.
    match = re.fullmatch(r"mine:q:([mkpsc]):([0-9a-f]{20}|-)(?::([a-z0-9]{1,14})(?::([0-9a-f]{16}))?)?", action)
    if not match:
        raise ValueError
    step, handle, arg, revision = match.groups()
    if (step in "kps") != bool(arg) or (step == "s") != bool(revision):
        raise ValueError
    submitted = None
    if step == "s":
        submitted = await asyncio.to_thread(bot_admins.exchange, uid, "tg-rq-submit",
                                            [bot.id, handle, arg + "." + revision])
    elif step == "c":
        result = await portal._read(bot, uid, "rq-cancel", handle)
        handle = result["handle"]
    data = {"history": []}
    try:
        data = await portal._read(bot, uid, "rq-menu", handle)
    finally:
        # A failed refresh must not suppress the alert for an already committed request.
        if submitted:
            text, rows = admin_notice(submitted["id"], data, sender_name)
            await asyncio.gather(*(notify_admin(bot, admin, text, rows)
                                   for admin in submitted["admins"] if admin != uid))
    text, rows = render(data, handle, step, arg)
    return await portal._reply_to(bot, uid, text, rows, message_id=message_id,
                                  proof=("rq-menu", handle, data["stamp"]))
