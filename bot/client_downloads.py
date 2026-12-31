"""Private file and proxy delivery and post-approval access review."""
import asyncio
from base64 import b64decode
from html import escape
import re

from aiogram.methods import SendDocument, SendPhoto
from aiogram.types import BufferedInputFile

import bot_admins
from bot_keyboard import back, kb
import client_portal as portal


def caption(data):
    return escape(data["label"]) + "\n🔐 Файл содержит ключ доступа. Храните его в секрете."


def matches(method, current):
    return (isinstance(method.document, BufferedInputFile)
            and method.document.filename == current["filename"]
            and method.document.data == b64decode(current["content"], validate=True)
            and method.caption == caption(current) and not method.reply_markup)


def _proxy(data):
    from mt_card import _url
    from vless_delivery import qr_png
    link = _url(data["link"])
    title = "✈️ <b>Прокси для Telegram</b> · " + escape(data["name"][:200])
    return (qr_png(link), title + f'\n\n<a href="{escape(link)}">Подключить прокси</a>'
            + "\n\nНе передавайте ссылку и QR-код другим людям.")


def matches_proxy(method, current):
    png, text = _proxy(current)
    return (method.protect_content is True and not method.reply_markup and method.parse_mode == "HTML"
            and not method.caption_entities and method.caption == text
            and isinstance(method.photo, BufferedInputFile) and method.photo.data == png
            and method.photo.filename == "mtproxyl.png")


async def client(bot, uid, action, message_id):
    if match := re.fullmatch(r"mine:files:([0-9a-f]{20}):([0-9]{1,5})(?::([0-9a-f]{20}))?", action):
        handle = match[1]
        data = await portal._read(bot, uid, "files", handle)
        presets = data.get("presets", {})
        if match[3]:
            fid = match[3]
            if fid not in data["files"] or fid not in presets:
                raise ValueError
            title = ("📥 <b>" + escape(data["files"][fid]) + "</b>\n\nВыберите вариант. "
                     "У всех вариантов один ключ. Подключайтесь только через один одновременно.")
            rows = [[("Выданный вариант", f"mine:file:{handle}:{fid}")]]
            rows.extend([[(label, f"mine:file:{handle}:{key}")] for key, label in presets[fid].items()])
            return await portal._reply_to(bot, uid, title, rows + [back(f"mine:files:{handle}:{match[2]}")],
                                          message_id=message_id, proof=("files", handle, data["stamp"]))
        items, nav = portal._pages(list(data["files"].items()), int(match[2]), f"mine:files:{handle}:")
        rows = [[(label, action + ":" + fid if fid in presets else f"mine:file:{handle}:{fid}")] for fid, label in items]
        title = "📥 <b>" + escape(data["name"]) + "</b>\n\nВыберите файл для скачивания."
        if not rows:
            title = "Сейчас нет доступных файлов."
        return await portal._reply_to(bot, uid, title, rows + nav + [back("mine:ways:" + handle)],
                                      message_id=message_id, proof=("files", handle, data["stamp"]))
    match = re.fullmatch(r"mine:(file|mt):([0-9a-f]{20}):([0-9a-f]{20})", action)
    if not match:
        raise ValueError
    op, handle, fid = match.groups()
    data = await portal._read(bot, uid, op, handle, fid)
    if op == "mt":
        png, text = await asyncio.to_thread(_proxy, data)
        method = SendPhoto(chat_id=uid, photo=BufferedInputFile(png, filename="mtproxyl.png"),
                           caption=text, parse_mode="HTML", protect_content=True)
    else:
        file = BufferedInputFile(b64decode(data["content"], validate=True), filename=data["filename"])
        method = SendDocument(chat_id=uid, document=file, caption=caption(data), parse_mode="HTML")
    token = portal._reply.set((method, uid, (op, handle, data["stamp"], fid)))
    try:
        await bot(method)
    finally:
        portal._reply.reset(token)


async def admin(c, state, action, panel):
    actor = c.from_user.id
    if not panel.private_admin(c) or bot_admins.request_actor() != actor:
        return
    try:
        # Never reinterpret an old "page only" or file-picker keyboard as full access.
        match = re.fullmatch(r"give:card:([0-9a-f]{20})", action)
        offer = (await state.get_data()).get("offer")
        if not match or not offer or offer["rid"] != match[1] or offer["actor"] != actor:
            raise ValueError
        key = offer["key"]
        item = await portal._admin(c, panel, "rq-item", offer["rid"])
        if (item["state"] != "done" or item["kind"] not in ("new", "protocol") or not item.get("name")
                or not offer["uid"] or item["uid"] != offer["uid"] or item["card"] != key):
            raise ValueError
        await state.clear()
        return await portal.admin_card(c, key, "", panel, approved_uid=offer["uid"])
    except bot_admins.Revoked:
        return
    except (ValueError, KeyError, OSError):
        return await panel.show(c, "Проверьте доступ в карточке клиента. Состав профилей или привязка могли измениться.",
                                kb([back("clients:menu")]))
