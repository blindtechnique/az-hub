"""Private file and proxy delivery and the administrator's post-approval choice."""
import asyncio
from base64 import b64decode
from html import escape
import re
import secrets
import time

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
    if match := re.fullmatch(r"mine:files:([0-9a-f]{20}):([0-9]{1,5})", action):
        handle = match[1]
        data = await portal._read(bot, uid, "files", handle)
        items, nav = portal._pages(list(data["files"].items()), int(match[2]), f"mine:files:{handle}:")
        rows = [[(label, f"mine:file:{handle}:{fid}")] for fid, label in items]
        title = "📥 <b>" + escape(data["name"]) + "</b>\n\nВыберите файл для скачивания."
        if not rows:
            title = "Сейчас нет доступных файлов."
        return await portal._reply_to(bot, uid, title, rows + nav + [back("mine:card:" + handle)],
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


async def check_offer(c, panel, offer, key):
    if (offer["key"] != key or offer["actor"] != c.from_user.id or
            not panel.private_admin(c) or bot_admins.request_actor() != offer["actor"]):
        raise ValueError
    item = await portal._admin(c, panel, "rq-item", offer["rid"])
    if (item["state"] != "done" or item["kind"] not in ("new", "protocol") or not item.get("name")
            or item["uid"] != offer["uid"] or item["card"] != key):
        raise ValueError("Привязка изменилась. Откройте карточку заново.")


async def finish_page(c, panel, offer):
    """No URL in the admin chat here. Reuse the normal binding-specific consent."""
    key = offer["key"]
    await check_offer(c, panel, offer, key)
    info = await portal._admin(c, panel, "status", key)
    if info.get("uid") != offer["uid"] or not info.get("shared"):
        raise ValueError("Страница создана. Проверьте привязку в карточке клиента.")
    if info["allowed"]:
        return await panel.show(c, "✅ Страница обновлена и доступна клиенту в /my.", kb([back("hub:card:" + key)]))
    return await portal.admin_card(c, key, "ask-allow:" + info["revision"], panel)


def picker(info, draft):
    key, nonce, selected = draft["key"], draft["nonce"], draft["selected"]
    title = ("📥 <b>Файлы в /my</b>\n👤 " + escape(info["name"])
             + f"\nTelegram ID · <code>{info['uid']}</code>\n\n")
    options = info["options"]
    rows = []
    if draft.get("check_apps"):
        title += ("Для нового подключения нет доступного файла. Проверьте срок и разрешения "
                  "на скачивание в «Приложениях». Можно выдать страницу без файлов в чате.\n\n")
        rows.append([("📱 Приложения", "hub:apps:" + key + ":card")])
    if options:
        title += "Отметьте файлы, которые клиент сможет скачать прямо в чате."
        if any(s.endswith("(.json)") for s in options.values()):
            title += "\nДля VLESS будут доступны разрешённые приложения и транспорты выбранного режима."
        items, nav = portal._pages(list(options.items()), draft["page"], f"give:more:{nonce}:")
        for code, label in items:
            rows.append([(("✅ " if code in selected else "⬜ ") + label, f"give:toggle:{nonce}:{code}")])
        rows.extend(nav)
    elif not draft.get("check_apps"):
        title += "Нет доступных файлов. Проверьте ограничения профиля и срок доступа."
    if info["stored"]:
        title += "\n\nЗапрет новой выдачи сохранит уже скачанные ключи и действующие ссылки."
        if selected:
            rows.append([("Снять все отметки", "give:clear:" + nonce)])
    if selected or info["stored"]:
        save = f"Сохранить выбор · {len(selected)}" if selected else "Закрыть скачивание"
        rows.append([(save, "give:save:" + nonce)])
    if draft.get("rid"):
        rows.append([("🔗 Страница подключения", "give:page:" + draft["rid"])])
    rows.append(back("hub:tg:" + key))
    return title, kb(rows)


async def admin(c, state, action, panel, sharing):
    actor = c.from_user.id
    if not panel.private_admin(c) or bot_admins.request_actor() != actor:
        return
    context = await state.get_data()
    try:
        if match := re.fullmatch(r"give:(edit|files|page):([0-9a-f]{20})", action):
            mode, key = match.groups()
            offer = None
            if mode != "edit":
                offer = context.get("offer")
                if not offer or offer["rid"] != key:
                    raise ValueError
                key = offer["key"]
                await check_offer(c, panel, offer, key)
            info = await portal._admin(c, panel, "grants", key)
            if offer and info["uid"] != offer["uid"]:
                raise ValueError
            suggested = [k for k, identity in info["defaults"].items() if offer and identity == offer["issued"]]
            await state.clear()
            if mode == "page":
                await state.update_data(page_offer=offer)
                return await sharing.menu(c, state, {"suggested": suggested}, "choose", key, "")
            available = set(suggested) & info["options"].keys()
            selected = set(info["selected"]) | available
            draft = dict(actor=actor, key=key, revision=info["revision"], selected=sorted(selected), page=0)
            if offer:
                await state.update_data(offer=offer)
                draft["rid"] = offer["rid"]
                if suggested and not available and offer["issued"][1] != "ovpn":
                    draft["check_apps"] = True
        else:
            match = re.fullmatch(r"give:(save|clear|toggle|more):([0-9a-f]{16})(?::([0-9a-f]{20}|[0-9]{1,5}))?", action)
            draft = context.get("grant_draft")
            if (not match or not draft or draft["actor"] != actor or draft["nonce"] != match[2]
                    or draft["until"] <= time.monotonic()):
                raise ValueError
            key, op, arg = draft["key"], match[1], match[3]
            selected = set(draft["selected"])
            if op == "save" and arg is None:
                await state.clear()
                change = ":".join([draft["revision"], *sorted(selected)])
                saved = await portal._admin(c, panel, "grant", key, change)
                text = (f"✅ Скачивание в /my открыто. Файлов · {saved['count']}" if saved["count"]
                        else "✅ Скачивание файлов в /my закрыто.")
                return await panel.show(c, text, kb([[("💬 Telegram", "hub:tg:" + key)], back("hub:card:" + key)]))
            info = await portal._admin(c, panel, "grants", key)
            if draft["revision"] != info["revision"]:
                raise ValueError
            if op == "more" and arg and arg.isdigit():
                draft["page"] = int(arg)
            elif op == "toggle" and arg in info["options"]:
                selected.symmetric_difference_update([arg])
            elif op == "clear" and arg is None:
                selected.clear()
            else:
                raise ValueError
            draft["selected"] = sorted(selected)
        draft.update(nonce=secrets.token_hex(8), until=time.monotonic() + 120)
        text, markup = picker(info, draft)
        await state.update_data(grant_draft=draft)
    except bot_admins.Revoked:
        return
    except (ValueError, KeyError, OSError):
        text = "Проверьте доступ в карточке клиента. Состав профилей или привязка могли измениться."
        markup = kb([back("clients:menu")])
    return await panel.show(c, text, markup)
