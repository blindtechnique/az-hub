"""Client-owned devices in /my. Only binding-scoped handles are accepted."""
import asyncio
from html import escape
import re

from bot_keyboard import back
import client_portal as portal
from message_format import utc
import registry_reader


def listing(data, handle, index):
    items = list(data["items"].items())
    part, nav = portal._pages(items, index, "mine:devices:" + handle + ":")
    text = "📱 <b>Устройства</b> · " + escape(data["name"][:150])
    text += "\n\nВыберите устройство." if items else "\n\nНет отдельных устройств."
    rows = [[("📱 " + d["label"][:48], f"mine:h:v:{handle}:{tag}")] for tag, d in part]
    return text, rows + nav + [back("mine:card:" + handle)]


def detail(data, handle, tag):
    item = data["items"][tag]
    page = list(data["items"]).index(tag) // portal.BATCH
    lines = ["📱 <b>" + escape(item["label"][:48]) + "</b>"]
    rows = []
    for protocol in item["profiles"]:
        if protocol == "VLESS" and item["hwid"]:
            lines.append("🔐 VLESS · " + ("HWID привязан" if item["hwid"] == "bound" else "ожидает привязки HWID"))
        else:
            lines.append(escape(protocol))
    if item["lost"]:
        lines += ["", "Заявка о потере уже отправлена. Сброс HWID закрыт до решения."]
        if item["pending_loss"]:
            rows.append([("Отменить заявку о потере", "mine:q:c:" + item["pending_loss"])])
        if not data.get("remote"):
            rows.append([("📝 Мои заявки", "mine:q:m:" + handle)])
    else:
        if item["reset"]:
            rows.append([("Сбросить привязку устройства", f"mine:h:p:{handle}:{tag}")])
        elif item["hwid"] and data["allowed"] and data["until"]:
            lines.extend(["", "Следующий сброс в этой карточке · " + utc(data["until"])])
            if data["uncertain"]:
                lines.append("Результат сброса не подтверждён. Обратитесь к администратору.")
        elif item["hwid"] == "bound" and not data["allowed"]:
            lines.extend(["", "Для сброса HWID обратитесь к администратору."])
        if item["report"]:
            rows.append([("Сообщить о потере устройства", f"mine:q:p:{handle}:l{tag}")])
        elif not item["profiles"]:
            lines.append("Нет выданных ключей.")
    return "\n".join(lines), rows + [back(f"mine:devices:{handle}:{page}")]


async def change(bot, uid, handle, tag, ticket=""):
    request = dict(actor=uid, op="my-hwid", key=handle, arg=f"{bot.id}:{tag}", confirm=ticket)
    return await asyncio.to_thread(registry_reader.exchange, registry_reader.PROFILES_SOCKET, request,
                                   120 if ticket else 20)


def preview(item, handle, tag, plan):
    loss = "обратитесь к администратору." if item.get("remote") else "отправьте заявку на отзыв."
    text = ("🔐 <b>Сброс HWID</b> · " + escape(item["label"][:48]) +
            "\n\nИспользуйте после переустановки приложения. Остановите обновление подписки на старом устройстве. "
            "Первое приложение, обновившее подписку по прежней ссылке, займёт привязку."
            "\n\nСкачанные ключи продолжат работать. При потере устройства " + loss +
            "\n\nОдин сброс за 24 часа на всю карточку. Подтвердите в течение 2 минут.")
    suffix = f":{handle}:{tag}:" + plan["confirm"]
    rows = [[("Подтвердить сброс", "mine:h:r" + suffix)], [("Отмена", "mine:h:c" + suffix)]]
    return text, rows


async def client(bot, uid, action, message_id):
    page = re.fullmatch(r"mine:devices:([a-f0-9]{20}):([0-9]{1,5})", action)
    match = re.fullmatch(r"mine:h:([vprc]):([a-f0-9]{20}):([a-f0-9]{12})(?::([a-f0-9]{20}))?", action)
    if page:
        handle = page[1]
        data = await portal._read(bot, uid, "devices", handle)
        text, rows = listing(data, handle, int(page[2]))
    elif match:
        step, handle, tag, ticket = match.groups()
        if bool(ticket) != (step in ("r", "c")):
            raise ValueError
        note = ""
        if step == "r":
            try:
                result = await change(bot, uid, handle, tag, ticket)
                if result.get("saved") is not True:
                    raise ValueError
                note = ("✅ Привязка HWID сброшена. Обновите подписку на нужном устройстве по прежней ссылке.\n\n")
            except (OSError, ValueError):
                # Never resend a mutation, even when only the worker's response was lost.
                note = "Сброс не подтверждён. Проверьте состояние устройства. Повтора не будет.\n\n"
        elif step == "c":
            await portal._read(bot, uid, "hwid-cancel", handle, ticket)
        data = await portal._read(bot, uid, "devices", handle)
        item = data["items"][tag]
        if step == "p" and item["reset"]:
            plan = await change(bot, uid, handle, tag)
            if plan["stamp"] != data["stamp"]:
                raise ValueError
            text, rows = preview(item, handle, tag, plan)
        else:
            body, rows = detail(data, handle, tag)
            text = note + body
    else:
        raise ValueError
    return await portal._reply_to(bot, uid, text, rows, message_id=message_id,
                                  proof=("devices", handle, data["stamp"]))
