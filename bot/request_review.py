"""Administrator inbox. Approval always needs a fresh plan from the appropriate worker."""
import asyncio
from html import escape
import re
import secrets
import time

import bot_admins
from bot_keyboard import back, kb
from client_portal import _admin
from client_requests import STATES, notify_client
from message_format import utc, volume
import registry_reader

HOME = "rq:list:0"
CLOSE = {"decline": "Отклонить", "done": "Уже применено", "skip": "Не применено"}
DAYS = {"7": "7 дней", "30": "30 дней", "90": "90 дней", "0": "Бессрочно"}
CONFIRM = re.compile(r"rq:apply:(?:([0-9a-f]{20}):)?([0-9a-f]{16})")
ROUTE = r"([0-9a-f]{20})(?:@([1-9][0-9]{0,4}))?"


def reference(rid, page):
    """Keep pagination on read-only navigation buttons, never on a worker ID."""
    return f"{rid}@{page}" if page else rid


def summary(item):
    name = item.get("name") or item.get("subject")
    return ("📨 <b>" + escape(item["title"]) + "</b>\n" +
            ("👤 " + escape(name) + "\n" if name else "") +
            f"Telegram ID · <code>{item['uid']}</code>\n" + utc(item["created"]))


def listing(result, page):
    rows = [[("💬 Обращения клиентов", "rq:s:list:0")]]
    for row in result["items"]:
        mark = {"pending": "⏳", "review": "🔎", "running": "⚙️"}[row["state"]]
        rows.append([(f"{mark} {row['uid']} · " + row["title"], "rq:view:" + reference(row["id"], page))])
    nav = []
    if page:
        nav.append(("←", f"rq:list:{page-1}"))
    if result["more"]:
        nav.append(("→", f"rq:list:{page+1}"))
    if nav:
        rows.append(nav)
    text = "📨 <b>Заявки клиентов</b>" + ("" if result["items"] else "\n\nНет открытых заявок на изменение доступа.")
    return text, rows + [[("🔄 Обновить", f"rq:list:{page}")], back()]


def detail(item, actor, page=0):
    rid, status = reference(item["id"], page), item["state"]
    text = summary(item) + "\n" + STATES[status]
    rows = []
    if item["card"]:
        target = "hub:card:" + item["card"] if item["kind"] == "new" else "rq:card:" + rid
        rows.append([("👤 Карточка клиента", target)])
    if actor == item["uid"]:
        text += "\nСвою заявку должен рассмотреть другой администратор."
    elif status == "pending":
        if not item["valid"]:
            text += "\nДанные изменились. Попросите клиента отправить новую заявку."
        elif item["kind"] == "new":
            text += "\n\nСверьте Telegram ID с клиентом. Выберите шаблон или первый протокол."
            rows.append([("📋 По шаблону", "hub:tpl:rq:" + rid)])
            for svc, label in item["protocols"].items():
                rows.append([(label, f"rq:term:{rid}:{svc}")])
            if not item["protocols"]:
                text += "\nНет доступных протоколов."
        elif item["kind"] == "lost":
            text += "\n\nКлиент просит отозвать ключи потерянного устройства и выдать замену."
            rows.append([("Проверить отзыв", "rq:plan:" + rid)])
        else:
            rows.append([("Проверить изменение", "rq:plan:" + rid)])
        rows.append([(CLOSE["decline"], "rq:ask:" + rid + ":decline")])
    elif status == "review":
        text += ("\n\nРезультат не подтверждён. Сначала проверьте профиль и журнал. "
                 "Эти кнопки только закроют заявку, без повторного выполнения.")
        rows.append([(CLOSE[op], f"rq:ask:{rid}:{op}") for op in ("done", "skip")])
    return text, rows + [back(f"rq:list:{page}")]


def preview(data):
    plan = data["plan"]
    lines = [summary(data), ""]
    if data["kind"] == "new":
        if data.get("template"):
            lines.append(escape(plan["text"]))
        else:
            days = data["days"]
            lines.append(escape(data["protocol"]) + " · " + DAYS[str(days)])
            if days:
                lines.append("Временная карточка будет удалена через 3 дня после истечения срока.")
        lines.append("Карточка будет привязана к этому Telegram ID. После создания проверьте доступ в /my.")
    elif data["kind"] == "lost":
        lines += [escape(plan["title"]), "Будут отозваны · " + escape(", ".join(data["protocols"])),
                  "Ключи других устройств сохранятся. Новое устройство добавляется отдельно."]
    elif data["kind"] == "protocol":
        lines.append("Новый протокол появится на странице и в /my там, где включён доступ по карточке.")
    elif data["kind"] == "budget":
        lines.append("Новая квота · " + volume(plan["limit"]))
        lines.append("Уже использовано · " + volume(plan["used"]))
        if plan.get("next_reset"):
            lines.append("Пополнение действует до " + utc(plan["next_reset"]))
    elif data["kind"] == "speed":
        if plan.get("warning"):
            lines.append(escape(plan["warning"]))
    else:
        lines.extend(escape(s) for s in plan.get("changes", []))
        if plan["access"]["until"]:
            lines.append("Доступ до " + utc(plan["access"]["until"]))
        if plan.get("delete_at"):
            lines.append("Удаление без продления · " + utc(plan["delete_at"]))
        if plan.get("closed"):
            lines.append("Останутся другие ограничения доступа.")
        lines.extend(escape(s) for s in plan["warnings"])
    return "\n".join(lines).rstrip() + "\n\nПодтвердить изменение?"


async def write(actor, profiles, key, arg, confirm=""):
    if bot_admins.request_actor() != actor:
        raise bot_admins.Revoked()
    path = registry_reader.PROFILES_SOCKET if profiles else registry_reader.LIMITS_SOCKET
    request = dict(actor=actor, op="rq-apply", key=key, arg=arg, confirm=confirm)
    result = await asyncio.to_thread(registry_reader.exchange, path, request,
                                     (890 if profiles else 80) if confirm else 20)
    if bot_admins.request_actor() != actor:
        raise bot_admins.Revoked()
    if result.get("error") == "validation" and isinstance(result.get("message"), str):
        raise ValueError(result["message"])
    if result.get("id") != key or not result.get("saved" if confirm else "confirm"):
        raise ValueError
    return result


async def inbox(bot, actor, page):
    result = await asyncio.to_thread(bot_admins.personal, actor, "tg-rq-list", [bot.id, str(page), ""])
    return listing(result, page)


async def navigate(c, state, action, panel, pending):
    actor = c.from_user.id
    await state.clear()
    if match := re.fullmatch("rq:list:([0-9]{1,5})", action):
        return await inbox(panel.bot, actor, int(match[1]))
    if match := CONFIRM.fullmatch(action):
        if (not pending or pending["nonce"] != match[2] or pending["actor"] != actor
                or (match[1] and match[1] != pending["id"])
                or time.monotonic() >= pending["deadline"]):
            raise ValueError
        op, rid = pending["op"], pending["id"]
        if op in CLOSE:
            result = await _admin(c, panel, "rq-" + op, rid, pending["revision"])
        else:
            result = await write(actor, pending["profiles"], rid, pending["arg"], pending["confirm"])
        await notify_client(panel.bot, result)
        rows = [[("👤 Карточка клиента", "hub:card:" + result["card"])]] if result.get("card") else []
        if result.get("revoked"):
            return ("✅ Ключи потерянного устройства отозваны. Добавьте устройство и выдайте новые ключи.",
                    [[("➕ Добавить устройство", "hub:dadd:" + result["card"])], *rows, back(HOME)])
        if result.get("issued"):
            await state.update_data(offer=dict(rid=rid, actor=actor, uid=result["notify"], key=result["card"]))
            if (result.get("proxy") and actor in panel.managers()
                    and registry_reader.features().get("mtproxyl_managed") is True):
                rows.append([("Проверить MTProxyL", "hub:mtp:" + result["card"])])
            text = ("✅ <b>Заявка выполнена</b>\n👤 " + escape(result["issued"][0])
                    + "\n\nПроверьте доступ в /my. Подключения и приложения выбираются в карточке.")
            return text, [[("Доступ по карточке", "give:card:" + rid)], *rows, back(HOME)]
        return "📨 Заявка · " + STATES[result["state"]], rows + [back(HOME)]

    match = re.fullmatch(r"rq:(view|term|plan|ask):" + ROUTE + r"(?::([a-z0-9.]{1,18}))?", action)
    if not match:
        raise ValueError
    step, rid, page, option = match.groups()
    item = await _admin(c, panel, "rq-item", rid)
    if step == "view":
        return detail(item, actor, page or 0)
    if actor == item["uid"]:
        raise ValueError
    origin = reference(rid, page)
    to_item = back("rq:view:" + origin)
    plan = dict(actor=actor, id=rid, nonce=secrets.token_hex(8), deadline=time.monotonic() + 120)
    if step == "ask":
        if option not in CLOSE or item["state"] != ("pending" if option == "decline" else "review"):
            raise ValueError
        plan.update(op=option, revision=item["revision"])
        text = summary(item) + "\n\nЗакрыть заявку без изменения профиля?"
        label = CLOSE[option]
    else:
        if not item["valid"] or item["state"] != "pending":
            raise ValueError
        if step == "term":
            text = summary(item) + "\n\nСрок · " + escape(item["protocols"][option])
            return text, [[(label, f"rq:plan:{origin}:{option}.{days}")] for days, label in DAYS.items()] + [to_item]
        profiles = item["kind"] in ("new", "protocol", "lost")
        arg = f"{panel.bot.id}:{option or ''}"
        data = await write(actor, profiles, rid, arg)
        plan.update(op="apply", profiles=profiles, arg=arg, confirm=data["confirm"])
        text, label = preview(data), "✅ Подтвердить"
        if item["kind"] == "lost":
            label = "Отозвать ключи устройства"
        if item["kind"] == "new":
            to_item = back(f"rq:term:{origin}:" + option.split(".")[0])
    await state.update_data(client_decision=plan)
    return text, [[(label, f"rq:apply:{rid}:" + plan["nonce"])], to_item]


async def check_status(c, panel, action, pending):
    """A stale click can only read status, even after the one-use plan has gone."""
    text = "Проверьте статус заявки. Данные могли измениться. Автоматического повтора нет."
    rows = [back(HOME)]
    match = CONFIRM.fullmatch(action)
    if not match:
        return text, rows
    rid = match[1]
    if not rid and pending and pending["actor"] == c.from_user.id and pending["nonce"] == match[2]:
        rid = pending["id"]
    if not rid:
        return text, rows
    rows.insert(0, [("Проверить заявку", "rq:view:" + rid)])
    try:
        item = await _admin(c, panel, "rq-item", rid)
    except bot_admins.Revoked:
        raise
    except (OSError, ValueError):
        return text, rows
    status = item["state"]
    text = "📨 <b>" + escape(item["title"]) + "</b>\n"
    if status == "cancelled":
        text += "Клиент отменил заявку. Изменения не применены."
    else:
        text += STATES[status] + "\nАвтоматического повтора нет."
    return text, rows


async def menu(c, state, action, panel, *, show_card):
    if not panel.private_admin(c) or bot_admins.request_actor() != c.from_user.id:
        return
    if action.startswith("rq:s:"):
        import client_support
        await state.clear()
        # An edit inherits the original message's forwarding policy. Move from an
        # ordinary admin menu to a protected message before showing a conversation.
        protected = getattr(c.message, "has_protected_content", False)
        target = c.message.message_id if protected or action.startswith("rq:s:list:") else None
        return await client_support.menu(panel.bot, c.from_user.id, action, target, staff=True)
    pending = (await state.get_data()).get("client_decision")
    try:
        if match := re.fullmatch("rq:card:" + ROUTE, action):
            await state.clear()
            item = await _admin(c, panel, "rq-item", match[1])
            origin = reference(match[1], match[2])
            if item.get("name") and item["card"] and item["kind"] != "new":
                return await show_card(c, item["card"], request_id=origin)
            return await panel.show(c, "Карточка больше недоступна по этой заявке.",
                                    kb([[("Открыть заявку", "rq:view:" + origin)], back("rq:list:" + (match[2] or "0"))]))
        text, rows = await navigate(c, state, action, panel, pending)
    except bot_admins.Revoked:
        return
    except (OSError, ValueError, KeyError):
        text, rows = await check_status(c, panel, action, pending)
    if bot_admins.request_actor() != c.from_user.id:
        return
    return await panel.show(c, text, kb(rows))
