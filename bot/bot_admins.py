"""Telegram role management and revocation of active deliveries."""
import asyncio
from collections import OrderedDict
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
import html
import os
import re
import secrets
import sqlite3
import sys
import time

from aiogram.exceptions import TelegramAPIError
from bot_keyboard import back, kb
from message_format import heading
import bot_schedule
import bot_updates
from telegram_store import persist as _persist


_changes = asyncio.Lock()
_grants = {}
_request = ContextVar("admin_request", default=None)


class Revoked(PermissionError):
    """The request belongs to a previous grant, even after re-adding the user."""


def current(uid):
    request = _request.get()
    return request is None or request[0] != uid or _grants.get(uid) is request[1]


def request_actor():
    """Only a live grant from the private-chat middleware may initiate a change."""
    request = _request.get()
    return request[0] if request and current(request[0]) else None


def private_admin(event, is_admin):
    message = getattr(event, "message", None) or event
    chat = getattr(message, "chat", None)
    sender = getattr(event, "from_user", None)
    return bool(chat and sender and chat.type == "private" and sender.id == chat.id and is_admin(sender.id))


def install_guards(dp, bot, is_admin):
    """Keep long-running handlers and their child tasks tied to the original grant."""
    # Claim before the first await. Repeated delivery of an update must not
    # cancel the original visit or execute a command a second time.
    seen = OrderedDict()

    async def inbound(handler, event, data):
        if not private_admin(event, is_admin):
            return
        uid = event.from_user.id
        update_id = getattr(data.get("event_update"), "update_id", None)
        if isinstance(update_id, int):
            key = (uid, update_id)
            if key in seen:
                return
            seen[key] = None
            if len(seen) > 2048:
                seen.popitem(last=False)

        from bot_jobs import navigation
        from registry_reader import reading_as
        token = _request.set((uid, _grants.setdefault(uid, object())))
        try:
            with reading_as(uid):
                async with navigation(uid):
                    return await handler(event, data)
        except Revoked:
            return
        finally:
            _request.reset(token)

    async def outbound(make_request, bot, method):
        # getChat must still work for a prospective administrator.
        if method.__api_method__.startswith(("send", "editMessage")):
            if isolated():
                import client_portal
                if await client_portal.authorized(bot, method):
                    return await make_request(bot, method)
            uid = getattr(method, "chat_id", None)
            if uid is not None and not is_admin(uid):
                raise Revoked()
        return await make_request(bot, method)

    dp.message.middleware(inbound)
    dp.callback_query.middleware(inbound)
    bot.session.middleware(outbound)


def isolated():
    return os.environ.get("AZ_HUB_BOT_ISOLATED") == "1"


def exchange(actor, op, value=None, token=""):
    import registry_reader
    return registry_reader.exchange("/run/az-hub-bot-ipc/admin.sock",
                                    dict(actor=actor, op=op, value=value, token=token),
                                    100 if op in ("server", "clients") else 20)


def personal(actor, op, value=None, token=""):
    if not actor or request_actor() != actor:
        raise PermissionError
    try:
        result = exchange(actor, op, value, token)
    except (ValueError, OSError):
        raise ValueError("Права или данные изменились. Откройте меню заново.") from None
    if request_actor() != actor:
        raise Revoked()
    return result


def operation(add):
    if type(add) is bool:
        return "add" if add else "remove"
    if add in ("promote", "demote"):
        return add
    raise ValueError


def publish(roster, owner, admins):
    if roster["owner"] != owner or not roster["admins"] or roster["admins"][0] != owner:
        raise PermissionError
    admins.intersection_update(roster["admins"])
    admins.update(roster["admins"])
    os.environ["AWG_BOT_ADMINS"] = ",".join(map(str, roster["admins"]))


async def startup(owner, admins):
    # The launch environment may predate a role change. Never poll on stale IDs.
    roster = await asyncio.to_thread(exchange, owner, "roster")
    publish(roster, owner, admins)
    return roster.get("generation")


async def remote_change(owner, admins, actor, target, add, ticket, *, dp, bot, archives, edits):
    try:
        result = await asyncio.to_thread(personal, actor, operation(add), target, ticket)
    except ValueError:
        # A lost reply can follow an atomic write. Never replay a mutation.
        # Read back the authoritative membership and invalidate old callbacks.
        result = await asyncio.to_thread(exchange, owner, "roster")
        result["reloaded"] = True
    publish(result, owner, admins)
    from dialog_storage import DialogStorage
    if isinstance(getattr(dp.fsm, "storage", None), DialogStorage):
        await dp.fsm.storage.activate(bot.id, admins, result.get("generation"))
    _grants.pop(target, None)
    bot_updates._plans.pop(target, None)
    edits.pop(target, None)
    archives.drop_restore(target)
    await dp.fsm.get_context(bot=bot, chat_id=target, user_id=target).clear()
    return result


async def change(root, owner, admins, actor, target, add, *, dp, bot, archives, edits, ticket=""):
    """Serialize writes and publish in place so the scheduler sees the same set."""
    async def commit():
        if isolated():
            if not ticket:
                raise ValueError("Откройте подтверждение заново.")
            return await remote_change(owner, admins, actor, target, add, ticket,
                                       dp=dp, bot=bot, archives=archives, edits=edits)
        value = await asyncio.to_thread(_persist, root, owner, admins.copy(), actor, target, add)
        _grants.pop(target, None)
        bot_updates._plans.pop(target, None)
        if value is not None:
            admins.discard(target)
            os.environ["AWG_BOT_ADMINS"] = value
        archives.drop_restore(target)
        edits.pop(target, None)
        await dp.fsm.get_context(bot=bot, chat_id=target, user_id=target).clear()
        try:
            if value is None:
                await asyncio.to_thread(bot_schedule.tasks.clear_manager, target)
            else:
                await asyncio.to_thread(bot_schedule.tasks.revoke, target)
            (root / f".release-alerts-{target}.json").unlink(missing_ok=True)
        except (OSError, sqlite3.Error):
            print("Проверьте хранилище расписаний.", file=sys.stderr)
        if add is True:
            admins.add(target)

    async with _changes:
        # A cancelled Telegram handler must not leave the files ahead of the live set.
        task = asyncio.create_task(commit())
        try:
            result = await asyncio.shield(task)
            if isolated():
                import registry_reader
                registry_reader.refresh_roles(result)
                if result.get("reloaded"):
                    raise ValueError("Изменение не подтверждено. Показан актуальный список.")
        except asyncio.CancelledError:
            await task
            raise


@dataclass(frozen=True)
class AdminMenu:
    bot: object
    admins: set
    owner: int
    input_state: object
    private_admin: Callable
    show: Callable
    save: Callable
    dates_state: object = None

    def managers(self):
        return bot_updates.managers(self.owner, self.admins)

    async def label(self, uid, user=None):
        if user is None:
            try:
                user = await asyncio.wait_for(self.bot.get_chat(uid), timeout=3)
            except (TelegramAPIError, OSError, asyncio.TimeoutError):
                return f"Telegram ID {uid}"
        if getattr(user, "username", None):
            return "@" + user.username
        name = " ".join(filter(None, (getattr(user, "first_name", None), getattr(user, "last_name", None))))
        return f"{name} · без @имени" if name else f"Telegram ID {uid}"

    async def confirmation(self, state, target, add):
        nonce = secrets.token_hex(8)
        await state.clear()
        pending = (nonce, target, add, time.monotonic() + 120)
        if isolated():
            try:
                reply = await asyncio.to_thread(personal, request_actor(), operation(add), target)
                pending += (reply["confirm"],)
            except (OSError, ValueError, KeyError):
                return "Проверьте права и откройте список заново.", kb([back("admins:list")])
        await state.update_data(admin_change=pending)
        verb = "Дать права администратора" if add else "Отозвать права администратора"
        warning = "\nАдминистратор сможет управлять клиентами, получать резервные копии с ключами и редактировать списки AntiZapret." if add else "\nУже выданные VPN-ключи останутся действительными."
        if add == "promote":
            verb = "Дать права суперадмина"
            warning = "\nПолное управление сервером через бота, включая восстановление, обновления, назначение других суперадминов и доступ к отчётам."
        elif add == "demote":
            verb = "Оставить права обычного администратора"
            warning = "\nПерсональные отчёты и уведомления о сервере отключатся. Доступ к клиентам и бэкапам останется."
        if isolated() and reply.get("approval"):
            warning += f'\n\nСначала разрешите действие в консоли сервера\n<code>az-hub --approval {reply["approval"]}</code>'
        return (f"{verb} для {html.escape(await self.label(target))}?{warning}",
                kb([[("Подтвердить в течение 2 минут", "admins:apply:" + nonce)], back("admins:list")]))

    async def typed_value(self, m, state):
        if not self.private_admin(m):
            return
        managers = self.managers()
        if m.from_user.id not in managers:
            return
        value = m.text.strip()
        if not re.fullmatch(r"[1-9][0-9]*", value):
            return await m.answer("Введите числовой Telegram ID без @имени и других символов.",
                                  reply_markup=kb([back("admins:list")]))
        if len(value) > 16 or int(value) >= 2**52:
            return await m.answer("Слишком большой Telegram ID. Проверьте номер и введите его ещё раз.",
                                  reply_markup=kb([back("admins:list")]))
        target = int(value)
        if target in self.admins:
            role = "суперадминистратор" if target in managers else "администратор"
            if target == self.owner:
                role = "владелец бота"
            return await m.answer(f"Этот пользователь уже {role}. Введите другой Telegram ID.",
                                  reply_markup=kb([back("admins:list")]))
        text, markup = await self.confirmation(state, target, True)
        await m.answer(text, reply_markup=markup, parse_mode="HTML")

    async def send_export(self, m, actor, key, period):
        from aiogram.types import BufferedInputFile
        nav = kb([back("admins:history:0" + (":" + key if key else ""))])
        if not isolated() or actor not in self.managers() or request_actor() != actor:
            return
        try:
            result = await asyncio.to_thread(personal, actor, "history-export", [key, period])
        except ValueError:
            return await m.answer("Проверьте даты и права доступа. Выберите период заново.", reply_markup=nav)
        if request_actor() != actor or actor not in self.managers():
            return
        if not result["count"]:
            return await m.answer("За этот период записей нет.", reply_markup=nav)
        upload = BufferedInputFile(result["csv"].encode("utf-8"), filename=result["name"])
        caption = ("История карточки" if key else "Журнал действий") + f' · UTC · записей {result["count"]}'
        await m.answer_document(upload, caption=caption, protect_content=True, reply_markup=nav)

    async def export_dates(self, m, state):
        if not self.private_admin(m) or not isolated() or m.from_user.id not in self.managers():
            return
        ctx = (await state.get_data()).get("audit_dates")
        await state.clear()
        if not ctx or ctx[0] != m.from_user.id or time.monotonic() > ctx[2]:
            return await m.answer("Откройте журнал заново.")
        return await self.send_export(m, ctx[0], ctx[1], m.text.strip())

    async def history(self, c, state, action):
        match = re.fullmatch(r"admins:(history|export):([0-9]{1,4}|dates)(?::([a-f0-9]{20}))?", action)
        if not match:
            return
        op, choice, key = match.groups()
        key = key or ""
        suffix = ":" + key if key else ""
        await state.clear()
        actor = c.from_user.id
        if op == "export":
            if choice == "0":
                prefix = "admins:export:"
                rows = [[("Сегодня", prefix + "1" + suffix), ("7 дней", prefix + "7" + suffix),
                         ("30 дней", prefix + "30" + suffix)],
                        [("Указать даты", prefix + "dates" + suffix)], back("admins:history:0" + suffix)]
                title = "История этой карточки" if key else "Общий журнал"
                return await self.show(c, title + " · CSV\nВыберите период по UTC, включая последний день. "
                                       "В журнале хранится до 2 000 действий на сервере. "
                                       "Вместо Telegram ID в файле будут номера участников.", kb(rows))
            if choice == "dates" and self.dates_state is not None:
                await state.set_state(self.dates_state)
                await state.update_data(audit_dates=[actor, key, time.monotonic() + 180])
                return await self.show(c, "Введите одну дату или две через пробел, например 01.12.2026 15.12.2026. "
                                       "Обе даты входят в период по UTC.", kb([back("admins:export:0" + suffix)]))
            if choice in ("1", "7", "30"):
                return await self.send_export(c.message, actor, key, choice)
            return
        if not choice.isdigit() or int(choice) >= 2000:
            return
        offset = int(choice)
        result = await asyncio.to_thread(personal, actor, "history", [key, offset] if key else offset)
        entries = result["rows"]
        ids = {row[1] for row in entries if row[1]}
        labels = dict(zip(ids, await asyncio.gather(*(self.label(uid) for uid in ids))))
        title = "История изменений" if key else "Журнал действий"
        lines = [f"📋 <b>{title} · UTC</b>"]
        if key:
            lines.append("Старые записи без точного ID остались в общем журнале.")
        for when, uid, name, target, status in entries:
            who = html.escape(labels[uid][:64]) if uid else ("Клиент" if uid is None else "Консоль")
            if key:
                target = target.partition(" · ")[2]
            lines.append(f"\n{when} · {who}\n{name}" + (" · " + html.escape(target) if target else "") + " · " + status)
        if not entries:
            lines.append("Пока нет записей.")
        arrows = []
        if offset:
            arrows.append(("←", f"admins:history:{max(0,offset-7)}" + suffix))
        if result["more"]:
            arrows.append(("→", f"admins:history:{offset+7}" + suffix))
        rows = [arrows] if arrows else []
        if entries:
            rows.append([("📥 Экспорт за период", "admins:export:0" + suffix)])
        rows.append(back("hub:extra:" + key if key else "menu:service"))
        if self.private_admin(c) and actor in self.managers():
            return await self.show(c, "\n".join(lines), kb(rows))

    async def menu(self, c, state, action):
        if not self.private_admin(c) or c.from_user.id not in self.managers():
            return
        note = ""
        if action.startswith(("admins:history:", "admins:export:")) and isolated():
            return await self.history(c, state, action)
        if action == "admins:add":
            await state.clear()
            await state.set_state(self.input_state)
            return await self.show(c, "Введите числовой Telegram ID нового администратора.", kb([back("admins:list")]))
        if action.startswith(("admins:promote:", "admins:demote:")):
            _, op, value = action.split(":", 2)
            if (re.fullmatch(r"[1-9][0-9]{0,15}", value)
                    and int(value) in self.admins - {self.owner, c.from_user.id}
                    and (int(value) in self.managers()) == (op == "demote")):
                return await self.show(c, *await self.confirmation(state, int(value), op))
            return
        if action.startswith("admins:remove:"):
            value = action.removeprefix("admins:remove:")
            if re.fullmatch(r"[1-9][0-9]{0,15}", value) and int(value) in self.admins - {self.owner, c.from_user.id}:
                return await self.show(c, *await self.confirmation(state, int(value), False))
        if action.startswith("admins:apply:"):
            change = (await state.get_data()).get("admin_change")
            await state.clear()
            if change and action == "admins:apply:" + change[0] and time.monotonic() <= change[3]:
                try:
                    if isolated():
                        if len(change) != 5:
                            raise ValueError("Подтверждение устарело.")
                        await self.save(c.from_user.id, change[1], change[2], ticket=change[4])
                    else:
                        await self.save(c.from_user.id, change[1], change[2])
                    note = "Список обновлён.\n"
                except ValueError as exc:
                    note = html.escape(str(exc)) + "\n"
                except OSError:
                    note = "Не удалось записать настройки. Проверьте bot.env через SSH.\n"
            else:
                note = "Подтверждение устарело.\n"
        else:
            await state.clear()
        ids = sorted(self.admins - {self.owner})
        labels = await asyncio.gather(*(self.label(uid) for uid in ids))
        if not self.private_admin(c) or c.from_user.id not in self.managers():
            return
        elevated = self.managers()
        rows = []
        for uid, label in zip(ids, labels):
            if uid == c.from_user.id:
                continue
            role = ("Понизить", f"admins:demote:{uid}") if uid in elevated else ("Повысить", f"admins:promote:{uid}")
            rows.append([("Убрать " + label, f"admins:remove:{uid}"), role])
        rows.append([("➕ Добавить администратора", "admins:add")])
        rows.append(back("menu:settings"))
        owner = html.escape(await self.label(self.owner, c.from_user if c.from_user.id == self.owner else None))
        extra = [html.escape(label) for uid,label in zip(ids,labels) if uid in elevated]
        if extra:
            owner += "\nСуперадмины · " + ", ".join(extra)
        return await self.show(c, note + heading("👥", "Администраторы") + f"\n\nВладелец · {owner}\nСменить владельца можно через SSH.", kb(rows))
