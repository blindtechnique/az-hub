"""Telegram role management and revocation of active deliveries."""
import asyncio
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
import html
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import tempfile
import time

from aiogram.exceptions import TelegramAPIError
from bot_keyboard import back, kb
import bot_schedule
import bot_updates
import hub_update


_changes = asyncio.Lock()
_grants = {}
_request = ContextVar("admin_request", default=None)


class Revoked(PermissionError):
    """The request belongs to a previous grant, even after re-adding the user."""


def current(uid):
    request = _request.get()
    return request is None or request[0] != uid or _grants.get(uid) is request[1]


def private_admin(event, is_admin):
    message = getattr(event, "message", None) or event
    chat = getattr(message, "chat", None)
    sender = getattr(event, "from_user", None)
    return bool(chat and sender and chat.type == "private" and sender.id == chat.id and is_admin(sender.id))


def install_guards(dp, bot, is_admin):
    """Keep long-running handlers and their child tasks tied to the original grant."""
    async def inbound(handler, event, data):
        if not private_admin(event, is_admin):
            return
        uid = event.from_user.id
        token = _request.set((uid, _grants.setdefault(uid, object())))
        try:
            return await handler(event, data)
        except Revoked:
            return
        finally:
            _request.reset(token)

    async def outbound(make_request, bot, method):
        # getChat must still work for a prospective administrator.
        if method.__api_method__.startswith(("send", "editMessage")):
            uid = getattr(method, "chat_id", None)
            if uid is not None and not is_admin(uid):
                raise Revoked()
        return await make_request(bot, method)

    dp.message.middleware(inbound)
    dp.callback_query.middleware(inbound)
    bot.session.middleware(outbound)


def _persist(root, owner, admins, actor, target, add):
    """The first configured ID is the owner. Keep the installer's fallback in sync."""
    managers = hub_update.managers(root, owner, admins)
    if actor not in managers or actor == target or target == owner or not 0 < target < 2**52:
        raise ValueError("Недопустимый администратор")
    role = add in ("promote", "demote")
    if role and (target not in admins or (target in managers) == (add == "promote")):
        raise ValueError("Роль уже изменилась. Откройте список заново")
    if not role and (target in admins) == add:
        raise ValueError("Список уже изменился")
    if not role and type(add) is not bool:
        raise ValueError("Недопустимая роль")
    updated = admins | {target} if add else admins - {target}
    value = ",".join(map(str, [owner, *sorted(updated - {owner})]))
    config = root / "bot.env"
    state = root / "install-state.env"
    field = re.compile(r"""(?m)^AWG_BOT_ADMINS=(['"]?)([0-9, ]*)\1$""")
    changes = []
    for path in (state, config):
        if path.is_symlink():
            raise ValueError("Проверьте файлы установки через SSH")
        if path == state and not path.exists():
            continue
        original = path.read_text()
        if path == state and "AWG_BOT_ADMINS=" not in original:
            continue
        matches = field.findall(original)
        if len(matches) != 1 or original.count("AWG_BOT_ADMINS=") != 1:
            raise ValueError("Проверьте список администраторов через SSH")
        raw_ids = matches[0][1]
        # A component-only installation may leave the installer fallback empty.
        if path != state or raw_ids:
            ids = [int(x) for x in raw_ids.split(",") if x.strip()]
            if not ids or ids[0] != owner or set(ids) != admins:
                raise ValueError("Список изменён вне бота. Проверьте настройки через SSH")
        changes.append((path, original, field.sub(lambda m: "AWG_BOT_ADMINS=" + m[1] + value + m[1], original)))

    # A new grant must never inherit powers from a prior membership.
    delegated = managers - {owner, target}
    if add == "promote":
        delegated.add(target)
    path = root / ".bot-superadmins.json"
    if path.is_symlink():
        raise ValueError("Проверьте файл ролей")
    if role or path.exists():
        bot_updates.write_json(path, dict(owner=owner, ids=sorted(delegated)))
    if role:
        return None

    def write_private(path, content):
        tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
        try:
            with tmp as f:
                f.write(content.encode())
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)

    done = []
    try:
        for path, original, new in changes:
            if path.read_text() != original:
                raise ValueError("Файл настроек изменился. Откройте список заново")
            write_private(path, new)
            done.append((path, original))
    except Exception:
        for path, original in reversed(done):
            write_private(path, original)
        raise
    return value


async def change(root, owner, admins, actor, target, add, *, dp, bot, archives, edits):
    """Serialize writes and publish in place so the scheduler sees the same set."""
    async def commit():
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
            await asyncio.shield(task)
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
        await state.update_data(admin_change=(nonce, target, add, time.monotonic() + 120))
        verb = "Дать права администратора" if add else "Отозвать права администратора"
        warning = "\nАдминистратор сможет управлять клиентами, получать резервные копии с ключами и редактировать списки AntiZapret." if add else "\nУже выданные VPN-ключи останутся действительными."
        if add == "promote":
            verb = "Дать права суперадмина"
            warning = "\nПолное управление сервером через бота, включая восстановление, обновления, назначение других суперадминов и доступ к отчётам."
        elif add == "demote":
            verb = "Оставить права обычного администратора"
            warning = "\nПерсональные отчёты и уведомления о сервере отключатся. Доступ к клиентам и бэкапам останется."
        return (f"{verb} для {html.escape(await self.label(target))}?{warning}",
                kb([[("Подтвердить в течение 2 минут", "admins:apply:" + nonce)], back("admins:list")]))

    async def typed_value(self, m, state):
        if not self.private_admin(m) or m.from_user.id not in self.managers():
            return
        value = m.text.strip()
        if not re.fullmatch(r"[1-9][0-9]{0,15}", value) or int(value) >= 2**52 or int(value) in self.admins:
            return await m.answer("Нужен числовой Telegram ID нового администратора.", reply_markup=kb([back("admins:list")]))
        text, markup = await self.confirmation(state, int(value), True)
        await m.answer(text, reply_markup=markup, parse_mode="HTML")

    async def menu(self, c, state, action):
        if not self.private_admin(c) or c.from_user.id not in self.managers():
            return
        note = ""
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
        rows.extend([[("➕ Добавить администратора", "admins:add")], back("info:server")])
        owner = html.escape(await self.label(self.owner, c.from_user if c.from_user.id == self.owner else None))
        extra = [html.escape(label) for uid,label in zip(ids,labels) if uid in elevated]
        if extra:
            owner += "\nСуперадмины · " + ", ".join(extra)
        return await self.show(c, note + f"<b>Администраторы</b>\nВладелец · {owner}\nСменить владельца можно через SSH.", kb(rows))
