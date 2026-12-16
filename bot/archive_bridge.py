"""Client for the isolated bot only. The worker never sees Telegram credentials."""
import asyncio
from contextvars import ContextVar
import hashlib
import json
from pathlib import Path
import re
import socket
import struct
import tempfile
import time
from types import SimpleNamespace
from bot_keyboard import kb, back

import archive_core as core
import backup_restore
import bot_admins
import bot_jobs
import message_format

SOCKET = "/run/az-hub-bot-ipc/archive.sock"
_scope = ContextVar("archive_transfer")


def call(actor, op, kind="", arg="", *, stamp="", job="", paths=None, token="", directory=None, password=None):
    if not actor:
        raise PermissionError
    paths = paths or {}
    sizes = {k:p.stat().st_size for k,p in paths.items()}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(1700 if op == "apply" else 660 if op == "plan" else 340 if op == "make" else 30)
        conn.connect(SOCKET)
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 0:
            raise PermissionError
        core.send_header(conn, dict(actor=actor, op=op, kind=kind, arg=arg, stamp=stamp,
                                    job=job, token=token, sizes=sizes, **({"password":password} if password else {})))
        # Match the worker's fixed order even when the caller constructed a
        # two-archive dict in reverse order.
        for key in ("stock", "hub", "awg"):
            if key not in paths:
                continue
            path = paths[key]
            with path.open("rb") as stream:
                while block := stream.read(256 * 1024):
                    conn.sendall(block)
        conn.shutdown(socket.SHUT_WR)
        result = core.header(conn)
        if result.get("error") == "review":
            raise core.RecoveryNotice(result["message"])
        if result.get("error") or not result.get("stamp"):
            raise PermissionError
        if op == "make":
            # Never accept a path over the wire, even from a root-owned socket.
            prefix = "hub" if kind == "hub" else "backup"
            if not re.fullmatch(prefix + r"-[a-zA-Z0-9._-]+\.tar\.gz\.enc", result["name"]):
                raise ValueError
            if arg != "store":
                dest = directory/result["name"]
                core.receive(conn, dest, result["size"])
                with dest.open("rb") as source:
                    if hashlib.file_digest(source, "sha256").hexdigest() != result["digest"]:
                        raise ValueError
        if conn.recv(1):
            raise ValueError
        return result


class IsolatedArchives(backup_restore.BackupRestore):
    async def transfer(self, actor, job, store, action, *args, stamp="", password=None, **kwargs):
        with tempfile.TemporaryDirectory(prefix="az-outgoing-") as tmp:
            scope = _scope.set(dict(actor=actor, job=job, store=store, tmp=Path(tmp), stamp=stamp, password=password))
            try:
                return await action(*args, **kwargs)
            finally:
                _scope.reset(scope)

    async def archive_menu(self, c, action, *, state=None, key_state=None, **kwargs):
        uid = c.from_user.id
        if uid != bot_admins.request_actor() or not self.private_admin(c):
            return
        if action in backup_restore.VPS_COPIES and not self.manager(uid):
            return await super().archive_menu(c, action)
        downloads = backup_restore.BACKUP_ACTIONS
        if action in downloads or action.startswith("archive:key"):
            nav = kb([back("archive:save")])
            try:
                status = await asyncio.to_thread(call, uid, "key-status")
                if action == "archive:key:remove":
                    return await self.show(c, "Забыть пароль? Личное расписание сохранится, но отправка остановится до сохранения нового пароля.",
                                           kb([[("Забыть пароль", "archive:key:erase")], back("archive:key")]))
                if action == "archive:key:erase":
                    await asyncio.to_thread(call, uid, "key-remove", stamp=status["stamp"])
                    return await self.show(c, "Пароль удалён. Для старых копий нужен прежний пароль.", nav)
                if action == "archive:key":
                    rows = [[("Сменить пароль" if status["saved"] else "Сохранить пароль", "archive:key:save")]]
                    if status["saved"]:
                        rows.append([("Забыть пароль", "archive:key:remove")])
                    text = "🔐 Пароль сохранён" if status["saved"] else "🔐 Пароль не сохранён"
                    return await self.show(c, text + "\n\nПароль действует только для вашего аккаунта. Новые копии по расписанию используют его автоматически. Сохраните прежние пароли отдельно от VPS.",
                                           kb(rows + [back("archive:save")]))
                if action == "archive:key:save" or (action in downloads and not status["saved"]):
                    if state is None or key_state is None:
                        return await self.show(c, "Откройте «Бэкап» и задайте пароль.", nav)
                    saving = action == "archive:key:save"
                    await state.set_state(key_state)
                    await state.set_data(dict(archive_action=action, until=time.monotonic()+120, stamp=status["stamp"]))
                    text = ("Сохраню пароль для следующих копий и расписания." if saving else
                            "Использую пароль один раз для выбранной копии.")
                    rows = [] if saving else [[("Настроить сохранение пароля", "archive:key")]]
                    return await self.show(c, "🔐 " + text + "\n\nВведите отдельный пароль из 12–128 символов в течение двух минут. "
                                           "Сообщение пройдёт через Telegram. Попробую удалить его сразу. "
                                           "Не используйте пароль от другого сервиса. Для ввода без Telegram используйте SSH.",
                                           kb(rows + [back("archive:save")]))
                if action not in downloads:
                    return
            except backup_restore.RESTORE_ERRORS:
                return await self.show(c, "Не удалось проверить пароль. Повторите позже.", nav)
        return await self.transfer(uid, "", action in backup_restore.VPS_COPIES, super().archive_menu, c, action, **kwargs)

    async def password_input(self, message, state):
        uid = message.from_user.id
        if uid != bot_admins.request_actor() or not self.private_admin(message):
            return
        data = await state.get_data()
        await state.clear()
        nav = kb([back("archive:save")])
        try:
            await message.delete()
        except backup_restore.RESTORE_ERRORS:
            return await message.answer("Не удалось удалить сообщение. Удалите его вручную и выберите другой пароль.", reply_markup=nav)
        action = data.get("archive_action")
        if time.monotonic() >= data.get("until", 0) or not data.get("stamp"):
            return await message.answer("Время ввода истекло. Откройте «Бэкап» заново.", reply_markup=nav)
        secret = message.text
        if not core.valid_password(secret):
            return await message.answer("Нужно 12–128 символов без переноса строки и пробелов по краям. Повторите из меню.", reply_markup=nav)
        try:
            if action == "archive:key:save":
                await asyncio.to_thread(call, uid, "key-save", stamp=data["stamp"], password=secret)
                return await message.answer("✅ Личный пароль сохранён. Сохраните его также вне Telegram и VPS.", reply_markup=nav)
            if action not in backup_restore.BACKUP_ACTIONS:
                return
            progress = await message.answer("🔐 Подготовка зашифрованной копии…")
            event = SimpleNamespace(message=progress, from_user=message.from_user)
            async with bot_jobs.activity(self.bot, uid):
                await self.transfer(uid, "", action in backup_restore.VPS_COPIES, super().archive_menu, event, action,
                                    stamp=data["stamp"], password=secret)
        except backup_restore.RESTORE_ERRORS:
            return await message.answer("Не удалось завершить операцию. Проверьте права и повторите из меню.", reply_markup=nav)

    async def scheduled_job(self, uid, permitted, job, stamp):
        return await self.transfer(uid, job, False, super().scheduled, uid, permitted, stamp=stamp)

    @staticmethod
    def saved_path(path):
        return backup_restore.HUB_ARCHIVES/path.name

    async def allowed(self, c, permitted):
        if not await super().allowed(c, permitted):
            return False
        state = _scope.get()
        result = await asyncio.to_thread(call, state["actor"], "permit", stamp=state["stamp"], job=state["job"])
        return result["valid"]

    async def make_archive(self, kind):
        state = _scope.get()
        result = await bot_jobs.finish_in_thread(call, state["actor"], "make", kind,
                                                 "store" if state["store"] else "", stamp=state["stamp"],
                                                 job=state["job"], directory=state["tmp"],
                                                 **({"password": state["password"]} if state.get("password") else {}))
        state["stamp"] = result["stamp"]
        return state["tmp"]/result["name"], result["digest"]

    def recovery_guide(self, records, missing):
        state = _scope.get()
        part = backup_restore.ARCHIVE_PART
        data = {k:[p.name, digest, (p.stat().st_size + part - 1)//part] for k,(p,digest) in records.items()}
        result = call(state["actor"], "guide", arg=json.dumps([data, missing]),
                      stamp=state["stamp"], job=state["job"])
        state["stamp"] = result["stamp"]
        return result["text"]

    async def forget(self, uid):
        await asyncio.to_thread(call, uid, "forget")

    async def load_resume(self, uid, task):
        # The second archive stays root-only across reboot.
        pass

    async def prepare_plans(self, uid, task):
        if bot_admins.request_actor() != uid:
            raise PermissionError
        if not task.get("resume") and not await asyncio.to_thread(core.sealed, task["path"]):
            actual = await asyncio.to_thread(core.archive_type, task["path"])
            if actual != task["next"]:
                raise core.RecoveryNotice(f"Получен архив «{core.LABEL[actual]}». Сейчас нужен «{core.LABEL[task['next']]}».")
        if task.get("resume"):
            kind, paths = "resume", {}
        elif task["both"] and task["next"] == "hub":
            kind = "both"
            paths = {k:Path(task["tmp"].name)/(k+".tar.gz") for k in ("stock","hub")}
        else:
            kind = "first" if task["both"] else task["next"]
            paths = {task["next"]:task["path"]}
        result = await bot_jobs.finish_in_thread(call, uid, "plan", kind, paths=paths)
        if self._pending_restore.get(uid) is not task:
            raise core.RecoveryNotice("Запрос отменён.")
        task.update(approval=result.get("approval"), plans=result["plans"], remote_kind=kind, paths=paths, ticket=result.get("confirm"))

    async def apply_recovery(self, c, task):
        uid = c.from_user.id
        async with bot_jobs.maintenance:
            if (not self.private_admin(c) or self._pending_restore.get(uid) is not task
                    or not task.get("ticket") or bot_admins.request_actor() != uid):
                raise core.RecoveryNotice("Запрос отменён.")
            result = await bot_jobs.finish_in_thread(call, uid, "apply", task["remote_kind"],
                                                     paths=task["paths"], token=task.pop("ticket"))
            if not result.get("saved"):
                raise core.RecoveryNotice("Проверьте результат восстановления в диагностике перед повтором.")
        bot_jobs.invalidate_reads()
        if "stock" in task["plans"]:
            text = ("Запланировано штатное восстановление с перезагрузкой. Дождитесь загрузки и проверьте подключения. "
                    "Если сервер не перезагрузился, проверьте журнал командой journalctl -u az-hub-stock-restore.service")
            if task["both"]:
                text += "\nПосле проверки базы откройте «Восстановить → Продолжить AZ-Hub»."
            return text
        return "✅ Восстановление завершено. Проверьте Доктор и прежние подключения."


async def dispatch(job, archives, admins):
    uid, key = job["uid"], job["job"]
    if uid not in admins:
        return
    claim = await asyncio.to_thread(call, uid, "claim", job=key)
    if not claim.get("claimed"):
        return
    stamp = claim["stamp"]

    async def permitted():
        if uid not in admins:
            return False
        try:
            return (await asyncio.to_thread(call, uid, "current", job=key, stamp=stamp))["current"]
        except (OSError, EOFError, ValueError):
            return False

    ok = False
    try:
        if claim["kind"] == "report":
            result = await asyncio.to_thread(call, uid, "report", job=key, stamp=stamp)
            if not await permitted():
                return
            await archives.bot.send_message(uid, message_format.headings(result["text"]), parse_mode="HTML")
        else:
            status = await asyncio.to_thread(call, uid, "key-status", stamp=stamp)
            if not status["saved"]:
                if await permitted():
                    await archives.bot.send_message(uid, "🔐 Отправка пропущена. Сохраните личный пароль в разделе «Бэкап». Расписание сохранено.",
                                                    reply_markup=kb([[("🔐 Пароль бэкапов", "archive:key")]]))
                return
            await archives.scheduled_job(uid, permitted, key, stamp)
        ok = True
    except Exception:
        if await permitted():
            await archives.bot.send_message(uid, "⚠️ Задание не завершено. Проверьте сервер и повторите вручную.")
    finally:
        await asyncio.to_thread(call, uid, "finish", job=key, stamp=stamp, arg="ok" if ok else "error")


async def tick(archives, admins, owner):
    due = await asyncio.to_thread(call, owner, "due")
    for job in due["jobs"]:
        try:
            await dispatch(job, archives, admins)
        except (OSError, EOFError, ValueError):
            # A revoked recipient must not prevent deliveries to other admins.
            continue
