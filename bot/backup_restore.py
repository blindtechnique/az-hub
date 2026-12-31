"""Telegram backup delivery and confirmed, two-stage recovery."""
import asyncio
from collections.abc import Awaitable, Callable, Mapping
from contextvars import ContextVar
from typing import Any
import html
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

from aiogram.exceptions import TelegramAPIError
from aiogram.types import FSInputFile, Message

from bot_keyboard import back, kb
from message_format import heading
import bot_jobs
import archive_core as core
from archive_core import LABEL, RecoveryNotice, archive_type

BACKUP_SH = os.environ.get("AWG_BACKUP_SH", "/usr/local/bin/awg-backup")
HUB_ARCHIVES = Path("/var/backups/az-hub")
ARCHIVE_PART = 18 * 1024 * 1024  # Each part must also fit Telegram getFile.
RESTORE_ERRORS = (OSError, ValueError, EOFError, zlib.error, tarfile.TarError, TelegramAPIError, asyncio.TimeoutError, subprocess.TimeoutExpired)
_outgoing = ContextVar("outgoing", default=None)
RESTORE_BACK = "archive:restore"
CHAT_COPIES = {"archive:send": ("hub",), "archive:stock": ("stock",), "archive:both": ("stock", "hub")}
VPS_COPIES = {"archive:create": "hub", "archive:store-stock": "stock"}
BACKUP_ACTIONS = CHAT_COPIES.keys() | VPS_COPIES.keys()
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


def write_backup_part(source, target, size):
    with target.open("xb") as dst:
        while size:
            block = source.read(min(size, 1024 * 1024))
            if not block:
                raise OSError("Incomplete archive")
            dst.write(block)
            size -= len(block)


async def route_archive(c: Any, action: str, state: Any, *, bot: Any,
                        menu: Callable[..., Awaitable[Any]], key_state: Any, isolated: bool,
                        features: Callable[[], Mapping[str, Any]]) -> Any:
    """Only isolated handlers accept password state and resumable recovery."""
    await state.clear()
    if action in BACKUP_ACTIONS or (isolated and action.startswith("archive:key")):
        async with bot_jobs.activity(bot, c.message.chat.id):
            if isolated:
                return await menu(c, action, state=state, key_state=key_state)
            return await menu(c, action)
    if isolated:
        return await menu(c, action, resumable=c.from_user.id in features()["resumable"])
    return await menu(c, action)


class BackupRestore:
    def __init__(self, *, bot, run, show, component_bundle, versions, private_admin,
                 standalone_vless, client_lock, available=None, manager=None):
        self.bot = bot
        self.run = run
        self.show = show
        self.component_bundle = component_bundle
        self.available = available
        self.manager = manager or (lambda uid: False)
        self.versions = versions
        self.private_admin = private_admin
        self.standalone_vless = standalone_vless
        self.client_lock = client_lock
        self._pending_restore = {}

    async def allowed(self, c, permitted):
        return await permitted() if permitted else self.private_admin(c)

    def saved_path(self, path):
        return path

    async def send_hub_archive(self, c, path, digest, label="AZ-Hub", *, permitted=None):
        if path.suffix != ".enc" or not await asyncio.to_thread(core.sealed, path):
            raise ValueError("Разрешена отправка только зашифрованных архивов")
        size = path.stat().st_size
        count = (size + ARCHIVE_PART - 1) // ARCHIVE_PART
        if not count:
            raise OSError("Empty archive")
        # Keep one private part on disk at a time. Never load a full backup into RAM.
        with path.open("rb") as source, tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            for i in range(count):
                part = path
                if count > 1:
                    part = Path(tmp, f"{path.name}.part{i+1:03}")
                    await asyncio.to_thread(write_backup_part, source, part, min(ARCHIVE_PART, size - source.tell()))
                if not await self.allowed(c, permitted):
                    raise PermissionError("Administrator access revoked")
                caption = label + " · " + path.name
                if count > 1:
                    caption += f" · часть {i+1} из {count}\nСоберите все части по порядку перед восстановлением."
                caption += "\n🔐 Архив зашифрован. Храните пароль отдельно от копии."
                caption += "\nSHA256 всего архива\n<code>" + digest + "</code>"
                await self.bot.send_document(c if permitted else c.from_user.id, FSInputFile(part, filename=part.name),
                                        caption=caption, parse_mode="HTML", request_timeout=300)
                if count > 1:
                    part.unlink()
                    if i + 1 < count:
                        await asyncio.sleep(1)
        return count

    def bundle_cmd(self, action, *args):
        return ["/usr/bin/python3", "-IB", str(self.component_bundle()), action, *map(str, args)]

    def recovery_guide(self, records, missing):
        data = {k: (path.name, digest, (path.stat().st_size + ARCHIVE_PART - 1) // ARCHIVE_PART)
                for k, (path, digest) in records.items()}
        source = Path(__file__).resolve().parents[1] / "overlay/bin/restore_guide.py"
        cmd = ([sys.executable, "-IB", str(source)] if source.is_file()
               else self.bundle_cmd("hub-backup", "guide"))
        result = subprocess.run(cmd, input=json.dumps(dict(records=data, missing=missing, versions=self.versions())).encode(),
                                capture_output=True, timeout=30)
        if result.returncode:
            raise ValueError("Не удалось подготовить инструкцию")
        return result.stdout.decode("utf-8")

    async def send_guide(self, c, records, missing, *, permitted=None):
        text = await asyncio.to_thread(self.recovery_guide, records, missing)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ("restore.txt" if set(records) == {"stock", "hub"} else "instructions.txt")
            path.write_text(text, encoding="utf-8")
            if not await self.allowed(c, permitted):
                raise PermissionError
            await self.bot.send_document(c if permitted else c.from_user.id, FSInputFile(path, filename=path.name),
                                    caption=("Сохраните restore.txt вместе с обоими архивами. Мастер сам проверит их при переносе."
                                             if path.name == "restore.txt" else "Инструкция для ручного восстановления."))

    async def make_archive(self, kind):
        cmd = core.backup_command(self.bundle_cmd, kind, _outgoing.get())
        for delay in (0, 0.25, 0.5, 1, 2):
            if delay:
                await asyncio.sleep(delay)
            rc, out, _ = await bot_jobs.finish_in_thread(self.run, cmd, timeout=300)
            if rc != os.EX_TEMPFAIL:
                break
        return core.backup_info(kind, rc, out, _outgoing.get() or HUB_ARCHIVES)

    async def scheduled(self, uid, permitted):
        return await self.outgoing(self._scheduled, uid, permitted)

    async def _scheduled(self, uid, permitted):
        records = {}
        try:
            async with bot_jobs.maintenance:
                for kind in ("stock", "hub"):
                    if not await permitted():
                        raise PermissionError
                    records[kind] = await self.make_archive(kind)
                    if not records[kind][1]:
                        raise ValueError("Нет контрольной суммы")
            for kind, (path, digest) in records.items():
                await self.send_hub_archive(uid, path, digest, LABEL[kind], permitted=permitted)
            await self.send_guide(uid, records, [], permitted=permitted)
        finally:
            for path, _ in records.values():
                path.unlink(missing_ok=True)

    async def outgoing(self, action, *args):
        with tempfile.TemporaryDirectory(prefix="az-outgoing-") as tmp:
            scope = _outgoing.set(Path(tmp))
            try:
                return await action(*args)
            finally:
                _outgoing.reset(scope)

    async def deliver(self, c, kinds):
        return await self.outgoing(self._deliver, c, kinds)

    async def _deliver(self, c, kinds):
        await self.show(c, "Готовлю копии. Дождитесь отчёта о доставке.", kb([back()]))
        records, missing, report = {}, [], []
        # Both backends publish uniquely named archives. Once prepared, they can
        # be uploaded while the next administrator's job is running.
        async with bot_jobs.maintenance:
            for kind in kinds:
                if not self.private_admin(c):
                    return
                try:
                    path, digest = await self.make_archive(kind)
                    if digest:
                        records[kind] = path, digest
                except RESTORE_ERRORS:
                    continue
        for kind in kinds:
            if not self.private_admin(c):
                return
            if kind not in records:
                missing.append(kind)
                report.append(f"⚠️ {LABEL[kind]} · копия не подготовлена.")
                if kind == "stock":
                    report.append("Проверьте штатный client.sh и поддержку unshare. Повторите через консоль az-hub.")
                continue
            path, digest = records[kind]
            try:
                count = await self.send_hub_archive(c, path, digest, LABEL[kind])
                report.append(f"✅ {LABEL[kind]} · отправлено файлов {count}")
            except RESTORE_ERRORS:
                missing.append(kind)
                report.append(f"⚠️ {LABEL[kind]} · доставка не подтверждена. Повторите отправку.")
        if not self.private_admin(c):
            return
        try:
            await self.send_guide(c, records, missing)
            report.append("Инструкция отправлена отдельным файлом.")
        except RESTORE_ERRORS:
            report.append("⚠️ Инструкция не доставлена. Сохраните суммы из подписей к архивам или запросите новый комплект.")
        await c.message.answer("\n".join(report), parse_mode="HTML", reply_markup=kb([back("archive:save")]))
        return await self.show(c, "Отчёт о доставке отправлен ниже.", kb([back()]))

    async def archive_menu(self, c, action, *, resumable=None):
        if not self.private_admin(c):
            return
        if action in VPS_COPIES and not self.manager(c.from_user.id):
            return await self.show(c, "Сохранять на VPS может владелец или суперадминистратор.", kb([back("archive:save")]))
        available = self.available() if self.available is not None else self.component_bundle().is_file()
        rows = []
        if action.startswith(("archive:load:", "archive:apply:", "archive:check:")):
            return await self.recovery_action(c, action)
        if action == "archive:guide":
            try:
                await self.send_guide(c, {}, [])
                text = "Инструкция отправлена в этот чат."
            except RESTORE_ERRORS:
                text = "Не удалось отправить инструкцию. Повторите позже."
            return await self.show(c, text, kb([back("archive:restore")]))
        if action in BACKUP_ACTIONS:
            if not available:
                return await self.show(c, "Обновите инструменты AZ-Hub.", kb([back()]))
            if action in CHAT_COPIES:
                return await self.deliver(c, CHAT_COPIES[action])
            kind = VPS_COPIES[action]
            try:
                async with bot_jobs.maintenance:
                    if not self.private_admin(c) or not self.manager(c.from_user.id):
                        return
                    path, _ = await self.make_archive(kind)
            except RESTORE_ERRORS:
                return await self.show(c, "Не удалось создать копию. Проверьте сервер.", kb([back()]))
            if self.private_admin(c):
                return await self.show(c, f"✅ Копия {LABEL[kind]} на сервере\n<code>" + html.escape(str(self.saved_path(path))) + "</code>", kb([back()]))
            return
        if action == "archive:save":
            text = (heading("💾", "Резервная копия") + "\n\nПолная копия включает два архива и restore.txt для переноса на новый VPS. "
                    "Мастер сам проверит оба архива по restore.txt. При отправке в Telegram копии на VPS не сохраняются.\n\n"
                    "🔐 Оба архива шифруются. Введите пароль при выдаче или сохраните его для своего аккаунта. "
                    "Для личного расписания нужен сохранённый пароль. Токен бота сохраните отдельно.")
            if available:
                rows.extend([[("📦 Оба архива и инструкция", "archive:both")],
                             [("Только AntiZapret", "archive:stock"), ("Только AZ-Hub", "archive:send")]])
                if self.manager(c.from_user.id):
                    rows.append([("На VPS · AntiZapret", "archive:store-stock"), ("На VPS · AZ Hub", "archive:create")])
                rows.extend([[("🔐 Пароль бэкапов", "archive:key")],
                             [("🕒 Расписание копий", "schedule:menu")]])
        else:
            text = (heading("♻️", "Восстановление") + "\n\nВыберите копию этого сервера. Сначала проверю файлы и покажу план. "
                    "Для .enc нужен сохранённый личный пароль. Для другого пароля, переезда или неподписанных копий используйте SSH.")
            if available:
                if resumable is None:
                    resumable = self.resume_file(c.from_user.id).is_file()
                if resumable:
                    rows.extend([[("Продолжить AZ-Hub", "archive:load:resume")],
                                 [("Отменить второй шаг", "archive:load:forget")]])
                rows.extend([[("Оба архива · с перезагрузкой", "archive:load:both")],
                             [("AntiZapret · с перезагрузкой", "archive:load:stock")],
                             [("Только AZ-Hub", "archive:load:hub")]])
            if not self.standalone_vless():
                rows.append([("Прежний архив AWG", "archive:load:awg")])
            rows.append([("📄 Инструкция и переезд", "archive:guide")])
        return await self.show(c, text, kb(rows + [back("menu:service")]))

    def drop_restore(self, uid, expected=None):
        task = self._pending_restore.get(uid)
        if task and (expected is None or task is expected):
            self._pending_restore.pop(uid)
            task["timer"].cancel()
            if not task.get("busy"):
                task["tmp"].cleanup()

    def expire_restore(self, uid, task, seconds):
        if task.get("timer"):
            task["timer"].cancel()
        task["until"] = time.monotonic() + seconds
        task["timer"] = asyncio.get_running_loop().call_later(seconds, self.drop_restore, uid, task)

    async def recovery_plan(self, kind, path):
        actual = await asyncio.to_thread(archive_type, path)
        if actual != kind:
            raise RecoveryNotice(f"Получен архив «{LABEL[actual]}». Сейчас нужен «{LABEL[kind]}».")
        cmd = core.plan_command(kind, path, self.bundle_cmd, BACKUP_SH)
        return core.plan_text(kind, *await asyncio.to_thread(self.run, cmd, timeout=300))

    async def prepare_plans(self, uid, task):
        kind = task["next"]
        task["plans"][kind] = await self.recovery_plan(kind, task["path"])

    async def review_upload(self, uid, task):
        kind = task["next"]
        await self.prepare_plans(uid, task)
        task["part"] = 0
        task["prefix"] = ""
        if task["both"] and kind == "stock":
            task["next"] = "hub"
            task["path"] = Path(task["tmp"].name)/"hub.tar.gz"
            self.expire_restore(uid, task, 900)
            return "AntiZapret проверен. Теперь пришлите архив AZ-Hub.", kb([back(RESTORE_BACK)])
        task["next"] = None
        task["nonce"] = secrets.token_hex(10)
        self.expire_restore(uid, task, 120)
        native = "stock" in task["plans"]
        text = heading("♻️", "План восстановления") + "\n\n" + html.escape("\n\n".join(task["plans"].values()))
        if task["both"]:
            text += "\n\nПосле перезагрузки откройте «Восстановить → Продолжить AZ-Hub». Второй шаг потребует подтверждения."
        if task.get("approval"):
            text += f'\n\nСначала разрешите действие в консоли сервера\n<code>az-hub --approval {task["approval"]}</code>'
        text += "\n\nПодтверждение действует 2 минуты."
        label = "Восстановить AntiZapret и перезагрузить VPS" if native else "Применить восстановление"
        return text, kb([[(label, "archive:apply:" + task["nonce"])], back(RESTORE_BACK)])

    def resume_file(self, uid):
        return HUB_ARCHIVES / f".resume-{uid}.tar.gz"

    def remember_second_step(self, uid, path):
        core.remember(self.resume_file(uid), path, BOOT_ID)

    async def forget(self, uid):
        self.resume_file(uid).unlink(missing_ok=True)
        self.resume_file(uid).with_suffix(".boot").unlink(missing_ok=True)

    async def load_resume(self, uid, task):
        if self.resume_file(uid).with_suffix(".boot").read_text() == BOOT_ID.read_text():
            raise RecoveryNotice("Сначала дождитесь перезагрузки и проверьте восстановление AntiZapret.")
        await asyncio.to_thread(shutil.copyfile, self.resume_file(uid), task["path"])

    async def apply_recovery(self, c, task):
        uid = c.from_user.id
        root = Path(task["tmp"].name)
        for kind, expected in task["plans"].items():
            if await self.recovery_plan(kind, root/(kind+".tar.gz")) != expected:
                raise RecoveryNotice("План изменился. Откройте восстановление заново.")
        if not self.private_admin(c) or self._pending_restore.get(uid) is not task:
            raise RecoveryNotice("Запрос отменён.")
        if "stock" in task["plans"]:
            if task["both"]:
                async with bot_jobs.maintenance:
                    if not self.private_admin(c) or self._pending_restore.get(uid) is not task:
                        raise RecoveryNotice("Запрос отменён.")
                    await self.make_archive("hub")
            rc, digest, _ = await asyncio.to_thread(self.run, self.bundle_cmd("stock-backup","stage",root/"stock.tar.gz"))
            if rc or not re.fullmatch("[0-9a-f]{64}", digest):
                raise RecoveryNotice("Не удалось подготовить штатную копию. Восстановление не запущено.")
            if task["both"]:
                await asyncio.to_thread(self.remember_second_step, uid, root/"hub.tar.gz")
            if not self.private_admin(c) or self._pending_restore.get(uid) is not task:
                raise RecoveryNotice("Запрос отменён.")
            unit = "az-hub-stock-restore"
            cmd = core.stock_command(self.bundle_cmd, digest, self.client_lock)
            rc, _, _ = await asyncio.to_thread(self.run, cmd, timeout=30)
            if rc:
                raise RecoveryNotice("Запуск не подтверждён. Перед повтором проверьте systemctl status " + unit + ".timer")
            text = ("Запланировано штатное восстановление с перезагрузкой. Дождитесь загрузки и проверьте подключения. "
                    "Если сервер не перезагрузился, проверьте журнал командой journalctl -u " + unit + ".service")
            if task["both"]:
                text += "\nПосле проверки базы откройте «Восстановить → Продолжить AZ-Hub»."
            return text
        kind = next(iter(task["plans"]))
        path = root/(kind+".tar.gz")
        cmd = (self.bundle_cmd("hub-backup","restore",path,"--apply") if kind=="hub" else
               core.legacy_command(BACKUP_SH, path))
        rc, _, _ = await asyncio.to_thread(self.run, cmd, timeout=900)
        if rc:
            raise RecoveryNotice("Завершение не подтверждено. Проверьте Доктор, журнал и состояние служб до повтора.")
        if task.get("resume"):
            self.resume_file(uid).unlink(missing_ok=True)
            self.resume_file(uid).with_suffix(".boot").unlink(missing_ok=True)
        return "✅ Восстановление завершено. Проверьте Доктор и прежние подключения."

    async def recovery_action(self, c, action):
        uid = c.from_user.id
        _, op, value = action.split(":",2)
        nav = kb([back(RESTORE_BACK)])
        if op == "load":
            self.drop_restore(uid)
            if value == "forget":
                try:
                    await self.forget(uid)
                except RESTORE_ERRORS:
                    return await self.show(c, "Не удалось отменить второй шаг. Проверьте состояние восстановления.", nav)
                return await self.show(c,"Ожидание второго шага отменено. Исходные архивы сохранены.",nav)
            if value not in (*LABEL,"both","resume"):
                return
            kind = {"both":"stock","resume":"hub"}.get(value,value)
            tmp = tempfile.TemporaryDirectory(prefix="az-upload-")
            task = dict(tmp=tmp,path=Path(tmp.name)/(kind+".tar.gz"),next=kind,both=value=="both",
                        resume=value=="resume",plans={},part=0,prefix="",nonce=secrets.token_hex(10))
            self._pending_restore[uid] = task
            self.expire_restore(uid,task,900)
            if value != "resume":
                return await self.show(c,f"Пришлите архив «{LABEL[kind]}» этого сервера. Части отправляйте по одной с первой. "
                                  "После последней нажмите «Проверить части». Перед применением покажу план.",nav)
        else:
            task = self._pending_restore.get(uid)
            if not task or task["nonce"] != value or time.monotonic() >= task["until"]:
                return await self.show(c,"Запрос устарел. Откройте восстановление заново.",nav)
            if task.get("busy"):
                return
        task["busy"] = True
        try:
            if op == "load":
                await self.load_resume(uid, task)
                text,nav = await self.review_upload(uid,task)
            elif op == "check" and task["part"] and task["next"]:
                text,nav = await self.review_upload(uid,task)
            elif op == "apply" and not task["next"]:
                text = html.escape(await self.apply_recovery(c,task))
                self.drop_restore(uid,task)
            else:
                return
        except RESTORE_ERRORS as exc:
            text = html.escape(str(exc)) if isinstance(exc,RecoveryNotice) else "Проверка не завершена. Проверьте комплект и повторите."
            self.drop_restore(uid,task)
        finally:
            task["busy"] = False
            if self._pending_restore.get(uid) is not task:
                task["tmp"].cleanup()
        return await self.show(c,text,nav)

    async def on_document(self, m: Message):
        if not self.private_admin(m):
            return
        uid = m.from_user.id
        task = self._pending_restore.get(uid)
        if not task or not task["next"] or time.monotonic() >= task["until"]:
            return await m.answer("Для загрузки копии откройте «Восстановить» и выберите тип архива.",
                                  reply_markup=kb([[("Восстановить","archive:restore")]]))
        if task.get("busy"):
            return await m.answer("Дождитесь проверки предыдущего файла и повторите отправку.")
        name = m.document.file_name or ""
        part = re.fullmatch(r"(.+\.tar\.gz(?:\.enc)?)\.part([0-9]{3})",name,re.I)
        nav = kb([back(RESTORE_BACK)])
        if (m.document.file_size or 0)>20*1024**2:
            return await m.answer("Документы больше 20 МиБ восстановите через SSH. "
                                  "Инструкция доступна в меню восстановления. Пароль в чат не отправляйте.",reply_markup=nav)
        if part:
            if int(part[2]) != task["part"]+1 or (task["prefix"] and part[1]!=task["prefix"]):
                return await m.answer(f"Нужна часть {task['part']+1:03} того же архива.",reply_markup=nav)
        elif task["part"] or not name.lower().endswith((".tar.gz",".tgz",".tar.gz.enc",".tgz.enc")):
            return await m.answer("Нужен .tar.gz.enc, .tar.gz или очередная часть этого же архива.",reply_markup=nav)
        task["busy"] = True
        try:
            f = await self.bot.get_file(m.document.file_id)
            with task["path"].open("ab") as dst:
                await self.bot.download_file(f.file_path,dst,seek=False)
            if task["path"].stat().st_size>2*1024**3:
                raise RecoveryNotice("Слишком большой архив. Используйте SSH.")
            if not self.private_admin(m) or self._pending_restore.get(uid) is not task:
                return
            if part:
                task["part"] += 1
                task["prefix"] = part[1]
                task["nonce"] = secrets.token_hex(10)
                self.expire_restore(uid,task,900)
                text = f"Получена часть {task['part']:03}. Пришлите следующую или проверьте комплект."
                nav = kb([[("Проверить части","archive:check:"+task["nonce"])],back(RESTORE_BACK)])
            else:
                text,nav = await self.review_upload(uid,task)
        except RESTORE_ERRORS as exc:
            text = html.escape(str(exc)) if isinstance(exc,RecoveryNotice) else "Не удалось проверить архив. Начните заново с полной копией."
            self.drop_restore(uid,task)
        finally:
            task["busy"] = False
            if self._pending_restore.get(uid) is not task:
                task["tmp"].cleanup()
        await m.answer(text,parse_mode="HTML",reply_markup=nav)
