"""Telegram backup delivery and confirmed, two-stage recovery."""
import asyncio
import gzip
import hashlib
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
import bot_jobs

BACKUP_SH = os.environ.get("AWG_BACKUP_SH", "/usr/local/bin/awg-backup")
HUB_ARCHIVES = Path("/var/backups/az-hub")
ARCHIVE_PART = 18 * 1024 * 1024  # Each part must also fit Telegram getFile.
LABEL = {"hub": "AZ-Hub", "stock": "AntiZapret", "awg": "Прежний AWG"}
RESTORE_ERRORS = (OSError, ValueError, EOFError, zlib.error, tarfile.TarError, TelegramAPIError, asyncio.TimeoutError, subprocess.TimeoutExpired)
RESTORE_BACK = "archive:restore"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


def write_backup_part(source, target, size):
    with target.open("xb") as dst:
        while size:
            block = source.read(min(size, 1024 * 1024))
            if not block:
                raise OSError("Incomplete archive")
            dst.write(block)
            size -= len(block)


def archive_type(path):
    # No extraction here. The selected backend verifies the local signature
    # or issuance receipt before trusting any content.
    with gzip.open(path, "rb") as stream:
        size = 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > 2 * 1024**3:
                raise ValueError("size")
    names = set()
    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            if len(names) >= 100000:
                raise ValueError("count")
            names.add(Path(member.name).parts[0] if Path(member.name).parts else "")
    if "hub" in names and "MANIFEST" in names:
        return "hub"
    if "amneziawg" in names and "MANIFEST" in names:
        return "awg"
    if {"wireguard", "easyrsa3"} <= names:
        return "stock"
    raise ValueError("format")


class RecoveryNotice(ValueError):
    pass


class BackupRestore:
    def __init__(self, *, bot, run, show, component_bundle, versions, private_admin,
                 standalone_vless, client_lock):
        self.bot = bot
        self.run = run
        self.show = show
        self.component_bundle = component_bundle
        self.versions = versions
        self.private_admin = private_admin
        self.standalone_vless = standalone_vless
        self.client_lock = client_lock
        self._pending_restore = {}

    async def send_hub_archive(self, c, path, digest, label="AZ-Hub"):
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
                if not self.private_admin(c):
                    raise PermissionError("Administrator access revoked")
                caption = label + " · " + path.name
                if count > 1:
                    caption += f" · часть {i+1} из {count}\nСоберите все части по порядку перед восстановлением."
                caption += "\nВнутри приватные ключи. Храните копию в защищённом месте."
                caption += "\nSHA256 всего архива\n<code>" + digest + "</code>"
                await self.bot.send_document(c.from_user.id, FSInputFile(part, filename=part.name),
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

    async def send_guide(self, c, records, missing):
        text = await asyncio.to_thread(self.recovery_guide, records, missing)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ("restore.txt" if set(records) == {"stock", "hub"} else "instructions.txt")
            path.write_text(text, encoding="utf-8")
            if not self.private_admin(c):
                raise PermissionError
            await self.bot.send_document(c.from_user.id, FSInputFile(path, filename=path.name),
                                    caption=("Сохраните restore.txt вместе с обоими архивами. Мастер сам проверит их при переносе."
                                             if path.name == "restore.txt" else "Инструкция для ручного восстановления."))

    async def make_archive(self, kind):
        cmd = self.bundle_cmd("stock-backup") if kind == "stock" else self.bundle_cmd("hub-backup", "backup")
        for delay in (0, 0.25, 0.5, 1, 2):
            if delay:
                await asyncio.sleep(delay)
            rc, out, _ = await bot_jobs.finish_in_thread(self.run, cmd, timeout=300)
            if rc != os.EX_TEMPFAIL:
                break
        lines = out.splitlines()
        path = Path(lines[-1]) if lines else Path()
        prefix = "backup" if kind == "stock" else "hub"
        if (rc or path.parent != HUB_ARCHIVES or not re.fullmatch(prefix + r"-[\w.-]+\.tar\.gz", path.name)
                or path.is_symlink() or not path.is_file()):
            raise ValueError("archive")
        checksum = re.fullmatch(r"SHA256 ([0-9a-f]{64})", lines[-2]) if len(lines) >= 2 else None
        return path, checksum[1] if checksum else ""

    async def deliver(self, c, kinds):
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
                    report.append("Проверьте штатный client.sh и поддержку unshare. Запасной вариант через SSH — "
                                  "<code>/root/antizapret/client.sh 8</code>.")
                continue
            path, digest = records[kind]
            try:
                count = await self.send_hub_archive(c, path, digest, LABEL[kind])
                report.append(f"✅ {LABEL[kind]} · отправлено файлов {count}")
            except RESTORE_ERRORS:
                missing.append(kind)
                report.append(f"⚠️ {LABEL[kind]} · доставка не подтверждена. Проверьте копию на VPS.")
            report.append("<code>" + html.escape(str(path)) + "</code>")
        if not self.private_admin(c):
            return
        try:
            await self.send_guide(c, records, missing)
            report.append("Инструкция отправлена отдельным файлом.")
        except RESTORE_ERRORS:
            report.append("⚠️ Инструкция не доставлена. Сохраните суммы из подписей к архивам или запросите новый комплект.")
        await c.message.answer("\n".join(report), parse_mode="HTML", reply_markup=kb([back("archive:save")]))
        return await self.show(c, "Отчёт о доставке отправлен ниже.", kb([back()]))

    async def archive_menu(self, c, action):
        if not self.private_admin(c):
            return
        available = self.component_bundle().is_file()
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
        if action in ("archive:create", "archive:send", "archive:stock", "archive:both"):
            if not available:
                return await self.show(c, "Обновите инструменты AZ-Hub.", kb([back()]))
            if action != "archive:create":
                return await self.deliver(c, {"archive:send": ["hub"], "archive:stock": ["stock"],
                                         "archive:both": ["stock", "hub"]}[action])
            try:
                async with bot_jobs.maintenance:
                    if not self.private_admin(c):
                        return
                    path, _ = await self.make_archive("hub")
            except RESTORE_ERRORS:
                return await self.show(c, "Не удалось создать копию. Проверьте сервер.", kb([back()]))
            if self.private_admin(c):
                return await self.show(c, "✅ Копия AZ-Hub на сервере\n<code>" + html.escape(str(path)) + "</code>", kb([back()]))
            return
        if action == "archive:save":
            text = ("<b>Резервная копия</b>\nПолная копия включает два архива и restore.txt для переноса на новый VPS. "
                    "Мастер сам проверит оба архива по restore.txt. Архивы также остаются на сервере.\n\n"
                    "В Telegram попадут приватные ключи без пароля. Штатный архив содержит ключ центра "
                    "сертификации OpenVPN. Токен бота сохраните отдельно.")
            if available:
                rows.extend([[("📦 Оба архива и инструкция", "archive:both")],
                             [("Только AntiZapret", "archive:stock")], [("Только AZ-Hub", "archive:send")],
                             [("Сохранить AZ-Hub только на VPS", "archive:create")]])
            if not self.standalone_vless():
                rows.append([("Прежний архив AWG", "backup:run")])
        else:
            text = ("<b>Восстановление</b>\nВыберите копию этого сервера. Сначала проверю файлы и покажу план. "
                    "Для переезда, старых неподписанных или зашифрованных копий скачайте инструкцию. Пароли в чат не отправляйте.")
            if available:
                if self.resume_file(c.from_user.id).is_file():
                    rows.extend([[("Продолжить AZ-Hub", "archive:load:resume")],
                                 [("Отменить второй шаг", "archive:load:forget")]])
                rows.extend([[("Оба архива · с перезагрузкой", "archive:load:both")],
                             [("AntiZapret · с перезагрузкой", "archive:load:stock")],
                             [("Только AZ-Hub", "archive:load:hub")]])
            if not self.standalone_vless():
                rows.append([("Прежний архив AWG", "archive:load:awg")])
            rows.append([("📄 Инструкция и переезд", "archive:guide")])
        return await self.show(c, text, kb(rows + [back()]))

    async def legacy_backup(self, c):
        if not self.private_admin(c):
            return await self.show(c, "Получить ключи можно только в личном чате.", kb([back()]))
        await self.show(c, "💾 Создаю бэкап…", kb([back()]))
        async with bot_jobs.maintenance:
            if not self.private_admin(c):
                return
            rc, out, _ = await bot_jobs.finish_in_thread(self.run, [BACKUP_SH, "backup", "--telegram"], timeout=300)
        path = Path(out.splitlines()[-1].strip()) if out else Path()
        if rc or not path.is_file() or path.is_symlink():
            return await self.show(c, "Не удалось создать архив AWG.", kb([back()]))
        try:
            with path.open("rb") as stream:
                digest = (await asyncio.to_thread(hashlib.file_digest,stream,"sha256")).hexdigest()
            await self.send_hub_archive(c,path,digest,LABEL["awg"])
        except RESTORE_ERRORS:
            return await self.show(c, "Не удалось отправить архив AWG. Проверьте копию на VPS.", kb([back()]))
        return await self.show(c, "✅ Бэкап отправлен.", kb([back()]))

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
        if kind == "stock":
            cmd = self.bundle_cmd("stock-backup", "check", path)
        elif kind == "hub":
            cmd = self.bundle_cmd("hub-backup", "restore", path, "--plan")
        else:
            cmd = [BACKUP_SH, "restore", str(path), "--telegram", "--plan"]
        rc, out, err = await asyncio.to_thread(self.run, cmd, timeout=300)
        if rc:
            reason = "Проверьте подпись, совместимость и состав копии. Для переноса используйте инструкцию."
            if kind == "stock":
                reason = ("Принимаются только штатные копии, выданные этим сервером через AZ-Hub. "
                          "Проверьте также, что в /root нет старого backup*.tar.gz и каталогов распаковки.")
            raise RecoveryNotice(LABEL[kind] + " не прошёл проверку. " + reason)
        if kind == "stock":
            return ("AntiZapret заменит штатные ключи и настройки, выполнит скрипты из копии и перезагрузит VPS. "
                    "Позднее отозванные ключи могут снова заработать. Текущая база будет сохранена перед заменой. "
                    "Проверьте доступ к консоли хостера.")
        plan = (err + "\n" + out).strip()
        if "Подтвердите список через SSH" in plan or "Уйдут или изменятся" in plan:
            raise RecoveryNotice("Изменятся клиенты или сроки AWG. Проверьте план и подтвердите замену через SSH.")
        if len(plan) > 1600:
            raise RecoveryNotice("План слишком длинный для проверки в чате. Проверьте его целиком через SSH с --plan.")
        warning = ("Прежний формат может заменить настройки OpenVPN и перезапустить службы.\n"
                   if kind == "awg" else "")
        return LABEL[kind] + "\n" + warning + plan

    async def review_upload(self, uid, task):
        kind = task["next"]
        plan = await self.recovery_plan(kind, task["path"])
        task["plans"][kind] = plan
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
        text = "<b>План восстановления</b>\n\n" + html.escape("\n\n".join(task["plans"].values()))
        if task["both"]:
            text += "\n\nПосле перезагрузки откройте «Восстановить → Продолжить AZ-Hub». Второй шаг потребует подтверждения."
        text += "\n\nПодтверждение действует 2 минуты."
        label = "Восстановить AntiZapret и перезагрузить VPS" if native else "Применить восстановление"
        return text, kb([[(label, "archive:apply:" + task["nonce"])], back(RESTORE_BACK)])

    def resume_file(self, uid):
        return HUB_ARCHIVES / f".resume-{uid}.tar.gz"

    def remember_second_step(self, uid, path):
        dest = self.resume_file(uid)
        if dest.exists():
            raise RecoveryNotice("Сначала завершите или отмените предыдущий перенос AZ-Hub.")
        with tempfile.TemporaryDirectory(dir=HUB_ARCHIVES) as tmp:
            copy = Path(tmp)/"resume"
            with path.open("rb") as src, copy.open("xb") as dst:
                os.fchmod(dst.fileno(), 0o600)
                shutil.copyfileobj(src, dst)
            dest.with_suffix(".boot").write_text(BOOT_ID.read_text())
            os.link(copy, dest)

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
            cmd = ["systemd-run","--unit="+unit,"--on-active=15s","--timer-property=RemainAfterElapse=no","--collect",
                   "--setenv=AWG_CLIENT_SH_LOCK="+self.client_lock,
                   *self.bundle_cmd("stock-backup","restore",digest)]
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
               [BACKUP_SH,"restore",str(path),"--telegram"])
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
                self.resume_file(uid).unlink(missing_ok=True)
                self.resume_file(uid).with_suffix(".boot").unlink(missing_ok=True)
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
                if self.resume_file(uid).with_suffix(".boot").read_text() == BOOT_ID.read_text():
                    raise RecoveryNotice("Сначала дождитесь перезагрузки и проверьте восстановление AntiZapret.")
                await asyncio.to_thread(shutil.copyfile,self.resume_file(uid),task["path"])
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
        part = re.fullmatch(r"(.+\.tar\.gz)\.part([0-9]{3})",name,re.I)
        nav = kb([back(RESTORE_BACK)])
        if name.lower().endswith(".enc") or (m.document.file_size or 0)>20*1024**2:
            return await m.answer("Зашифрованные файлы и документы больше 20 МиБ восстановите через SSH. "
                                  "Инструкция доступна в меню восстановления. Пароль в чат не отправляйте.",reply_markup=nav)
        if part:
            if int(part[2]) != task["part"]+1 or (task["prefix"] and part[1]!=task["prefix"]):
                return await m.answer(f"Нужна часть {task['part']+1:03} того же архива.",reply_markup=nav)
        elif task["part"] or not name.lower().endswith((".tar.gz",".tgz")):
            return await m.answer("Нужен .tar.gz или очередная часть этого же архива.",reply_markup=nav)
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
