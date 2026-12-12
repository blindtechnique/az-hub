"""Private Telegram schedules. No recipient is ever taken from callback data."""
import asyncio
from pathlib import Path
import sqlite3
import sys

from bot_keyboard import back, kb

base = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(base / "overlay/bin" if (base / "overlay/bin").is_dir() else base))
import az_schedule as schedule
import az_reports

tasks = schedule.Schedules()


async def menu(c, data, *, owner, private_admin, show):
    if not private_admin(c):
        return
    uid = c.from_user.id
    parts = data.split(":")
    if len(parts) == 2 and parts[1] == "menu":
        rows = [[("📨 Мои копии в Telegram", "schedule:personal")]]
        if uid == owner:
            rows.append([("🖥 Копии на VPS", "schedule:vps")])
        return await show(c, "<b>Расписание копий</b>\nЛичная отправка и хранение на VPS настраиваются отдельно.",
                          kb(rows + [back("archive:save")]))
    kind = parts[1]
    if kind not in schedule.LABELS or (kind != "personal" and uid != owner) or len(parts) not in (2, 3):
        return
    recipient = 0 if kind == "vps" else uid
    choices = ("daily", "weekly", "both" if kind == "report" else "monthly", "off")
    note = {"vps": "На VPS останутся 7 последних комплектов. Ручные копии сохранятся. Бот для запуска не нужен.",
            "personal": "Бот пришлёт оба архива и restore.txt в этот чат. Архивы содержат приватные ключи без пароля.",
            "report": "Трафик сервера и клиентов за вчера или прошлую неделю с понедельника по воскресенье. Только владельцу."}
    title = f"<b>{schedule.LABELS[kind]}</b>"
    try:
        if len(parts) == 3:
            if parts[2] not in choices:
                return
            await asyncio.to_thread(tasks.change, kind, recipient, parts[2])
            title += "\n✅ Сохранено"
        current = await asyncio.to_thread(tasks.describe, kind, recipient)
    except (OSError, sqlite3.Error, ValueError):
        return await show(c, "Не удалось открыть расписания. Проверьте права на VPS.", kb([back()]))
    rows = [[(schedule.MODES[mode], f"schedule:{kind}:{mode}")] for mode in choices]
    rows.append(back("info:server" if kind == "report" else "schedule:menu"))
    return await show(c, f"{title}\n{current}\n\n{note[kind]}\nВремя запуска {schedule.HOURS[kind]:02}:00 UTC.", kb(rows))


async def dispatch(job, archives, admins, owner):
    uid = job["uid"]
    report = job["kind"] == "report"

    async def permitted():
        return (await asyncio.to_thread(tasks.current, job) and uid in admins
                and (uid == owner if report else job["kind"] == "personal"))

    if not await asyncio.to_thread(tasks.claim, job):
        return
    ok = False
    try:
        if not await permitted():
            return
        if report:
            text = await asyncio.to_thread(az_reports.report, tasks, job["period"], job["stamp"])
            if not await permitted():
                return
            await archives.bot.send_message(uid, text, parse_mode=None)
        else:
            await archives.scheduled(uid, permitted)
        ok = True
    except Exception as exc:
        # Never log Telegram URLs, client data, or subprocess output.
        print("Ошибка задания AZ Hub", job["kind"], type(exc).__name__, file=sys.stderr)
        if await permitted():
            await archives.bot.send_message(uid, "⚠️ " + schedule.LABELS[job["kind"]] +
                                            " · задание не завершено. Проверьте сервер и повторите вручную.")
    finally:
        await asyncio.to_thread(tasks.finish, job, ok)


async def loop(archives, admins, owner):
    while True:
        try:
            await asyncio.to_thread(tasks.reconcile, set(admins), owner)
            for job in await asyncio.to_thread(tasks.due, False):
                await dispatch(job, archives, admins, owner)
        except Exception as exc:
            print("Расписания AZ Hub", type(exc).__name__, file=sys.stderr)
        await asyncio.sleep(60)
