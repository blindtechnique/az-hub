"""Private Telegram schedules. No recipient is ever taken from callback data."""
import asyncio
import os
import time
from pathlib import Path
import sqlite3
import sys
import subprocess

import message_format
from bot_keyboard import back, kb

base = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(base / "overlay/bin" if (base / "overlay/bin").is_dir() else base))
import az_schedule as schedule
import az_reports
import bot_updates

tasks = (schedule.Schedules(Path("/var/lib/az-hub-bot/schedules"))
         if os.environ.get("AZ_HUB_BOT_ISOLATED") == "1" else schedule.Schedules())


async def menu(c, data, *, owner, private_admin, show):
    if not private_admin(c):
        return
    uid = c.from_user.id
    isolated = os.environ.get("AZ_HUB_BOT_ISOLATED") == "1"

    def privileged():
        return uid in bot_updates.managers(owner, {owner, uid})

    parts = data.split(":")
    if len(parts) == 2 and parts[1] == "menu":
        rows = [[("📨 Мои копии в Telegram", "schedule:personal")]]
        if privileged():
            rows.append([("🖥 Копии на VPS", "schedule:vps")])
        return await show(c, message_format.heading("🗓", "Расписание копий") + "\n\nЛичная отправка и хранение на VPS настраиваются отдельно.",
                          kb(rows + [back("archive:save")]))
    kind = parts[1]
    if kind not in schedule.LABELS or (kind != "personal" and not privileged()) or len(parts) not in (2, 3):
        return
    recipient = 0 if kind == "vps" else uid
    choices = ("daily", "weekly", "both" if kind == "report" else "monthly", "off")
    note = {"vps": "На VPS останутся 7 последних комплектов. Пароль хранится отдельно на VPS в /var/lib/az-hub-schedules/vps-password. Сохраните его вне сервера. Бот для запуска не нужен.",
            "personal": "Бот пришлёт оба архива и restore.txt в этот чат. Оба архива зашифрованы вашим сохранённым паролем.",
            "report": "Трафик сервера и клиентов за вчера или прошлую неделю с понедельника по воскресенье. Отправка в этот чат."}
    title = message_format.heading({"report": "📊", "vps": "🖥", "personal": "📨"}[kind], schedule.LABELS[kind])
    try:
        if isolated:
            from archive_bridge import call
            from bot_admins import request_actor
            if request_actor() != uid:
                return
            mode = parts[2] if len(parts) == 3 else ""
            if kind == "report" and mode in ("preview-daily", "preview-weekly"):
                preview = await asyncio.to_thread(call, uid, "preview", kind, mode.removeprefix("preview-"))
                if private_admin(c) and privileged():
                    return await show(c, message_format.headings(preview["text"]), kb([back("schedule:report")]))
                return
            if mode and mode not in choices:
                return
            current = (await asyncio.to_thread(call, uid, "schedule", kind, mode))["text"]
            if mode:
                title += "\n✅ Сохранено"
        elif len(parts) == 3:
            if kind == "report" and parts[2] in ("preview-daily", "preview-weekly"):
                period = parts[2].removeprefix("preview-")
                # Preview completed UTC days without advancing any delivery slots.
                stamp = schedule.slot(kind, period, int(time.time()) // 86400 * 86400 + schedule.HOURS[kind]*3600)
                text = await asyncio.to_thread(az_reports.report, tasks, period, stamp, view=message_format)
                if private_admin(c) and privileged():
                    return await show(c, message_format.headings(text), kb([back("schedule:report")]))
                return
            if parts[2] not in choices:
                return
            await asyncio.to_thread(tasks.change, kind, recipient, parts[2])
            title += "\n✅ Сохранено"
        if not isolated:
            current = await asyncio.to_thread(tasks.describe, kind, recipient)
    except (OSError, EOFError, sqlite3.Error, ValueError, subprocess.SubprocessError):
        return await show(c, "Не удалось открыть расписания. Проверьте права на VPS.", kb([back()]))
    rows = [[(schedule.MODES[mode], f"schedule:{kind}:{mode}")] for mode in choices]
    if not private_admin(c):
        return
    if kind == "report":
        rows.append([("За вчера", "schedule:report:preview-daily"),
                     ("За неделю", "schedule:report:preview-weekly")])
        note[kind] += " Кнопки внизу показывают образец без изменения расписания."
    rows.append(back("menu:reports" if kind == "report" else "schedule:menu"))
    return await show(c, f"{title}\n{current}\n\n{note[kind]}\nВремя запуска {schedule.HOURS[kind]:02}:00 UTC.", kb(rows))


async def dispatch(job, archives, admins, owner):
    uid = job["uid"]
    report = job["kind"] == "report"

    async def permitted():
        return (await asyncio.to_thread(tasks.current, job) and uid in admins
                and (uid in bot_updates.managers(owner, admins) if report else job["kind"] == "personal"))

    if not await asyncio.to_thread(tasks.claim, job):
        return
    ok = False
    try:
        if not await permitted():
            return
        if report:
            text = await asyncio.to_thread(az_reports.report, tasks, job["period"], job["stamp"], view=message_format)
            if not await permitted():
                return
            await archives.bot.send_message(uid, message_format.headings(text), parse_mode="HTML")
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


async def geo_notice(bot, admins, owner):
    from bot_notifications import options
    import az_geo

    incident = await asyncio.to_thread(az_geo.pending_alert)
    if incident is None or not await asyncio.to_thread(bot_updates.current_owner, owner, admins):
        return
    for uid in sorted(bot_updates.managers(owner, admins)):
        if tasks.path.exists() and not (await asyncio.to_thread(options, uid)).get("geo", True):
            continue
        if bot_updates.current_manager(uid, admins):
            await bot.send_message(uid, "⚠️ Не удалось обновить локальную геобазу. "
                                   "Если база уже была установлена, она продолжает использоваться.",
                                   reply_markup=kb([[("🌍 Геолокация", "geo:status")]]))
    await asyncio.to_thread(az_geo.write, az_geo.DATA/"alerted", incident)


async def loop(archives, admins, owner):
    if os.environ.get("AZ_HUB_BOT_ISOLATED") == "1":
        from archive_bridge import tick
        while True:
            try:
                await tick(archives, admins, owner)
            except Exception as exc:
                print("Расписания AZ Hub", type(exc).__name__, file=sys.stderr)
            await asyncio.sleep(60)
    while True:
        try:
            await asyncio.to_thread(tasks.reconcile, set(admins), owner, bot_updates.managers(owner, admins))
            for job in await asyncio.to_thread(tasks.due, False):
                await dispatch(job, archives, admins, owner)
        except Exception as exc:
            print("Расписания AZ Hub", type(exc).__name__, file=sys.stderr)
        try:
            await geo_notice(archives.bot, admins, owner)
        except Exception as exc:
            print("Уведомление геобазы", type(exc).__name__, file=sys.stderr)
        await asyncio.sleep(60)
