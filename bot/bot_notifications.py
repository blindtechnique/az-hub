"""Personal notification settings and deduplicated Telegram delivery."""
import asyncio
import hashlib
import json
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import time

import message_format
import bot_schedule
import bot_updates
from bot_keyboard import back, kb
import notify_sources as sources

from telegram_store import PERSONAL, AUDIT, SERVER, CATEGORIES
import telegram_store


def options(uid, kind=None, enabled=None):
    import bot_admins
    if bot_admins.isolated():
        if kind is None:
            return bot_admins.personal(uid, "options")["settings"]
        return bot_admins.personal(uid, "set", [kind, enabled])["settings"]
    return telegram_store.options(bot_schedule.tasks, uid, kind, enabled)


def personal_threshold(uid, value=None):
    import bot_admins
    if bot_admins.isolated():
        result = bot_admins.personal(uid, "threshold", value)
        return result["percent"], result["enabled"]
    return telegram_store.personal_threshold(bot_schedule.tasks, uid, value)


def threshold_view(percent, enabled, saved=False):
    text = (message_format.heading("📦", "Остаток трафика") + "\n\n" + ("✅ Сохранено\n" if saved else "")
            + f"Ваш порог · {percent}%\nКогда останется столько или меньше, бот предупредит один раз за период."
            + " При исчерпании действует отдельное уведомление.")
    if not enabled:
        text += "\n🔕 Предупреждение выключено. Включите его в «Уведомлениях»."
    rows = [[(("✓ " if p == percent else "") + f"{p}%", f"notify:threshold:{p}") for p in group]
            for group in ((5, 10, 20), (25, 50, 90))]
    return text, kb(rows + [[("Другой процент", "notify:threshold:custom")], back("notify:menu")])


async def typed_threshold(message, state, private_admin):
    if not private_admin(message):
        return
    value = message.text.strip().removesuffix("%").strip()
    if not re.fullmatch(r"[1-9][0-9]?", value):
        return await message.answer("Введите целое число от 1 до 99.", reply_markup=kb([back("notify:threshold")]))
    try:
        percent, enabled = await asyncio.to_thread(personal_threshold, message.from_user.id, int(value))
    except (OSError, ValueError, sqlite3.Error):
        return await message.answer("Не удалось сохранить порог.", reply_markup=kb([back("notify:threshold")]))
    await state.clear()
    if private_admin(message):
        body, markup = threshold_view(percent, enabled, True)
        await message.answer(body, reply_markup=markup, parse_mode="HTML")


def button(kind, settings, label=None):
    on = settings.get(kind, True)
    return [(("🔔 " if on else "🔕 ") + (label or CATEGORIES[kind]),
             f"notify:set:{kind}:{int(not on)}")]


async def menu(c, data, *, owner, private_admin, show, show_card, state, input_state):
    if not private_admin(c):
        return
    uid = c.from_user.id
    import registry_reader
    mine = uid in bot_updates.managers(owner, {owner, uid})
    parts = data.split(":")
    try:
        if data == "notify:threshold:custom":
            await state.set_state(input_state)
            return await show(c, "При каком остатке трафика предупредить? Введите целое число от 1 до 99.",
                              kb([back("notify:threshold")]))
        if data == "notify:threshold" or re.fullmatch(r"notify:threshold:[1-9][0-9]?", data):
            value = int(parts[2]) if len(parts) == 3 else None
            percent, enabled = await asyncio.to_thread(personal_threshold, uid, value)
            if private_admin(c):
                return await show(c, *threshold_view(percent, enabled, value is not None))
            return
        if data == "notify:missing":
            return await show(c, "Карточка недоступна. Проверьте список клиентов.",
                              kb([[("👥 Клиенты", "clients:menu")], back()]))
        if len(parts) == 3 and parts[1] == "card" and re.fullmatch(r"[a-f0-9]{20}", parts[2]):
            try:
                return await show_card(c, parts[2])
            except ValueError:
                content = ("Карточка больше недоступна. Возможно, клиента удалили или объединили.",
                           kb([[("👥 Клиенты", "clients:menu")], back()]))
            if private_admin(c):
                return await show(c, *content)
            return
        if data in ("notify:base:0", "notify:base:1"):
            if not mine or not registry_reader.isolated():
                return
            await bot_updates.remote_call(uid, "base-alerts", "on" if parts[2]=="1" else "off")
            data = "notify:server"
        if data in ("notify:release:0", "notify:release:1"):
            if not mine:
                return
            if registry_reader.isolated():
                await bot_updates.remote_call(uid, "alerts", "on" if parts[2]=="1" else "off")
            else:
                if not bot_updates.current_manager(uid, {uid}):
                    return
                bot_updates.write_json(bot_updates.alert_path(uid),
                                       dict(bot_updates.alerts(uid), enabled=parts[2]=="1"))
            data = "notify:server"
        if len(parts) == 4 and parts[1] == "set":
            kind, value = parts[2:]
            if value not in ("0","1") or kind not in (CATEGORIES if mine else PERSONAL):
                return
            settings = await asyncio.to_thread(options, uid, kind, value=="1")
            data = "notify:server" if kind in SERVER else "notify:menu"
        elif data == "notify:menu" or (mine and data == "notify:server"):
            settings = await asyncio.to_thread(options, uid)
        else:
            return
        if not private_admin(c):
            return
        if data == "notify:server":
            rows = [button(k, settings) for k in SERVER]
            enabled = ((await bot_updates.remote_call(uid, "alerts"))["enabled"]
                       if registry_reader.isolated() else bot_updates.alerts(uid).get("enabled", True))
            rows.append([(("🔔 " if enabled else "🔕 ")+"Релизы main", f"notify:release:{int(not enabled)}")])
            if registry_reader.isolated() and not registry_reader.features().get("standalone"):
                enabled = (await bot_updates.remote_call(uid, "base-alerts"))["enabled"]
                rows.append([(("🔔 " if enabled else "🔕 ")+"Версии AntiZapret", f"notify:base:{int(not enabled)}")])
            return await show(c, message_format.heading("🖥", "Сервер") + "\n\nВаши уведомления о событиях на этом VPS.",
                              kb(rows+[back("notify:menu")]))
        percent, _ = await asyncio.to_thread(personal_threshold, uid)
        if not private_admin(c):
            return
        rows = [button("expiry", settings), button("deletion", settings),
                button("warning", settings, f"Остаток · {percent}%") + [("Изменить порог", "notify:threshold")],
                button("quota", settings), button("hwid", settings)]
        if mine:
            rows += [button(k, settings) for k in AUDIT]
            rows.append([("🖥 Сервер", "notify:server"), ("📊 Отчёты", "schedule:report")])
        body = message_format.heading("🔔", "Уведомления") + "\n\n🔔 Включено   🔕 Выключено\nНастройки действуют только для вас."
        if mine:
            body += "\nСоздание и удаление — только действия других администраторов."
        return await show(c, body, kb(rows+[back()]))
    except (OSError, sqlite3.Error, subprocess.SubprocessError, ValueError):
        return await show(c, "Не удалось открыть уведомления. Повторите позже.", kb([back()]))


queue = sources.queue


async def audit(event, kind, name, key, *, owner, service=""):
    """Record a confirmed operation before file delivery. Never include a config."""
    actor = event.from_user
    if not owner or kind not in ("created","deleted"):
        return
    targets = bot_updates.configured_managers() - {actor.id}
    if not targets:
        return
    user = getattr(actor, "username", None)
    label = "@"+user if isinstance(user,str) and re.fullmatch(r"\w{1,32}", user) else str(actor.id)
    msg = getattr(event, "message", None) or event
    action_id = getattr(event, "id", None) or msg.message_id
    stamp = hashlib.sha256(f"{actor.id}:{action_id}:{kind}:{key}:{name}".encode()).hexdigest()
    action = "Создан клиент" if kind == "created" else "Удалён профиль" if service else "Удалён клиент"
    text = f"{action} · {name}" + (f" · {service}" if service else "")
    text += f"\nАдминистратор {label} · {sources.utc(time.time())}"
    def record():
        with bot_schedule.tasks.connect() as db:
            for uid in targets:
                queue(db, uid, kind, stamp, text, key)
    try:
        await asyncio.to_thread(record)
    except (OSError, sqlite3.Error):
        print("Не удалось записать событие клиента", file=sys.stderr)


minimum_threshold = sources.minimum_threshold
seen = sources.seen


def pending_cards(cards, admins, now):
    return sources.pending_cards(bot_schedule.tasks, cards, admins, now)


def claim(uid, owner, kind, key, stamp, queued, minimum=None):
    ids = bot_updates.configured_ids()
    if not ids or uid not in ids or (kind not in PERSONAL and (ids[0] != owner or uid not in bot_updates.managers(owner, ids))):
        return False
    return sources.claim_event(bot_schedule.tasks, uid, kind, key, stamp, queued, minimum)


async def deliver(bot, admins, owner, uid, kind, key, stamp, body, *, queued=False, minimum=None):
    if uid not in admins or not await asyncio.to_thread(claim, uid, owner, kind, key, stamp, queued, minimum):
        return
    if uid not in admins:
        return
    await send_notice(bot, uid, owner, kind, key, body)


async def send_notice(bot, uid, owner, kind, key, body):
    rows = []
    if kind == "doctor":
        rows = [[("🩺 Открыть диагностику", "doctor:run")]]
    elif kind == "geo":
        rows = [[("🌍 Геолокация", "geo:status")]]
    elif key or kind in ("created", "deleted"):
        rows = [[("👤 Открыть карточку", "notify:card:"+key if key else "notify:missing")]]
    try:
        text = message_format.headings(f"🖥 AZ Hub · {socket.gethostname()[:64]}\n\n{body}")
        sent = await bot.send_message(uid, text, reply_markup=kb(rows) if rows else None, parse_mode="HTML")
        # Telegram acceptance is distinct from a reservation in notice_seen.
        # Log only the role and category, never IDs, names, IPs or callbacks.
        if getattr(getattr(sent, "chat", None), "id", None) == uid:
            linked = bool(rows and sent.reply_markup and
                          sent.reply_markup.inline_keyboard[0][0].callback_data == rows[0][0][1])
            print("AZ Hub notice accepted", kind, "owner" if uid == owner else "admin",
                  "card" if linked else "-", flush=True)
    except Exception as exc:
        # A timeout may happen after Telegram has accepted the message.
        print("Уведомление AZ Hub", kind, type(exc).__name__, file=sys.stderr)


async def clients(bot, admins, owner, call):
    cards = (await call("list"))["clients"]
    pending = await asyncio.to_thread(pending_cards, cards, tuple(admins), int(time.time()))
    last_send = {}
    for uid, kind, key, stamp in pending:
        # Keep bursts for one chat apart. Re-read the card *after* waiting.
        if uid in last_send:
            await asyncio.sleep(max(0, last_send[uid] + 1 - time.monotonic()))
        if uid not in admins:
            continue
        try:
            current = await call("show", key)
        except (ValueError, OSError, subprocess.SubprocessError):
            continue
        event = sources.card_events(current, int(time.time()), 99).get((kind,key))
        if event and event[0] == stamp:
            minimum = minimum_threshold(current) if kind == "warning" else None
            await deliver(bot, admins, owner, uid, kind, key, stamp, event[1], minimum=minimum)
            last_send[uid] = time.monotonic()


def server_events(owner, now, managers=None):
    return sources.server_events(bot_schedule.tasks, owner, now, managers)


def monitor_once(owner, admins):
    import bot_admins
    import bot_doctor
    import registry_reader
    if owner not in admins:
        return
    if registry_reader.isolated():
        if bot_admins.exchange(owner, "monitor")["enabled"] and owner in admins:
            registry_reader.exchange("/run/az-hub-bot-ipc/doctor.sock",
                                     dict(actor=owner, op="run", domain=""), 255)
        return
    if not bot_updates.current_owner(owner, admins):
        return
    if sources.doctor_enabled(bot_schedule.tasks, bot_updates.managers(owner, admins)):
        proc = subprocess.run([bot_doctor.DOCTOR, "--json"], check=True, timeout=240,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        sources.publish_doctor(Path("/"), json.loads(proc.stdout))


async def doctor_loop(owner, admins):
    import bot_jobs
    # Let the VPN services settle after boot. Never build a backlog of probes.
    await asyncio.sleep(60)
    while True:
        try:
            if not bot_jobs.maintenance.locked():
                await bot_jobs.diagnose(monitor_once, owner, admins)
        except Exception as exc:
            print("Фоновая диагностика AZ Hub", type(exc).__name__, file=sys.stderr)
        await asyncio.sleep(sources.DOCTOR_INTERVAL)


async def loop(bot, admins, owner, call):
    while True:
        try:
            if await asyncio.to_thread(bot_updates.current_owner,owner,admins):
                recipients = bot_updates.managers(owner, admins)
                rows = await asyncio.to_thread(server_events, owner, int(time.time()), recipients)
                for row in rows[:30]:
                    await deliver(bot,admins,owner,row["uid"],row["kind"],row["card"],row["stamp"],row["body"],queued=True)
                    await asyncio.sleep(1)
        except Exception as exc:
            print("События сервера",type(exc).__name__,file=sys.stderr)
        try:
            await clients(bot,admins,owner,call)
        except Exception as exc:
            print("События клиентов",type(exc).__name__,file=sys.stderr)
        await asyncio.sleep(60)


async def isolated_tick(bot, admins, owner, op):
    import bot_admins
    batch = await asyncio.to_thread(bot_admins.exchange, owner, op)
    last_send = {}
    for uid, kind, key, stamp, epoch in batch["events"]:
        if uid not in admins:
            continue
        if uid in last_send:
            await asyncio.sleep(max(0, last_send[uid] + 1 - time.monotonic()))
        if uid not in admins:
            continue
        try:
            event = await asyncio.to_thread(bot_admins.exchange, uid, "take", [kind, key, stamp, epoch])
        except (ValueError, OSError):
            continue
        if not event or uid not in admins:
            continue
        await send_notice(bot, uid, owner, kind, event["key"], event["body"])
        last_send[uid] = time.monotonic()


async def isolated_loop(bot, admins, owner):
    while True:
        for op in ("server", "clients"):
            try:
                await isolated_tick(bot, admins, owner, op)
            except Exception as exc:
                print("Уведомления AZ Hub", op, type(exc).__name__, file=sys.stderr)
        await asyncio.sleep(60)
