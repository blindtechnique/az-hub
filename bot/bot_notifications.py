"""Personal notification settings and deduplicated Telegram delivery."""
import asyncio
import hashlib
import re
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import bot_schedule
import bot_updates
from bot_keyboard import back, kb
import notify_sources as sources

PERSONAL = {"expiry":"До остановки · 24 ч", "deletion":"До удаления · 24 ч",
            "warning":"Остаток трафика", "quota":"Квота исчерпана"}
AUDIT = {"created":"Создание клиентов", "deleted":"Удаление клиентов", "ssh":"Вход по SSH"}
SERVER = {"services":"Службы", "sync":"Сверка доступа", "boot":"Перезагрузка",
          "disk":"Заполнение диска", "cert":"Срок сертификатов", "kernel":"Модуль AWG",
          "geo":"Обновление геобазы"}
CATEGORIES = {**PERSONAL, **AUDIT, **SERVER}


def options(uid, kind=None, enabled=None):
    if kind is not None and kind not in CATEGORIES:
        raise ValueError("Категория недоступна")
    with bot_schedule.tasks.connect() as db:
        if kind is not None:
            db.execute("INSERT OR REPLACE INTO notice_options VALUES (?,?,?)", (uid, kind, enabled))
            if not enabled:
                db.execute("DELETE FROM notice_queue WHERE uid=? AND kind=?", (uid, kind))
        return {r["kind"]: bool(r["enabled"]) for r in db.execute(
            "SELECT kind,enabled FROM notice_options WHERE uid=?", (uid,))}


def threshold(db, uid):
    row = db.execute("SELECT remaining FROM notice_threshold WHERE uid=?", (uid,)).fetchone()
    return row[0] if row else sources.DEFAULT_REMAINING


def personal_threshold(uid, value=None):
    with bot_schedule.tasks.connect() as db:
        if value is not None:
            if type(value) is not int or not 1 <= value <= 99:
                raise ValueError("Недопустимый процент")
            db.execute("INSERT OR REPLACE INTO notice_threshold VALUES (?,?)", (uid, value))
        return threshold(db, uid), allowed(db, uid, "warning")


def threshold_view(percent, enabled, saved=False):
    text = ("<b>Остаток трафика</b>\n" + ("✅ Сохранено\n" if saved else "")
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
    except (OSError, sqlite3.Error):
        return await message.answer("Не удалось сохранить порог.", reply_markup=kb([back("notify:threshold")]))
    await state.clear()
    if private_admin(message):
        body, markup = threshold_view(percent, enabled, True)
        await message.answer(body, reply_markup=markup, parse_mode="HTML")


def button(kind, settings, label=None):
    on = settings.get(kind, True)
    return [(("🔔 " if on else "🔕 ") + (label or CATEGORIES[kind]),
             f"notify:set:{kind}:{int(not on)}")]


async def menu(c, data, *, owner, private_admin, show, call, card_view, state, input_state):
    if not private_admin(c):
        return
    uid = c.from_user.id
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
                card = await call("show", parts[2])
                content = await card_view(card)
            except ValueError:
                content = ("Карточка больше недоступна. Возможно, клиента удалили или объединили.",
                           kb([[("👥 Клиенты", "clients:menu")], back()]))
            if private_admin(c):
                return await show(c, *content)
            return
        if data in ("notify:release:0", "notify:release:1"):
            if not mine or not bot_updates.current_manager(uid, {uid}):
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
            enabled = bot_updates.alerts(uid).get("enabled", True)
            rows.append([(("🔔 " if enabled else "🔕 ")+"Релизы main", f"notify:release:{int(not enabled)}")])
            return await show(c, "<b>Сервер</b>\nВаши уведомления о событиях на этом VPS.",
                              kb(rows+[back("notify:menu")]))
        percent, _ = await asyncio.to_thread(personal_threshold, uid)
        if not private_admin(c):
            return
        rows = [button("expiry", settings), button("deletion", settings),
                button("warning", settings, f"Остаток · {percent}%") + [("Изменить порог", "notify:threshold")],
                button("quota", settings)]
        if mine:
            rows += [button(k, settings) for k in AUDIT]
            rows.append([("🖥 Сервер", "notify:server"), ("📊 Отчёты", "schedule:report")])
        body = "<b>Уведомления</b>\n🔔 Включено   🔕 Выключено\nНастройки действуют только для вас."
        if mine:
            body += "\nСоздание и удаление — только действия других администраторов."
        return await show(c, body, kb(rows+[back()]))
    except (OSError, sqlite3.Error, subprocess.SubprocessError, ValueError):
        return await show(c, "Не удалось открыть уведомления. Повторите позже.", kb([back()]))


def allowed(db, uid, kind):
    row = db.execute("SELECT enabled FROM notice_options WHERE uid=? AND kind=?", (uid, kind)).fetchone()
    return row is None or bool(row[0])


def queue(db, owner, kind, stamp, body, key="", now=None):
    if allowed(db, owner, kind):
        db.execute("INSERT OR IGNORE INTO notice_queue VALUES (?,?,?,?,?,?)",
                   (owner, kind, stamp, body, key, int(time.time() if now is None else now)))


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


def minimum_threshold(card):
    q = card["budget"]
    # Round up so an actual balance of 10.01% cannot trigger a 10% alert.
    return ((q["limit"]-q["used"])*100 + q["limit"]-1)//q["limit"]


def pending_cards(cards, admins, now):
    candidates = []
    with bot_schedule.tasks.connect() as db:
        # Only clear a long-lived quota marker on a real reset. A partial
        # inventory (e.g. unavailable VLESS) need not mean a client was removed.
        prior = {row["entity"] for row in db.execute(
            "SELECT DISTINCT entity FROM notice_seen WHERE kind IN ('quota','warning')")}
        levels = {uid: threshold(db, uid) for uid in admins}
        highest = max(levels.values(), default=sources.DEFAULT_REMAINING)
        for card in cards:
            current = sources.card_events(card, now, highest)
            key = card["id"]
            q = card.get("budget", {})
            if key in prior:
                prior.discard(key)
                if not q.get("limit") or not q["used"]:
                    db.execute("DELETE FROM notice_seen WHERE entity=? AND kind IN ('quota','warning')", (key,))
            for (kind, key), (stamp, _) in current.items():
                for uid in admins:
                    if kind == "warning" and minimum_threshold(card) > levels[uid]:
                        continue
                    if allowed(db, uid, kind) and not seen(db, uid, kind, key, stamp):
                        candidates.append((uid,kind,key,stamp))
        db.executemany("DELETE FROM notice_seen WHERE entity=? AND kind IN ('quota','warning') AND created<?",
                       [(key, now-30*sources.DAY) for key in prior])
    return candidates


def seen(db, uid, kind, key, stamp):
    return db.execute("SELECT 1 FROM notice_seen WHERE uid=? AND kind=? AND entity=? AND stamp=?",
                      (uid,kind,key,stamp)).fetchone()


def claim(uid, owner, kind, key, stamp, queued, minimum=None):
    ids = bot_updates.configured_ids()
    if not ids or uid not in ids or (kind not in PERSONAL and (ids[0] != owner or uid not in bot_updates.managers(owner, ids))):
        return False
    with bot_schedule.tasks.connect() as db:
        if not allowed(db, uid, kind):
            return False
        if kind == "warning" and (minimum is None or minimum > threshold(db, uid)):
            return False
        if queued and not db.execute("DELETE FROM notice_queue WHERE uid=? AND kind=? AND stamp=?",
                                     (uid,kind,stamp)).rowcount:
            return False
        if queued:
            key = stamp
        if seen(db,uid,kind,key,stamp):
            return False
        db.execute("INSERT OR REPLACE INTO notice_seen VALUES (?,?,?,?,?)",
                   (uid,kind,key,stamp,int(time.time())))
        return True


async def deliver(bot, admins, owner, uid, kind, key, stamp, body, *, queued=False, minimum=None):
    if uid not in admins or not await asyncio.to_thread(claim, uid, owner, kind, key, stamp, queued, minimum):
        return
    if uid not in admins:
        return
    rows = []
    if key or kind in ("created", "deleted"):
        rows = [[("👤 Открыть карточку", "notify:card:"+key if key else "notify:missing")]]
    try:
        sent = await bot.send_message(uid, f"{socket.gethostname()[:64]} · AZ Hub\n{body}",
                                      reply_markup=kb(rows) if rows else None, parse_mode=None)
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
    recipients = {owner} if managers is None else managers
    tasks = bot_schedule.tasks
    with tasks.connect() as db:
        state = {r["name"]:r["value"] for r in db.execute("SELECT * FROM notice_state")}
        ssh_on = any(allowed(db, uid, "ssh") for uid in recipients)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    start = max(int(state.get("ssh",now)),now-sources.DAY)
    ssh = []
    if ssh_on and start < now:
        try:
            ssh = sources.ssh_events(start,now)
        except (OSError, subprocess.SubprocessError):
            now_ssh = start
        else:
            now_ssh = now
    else:
        now_ssh = now
    status = sources.health(now)
    with tasks.connect() as db:
        def save(key, val):
            db.execute("INSERT OR REPLACE INTO notice_state VALUES (?,?)", (key,str(val)))
        def broadcast(kind, stamp, body):
            for uid in recipients:
                queue(db, uid, kind, stamp, body, now=now)

        db.execute("DELETE FROM notice_queue WHERE created<?", (now-sources.DAY,))
        db.execute("DELETE FROM notice_seen WHERE created<? AND kind NOT IN ('quota','warning')",
                   (now-7*sources.DAY,))
        if state.get("boot",boot) != boot:
            broadcast("boot",boot,"🔄 Сервер перезагружен · " + sources.utc(now))
        save("boot",boot)
        save("ssh",now_ssh)
        for cursor, body in ssh:
            broadcast("ssh",cursor,body)
        for (kind,unit),(failed,label) in status.items():
            name = kind+":"+unit
            value = "bad" if failed else "ok"
            if state.get(name,"ok") != value:
                prefix = "⚠️ Проверьте" if failed else "✅ Снова в норме"
                broadcast(kind,f"{name}:{now}:{value}",f"{prefix} · {label}\n{sources.utc(now)}")
            if state.get(name) != value:
                save(name,value)
        return [dict(row) for row in db.execute("SELECT * FROM notice_queue ORDER BY created")
                if row["uid"] in recipients]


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
