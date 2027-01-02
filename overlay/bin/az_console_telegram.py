"""Local root management of an installed Telegram bot. No service is needed for offline edits."""
from concurrent.futures import ThreadPoolExecutor
import fcntl
import az_audit
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import time

import az_console as ui
import az_schedule as schedule
import hub_update
import telegram_store as store
import update_recovery as recovery

ACTIONS = {"add": True, "remove": False, "promote": "promote", "demote": "demote"}
VERBS = {"add": "Добавить администратора", "remove": "Отозвать права",
         "promote": "Назначить суперадмином", "demote": "Сделать администратором"}
ROLES = {"owner": "Владелец", "super": "Суперадмин", "admin": "Администратор"}


def roster(root):
    if not schedule.bot_installed(root):
        raise ValueError("Telegram-бот не установлен или не настроен.")
    base = hub_update.state_dir(root / schedule.BASE.relative_to("/"))
    ids = store.configured_ids(base)
    if not ids or len(ids) != len(set(ids)) or not all(0 < uid < 2**52 for uid in ids):
        raise ValueError("Проверьте список администраторов.")
    managers = hub_update.managers(base, ids[0], set(ids))
    return {uid: ("owner" if uid == ids[0] else "super" if uid in managers else "admin") for uid in ids}


def username(token, uid):
    # Read-only getChat. Do not send messages or log request paths containing the token.
    conn = http.client.HTTPSConnection("api.telegram.org", timeout=2)
    try:
        conn.request("GET", f"/bot{token}/getChat?chat_id={uid}")
        response = conn.getresponse()
        if response.status == 200:
            chat = json.loads(response.read(65536))["result"]
            name = chat.get("username")
            if chat["id"] == uid and chat.get("type") == "private":
                if re.fullmatch(r"[a-zA-Z0-9_]{1,32}", name or ""):
                    return "@" + name
                parts = (chat.get("first_name"), chat.get("last_name"))
                full = " ".join(x for x in parts if isinstance(x, str))
                full = " ".join(ui.clean(full).split())[:48]
                if full:
                    return full + " · без @имени"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, http.client.HTTPException):
        pass
    finally:
        conn.close()
    return f"Telegram ID {uid}"


def labels(root, ids):
    env = hub_update.state_dir(root / schedule.BASE.relative_to("/")) / "bot.env"
    token = re.findall(r"""(?m)^AWG_BOT_TOKEN=['"]?([0-9]+:[\w-]+)['"]?$""", env.read_text())
    if root != Path("/") or len(token) != 1:
        return {uid: f"Telegram ID {uid}" for uid in ids}
    with ThreadPoolExecutor(max_workers=5) as pool:
        return dict(zip(ids, pool.map(lambda uid: username(token[0], uid), ids)))


def service_state():
    state = sp.run(["systemctl", "is-active", "awg-bot.service"], capture_output=True,
                   text=True, timeout=6).stdout.strip()
    if state not in ("active", "inactive", "failed"):
        raise ValueError("Служба бота меняет состояние. Повторите позже.")
    return state


def revision(root):
    base = hub_update.state_dir(root / schedule.BASE.relative_to("/"))
    files = [base / "bot.env", base / ".bot-superadmins.json", base / "install-state.env"]
    return hashlib.sha256(b"\0".join(p.read_bytes() if p.exists() else b"" for p in files)).hexdigest()


def validate_role(root, plan):
    ids = roster(root)
    uid, action = plan["uid"], plan["action"]
    allowed = {None: {"add"}, "owner": set(), "admin": {"remove", "promote"}, "super": {"remove", "demote"}}
    if (type(uid) is not int or not 0 < uid < 2**52 or action not in allowed[ids.get(uid)]
            or revision(root) != plan["revision"] or not 0 <= time.time() - plan["issued"] <= 150):
        raise ValueError("Состав или права изменились. Откройте список заново.")
    return ids


def change_role(root, tasks, plan):
    base = hub_update.state_dir(root / schedule.BASE.relative_to("/"))
    uid, action = plan["uid"], plan["action"]
    validate_role(root, plan)
    active = service_state() == "active"
    try:
        if active:
            sp.run(["systemctl", "stop", "awg-bot.service"], check=True, timeout=100)
        # Re-read after the polling process and in-flight handlers have stopped.
        ids = validate_role(root, plan)
        owner = next(iter(ids))
        if action == "add":
            tasks.revoke(uid)
        with az_audit.console(root, action, uid):
            store.persist(base, owner, set(ids), owner, uid, ACTIONS[action])
        if action == "remove":
            tasks.revoke(uid)
        elif action != "add":
            tasks.clear_manager(uid)
        (base / f".release-alerts-{uid}.json").unlink(missing_ok=True)
    finally:
        if active:
            sp.run(["systemctl", "start", "awg-bot.service"], check=True, timeout=100)
            if service_state() != "active":
                raise ValueError("Проверьте запуск awg-bot.service.")


def worker():
    # A disconnected terminal must not strand the bot in the stopped state.
    if os.geteuid():
        return 1
    try:
        plan = json.loads(sys.stdin.buffer.read(4096))
        with recovery.LOCK.open("a") as guard:
            fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if recovery.pending() or (recovery.AWG / "pending.json").exists():
                return 1
            change_role(Path("/"), schedule.Schedules(), plan)
    except (KeyError, TypeError, *ui.ERRORS):
        return 1
    return 0


def role(root, uid, name, action):
    plan = dict(uid=uid, action=action, revision=revision(root), issued=int(time.time()))
    validate_role(root, plan)
    impact = {"add": "Доступ к клиентам, спискам и архивам с приватными ключами.",
              "promote": "Полные права, включая обновления, восстановление и назначение суперадминов.",
              "demote": "Отчёты и серверные уведомления отключатся. Доступ к архивам останется.",
              "remove": "Личные расписания и уведомления удалятся. Выданные VPN-ключи сохранятся."}
    identity = name if name == f"Telegram ID {uid}" else f"{name} · ID {uid}"
    if not ui.approve(VERBS[action] + "?", [identity, impact[action],
                          "Работающий бот ненадолго остановится. Незавершённые диалоги сбросятся."]):
        return False
    validate_role(root, plan)
    if root != Path("/") or os.geteuid():
        raise ValueError("Требуется локальная консоль root.")
    from az_job_limits import code_paths
    job = sp.run(["systemd-run", "--quiet", "--collect", "--wait", "--pipe", "--unit=az-hub-admin-change",
                  "--property=" + code_paths(),
                  "-p", "UMask=0077", "--", "/usr/bin/python3", "-IB", schedule.BASE / "components.pyz",
                  "telegram-role"], input=json.dumps(plan), text=True, capture_output=True)
    if job.returncode:
        raise ValueError("Проверьте список прав, службу awg-bot и журнал az-hub-admin-change.")
    input("  Список обновлён. Enter  ·  Назад ")
    return True


def require_role(root, uid, expected, privileged=False):
    current = roster(root).get(uid)
    if not current or expected != current or (privileged and current == "admin"):
        raise ValueError("Права изменились. Откройте список заново.")


def delivery(root, tasks, uid, expected, kind, name):
    report = kind == "report"
    if kind not in ("personal", "report"):
        raise ValueError("Неизвестный тип расписания.")
    require_role(root, uid, expected, report)
    modes = ["daily", "weekly", "both" if report else "monthly", "off"]
    title = "Отчёты" if report else "Бэкапы в Telegram"
    n = ui.choose(title, [schedule.MODES[m] for m in modes], name + "\n" + tasks.describe(kind, uid), default=0)
    if n:
        mode = modes[n-1]
        lines = [name, schedule.MODES[mode]]
        if mode != "off":
            lines.append(f"Время отправки · {schedule.HOURS[kind]:02}:00 UTC")
            if not report:
                lines.append("Для обоих архивов нужен личный пароль, сохранённый в меню «Бэкап» этого аккаунта.")
        if ui.approve(title + " · сохранить?", lines):
            require_role(root, uid, expected, report)
            with az_audit.console(root, kind, uid, mode):
                tasks.change(kind, uid, mode)


def notifications(root, tasks, uid, expected, name):
    base = hub_update.state_dir(root / schedule.BASE.relative_to("/"))
    cats = {}
    for key, title in store.PERSONAL.items():
        cats[key] = title
        if key == "warning":
            cats["threshold"] = "Порог остатка"
    if expected != "admin":
        cats.update(store.AUDIT)
        cats.update({key: title for key, title in store.SERVER.items() if key != "load" or expected == "owner"})
        cats["release"] = "Релизы main"
        if (root/"root/antizapret").is_dir():
            cats["base"] = "Версии AntiZapret"
    pos = 1
    while True:
        require_role(root, uid, expected)
        settings = store.options(tasks, uid)
        pct, _ = store.personal_threshold(tasks, uid)
        if "release" in cats:
            prefs = store.alerts(base, uid)
            settings["release"] = prefs.get("enabled", True)
            settings["base"] = prefs.get("base_enabled", True)
        rows = [f"{label} · {pct}%" if key == "threshold" else
                ("✓  " if settings.get(key, True) else "○  ") + label for key, label in cats.items()]
        pos = ui.choose("Уведомления", rows, name + "\n✓ включено   ○ выключено", default=pos)
        if not pos:
            return
        key = list(cats)[pos - 1]
        if key == "threshold":
            value = input("  Остаток трафика в % · 1–99 · Enter для отмены › ").strip()
            if value:
                if not re.fullmatch("[1-9][0-9]?", value):
                    raise ValueError("Введите целое число от 1 до 99.")
                require_role(root, uid, expected)
                with az_audit.console(root, "notifications", uid):
                    store.personal_threshold(tasks, uid, int(value))
            continue
        require_role(root, uid, expected, key not in store.PERSONAL)
        enabled = not settings.get(key, True)
        if key in ("release", "base"):
            with az_audit.console(root, "notifications", uid):
                prefs = store.alerts(base, uid)
                prefix = "base_" if key == "base" else ""
                prefs[prefix+"enabled"] = enabled
                prefs.pop(prefix+"delivery", None)
                store.write_json(store.alert_path(base, uid), prefs)
        else:
            with az_audit.console(root, "notifications", uid):
                store.options(tasks, uid, key, enabled,
                              authorize=lambda key=key: require_role(root, uid, expected, key not in store.PERSONAL))


def account(root, tasks, uid, expected, name):
    pos = 1
    while True:
        require_role(root, uid, expected)
        actions = {"notice": "Уведомления", "personal": "Бэкапы в Telegram"}
        lines = ["Бэкапы · " + tasks.describe("personal", uid)]
        if expected != "admin":
            actions["report"] = "Отчёты"
            lines.append("Отчёты · " + tasks.describe("report", uid))
        if expected != "owner":
            key = "demote" if expected == "super" else "promote"
            actions.update({key: VERBS[key], "remove": VERBS["remove"]})
        pos = ui.choose(name + " · " + ROLES[expected], list(actions.values()), "\n".join(lines), default=pos)
        if not pos:
            return
        action = list(actions)[pos - 1]
        if action == "notice":
            notifications(root, tasks, uid, expected, name)
        elif action in ("report", "personal"):
            delivery(root, tasks, uid, expected, action, name)
        elif role(root, uid, name, action):
            return


def menu(root, tasks):
    known = {}
    pos = 1
    while schedule.bot_installed(root):
        ids = roster(root)
        missing = [uid for uid in ids if uid not in known]
        if missing:
            known.update(labels(root, missing))
        rows = [f"{known[uid]} · {ROLES[kind]}" for uid, kind in ids.items()]
        hint = "Выберите получателя уведомлений и архивов."
        if service_state() != "active":
            hint = "Бот остановлен. Отправка возобновится после его запуска."
        pos = ui.choose("Telegram", rows + [VERBS["add"], "Журнал действий"], hint, default=pos)
        if not pos:
            return
        if pos == len(ids) + 2:
            import az_console_card
            az_console_card.audit_menu(root)
        elif pos <= len(ids):
            uid = list(ids)[pos - 1]
            account(root, tasks, uid, ids[uid], known[uid])
        else:
            raw = input("  Числовой Telegram ID · Enter для отмены › ").strip()
            if raw:
                if not re.fullmatch("[1-9][0-9]{0,15}", raw):
                    raise ValueError("Нужен числовой Telegram ID.")
                uid = int(raw)
                if uid in ids or uid >= 2**52:
                    raise ValueError("Проверьте Telegram ID и список администраторов.")
                role(root, uid, labels(root, [uid])[uid], "add")
