"""Telegram settings shared by the root console and the running bot. No network imports."""
import json
import os
from pathlib import Path
import re
import tempfile

import hub_update

DEFAULT_REMAINING = 10
PERSONAL = {"expiry":"До остановки · 24 ч", "deletion":"До удаления · 24 ч",
            "warning":"Остаток трафика", "quota":"Квота исчерпана", "hwid":"Сброс HWID клиентом"}
AUDIT = {"created":"Создание клиентов", "deleted":"Удаление клиентов", "ssh":"Вход по SSH"}
SERVER = {"services":"Службы", "sync":"Сверка доступа", "boot":"Перезагрузка",
          "disk":"Заполнение диска", "cert":"Срок сертификатов", "kernel":"Модуль AWG",
          "geo":"Обновление геобазы", "load":"Нагрузка сервера", "doctor":"Доктор · критические ошибки"}
CATEGORIES = {**PERSONAL, **AUDIT, **SERVER}


def options(tasks, uid, kind=None, enabled=None, *, authorize=None):
    if kind is not None and kind not in CATEGORIES:
        raise ValueError("Категория недоступна")
    with tasks.connect() as db:
        if kind is not None:
            if authorize is not None:
                authorize()
            db.execute("INSERT OR REPLACE INTO notice_options VALUES (?,?,?)", (uid, kind, enabled))
            if not enabled:
                db.execute("DELETE FROM notice_queue WHERE uid=? AND kind=?", (uid, kind))
                if kind == "load":
                    db.execute("DELETE FROM notice_state WHERE name IN ('load-cpu','load-ram')")
                if kind == "doctor":
                    db.execute("DELETE FROM notice_seen WHERE uid=? AND kind='doctor'", (uid,))
        return {r["kind"]: bool(r["enabled"]) for r in db.execute(
            "SELECT kind,enabled FROM notice_options WHERE uid=?", (uid,))}


def threshold(db, uid):
    row = db.execute("SELECT remaining FROM notice_threshold WHERE uid=?", (uid,)).fetchone()
    return row[0] if row else DEFAULT_REMAINING


def personal_threshold(tasks, uid, value=None, *, authorize=None):
    with tasks.connect() as db:
        if value is not None:
            if type(value) is not int or not 1 <= value <= 99:
                raise ValueError("Недопустимый процент")
            if authorize is not None:
                authorize()
            db.execute("INSERT OR REPLACE INTO notice_threshold VALUES (?,?)", (uid, value))
        return threshold(db, uid), allowed(db, uid, "warning")


def allowed(db, uid, kind):
    row = db.execute("SELECT enabled FROM notice_options WHERE uid=? AND kind=?", (uid, kind)).fetchone()
    return row is None or bool(row[0])


def write_json(path, data):
    with tempfile.NamedTemporaryFile("w", dir=Path(path).parent, delete=False) as f:
        json.dump(data, f)
    try:
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def configured_ids(root):
    # The detached process cannot observe the polling process's in-memory set.
    try:
        text = (hub_update.state_dir(root) / "bot.env").read_text()
    except (OSError, UnicodeError):
        return None
    ids = re.findall(r"""(?m)^AWG_BOT_ADMINS=(['"]?)([0-9, ]+)\1$""", text)
    if len(ids) != 1:
        return None
    return [int(uid) for uid in ids[0][1].split(",") if uid.strip().isdigit()]


def alert_path(root, uid):
    root = hub_update.state_dir(root)
    ids = configured_ids(root)
    if not ids or uid != ids[0]:
        return root / f".release-alerts-{uid}.json"
    return root / ".release-alerts.json"


def alerts(root, owner):
    data = read_json(alert_path(root, owner))
    return data if data.get("owner") == owner else {"owner": owner, "enabled": True}


def read_json(path):
    try:
        data = json.loads(Path(path).read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def persist(root, owner, admins, actor, target, add):
    """The first configured ID is the owner. Keep the installer's fallback in sync."""
    root = hub_update.state_dir(root)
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
        write_json(path, dict(owner=owner, ids=sorted(delegated)))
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
