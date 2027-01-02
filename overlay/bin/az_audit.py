"""Bounded local history of administrative operations. Never persist raw requests or replies."""
from collections.abc import Iterator
from contextlib import AbstractContextManager, closing, contextmanager
from pathlib import Path
from typing import TypedDict
import csv
from datetime import date, datetime, timedelta, timezone
import hashlib
import io
import os
import re
import sqlite3
import time

LIMIT = 2000
PAGE = 7
GUIDE = {"guide-save": "Помощник · выбор сохранён", "guide-forget": "Помощник · выбор сброшен",
         "guide-open": "Помощник · запрошена ссылка", "guide-issue": "Помощник · выбрана проблема",
         "guide-support": "Помощник · открыт ввод вопроса"}
LABELS = {
    **GUIDE,
    "card-move": "Перенос карточки на VPS", "card-return": "Возврат карточки с VPS",
    "card-reserve": "Подготовка OpenVPN на принимающем VPS",
    "card-standby": "Проверка резервного VPS для карточки",
    "card-protect": "Аварийная копия карточки",
    "card-recover": "Восстановление после потери VPS",
    "nodes-config": "Настройки управления VPS",
    "tg-intake-on": "Приём заявок на первый доступ", "tg-intake-off": "Закрытие приёма заявок на первый доступ",
    "rq-apply": "Выполнение заявки клиента", "rq-decline": "Отклонение заявки клиента",
    "rq-done": "Сверка заявки · выполнена", "rq-skip": "Сверка заявки · не выполнена",
    "help-take": "Принятие обращения", "help-reply": "Ответ на обращение",
    "help-super": "Передача обращения суперадмину", "help-owner": "Передача обращения владельцу",
    "help-close": "Закрытие обращения",
    "tg-enable": "Включение клиентского меню", "tg-disable": "Закрытие клиентского меню",
    "tg-invite": "Приглашение клиента", "tg-cancel": "Отмена приглашения",
    "tg-approve": "Привязка Telegram", "tg-unlink": "Отвязка Telegram",
    "tg-id-bind": "Привязка клиента по Telegram ID",
    "tg-approve-follow": "Привязка Telegram с доступом по карточке",
    "tg-follow": "Доступ по карточке в Telegram", "tg-unfollow": "Отзыв выдачи в Telegram",
    "tg-allow": "Разрешение выдачи ссылки клиенту", "tg-deny": "Запрет выдачи ссылки клиенту",
    "tg-grant": "Доступ к файлам в Telegram",
    "tg-hwid-on": "Разрешение сброса HWID клиентом", "tg-hwid-off": "Запрет сброса HWID клиентом",
    "my-hwid": "Сброс HWID клиентом", "my-lost": "Сообщение клиента о потере устройства",
    "attach": "Добавление профиля", "pair": "Комплект архивов", "profiles": "Изменение профиля",
    "access": "Доступ и срок", "speed": "Скорость", "budget": "Квота",
    "profile-new": "Создание профиля", "profile-attach": "Добавление протокола",
    "template-new": "Создание клиента по шаблону", "template-save": "Сохранение шаблона подключений",
    "template-delete": "Удаление шаблона подключений",
    "profile-delete": "Удаление профиля", "merge": "Объединение", "detach": "Отделение профиля",
    "client-delete": "Удаление клиента",
    "forget": "Исключение профиля", "device-add": "Добавление устройства", "device-limit": "Лимит устройств",
    "device-rename": "Имя устройства", "device-revoke": "Отзыв устройства", "device-hwid": "HWID",
    "device-issue": "Выдача устройства", "device-recover": "Восстановление устройства",
    "device-clean": "Очистка устройств", "admin-roles": "Права администратора",
    "add": "Добавление администратора", "remove": "Удаление администратора",
    "promote": "Повышение администратора", "demote": "Понижение администратора",
    "share": "Создание ссылки", "share-keep": "Сохранение ссылки", "unshare": "Отзыв ссылки",
    "publish": "Публикация описания", "hide": "Скрытие описания", "describe": "Описание",
    "wg-policy": "Приложения WG", "router-policy": "Файлы для роутеров",
    "rotate": "Смена ссылок", "page-policy": "Приложения VLESS",
    "renew": "Срок VLESS", "quota": "Лимит VLESS", "reset-quota": "Сброс расхода VLESS",
    "transport": "Транспорт VLESS", "delivery": "Страница подключения", "appearance": "Оформление",
    "components": "Компоненты", "home": "Публичная главная", "update-plans": "Запуск обновления", "base-plans": "Обновление AntiZapret",
    "adopt_mtproxyl": "Подключение MTProxyL",
    "whatsapp": "Управление звонками WhatsApp",
    "ingress": "Ретранслятор и антисканер",
    "doctor_fix": "Доктор · восстановление службы",
    "warp-reconnect": "Переподключение WARP при пересборке",
    "mt_selfmask": "MTProxyL · переключить Selfmask",
    "mt-create": "MTProxyL · создание пользователя", "mt-bind": "MTProxyL · привязка",
    "mt-unbind": "MTProxyL · отвязка", "mt-enable": "MTProxyL · включение",
    "mt-disable": "MTProxyL · приостановка", "mt-delete": "MTProxyL · удаление",
    "mt-link": "MTProxyL · выдача доступа", "mt-recover": "MTProxyL · откат",
    "mt-card-on": "MTProxyL · добавить в доступ клиента", "mt-card-off": "MTProxyL · скрыть от клиента",
    "mt-policy-on": "MTProxyL · включить правила карточки", "mt-policy-off": "MTProxyL · отключить правила карточки",
    "mt-auto-disable": "MTProxyL · пауза по карточке", "mt-auto-enable": "MTProxyL · снятие паузы по карточке",
    "mt-page-on": "MTProxyL · показать на странице", "mt-page-off": "MTProxyL · скрыть со страницы",
    "mt-menu-on": "MTProxyL · разрешить в меню клиента", "mt-menu-off": "MTProxyL · скрыть в меню клиента",
    "settings-awg": "Настройки AWG", "settings-vless": "Настройки VLESS",
    "settings-clear": "Очистка списка", "edit": "Изменение списка", "refresh": "Обновление списков",
    "settings": "Настройки AntiZapret", "geo": "Геолокация", "geo-https": "Внешнее гео",
    "archives": "Восстановление", "stock": "Бэкап AntiZapret", "hub": "Бэкап AZ Hub",
    "scheduled": "Бэкап по расписанию", "password": "Сохранение пароля", "erase": "Сброс пароля",
    "notifications": "Уведомления", "personal": "Расписание Telegram", "vps": "Расписание VPS",
    "report": "Расписание отчётов", "export": "Выдача конфигурации", "link": "Выдача ссылки",
}
STATUS = {"start": "начато", "ok": "принято", "error": "ошибка", "denied": "отказ"}


@contextmanager
def database(root: Path) -> Iterator[sqlite3.Connection]:
    folder = root / "var/lib/az-hub-audit"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    file = folder / "actions.db"
    if (folder.is_symlink() or folder.stat().st_uid != os.geteuid()
            or folder.stat().st_mode & 0o077 or file.is_symlink()):
        raise PermissionError
    with closing(sqlite3.connect(file, timeout=3)) as db, db:
        file.chmod(0o600)
        db.execute("""CREATE TABLE IF NOT EXISTS actions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, actor INTEGER,
            action TEXT, target TEXT, status TEXT)""")
        # Older records have only eight display characters. Never infer a
        # client from those, even when today's registry has just one match.
        db.execute("CREATE TABLE IF NOT EXISTS action_cards (id INTEGER PRIMARY KEY, digest TEXT NOT NULL)")
        yield db


FORMATS = {
    "doctor_fix": r"(?:kresd@[12]\.service|az-vless\.service|az-hub-page\.socket|az-vless-feed\.socket)",
    "access": r"(?:mode-(?:az|vpn)-(?:on|off)|pause|resume|unlimited|retain|temporary:\d{1,5}|\+?\d{1,5}[mh]?|\d{4}-\d\d-\d\d)",
    "speed": r"\d{1,6}(?:/\d{1,6})?",
    "budget": r"(?:\+?\d{1,9}|reset|period-(?:day|week|month|off)|slow-\d{1,6}|block)",
    "personal": r"daily|weekly|monthly|off", "vps": r"daily|weekly|monthly|off",
    "report": r"daily|weekly|both|off",
}


def card_digest(key: str) -> str:
    if type(key) is not str or not re.fullmatch("[0-9a-f]{20}", key):
        raise ValueError("Проверьте ID карточки.")
    return hashlib.sha256(key.encode("ascii")).hexdigest()


def _trim(db: sqlite3.Connection) -> None:
    # IDs may have gaps after pruning client events. Bound the number of rows,
    # otherwise a flood of clicks would also displace administrative history.
    db.execute("DELETE FROM actions WHERE id <= (SELECT id FROM actions ORDER BY id DESC LIMIT 1 OFFSET ?)",
               (LIMIT,))
    db.execute("DELETE FROM action_cards WHERE id NOT IN (SELECT id FROM actions)")


def guide(root: Path, key: str, name: str) -> None:
    """The trusted gateway has checked the private button and the current binding."""
    digest = card_digest(key)
    if name not in GUIDE:
        raise ValueError
    with database(root) as db:
        db.execute("BEGIN IMMEDIATE")
        now = int(time.time())
        last = db.execute("SELECT at,action FROM actions JOIN action_cards USING(id) "
                          "WHERE digest=? ORDER BY id DESC LIMIT 1", (digest,)).fetchone()
        if last and last[1] == name and 0 <= now-last[0] < 30:
            return
        row = db.execute("INSERT INTO actions(at,actor,action,target,status) VALUES(?,0,?,?,'ok')",
                         (now, name, key[:8])).lastrowid
        db.execute("INSERT INTO action_cards VALUES(?,?)", (row, digest))
        db.execute("DELETE FROM actions WHERE id IN (SELECT id FROM actions WHERE action LIKE 'guide-%' "
                   "ORDER BY id DESC LIMIT -1 OFFSET 100)")
        _trim(db)


class Event:
    """A create operation only learns its registry key after the commit."""
    key = ""
    reverted = False

    def bind(self, key: object) -> None:
        if isinstance(key, str) and re.fullmatch("[0-9a-f]{20}", key):
            self.key = key


@contextmanager
def action(root: Path, actor: int, name: str, target: object = None, *, value: object = None) -> Iterator[Event]:
    if type(actor) is not int or not 0 < actor < 2**52:
        raise ValueError
    with _record(root, actor, name, target, value) as event:
        yield event


def console(root: Path, name: str, target: object = None, value: object = None) -> AbstractContextManager[Event]:
    # Actor zero is reserved for local administration. Never accepted on IPC.
    return _record(root, 0, name, target, value)


@contextmanager
def _record(root: Path, actor: int, name: str, target: object, value: object) -> Iterator[Event]:
    if name not in LABELS or name in GUIDE:
        raise ValueError
    event = Event()
    subject = ""
    if type(target) is int and 0 < target < 2**52:
        subject = str(target)
    elif isinstance(target, str) and re.fullmatch("[0-9a-f]{20}", target):
        subject = target[:8]
        event.bind(target)
    # Only strictly enumerated, non-secret policy arguments may reach the journal.
    if name in FORMATS and isinstance(value, str) and re.fullmatch(FORMATS[name], value, re.ASCII):
        subject = (subject + " · " if subject else "") + value
    elif name == "access" and isinstance(value, str) and value.startswith("matrix:"):
        from az_connections import MATRIX_ACTION
        if re.fullmatch(MATRIX_ACTION, value):
            # Keep the actual changes, never the draft revision or a ticket.
            edits = value.split(":")[2].split(",")
            subject += " · " + " ".join(("+" if cell.endswith(".on") else "−") + cell.rsplit(".", 1)[0]
                                         for cell in edits)
    with database(root) as db:
        row = db.execute("INSERT INTO actions(at,actor,action,target,status) VALUES(?,?,?,?,'start')",
                         (int(time.time()), actor, name, subject)).lastrowid
        if row is None:
            raise sqlite3.DatabaseError("Не удалось зарегистрировать действие")
        _trim(db)
        if event.key:
            db.execute("INSERT INTO action_cards VALUES(?,?)", (row, card_digest(event.key)))
    import az_metrics
    started = time.perf_counter_ns()
    initial = event.key
    status = "error"
    try:
        yield event
        status = "error" if event.reverted else "ok"
    except PermissionError:
        status = "denied"
        raise
    finally:
        try:
            with database(root) as db:
                if event.key and event.key != initial:
                    subject = event.key[:8]
                changed = db.execute("UPDATE actions SET status=?, target=? WHERE id=?", (status, subject, row))
                if changed.rowcount and event.key and event.key != initial:
                    db.execute("INSERT OR REPLACE INTO action_cards VALUES(?,?)", (row, card_digest(event.key)))
        except (OSError, sqlite3.Error):
            # An operation may already have committed. Never request a retry for an audit error.
            import sys
            print("Не удалось обновить статус в журнале действий", file=sys.stderr)
        az_metrics.record(root, "action", (time.perf_counter_ns()-started+999999)//10**6, status)


class AuditPage(TypedDict):
    more: bool
    rows: list[list[str | int | None]]


def entries(root: Path, key: str, offset: int, count: int, start: int = 0, end: int = 2**40) -> list[tuple]:
    if type(offset) is not int or not 0 <= offset < LIMIT or type(key) is not str:
        raise ValueError
    sql = "SELECT at, actor, action, target, status FROM actions WHERE at>=? AND at<?"
    args: list[str | int] = [start, end]
    if key:
        sql += " AND id IN (SELECT id FROM action_cards WHERE digest=?)"
        args.append(card_digest(key))
    with database(root) as db:
        return db.execute(sql + " ORDER BY id DESC LIMIT ? OFFSET ?", (*args, count, offset)).fetchall()


def safe_target(op: str, subject: object, *, export: bool = False) -> str:
    """Revalidate old rows. No free text, confirmation data or message bodies."""
    if not isinstance(subject, str) or not subject or len(subject) > 256:
        return ""
    label, sep, policy = subject.partition(" · ")
    if not sep and op in FORMATS and re.fullmatch(FORMATS[op], label, re.ASCII) and not re.fullmatch("[0-9a-f]{8}", label):
        policy, label = label, ""
    if op in ("add", "remove", "demote", "promote", "admin-roles", "notifications", "personal", "report", "vps"):
        if not re.fullmatch("[1-9][0-9]{0,15}", label):
            label = ""
        elif export:
            label = "Аккаунт"
    elif not re.fullmatch("[0-9a-f]{8}", label):
        label = ""
    if policy and not (op in FORMATS and re.fullmatch(FORMATS[op], policy, re.ASCII)):
        cell = r"[+−](?:wg|awg2|awg3|awg31|openvpn|vless)\.(?:az|vpn)"
        if op != "access" or not re.fullmatch(cell + "(?: " + cell + "){0,11}", policy):
            policy = ""
    return " · ".join(part for part in (label, policy) if part)


def page(root: Path, offset: int, key: str = "") -> AuditPage:
    rows = entries(root, key, offset, PAGE + 1)
    return dict(more=len(rows) > PAGE, rows=[
        [time.strftime("%d.%m.%Y %H:%M", time.gmtime(at)), None if op in GUIDE else actor, LABELS[op], safe_target(op, subject), STATUS[status]]
        for at, actor, op, subject, status in rows[:PAGE]])


def period(value: str) -> tuple[date, date]:
    if type(value) is not str or len(value) > 32:
        raise ValueError
    if value in ("1", "7", "30"):
        last = datetime.now(timezone.utc).date()
        return last - timedelta(days=int(value)-1), last
    dates = value.split()
    if len(dates) not in (1, 2) or not all(re.fullmatch(r"[0-9]{2}\.[0-9]{2}\.[0-9]{4}", d) for d in dates):
        raise ValueError("Введите одну или две даты в формате ДД.ММ.ГГГГ.")
    first, last = (datetime.strptime(d, "%d.%m.%Y").date() for d in (dates[0], dates[-1]))
    if first > last:
        raise ValueError("Проверьте порядок дат.")
    return first, last


def export(root: Path, key: str, value: str) -> dict[str, str | int]:
    first, last = period(value)
    epoch = date(1970, 1, 1)
    rows = entries(root, key, 0, LIMIT, (first - epoch).days * 86400, ((last - epoch).days + 1) * 86400)
    out = io.StringIO(newline="")
    writer = csv.writer(out, delimiter=";")
    writer.writerow(["Время UTC", "Инициатор", "Действие", "Объект и параметры", "Результат"])
    actors: dict[int, str] = {}
    for at, actor, op, subject, status in rows:
        who = actors.setdefault(actor, f"Telegram {len(actors) + 1}") if actor else "CLI"
        if op in GUIDE:
            who = "Клиент"
        obj = safe_target(op, subject, export=True)
        # A fixed prefix also keeps spreadsheets from evaluating formula-like parameters.
        writer.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(at)), who, LABELS[op],
                         "· " + obj if obj else "", STATUS[status]])
    scope = "client" if key else "audit"
    return dict(name=f"az-hub-{scope}-{first}-{last}.csv", count=len(rows), csv="\ufeff" + out.getvalue())


def save_export(root: Path, key: str, value: str) -> str:
    import tempfile
    result = export(root, key, value)
    if not result["count"]:
        return "За этот период записей нет."
    folder = root / "var/backups/az-hub-audit"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.is_symlink() or folder.stat().st_uid != os.geteuid() or folder.stat().st_mode & 0o077:
        raise PermissionError("Проверьте права каталога экспорта.")
    with tempfile.NamedTemporaryFile(dir=folder, suffix="-" + str(result["name"]), delete=False) as out:
        try:
            out.write(str(result["csv"]).encode())
            out.flush()
        except OSError:
            Path(out.name).unlink(missing_ok=True)
            raise
    return f'Записей {result["count"]} · {out.name}'
