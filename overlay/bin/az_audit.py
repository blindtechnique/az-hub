"""Bounded local history of administrative operations. Never persist raw requests or replies."""
from collections.abc import Iterator
from contextlib import AbstractContextManager, closing, contextmanager
from pathlib import Path
from typing import TypedDict
import os
import re
import sqlite3
import time

LIMIT = 2000
PAGE = 7
LABELS = {
    "tg-intake-on": "Приём заявок на первый доступ", "tg-intake-off": "Закрытие приёма заявок на первый доступ",
    "rq-apply": "Выполнение заявки клиента", "rq-decline": "Отклонение заявки клиента",
    "rq-done": "Сверка заявки · выполнена", "rq-skip": "Сверка заявки · не выполнена",
    "help-take": "Принятие обращения", "help-reply": "Ответ на обращение",
    "help-super": "Передача обращения суперадмину", "help-owner": "Передача обращения владельцу",
    "help-close": "Закрытие обращения",
    "tg-enable": "Включение клиентского меню", "tg-disable": "Закрытие клиентского меню",
    "tg-invite": "Приглашение клиента", "tg-cancel": "Отмена приглашения",
    "tg-approve": "Привязка Telegram", "tg-unlink": "Отвязка Telegram",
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
    "whatsapp": "Переключение обработки звонков WhatsApp",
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
        yield db


@contextmanager
def action(root: Path, actor: int, name: str, target: object = None, *, value: object = None) -> Iterator[None]:
    if type(actor) is not int or not 0 < actor < 2**52:
        raise ValueError
    with _record(root, actor, name, target, value):
        yield


def console(root: Path, name: str, target: object = None, value: object = None) -> AbstractContextManager[None]:
    # Actor zero is reserved for local administration. Never accepted on IPC.
    return _record(root, 0, name, target, value)


@contextmanager
def _record(root: Path, actor: int, name: str, target: object, value: object) -> Iterator[None]:
    if name not in LABELS:
        raise ValueError
    subject = ""
    if type(target) is int and 0 < target < 2**52:
        subject = str(target)
    elif isinstance(target, str) and re.fullmatch("[0-9a-f]{20}", target):
        subject = target[:8]
    # Only strictly enumerated, non-secret policy arguments may reach the journal.
    formats = {
        "access": r"(?:mode-(?:az|vpn)-(?:on|off)|pause|resume|unlimited|retain|temporary:\d{1,5}|\+?\d{1,5}[mh]?|\d{4}-\d\d-\d\d)",
        "speed": r"\d{1,6}(?:/\d{1,6})?",
        "budget": r"(?:\+?\d{1,9}|reset|period-(?:day|week|month|off)|slow-\d{1,6}|block)",
        "personal": r"daily|weekly|monthly|off", "vps": r"daily|weekly|monthly|off",
        "report": r"daily|weekly|both|off",
    }
    if name in formats and isinstance(value, str) and re.fullmatch(formats[name], value, re.ASCII):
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
        db.execute("DELETE FROM actions WHERE id<=?", (row - LIMIT,))
    status = "error"
    try:
        yield
        status = "ok"
    except PermissionError:
        status = "denied"
        raise
    finally:
        try:
            with database(root) as db:
                db.execute("UPDATE actions SET status=? WHERE id=?", (status, row))
        except (OSError, sqlite3.Error):
            # An operation may already have committed. Never request a retry for an audit error.
            import sys
            print("Не удалось обновить статус в журнале действий", file=sys.stderr)


class AuditPage(TypedDict):
    more: bool
    rows: list[list[str | int]]


def page(root: Path, offset: int) -> AuditPage:
    if type(offset) is not int or not 0 <= offset < LIMIT:
        raise ValueError
    with database(root) as db:
        rows = db.execute("SELECT at,actor,action,target,status FROM actions ORDER BY id DESC LIMIT ? OFFSET ?",
                          (PAGE + 1, offset)).fetchall()
    return dict(more=len(rows) > PAGE, rows=[
        [time.strftime("%d.%m.%Y %H:%M", time.gmtime(at)), actor, LABELS[op], subject, STATUS[status]]
        for at, actor, op, subject, status in rows[:PAGE]])
