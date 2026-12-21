"""Card-scoped MTProxyL operations. Shared by the local console and the worker."""
from collections.abc import Callable, Iterator
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time
import tomllib
from typing import Any

import az_approval
import az_audit
import az_mt_store as store
import az_mt_telemt as engine
import az_mtproxyl as proxy
from az_mtproxyl import Refused
import az_registry_cards as cards
import az_registry_inventory as inventory
import az_registry_store as registry
from az_registry_inventory import fingerprint

Payload = dict[str, Any]
Permit = Callable[[], None]
COMMANDS = {"create", "bind", "unbind", "enable", "disable", "delete"}
NEED = "Сначала подключите MTProxyL в разделе «Компоненты»."
REOPEN = "Карточка или привязка изменились. Откройте MTProxyL заново."
EXTERNAL = "Существующий пользователь. Управление доступом остаётся в MTProxyL."
SEPARATE = "У прокси отдельный доступ. Срок и квота VPN на него не распространяются."


def available(root: Path) -> bool:
    return (root / proxy.MARKER).is_file() and (root / proxy.BASE).is_dir()


def validate(key: str, command: str, user: str, confirm: str) -> None:
    if (not all(isinstance(v, str) for v in (key, command, user, confirm))
            or not re.fullmatch("[0-9a-f]{20}", key)
            or command not in COMMANDS | {"view", "link"}
            or (user != "" if command in ("view", "create") else not store.HEX.fullmatch(user))
            or (confirm and (command not in COMMANDS or not re.fullmatch("[0-9a-f]{64}", confirm)))):
        raise Refused(REOPEN)


def _card(root: Path, key: str) -> Payload:
    groups = registry.load(root / registry.STORE)
    card = cards.cards(inventory.inspect(root), groups, only=key).get(key)
    if not card or not card["profiles"] or card.get("deleting"):
        raise Refused(REOPEN)
    return card


def _unbind(bindings: store.Rows, name: str) -> None:
    if bindings[name]["owned"]:
        bindings[name]["client"] = ""
    else:
        del bindings[name]


@contextmanager
def _guard(root: Path, command: str, write: bool) -> Iterator[None]:
    try:
        if root == Path("/") and os.geteuid():
            raise Refused(proxy.UNSAFE)
        if not available(root):
            raise Refused(NEED)
        with store.locked(root, vendor=write and command not in ("bind", "unbind")), ExitStack() as stack:
            # Never create or rewrite the VPN registry. Serialize with its writers.
            if write or command == "link":
                for suffix in (".actions.lock", ".lock"):
                    path = (root / registry.STORE).with_suffix(suffix)
                    if os.path.lexists(path):
                        proxy._trusted(path)
                        lock = stack.enter_context(path.open("rb"))
                        fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            yield
    except (Refused, PermissionError):
        raise
    except BlockingIOError:
        raise Refused(store.BUSY) from None
    except (OSError, KeyError, TypeError, ValueError, IndexError, AttributeError, RecursionError):
        raise Refused(store.INVALID) from None


@dataclass
class State:
    card: Payload
    info: proxy.Snapshot
    files: list[str | None]
    rows: dict[str, store.Record]
    bindings: store.Rows
    online: store.Rows

    @property
    def name(self) -> str:
        return next((n for n, b in self.bindings.items() if b["client"] == self.card["client_id"]), "")

    def options(self) -> dict[str, str]:
        return {fingerprint(self.card["client_id"], name, row.identity)[:16]: name
                for name, row in self.rows.items() if not self.bindings.get(name, {}).get("client")
                and (row.enabled or (self.bindings.get(name, {}).get("owned")
                                     and self.bindings[name]["identity"] == row.identity))}

    def view(self, note: str = "") -> Payload:
        name = self.name
        current = self.bindings.get(name, {})
        row = self.rows.get(name)
        lines = [self.card["name"]]
        actions: list[str] = []
        choices = []
        allowed = not (cards.closed(self.card) or self.card.get("missing"))
        if not name:
            lines.append("Пользователь MTProxyL не привязан.")
            if allowed:
                actions.append("create")
                choices = [dict(id=i, name=n) for i, n in self.options().items()]
                if choices:
                    actions.append("bind")
        elif not row or current["identity"] != row.identity:
            lines.append(store.OWNER)
            actions.append("unbind")
        else:
            lines.append("Пользователь · " + name)
            lines.append("🟢 Доступ открыт" if row.enabled else "⏸ Доступ приостановлен")
            connections = self.online.get(name, {}).get("connections", 0)
            if row.enabled:
                lines.append(f"Подключений · {connections}")
                if allowed:
                    actions.append("link")
            actions.append("unbind")
            if not current["owned"] or not row.plain():
                lines.append(EXTERNAL)
            elif connections:
                lines.append("Отключение и удаление доступны после завершения соединений.")
            elif row.enabled and len(self.online) <= 1:
                lines.append("Нельзя выключить последнюю активную запись MTProxyL.")
            else:
                if row.enabled:
                    actions.append("disable")
                elif allowed:
                    actions.append("enable")
                actions.append("delete")
        if not allowed:
            lines.append("Выдача закрыта. Проверьте доступ и профили карточки.")
        lines.extend(("", SEPARATE))
        if note:
            lines.extend(("", note))
        return dict(text="\n".join(lines), binding=current.get("id", ""), actions=actions, choices=choices)

    def select(self, command: str, user: str) -> str:
        view = self.view()
        if command in ("disable", "delete") and self.online.get(self.name, {}).get("connections"):
            raise Refused(store.ACTIVE)
        if command not in view["actions"]:
            raise Refused(REOPEN)
        if command == "bind":
            if user not in self.options():
                raise Refused(REOPEN)
            return self.options()[user]
        if view["binding"] != user:
            raise Refused(REOPEN)
        return self.name

    def preview(self, command: str, user: str) -> Payload:
        name = self.select(command, user)
        access = ("Прежняя ссылка продолжит работать у всех, кто её получил."
                  if command != "bind" or self.rows[name].enabled else "Доступ останется приостановленным.")
        text = {
            "create": "Создать отдельного пользователя со своим ключом и привязать к карточке?",
            "bind": f"Привязать {name}? {access}",
            "unbind": f"Отвязать {name}? Доступ к прокси и прежняя ссылка сохранятся.",
            "enable": f"Возобновить доступ {name} по прежней ссылке?",
            "disable": f"Приостановить доступ {name}? Для возобновления сохранится тот же ключ.",
            "delete": f"Удалить {name} из MTProxyL? Ссылка этого пользователя перестанет работать. Отменить удаление нельзя.",
        }[command]
        if command in ("create", "enable"):
            text += "\nTelemt может записать полную ссылку в свой журнал. Ограничьте доступ к нему."
        digest = fingerprint(command, user, self.card["id"], self.card["client_id"],
                             self.card["revision"], self.info.invocation, self.files)
        return dict(text=self.card["name"] + "\n" + text + "\n" + SEPARATE, digest=digest)

    def recheck(self, root: Path, authorize: Permit) -> None:
        card = _card(root, self.card["id"])
        if any(card[k] != self.card[k] for k in ("client_id", "revision")):
            raise Refused(REOPEN)
        authorize()

    def apply(self, root: Path, command: str, user: str, digest: str, authorize: Permit) -> Payload:
        if self.preview(command, user)["digest"] != digest:
            raise Refused(REOPEN)
        name = self.select(command, user)
        db, raw = self.files[:2]
        if db is None or raw is None:
            raise Refused(store.INVALID)
        if command == "create":
            name = "az_" + secrets.token_hex(8)
            if name in self.bindings:
                raise Refused(REOPEN)
        if command in ("bind", "unbind"):
            if command == "bind":
                old = self.bindings.get(name, {})
                token = self.rows[name].identity
                owned = bool(old.get("owned") and old.get("identity") == token)
                self.bindings[name] = dict(client=self.card["client_id"], identity=token,
                                           owned=owned, id=secrets.token_hex(8))
            else:
                _unbind(self.bindings, name)
            self.recheck(root, authorize)
            check_files(root, self.info, self.files)
            authorize()
            store.replace(root / store.BINDINGS, json.dumps(self.bindings, sort_keys=True))
        else:
            db, raw = store.edit(db, raw, name, command)
            self.rows = store.parse(db, tomllib.loads(raw))
            if command == "delete":
                del self.bindings[name]
            elif command == "create":
                self.bindings[name] = dict(client=self.card["client_id"], identity=self.rows[name].identity,
                                           owned=True, id=secrets.token_hex(8))
            self.recheck(root, authorize)
            self.online = store.commit(root, self.info, self.files, db, raw, self.bindings, authorize,
                                       lambda: self.recheck(root, authorize))
        return self.view({"create":"Пользователь создан.", "bind":"Пользователь привязан.",
                          "unbind":"Привязка снята. Доступ не менялся.", "delete":"Пользователь удалён.",
                          "enable":"Ссылка снова действует.", "disable":"Доступ приостановлен."}[command])


def check_files(root: Path, info: proxy.Snapshot, files: list[str | None]) -> None:
    if (proxy._check(root, confirming=True) != (info, info.revision)
            or [store.read(root, p) for p in store.FILES] != files):
        raise Refused(store.DRIFT)


def snapshot(root: Path, key: str) -> State:
    card = _card(root, key)
    info, saved = proxy._check(root)
    if not saved or info.revision != saved:
        raise Refused(store.DRIFT)
    files = [store.read(root, p) for p in store.FILES]
    config = tomllib.loads(files[1] or "")
    rows = store.parse(files[0] or "", config)
    links = store.bindings(files[2])
    if not engine.applied(root, info, config):
        raise Refused("Telemt ещё не применил настройки. Обновите статус.")
    online = engine.users(root, info, config)
    check_files(root, info, files)
    return State(card, info, files, rows, links, online)


def perform(root: Path, key: str, command: str, user: str, authorize: Permit,
            digest: str = "") -> Payload:
    validate(key, command, user, digest)
    with _guard(root, command, bool(digest)):
        s = snapshot(root, key)
        authorize()
        if command == "view":
            return s.view()
        if command == "link":
            name = s.select(command, user)
            s.recheck(root, authorize)
            return dict(link=s.online[name]["link"], name=s.card["name"])
        if digest:
            return s.apply(root, command, user, digest, authorize)
        return s.preview(command, user)


def _plan(root: Path) -> Path:
    return root / "run" / f"az-hub-mt-{os.getpid()}.plan"


def discard_plan(root: Path) -> None:
    _plan(root).unlink(missing_ok=True)


def console(root: Path, key: str, command: str = "view", user: str = "", confirm: str = "") -> Payload:
    """One local preview per interactive console process. No secret in the plan."""
    validate(key, command, user, confirm)
    if root == Path("/") and os.geteuid():
        raise Refused(proxy.UNSAFE)
    if command == "view":
        return perform(root, key, command, user, lambda: None)
    if command == "link":
        with az_audit.console(root, "mt-link", key):
            return perform(root, key, command, user, lambda: None)
    path = _plan(root)
    if not confirm:
        preview = perform(root, key, command, user, lambda: None)
        ticket = secrets.token_hex(32)
        az_approval.store(path, json.dumps([fingerprint(ticket), time.monotonic() + 120, preview["digest"]]))
        return dict(text=preview["text"], confirm=ticket)
    try:
        token, deadline, digest = json.loads(proxy._read(path, 512))
        if not secrets.compare_digest(token, fingerprint(confirm)):
            raise Refused(REOPEN)
        path.unlink()
    except (OSError, ValueError, TypeError):
        raise Refused(REOPEN) from None

    def authorize() -> None:
        if time.monotonic() >= deadline:
            raise Refused("Время подтверждения истекло. Откройте план заново.")

    with az_audit.console(root, "mt-" + command, key):
        authorize()
        return perform(root, key, command, user, authorize, digest)


def _missing(root: Path, bindings: store.Rows) -> list[str]:
    # Never infer the successor of a merged/deleted card from its label.
    data = inventory.inspect(root)
    if data["issues"]:
        raise Refused("Сначала проверьте источники профилей в Докторе.")
    visible = cards.cards(data, registry.load(root / registry.STORE))
    present = {c["client_id"] for c in visible.values() if c["profiles"]}
    return sorted(n for n, b in bindings.items() if b["client"] and b["client"] not in present)


def detach(root: Path) -> None:
    """Release one orphaned reference without disclosing or revoking a credential."""
    if not sys.stdin.isatty():
        raise Refused("Для снятия привязки нужен интерактивный терминал.")
    with _guard(root, "unbind", True):
        info, saved = proxy._check(root)
        if info.revision != saved:
            raise Refused(store.DRIFT)
        files = [store.read(root, p) for p in store.FILES]
        bindings = store.bindings(files[2])
        missing = _missing(root, bindings)
    if not missing:
        print("Привязок без карточки нет.")
        return
    print("Пользователи без карточки · " + ", ".join(missing))
    print("Привязка будет снята. Доступ и прежняя ссылка сохранятся.")
    deadline = time.monotonic() + 120
    name = input("Для подтверждения введите имя пользователя MTProxyL · ").strip()
    if name not in missing or time.monotonic() >= deadline:
        raise Refused("Снятие привязки отменено.")
    with _guard(root, "unbind", True), az_audit.console(root, "mt-unbind"):
        check_files(root, info, files)
        if name not in _missing(root, bindings):
            raise Refused(REOPEN)
        _unbind(bindings, name)
        store.replace(root / store.BINDINGS, json.dumps(bindings, sort_keys=True))
    print("Привязка снята. Доступ не менялся.")
