"""Card-scoped MTProxyL operations. Shared by the local console and the worker."""
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager, ExitStack
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time
import tomllib
from typing import Any

import az_approval
import az_audit
import az_mt_delivery as delivery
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
POLICY = {"policy-on", "policy-off"}
COMMANDS = {"create", "bind", "unbind", "enable", "disable", "delete"} | delivery.COMMANDS | POLICY
NEED = "Сначала подключите MTProxyL в разделе «Компоненты»."
REOPEN = "Карточка или привязка изменились. Откройте MTProxyL заново."
EXTERNAL = "Существующий пользователь. Управление доступом остаётся в MTProxyL."
SEPARATE = "Срок и квота VPN не ограничивают работу уже выданной ссылки на прокси."
FOLLOWS = ("Пауза карточки, истечение срока или блокировка по квоте приостановят прокси после "
           "отключения клиента. Когда доступ вернётся, автоматически снимется только эта пауза. "
           "Трафик прокси не входит в квоту VPN.")


def available(root: Path) -> bool:
    return (root / proxy.MARKER).is_file() and (root / proxy.BASE).is_dir()


def validate(key: str, command: str, user: str, confirm: str) -> None:
    if (not all(isinstance(v, str) for v in (key, command, user, confirm))
            or not re.fullmatch("[0-9a-f]{20}", key)
            or command not in COMMANDS | {"view", "link"}
            or (user != "" if command in ("view", "create") else not store.HEX.fullmatch(user))
            or (confirm and (command not in COMMANDS or not re.fullmatch("[0-9a-f]{64}", confirm)))):
        raise Refused(REOPEN)


def _bound(root: Path, key: str, handle: str) -> bool:
    # Unlink deletes the portal row. The registry anchor alone is not proof
    # that an administrator is still addressing a real recipient.
    path = root / "var/lib/az-hub-schedules/client-telegram.db"
    try:
        proxy._trusted(path.parent, directory=True)
        proxy._trusted(path)
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.25)) as db:
            return bool(db.execute("SELECT 1 FROM bindings b JOIN portal p ON p.bot=b.bot "
                                   "WHERE p.enabled=1 AND b.card=? AND b.handle=?", (key, handle)).fetchone())
    except (OSError, sqlite3.Error, Refused):
        return False


def _card(root: Path, key: str) -> Payload:
    groups = registry.load(root / registry.STORE)
    card = cards.cards(inventory.inspect(root), groups, only=key).get(key)
    if not card or not card["profiles"] or card.get("deleting"):
        raise Refused(REOPEN)
    anchors = delivery.targets(groups.get(key, {}))
    if "menu" in anchors and not _bound(root, key, anchors["menu"]):
        del anchors["menu"]
    card["_targets"] = anchors
    card["_follows"] = (groups.get(key, {}).get("share") or {}).get("follows_card") is True
    return card


def _unbind(bindings: store.Rows, name: str) -> None:
    if bindings[name]["owned"]:
        bindings[name]["client"] = ""
        bindings[name].pop("grants", None)
        bindings[name].pop("policy", None)
    else:
        del bindings[name]


@contextmanager
def _guard(root: Path, command: str, write: bool) -> Iterator[None]:
    try:
        if root == Path("/") and os.geteuid():
            raise Refused(proxy.UNSAFE)
        if not available(root):
            raise Refused(NEED)
        vendor = write and command in {"create", "enable", "disable", "delete"}
        read_only = not write and command in ("view", "link")
        with store.locked(root, vendor=vendor, read_only=read_only), ExitStack() as stack:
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
    hints: frozenset[str] = frozenset()

    @property
    def name(self) -> str:
        return next((n for n, b in self.bindings.items() if b["client"] == self.card["client_id"]), "")

    def new_label(self) -> str:
        label = self.card["name"]
        taken = {n.casefold() for n in self.rows.keys() | self.bindings.keys()}
        return label if store.NAMED.fullmatch(label) and label.casefold() not in taken else ""

    def new_host(self) -> str:
        # A new user has no Telemt response yet. Pin the advertised host at
        # preview and check the exact new link before persisting its grant.
        hosts = {delivery.host(item["link"]) for item in self.online.values()}
        return hosts.pop() if len(hosts) == 1 else ""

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
        reason = ""
        legacy = False
        choices = []
        allowed = not (cards.closed(self.card) or self.card.get("missing"))
        if not name:
            lines.append("Пользователь MTProxyL не привязан.")
            if allowed:
                actions.append("create")
                for i, n in self.options().items():
                    match = store.reference(self.card["client_id"], n, self.rows[n].identity) in self.hints
                    choices.append(dict(id=i, name=n + (" · совпадает с архивом" if match else "")))
                if choices:
                    actions.append("bind")
        elif not row or current["identity"] != row.identity:
            lines.append(store.OWNER)
            reason = "Запись MTProxyL изменилась или отсутствует. Можно только снять привязку."
            actions.append("unbind")
        else:
            if name != self.card["name"]:
                lines.append("Имя в MTProxyL · " + name)
            lines.append("🟢 Доступ открыт" if row.enabled else "⏸ Доступ приостановлен")
            connections = self.online.get(name, {}).get("connections", 0)
            if row.enabled:
                lines.append(f"Подключений · {connections}")
                octets = self.online[name].get("total_octets")
                if octets is not None:
                    from az_reports import volume
                    lines.append(f"Счётчик прокси · {volume(octets)} · отдельно от квоты VPN")
                if allowed:
                    actions.append("link")
            link = self.online.get(name, {}).get("link", "")
            if not row.enabled and current.get("grants", {}).get("page"):
                config = tomllib.loads(self.files[1] or "")
                try:
                    link = engine.published_link(config, current["grants"]["page"]["host"], row.values[1], self.info.port)
                except Refused:
                    # The stale grant must still be removable after re-adoption.
                    link = ""
            if delivery.enabled(current, link):
                actions.append("card-off")
                page = self.card["_targets"].get("page")
                if page and not self.card["_follows"] and not delivery.authorized(current, "page", page, link):
                    lines.append("Для прежней страницы нужна синхронизация с карточкой.")
            else:
                if current.get("grants"):
                    legacy = True
                    lines.append("Для прежней страницы или /my сохранены отдельные разрешения.")
                    actions.append("card-off")
                if allowed and row.enabled:
                    actions.append("card-on")
            actions.append("unbind")
            if current.get("policy"):
                actions.append("policy-off")
                if current["policy"]["state"] == "held":
                    lines.append("Пауза по правилам карточки.")
                elif not row.enabled:
                    lines.append("Ручная пауза. Автоматического возобновления не будет.")
                elif cards.closed(self.card):
                    lines.append("Пауза ожидает сверки. Пока ссылка работает.")
            elif current["owned"] and row.plain() and row.enabled and allowed and len(self.online) > 1:
                actions.append("policy-on")
            if not current["owned"] or not row.plain():
                lines.append(EXTERNAL)
                reason = ("Пользователь создан вне AZ Hub. Можно только отвязать его."
                          if not current["owned"] else "Свои настройки MTProxyL. Можно только отвязать пользователя.")
            elif connections:
                lines.append("Отключение и удаление доступны после завершения соединений.")
                reason = "Есть активные соединения. Для удаления прокси дождитесь отключения."
            elif row.enabled and len(self.online) <= 1:
                reason = "Нельзя выключить последнюю активную запись MTProxyL."
                lines.append(reason)
            else:
                if row.enabled:
                    actions.append("disable")
                elif allowed:
                    actions.append("enable")
                actions.append("delete")
        if not allowed:
            lines.append("Выдача закрыта. Проверьте доступ и профили карточки.")
        lines.extend(("", FOLLOWS if current.get("policy") else SEPARATE))
        if note:
            lines.extend(("", note))
        result = dict(text="\n".join(lines), binding=current.get("id", ""), actions=actions,
                      choices=choices, legacy=legacy)
        if name:
            result["removal"] = "MTProxyL · " + name + ("\n" + reason if reason else "")
        return result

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
            "unbind": f"Отвязать {name}? Состояние прокси сохранится. Автоматическое управление прекратится.",
            "policy-on": f"Применять правила карточки к прокси {name}?",
            "policy-off": f"Отключить правила карточки для {name}? Текущее состояние прокси сохранится.",
            "enable": f"Возобновить доступ {name} по прежней ссылке?",
            "disable": f"Приостановить доступ {name}? Для возобновления сохранится тот же ключ.",
            "delete": f"Удалить {name} из MTProxyL? Ссылка этого пользователя перестанет работать. Отменить удаление нельзя.",
            "card-on": "Добавить прокси в доступ клиента?",
            "card-off": "Скрыть прокси на странице и в /my, включая прежние разрешения? Уже полученная ссылка продолжит работать.",
        }[command]
        host = self.new_host() if command == "create" else ""
        if command == "create":
            text += ("\nИмя в MTProxyL · " + self.new_label() if self.new_label() else
                     "\nИмя занято или несовместимо с MTProxyL. В менеджере будет отдельный логин.")
            if not host:
                text += "\nУ Telemt несколько адресов. После создания проверьте ссылку и включите выдачу клиенту."
        if host or command == "card-on" or (command == "bind" and self.rows[name].enabled):
            text += ("\nСсылка и QR-код станут доступны в /my и всем, у кого есть страница подключения, "
                     "если выдача настроена по карточке.")
            if "page" in self.card["_targets"] and not self.card["_follows"]:
                text += "\nНа прежней странице сохранятся её текущие права."
            text += "\nПосле скрытия ранее полученная ссылка продолжит работать."
        if command in ("create", "enable"):
            text += "\nTelemt может записать полную ссылку в свой журнал. Ограничьте доступ к нему."
        digest = fingerprint("mt-card-v1", command, user, self.card["id"], self.card["client_id"],
                             self.card["revision"], self.info.invocation, self.files, self.card["_targets"],
                             self.card["_follows"], host, self.online.get(name, {}).get("link", ""))
        follows = (command == "policy-on" or (bool(self.bindings.get(name, {}).get("policy"))
                   and command not in ("policy-off", "unbind", "delete")))
        plan = dict(text=self.card["name"] + "\n" + text + "\n" + (FOLLOWS if follows else SEPARATE), digest=digest)
        if command in ("unbind", "delete"):
            effect = ("Пользователь прокси будет удалён. Его ссылка перестанет работать." if command == "delete"
                      else "Пользователь прокси будет отвязан. Ключ и текущее состояние сохранятся. "
                           "Правила карточки перестанут действовать.")
            plan["effect"] = f"MTProxyL · {name}\n{effect}"
        return plan

    def recheck(self, root: Path, authorize: Permit) -> None:
        card = _card(root, self.card["id"])
        if any(card[k] != self.card[k] for k in ("client_id", "revision", "_targets", "_follows")):
            raise Refused(REOPEN)
        authorize()

    def apply(self, root: Path, command: str, user: str, digest: str, authorize: Permit,
              *, automatic: bool = False) -> Payload:
        if self.preview(command, user)["digest"] != digest:
            raise Refused(REOPEN)
        name = self.select(command, user)
        db, raw = self.files[:2]
        if db is None or raw is None:
            raise Refused(store.INVALID)
        named = bool(self.bindings.get(name, {}).get("named"))
        if command == "create":
            label = self.new_label()
            name, named = label or "az_" + secrets.token_hex(8), bool(label)
            if name in self.bindings or name in self.rows:
                raise Refused(REOPEN)
        if command in ("bind", "unbind") or command in delivery.COMMANDS | POLICY:
            if command == "policy-on":
                self.bindings[name]["policy"] = dict(card=self.card["id"], state="follow")
            elif command == "policy-off":
                self.bindings[name].pop("policy")
            elif command in delivery.COMMANDS:
                delivery.change(self.bindings[name], command, self.card["_targets"],
                                self.online.get(name, {}).get("link", ""))
            elif command == "bind":
                old = self.bindings.get(name, {})
                token = self.rows[name].identity
                owned = bool(old.get("owned") and old.get("identity") == token)
                self.bindings[name] = dict(client=self.card["client_id"], identity=token,
                                           owned=owned, id=secrets.token_hex(8))
                if owned and named:
                    self.bindings[name]["named"] = True
                if self.rows[name].enabled:
                    delivery.change(self.bindings[name], "card-on", self.card["_targets"], self.online[name]["link"])
            else:
                _unbind(self.bindings, name)
            self.recheck(root, authorize)
            check_files(root, self.info, self.files)
            authorize()
            saved, policies = store.serialize(self.bindings)
            if command in POLICY:
                store.replace(root / store.POLICIES, policies)
            else:
                # Unbind invalidates the consent pin. Never change two files without the vendor journal.
                store.replace(root / store.BINDINGS, saved)
        else:
            expected = None
            new_db, new_raw = store.edit(db, raw, name, command, named=named)
            config = tomllib.loads(new_raw)
            self.rows = store.parse(new_db, config)
            if command == "delete":
                del self.bindings[name]
            elif command in ("disable", "enable") and "policy" in self.bindings[name]:
                # Persist the reason in the same journal as the user switch.
                # Never release a manual pause on the next timer tick.
                self.bindings[name]["policy"]["state"] = ("follow" if command == "enable" else
                                                          "held" if automatic else "manual")
            elif command == "create":
                self.bindings[name] = dict(client=self.card["client_id"], identity=self.rows[name].identity,
                                           owned=True, id=secrets.token_hex(8))
                if named:
                    self.bindings[name]["named"] = True
                host = self.new_host()
                if host:
                    link = engine.published_link(config, host, self.rows[name].values[1], self.info.port)
                    delivery.change(self.bindings[name], "card-on", self.card["_targets"], link)
                    expected = name, link
            self.recheck(root, authorize)
            self.online = store.commit(root, self.info, self.files, new_db, new_raw, self.bindings, authorize,
                                       lambda: self.recheck(root, authorize), existing=self.online, expected_link=expected)
        if command in delivery.COMMANDS:
            return self.view("Прокси добавлен в доступ клиента." if command == "card-on" else "Прокси скрыт.")
        if command in POLICY:
            return self.view("Правила карточки включены." if command == "policy-on" else "Правила карточки отключены.")
        return self.view({"create":"Пользователь создан.", "bind":"Пользователь привязан.",
                          "unbind":"Привязка снята. Доступ не менялся.", "delete":"Пользователь удалён.",
                          "enable":"Ссылка снова действует.", "disable":"Доступ приостановлен."}[command])


def check_files(root: Path, info: proxy.Snapshot, files: list[str | None]) -> None:
    if (proxy._check(root, confirming=True) != (info, info.revision)
            or [store.read(root, p) for p in store.paths_for(info)] != files):
        raise Refused(store.DRIFT)


def snapshot(root: Path, key: str) -> State:
    card = _card(root, key)
    info, saved = proxy._check(root)
    if not saved or info.revision != saved:
        raise Refused(store.DRIFT)
    files = [store.read(root, p) for p in store.paths_for(info)]
    config = tomllib.loads(files[1] or "")
    rows = store.parse(files[0] or "", config)
    links = store.with_policy(files[2], files[4])
    if not engine.applied(root, info, config):
        raise Refused("Telemt ещё не применил настройки. Обновите статус.")
    online = engine.users(root, info, config)
    check_files(root, info, files)
    state = State(card, info, files, rows, links, online)
    if not state.name:
        try:
            state.hints = store.references(root / store.HINTS)
        except (OSError, ValueError, RecursionError):
            # A damaged optional hint must not disable manual administration.
            state.hints = frozenset()
    return state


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


def public_preview(plan: Payload) -> Payload:
    return {key: plan[key] for key in ("text", "effect") if key in plan}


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
        return dict(public_preview(preview), confirm=ticket)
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
        files = [store.read(root, p) for p in store.paths_for(info)]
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
