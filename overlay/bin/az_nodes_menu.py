"""Shared CLI and Telegram panels. Only opaque, short-lived buttons leave the controller."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
from pathlib import Path
import re
import secrets
import time
from typing import Any

import az_approval
import az_move_session as move
import az_nodes as nodes
import az_nodes_monitor as monitor
from az_nodes_workflow import Workflow
import az_recovery_control as recovery
import az_reserve as reserve

Record = dict[str, Any]
PAGE = 6
TTL = 300
IPC = "run/az-hub-bot-ipc/nodes.sock"
UNAVAILABLE = ("Сверка недоступна. Проверьте связь и ID серверов, совместимость профилей и активные подключения. "
               "Резерв автоматически не включается.")


def amount(value: int | None) -> str:
    if value is None:
        return "нет данных"
    for power, label in ((30, "ГиБ"), (20, "МиБ"), (10, "КиБ")):
        if value >= 1 << power:
            return f"{value / (1 << power):.2f} {label}"
    return f"{value} Б"


def summary(data: Record, scope: nodes.Scope, observations: Record, *, compact: bool = False) -> list[str]:
    items = data["nodes"]
    replies = [observations[k] for k in scope.visible]
    sums = nodes.totals(replies)
    responding = sum(bool(r) for r in replies)
    if not responding:
        return (["Пока нет подключённых VPN-серверов."] if not replies else
                ["Сводка неполная. Нет данных о карточках и трафике.",
                 *[items[key]["name"] + " · нет ответа" for key in scope.visible if not compact]])
    title = "Карточек" if responding == len(replies) else "Карточек на ответивших VPS"
    lines = [f"Отвечают · {responding} из {len(replies)}",
             f"{title} · {sums['count']}   Трафик · " + amount(sums["total"])]
    if sums["partial"]:
        lines.append("Сводка неполная. Пропущены неизвестные счётчики и повторы.")
    if sums["conflicts"]:
        lines.append(f"Одинаковых ID на нескольких VPS · {sums['conflicts']}. Сверьте назначения.")
    for key in scope.visible:
        item, result = items[key], observations[key]
        prefix = item["name"] + " · "
        if result is None:
            if not compact:
                lines.append(prefix + "нет данных о связи")
            continue
        count = len(result["cards"])
        if not compact:
            subtotal = nodes.totals([result])
            lines.append(prefix + f"карточек {count} · " + amount(subtotal["total"]) +
                         (" (частично)" if subtotal["partial"] else ""))
        if result["issues"]:
            lines.append(prefix + f"ошибок проверки · {result['issues']}")
        if result["phase"] not in move.protocol.IDLE:
            lines.append(prefix + "незавершённый перенос")
    return lines


def scan(root: Path, data: Record, scope: nodes.Scope) -> Record:
    def one(server: str) -> Record | None:
        try:
            return nodes.read_node(root, data, server)
        except Exception:
            # One locked registry or unavailable VPS must not mask healthy nodes.
            return None

    with ThreadPoolExecutor(max_workers=4) as executor:
        return dict(zip(scope.visible, executor.map(one, scope.visible), strict=True))


@dataclass(frozen=True)
class Button:
    label: str
    event: str
    args: tuple[Any, ...]


class Panel:
    def __init__(self, root: Path, actor: int) -> None:
        self.root = root
        self.data = nodes.load(root)
        self.items = self.data["nodes"]
        self.scope = nodes.scope(root, self.data, actor)
        self.buttons: dict[str, Button] = {}
        self.form: tuple[str, Button] | None = None
        self.flow = Workflow(self)
        self.observed: Record = {}
        self.conflicts: set[str] = set()
        self.sampled = ""
        self.expires = time.monotonic() + TTL

    def check(self) -> None:
        if (time.monotonic() >= self.expires
                or self.scope != nodes.scope(self.root, nodes.load(self.root), self.scope.actor)):
            raise PermissionError

    def button(self, label: str, event: str, *args: Any) -> None:
        self.buttons[secrets.token_hex(12)] = Button(label, event, args)

    def prompt(self, event: str, *args: Any) -> None:
        nodes.require(self.scope.owner and event in ("entered", "invite", "ingress", "relay_name"))
        self.form = secrets.token_hex(12), Button("", event, args)

    def reload(self) -> None:
        self.data = nodes.load(self.root)
        self.items = self.data["nodes"]
        self.scope = nodes.scope(self.root, self.data, self.scope.actor)
        nodes.require(self.scope.owner)
        self.observed = {s: self.observed.get(s) for s in self.scope.visible}

    def observe(self, server: str) -> None:
        nodes.require(server in self.scope.visible)
        try:
            self.observed[server] = nodes.read_node(self.root, self.data, server)
        except Exception:
            self.observed[server] = None

    def home(self, refresh: bool = False) -> list[str]:
        view = {} if refresh else monitor.overview(self.root, self.data, self.scope)
        self.conflicts = set(view.get("conflicts", []))
        if view:
            self.observed = view["servers"]
            lines = [f"Отвечают · {sum(bool(r) for r in self.observed.values())} из {len(self.observed)}"]
            if sums := view["sums"]:
                lines.append(f"Карточек · {sums['count']}   Трафик · " + amount(sums["total"]))
                if sums["partial"]:
                    lines.append("Сводка неполная. Подробности в общей статистике.")
                if sums["conflicts"]:
                    lines.append(f"Одинаковых ID на нескольких VPS · {sums['conflicts']}. Сверьте назначения.")
        else:
            generation = monitor.revision(self.root)
            self.observed = scan(self.root, self.data, self.scope)
            lines = summary(self.data, self.scope, self.observed, compact=True)
            if self.scope.owner:
                try:
                    monitor.cache_overview(self.root, self.data, self.observed, generation=generation)
                except (OSError, ValueError):
                    pass  # The current live observation is still valid.
        self.sampled = time.strftime("%d.%m %H:%M:%S UTC", time.gmtime(view.get("checked", time.time())))
        for key in self.scope.visible:
            row = self.observed[key]
            icon = "⚪" if not row else "🟡" if row["issues"] or row["phase"] not in move.protocol.IDLE else "🟢"
            suffix = " · резерв" if self.scope.owner and self.items[key]["primary"] else ""
            count = " · " + str(row["count"] if view else len(row["cards"])) if row else " · нет связи"
            self.button(icon + " " + self.items[key]["name"] + suffix + count, "node", key, 0)
        if self.flow.primary():
            self.button("Создать клиента", "new")
        if self.scope.owner and len(self.items) < nodes.MAX_NODES:
            self.button("Добавить сервер", "invite")
        if self.scope.owner and self.scope.visible:
            self.button("Ретрансляторы", "relay_list")
        if not self.scope.visible:
            return ["Управляющий сервер готов. Добавьте первый VPN-сервер.",
                    "На нём должна быть установлена версия AZ Hub с поддержкой подключения к управляющему боту."]
        if len(self.scope.visible) > 1:
            self.button("Общая статистика", "statistics")
        if self.scope.owner and len(self.scope.visible) > 1:
            self.button("Резервирование", "reserves")
        self.button("Обновить сводку", "home", True)
        return [*lines, *monitor.notes(self.root, self.data, self.scope),
                "Сводка · " + self.sampled]

    def statistics(self) -> list[str]:
        if any(r and "cards" not in r for r in self.observed.values()):
            self.observed = scan(self.root, self.data, self.scope)
            self.sampled = time.strftime("%d.%m %H:%M:%S UTC", time.gmtime())
        self.button("Назад", "home")
        return ["Общая статистика · " + self.sampled, *summary(self.data, self.scope, self.observed),
                "Число рядом с сервером показывает количество карточек на нём. Повторы ID не входят в общий расход."]

    def node(self, server: str, page: int) -> list[str]:
        self.observe(server)
        result = self.observed[server]
        item = self.items[server]
        name = item["name"]
        lines = [name, *monitor.notes(self.root, self.data, self.scope, server)]
        if self.scope.owner:
            if item["portal"]:
                lines.append("Подключён к общему /my")
            if source := item["primary"]:
                lines.append("Резерв для " + self.items[source]["name"])
            elif item["observe"]:
                lines.append("Только наблюдение")
            else:
                standby = [self.items[k]["name"] for k in nodes.links(self.data, server)]
                lines.append("Резерв · " + (", ".join(standby) or "не назначен"))
        if not result:
            lines.append("Не удалось получить состояние. Это не подтверждает остановку VPN.")
        else:
            figures = nodes.totals([result])
            lines.append(f"Карточек · {len(result['cards'])}   Трафик · " + amount(figures["total"]))
            if figures["partial"]:
                lines.append("Данные неполные")
            if result["phase"] not in move.protocol.IDLE:
                lines.append("Незавершённый перенос. Сверьте журналы пары.")
            if self.scope.owner:
                if server == self.data["local"] or nodes.managed(item):
                    self.flow.dashboard(server)
                elif not item["observe"]:
                    self.button("Клиенты", "clients", server, 0)
                    lines.append("Для управления компонентами требуется новое подключение с подтверждением по SSH.")
                else:
                    self.page(server, page, sorted(result["cards"], key=lambda r: r["label"].casefold()), lines)
        if self.scope.owner:
            for dest in nodes.links(self.data, server):
                src, dst = (dest, server) if item["primary"] else (server, dest)
                self.button("Резервирование · " + self.items[dest]["name"], "group", src, dst)
            if any(row["route"]["destination"] == server for row in recovery.jobs(self.root).values()):
                self.button("Аварийные копии", "copies", server, 0)
            for dest in nodes.links(self.data, server):
                if nodes.quarantined(self.root, dest) or nodes.quarantined(self.root, server):
                    continue
                other = self.observed[dest]
                if not result or not other or any(node["phase"] not in move.protocol.IDLE for node in (result, other)):
                    self.button("Сверить перенос · " + self.items[dest]["name"], "plan", server, page, dest, None)
            if server != self.data["local"]:
                self.button("Удалить из управления", "forget", server)
        self.button("К сводке", "home")
        return lines

    def copies(self, server: str, page: int) -> list[str]:
        nodes.require(self.scope.owner and server in self.scope.visible)
        rows = [r for r in recovery.jobs(self.root).values() if r["route"]["destination"] == server]
        lines = [self.items[server]["name"] + " · аварийные копии"]
        phases = {"active": "восстановлена", "activating": "нужна сверка", "blocked": "заблокирована",
                  "revoked": "отозвана", "sealed": "сохранена", "pending": "ожидает первой копии",
                  "releasing": "завершите отключение"}
        for row in rows[page * PAGE:(page + 1) * PAGE]:
            checked = row.get("verified", row["captured"])
            stamp = time.strftime("%d.%m %H:%M UTC", time.gmtime(checked)) if checked else "нет сверки"
            label = row["key"][:8]
            state = ("нет свежих данных" if row["failed"] else "на резервном VPS"
                     if row.get("switched") else phases[row["phase"]])
            lines.append(f"{label} · {stamp} · {state}")
            if row["phase"] in ("sealed", "activating") and row["route"]["source"] != self.data["local"]:
                self.button("Проверить восстановление · " + label, "recover", server, page, row["route"]["client"])
        if page:
            self.button("Предыдущая страница", "copies", server, page - 1)
        if (page + 1) * PAGE < len(rows):
            self.button("Следующая страница", "copies", server, page + 1)
        self.button("Назад", "node", server, 0)
        return lines + ["Время последней сверки. Для восстановления нужны изоляция прежнего VPS, подтверждение итоговых данных и проверка адресов на резерве."]

    def recover(self, server: str, page: int, client: str) -> list[str]:
        self.button("Назад", "copies", server, page)
        try:
            plan = recovery.preview(self.root, self.data, self.scope, client)
        except (ValueError, OSError):
            return ["Восстановление недоступно. Проверьте копию, подтверждение изоляции, IP, DNS и HTTPS через az-hub --nodes на резерве."]
        self.buttons.clear()
        self.button("Подтвердить восстановление", "activate", plan, time.monotonic() + 120)
        self.button("Отмена", "copies", server, page)
        return recovery.describe(plan)

    def activate(self, plan: Record, expires: float) -> list[str]:
        nodes.require(time.monotonic() < expires)
        try:
            recovery.commit(self.root, self.data, self.scope, plan)
        finally:
            monitor.invalidate(self.root)
        self.button("К сводке", "home", True)
        return ["Восстановление завершено. Прежний узел оставьте изолированным. Для возврата подготовьте чистый VPS."]

    def duplicate(self, server: str, client: str) -> bool:
        return (monitor.collision(self.data["epoch"], client) in self.conflicts
                or any(r["client"] == client for k, obs in self.observed.items()
                       if k != server and obs for r in obs.get("cards", [])))

    def page(self, server: str, page: int, rows: list[Record], lines: list[str]) -> None:
        if len(rows) > PAGE:
            lines.append(f"Страница {page + 1} из {(len(rows) + PAGE - 1) // PAGE}")
        target = "node" if self.items[server]["observe"] else "clients"
        for row in rows[page * PAGE:(page + 1) * PAGE]:
            title = (row["label"] or row["key"][:8]) + " · " + amount(row["total"])
            if not row["complete"] and row["total"] is not None:
                title += " (частично)"
            if self.duplicate(server, row["client"]):
                lines.append(title + " · повтор ID")
            elif self.items[server]["observe"]:
                lines.append(title)
            else:
                self.button(title, "card", server, page, row)
        if page:
            self.button("Предыдущая страница", target, server, page - 1)
        if (page + 1) * PAGE < len(rows):
            self.button("Следующая страница", target, server, page + 1)

    def label(self, action: str, decision: reserve.Decision) -> str:
        if action == "stage" and decision.proof:
            return "Только обновить проверку"
        if self.items[decision.plan["source"]]["primary"] == decision.plan["destination"]:
            if action == "stage":
                return "Подготовить приём на основном VPS"
            if action == "move":
                return "Перенести на основной VPS"
        return reserve.ACTIONS[action]

    def plan(self, server: str, page: int, dest: str, row: Record | None) -> list[str]:
        decision = reserve.preview(self.root, self.data, self.scope, server, dest,
                                   key=row["key"] if row else "", client=row["client"] if row else "")
        for action in decision.actions:
            self.button(self.label(action, decision), "ask", server, page, decision, action)
        if row and "total" in row:
            self.button("Назад", "card", server, page, row)
        else:
            self.button("Назад", "node", server, page)
        return reserve.lines(self.data, decision)

    def ask(self, server: str, page: int, decision: reserve.Decision, action: str) -> list[str]:
        self.button("Подтвердить", "commit", decision, action, page)
        self.button("Отмена", "node", server, page)
        if action == "protect":
            return [self.label(action, decision), *reserve.lines(self.data, decision)[:3],
                    "На резерве будут храниться зашифрованные ключи, настройки, права, привязки и расход.",
                    "Копия будет обновляться каждые две минуты. Автоматического включения нет."]
        if action == "stage":
            return [self.label(action, decision), *reserve.lines(self.data, decision)[:3],
                    "На втором VPS сохранится только отметка проверки. Действующий доступ не изменится."]
        return [self.label(action, decision), *reserve.lines(self.data, decision)]

    def commit(self, decision: reserve.Decision, action: str, page: int) -> list[str]:
        try:
            outcome = reserve.commit(self.root, self.data, self.scope, decision, action)
        finally:
            monitor.invalidate(self.root)
        if outcome in ("staged", "reserved"):
            plan = decision.plan
            row = dict(key=plan["key"], client=plan["client"], label="")
            if outcome == "reserved" and self.items[plan["destination"]]["primary"] == plan["source"]:
                self.button("К защите карточки", "protection", plan["source"], plan["destination"], row)
            self.button("Открыть новый план", "plan", plan["source"], page, plan["destination"], row)
        self.button("К сводке", "home", True)
        return [reserve.OUTCOMES[outcome]]

    def render(self, token: str = "", text: str | None = None) -> Record:
        self.check()
        if text is not None:
            if (not self.form or token != self.form[0] or type(text) is not str
                    or not 1 <= len(text) <= 64 or not text.isprintable() or not self.scope.owner):
                raise PermissionError
            prompt = self.form[1]
            selected = Button("", prompt.event, (*prompt.args, text.strip()))
        else:
            selected = self.buttons[token] if token else Button("", "home", ())
        self.form = None
        self.buttons.clear()  # A single click consumes the screen, including stale confirmations.
        try:
            handler = getattr(self.flow, selected.event, None) or getattr(self, selected.event)
            lines = handler(*selected.args)
        except az_approval.ApprovalRequired as exc:
            self.buttons.clear()
            lines = [str(exc)]
        except move.protocol.PlanChanged:
            self.buttons.clear()
            lines = ["Состав карточки, расход или резерв изменились. Откройте свежий план."]
        except Exception as exc:
            self.buttons.clear()
            lines = [reserve.UNCERTAIN if selected.event == "commit" else UNAVAILABLE]
            if selected.event.startswith("relay_"):
                import az_relay_menu
                lines = [az_relay_menu.error(exc)]
                if selected.args and selected.event not in ("relay_name", "relay_list", "relay_add", "relay_view"):
                    self.button("Обновить состояние", "relay_view", selected.args[0])
                self.button("К ретрансляторам", "relay_list")
            if selected.event in ("save_group", "stop_copy", "forget"):
                lines = ["Изменение не подтверждено. Обновите список серверов и проверьте состояние группы."]
                self.reload()
            if selected.event == "activate":
                lines = ["Сохраните изоляцию прежнего VPS. Сверьте результат в аварийных копиях на резерве."]
            if selected.event == "create":
                lines = ["Создание не подтверждено. Проверьте список клиентов на " +
                         self.items[selected.args[0]]["name"] + " перед повтором."]
            if selected.event == "apply_fix":
                lines = ["Исправление не подтверждено. Повторите диагностику выбранного сервера."]
            if selected.event == "maintenance":
                server, operation = selected.args[:2]
                self.button("Проверить состояние", "section", server, "backups" if operation == "backup" else "settings")
                lines = [self.items[server]["name"], "Результат не подтверждён. Сначала проверьте состояние на этом VPS."]
        if not self.buttons:
            self.button("К сводке", "home")
        self.check()
        self.expires = time.monotonic() + TTL
        result: Record = dict(lines=lines, buttons=[[b.label, key] for key, b in self.buttons.items()])
        if selected.event == "home":
            result["home"] = True
        if self.form:
            result["input"] = self.form[0]
        return result


class Broker:
    """One serialized local socket. Telegram cannot supply hosts, commands, client IDs or actions."""
    def __init__(self) -> None:
        self.sessions: dict[int, Panel] = {}

    def request(self, root: Path, raw: bytes) -> Record:
        from az_bot_reader import unique_fields
        req = json.loads(raw, object_pairs_hook=unique_fields)
        if (type(req) is not dict or req.keys() not in ({"actor", "token"}, {"actor", "token", "text"})
                or ("text" in req and (type(req["text"]) is not str or not re.fullmatch("[0-9a-f]{24}", str(req["token"]))))
                or type(req["actor"]) is not int or not 0 < req["actor"] < 2**52
                or type(req["token"]) is not str):
            raise PermissionError
        uid, token = req["actor"], req["token"]
        if token == "access":
            nodes.scope(root, nodes.load(root), uid)
            return dict(allowed=True)
        self.sessions = {key: p for key, p in self.sessions.items() if p.expires > time.monotonic()}
        if not token:
            self.sessions[uid] = Panel(root, uid)
        elif not re.fullmatch("[0-9a-f]{24}", token) or uid not in self.sessions:
            raise PermissionError
        return self.sessions[uid].render(token, req.get("text"))
