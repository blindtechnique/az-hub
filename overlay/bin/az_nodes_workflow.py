"""Shared owner screens. All destinations and actions come from the current panel."""
from __future__ import annotations

import re
import time
from typing import Any, TYPE_CHECKING

import az_nodes as nodes
import az_nodes_admin as admin
import az_nodes_groups as groups
from az_nodes_group_menu import Groups
from az_relay_menu import Relays
import az_nodes_join as join
import az_reserve as reserve
import az_templates as templates

if TYPE_CHECKING:
    from az_nodes_menu import Panel

Record = dict[str, Any]
PAGE = 6


class Workflow(Groups, Relays):
    def __init__(self, panel: Panel) -> None:
        self.p = panel

    def rpc(self, server: str, action: str, **params: Any) -> Record:
        self.p.check()
        return admin.request(self.p.root, self.p.data, self.p.scope, server, action, **params)

    def usable(self, server: str) -> bool:
        p = self.p
        row = p.observed.get(server)
        return bool(row and row["phase"] in nodes.move.protocol.IDLE and not row["issues"]
                    and admin.permitted(p.root, p.data, p.scope, server))

    def primary(self) -> list[str]:
        return [s for s in self.p.scope.visible if not self.p.items[s]["primary"] and self.usable(s)]

    def invite(self, name: str = "") -> list[str]:
        p = self.p
        nodes.require(p.scope.owner)
        if not name or not re.fullmatch(nodes.NAME, name):
            p.prompt("invite")
            p.button("Отмена", "home")
            return ["Как назвать сервер?", "Например, Германия. До 31 символа, без адреса и ключей."]
        if any(row["name"].casefold() == name.casefold() for row in p.items.values()):
            p.prompt("invite")
            p.button("Отмена", "home")
            return ["Название занято. Введите другое название."]
        sources = [s for s in p.scope.visible if not p.items[s]["observe"] and not p.items[s]["primary"]
                   and not nodes.quarantined(p.root, s)]
        if sources:
            p.button("Самостоятельный сервер", "offer", name, "")
            for server in sources:
                p.button("Резерв для " + self.name(server), "offer", name, server)
            p.button("Назад", "invite")
            return [name + " · как использовать сервер?",
                    "Назначение резерва разрешает проверку и перенос карточек между двумя доверенными серверами.",
                    "Сейчас ни один клиент не будет перенесён."]
        return self.offer(name, "")

    def offer(self, name: str, primary: str) -> list[str]:
        p = self.p
        try:
            if not p.scope.actor and not (p.root / nodes.CONTROL).exists():
                import az_nodes_monitor
                az_nodes_monitor.prepare(p.root)
            command = join.invite(p.root, name, p.scope, primary=primary)
        except (ValueError, OSError):
            return ["Проверьте незавершённое приглашение и роль сервера. Новое приглашение доступно через 10 минут."]
        p.button("Обновить список", "home")
        return [name + " · приглашение на 10 минут" + (" · резерв для " + self.name(primary) if primary else ""),
                "1. Выполните команду на VPN-сервере с AZ Hub от root.", command,
                "2. Ответную команду выполните по SSH на управляющем сервере. Сверьте адрес и подтвердите.",
                "3. Откройте список серверов заново. Не отправляйте ответную команду в чат."]

    def dashboard(self, server: str) -> None:
        p = self.p
        p.button("Клиенты", "clients", server, 0)
        if server in self.primary():
            p.button("Создать клиента", "new", server)
        for key, title in admin.SECTIONS.items():
            p.button(title, "section", server, key)

    def section(self, server: str, action: str) -> list[str]:
        import az_diagnosis_repair as doctor
        from pathlib import Path
        p = self.p
        info = self.rpc(server, action)
        lines = [self.name(server) + " · " + admin.SECTIONS[action], *info["lines"]]
        local_bot = p.scope.actor and server == p.data["local"] and p.root == Path("/")
        if action == "components" and not local_bot and info.get("ingress") is True:
            import az_ingress
            p.button(az_ingress.TITLE, "ingress", server)
        if action == "doctor" and not local_bot:
            for key in dict.fromkeys(info["repairs"]):
                p.button("Проверить · " + doctor.TITLES[key], "fix", server, key)
        if action == "versions" and info.get("base"):
            p.button("План обновления AntiZapret", "base_plan", server)
        if action == "backups" and info.get("backup") and not local_bot:
            p.button("Создать копию на VPS", "maintenance", server, "backup", "")
        if action == "settings":
            if info.get("reconnect") and not local_bot:
                enable = info["reconnect"] == "n"
                p.button(("Включить" if enable else "Отключить") + " переподключение WARP",
                         "maintenance", server, "warp", "y" if enable else "n")
            shared = p.items[server]["portal"]
            if server != p.data["local"]:
                lines.append("Общий /my · " + ("включён" if shared else "выключен"))
            if len(p.scope.visible) > 1:
                p.button("Резервирование", "reserves")
            lines.append("Доступ администраторов меняется в консоли управления.")
        if local_bot and action != "versions":
            lines.append("Для изменений откройте этот раздел в главном меню местного бота.")
        p.button("Обновить", "section", server, action)
        p.button("Назад", "node", server, 0)
        return lines

    def ingress(self, server: str, mode: str = "", value: str = "", confirm: str = "",
                expires: float = 0) -> list[str]:
        import az_ingress
        p = self.p
        nodes.require(admin.permitted(p.root, p.data, p.scope, server))
        if mode in az_ingress.PROMPTS and not value:
            p.prompt("ingress", server, mode)
            p.button("Отмена", "ingress", server)
            return [self.name(server), az_ingress.PROMPTS[mode]]
        if confirm:
            nodes.require(time.monotonic() < expires)
        az_ingress.validate(mode, value, confirm)
        result = self.rpc(server, "ingress", mode=mode, value=value, confirm=confirm)
        if not mode:
            for key, title in result.get("choices", []):
                p.button(title, "ingress", server, key)
            p.button("Обновить", "ingress", server)
            p.button("Назад", "section", server, "components")
        else:
            if result.get("confirm") and not confirm and mode not in az_ingress.VIEWS:
                p.button("Подтвердить", "ingress", server, mode, value, result["confirm"], time.monotonic()+120)
            p.button("Отмена" if "confirm" in result and not confirm else "Назад", "ingress", server)
        return [self.name(server) + " · " + az_ingress.TITLE, *result["lines"]]

    def base_plan(self, server: str) -> list[str]:
        info = self.rpc(server, "base-plan")
        self.p.button("Назад", "section", server, "versions")
        return [self.name(server) + " · план AntiZapret", *info["lines"],
                "Только просмотр. Установка доступна в консоли выбранного VPS."]

    def maintenance(self, server: str, action: str, value: str, token: str = "", expires: float = 0) -> list[str]:
        p = self.p
        section = {"backup": "backups", "warp": "settings"}[action]
        if token:
            with nodes.exclusive(p.root):
                nodes.require(time.monotonic() < expires)
                result = self.rpc(server, action, value=value, confirm=token)
            p.button("Назад", "section", server, section)
        else:
            result = self.rpc(server, action, value=value, confirm="")
            p.button("Подтвердить", "maintenance", server, action, value, result["confirm"], time.monotonic() + 120)
            p.button("Отмена", "section", server, section)
        return [self.name(server), *result["lines"]]

    def fix(self, server: str, item: str) -> list[str]:
        result = self.rpc(server, "repair", item=item, confirm="")
        self.p.button("Подтвердить исправление", "apply_fix", server, item, result["confirm"], time.monotonic() + 120)
        self.p.button("Отмена", "section", server, "doctor")
        return [self.name(server), *result["lines"]]

    def apply_fix(self, server: str, item: str, token: str, expires: float) -> list[str]:
        p = self.p
        with nodes.exclusive(p.root):
            nodes.require(time.monotonic() < expires)
            result = self.rpc(server, "repair", item=item, confirm=token)
        p.button("Проверить ещё раз", "section", server, "doctor")
        p.button("Назад", "node", server, 0)
        return [self.name(server), *result["lines"]]

    def clients(self, server: str, page: int) -> list[str]:
        p = self.p
        nodes.require(p.scope.owner and server in p.scope.visible)
        rows = sorted(p.observed[server]["cards"], key=lambda r: (r["label"].casefold(), r["key"]))
        lines = [self.name(server) + f" · клиентов {len(rows)}"]
        p.page(server, page, rows, lines)
        if server in self.primary():
            p.button("Создать клиента", "new", server)
        p.button("Назад", "node", server, 0)
        return lines

    def card(self, server: str, page: int, row: Record) -> list[str]:
        from az_nodes_menu import amount
        p = self.p
        lines = [self.name(server) + " · " + (row["label"] or row["key"][:8]),
                 "Трафик · " + amount(row["total"]) + ("" if row["complete"] else " (неполные данные)")]
        if admin.permitted(p.root, p.data, p.scope, server):
            info = self.rpc(server, "detail", key=row["key"], client=row["client"])
            lines += [*info["lines"], "Квота · " + (amount(info["limit"]) if info["limit"] else "без лимита"),
                      "Страница подключения · " + ("выдана" if info["shared"] else "не выдана")]
            if info["missing"]:
                lines.append(f"Нет профилей на сервере · {info['missing']}")
        if row["movable"]:
            for dest in nodes.links(p.data, server):
                if dest in p.scope.visible and not nodes.quarantined(p.root, dest):
                    p.button("Проверить · " + self.name(dest), "plan", server, page, dest, row)
                    if p.items[dest]["primary"] == server and (p.root / nodes.ENABLED).is_file():
                        p.button("Резервирование · " + self.name(dest), "protection", server, dest, row)
            if nodes.links(p.data, server):
                lines.append("Для проверки совместимости второй сервер получит данные карточки в памяти. Доступ останется здесь.")
        p.button("Назад", "clients", server, page)
        return lines

    def new(self, server: str = "", error: str = "") -> list[str]:
        p = self.p
        nodes.require(p.scope.owner and (not server or server in self.primary()))
        p.prompt("entered", server)
        if server:
            p.button("Отмена", "node", server, 0)
        else:
            p.button("Отмена", "home")
        return [error or ("Создать клиента" + (" · " + self.name(server) if server else "")),
                "Введите имя клиента. До 32 латинских букв, цифр, знаков «_» и «-»."]

    def entered(self, server: str, name: str) -> list[str]:
        if not re.fullmatch(admin.CLIENT, name) or re.fullmatch("azd[0-9a-f]{12}", name):
            return self.new(server, "Проверьте имя. Первый символ не может быть дефисом.")
        return self.choose(name, server)

    def choose(self, name: str, preset: str = "") -> list[str]:
        options = self.primary()
        nodes.require(options)
        if preset or len(options) == 1:
            return self.standby(name, preset or options[0], preset)
        for server in options:
            self.p.button(self.name(server), "standby", name, server, "")
        self.p.button("Назад", "new")
        return [name + " · основной сервер", "Здесь будут храниться профили и учитываться расход."]

    def alternatives(self, server: str) -> list[str]:
        return [s for s in nodes.links(self.p.data, server) if self.usable(s) and self.p.items[s]["primary"] == server]

    def standby(self, name: str, server: str, preset: str, manual: bool = False) -> list[str]:
        p = self.p
        nodes.require(server in self.primary())
        options = self.alternatives(server)
        default = groups.default(p.data, server)
        if default in options and not manual:
            return self.catalog(name, server, default, preset, 0)
        if not options and not default:
            return self.catalog(name, server, "", preset, 0)
        p.button("Без резерва", "catalog", name, server, "", preset, 0)
        for dest in options:
            p.button(self.name(dest), "catalog", name, server, dest, preset, 0)
        self.before_standby(name, preset)
        note = ("Назначенный резерв недоступен. Подтвердите создание без него или вернитесь позже."
                if default and default not in options else "Подготовить резерв?")
        return [name + " · " + self.name(server), note,
                "Второй доступ не появится. Для переключения потребуется отдельное подтверждение."]

    def before_standby(self, name: str, preset: str) -> None:
        if preset or len(self.primary()) == 1:
            self.p.button("Назад", "new", preset)
        else:
            self.p.button("Назад", "choose", name)

    def catalog(self, name: str, server: str, dest: str, preset: str, page: int) -> list[str]:
        p = self.p
        nodes.require(server in self.primary() and (not dest or dest in self.alternatives(server)))
        items = self.rpc(server, "templates")["items"]
        if dest:
            from az_template_issue import services
            # Only compare the required protocols. Names and local templates
            # may differ, and a matching template is not proof of compatibility.
            options = self.rpc(dest, "connections")["options"]
            items = {k: v for k, v in items.items() if not services(options, v)[1]}
        lines = [name + " · " + self.name(server), "Шаблон подключений"]
        if dest:
            lines.append("Резерв · " + self.name(dest))
        if groups.default(p.data, server):
            p.button("Изменить резерв", "standby", name, server, preset, True)
        if not items:
            lines.append("Нет шаблонов для доступных протоколов. Проверьте раздел «Компоненты».")
        if not dest and nodes.links(p.data, server) and not self.alternatives(server):
            lines.append("Назначенный резерв сейчас недоступен. Создание возможно только без него.")
        for key, spec in list(items.items())[page * PAGE:(page + 1) * PAGE]:
            p.button(spec["title"], "review", name, server, dest, preset, page, key, spec)
        if page:
            p.button("Предыдущая страница", "catalog", name, server, dest, preset, page - 1)
        if len(items) > (page + 1) * PAGE:
            p.button("Следующая страница", "catalog", name, server, dest, preset, page + 1)
        if self.alternatives(server) and not groups.default(p.data, server):
            p.button("Назад", "standby", name, server, preset, True)
        else:
            self.before_standby(name, preset)
        return lines

    def review(self, name: str, server: str, dest: str, preset: str, page: int, key: str, spec: Record) -> list[str]:
        p = self.p
        params = dict(name=name, source=key, revision=templates.draft(key, spec)["revision"])
        try:
            result = self.rpc(server, "issue", **params, confirm="")
        except (nodes.move.pipe.Refused, templates.Error):
            p.button("Изменить имя", "new", preset)
            p.button("Назад", "catalog", name, server, dest, preset, page)
            return ["Проверьте имя, шаблон и состояние профилей на " + self.name(server) + ". Ничего не создано."]
        lines = [name, "Основной сервер · " + self.name(server),
                 "Резерв · " + (self.name(dest) if dest else "без резерва"), templates.describe(spec)]
        protect = False
        if dest:
            status = groups.probe(p.root, p.data, server, dest)
            protect = status["ready"]
            if protect:
                lines.extend(["На резерве сохранится зашифрованная копия ключей, прав, привязок, квоты и расхода.",
                              "Сверка каждые две минуты. Переключение подтверждается отдельно."])
                if dial := p.items[dest]["dial"]:
                    nodes.require(status["address"] == dial)
                    lines.append("Второй адрес в выдаче OpenVPN и VLESS · " + dial)
            else:
                lines.extend([status["reason"], "Доступна только проверка совместимости без сохранения копии."])
                if p.items[dest]["inherit"]:
                    p.button("Изменить резерв", "standby", name, server, preset, True)
                    p.button("Назад", "catalog", name, server, dest, preset, page)
                    return lines
            lines.append("При несовместимости останется только основной доступ.")
        p.button("Создать", "create", server, dest, dict(params, confirm=result["confirm"]), time.monotonic() + 120, protect)
        p.button("Назад", "catalog", name, server, dest, preset, page)
        p.button("Отмена", "home")
        return lines

    def create(self, server: str, dest: str, params: Record, expires: float, protect: bool) -> list[str]:
        p = self.p
        with nodes.exclusive(p.root):
            p.check()
            nodes.require(time.monotonic() < expires and server in self.primary()
                          and (not dest or dest in self.alternatives(server)))
            if dest:
                reserve.permission(p.root, p.data, p.scope, server, dest)
                state = nodes.read_node(p.root, p.data, dest)
                nodes.require(state["phase"] in nodes.move.protocol.IDLE and not state["issues"])
                if protect:
                    check = groups.probe(p.root, p.data, server, dest)
                    nodes.require(check["ready"] and p.items[dest]["dial"] in ("", check["address"]))
            nodes.require(time.monotonic() < expires)
            result = self.rpc(server, "issue", **params)
        lines = [params["name"] + " · создан на " + self.name(server)]
        import az_nodes_monitor
        az_nodes_monitor.invalidate(p.root)
        if dest and protect:
            try:
                published = groups.protect(p.root, p.data, p.scope, server, dest, result["client"], result["key"],
                                           dial=p.items[dest]["dial"])
                lines.append("Копия сохранена и проверена · " + self.name(dest) + ". Доступ активен только на основном сервере.")
                if published:
                    lines.append("Второй адрес добавлен в выдачу.")
            except Exception as exc:
                if reserve.needs_openvpn(exc):
                    lines.append(self.openvpn_step(server, dest, result))
                else:
                    lines.append("Защита не подтверждена. Проверьте копию в «Резервировании». Повторять создание не нужно.")
        elif dest:
            try:
                decision = reserve.preview(p.root, p.data, p.scope, server, dest,
                                           key=result["key"], client=result["client"])
                nodes.require(decision.plan["source"] == server and decision.plan["destination"] == dest)
                if "reserve" in decision.actions:
                    lines.append(self.openvpn_step(server, dest, result))
                else:
                    nodes.require("stage" in decision.actions)
                    nodes.require(reserve.commit(p.root, p.data, p.scope, decision, "stage") == "staged")
                    lines.append("Резерв проверен · " + self.name(dest) + ". Сохранена только отметка проверки, копии нет.")
            except Exception:
                # The primary transaction committed. Never create it again or
                # withdraw it because a second, read-only check was inconclusive.
                lines.append("Готовность резерва не подтверждена. Проверьте его из карточки. Повторять создание не нужно.")
        try:
            p.observed[server] = nodes.read_node(p.root, p.data, server)
            rows = sorted(p.observed[server]["cards"], key=lambda r: (r["label"].casefold(), r["key"]))
            for index, row in enumerate(rows):
                if row["client"] == result["client"] and row["key"] == result["key"]:
                    p.button("Открыть клиента", "card", server, index // PAGE, row)
                    break
        except (OSError, ValueError, KeyError):
            lines.append("Список клиентов пока не обновлён.")
        p.button("К сводке", "home")
        return lines
