"""Relay wizard shared by the owner bot and interactive CLI."""
from __future__ import annotations

import re
import time
from typing import Any, TYPE_CHECKING

import az_nodes as nodes
import az_nodes_admin as admin
import az_nodes_join as join
import az_relay as relay
import az_relay_stream as stream

if TYPE_CHECKING:
    from az_nodes_menu import Panel

Record = dict[str, Any]
OPTIONS = {"openvpn": "OpenVPN", "wg": "WireGuard и AWG", "vless": "VLESS", "mt": "MTProxyL"}
ERRORS = {
    "foreign": "Файл или служба изменены вручную. Сверьте их на ретрансляторе. Перезаписи не будет.",
    "ssh": "Порт нужен для SSH. Снимите отметку с конфликтующего протокола.",
    "overlap": "Два входа используют один порт. Выберите один из них.",
    "loop": "Адрес VPN принадлежит самому ретранслятору. Сверьте назначение.",
    "stale": "Порты или настройки изменились. Проверьте новый план.",
    "published": "Этот вход уже выдаётся клиентам. Сначала уберите его из выдачи на VPN.",
    "restored": "Проверка после применения не прошла. Предыдущие правила восстановлены и проверены.",
    "active": "Сначала выключите входы AZ Hub на этом ретрансляторе.",
    "uncertain": "Откат не подтверждён. Проверьте az-hub --status и службу az-hub-relay на ретрансляторе.",
}


def error(exc: Exception) -> str:
    if isinstance(exc, (stream.Refused, nodes.move.pipe.Refused)):
        code = str(exc)
        match = re.fullmatch(r"busy-(tcp|udp)-([1-9][0-9]{0,4})", code)
        if match:
            return f"На ретрансляторе занят {match[1].upper()} {match[2]}. Чужая служба сохранена. Измените выбор."
        if code in ERRORS:
            return ERRORS[code]
    return ("Нет подтверждения. Сверьте связь с VPN и ретранслятором, проверьте az-hub --status "
            "и версию службы. Перед повтором обновите состояние.")


def summary(ports: Record) -> str:
    values = []
    for key, name in (("udp", "OpenVPN UDP"), ("tcp", "OpenVPN TCP"), ("wg", "WG/AWG UDP"),
                      ("vless", "VLESS TCP"), ("mt", "MTProxyL TCP")):
        if key in ports:
            values.append(name + " " + ", ".join(map(str, ports[key])))
    if "mt_to" in ports:
        values[-1] += " → TCP " + str(ports["mt_to"])
    return " · ".join(values) or "нет открытых входов"


def selected(ports: Record) -> tuple[str, ...]:
    return tuple(k for k in OPTIONS if relay.select(ports, (k,)))


class Relays:
    p: Panel

    def relay_list(self) -> list[str]:
        p = self.p
        nodes.require(p.scope.owner)
        rows = relay.catalog(p.root)
        for key, item in rows.items():
            origin = p.items.get(item["source"], {}).get("name", "VPN недоступен")
            p.button(item["name"] + " → " + origin, "relay_view", key)
        if len(rows) < nodes.MAX_NODES and p.scope.visible:
            p.button("Добавить ретранслятор", "relay_add")
        p.button("Назад", "home")
        return ["Ретрансляторы nginx-stream", "Дополнительный вход на тот же VPN. "
                "Если сам VPN недоступен, понадобится резервный сервер.",
                "Уже настроенный вручную вход можно подключить в компонентах VPN."]

    def relay_add(self) -> list[str]:
        p = self.p
        nodes.require(p.scope.owner)
        for source in p.scope.visible:
            if relay.allowed(p.root, p.data, p.scope, source):
                p.button(p.items[source]["name"], "relay_name", source)
        available = bool(p.buttons)
        p.button("Назад", "relay_list")
        return ["К какому VPN направлять трафик?" if available else "Сначала подключите VPN с правом управления.",
                "На отдельном VPS с nginx и модулем stream выполните bash install.sh --role relay.",
                "На нём не нужны бот и VPN. Существующий nginx сохранится."]

    def relay_name(self, source: str, name: str = "") -> list[str]:
        p = self.p
        nodes.require(relay.allowed(p.root, p.data, p.scope, source))
        if not re.fullmatch(nodes.NAME, name):
            p.prompt("relay_name", source)
            p.button("Отмена", "relay_add")
            return ["Как назвать ретранслятор для «" + p.items[source]["name"] + "»?",
                    "До 31 символа, например «Вход 1». Адреса и ключи в чат не отправляйте."]
        try:
            if not p.scope.actor and not (p.root / nodes.CONTROL).exists():
                import az_nodes_monitor
                az_nodes_monitor.prepare(p.root)
            command = join.invite(p.root, name, p.scope, relay_for=source)
        except (ValueError, OSError):
            p.button("Назад", "relay_list")
            return ["Проверьте название и незавершённое приглашение. Новое приглашение доступно через 10 минут."]
        p.button("Обновить список", "relay_list")
        return [name + " → " + p.items[source]["name"] + " · приглашение на 10 минут",
                "1. Выполните на ретрансляторе по SSH от root.", command,
                "2. Ответную команду выполните на управляющем VPS по SSH. Сверьте адреса. "
                "Не отправляйте команду в чат.",
                "3. Откройте ретранслятор в списке и выберите, что передавать."]

    def relay_item(self, server: str) -> Record:
        p = self.p
        p.check()
        nodes.require(p.scope.owner)
        item = relay.catalog(p.root)[server]
        nodes.require(relay.allowed(p.root, p.data, p.scope, item["source"]))
        return item

    def relay_view(self, server: str) -> list[str]:
        p = self.p
        item = self.relay_item(server)
        view = relay.ask(p.root, p.data, server, item, op="status")
        source = item["source"]
        lines = [item["name"] + " → " + p.items[source]["name"], item["host"] + " → " + item["target"],
                 "nginx-stream · " + ("работает" if view["ready"] else "проверьте службу az-hub-relay"),
                 "Правила AZ Hub · " + summary(view["ports"])]
        p.button("Что передавать", "relay_edit", server, item, view)
        if view["previous"] is not None:
            p.button("Вернуть предыдущие правила", "relay_preview", server, item, view, view["previous"])
        if view["ports"]:
            p.button("Выключить все входы AZ Hub", "relay_preview", server, item, view, {})
        else:
            p.button("Отвязать ретранслятор", "relay_remove", server, item)
        if view["ready"] and any(k in view["ports"] for k in relay.VPN):
            p.button("Выдача клиентам", "relay_delivery", server, item, view)
        if "mt" in view["ports"]:
            lines.append("Для MTProxyL и Selfmask используется один вход. Домен и ссылки остаются прежними.")
        p.button("Обновить", "relay_view", server)
        p.button("Назад", "relay_list")
        return lines

    def relay_edit(self, server: str, item: Record, view: Record, origin: Record | None = None,
                   keys: tuple[str, ...] = ()) -> list[str]:
        p = self.p
        nodes.require(self.relay_item(server) == item)
        if origin is None:
            origin = admin.request(p.root, p.data, p.scope, item["source"], "relay-ports")
            keys = selected(view["ports"])
        active = origin["ports"]
        lines = ["Что передавать через «" + item["name"] + "»?", "На VPN работают · " + summary(active)]
        for key in selected(active):
            title = OPTIONS[key] + (" и Selfmask" if key == "mt" and origin["mt"] == "selfmask" else "")
            new = tuple(k for k in keys if k != key) if key in keys else (*keys, key)
            p.button(("☑ " if key in keys else "☐ ") + title, "relay_edit", server, item, view, origin, new)
        if origin["mt"] == "unverified":
            lines.append("Не удалось подтвердить MTProxyL. Проверьте его службу и подключение к AZ Hub на VPN.")
        if any(k not in active for k in view["ports"]):
            lines.append("Часть прежних входов недоступна на VPN. Проверьте снятые порты перед подтверждением.")
        if active or view["ports"]:
            p.button("Проверить настройки", "relay_check", server, item, view, origin, keys)
        p.button("Назад", "relay_view", server)
        return lines

    def relay_check(self, server: str, item: Record, view: Record, origin: Record, keys: tuple[str, ...]) -> list[str]:
        return self.relay_preview(server, item, view, relay.select(origin["ports"], keys), origin)

    def relay_preview(self, server: str, item: Record, view: Record, ports: Record,
                      before: Record | None = None) -> list[str]:
        p = self.p
        nodes.require(self.relay_item(server) == item)
        origin = admin.request(p.root, p.data, p.scope, item["source"], "relay-ports")
        if before is not None and before != origin:
            raise stream.Refused("stale")
        relay.check_ports(item, origin, ports)
        plan = dict(ports=ports, revision=view["revision"], expires=int(time.time()) + 120)
        result = relay.ask(p.root, p.data, server, item, op="preview", **plan, proof="")
        nodes.require(re.fullmatch("[a-f0-9]{64}", result["proof"]))
        lines = [item["name"] + " → " + p.items[item["source"]]["name"], item["host"] + " → " + item["target"],
                 "Сейчас · " + summary(view["ports"]), "После подтверждения · " + summary(ports),
                 "Синтаксис nginx и занятость портов проверены. Доступ извне зависит от файрвола.",
                 "Изменятся только правила AZ Hub. Выдача, ссылки и DNS не изменятся."]
        if "mt" in ports:
            lines.append(("Selfmask включён. Внутренний HTTPS остаётся на VPN. " if origin["mt"] == "selfmask"
                          else "Selfmask выключен. ") + "Сохраните домен FakeTLS. "
                         "Старые ссылки используют прежний адрес, пока он не ведёт на ретранслятор.")
        if ports:
            lines.append("VPN увидит IP ретранслятора. Проверьте лимиты по IP и исключения антисканера.")
        if stream.sockets(view["ports"]) - stream.sockets(ports):
            lines.append("На удалённых портах перестанут работать ранее настроенные подключения через этот вход.")
        if ports != view["ports"] or not view["ready"]:
            p.button("Подтвердить изменения", "relay_apply", server, item, dict(plan, origin=origin, proof=result["proof"]))
        else:
            lines.append("Эти правила уже действуют.")
        p.button("Назад", "relay_view", server)
        return lines

    def relay_apply(self, server: str, item: Record, plan: Record) -> list[str]:
        p = self.p
        nodes.require(self.relay_item(server) == item)
        result = relay.update(p.root, p.data, p.scope, server, item, plan)
        p.button("Открыть ретранслятор", "relay_view", server)
        if any(k in result["ports"] for k in relay.VPN):
            p.button("Выдача клиентам", "relay_delivery", server, item, result)
        return ["Правила применены. Новый процесс nginx и порты проверены.", summary(result["ports"]),
                "Ссылки, профили и настройки VPN сохранены."]

    def relay_delivery(self, server: str, item: Record, view: Record, mode: str = "",
                       confirm: str = "", deadline: float = 0) -> list[str]:
        p = self.p
        nodes.require(self.relay_item(server) == item and (not confirm or time.monotonic() < deadline))
        with nodes.exclusive(p.root):
            if relay.ask(p.root, p.data, server, item, op="status") != view or not view["ready"]:
                raise stream.Refused("stale")
            source = item["source"]
            origin = admin.request(p.root, p.data, p.scope, source, "relay-ports")
            old = origin["published"]
            ports = {k: view["ports"].get(k, []) for k in relay.VPN}
            if old and (not old.get("managed") or old["host"] != item["host"] or old["target"] != item["target"]):
                p.button("Назад", "relay_view", server)
                return ["В VPN уже настроен другой или ручной вход. Его настройки сохранены.",
                        "Проверьте раздел «Ретранслятор и антисканер» в компонентах VPN."]
            if not mode:
                if not old or old["ports"] != ports:
                    p.button("Добавить в выдачу" if not old else "Обновить выдачу",
                             "relay_delivery", server, item, view, "relay")
                if old:
                    if old["ports"]["wg"]:
                        p.button("WG/AWG напрямую" if old["wireguard"] else "WG/AWG через ретранслятор",
                                 "relay_delivery", server, item, view, "direct" if old["wireguard"] else "via")
                    p.button("Убрать из выдачи", "relay_delivery", server, item, view, "remove")
                p.button("Назад", "relay_view", server)
                return [item["name"] + " · выдача клиентам",
                        "Сейчас · " + ("вход добавлен" if old else "вход не добавлен"),
                        "Доступно · " + summary({k:v for k,v in ports.items() if v}),
                        "После подтверждения изменятся новые загрузки и обновления подписок. "
                        "MTProxyL и его домен настраиваются отдельно на VPN."]
            params: Record = dict(mode=mode, value="", confirm=confirm)
            if mode == "relay":
                params.update(value=item["host"] + " " + item["target"], selection=ports)
            else:
                nodes.require(old and mode in ("remove", "via", "direct"))
            result = admin.request(p.root, p.data, p.scope, source, "ingress", **params)
        if result.get("confirm") and not confirm:
            p.button("Подтвердить выдачу", "relay_delivery", server, item, view, mode,
                     result["confirm"], time.monotonic()+120)
        p.button("Назад", "relay_view", server)
        return result["lines"]

    def relay_remove(self, server: str, item: Record, confirmed: bool = False) -> list[str]:
        p = self.p
        nodes.require(self.relay_item(server) == item)
        if not confirmed:
            p.button("Подтвердить отвязку", "relay_remove", server, item, True)
            p.button("Назад", "relay_view", server)
            return ["Отвязать «" + item["name"] + "»?", "Удалятся выделенный ключ и история правил этой пары. "
                    "Сам VPS, установленная программа и сторонние правила сохранятся."]
        relay.detach(p.root, p.data, p.scope, server, item)
        p.button("К ретрансляторам", "relay_list")
        return ["Управление отключено. Выделенный ключ отозван."]
