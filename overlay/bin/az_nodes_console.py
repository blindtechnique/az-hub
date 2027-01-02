"""Console enrolment is the only way to add SSH destinations or grant a backup route."""
from __future__ import annotations

import os
from contextlib import nullcontext
from pathlib import Path
import re
import signal
import threading
from typing import Any

import az_audit
import az_bot_reader
import az_console as ui
import az_move_console as console
import az_nodes as nodes
import az_nodes_join as join
import az_nodes_menu as menu
import az_nodes_monitor as monitor
import az_nodes_portal as portal

Record = dict[str, Any]


def serve(root: Path) -> None:
    import az_nodes_gateway
    data = nodes.load(root)
    persistent = (root / nodes.ENABLED).exists()
    # Removing the last peer must not break the next bot upgrade or boot.
    if len(data["nodes"]) < 2 and not persistent:
        raise ValueError("Сначала добавьте VPS через az-hub --nodes")
    console.owner(root)
    nodes.require(not os.path.lexists(root / portal.RECEIVER))
    if persistent:
        nodes.require(nodes.read_private(root / nodes.ENABLED) == {"server": data["local"]})
        nodes.require(nodes.agent.transaction_dir(root) == root / nodes.CONTROL)
    broker = menu.Broker()
    stop = threading.Event()
    previous = signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        with (console.local_listener(root, menu.IPC) as (listener, uid), az_nodes_gateway.bridge(root),
              monitor.polling(root) if persistent else nullcontext()):
            print("Управление активно · Telegram → Обслуживание → Серверы.", flush=True)
            listener.settimeout(1)
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                with conn:
                    az_bot_reader.serve_request(conn, uid, root, broker.request, 640)
    finally:
        signal.signal(signal.SIGTERM, previous)


def browse(root: Path, *, invite: bool = False) -> None:
    panel = menu.Panel(root, 0)
    if invite:
        panel.button("Добавить сервер", "invite")
        view = panel.render(next(iter(panel.buttons)))
    else:
        view = panel.render()
    while True:
        buttons = view["buttons"]
        if "input" in view:
            print("\n" + "\n".join(view["lines"]))
            value = input("  Enter для отмены › ").strip()
            view = panel.render(view["input"], value) if value else panel.render(buttons[-1][1])
            continue
        if any(line.startswith("az-hub --join ") for line in view["lines"]):
            print("\n".join(view["lines"]))
            return
        confirmation = any(b[0].startswith(("Подтвердить", "Включить защиту", "Синхронизировать"))
                           or b[0] == "Создать" for b in buttons)
        pos = ui.choose("Серверы и резервирование", [b[0] for b in buttons], "\n".join(view["lines"]),
                        exit_text="К управлению серверами", default=0 if confirmation else 1)
        if not pos:
            return
        view = panel.render(buttons[pos - 1][1])


def choose_server(data: Record, title: str, keys: list[str]) -> str:
    if not keys:
        print("Нет подходящего VPS. Сначала добавьте сервер с правом управления.")
        return ""
    pos = ui.choose(title, [data["nodes"][key]["name"] for key in keys])
    return keys[pos - 1] if pos else ""


def persist(root: Path, data: Record, title: str, lines: list[str]) -> None:
    nodes.validate(data, data["local"])
    if ui.approve(title, lines):
        with az_audit.console(root, "nodes-config"):
            nodes.save(root, data)
        print("Настройки сохранены. Открытые планы потребуется обновить.")


def add(root: Path, data: Record) -> None:
    name = input("  Название VPS · Enter для отмены › ").strip()
    if not name:
        return
    if not re.fullmatch(nodes.NAME, name):
        raise ValueError("Укажите короткое название из букв, цифр, пробелов, точек, дефисов и подчёркиваний.")
    pos = ui.choose("Доступ к VPS", ["Только наблюдение", "Управление и резервирование"],
                    "Используйте выделенный ключ с ограниченной командой из инструкции.")
    if not pos:
        return
    print("Команда для выделенного ключа на втором VPS · " + (nodes.OBSERVE if pos == 1 else nodes.move.COMMAND))
    peer = console.prompt(root, catalog=True)
    if not peer:
        return
    nodes.require(peer.server not in data["nodes"])
    data["nodes"][peer.server] = nodes.entry(name, peer, observe=pos == 1)
    nodes.validate(data, data["local"])
    report = nodes.read_node(root, data, peer.server)
    persist(root, data, "Добавить VPS", [
        name, "ID · " + peer.server, f"Карточек · {len(report['cards'])}",
        "Только наблюдение" if pos == 1 else "Управление. Резерв нужно назначить отдельно.",
        "Из Telegram доступ получит только владелец, когда включено управление серверами."])


def settings(root: Path, data: Record) -> None:
    items = data["nodes"]
    server = choose_server(data, "Настройки сервера", list(nodes.servers(root, data)))
    if not server:
        return
    item = items[server]
    actions = ["Изменить название", "Просмотр для администраторов"]
    if not item["observe"]:
        actions.append("Отменить назначение резерва" if item["primary"] else "Назначить резервом для другого VPS")
    if server != data["local"]:
        if not item["observe"]:
            actions.append("Исключить из /my" if item["portal"] else "Подключить к общему /my")
        actions.append("Убрать из списка")
    source = item["primary"]
    role = ("Резерв для " + items[source]["name"] if source else
            "Только наблюдение" if item["observe"] else "Управление")
    pos = ui.choose(item["name"], actions, role + (" · общий /my" if item["portal"] else "") + "\nID · " + server)
    if not pos:
        return
    title, lines = actions[pos - 1], [item["name"]]
    if pos == 1:
        name = input("  Новое название › ").strip()
        if not name:
            return
        item["name"] = name
        lines.append("Новое название · " + name)
    elif pos == 2:
        print("Сейчас · " + (", ".join(map(str, item["viewers"])) or "только владелец"))
        raw = input("  Telegram ID администраторов через запятую · 0 для снятия · Enter для отмены › ").strip()
        if not raw:
            return
        if not re.fullmatch(r"[0-9]{1,16}(?:,\s*[0-9]{1,16}){0,31}", raw):
            raise ValueError("Проверьте Telegram ID")
        viewers = [] if raw == "0" else sorted({int(x) for x in raw.split(",")})
        for actor in viewers:
            az_bot_reader.grant(root, actor)
        item["viewers"] = viewers
        lines.extend(["Только состояние и суммарный трафик этого VPS.",
                      "Дополнительный просмотр · " + (", ".join(map(str, viewers)) or "отключён")])
    elif pos == 3 and not item["observe"]:
        from az_nodes_groups import configure
        if source:
            if ui.approve(title, ["Прежний основной VPS · " + items[source]["name"],
                                  "Карточки и конфиги сохранятся. Пару с действующими копиями снять нельзя."]):
                configure(root, data, nodes.scope(root, data, 0), source, server, False, "", unlink=True)
                print("Назначение снято.")
            return
        candidates = [s for s, other in items.items() if s != server and s in nodes.servers(root, data)
                      and not other["observe"] and not other["primary"] and not nodes.quarantined(root, s)]
        source = choose_server(data, "Выберите основной VPS", candidates)
        if not source:
            return
        lines.extend(["Основной VPS · " + items[source]["name"],
                      "Владелец сможет проверять и переключать карточки между этими узлами.",
                      "При проверке оба сервера получают доступ к данным выбранной карточки, включая ключи.",
                      "Карточки останутся на текущих серверах. DNS не меняется.",
                      "Резерв для новых клиентов можно включить в разделе «Резервирование»."])
        if ui.approve(title, lines):
            configure(root, data, nodes.scope(root, data, 0), source, server, False, "")
            print("Резерв назначен.")
        return
    elif pos == 4 and not item["observe"]:
        item["portal"] = not item["portal"]
        if item["portal"]:
            import az_bot_clients as clients
            owner, bot = clients.configured_bot(root)
            portal.enabled(root, owner, bot)
            portal.rpc(root, data, server, owner, dict(action="probe", value=[bot]))
            lines.extend(["Узел получит Telegram ID при обращении к /my.",
                          "Клиенты увидят только свои действующие привязки и разрешённые способы подключения."])
        else:
            lines.append("Удалённые карточки исчезнут из /my. Ссылки и привязки сохранятся.")
    else:
        import az_nodes_groups as groups
        scope = nodes.scope(root, data, 0)
        lines = groups.removal(root, data, scope, server)
        if ui.approve(title, lines):
            clean = groups.remove(root, data, scope, server, lines)
            print("Сервер удалён из управления." if clean else
                  "Сервер убран. На VPN проверьте az-hub --nodes → Отключить управление и запись SSH этой пары.")
        return
    persist(root, data, title, lines)


def receiver_settings(root: Path) -> None:
    path = root / portal.RECEIVER
    if os.path.lexists(path):
        state = portal.receiver(root)
        if ui.approve("Отключить приём запросов /my", [
            "Управляющий VPS · " + state["controller"], "Карточки, привязки и ссылки сохранятся."]):
            with nodes.exclusive(root):
                nodes.require(state == portal.receiver(root))
                path.unlink()
                nodes.agent.sync_dir(path.parent)
        return
    print("Только на обслуживающем VPS. Введите ID из меню управляющего VPS. Токен не нужен.")
    controller = input("  ID управляющего VPS · Enter для отмены › ").strip()
    if not controller:
        return
    owner = int(input("  Telegram ID владельца › ").strip())
    bot = int(input("  Числовой ID бота › ").strip())
    if ui.approve("Принимать запросы общего /my", [
        "Управляющий VPS · " + controller, f"Владелец · {owner}   Бот · {bot}",
        "Разрешите выделенный ключ только доверенному управляющему VPS.",
        "Бот на этом VPS должен быть остановлен. Новые права клиентам не выдаются."]):
        portal.register(root, controller, owner, bot)
        print("Приём включён. Подключите этот VPS к /my в настройках управляющего сервера.")


def main(root: Path, command: str) -> None:
    if root == Path("/") and os.geteuid():
        raise PermissionError
    if command == "bot":
        serve(root)
        return
    if command == "status":
        data = nodes.load(root)
        scope = nodes.scope(root, data, 0)
        print("\n".join([*menu.summary(data, scope, menu.scan(root, data, scope)),
                         *monitor.notes(root, data, scope, details=True)]))
        return
    if (root / nodes.ENABLED).is_file() and (root / nodes.CATALOG).is_file():
        monitor.migrate_catalog(root)
    while True:
        data = nodes.load(root)
        count = len(nodes.servers(root, data))
        persistent = (root / nodes.ENABLED).exists()
        description = ("Управляющий сервер · без VPN" if nodes.controller(root) else "VPN на этом сервере")
        description += f"\nСерверов VPN · {count}"
        receiving = (root / portal.RECEIVER).exists()
        joined = os.path.lexists(root / join.AGENT)
        if joined:
            state = nodes.read_private(root / join.AGENT)
            description += ("\nПодключён к управляющему серверу" if state["active"]
                            else "\nОжидает подтверждения" if join.fresh(state["expires"]) else "\nПриглашение истекло")
        configured = False
        if receiving:
            description += "\nПриём запросов общего /my включён"
        elif (root / az_bot_reader.CODE / "az_bot_clients.py").exists():
            import az_bot_clients
            try:
                owner, bot = az_bot_clients.configured_bot(root)
                description += f"\nВладелец · {owner}   Бот · {bot}"
                configured = True
            except (ImportError, OSError, ValueError):
                description += "\nУправляющий бот не настроен"
        actions = {1: "Серверы и клиенты"} if count and not joined else {}
        if not receiving and not joined:
            actions[2] = "Добавить сервер"
        if count and not joined:
            actions[3] = "Настройки серверов"
        if joined:
            actions[9] = "Отключить управление"
        elif persistent:
            actions[5] = "Отключить постоянное управление"
        else:
            if configured:
                if len(data["nodes"]) > 1:
                    actions[4] = "Управление через Telegram до выхода из консоли"
                actions[5] = "Включить постоянное управление"
            if not nodes.controller(root):
                actions[6] = "Отключить приём запросов /my" if receiving else "Приём запросов /my на этом VPS"
        if not nodes.controller(root):
            actions[7] = "Аварийный резерв на этом VPS"
            actions[8] = "Плавающий IP и кэш AntiZapret для AWG"
            description += "\nID этого VPS · " + data["local"]
        pos = ui.choose("Серверы и резервирование", list(actions.values()), description)
        if not pos:
            return
        pos = list(actions)[pos - 1]
        try:
            if pos == 1:
                browse(root)
            elif pos == 2:
                mode = ui.choose("Добавить сервер", ["По приглашению", "Вручную · SSH или только наблюдение"],
                                 "Для нового сервера достаточно приглашения. Ручная настройка сохранена для существующих пар.")
                if mode == 1:
                    browse(root, invite=True)
                elif mode == 2:
                    add(root, data)
            elif pos == 3:
                settings(root, data)
            elif pos == 9:
                join.detach(root, ui.approve)
            elif pos == 5:
                if ui.approve("Отключить службу управления" if persistent else "Включить службу управления", [
                        "Удалённые карточки будут недоступны в /my до включения службы." if persistent else
                        "Управление через Telegram и проверка связи каждые две минуты. Автозапуск вместе с ботом.",
                        "VPN и действующие ссылки сохранятся. Автоматического переключения при обрыве связи нет."]):
                    monitor.service(root, not persistent)
                    print("Служба остановлена." if persistent else "Служба запущена.")
            elif pos == 6:
                receiver_settings(root)
            elif pos == 7:
                import az_recovery_console
                az_recovery_console.run(root)
            elif pos == 8:
                import az_recovery_console
                az_recovery_console.network(root)
            elif ui.approve("Включить управление в Telegram", [
                "Владелец сможет проверять и переключать карточки только в назначенных парах.",
                "Временный доступ действует до Ctrl+C. Фоновый мониторинг доступен в постоянном режиме."]):
                try:
                    serve(root)
                except BlockingIOError:
                    print("Управление уже запущено. Остановите его в запустившей консоли или службе.")
                except KeyboardInterrupt:
                    print("Управление в Telegram остановлено. При обрыве операции сверьте серверы.")
        except (ValueError, OSError, KeyError):
            print("Действие недоступно. Проверьте назначение серверов, SSH, права и состояние переноса.")
        if pos != 1:
            input("\n  Enter · Серверы ")
