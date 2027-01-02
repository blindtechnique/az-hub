"""One dedicated SSH identity per server. The host pin returns via the owner's console."""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
from typing import Any

import az_audit
import az_identity
import az_nodes as nodes
import az_nodes_portal as portal
from az_nodes_keys import TAG, TTL, authorize, fresh, pack, public, remove_entry, unpack

Record = dict[str, Any]
require = nodes.require
AGENT = nodes.CATALOG.parent / "managed-by.json"
PENDING = nodes.CONTROL / "invitation.json"


def folder(root: Path, tag: str) -> Path:
    require(type(tag) is str and re.fullmatch(TAG, tag))
    return root / nodes.CONTROL / "peers" / tag


def identity(root: Path) -> tuple[int, int]:
    import az_bot_clients as clients
    try:
        owner, bot = clients.configured_bot(root)
        portal.enabled(root, owner, bot)
        return owner, bot
    except (ValueError, OSError):
        # A disabled client menu stays disabled. No implicit grants to an existing bot.
        return 0, 0


def invite(root: Path, name: str, scope: nodes.Scope, *, primary: str = "", relay_for: str = "") -> str:
    import az_relay
    require(scope.owner and re.fullmatch(nodes.NAME, name) and name == name.strip())
    with nodes.exclusive(root):
        data = nodes.load(root)
        relays = az_relay.catalog(root)
        if relay_for:
            require(not primary and az_relay.allowed(root, data, scope, relay_for) and len(relays) < nodes.MAX_NODES)
        if primary:
            require(primary in scope.visible and not data["nodes"][primary]["observe"]
                    and not data["nodes"][primary]["primary"] and not nodes.quarantined(root, primary))
        require(scope == nodes.scope(root, data, scope.actor) and (relay_for or len(data["nodes"]) < nodes.MAX_NODES)
                and not os.path.lexists(root / portal.RECEIVER) and not os.path.lexists(root / AGENT)
                and all(row["name"].casefold() != name.casefold() for row in relays.values())
                and all(row["name"].casefold() != name.casefold() for row in data["nodes"].values()))
        # On an ordinary VPS prepare() must have migrated old journals before the
        # directory appears. A button can never turn on the systemd service.
        require(nodes.agent.transaction_dir(root) == root / nodes.CONTROL)
        pending = root / PENDING
        if pending.exists():
            old = nodes.read_private(pending)
            if fresh(old["expires"]) and old["scope"] == scope.epoch:
                require(old["name"] == name and old["primary"] == primary and old.get("relay_for", "") == relay_for)
                return old["command"]
            expired = folder(root, old["tag"])
            if not any(row["key"] == old["tag"] for row in (*data["nodes"].values(), *relays.values())):
                for key in ("identity", "identity.pub", "known_hosts"):
                    (expired / key).unlink(missing_ok=True)
                if expired.exists():
                    expired.rmdir()
            pending.unlink()
        tag = "joined-" + secrets.token_hex(16)
        dest = folder(root, tag)
        dest.parent.mkdir(mode=0o700, exist_ok=True)
        require(dest.parent.resolve() == dest.parent and not dest.parent.stat().st_mode & 0o077)
        dest.mkdir(mode=0o700)
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", tag,
                        "-f", str(dest / "identity")], check=True, timeout=10, capture_output=True)
        key = (dest / "identity.pub").read_text().split()[1]
        public(key)
        expires = int(time.time()) + TTL
        owner, bot = identity(root)
        payload = ["relay", relay_for] if relay_for else [bool(bot)]
        command = "az-hub --join " + pack([data["local"], tag, expires, key, *payload])
        nodes.write_private(pending, dict(tag=tag, expires=expires, command=command, name=name, primary=primary,
                                          scope=scope.epoch, actor=scope.actor, owner=owner, bot=bot, relay_for=relay_for))
        return command


def ticket(text: str) -> Record:
    controller, tag, expires, key, shared = unpack(text, 5)
    require(az_identity.checked(controller, (4,)) and type(tag) is str and re.fullmatch(TAG, tag) and type(shared) is bool)
    if not fresh(expires):
        raise ValueError("Приглашение истекло или часы VPS расходятся. Создайте новое приглашение.")
    return dict(controller=controller, tag=tag, expires=expires, key=public(key), shared=shared)




def detach(root: Path, approve: Any) -> None:
    record = nodes.read_private(root / AGENT)
    require(record["server"] == az_identity.server_id(root) and re.fullmatch(TAG, record["tag"]))
    if not approve("Отключить управление", [
            "Управляющий сервер · " + az_identity.checked(record["controller"], (4,)),
            "Общий бот потеряет доступ к этому VPS. Удалится только его выделенная запись SSH.",
            "Клиенты, ссылки, лимиты и местный VPN сохранятся. Завершите переносы перед отключением."]):
        return
    if not unlink_management(root, record):
        print("Проверьте изменённую запись в authorized_keys · az-hub-" + record["tag"])
    print("Управление отключено. На управляющем сервере уберите этот VPS из списка.")


def unlink_management(root: Path, record: Record, actor: int = 0) -> bool:
    history = az_audit.action(root, actor, "nodes-config") if actor else az_audit.console(root, "nodes-config")
    with nodes.exclusive(root), nodes.agent.locked(root), history:
        require(record == nodes.read_private(root / AGENT)
                and nodes.agent.journal(root)["phase"] in nodes.move.protocol.IDLE)
        receiver = root / portal.RECEIVER
        if record["shared"] and os.path.lexists(receiver) and portal.receiver(root)["controller"] == record["controller"]:
            receiver.unlink()
        (root / AGENT).unlink()
        nodes.agent.sync_dir((root / AGENT).parent)
        # Revocation must also work if the owner edited SSH settings since enrolment.
        try:
            remove_entry(root, record)
        except (ValueError, KeyError, OSError):
            return False
    return True


def join(root: Path, record: Record, address: str, host: str, port: int) -> str:
    portal.offline(root)
    require(not nodes.controller(root) and not os.path.lexists(root / portal.RECEIVER)
            and not os.path.lexists(nodes.catalog(root)) and fresh(record["expires"]))
    server = az_identity.server_id(root)
    require(server != record["controller"] and type(port) is int and 1 <= port <= 65535)
    host = str(ipaddress.IPv4Address(host))
    fields = (root / "etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
    require(fields[0] == "ssh-ed25519" and public(fields[1]))
    with nodes.exclusive(root):
        path = root / AGENT
        if os.path.lexists(path):
            previous = nodes.read_private(path)
            require(not previous["active"] and not fresh(previous["expires"]) and previous["tag"] != record["tag"])
            remove_entry(root, previous)
        pending = dict(record, server=server, address=address, active=False)
        authorize(root, record, address)
        try:
            nodes.write_private(path, pending)
        except Exception:
            remove_entry(root, pending)
            raise
    return "az-hub --accept " + pack([record["tag"], server, host, port, fields[1]])


def agent(root: Path, tag: str) -> Record:
    record = nodes.read_private(root / AGENT)
    require(record["tag"] == tag and record["server"] == az_identity.server_id(root)
            and (record["active"] is True or fresh(record["expires"])))
    return record


def activate(root: Path, tag: str, query: Record) -> Record:
    record = agent(root, tag)
    expected = dict(server=record["server"], controller=record["controller"], tag=tag)
    require(query.keys() == {*expected, "owner", "bot"} and all(query[k] == v for k, v in expected.items()))
    owner, bot = query["owner"], query["bot"]
    if record["shared"]:
        require(portal.number(owner) and portal.number(bot))
        if not os.path.lexists(root / portal.RECEIVER):
            require(not record["active"])
            portal.register(root, record["controller"], owner, bot)
        proof = portal.hello(root)
        require(proof["controller"] == record["controller"]
                and proof["identity"] == nodes.move.protocol.digest([owner, bot]))
    else:
        require((owner, bot) == (0, 0))
    with nodes.exclusive(root):
        require(agent(root, tag) == record)
        if not record["active"]:
            nodes.write_private(root / AGENT, dict(record, active=True))
    return expected


def accept(root: Path, text: str, approve: Any) -> bool:
    import az_relay
    invitation = nodes.read_private(root / PENDING)
    if invitation.get("relay_for"):
        return az_relay.accept(root, text, invitation, approve)
    tag, server, host, port, key = unpack(text, 5)
    require(type(host) is str)
    server = az_identity.checked(server, (4,))
    host = str(ipaddress.IPv4Address(host))
    require(type(port) is int and 1 <= port <= 65535)
    directory = folder(root, tag)
    data = nodes.load(root)
    require(server not in az_relay.catalog(root))
    require(invitation["tag"] == tag and fresh(invitation["expires"]) and server not in data["nodes"]
            and not nodes.quarantined(root, server) and nodes.scope(root, data, invitation["actor"]).epoch == invitation["scope"]
            and identity(root) == (invitation["owner"], invitation["bot"]))
    item = nodes.entry(invitation["name"])
    primary = invitation["primary"]
    require(not primary or not nodes.quarantined(root, primary))
    item.update(key=tag, host=host, port=port, portal=bool(invitation["bot"]), primary=primary)
    require(not any((n["host"], n["port"]) == (host, port) for n in data["nodes"].values()))
    data["nodes"][server] = item
    nodes.validate(data, data["local"])
    pin = (host if port == 22 else f"[{host}]:{port}") + " " + public(key) + "\n"
    if not approve("Подключить " + item["name"], [f"SSH · {host} · порт {port}", "ID сервера · " + server,
            "Резерв для " + data["nodes"][primary]["name"] if primary else "Самостоятельный сервер",
            "Клиенты, диагностика служб, создание архивов, настройка WARP и резервирование.",
            "Резерв не включается автоматически.",
            "Общий /my по действующим привязкам" if item["portal"] else "Без общего /my"]):
        return False
    with nodes.exclusive(root), az_audit.console(root, "nodes-config"):
        current = nodes.load(root)
        require(fresh(invitation["expires"]) and nodes.read_private(root / PENDING) == invitation
                and (not primary or not nodes.quarantined(root, primary))
                and nodes.scope(root, current, invitation["actor"]).epoch == invitation["scope"]
                and identity(root) == (invitation["owner"], invitation["bot"]))
        known = directory / "known_hosts"
        if known.exists():
            require(known.read_text() == pin)
        else:
            with known.open("x") as stream:
                stream.write(pin)
        expected = dict(server=server, controller=data["local"], tag=tag)
        with nodes.move.pipe.connection(nodes.peer(root, server, item).command(), nodes.Reader) as call:
            require(call("enrol", **expected, owner=invitation["owner"], bot=invitation["bot"]) == expected)
        nodes.read_node(root, data, server)
        data["epoch"] = az_identity.new_id()
        nodes.write_private(nodes.catalog(root), data)
        (root / PENDING).unlink()
    return True


def terminal(root: Path, invitation: str | None, response: str | None) -> None:
    import az_console as ui
    if invitation is None:
        try:
            approved = accept(root, response or "", ui.approve)
        except (nodes.move.pipe.Refused, nodes.move.pipe.Uncertain) as exc:
            raise ValueError("Не удалось подтвердить связь. Проверьте адреса, порт и SSH на VPN. "
                             "Повторите ответную команду до истечения приглашения. "
                             "Для отмены на VPN откройте az-hub --nodes → Отключить управление.") from exc
        if not approved:
            print("Добавление отменено.")
            return
        print("Сервер добавлен. Откройте «Серверы» заново. Для настройки входов выберите «Ретрансляторы».")
        if not (root / nodes.ENABLED).exists():
            import az_nodes_monitor
            import az_paths
            if (az_paths.data(root / "opt/antizapret-awg") / "bot.env").is_file() and ui.approve(
                    "Включить управление через Telegram",
                    ["Проверка связи с серверами каждые две минуты. Автоматического переключения нет."]):
                az_nodes_monitor.service(root, True)
        return
    record = ticket(invitation)
    print("Подключение VPN к управляющему серверу · " + record["controller"])
    address = input("IPv4 управляющего сервера, с которого приходит SSH › ").strip()
    host = input("IPv4 этого VPN для подключения по SSH › ").strip()
    port = int(input("Порт SSH этого VPN [22] › ").strip() or "22")
    if ui.approve("Разрешить управление", [
            f"Доступ только с {address} через отдельный ключ с фиксированной командой AZ Hub.",
            "Управляющий сервер сможет читать данные, создавать клиентов, переносить доступ и готовить резерв.",
            "Он сможет запускать службы через Доктора, создавать архивы и менять переподключение WARP.",
            "Общий /my · по действующим правам" if record["shared"] else "Без общего /my",
            "Обычные входы по SSH сохранятся. Выполняйте только приглашение со своего сервера."]):
        command = join(root, record, address, host, port)
        print("Подтвердите в SSH на управляющем сервере до истечения приглашения. "
              "Осталось секунд · " + str(max(0, record["expires"] - int(time.time()))))
        print(command)
