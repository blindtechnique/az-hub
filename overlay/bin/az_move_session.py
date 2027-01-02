"""An operator pins one pair. Reopen both locked endpoints for each confirmed change."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from pathlib import Path
import os
import re
import stat
from typing import Any

import az_audit
import az_identity
import az_move as agent
import az_move_protocol as protocol
import az_move_transport as pipe

Record = dict[str, Any]
Node = protocol.Node
Check = Callable[[], None]
COMMAND = "/usr/bin/python3 -IBu /opt/antizapret-awg/az_move.py --paired-v1"
ACTIONS = {"move": "Перенести карточку", "back": "Вернуть с актуальным расходом",
           "resume": "Продолжить перенос", "finish": "Завершить по квитанции",
           "undo": "Отменить перенос и вернуть доступ", "reserve": "Подготовить OpenVPN"}
OUTCOMES = {"completed": "Перенос завершён. Доступ остался только на принимающем VPS.",
            "already-completed": "Перенос уже завершён.",
            "rolled-back": "Перенос отменён. Карточка возвращена на исходный VPS.",
            "reserved": "OpenVPN подготовлен. Откройте новый план переноса.",
            "recovered": "Перенос не завершён. Выполнен откат, карточка на исходном VPS."}
UNCERTAIN = ("Нет подтверждения результата. Сохраните изоляцию и выполните az-hub --move-vps "
             "для сверки журналов. Не восстанавливайте копию вручную.")


@dataclass(frozen=True)
class Peer:
    host: str
    port: int
    server: str
    identity: Path
    known: Path

    def command(self) -> list[str]:
        az_identity.checked(self.server)
        if (len(self.host) > 253 or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                for label in self.host.split(".")) or not 1 <= self.port <= 65535):
            raise ValueError("Проверьте адрес и порт SSH")
        for path in (self.identity, self.known):
            info = path.lstat()
            if (not path.is_absolute() or path.resolve(strict=True) != path or info.st_uid != os.geteuid()
                    or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_mode & (0o077 if path == self.identity else 0o022)
                    or not re.fullmatch(r"/[A-Za-z0-9._/-]+", str(path))):
                raise ValueError("Проверьте права ключа SSH и known_hosts")
        return pipe.ssh(self.host, self.port, str(self.identity), str(self.known), COMMAND)


@contextmanager
def pair(root: Path, peer: Peer) -> Iterator[tuple[Node, Node]]:
    if os.geteuid() or root != agent.LIVE:
        raise PermissionError
    with connected(root, peer.server, peer.command()) as nodes:
        yield nodes


@contextmanager
def connected(root: Path, server: str, command: list[str]) -> Iterator[tuple[Node, Node]]:
    with agent.locked(root), pipe.connection(command) as remote:
        local = partial(agent.paired_request, root)
        # Compare server identities before disclosing even the client ID.
        if local("status")["server"] == server or remote("status")["server"] != server:
            raise agent.Conflict("Проверьте ID принимающего VPS и направление переноса")
        yield local, remote


def _reservation(source: Node, destination: Node, client: str, key: str) -> Record:
    left, right = source("status"), destination("status")
    if left["server"] == right["server"] or any(s["phase"] not in protocol.IDLE for s in (left, right)):
        raise agent.Conflict("Сначала завершите предыдущий перенос")
    route = dict(client=client, source=left["server"], destination=right["server"])
    certs = source("certificates", client=client)
    return dict(**route, key=key, status="reserve", openvpn=len(certs["rows"]),
                confirm=protocol.digest([route, certs, left, right]))


def inspect_pair(local: Node, remote: Node, *, key: str, client: str = "") -> Record:
    """A missing source card can still be recovered via the last durable route."""
    left, right = local("status"), remote("status")
    for start, source, destination in ((left, local, remote), (right, remote, local)):
        if start["phase"] in (*protocol.SENDING, "restoring"):
            plan = protocol.pending(source, destination, start["route"]["client"])
            if (key and plan["key"] != key) or (client and plan["client"] != client):
                raise agent.Conflict("Завершите предыдущий перенос через az-hub --move-vps")
            return plan
    if key:
        if not client:
            raise agent.Conflict("Карточка недоступна")
        try:
            plan = protocol.transfer(local, remote, client)
        except (pipe.Refused, agent.ovpn.Gate) as exc:
            if "--reserve-openvpn" not in str(exc):
                raise
            return _reservation(local, remote, client, key)
        if plan["key"] != key:
            raise agent.Conflict("Карточка изменилась")
        return plan
    if (left["phase"] == "sent" and right["phase"] == "received"
            and left["tx"] == right["tx"] and left["route"] == right["route"]
            and left["route"]["destination"] == right["server"] and left["route"]["source"] == left["server"]):
        # A committed move may have accumulated usage, links or revocations.
        # Reverse it as a new transaction, never by loading the old payload.
        return dict(protocol.transfer(remote, local, left["route"]["client"]), status="back")
    raise agent.Conflict("Нет незавершённого переноса или общей квитанции. Выберите карточку на текущем VPS")


def actions(plan: Record) -> tuple[str, ...]:
    return {"plan": ("move",), "resume": ("resume", "undo"), "restore": ("undo",),
            "finish": ("finish",), "back": ("back",), "reserve": ("reserve",)}[plan["status"]]


def execute(local: Node, remote: Node, plan: Record, action: str, check: Check) -> str:
    check()
    if action not in actions(plan):
        raise PermissionError
    left, right = local("status"), remote("status")
    source, destination = (local, remote) if plan["source"] == left["server"] else (remote, local)
    if {left["server"], right["server"]} != {plan["source"], plan["destination"]} or left["server"] == right["server"]:
        raise agent.Conflict("Изменилось направление переноса")
    client, approval = plan["client"], plan["confirm"]
    if action == "reserve":
        if plan != _reservation(source, destination, client, plan["key"]):
            raise agent.Conflict("Сертификаты изменились. Обновите план")
        check()
        protocol.reserve_openvpn(source, destination, client)
        return "reserved"
    if action == "undo":
        return protocol.rollback(source, destination, client, approval, check)["status"]
    if action in ("resume", "finish") and protocol.pending(source, destination, client) != plan:
        raise agent.Conflict("Изменился этап переноса. Откройте план заново")
    try:
        return protocol.transfer(source, destination, client, approval, authorize=check)["status"]
    except (pipe.Uncertain, protocol.PlanChanged, ConnectionError, TimeoutError, PermissionError):
        raise
    except Exception as exc:
        # On an explicit failure, both endpoints must still agree. Only reverse
        # an incomplete handoff. No compensation for an unacknowledged commit.
        state = source("status")
        if state["phase"] not in protocol.SENDING:
            if (state["phase"] in protocol.IDLE and isinstance(exc, (agent.Conflict, pipe.Refused))
                    and str(exc) == protocol.STALE):
                raise protocol.PlanChanged(protocol.STALE) from exc
            raise
        if protocol.pending(source, destination, client, approval=approval)["status"] == "finish":
            raise
        protocol.rollback(source, destination, client, state["tx"], check)
        return "recovered"


def describe(plan: Record) -> list[str]:
    label = plan.get("label", "")
    prefix = label + " · " if re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", label) else ""
    lines = ["Карточка · " + prefix + plan["key"][:8],
             "VPS · " + plan["source"][:8] + " → " + plan["destination"][:8]]
    if plan["status"] == "reserve":
        return lines + [f"Сертификатов OpenVPN · {plan['openvpn']}",
                        "На изолированном приёмнике будет установлен запрет для этих сертификатов.",
                        "Доступ на исходном VPS не изменится. Для переноса понадобится новый план."]
    lines += [f"VLESS · {plan['vless']}   WG/AWG · {plan['wg_awg']}   OpenVPN · {plan['openvpn']}",
              f"Устройств · {plan['devices']}",
              "Страница · " + ("сохранится" if plan["page"] else "нет") +
              "   Telegram · " + ("привязан" if plan["telegram"] else "нет"),
              f"Учтено по квоте · {plan['used']} Б   Лимит · " +
              (f"{plan['quota']} Б" if plan["quota"] else "без лимита")]
    if until := plan.get("until"):
        lines.append("Срок · " + datetime.fromtimestamp(until, timezone.utc).strftime("%d.%m.%Y %H:%M UTC"))
    if plan.get("paused"):
        lines.append("Пауза сохранится.")
    if speed := plan.get("speed"):
        lines.append(f"Скорость · {speed['down']}/{speed['up']} Мбит/с")
    if plan["status"] == "finish":
        return lines + ["Приёмник подтвердил активацию. Осталось сохранить квитанцию на исходном VPS."]
    if plan["status"] in ("restore", "resume"):
        lines.append("Перенос прерван. При возврате сначала проверим снятие доступа на принимающем VPS.")
    if plan["telegram"]:
        lines.append("Закрытая переписка не переносится. На исходном VPS история обращений будет удалена.")
    return lines + ["Будет перерыв доступа. Отключите переносимые устройства и исключите новый трафик.",
                    "Ключи, ссылки, права и расход сохраняются. DNS и маршруты не переключаются."]


def preview(root: Path, peer: Peer, key: str) -> Record:
    with pair(root, peer) as (local, remote):
        client = agent.hub.load(root / agent.hub.STORE).get(key, {}).get("client_id", "") if key else ""
        return inspect_pair(local, remote, key=key, client=client)


def commit(root: Path, peer: Peer, plan: Record, action: str, check: Check, actor: int = 0) -> str:
    check()
    audit = "card-reserve" if action == "reserve" else "card-return" if action in ("back", "undo") else "card-move"
    history = az_audit.action(root, actor, audit, plan["key"]) if actor else az_audit.console(root, audit, plan["key"])
    with history as event, pair(root, peer) as (local, remote):
        outcome = execute(local, remote, plan, action, check)
        event.reverted = outcome == "recovered"
        return outcome
