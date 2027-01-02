"""A standby records a successful preflight, never an independently usable grant."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import time
from typing import Any

import az_approval
import az_audit
import az_identity
import az_move_session as move
import az_nodes as nodes
import az_nodes_monitor as monitor

protocol = move.protocol
Record = dict[str, Any]
ACTIONS = {**move.ACTIONS, "stage": "Подготовить резерв", "move": "Переключить на резерв",
           "protect": "Включить аварийную копию",
           "return": "Вернуть на основной VPS"}
OUTCOMES = {**move.OUTCOMES, "staged": "Резерв проверен. Доступ остаётся на исходном VPS.",
            "protected": "Зашифрованная копия сохранена. Обновление включено. Второго доступа нет."}
UNCERTAIN = ("Результат не подтверждён. В разделе «Серверы» откройте «Сверить перенос» "
             "для этой пары. Не запускайте копию вручную.")


def needs_openvpn(exc: Exception) -> bool:
    return isinstance(exc, (move.pipe.Refused, nodes.agent.ovpn.Gate)) and "--reserve-openvpn" in str(exc)


def receipt_path(root: Path, client: str) -> Path:
    return nodes.agent.transaction_dir(root) / ("standby-" + az_identity.checked(client) + ".json")


def receipt(root: Path, client: str) -> Record:
    try:
        return nodes.read_private(receipt_path(root, client))
    except FileNotFoundError:
        return {}


def stamp(root: Path, message: Record, tx: str) -> Record:
    """Called under the destination's writer, after normal 'check' admission."""
    route = message["route"]
    path = receipt_path(root, route["client"])
    # A previous assignment is only a preflight receipt. Never use it to identify
    # the current source, or let it block an explicitly reconfigured pair.
    proof = dict(route=route, checked=int(time.time()), revision=protocol.plan_digest(message), tx=tx)
    nodes.write_private(path, proof)
    return proof


@dataclass(frozen=True)
class Decision:
    plan: Record
    proof: Record
    actions: tuple[str, ...]
    expires: float
    epoch: str


def permission(root: Path, data: Record, scope: nodes.Scope, source: str, dest: str) -> None:
    if (not scope.owner or source not in scope.visible or dest not in nodes.links(data, source)
            or data != nodes.load(root) or scope != nodes.scope(root, data, scope.actor)):
        raise PermissionError
    # A Telegram approval must not circumvent an installation that requires SSH for components.
    if scope.actor and "components" in az_approval.enabled(az_approval.policy(root)):
        raise az_approval.ApprovalRequired("Переключение доступно через az-hub --nodes в консоли.")


def checked_proof(dest: move.Node, plan: Record) -> Record:
    proof = dest("standby-status", client=plan["client"])
    if proof:
        route = {key: plan[key] for key in ("source", "destination", "client")}
        nodes.require(proof.keys() == {"route", "checked", "revision", "tx"}
                      and type(proof["checked"]) is int and 0 < proof["checked"] < 2**35
                      and all(re.fullmatch("[0-9a-f]{64}", proof[k]) for k in ("revision", "tx")))
        if proof["route"] != route:
            return {}
    return proof


def returning(left: move.Node, right: move.Node, plan: Record) -> bool:
    """Only call a reversal a return when the pair still agrees on this card."""
    incoming, outgoing = left("status"), right("status")
    route = dict(source=plan["destination"], destination=plan["source"], client=plan["client"])
    return (incoming["phase"] == "received" and outgoing["phase"] == "sent"
            and incoming["tx"] == outgoing["tx"] and incoming["route"] == outgoing["route"] == route)


def preview(root: Path, data: Record, scope: nodes.Scope, source: str, dest: str, *,
            key: str = "", client: str = "") -> Decision:
    permission(root, data, scope, source, dest)
    with nodes.endpoints(root, data, source, dest) as (left, right):
        plan = move.inspect_pair(left, right, key=key, client=client)
        nodes.require({plan["source"], plan["destination"]} == {source, dest})
        proof = {}
        actions: tuple[str, ...]
        if plan["status"] == "plan":
            proof = checked_proof(right, plan)
            if data["nodes"][source]["primary"] == dest and returning(left, right, plan):
                actions = ("return",)
            else:
                actions = ("move", "stage") if proof and monitor.fresh(proof["checked"], int(time.time())) else ("stage",)
                if "move" in actions:
                    import az_recovery_control as recovery
                    if recovery.enabled(root, data, plan, right):
                        actions += ("protect",)
        else:
            if plan["status"] == "back":
                # The last operation already finished between the dashboard and the click.
                # A reconciliation button must never become a new, reverse transfer.
                raise protocol.PlanChanged(protocol.STALE)
            actions = move.actions(plan)
    permission(root, data, scope, source, dest)
    return Decision(plan, proof, actions, time.monotonic() + 180, scope.epoch)


def lines(data: Record, decision: Decision) -> list[str]:
    plan = decision.plan
    names = data["nodes"]
    result = move.describe(plan)
    result[1] = names[plan["source"]]["name"] + " → " + names[plan["destination"]]["name"]
    if decision.actions == ("stage",):
        if decision.proof:
            result.append("Проверка резерва устарела. Сначала подготовьте резерв заново.")
        result = [s for s in result if not s.startswith(("Будет перерыв", "Ключи,", "Закрытая переписка"))]
        result += ["Сохраним отметку о совместимости на принимающем VPS. Профили там не включатся.",
                   "Для переключения понадобится свежая сверка с исходным VPS и отдельное подтверждение."]
    elif decision.proof:
        checked = time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(decision.proof["checked"]))
        result.append("Резерв проверен · " + checked)
        if decision.proof["revision"] != plan["confirm"]:
            result.append("После подготовки данные менялись. Переключение использует показанный свежий план.")
    if any(a in decision.actions for a in ("move", "return", "back", "resume")):
        result.append("Старый адрес должен вести на новый VPS. Проверьте DNS и сертификат. "
                      "Клиентам может понадобиться переподключение.")
        if plan.get("openvpn"):
            result.append("OpenVPN может остановиться при отказе прежнего сервера (AUTH_FAILED). "
                          "Заранее предусмотрите перенос IP или смену DNS.")
        if plan.get("telegram"):
            remote = plan["destination"] != data["local"]
            result.append("Привязка переедет вместе с карточкой. " + (
                "Для доступа через /my подключите принимающий VPS в настройках серверов."
                if remote and not names[plan["destination"]]["portal"] else
                "После переключения заново откройте /my."))
    return result


def _stage(left: move.Node, right: move.Node, plan: Record, check: move.Check) -> str:
    a, b = left("status"), right("status")
    nodes.require(a["server"] == plan["source"] and b["server"] == plan["destination"]
                  and a["phase"] in protocol.IDLE and b["phase"] in protocol.IDLE)
    route = dict(source=a["server"], destination=b["server"], client=plan["client"])
    message = dict(route=route, previous=[a["tx"], b["tx"]], payload=left("read", client=plan["client"]))
    if protocol.plan_digest(message) != plan["confirm"]:
        raise protocol.PlanChanged(protocol.STALE)
    check()
    tx = protocol.digest(message)
    proof = right("standby", message=message, tx=tx)
    nodes.require(proof == checked_proof(right, plan) and proof["tx"] == tx and proof["revision"] == plan["confirm"])
    return "staged"


def _reconcile(root: Path, data: Record, plan: Record, check: move.Check) -> str:
    """One bounded reconciliation of a confirmed switch. No polling, timeout-based promotion or old snapshot."""
    check()
    with nodes.endpoints(root, data, plan["source"], plan["destination"]) as (left, right):
        state = left("status")
        if state["phase"] != "withdrawn":
            raise move.pipe.Uncertain(UNCERTAIN)
        # Match the entire frozen journal to the operator's original approval.
        pending = protocol.pending(left, right, plan["client"], approval=plan["confirm"])
        if pending["status"] not in ("finish", "resume"):
            raise move.pipe.Uncertain(UNCERTAIN)
        # On resume, transfer repeats verify_withdrawn against actual profiles and
        # validates the receipt under both locks before publishing anything.
        check()
        return move.execute(left, right, pending, pending["status"], check)


def commit(root: Path, data: Record, scope: nodes.Scope, decision: Decision, action: str) -> str:
    plan = decision.plan
    source, dest = plan["source"], plan["destination"]

    def check() -> None:
        if (time.monotonic() >= decision.expires or decision.epoch != scope.epoch
                or action not in decision.actions):
            raise PermissionError
        permission(root, data, scope, source, dest)

    audit = {"stage": "card-standby", "protect": "card-protect", "reserve": "card-reserve", "return": "card-return",
             "back": "card-return", "undo": "card-return"}.get(action, "card-move")
    check()
    history = (az_audit.action(root, scope.actor, audit, plan["key"]) if scope.actor
               else az_audit.console(root, audit, plan["key"]))
    with nodes.exclusive(root), history as event:
        check()
        executing = False
        try:
            with nodes.endpoints(root, data, source, dest) as (left, right):
                check()
                if action in ("stage", "move", "return", "protect"):
                    if decision.proof != checked_proof(right, plan):
                        raise protocol.PlanChanged(protocol.STALE)
                    if action == "stage":
                        return _stage(left, right, plan, check)
                    if action in ("move", "protect") and (not decision.proof or not monitor.fresh(decision.proof["checked"], int(time.time()))):
                        raise PermissionError
                    if action == "protect":
                        import az_recovery_control as recovery
                        return recovery.start(root, data, plan, left, right, check)
                    if action == "return" and not returning(left, right, plan):
                        raise protocol.PlanChanged(protocol.STALE)
                    if action in ("move", "return"):
                        import az_recovery_control as recovery
                        recovery.hold_for_switch(root, plan, left, right)
                executing = True
                status = move.execute(left, right, plan, "move" if action == "return" else action, check)
        except (move.pipe.Uncertain, ConnectionError, TimeoutError):
            if not executing or action not in ("move", "return", "back"):
                raise
            status = _reconcile(root, data, plan, check)
        event.reverted = status == "recovered"
        return status
