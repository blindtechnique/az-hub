"""Opt-in replication. The monitor can replace a sealed copy but has no promotion path."""
from __future__ import annotations

from pathlib import Path
import re
import time
from typing import Any

import az_audit
import az_identity
import az_nodes as nodes
import az_reserve as reserve

Record = dict[str, Any]
JOBS = nodes.CONTROL / "protected.json"
require = nodes.require


def jobs(root: Path) -> Record:
    try:
        table = nodes.read_private(root / JOBS)
    except FileNotFoundError:
        return {}
    for client, row in table.items():
        require(az_identity.checked(client) == row["route"]["client"])
    return table


def valid(data: Record, route: Record) -> bool:
    src, dst = route["source"], route["destination"]
    return (dst in data["nodes"] and src in data["nodes"] and data["nodes"][dst]["primary"] == src
            and not data["nodes"][src]["observe"] and not data["nodes"][dst]["observe"])


def check_status(row: Record, route: Record) -> None:
    require(row.keys() == {"route", "generation", "phase", "captured", "key"} and row["route"] == route
            and az_identity.checked(row["generation"], (4,)) and type(row["captured"]) is int
            and re.fullmatch("[0-9a-f]{20}", row["key"])
            and row["phase"] in ("sealed", "blocked", "revoked", "activating", "active"))


def record(root: Path, row: Record, route: Record, *, failed: bool = False, repaired: bool = False) -> None:
    check_status(row, route)
    table = jobs(root)
    previous = table.get(route["client"], {})
    now = int(time.time())
    recovered = (repaired or previous.get("failed") or previous.get("phase") == "blocked") and row["phase"] == "sealed"
    table[route["client"]] = dict(row, failed=failed, verified=now,
                                  recovered=now if recovered else previous.get("recovered", 0))
    nodes.write_private(root / JOBS, table)


def enabled(root: Path, data: Record, plan: Record, right: Any) -> bool:
    if not (root / nodes.ENABLED).exists() or not valid(data, plan):
        return False
    old = jobs(root).get(plan["client"])
    if old and not (old["phase"] == "active" and old["key"] == plan["key"]
                    and old["route"]["destination"] == plan["destination"]
                    and old["route"]["source"] != plan["source"]
                    and nodes.quarantined(root, old["route"]["source"])):
        return False
    try:
        return right("dr-available", client=plan["source"]) == {"available": True}
    except (OSError, ValueError):
        return False  # A previous agent can continue to perform normal transfers.


def start(root: Path, data: Record, plan: Record, left: Any, right: Any, check: Any) -> str:
    require(enabled(root, data, plan, right))
    route = {key: plan[key] for key in ("source", "destination", "client")}
    client = route["client"]
    a, b = left("status"), right("status")
    require(a["phase"] in reserve.protocol.IDLE and b["phase"] in reserve.protocol.IDLE)
    message = dict(route=route, previous=[a["tx"], b["tx"]], payload=left("read", client=client))
    if reserve.protocol.plan_digest(message) != plan["confirm"]:
        raise reserve.protocol.PlanChanged(reserve.protocol.STALE)
    # A previous save may have succeeded on the receiver while the controller
    # lost the response. A fresh confirmation may replace that exact copy only.
    before = right("dr-status", client=client)
    if before:
        check_status(before, route)
        require(before["phase"] == "sealed" and before["key"] == plan["key"])
    check()
    result = save_copy(right, message, before)
    record(root, result, route)
    return "protected"


def save_copy(right: Any, message: Record, before: Record) -> Record:
    route = message["route"]
    result = right("dr-save", message=message, tx=before.get("generation", ""))
    check_status(result, route)
    require(result["phase"] == "sealed" and result["key"] == message["payload"]["key"])
    # Decrypt what is actually on disk. A transport loss here is not success.
    require(right("dr-status", client=route["client"]) == result)
    return result


def fresh(row: Record, now: float) -> bool:
    return bool(row["phase"] == "sealed" and not row["failed"]
                and 0 <= now - row.get("verified", row["captured"]) < 360)


def enrol(root: Path, data: Record, scope: nodes.Scope, src: str, dst: str, client: str, key: str) -> None:
    """Called under the catalogue lock after confirmation. No secrets in the retry queue."""
    reserve.permission(root, data, scope, src, dst)
    route = dict(source=src, destination=dst, client=az_identity.checked(client))
    require(valid(data, route) and re.fullmatch("[0-9a-f]{20}", key) and (root / nodes.ENABLED).is_file()
            and not any(nodes.quarantined(root, s) for s in (src, dst)))
    table = jobs(root)
    if client in table:
        row = table[client]
        require(row["route"] == route and row["key"] == key and row["phase"] in ("pending", "sealed", "blocked"))
        return
    table[client] = dict(route=route, key=key, captured=0, generation="", phase="pending", failed=False)
    nodes.write_private(root / JOBS, table)


def first_copy(root: Path, row: Record, left: Any, right: Any, *, repair: bool = False) -> None:
    route = row["route"]
    client = route["client"]
    require(right("dr-available", client=route["source"]) == {"available": True})
    before = right("dr-status", client=client)
    if before:
        require(not repair)
        check_status(before, route)
        require(before["phase"] in ("sealed", "blocked") and before["key"] == row["key"])
    a, b = left("status"), right("status")
    require(a["phase"] in reserve.protocol.IDLE and b["phase"] in reserve.protocol.IDLE)
    source = left("dr-read", client=client)
    if source == {"retired": True}:
        require(not repair)
        if before:
            record(root, right("dr-retire", client=client, tx=before["generation"]), route)
        else:
            table = jobs(root)
            table.pop(client)
            nodes.write_private(root / JOBS, table)
        return
    require(source.keys() == {"payload"} and source["payload"]["key"] == row["key"]
            and source["payload"]["group"]["client_id"] == client)
    message = dict(route=route, previous=[a["tx"], b["tx"]], payload=source["payload"], refresh=True)
    record(root, save_copy(right, message, before), route, repaired=repair)


def hold_for_switch(root: Path, plan: Record, left: Any, right: Any) -> None:
    """Both writers held. No usable emergency copy during a planned handoff or an uncertain reply."""
    row = jobs(root).get(plan["client"])
    if not row or row["phase"] in ("active", "revoked"):
        return
    route = row["route"]
    require(row["key"] == plan["key"] and row["phase"] in ("sealed", "blocked")
            and {route["source"], route["destination"]} == {plan["source"], plan["destination"]})
    receiver = right if route["destination"] == plan["destination"] else left
    before = receiver("dr-status", client=plan["client"])
    check_status(before, route)
    require(before["generation"] == row["generation"] and before["key"] == row["key"]
            and before["phase"] in ("sealed", "blocked"))
    if before["phase"] == "sealed":
        blocked = receiver("dr-block", client=plan["client"], tx=before["generation"])
        require(blocked["phase"] == "blocked" and receiver("dr-status", client=plan["client"]) == blocked)
        record(root, blocked, route)


def digest_on_disk(right: Any, row: Record) -> str:
    digest = right("dr-verify", client=row["route"]["client"], tx=row["generation"])["digest"]
    require(re.fullmatch(r"[a-f0-9]{64}", digest))
    return digest


def inspect_pair(root: Path, data: Record, scope: nodes.Scope, src: str, dst: str,
                 rows: list[Record]) -> list[bool]:
    """A read-only check, including the actual encrypted file. No final-proof or activation path."""
    require(scope.owner and scope == nodes.scope(root, data, scope.actor) and data == nodes.load(root))
    require(src in scope.visible and dst in scope.visible and data["nodes"][dst]["primary"] == src)
    results = []
    with nodes.endpoints(root, data, src, dst) as (left, right):
        require(all(call("status")["phase"] in reserve.protocol.IDLE for call in (left, right)))
        for row in rows:
            client = row["route"]["client"]
            require(row["route"] == dict(source=src, destination=dst, client=client))
            try:
                results.append(row["phase"] == "sealed" and
                               left("dr-match", client=client, tx=digest_on_disk(right, row)) == {"same": True})
            except reserve.move.pipe.Uncertain:
                raise
            except (OSError, ValueError, KeyError):
                results.append(False)
    return results


def refresh(root: Path, client: str) -> None:
    """One bounded job. A failed transport cannot certify deletion or substitute an older copy."""
    with nodes.exclusive(root):
        data = nodes.load(root)
        row = jobs(root).get(client)
        if not row or row["phase"] not in ("pending", "sealed", "blocked", "activating"):
            return
        route = row["route"]
        src, dst = route["source"], route["destination"]
        if not valid(data, route):
            return
        if nodes.quarantined(root, src):
            # A response can be lost after the final rename. Only read the
            # survivor's receipt. Never reconnect to the retired machine.
            with nodes.endpoints(root, data, dst) as (right,):
                last = right("dr-status", client=client)
                check_status(last, route)
                if last["phase"] == "active" and last["generation"] == row["generation"]:
                    record(root, last, route)
            return
        try:
            with nodes.endpoints(root, data, src, dst) as (left, right):
                if row["phase"] == "pending":
                    first_copy(root, row, left, right)
                    return
                before = right("dr-status", client=client)
                if before == {} and row["phase"] == "sealed":
                    # The receiver explicitly confirmed absence. An unreadable
                    # file, a tombstone or a connection loss never takes this path.
                    first_copy(root, row, left, right, repair=True)
                    return
                check_status(before, route)
                require(before["key"] == row["key"])
                if before["phase"] not in ("sealed", "blocked"):
                    record(root, before, route)
                    return
                a, b = left("status"), right("status")
                require(a["phase"] in reserve.protocol.IDLE and b["phase"] in reserve.protocol.IDLE)
                digest = ""
                if before["phase"] == "sealed":
                    try:
                        digest = digest_on_disk(right, before)
                    except (reserve.move.pipe.Refused, nodes.agent.Conflict):
                        # Old agent, or updated target. A full save must still pass admission.
                        digest = ""
                try:
                    source = left("dr-read", client=client, tx=digest)
                except reserve.move.pipe.Uncertain:
                    raise
                except ValueError:
                    # A live source explicitly refused the export. Never keep its old grant eligible.
                    result = right("dr-block", client=client, tx=before["generation"])
                    record(root, result, route)
                    return
                if digest and source == {"same": True}:
                    record(root, before, route)
                    return
                if source == {"retired": True}:
                    # A planned transfer also removes the card from the primary.
                    # Preserve the assignment in a non-promotable state until return.
                    incoming = nodes.observation(dst, right("inventory"))
                    if any(r["client"] == client and r["key"] == row["key"] for r in incoming["cards"]):
                        if before["phase"] == "sealed":
                            before = right("dr-block", client=client, tx=before["generation"])
                        require(before["phase"] == "blocked")
                        record(root, before, route)
                        table = jobs(root)
                        table[client]["switched"] = True
                        nodes.write_private(root / JOBS, table)
                        return
                    result = right("dr-retire", client=client, tx=before["generation"])
                else:
                    require(source.keys() == {"payload"} and source["payload"]["key"] == row["key"])
                    message = dict(route=route, previous=[a["tx"], b["tx"]], payload=source["payload"], refresh=True)
                    try:
                        result = save_copy(right, message, before)
                    except (reserve.move.pipe.Refused, nodes.agent.Conflict):
                        result = right("dr-block", client=client, tx=before["generation"])
                record(root, result, route)
        except Exception:
            row["failed"] = True
            table = jobs(root)
            table[client] = row
            nodes.write_private(root / JOBS, table)
            raise


def tick(root: Path, stop: Any) -> None:
    import sys
    for client, row in jobs(root).items():
        if stop.is_set():
            return
        if row["phase"] in ("pending", "sealed", "blocked", "activating"):
            try:
                refresh(root, client)
            except Exception:
                print("Аварийная копия не обновлена. Проверьте раздел «Серверы».", file=sys.stderr, flush=True)


def notes(root: Path, server: str) -> list[str]:
    rows = [r for r in jobs(root).values() if r["route"]["destination"] == server
            and r["phase"] not in ("active", "revoked")]
    if not rows:
        return []
    now = time.time()
    count = sum(fresh(r, now) for r in rows)
    result = [f"Аварийные копии · свежих {count} из {len(rows)}"]
    switched = sum(bool(r.get("switched")) for r in rows)
    if switched:
        result.append(f"На резервном VPS · {switched}. Копирование возобновится после возврата.")
    if count + switched < len(rows):
        result.append("Проверьте резервирование. Есть неподтверждённые копии.")
    elif any(0 <= now - r.get("recovered", 0) < 600 for r in rows):
        result.append("Синхронизация восстановлена.")
    return result


def describe(plan: Record) -> list[str]:
    lines = [line for line in reserve.move.describe(plan)
             if not line.startswith(("Будет перерыв", "Ключи,", "Закрытая переписка"))]
    stamp = time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(plan["captured"]))
    origin = "Применены итоговые данные из независимой реплики." if plan["corrected"] else "Копия совпала с итоговой версией."
    return ["Восстановление после потери VPS", *lines, "Копия · " + stamp, origin,
            "Прежний VPS останется изолированным. Возврат только на чистый сервер с новым ID.",
            "Подтвердить уже состоявшееся восстановление." if plan["receipt"] else
            "Итоговая версия, изоляция, IP и сертификаты проверены. Профили будут установлены на резерве."]


def preview(root: Path, data: Record, scope: nodes.Scope, client: str) -> Record:
    row = jobs(root)[client]
    route = row["route"]
    src, dst = route["source"], route["destination"]
    require(valid(data, route) and src != data["local"])
    reserve.permission(root, data, scope, src, dst)
    with nodes.endpoints(root, data, dst) as (right,):
        result = right("dr-plan", client=client)
    require(all(result[k] == route[k] for k in route) and result["key"] == row["key"]
            and result["generation"] == row["generation"] and re.fullmatch("[0-9a-f]{64}", result["confirm"]))
    return result


def commit(root: Path, data: Record, scope: nodes.Scope, plan: Record) -> None:
    client = plan["client"]
    src, dst = plan["source"], plan["destination"]
    with nodes.exclusive(root):
        require(preview(root, data, scope, client) == plan)
        route = jobs(root)[client]["route"]
        history = (az_audit.action(root, scope.actor, "card-recover", plan["key"]) if scope.actor
                   else az_audit.console(root, "card-recover", plan["key"]))
        with history, nodes.endpoints(root, data, dst) as (right,):
            reserve.permission(root, data, scope, src, dst)
            nodes.quarantine(root, src)
            result = right("dr-promote", client=client, tx=plan["confirm"])
            require(result["phase"] == "active")
            record(root, result, route)
