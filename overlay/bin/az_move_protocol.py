"""Controller for one offline transfer. Both registry locks span the conversation."""
import hashlib
import json
from typing import Any, Callable

Record = dict[str, Any]
Node = Callable[..., Record]
IDLE = ("ready", "sent", "received", "cancelled")
SENDING = ("outgoing", "removing", "withdrawn")
STALE = "Карточка или расход изменились. Сформируйте план заново"


class PlanChanged(ValueError):
    """The controller rejected an old approval before the first change."""


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def persistent(payload: Record) -> Record:
    if "route_cache" not in payload:
        return payload
    return {k: v for k, v in payload.items() if k != "route_cache"}


def plan_digest(message: Record) -> str:
    """Bind the decision to accounting and access, independent of idle WG polls.

    record_peer appends a raw graph sample and updates peers.last_seen on
    every poll. Lifetime and daily counters, offsets, handshake, endpoint
    and connection history remain part of the approval. Never edit the
    actual snapshot used for prepare, receipt verification or rollback.
    """
    payload = message["payload"]
    if "route_cache" in payload:
        # A cache entry can expire between preview and confirmation. Bind the
        # network configuration here and the exact rows in the durable tx.
        payload = dict(payload, route_cache={"config": payload["route_cache"]["config"]})
    native = payload.get("native")
    if not native:
        return digest(message)
    history = native["traffic"].copy()
    for ref, item in history.items():
        if ref not in native["wg"]:
            continue
        peers = item["peers"].copy()
        for key, peer in peers.items():
            profile = peer["profile"]
            peers[key] = dict(peer, profile=profile[:4] if profile else None, samples=[])
        history[ref] = dict(item, peers=peers)
    return digest(dict(message, payload=dict(payload, native=dict(native, traffic=history))))


def _resume(source: Node, left: Record, route: Record) -> Record:
    message = source("resume", tx=left["tx"])
    if digest(message) != left["tx"] or message["route"] != route:
        raise ValueError("Не совпадают данные журнала переноса")
    return message


def reserve_openvpn(source: Node, destination: Node, client: str) -> Record:
    """Only disable the selected CNs on an isolated, not-yet-serving peer."""
    left, right = source("status"), destination("status")
    if left["server"] == right["server"] or left["phase"] not in IDLE or right["phase"] not in IDLE:
        raise ValueError("Нужны разные ВМ без незавершённых переносов")
    route = dict(client=client, source=left["server"], destination=right["server"])
    msg = dict(route=route, **source("certificates", client=client))
    destination("reserve", message=msg, tx=digest(msg))
    return dict(**route, status="reserved", openvpn=len(msg["rows"]))


def transfer(source: Node, destination: Node, client: str, confirm: str = "", *,
             authorize: Callable[[], None] | None = None) -> Record:
    left, right = source("status"), destination("status")
    if left["server"] == right["server"]:
        raise ValueError("Узлы должны иметь разные ID")
    route = dict(client=client, source=left["server"], destination=right["server"])
    if confirm and left["phase"] == "sent" and confirm in (left["tx"], left.get("approval")):
        if (right["phase"] != "received" or right["tx"] != left["tx"]
                or left["route"] != route or right["route"] != route):
            raise ValueError("Этот перенос уже завершён. Проверьте актуальные назначения")
        return dict(**route, status="already-completed")

    if left["phase"] in SENDING:
        if not confirm or left["route"] != route:
            raise ValueError("Завершите начатый перенос по исходному подтверждению")
        message = _resume(source, left, route)
        tx = left["tx"]
    else:
        if right["phase"] not in IDLE or left["phase"] not in IDLE:
            raise ValueError("Сначала завершите предыдущий перенос")
        payload = source("read", client=client)
        message = dict(route=route, previous=[left["tx"], right["tx"]], payload=payload)
        tx = digest(message)

    if confirm and confirm != tx and confirm != plan_digest(message):
        raise PlanChanged("Данные или направление переноса изменились. Сформируйте план заново")
    complete = right["phase"] == "received" and right["tx"] == tx
    if complete:
        if left["phase"] != "withdrawn" or right["route"] != route:
            raise ValueError("Конфликт квитанций переноса")
    else:
        destination("check", message=message, tx=tx)
    if not confirm:
        return summary(message, plan_digest(message))
    if authorize:
        authorize()
    if left["phase"] not in SENDING:
        source("prepare", message=message, tx=tx)
    # The source keeps the durable recovery copy until the destination has
    # published and verified the card. Never compensate on a lost SSH reply.
    if complete:
        # A lost receive response leaves only source cleanup. Its credentials
        # may have expired since admission, so supply the matching receipt.
        source("finish", tx=tx, message=right)
    else:
        if authorize:
            authorize()
        source("withdraw", tx=tx)
        if authorize:
            authorize()
            if source("status") != dict(server=route["source"], phase="withdrawn", tx=tx, route=route):
                raise ValueError("Исходный сервер не подтвердил снятие карточки")
        destination("receive", message=message, tx=tx)
        if authorize:
            receipt = destination("status")
            if receipt != dict(server=route["destination"], phase="received", tx=tx, route=route):
                raise ValueError("Не получена квитанция принимающего сервера")
            source("finish", tx=tx, message=receipt)
        else:
            source("finish", tx=tx)
    return dict(**route, status="completed")


def summary(message: Record, confirm: str) -> Record:
    """Safe for a terminal. The confirmation itself never enters Telegram."""
    payload = message["payload"]
    group = payload["group"]
    native = payload.get("native", {})
    budget = group.get("budget") or {}
    names = list(payload.get("names", [])) or [r["name"] for r in native.get("traffic", {}).values()]
    return dict(**message["route"], status="plan", confirm=confirm, key=payload.get("key", ""),
                label=names[0] if names else "", profiles=len(group["refs"]),
                wg_awg=len(native.get("wg", {})), openvpn=len(native.get("ovpn", {})),
                vless=len(payload.get("names", [])), speed=group.get("speed"),
                quota=budget.get("limit", 0), used=budget.get("used", 0),
                until=(group.get("access") or {}).get("until"),
                paused=bool((group.get("access") or {}).get("paused")),
                page=bool(group.get("share")), devices=len(group.get("devices", {})),
                telegram=bool(payload["telegram"].get("binding")))


def pending(source: Node, destination: Node, client: str, *, approval: str = "") -> Record:
    left, right = source("status"), destination("status")
    route = dict(client=client, source=left["server"], destination=right["server"])
    if (left["phase"] not in (*SENDING, "restoring") or left["route"] != route
            or left["server"] == right["server"]):
        raise ValueError("Нет незавершённого переноса по этому маршруту")
    message = _resume(source, left, route)
    if approval and approval != left["tx"] and approval != plan_digest(message):
        raise PlanChanged("Подтверждение относится к другому переносу")
    # Once prepared, recovery is pinned to every byte of the journal.
    result = summary(message, left["tx"])
    if right["tx"] == left["tx"] and right["route"] == route:
        if right["phase"] == "received" and left["phase"] == "withdrawn":
            return dict(result, status="finish")
        if right["phase"] in ("returning", "cancelled"):
            return dict(result, status="restore")
        if right["phase"] == "incoming" and left["phase"] == "withdrawn":
            return dict(result, status="resume")
    elif (right["phase"] in IDLE and right["tx"] == message["previous"][1]
          and left["phase"] in SENDING):
        return dict(result, status="resume")
    raise ValueError("Журналы серверов расходятся. Не активируйте копию вручную")


def rollback(source: Node, destination: Node, client: str, tx: str,
             authorize: Callable[[], None]) -> Record:
    """Reclaim only after the locked receiver has durably fenced this transaction."""
    plan = pending(source, destination, client)
    if plan["confirm"] != tx or plan["status"] not in ("resume", "restore"):
        raise ValueError("Нельзя вернуть старую копию. Сверьте квитанции")
    message = source("resume", tx=tx)
    authorize()
    destination("abort", message=message, tx=tx)
    receipt = destination("status")
    if receipt != dict(server=plan["destination"], phase="cancelled", tx=tx, route=message["route"]):
        raise ValueError("Приёмник не подтвердил снятие доступа")
    authorize()
    source("restore", tx=tx, message=receipt)
    return dict(**message["route"], status="rolled-back")
