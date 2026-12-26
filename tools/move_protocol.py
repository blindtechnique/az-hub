"""Controller for one offline transfer. Both registry locks span the conversation."""
import hashlib
import json
from typing import Any, Callable

Record = dict[str, Any]
Node = Callable[..., Record]
IDLE = ("ready", "sent", "received", "cancelled")


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def reserve_openvpn(source: Node, destination: Node, client: str) -> Record:
    """Only disable the selected CNs on an isolated, not-yet-serving peer."""
    left, right = source("status"), destination("status")
    if left["server"] == right["server"] or left["phase"] not in IDLE or right["phase"] not in IDLE:
        raise ValueError("Нужны разные ВМ без незавершённых переносов")
    route = dict(client=client, source=left["server"], destination=right["server"])
    msg = dict(route=route, **source("certificates", client=client))
    destination("reserve", message=msg, tx=digest(msg))
    return dict(**route, status="reserved", openvpn=len(msg["rows"]))


def transfer(source: Node, destination: Node, client: str, confirm: str = "") -> Record:
    left, right = source("status"), destination("status")
    if left["server"] == right["server"]:
        raise ValueError("Узлы должны иметь разные ID")
    route = dict(client=client, source=left["server"], destination=right["server"])
    if confirm and left["phase"] == "sent" and left["tx"] == confirm:
        if (right["phase"] != "received" or right["tx"] != confirm
                or left["route"] != route or right["route"] != route):
            raise ValueError("Этот перенос уже завершён. Проверьте актуальные назначения")
        return dict(**route, status="already-completed")

    if left["phase"] in ("outgoing", "withdrawn"):
        if not confirm or left["tx"] != confirm or left["route"] != route:
            raise ValueError("Завершите начатый перенос по исходному подтверждению")
        message = source("resume", tx=confirm)
    else:
        if right["phase"] not in IDLE or left["phase"] == "incoming":
            raise ValueError("Сначала завершите предыдущий перенос")
        payload = source("read", client=client)
        message = dict(route=route, previous=[left["tx"], right["tx"]], payload=payload)

    tx = digest(message)
    if confirm and tx != confirm:
        raise ValueError("Данные или направление переноса изменились. Сформируйте план заново")
    payload = message["payload"]
    complete = right["phase"] == "received" and right["tx"] == tx
    if complete:
        if left["phase"] != "withdrawn" or right["route"] != route:
            raise ValueError("Конфликт квитанций переноса")
    else:
        destination("check", message=message, tx=tx)
    if not confirm:
        group = payload["group"]
        native = payload.get("native", {})
        return dict(**route, status="plan", confirm=tx, profiles=len(group["refs"]),
                    wg_awg=len(native.get("wg", {})), openvpn=len(native.get("ovpn", {})),
                    vless=len(payload.get("names", [])), speed=group.get("speed"),
                    quota=group.get("budget", {}).get("limit", 0),
                    devices=len(group.get("devices", {})), telegram=bool(payload["telegram"].get("binding")),
                    used=group.get("budget", {}).get("used", 0))
    if left["phase"] not in ("outgoing", "withdrawn"):
        source("prepare", message=message, tx=tx)
    # The source keeps the durable recovery copy until the destination has
    # published and verified the card. Never compensate on a lost SSH reply.
    if complete:
        # A lost receive response leaves only source cleanup. Its credentials
        # may have expired since admission, so supply the matching receipt.
        source("finish", tx=tx, message=right)
    else:
        source("withdraw", tx=tx)
        destination("receive", message=message, tx=tx)
        source("finish", tx=tx)
    return dict(**route, status="completed")
