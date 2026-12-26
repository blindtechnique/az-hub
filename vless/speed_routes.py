"""VLESS speed routes, assigned exclusively to known UUID pairs."""
from collections.abc import Callable, Iterable
import fcntl
import json
import time
from typing import IO, Any

from access_policy import Config
import network as net
import profiles as p
from subscription_links import device_ref
from xray_runtime import Api


def speed_lock(lock: IO[Any], timeout: float = 5.0) -> None:
    """Wait out a periodic sync without waiting indefinitely under Hub locks."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            left = deadline - time.monotonic()
            if left <= 0:
                raise
            time.sleep(min(left, 0.1))


def speed_outbounds(out: list[Config], api: Api) -> None:
    def current() -> dict[str, Config]:
        return {o["tag"]: o for o in json.loads(api("lso"))["outbounds"]}

    installed = current()
    missing = [o for o in out if o["tag"] not in installed]
    if missing:
        api("ado", "stdin:", data=json.dumps(dict(outbounds=missing)))
        installed = current()
    for expected in out:
        actual = installed.get(expected["tag"], {})
        p.require(actual.get("senderSettings", {}).get("via") == expected["sendThrough"]
                  and actual.get("proxySettings", {}).get("_TypedMessage_") == "xray.proxy.freedom.Config",
                  "Не подтверждён исходящий адрес Xray")


def apply(c: Config, server: Config, marker: Config, requested: Iterable[str], *, boot: bool,
          speed_refs: Callable[[], set[str]], speed_outbounds: Callable[[list[Config]], None],
          api: Api, current_run: Callable[[], str]) -> None:
    """Only steer proven UUID pairs. Never match a public IP or a display name."""
    owner = json.loads(net.OWNER.read_bytes())
    users = {device_ref(u): name for name, u in c["users"].items()}
    requested_refs = set(requested)
    p.require(requested_refs <= users.keys(), "Профиль VLESS изменился")
    known = owner.get("speed_slots", {})
    wanted = (requested_refs | known.keys()) & users.keys()
    if boot:
        available = max(0, 252 - len(known))
        wanted.update(sorted((speed_refs() & users.keys()) - known.keys())[:available])
    old = owner.get("speed_active", {})
    if not wanted and not old:
        return
    p.require("RoutingService" in server["api"]["services"], "Обновите модуль VLESS")
    net.speed_addresses(c, owner, wanted)
    active = {ref: users[ref] for ref in sorted(wanted)}
    invocation = marker["invocation"]
    if old == active and owner.get("speed_run") == invocation:
        return
    template = {o["tag"]: o for o in server["outbounds"]}
    rules = list(server["routing"]["rules"])
    tags = [i["tag"] for i in server["inbounds"]]
    routes, out = [], []
    for ref, name in active.items():
        slot = owner["speed_slots"][ref]
        for mode in p.MODES:
            tag = f"azhub-{slot}-{mode}"
            out.append(dict(template[mode], tag=tag, sendThrough=p.addr(c, mode, slot)))
            routes.append(p.rule(tag, inboundTag=tags, user=[f"regexp:^{name}@{mode}$"]))
    # Add new freedom handlers before changing routes. Retain the resolver and
    # fallback rules verbatim. Existing connections never have to be recycled.
    speed_outbounds(out)
    rules[1:1] = routes
    api("adrules", "stdin:", data=json.dumps(dict(routing=dict(rules=rules))))
    actual = [r["tag"] for r in json.loads(api("lsrules"))["rules"]]
    p.require(actual == [r["outboundTag"] for r in rules], "Не подтверждены маршруты скорости Xray")
    p.require(current_run() == invocation, "Сменился запуск Xray")
    owner.update(speed_active=active, speed_run=invocation)
    net.save_owner(owner, "ready")
