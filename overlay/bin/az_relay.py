"""Controller-side catalogue of relay-only hosts and validated origin inventory."""
from __future__ import annotations

import os
from pathlib import Path
import re
import time
from typing import Any

import az_identity
import az_nodes as nodes
import az_nodes_admin as admin
import az_nodes_groups as groups
import az_nodes_join as join
import az_relay_stream as stream
from az_nodes import require

Record = dict[str, Any]
CATALOG = nodes.CONTROL / "relays.json"
VPN = ("tcp", "udp", "wg", "vless")


def catalog(root: Path) -> Record:
    path = root / CATALOG
    if not os.path.lexists(path):
        return {}
    rows = nodes.read_private(path)
    require(len(rows) <= nodes.MAX_NODES)
    for key, row in rows.items():
        az_identity.checked(key, (4,))
        require(type(row) is dict and row.keys() == {"name", "source", "target", "host", "port", "key", "observe"}
                and row["observe"] is False and re.fullmatch(nodes.NAME, row["name"])
                and re.fullmatch(join.TAG, row["key"]) and az_identity.checked(row["source"], (4,))
                and stream.ip(row["host"]) != stream.ip(row["target"])
                and type(row["port"]) is int and 1 <= row["port"] <= 65535)
    require(len({i["key"] for i in rows.values()}) == len(rows))
    return rows


def allowed(root: Path, data: Record, scope: nodes.Scope, server: str) -> bool:
    return server in scope.visible and admin.permitted(root, data, scope, server)


def inventory(root: Path) -> Record:
    import az_ingress
    import az_mtproxyl as proxy
    import az_mt_selfmask as mask
    ports, _ = az_ingress.inventory(root, False)
    active: Record = {key: numbers for key, numbers in ports.items() if numbers}
    status = "absent"
    if proxy.present(root):
        try:
            info, previous = proxy._check(root, confirming=True)
            require(info.revision == previous)
            settings = mask._settings(root)
            doc = proxy.tomllib.loads(proxy._read(root / info.config).decode())
            public = doc["general"].get("links", {}).get("public_port", info.port)
            backend = int(settings.get("SELFMASK_NGINX_BACKEND_PORT", "8444"))
            enabled = settings.get("SELFMASK_ENABLED", "false") == "true"
            require(type(public) is int and 1 <= public <= 65535
                    and (not enabled or backend not in (info.port, public)))
            if root == Path("/") and info.service != proxy.DOCKER:
                require(("tcp", info.port) in az_ingress.listeners(False)[0])
            require(proxy._inspect(root).revision == previous)
            active["mt"] = [public]
            if public != info.port:
                active["mt_to"] = info.port
            status = "selfmask" if enabled else "proxy"
        except (ValueError, KeyError, TypeError, OSError, AttributeError):
            status = "unverified"
    via = az_ingress.policy(root)["current"]["relay"]
    return dict(ports=active, mt=status, published=via)


def verify_inventory(result: Record) -> None:
    import az_entrypoints as entry
    require(result.keys() == {"ports", "mt", "published"}
            and result["mt"] in ("absent", "proxy", "selfmask", "unverified"))
    ports = result["ports"]
    require(type(ports) is dict and ("mt" in ports) == (result["mt"] in ("proxy", "selfmask")))
    # Resolve cross-protocol collisions only for the selected subset.
    stream.sockets({k: p for k, p in ports.items() if k not in ("mt", "mt_to")})
    stream.sockets({k: p for k, p in ports.items() if k not in VPN})
    entry.validate(dict(relay=result["published"], since=0, exclude=""))


def ask(root: Path, data: Record, server: str, item: Record, **request: Any) -> Record:
    identity = dict(server=server, source=item["source"], target=item["target"], port=item["port"],
                    controller=data["local"], tag=item["key"])
    command = nodes.peer(root, server, item).command()
    command[-1] = "az-hub-relay-v1"
    with nodes.move.pipe.connection(command, nodes.Reader) as call:
        response = call("relay", body=dict(identity=identity, request=request))
    require(response.keys() == {"identity", "result"} and response["identity"] == identity)
    answer = response["result"]
    require(type(answer) is dict)
    if request["op"] in ("status", "apply"):
        require(answer.keys() == {"revision", "ports", "previous", "ready"}
                and re.fullmatch("[a-f0-9]{32}", answer["revision"]) and type(answer["ready"]) is bool)
        stream.sockets(answer["ports"])
        if answer["previous"] is not None:
            stream.sockets(answer["previous"])
    return answer


def accept(root: Path, text: str, invitation: Record, approve: Any) -> bool:
    tag, server, host, port, pub, target = join.unpack(text, 6)
    az_identity.checked(server, (4,))
    directory = join.folder(root, tag)
    data = nodes.load(root)
    source = invitation["relay_for"]
    scope = nodes.scope(root, data, invitation["actor"])
    require(tag == invitation["tag"] and join.fresh(invitation["expires"])
            and scope.epoch == invitation["scope"] and allowed(root, data, scope, source)
            and server not in data["nodes"] and stream.ip(host) != stream.ip(target)
            and type(port) is int and 1 <= port <= 65535)
    item = dict(name=invitation["name"], host=host, port=port, key=tag, target=target,
                source=source, observe=False)
    pin = (host if port == 22 else f"[{host}]:{port}") + " " + join.public(pub) + "\n"
    if not approve("Подключить ретранслятор " + item["name"], [
            f"Вход и SSH · {host} · SSH-порт {port}", "ID · " + server,
            "VPN · " + data["nodes"][source]["name"] + " · " + target,
            "Проверьте адрес VPN. Разрешено только управление правилами отдельного nginx-stream.",
            "Порты откроются после выбора и подтверждения. Ссылки и DNS останутся прежними."]):
        return False
    with nodes.exclusive(root), groups.audit(root, 0):
        rows = catalog(root)
        require(nodes.load(root) == data and nodes.read_private(root / join.PENDING) == invitation
                and join.fresh(invitation["expires"]) and nodes.scope(root, data, scope.actor) == scope
                and join.identity(root) == (invitation["owner"], invitation["bot"])
                and allowed(root, data, scope, source) and server not in rows and len(rows) < nodes.MAX_NODES
                and all(r["host"] != host and r["key"] != tag for r in (*rows.values(), *data["nodes"].values())))
        known = directory / "known_hosts"
        if known.exists():
            require(known.read_text() == pin)
        else:
            with known.open("x") as out:
                out.write(pin)
        require(ask(root, data, server, item, op="enrol") == {"enrolled": True})
        rows[server] = item
        nodes.write_private(root / CATALOG, rows)
        (root / join.PENDING).unlink()
    return True


def select(available: Record, keys: tuple[str, ...]) -> Record:
    choices = {"openvpn": ("tcp", "udp"), "wg": ("wg",), "vless": ("vless",), "mt": ("mt", "mt_to")}
    result = {k: available[k] for key in keys for k in choices[key] if k in available}
    stream.sockets(result)
    return result


def check_ports(item: Record, inventory: Record, wanted: Record) -> None:
    stream.sockets(wanted)
    if any(v != inventory["ports"].get(k) for k, v in wanted.items()) or (
            "mt" in wanted and inventory["ports"].get("mt_to") != wanted.get("mt_to")):
        raise stream.Refused("stale")
    via = inventory["published"]
    if via and via["host"] == item["host"]:
        if any(set(ports) - set(wanted.get(k, [])) for k, ports in via["ports"].items()):
            raise stream.Refused("published")


def update(root: Path, data: Record, scope: nodes.Scope, server: str, item: Record, plan: Record) -> Record:
    with nodes.exclusive(root):
        groups.owner(root, data, scope)
        require(catalog(root).get(server) == item and time.time() < plan["expires"])
        current = admin.request(root, data, scope, item["source"], "relay-ports")
        if current != plan["origin"]:
            raise stream.Refused("stale")
        check_ports(item, current, plan["ports"])
        groups.owner(root, data, scope)
        with groups.audit(root, scope.actor):
            answer = ask(root, data, server, item, op="apply", revision=plan["revision"],
                         ports=plan["ports"], expires=plan["expires"], proof=plan["proof"])
            require(answer["ports"] == plan["ports"] and answer["ready"]
                    and answer["revision"] == plan["proof"][:32])
    return answer


def detach(root: Path, data: Record, scope: nodes.Scope, server: str, item: Record) -> None:
    with nodes.exclusive(root):
        groups.owner(root, data, scope)
        rows = catalog(root)
        require(rows[server] == item and all(r["key"] != item["key"] for r in data["nodes"].values()))
        directory = join.folder(root, item["key"])
        require(directory.resolve(strict=True) == directory)
        with groups.audit(root, scope.actor):
            require(ask(root, data, server, item, op="detach") == {"detached": True})
            del rows[server]
            nodes.write_private(root / CATALOG, rows)
            for name in ("identity", "identity.pub", "known_hosts"):
                (directory / name).unlink(missing_ok=True)
            directory.rmdir()
