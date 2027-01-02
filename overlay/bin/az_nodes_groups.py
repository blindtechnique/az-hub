"""Controller-only policy. An assignment never grants VPN access or rewrites an existing card."""
from __future__ import annotations

from copy import deepcopy
import hashlib
from pathlib import Path
import time
from typing import Any

import az_approval
import az_audit
import az_identity
import az_nodes as nodes
import az_nodes_admin as admin
import az_recovery_control as recovery
import az_reserve as reserve
from az_share_files import public_ip

Record = dict[str, Any]
require = nodes.require


class RemovalBlocked(ValueError):
    """Only trusted, local explanations may be shown in a Telegram preview."""


def dial_address(allocation: str) -> str:
    # Never substitute the administrative SSH host or guess from multiple IPs.
    ips = {pair.split("=")[-1] for pair in allocation.split(",")}
    if len(ips) == 1:
        try:
            return public_ip(ips.pop())
        except ValueError:
            return ""
    return ""


def owner(root: Path, data: Record, scope: nodes.Scope) -> None:
    if not scope.owner or nodes.load(root) != data or nodes.scope(root, data, scope.actor) != scope:
        raise PermissionError
    if scope.actor and "components" in az_approval.enabled(az_approval.policy(root)):
        raise az_approval.ApprovalRequired("Для изменения настроек откройте az-hub --nodes через SSH.")


def audit(root: Path, actor: int, name: str = "nodes-config", key: str = "") -> Any:
    return (az_audit.action(root, actor, name, key or None) if actor
            else az_audit.console(root, name, key or None))


def members(root: Path, server: str) -> list[Record]:
    return [r for r in recovery.jobs(root).values() if r["phase"] != "revoked"
            and server in (r["route"]["source"], r["route"]["destination"])]


def default(data: Record, source: str) -> str:
    return next((s for s, item in data["nodes"].items() if item["primary"] == source and item["inherit"]), "")


def probe(root: Path, data: Record, src: str, dst: str) -> Record:
    items = data["nodes"]
    require(src != dst and not items[src]["primary"] and items[dst]["primary"] in ("", src)
            and all(s in nodes.servers(root, data) and not items[s]["observe"]
                    and not nodes.quarantined(root, s) for s in (src, dst))
            and not any(i["primary"] == dst for i in items.values()))
    with nodes.endpoints(root, data, src, dst) as (left, right):
        require(all(call("status")["phase"] in nodes.move.protocol.IDLE for call in (left, right)))
        if not (root / nodes.ENABLED).is_file():
            return dict(ready=False, address="", reason="Включите управляющую службу через az-hub --nodes.")
        if right("dr-available", client=src) != {"available": True}:
            return dict(ready=False, address="", reason="На резерве настройте доверие к основному VPS через az-hub --nodes.")
        address = ""
        if admin.permitted(root, data, nodes.scope(root, data, 0), src):
            try:
                reply = right("dr-address", client=src)
                if reply.get("address"):
                    address = public_ip(reply["address"])
            except (nodes.move.pipe.Refused, ValueError):
                # Older receivers can still store sealed snapshots.
                address = ""
        return dict(ready=True, address=address, reason="")


def configure(root: Path, data: Record, scope: nodes.Scope, src: str, dst: str,
              inherit: bool, dial: str, *, unlink: bool = False) -> None:
    with nodes.exclusive(root):
        owner(root, data, scope)
        require(src in scope.visible and dst in scope.visible)
        state = probe(root, data, src, dst)
        updated = deepcopy(data)
        item = updated["nodes"][dst]
        if unlink:
            require(item["primary"] == src and not members(root, dst) and not inherit and not dial)
            item.update(primary="", inherit=False, dial="")
        else:
            require((not inherit or state["ready"]) and (not dial or dial == state["address"]))
            if inherit:
                for other in updated["nodes"].values():
                    if other["primary"] == src:
                        other["inherit"] = False
            item.update(primary=src, inherit=inherit, dial=dial)
        owner(root, data, scope)
        with audit(root, scope.actor):
            nodes.save_locked(root, updated)


def removal(root: Path, data: Record, scope: nodes.Scope, server: str) -> list[str]:
    return removal_state(root, data, scope, server)[0]


def removal_state(root: Path, data: Record, scope: nodes.Scope, server: str) -> tuple[list[str], bool]:
    import az_relay
    owner(root, data, scope)
    require(server in scope.visible and server != data["local"])
    if any(item["source"] == server for item in az_relay.catalog(root).values()):
        raise RemovalBlocked("Сначала отключите ретранслятор этого VPN в разделе «Ретрансляторы».")
    item = data["nodes"][server]
    if nodes.quarantined(root, server) or members(root, server):
        raise RemovalBlocked("Сервер участвует в восстановлении или хранит копии. Сначала завершите резервирование.")
    if nodes.links(data, server):
        raise RemovalBlocked("Сначала снимите назначение в разделе «Резервирование».")
    try:
        row = nodes.read_node(root, data, server)
    except (OSError, nodes.move.pipe.Uncertain) as exc:
        from az_nodes_monitor import last
        if scope.actor or last(root, data).get(server, {}).get("pending"):
            raise RemovalBlocked("Нет связи. Проверьте VPS. Для уже отключённого сервера используйте консоль управления.") from exc
        row = None
    if row and row["phase"] not in nodes.move.protocol.IDLE:
        raise RemovalBlocked("Сначала завершите перенос карточки.")
    status = ("Карточек на VPS · " + str(len(row["cards"])) if row
              else "Нет связи. Состояние переноса неизвестно. Убрать только из списка, если управление уже отключено на VPN.")
    lines = ["Удалить из управления · " + item["name"], status,
             "Конфиги, ссылки, права, квоты и трафик останутся на сервере. Службы VPN не останавливаются.",
             "Общий бот и мониторинг потеряют доступ к этому VPS."]
    if item["portal"]:
        lines.append("Его карточки исчезнут из общего /my. Привязки на самом VPS сохранятся.")
    if nodes.managed(item):
        lines.append("Удалится только выделенный ключ этой пары. На доступном VPN отключится управление от этого бота.")
    else:
        lines.append("Внешние ключи SSH останутся без изменений.")
    return lines, row is not None


def remove(root: Path, data: Record, scope: nodes.Scope, server: str, preview: list[str]) -> bool:
    """Revoke this invitation only. Never uninstall the VPN or delete customer data."""
    with nodes.exclusive(root):
        lines, online = removal_state(root, data, scope, server)
        require(lines == preview)
        updated = deepcopy(data)
        item = updated["nodes"].pop(server)
        private = None
        if nodes.managed(item):
            require(all(i["key"] != item["key"] for i in updated["nodes"].values()))
            private = nodes.peer(root, server, item).identity
            require(private.resolve() == private)
        owner(root, data, scope)
        clean = online or not private
        with audit(root, scope.actor):
            if private and online:
                # If the last reply is lost, keep the registration. Only root
                # can explicitly forget an already disconnected peer afterwards.
                result = admin.request(root, data, scope, server, "unmanage",
                                       controller=data["local"], tag=item["key"])
                require(result["detached"] is True)
                clean = result["clean"] is True
            nodes.save_locked(root, updated)
            if private:
                try:
                    private.unlink(missing_ok=True)
                    nodes.agent.sync_dir(private.parent)
                except OSError:
                    return False
    return clean


def publish(root: Path, actor: int, params: Record) -> Record:
    """Only on the managed primary. Store a rendering preference, never a new service account."""
    require(params.keys() == {"client", "key", "destination", "ip"})
    dest = az_identity.checked(params["destination"], (4,))
    ip = params["ip"]
    require(dest != az_identity.server_id(root) and (ip == "" or public_ip(ip)))
    agent = nodes.agent
    with agent.locked(root):
        admin.writable(root, actor)
        key, group, names = agent.selection(root, params["client"])
        require(key == params["key"])
        previous = group.get("reserve_dial", {})
        require(not previous or previous["destination"] == dest)
        path = root / agent.hub.STORE
        entries = agent.hub.load(path)
        require(entries[key] == group)
        if ip:
            users = agent.vless.export(root, names)["users"] if names else {}
            ids = sorted(hashlib.sha256(user[m].encode()).hexdigest() for user in users.values()
                         for m in ("az", "vpn") if user.get(m) and not user.get("subscription_points"))
            refs = sorted(r["ref"] for r in agent.native_rows(root, group) if r["source"] == "openvpn")
            if not (ids or refs):
                return {"published": False}
            group["reserve_dial"] = dict(client=params["client"], destination=dest, ip=ip, ids=ids, refs=refs)
        else:
            group.pop("reserve_dial", None)
        changed = entries[key] != group
        if changed:
            with audit(root, actor, "card-protect", key):
                admin.writable(root, actor)
                entries[key] = group
                agent.hub.save(path, entries)
                agent.sync_dir(path.parent)
        return {"published": bool(ip), "changed": changed}


def protect(root: Path, data: Record, scope: nodes.Scope, src: str, dst: str, client: str, key: str,
            *, dial: str = "", reset_dial: bool = False) -> bool:
    """Queue only this approved identity. Synchronize before publishing any optional endpoint."""
    with nodes.exclusive(root), audit(root, scope.actor, "card-protect", key):
        recovery.enrol(root, data, scope, src, dst, client, key)
    recovery.refresh(root, client)
    with nodes.exclusive(root):
        reserve.permission(root, data, scope, src, dst)
        row = recovery.jobs(root)[client]
        require(row["route"] == dict(source=src, destination=dst, client=client)
                and row["key"] == key and recovery.fresh(row, time.time()))
        if not dial and not reset_dial:
            return False
        require(dial == data["nodes"][dst]["dial"] and (not dial or probe(root, data, src, dst)["address"] == dial))
        result = admin.request(root, data, scope, src, "dial", client=client, key=key, destination=dst, ip=dial)
        require(type(result.get("published")) is bool)
    if result.get("changed") or result["published"]:
        recovery.refresh(root, client)
        require(recovery.fresh(recovery.jobs(root)[client], time.time()))
    return result["published"]


def release(root: Path, data: Record, scope: nodes.Scope, selected: Record) -> None:
    """Keep the live card, remove only its inactive replica. A lost reply is retryable."""
    route = selected["route"]
    src, dst, client = route["source"], route["destination"], route["client"]
    with nodes.exclusive(root):
        reserve.permission(root, data, scope, src, dst)
        table = recovery.jobs(root)
        row = table[client]
        require(row["generation"] == selected["generation"] and row["route"] == route
                and row["phase"] in ("pending", "sealed", "blocked", "releasing"))
        with audit(root, scope.actor, "card-protect", row["key"]):
            with nodes.endpoints(root, data, src, dst) as (left, right):
                source = left("dr-read", client=client)["payload"]
                require(source["key"] == row["key"] and source["group"]["client_id"] == client)
                receipt = right("dr-status", client=client)
                if receipt:
                    recovery.check_status(receipt, route)
                    require(receipt["phase"] in ("sealed", "blocked") and receipt["key"] == row["key"]
                            and (receipt["generation"] == row["generation"] or row["phase"] == "pending"))
                else:
                    require(row["phase"] in ("pending", "releasing"))
            if source["group"].get("reserve_dial"):
                admin.request(root, data, scope, src, "dial", client=client, key=row["key"], destination=dst, ip="")
            reserve.permission(root, data, scope, src, dst)
            if receipt:
                row.update(phase="releasing", generation=receipt["generation"])
                nodes.write_private(root / recovery.JOBS, table)
                with nodes.endpoints(root, data, src, dst) as (left, right):
                    require(left("dr-read", client=client)["payload"]["key"] == row["key"])
                    require(right("dr-release", client=client, tx=receipt["generation"]) == {"released": True})
                    require(right("dr-status", client=client) == {})
            del table[client]
            nodes.write_private(root / recovery.JOBS, table)
