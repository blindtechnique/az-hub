"""Root-only, offline single-card transfer agent for two isolated lab VMs.

Never send a payload to a terminal. The paired controller runs both endpoints
over pinned local SSH transports and holds both registry writers throughout.
"""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from typing import Any

if __name__ == "__main__":
    sys.path[:0] = [str(Path(__file__).resolve().parent), "/opt/antizapret-awg"]

import az_clients as hub
import az_identity
import az_incy
import az_move_native_traffic as native_traffic
import az_move_ovpn as ovpn
import az_move_telegram as telegram
import az_move_wg as wg
import az_move_traffic as traffic
import az_move_vless as vless
import az_mt_store as mt
import az_quota
import az_share
from move_protocol import IDLE, digest

Record = dict[str, Any]
LIVE = Path("/")
LIMIT = 16 * 1024**2


class Conflict(ValueError):
    """Only these explicit, credential-free messages cross the SSH boundary."""


def require(condition: object, message: str = "Состояние изменилось. Проверьте незавершённый перенос") -> None:
    if not condition:
        raise Conflict(message)


def maintenance() -> None:
    units = ["awg-bot.service", "az-awg-update.service", *(
        f"{unit}.{kind}" for unit in ("awg-stats", "az-hub-access", "awg-expire")
        for kind in ("service", "timer"))]
    result = subprocess.run(["systemctl", "show", "-p", "ActiveState", "--value", *units],
                            capture_output=True, text=True, timeout=10, check=True)
    require(result.stdout.split() == ["inactive"] * len(units),
            "Остановите на стенде бот, сбор статистики, сверку доступа и удаление по сроку")
    require(not subprocess.check_output(["ip", "netns", "exec", "az-vless", "ss", "-tnH",
                                         "state", "established"], timeout=8).strip(),
            "Для автономного переноса завершите подключения VLESS на стенде")


def sync_dir(folder: Path) -> None:
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def journal_path(root: Path) -> Path:
    return root / "var/lib/az-hub/card-move.json"


def journal(root: Path) -> Record:
    path = journal_path(root)
    require(path.resolve() == path and not path.is_symlink())
    if not path.exists():
        return dict(phase="ready", tx="", route={})
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
            and meta.st_nlink == 1 and not meta.st_mode & 0o077 and meta.st_size < LIMIT)
    data = json.loads(path.read_bytes())
    require(data["phase"] in ("outgoing", "withdrawn", "incoming", "sent", "received", "cancelled"))
    if data["phase"] in ("outgoing", "withdrawn"):
        require(digest(data["message"]) == data["tx"] and data["route"] == data["message"]["route"])
    return data


def write_journal(root: Path, phase: str, message: Record) -> None:
    path = journal_path(root)
    data = dict(phase=phase, route=message["route"], tx=digest(message))
    if phase in ("outgoing", "withdrawn"):
        data["message"] = message
    raw = json.dumps(data, separators=(",", ":")).encode()
    require(len(raw) < LIMIT - 1024, "Карточка превышает допустимый размер")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
            os.replace(tmp, path)
            sync_dir(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def page_base(root: Path, group: Record) -> str:
    grant = group.get("share")
    if not grant:
        return ""
    require(az_share.preferences(root).get("enabled", True), "Проверьте доступность страницы подключения")
    return az_share.settings(root, bool(grant.get("standalone")))[0]


def check_local_proxy(root: Path, client: str) -> None:
    # The transport does not migrate Telemt credentials or policy. A binding on
    # the receiver would become active again when the same client UUID appears.
    require(not os.path.lexists(root / mt.PENDING), "Сначала завершите операцию MTProxyL")
    rows = mt.bindings(mt.read(root, mt.BINDINGS))
    require(all(row["client"] != client for row in rows.values()),
            "Карточка связана с MTProxyL. Проверьте доступ и отвяжите прокси перед переносом")


def selection(root: Path, client: str) -> tuple[str, Record, list[str]]:
    az_identity.checked(client)
    check_local_proxy(root, client)
    groups = hub.load(root / hub.STORE)
    inventory = hub.inspect(root)
    require(not inventory["issues"], "Проверьте инвентаризацию клиентов")
    keys = [k for k, g in groups.items() if g["client_id"] == client]
    require(len(keys) == 1, "Нужна зарегистрированная карточка с указанным ID")
    key = keys[0]
    group = groups[key]
    card = hub.cards(inventory, groups).get(key)
    require(card and not card["missing"] and not group.get("retired") and not group.get("deleting"),
            "Карточка неполна или ожидает удаления")
    require(all(p["source"] in ("vless", "openvpn") or "/" in p["source"] for p in card["profiles"]),
            "Неизвестный тип профиля в карточке")
    names = sorted(p["name"] for p in card["profiles"] if p["source"] == "vless")
    require(names, "Для переноса нужна карточка с VLESS")
    return key, group, names


def native_rows(root: Path, group: Record) -> list[Record]:
    refs = set(group["refs"])
    return [r for r in hub.inspect(root)["records"] if r["ref"] in refs and r["source"] != "vless"]


def verify_scope(p: Record) -> set[str]:
    """Cross-check the manifests before any adapter may mutate files or history."""
    group = p["group"]
    users = p["vless"]["users"]
    require(sorted(users) == p["names"] and users)
    refs = {hub.fingerprint("vless", [u["az"], u["vpn"]]) for u in users.values()}
    require(len(refs) == len(users))
    if "native" in p:
        native = p["native"]
        peers, certs, meters = native["wg"], native["ovpn"], native["traffic"]
        require(set(peers).isdisjoint(certs) and set(meters) == set(peers) | set(certs))
        require(refs.isdisjoint(meters))
        for ref, row in meters.items():
            origin = peers[ref] if ref in peers else certs[ref]
            require(row["name"] == origin["name"] and row["source"] == origin.get("source", "openvpn")
                    and row["public"] == origin.get("public", ""), "Счётчик не принадлежит профилю")
        refs.update(meters)
        ovpn.verify_access(certs, hub.profile_access(group, "openvpn"))
    require(len(refs) == len(group["refs"]) and set(group["refs"]) == refs)
    if hub.needs_speed(group):
        hub.speed_module().desired(group)
    return refs


def runtime(root: Path, p: Record, *, receiving: bool) -> None:
    """Apply the native ACL and only this card's queues under the existing registry lock."""
    if root != LIVE or not (p.get("native") or hub.needs_speed(p["group"])):
        return
    import az_access
    import az_ovpn_speed
    import az_queues

    key = p["key"]
    groups = hub.load(root / hub.STORE)
    interfaces: dict[str, Any] = {}
    inventory = hub.inspect(root, interfaces=interfaces)
    require(not inventory["issues"])
    if p.get("native", {}).get("wg"):
        # Match az_access.sync without refreshing quotas or acquiring a second registry writer.
        policies = {ref: g for g in groups.values() for ref in g["refs"]}
        blocked = set()
        for row in inventory["records"]:
            owner = policies.get(row["ref"])
            if owner and "/" in row["source"]:
                disabled = hub.disabled_modes(owner, row)
                if hub.closed(owner) or set(disabled).intersection(hub.profile_modes(row)):
                    blocked.add(row["ref"])
        az_access.firewall(az_access.networks(interfaces, blocked))
    if not hub.needs_speed(p["group"]):
        return
    view = hub.cards(inventory, groups)
    certs = p.get("native", {}).get("ovpn", {})
    # OpenVPN can wait for learn-address. Query management outside the lock.
    snapshots = az_ovpn_speed.snapshots() if certs else {}
    with az_queues.network_lock():
        ovpn.retire_leases(certs, snapshots)
        az_ovpn_speed.refresh_limits(groups, view)
        failed = az_queues.sync(groups, view, interfaces, only={key})
        require(not failed, "Не удалось применить ограничение скорости карточки")
        if receiving and any(hub.speed_module().desired(p["group"])):
            targets = az_queues.selectors(view[key], interfaces, {})
            owner = hub.speed_module().queue_card(view[key], groups[key])
            require(az_queues.healthy(owner, targets), "Не подтверждены очереди скорости")
        else:
            require(not az_queues.file(key).exists(), "Остались очереди скорости")


def capture(root: Path, client: str, *, checkpoint: bool = False) -> Record:
    key, group, names = selection(root, client)
    rows = native_rows(root, group)
    if checkpoint:
        vless.checkpoint(root)
        if rows:
            native_traffic.checkpoint(root, rows)
        groups = hub.load(root / hub.STORE)
        if az_quota.account(root, {key: groups[key]}, hub.inspect(root)):
            hub.save(root / hub.STORE, groups)
        key, group, names = selection(root, client)
    profiles = vless.export(root, names)
    require(profiles)
    require(all(user.get("hub_access") == hub.profile_access(group, "vless") for user in profiles["users"].values()),
            "Сначала выполните сверку прав и квот VLESS с реестром")
    p: Record = dict(key=key, group=group, names=names, vless=profiles, page=page_base(root, group),
                     telegram=telegram.export(root, key, group), traffic=traffic.export(root, profiles["users"]))
    if rows:
        p["native"] = dict(wg=wg.export(root, [r for r in rows if "/" in r["source"]]),
                           ovpn=ovpn.export(root, [r for r in rows if r["source"] == "openvpn"]),
                           traffic=native_traffic.export(root, rows))
    verify_scope(p)
    return p


def page_tokens(group: Record) -> set[str]:
    """Reserve subscription and download URLs, including disabled file formats."""
    grant = group.get("share")
    if not grant:
        return set()
    tokens = {grant["token"], az_incy.token(grant)}
    for item in grant["items"]:
        if "file" in item:
            tokens.add(item["file"])
            tokens.update(v["token"] for v in item.get("variants", {}).values())
            tokens.update(az_share.downloads(item, bool(grant.get("standalone")),
                                             group.get("wg_delivery", {}).get(item["ref"])))
    return tokens


def validate_target(root: Path, payload: Record, retry: bool) -> None:
    key, group, names = payload["key"], payload["group"], payload["names"]
    check_local_proxy(root, group["client_id"])
    groups = hub.load(root / hub.STORE)
    inventory = hub.inspect(root)
    require(not inventory["issues"], "Проверьте инвентаризацию назначения")
    current = groups.get(key)
    require(not current or (retry and current == group), "На втором узле уже есть такая карточка")
    refs = verify_scope(payload)
    taken_names = {name.casefold() for name in names}
    if native := payload.get("native"):
        taken_names.update(r["name"].casefold() for r in native["traffic"].values())
        wg.check(root, native["wg"], retry=retry)
        ovpn.check(root, native["ovpn"], retry=retry)
        native_traffic.check(root, native["traffic"], retry=retry)
    if root == LIVE and hub.needs_speed(group):
        import az_ovpn_speed
        import az_queues
        import az_vless_speed
        require(retry or not az_queues.file(key).exists(), "Конфликт очереди скорости")
        require(not (native and native["ovpn"]) or az_ovpn_speed.configured(),
                "Нужен обработчик скорости OpenVPN")
        if native and native["ovpn"]:
            for dev in az_ovpn_speed.TUNNELS:
                if (az_ovpn_speed.SERVER / (dev + ".conf")).exists():
                    az_ovpn_speed.active(dev)
        az_vless_speed.targets([{"ref": hub.fingerprint("vless", [u["az"], u["vpn"]]), "name": name}
                                for name, u in payload["vless"]["users"].items()], {}, preview=True)
    require(not group.get("deleting") and not group.get("retired"))
    tokens = page_tokens(group)
    resident_pages: set[str] = set()
    for other, g in groups.items():
        if other != key:
            occupied = page_tokens(g)
            require(refs.isdisjoint(g["refs"]) and tokens.isdisjoint(occupied)
                    and g["client_id"] != group["client_id"], "Совпадают ID, профили или адрес страницы")
            if not (g.get("share") or {}).get("standalone"):
                resident_pages.update(occupied)
    existing = hub.cards(inventory, groups)
    require(key not in existing or (retry and current == group), "Конфликт ключа карточки")
    az_identity.prepare({**groups, key: group})
    for row in inventory["records"]:
        if (row["name"] or "").casefold() in taken_names or row["ref"] in refs:
            require(retry and current == group and row["ref"] in refs, "На втором узле уже есть этот профиль")
    require(page_base(root, group) == payload["page"], "Не совпадает адрес страницы подключения")
    require(retry or not vless.export(root, names), "Профили уже активны на втором узле")
    # Standalone pages use /connect. Only shared /az routes compete with VLESS.
    incoming_pages = set() if (group.get("share") or {}).get("standalone") else tokens
    vless.check(root, names, payload["vless"], incoming_pages=incoming_pages, resident_pages=resident_pages)
    traffic.check_cursors(root, payload["vless"]["users"])
    hist = traffic.export(root, payload["vless"]["users"])
    require(not hist or (retry and hist == payload["traffic"]), "Конфликт истории трафика")
    grant = telegram.export(root, key, group)
    require(not grant or (retry and telegram.matches(grant, payload["telegram"])), "Конфликт привязки Telegram")
    telegram.verify(root, key, group, grant, payload["telegram"])


def registry(root: Path, payload: Record, add: bool) -> None:
    key, group = payload["key"], payload["group"]
    path = root / hub.STORE
    groups = hub.load(path)
    require(key not in groups or groups[key] == group, "Политика карточки изменилась")
    if add:
        groups[key] = group
    else:
        groups.pop(key, None)
    hub.save(path, groups)
    sync_dir(path.parent)


def matches(current: Record, planned: Record) -> bool:
    return (telegram.matches(current["telegram"], planned["telegram"])
            and current == dict(planned, telegram=current["telegram"]))


def verify_withdrawn(root: Path, p: Record, *, received: bool = False) -> None:
    require(not vless.export(root, p["names"]) and not traffic.export(root, p["vless"]["users"])
            and not telegram.export(root, p["key"], p["group"]) and p["key"] not in hub.load(root / hub.STORE))
    if native := p.get("native"):
        if received:
            wg.check_absent(root, native["wg"])
            ovpn.check_absent(root, native["ovpn"])
        else:
            wg.check(root, native["wg"])
            ovpn.check(root, native["ovpn"])
        require(native_traffic.absent(root, native["traffic"]))
    if root == LIVE and hub.needs_speed(p["group"]):
        import az_queues
        require(not az_queues.file(p["key"]).exists())


def withdraw(root: Path, data: Record) -> None:
    p = data["payload"]
    check_local_proxy(root, data["route"]["client"])
    users = p["vless"]["users"]
    if vless.export(root, p["names"]):
        # A previous controller may have disconnected after prepare. A fresh
        # sample must still match before the first destructive step.
        current = capture(root, data["route"]["client"], checkpoint=True)
        if not matches(current, p):
            # VLESS is always withdrawn first. If still fully present, no
            # withdrawal has begun and the old confirmation can be retired.
            write_journal(root, "cancelled", data)
            raise Conflict("Карточка или расход изменились. Сформируйте план заново")
    vless.replace(root, p["names"], p["vless"], {})
    if native := p.get("native"):
        ovpn.replace(root, native["ovpn"], {})
        wg.replace(root, native["wg"], {})
        native_traffic.replace(root, native["traffic"], {})
    traffic.replace(root, users, p["traffic"], {})
    telegram.replace(root, p["key"], p["group"], p["telegram"], {})
    registry(root, p, False)
    runtime(root, p, receiving=False)
    verify_withdrawn(root, p)
    write_journal(root, "withdrawn", data)


def receive(root: Path, data: Record) -> None:
    p = data["payload"]
    registry(root, p, True)
    traffic.replace(root, p["vless"]["users"], {}, p["traffic"])
    if native := p.get("native"):
        native_traffic.replace(root, {}, native["traffic"])
        wg.replace(root, {}, native["wg"])
        ovpn.verify_access(native["ovpn"], hub.profile_access(p["group"], "openvpn"))
        ovpn.replace(root, {}, native["ovpn"])
    vless.replace(root, p["names"], {}, p["vless"])
    runtime(root, p, receiving=True)
    telegram.replace(root, p["key"], p["group"], {}, p["telegram"])
    require(matches(capture(root, data["route"]["client"]), p), "Проверьте данные на узле назначения")
    write_journal(root, "received", data)


def request(root: Path, op: str, *, client: str = "", tx: str = "", message: Record | None = None) -> Record:
    node = az_identity.server_id(root)
    state = journal(root)
    phase = state["phase"]
    if op == "status":
        return dict(server=node, phase=phase, tx=state["tx"], route=state["route"])
    if op == "certificates":
        require(phase in IDLE)
        _, group, _ = selection(root, client)
        rows = [r for r in native_rows(root, group) if r["source"] == "openvpn"]
        require(rows, "В карточке нет сертификатов OpenVPN")
        # Verify the complete stock bundles locally. Send no private material.
        certs = ovpn.export(root, rows)
        return dict(rows=[{k: row[k] for k in ("ref", "name", "serial")} for row in rows],
                    compatibility=next(iter(certs.values()))["compatibility"])
    if op == "read":
        require(phase in IDLE)
        return capture(root, client)
    if op in ("withdraw", "finish", "resume"):
        require(phase in ("outgoing", "withdrawn") and tx == state["tx"] and state["route"]["source"] == node)
        if op == "resume":
            return state["message"]
        if op == "finish":
            require(phase == "withdrawn")
            if message is not None:
                require(message == dict(server=state["route"]["destination"], phase="received",
                                        tx=tx, route=state["route"]), "Конфликт квитанций переноса")
                verify_withdrawn(root, state["message"]["payload"], received=True)
            write_journal(root, "sent", state["message"])
        elif phase == "outgoing":
            withdraw(root, state["message"])
        else:
            verify_withdrawn(root, state["message"]["payload"])
        return {}
    if message is None or digest(message) != tx:
        raise Conflict("Не совпадает подтверждение")
    route = message["route"]
    if op == "reserve":
        require(phase in IDLE and node == route["destination"] and node != route["source"])
        az_identity.checked(route["client"])
        check_local_proxy(root, route["client"])
        rows = message["rows"]
        require(rows and all(g["client_id"] != route["client"] and set(g["refs"]).isdisjoint(
            r["ref"] for r in rows) for g in hub.load(root / hub.STORE).values()))
        require(message["compatibility"] == ovpn.server_context(root), "Не совпадают настройки серверов OpenVPN")
        ovpn.reserve(root, rows)
        return {}
    p = message["payload"]
    require(route["source"] != route["destination"] and route["client"] == p["group"]["client_id"])
    if op == "prepare":
        require(node == route["source"] and phase in IDLE
                and message["previous"][0] == state["tx"])
        require(capture(root, route["client"], checkpoint=True) == p,
                "Обновлены счётчики или права. Сформируйте план заново")
        write_journal(root, "outgoing", message)
    elif op in ("check", "receive"):
        retry = phase == "incoming" and state["tx"] == tx
        require(node == route["destination"] and (retry or
                (phase in IDLE and message["previous"][1] == state["tx"])))
        validate_target(root, p, retry)
        if op == "receive":
            write_journal(root, "incoming", message)
            receive(root, message)
    else:
        raise Conflict("Неизвестный шаг переноса")
    return {}


def serve() -> None:
    require(os.geteuid() == 0 and sys.flags.isolated)
    os.umask(0o077)
    with hub.writer(LIVE / hub.STORE):
        while line := sys.stdin.buffer.readline(LIMIT):
            try:
                require(line.endswith(b"\n") and len(line) < LIMIT)
                with contextlib.redirect_stdout(sys.stderr):
                    maintenance()
                    result = request(LIVE, **json.loads(line))
                reply = dict(ok=True, result=result)
            except (Conflict, ovpn.Gate, telegram.OpenConversation) as exc:
                reply = dict(ok=False, error=str(exc))
            except Exception as exc:
                reply = dict(ok=False, error=f"Перенос остановлен ({type(exc).__name__}). Проверьте состояние обеих ВМ")
            print(json.dumps(reply, separators=(",", ":")), flush=True)
            if not reply["ok"]:
                break


if __name__ == "__main__":
    serve()
