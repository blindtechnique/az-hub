"""Root-only, offline single-card transfer agent for two compatible hosts.

Never send a payload to a terminal. The paired controller runs both endpoints
over pinned SSH transports and holds both registry writers throughout.
"""
from __future__ import annotations

import contextlib
from collections.abc import Iterator
import json
import os
from pathlib import Path
import stat
import signal
import subprocess
import sys
import tempfile
import time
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
from az_move_protocol import IDLE, SENDING, STALE, digest, persistent, plan_digest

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


def transaction_dir(root: Path) -> Path:
    # Only a controller explicitly configured for systemd uses this writable
    # subdirectory. Older agents keep the original private, host-local files.
    base = root / "var/lib/az-hub"
    folder = base / "node-control"
    if not os.path.lexists(folder):
        return base
    info = folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and not info.st_mode & 0o077 and folder.resolve() == folder)
    require(not os.path.lexists(base / "card-move.json"), "Завершите подготовку управляющей службы")
    return folder


def journal_path(root: Path) -> Path:
    return transaction_dir(root) / "card-move.json"


def journal(root: Path) -> Record:
    path = journal_path(root)
    require(path.resolve() == path and not path.is_symlink())
    if not path.exists():
        return dict(phase="ready", tx="", route={})
    meta = path.lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid()
            and meta.st_nlink == 1 and not meta.st_mode & 0o077 and meta.st_size < LIMIT)
    data = json.loads(path.read_bytes())
    require(data["phase"] in (*SENDING, *IDLE[1:], "incoming", "returning", "restoring"))
    if data["phase"] in (*SENDING, "restoring"):
        require(digest(data["message"]) == data["tx"] and data["route"] == data["message"]["route"])
    return data


def write_journal(root: Path, phase: str, message: Record) -> None:
    path = journal_path(root)
    data = dict(phase=phase, route=message["route"], tx=digest(message))
    if phase in (*SENDING, "restoring"):
        data["message"] = message
    elif phase == "sent":
        # A retry may carry the original approval after a lost final response.
        # Keep only its fingerprint alongside the exact receipt.
        approval = plan_digest(message)
        if approval != data["tx"]:
            data["approval"] = approval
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
    card = hub.cards(inventory, groups).get(key, {})
    require(card and not card["missing"] and not group.get("retired") and not group.get("deleting"),
            "Карточка неполна или ожидает удаления")
    require(all(p["source"] in ("vless", "openvpn") or "/" in p["source"] for p in card["profiles"]),
            "Неизвестный тип профиля в карточке")
    names = sorted(p["name"] for p in card["profiles"] if p["source"] == "vless")
    require(group["refs"], "В карточке нет профилей для переноса")
    return key, group, names


def native_rows(root: Path, group: Record) -> list[Record]:
    refs = set(group["refs"])
    return [r for r in hub.inspect(root)["records"] if r["ref"] in refs and r["source"] != "vless"]


def verify_scope(p: Record) -> set[str]:
    """Cross-check the manifests before any adapter may mutate files or history."""
    group = p["group"]
    users = p["vless"]["users"]
    require(sorted(users) == p["names"] and group["refs"])
    if not users:
        require(p["vless"] == {"users": {}} and not p["traffic"])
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


def capture(root: Path, client: str, *, checkpoint: bool = False, replica: bool = False) -> Record:
    require(not (checkpoint and replica))
    key, group, names = selection(root, client)
    rows = native_rows(root, group)
    if checkpoint:
        if names:
            vless.checkpoint(root)
        if rows:
            with wg._locked(root):
                native_traffic.checkpoint(root, rows)
        groups = hub.load(root / hub.STORE)
        if az_quota.account(root, {key: groups[key]}, hub.inspect(root)):
            hub.save(root / hub.STORE, groups)
        key, group, names = selection(root, client)
    profiles = vless.export(root, names) if names else {"users": {}}
    require(profiles)
    require(all(user.get("hub_access") == hub.profile_access(group, "vless") for user in profiles["users"].values()),
            "Сначала выполните сверку прав и квот VLESS с реестром")
    p: Record = dict(key=key, group=group, names=names, vless=profiles, page=page_base(root, group),
                     telegram=telegram.export(root, key, group), traffic=traffic.export(root, profiles["users"]))
    if rows:
        p["native"] = dict(wg=wg.export(root, [r for r in rows if "/" in r["source"]]),
                           ovpn=ovpn.export(root, [r for r in rows if r["source"] == "openvpn"], replica=replica),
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
    if "route_cache" in payload:
        from az_recovery_network import checked
        checked(root, payload)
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
        if names:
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
    require(retry or not names or not vless.export(root, names), "Профили уже активны на втором узле")
    # Standalone pages use /connect. Only shared /az routes compete with VLESS.
    incoming_pages = set() if (group.get("share") or {}).get("standalone") else tokens
    if names or incoming_pages:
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
            and current == dict(persistent(planned), telegram=current["telegram"]))


def verify_withdrawn(root: Path, p: Record, *, received: bool = False) -> None:
    require((not p["names"] or not vless.export(root, p["names"])) and not traffic.export(root, p["vless"]["users"])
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
    if (vless.export(root, p["names"]) if p["names"] else journal(root)["phase"] == "outgoing"):
        # A previous controller may have disconnected after prepare. A fresh
        # sample must still match before the first destructive step.
        current = capture(root, data["route"]["client"], checkpoint=True)
        if not matches(current, p):
            # VLESS is always withdrawn first. If still fully present, no
            # withdrawal has begun and the old confirmation can be retired.
            write_journal(root, "cancelled", data)
            raise Conflict(STALE)
        if not p["names"]:
            write_journal(root, "removing", data)
    unpublish(root, p)
    write_journal(root, "withdrawn", data)


def unpublish(root: Path, p: Record) -> None:
    users = p["vless"]["users"]
    if p["names"]:
        vless.replace(root, p["names"], p["vless"], {})
    if native := p.get("native"):
        with wg._locked(root):
            ovpn.replace(root, native["ovpn"], {})
            wg.replace(root, native["wg"], {})
            from az_recovery_network import apply_cache
            apply_cache(root, p, remove=True)
            native_traffic.replace(root, native["traffic"], {})
    traffic.replace(root, users, p["traffic"], {})
    telegram.replace(root, p["key"], p["group"], p["telegram"], {})
    registry(root, p, False)
    runtime(root, p, receiving=False)
    verify_withdrawn(root, p)


def receive(root: Path, data: Record, *, restoring: bool = False) -> None:
    p = data["payload"]
    registry(root, p, True)
    traffic.replace(root, p["vless"]["users"], {}, p["traffic"])
    if native := p.get("native"):
        with wg._locked(root):
            from az_recovery_network import apply_cache
            apply_cache(root, p)
            native_traffic.replace(root, {}, native["traffic"])
            wg.replace(root, {}, native["wg"])
            ovpn.verify_access(native["ovpn"], hub.profile_access(p["group"], "openvpn"))
            ovpn.replace(root, {}, native["ovpn"])
    if p["names"]:
        vless.replace(root, p["names"], {}, p["vless"])
    runtime(root, p, receiving=True)
    telegram.replace(root, p["key"], p["group"], {}, p["telegram"])
    require(matches(capture(root, data["route"]["client"]), p), "Проверьте данные на узле назначения")
    if not restoring:
        from az_reserve import receipt_path
        receipt_path(root, data["route"]["client"]).unlink(missing_ok=True)
    write_journal(root, "cancelled" if restoring else "received", data)


def abort(root: Path, node: str, state: Record, data: Record) -> None:
    """Fence this admission on the receiver, even when receive never arrived."""
    route, p, tx = data["route"], data["payload"], digest(data)
    require(node == route["destination"])
    verify_scope(p)
    check_local_proxy(root, route["client"])
    if state["tx"] == tx:
        require(state["route"] == route and state["phase"] in ("incoming", "returning", "cancelled"),
                "Приёмник уже активировал карточку. Для возврата нужен новый план")
        if state["phase"] != "cancelled":
            # Never erase a new grant, profile or counter during compensation.
            validate_target(root, p, retry=True)
            write_journal(root, "returning", data)
            unpublish(root, p)
    else:
        require(state["phase"] in IDLE and state["tx"] == data["previous"][1])
    verify_withdrawn(root, p, received=True)
    write_journal(root, "cancelled", data)


def restore(root: Path, state: Record, receipt: Record | None) -> None:
    route, data = state["route"], state["message"]
    require(receipt == dict(server=route["destination"], phase="cancelled", tx=state["tx"], route=route),
            "Нет подтверждения отмены с принимающего VPS")
    p = data["payload"]
    if state["phase"] == "outgoing" and (not p["names"] or vless.export(root, p["names"])):
        # No destructive step yet. Keep any more recent source policy and usage.
        capture(root, route["client"])
        write_journal(root, "cancelled", data)
        return
    if state["phase"] == "withdrawn":
        verify_withdrawn(root, p)
    validate_target(root, p, retry=state["phase"] != "withdrawn")
    write_journal(root, "restoring", data)
    receive(root, data, restoring=True)


def request(root: Path, op: str, *, client: str = "", tx: str = "", message: Record | None = None) -> Record:
    node = az_identity.server_id(root)
    state = journal(root)
    phase = state["phase"]
    if op == "status":
        status = dict(server=node, phase=phase, tx=state["tx"], route=state["route"])
        if phase == "sent" and "approval" in state:
            status["approval"] = state["approval"]
        return status
    if op == "standby-status":
        from az_reserve import receipt
        return receipt(root, client)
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
        from az_recovery_network import snapshot
        return snapshot(root, capture(root, client))
    if op in ("withdraw", "finish", "resume", "restore"):
        require(phase in (*SENDING, "restoring") and tx == state["tx"] and state["route"]["source"] == node)
        if op == "restore":
            restore(root, state, message)
            return {}
        if op == "resume":
            return state["message"]
        require(phase in SENDING)
        if op == "finish":
            require(phase == "withdrawn")
            if message is not None:
                require(message == dict(server=state["route"]["destination"], phase="received",
                                        tx=tx, route=state["route"]), "Конфликт квитанций переноса")
                verify_withdrawn(root, state["message"]["payload"], received=True)
            write_journal(root, "sent", state["message"])
        elif phase in ("outgoing", "removing"):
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
        with wg._locked(root):
            ovpn.reserve(root, rows)
        return {}
    p = message["payload"]
    require(route["source"] != route["destination"] and route["client"] == p["group"]["client_id"])
    if op == "abort":
        abort(root, node, state, message)
    elif op == "prepare":
        require(node == route["source"] and phase in IDLE
                and message["previous"][0] == state["tx"])
        current = capture(root, route["client"], checkpoint=True)
        require(current == persistent(p), STALE)
        if "route_cache" in p:
            from az_recovery_network import checked, snapshot
            observed = checked(root, snapshot(root, current))
            for key, (real, until) in checked(root, p).items():
                target, expires = observed.get(key, ("", 0))
                require(target == real and until <= expires + 2, STALE)
        write_journal(root, "outgoing", message)
    elif op in ("check", "receive", "standby"):
        retry = phase == "incoming" and state["tx"] == tx
        require(node == route["destination"] and (retry or
                (phase in IDLE and message["previous"][1] == state["tx"])))
        validate_target(root, p, retry)
        if op == "standby":
            from az_reserve import stamp
            require(not retry)
            return stamp(root, message, tx)
        if op == "receive":
            write_journal(root, "incoming", message)
            receive(root, message)
    else:
        raise Conflict("Неизвестный шаг переноса")
    return {}


@contextlib.contextmanager
def locked(root: Path) -> Iterator[None]:
    # Quota sampling starts before the registry lock. Drain that short
    # write without holding the native lock needed by the VLESS child.
    # A single attempt must not block a concurrent reverse move.
    window = native_traffic.stats.poll_window(transfer=True) if root == LIVE else contextlib.nullcontext()
    with window, hub.writer(root / hub.STORE, blocking=False):
        if root == LIVE:
            import az_diagnosis_operations as ops
            require(not ops.blocked(root) and not ops.exists(root, ops.FIX),
                    "Завершите обновление, исправление или восстановление")
        yield


@contextlib.contextmanager
def paired_lock(root: Path) -> Iterator[None]:
    """Wait briefly for a quota writer before the first paired request, never retry a request."""
    deadline = time.monotonic() + 1.5
    with contextlib.ExitStack() as stack:
        while True:
            try:
                stack.enter_context(locked(root))
                break
            except BlockingIOError:
                # The failed context has released both the poll gate and the
                # action lock. Do not retain them while waiting for the writer.
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise
                time.sleep(min(0.05, remaining))
        yield


def paired_request(root: Path, op: str, **args: Any) -> Record:
    if op.startswith("dr-"):
        import az_recovery
        return az_recovery.request(root, op, **args)
    if op == "inventory":
        from az_nodes import inventory
        require(not args)
        return inventory(root)
    if root == LIVE:
        if op in ("prepare", "check", "standby", "withdraw", "receive", "restore", "abort"):
            data = (args.get("message") or {}).get("payload") or journal(root).get("message", {}).get("payload", {})
            if data.get("names"):
                require(not subprocess.check_output(
                    ["ip", "netns", "exec", "az-vless", "ss", "-tnH", "state", "established"],
                    timeout=8, stderr=subprocess.DEVNULL).strip(),
                    "Дождитесь завершения сеансов VLESS на обоих VPS")
        if op == "finish":
            require(args.get("message"), "Приёмник не подтвердил активацию")
    return request(root, op, **args)


def serve(*, paired: bool = False, observe: bool = False, managed: str = "") -> None:
    require(os.geteuid() == 0 and sys.flags.isolated)
    os.umask(0o077)
    serve_stream(LIVE, paired=paired, observe=observe, managed=managed)


def serve_stream(root: Path, *, paired: bool, observe: bool = False, managed: str = "") -> None:
    require(not observe or paired)
    if managed:
        import az_nodes_join
        require(paired and not observe)
        az_nodes_join.agent(root, managed)
    guard = contextlib.nullcontext() if observe else (paired_lock(root) if paired else hub.writer(root / hub.STORE))
    channel = ""
    with contextlib.ExitStack() as stack:
        while True:
            if paired:
                signal.alarm(180)
            line = sys.stdin.buffer.readline(LIMIT)
            if paired:
                signal.alarm(0)
            if not line:
                break
            try:
                require(line.endswith(b"\n") and len(line) < LIMIT)
                with contextlib.redirect_stdout(sys.stderr):
                    query = json.loads(line)
                    if managed and query.get("op") != "enrol":
                        require(az_nodes_join.agent(root, managed)["active"] is True)
                    if not channel and managed and query.get("op") == "enrol":
                        channel = "done"
                        query.pop("op")
                        result = az_nodes_join.activate(root, managed, query)
                    elif not channel and managed and query.get("op") == "manage":
                        import az_nodes_admin
                        require(len(line) <= 4096 and query.keys() == {"op", "body"})
                        channel = "done"
                        result = az_nodes_admin.respond(root, query["body"])
                    elif not channel and paired and query == {"op": "health"}:
                        import az_nodes_monitor
                        result = az_nodes_monitor.health(root)
                        channel = "done"
                    elif not channel and paired and not observe and query == {"op": "portal-status"}:
                        import az_nodes_portal
                        result = az_nodes_portal.hello(root)
                        channel = "portal"
                    elif channel == "portal":
                        channel = "done"
                        require(len(line) <= 2048 and query.keys() == {"op", "request"} and query["op"] == "portal")
                        result = az_nodes_portal.answer(root, query["request"])
                    elif observe:
                        channel = "observe"
                        require(query in ({"op": "status"}, {"op": "inventory"}))
                        if query["op"] == "status":
                            result = dict(server=az_identity.server_id(root))
                        else:
                            # A watcher cannot hold both registry locks while waiting for input.
                            with locked(root):
                                result = paired_request(root, "inventory")
                    else:
                        if not channel:
                            stack.enter_context(guard)
                            channel = "agent"
                        if paired:
                            result = paired_request(root, **query)
                        else:
                            maintenance()
                            result = request(root, **query)
                reply = dict(ok=True, result=result)
            except (Conflict, ovpn.Gate, telegram.OpenConversation) as exc:
                reply = dict(ok=False, error=str(exc))
            except Exception as exc:
                reply = dict(ok=False, error=f"Перенос остановлен ({type(exc).__name__}). Проверьте состояние обеих ВМ")
            print(json.dumps(reply, separators=(",", ":")), flush=True)
            if channel == "done" or (not reply["ok"] and (not paired or not channel)):
                break


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--managed-v1":
        require(sys.argv[2])
        serve(paired=True, managed=sys.argv[2])
    else:
        require(sys.argv[1:] in ([], ["--paired-v1"], ["--observe-v1"]))
        serve(paired=bool(sys.argv[1:]), observe=sys.argv[1:] == ["--observe-v1"])
