"""AZ Hub registry API shared by the console, bot workers and local tools."""
import argparse
from collections.abc import Callable, Iterable
import json
import re
import sys
from pathlib import Path
from typing import TextIO

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import az_identity
from az_identity import Record
import az_registry_cards
import az_registry_devices
from az_connections import app_scope, connection_matrix, disabled_modes, router_scope
from az_registry_cards import (
    cards, change, check_profile_speed, closed, effective, exhausted,
    label, needs_speed, profile_access, profile_modes, service,
)
from az_registry_devices import DEVICE_OPS, DEVICE_SERVICES, device_command
from az_registry_inventory import SAFE_NAME, compare, fingerprint, inspect, summary
from az_registry_store import STORE, access_module, load, missing_refs, quota_module, save, speed_module, validate_devices, writer
from az_registry_traffic import mark_online, missing_peer_labels, stats_reader, traffic

__all__ = [
    "connection_matrix", "disabled_modes", "profile_access",
    "DEVICE_OPS", "DEVICE_SERVICES", "SAFE_NAME", "STORE", "access_module", "attach",
    "cards", "change", "check_profile_speed", "closed", "compare", "device_action",
    "device_command", "effective", "exhausted", "fingerprint", "identities", "inspect",
    "label", "load", "main", "mark_online", "missing_peer_labels", "missing_refs", "needs_speed",
    "profile_modes", "quota_module", "register_issued", "request", "save", "service", "set_initial_apps",
    "speed_module", "speed_sync", "stats_reader", "summary", "traffic", "validate_devices", "writer",
]


def set_initial_apps(root: Path, group: az_identity.Record, rows: Iterable[az_identity.Record], *,
                     previous: Iterable[az_identity.Record] = ()) -> None:
    """Apply delivery defaults only when committing verified, newly issued credentials."""
    import az_connections
    prior = list(previous)
    for row in rows:
        kind = az_connections.origin(row)
        if kind == "vless":
            az_connections.first_vless(group, prior)
        elif kind in ("awg2", "awg3", "awg31") and not row.get("device"):
            policy: az_identity.Record = dict(apps=["amnezia"], conf=False)
            if row.get("version") in ("2.0", "3.1") or kind in ("awg2", "awg31"):
                policy["incy"] = True
            group.setdefault("wg_delivery", {}).setdefault(row["ref"], policy)
        else:
            continue
        # Router permission is shared by the card. Do not remove a legacy
        # router grant when a new protocol is attached to existing peers.
        if not any(r["source"] != "vless" for r in prior):
            group.setdefault("router_policy", dict(files=False, devices=[]))


def register_issued(root: Path, card: Record) -> None:
    """Pin the exact newly issued console profile before adding any policy."""
    path = root / STORE
    key = card["id"]
    with writer(path):
        groups = load(path)
        current = cards(inspect(root), groups).get(key)
        if key in groups or not current or current["revision"] != card["revision"] or len(current["profiles"]) != 1:
            raise ValueError("Новый профиль изменился. Откройте карточку заново")
        groups[key] = az_identity.issued([current["profiles"][0]["ref"]])
        set_initial_apps(root, groups[key], current["profiles"])
        save(path, groups)


def attach(groups: dict[str, Record], view: dict[str, Record], key: str, arg: str, confirm: str) -> Record:
    """Apply the same speed preflight for requests, operator actions and device keys."""
    return az_registry_cards.attach(groups, view, key, arg, confirm, check_speed=check_profile_speed)


def device_action(root: Path, path: Path, groups: dict[str, Record], view: dict[str, Record],
                  op: str, key: str, arg: str, confirm: str, lock: TextIO | None,
                  authorize: Callable[[], None] | None = None) -> Record:
    """Use the same protocol and registry operations as the calling worker."""
    return az_registry_devices.apply(
        root, path, groups, view, op, key, arg, confirm, lock, authorize,
        command=device_command, inspect=inspect, save=save, check_speed=check_profile_speed,
    )


SPEED_BUSY = "Сверка скорости отложена до завершения операции"


def speed_sync(root: Path) -> list[str]:
    import fcntl
    if root != Path("/"):
        raise ValueError("Для применения скорости нужен корень установленной системы")
    path = root / STORE
    if not path.exists():
        if (Path("/run/az-hub/speed/owned")).exists():
            raise ValueError("Реестр недоступен. Сохраняю очереди скорости")
        return []
    with path.with_suffix(".actions.lock").open("a") as actions, path.with_suffix(".lock").open("a") as lock:
        try:
            for stream in (actions, lock):
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return [SPEED_BUSY]
        groups = load(path)
        if not any(needs_speed(g) for g in groups.values()) and not any(
                Path("/run/az-hub/speed/owned").glob("*.json")) and not any(
                Path("/run/az-hub-ovpn-speed").glob("limited-*")) and not Path(
                "/run/az-hub/speed/boot.json").exists():
            return []
        speed_module()
        import az_queues
        interfaces: dict[str, tuple[str, str]] = {}
        view = cards(inspect(root, interfaces=interfaces), groups)
        import az_ovpn_speed
        snapshots = az_ovpn_speed.snapshots()
        with az_queues.network_lock():
            az_ovpn_speed.refresh_limits(groups, view)
            az_ovpn_speed.prune(snapshots)
            failed = az_queues.sync(groups, view, interfaces)
        return ["Скорость не подтверждена для карточек: " + ", ".join(failed)] if failed else []


def _prepare_view(root: Path, path: Path, groups: Record, inventory: Record, op: str,
                  key: str, arg: str, confirm: str) -> Record:
    if confirm and op in ("budget","merge","detach","forget","device-clean","device-revoke"):
        affected = {k:g for k,g in groups.items() if k==key or (op=="merge" and k==arg)}
        try:
            changed = quota_module().account(root,affected,inventory)
        except ValueError:
            # A missing stats database must not prevent release or revocation.
            if not ((op=="budget" and arg=="0") or op=="device-revoke"):
                raise
        else:
            if changed:
                save(path,groups)
    view = cards(inventory, groups, only=key) if op in ("show", "client-delete") else cards(inventory, groups)
    # On the first edit of a standalone VLESS profile, keep the same
    # default the user saw in the matrix, including for non-ACL edits.
    if op not in ("list", "show", "client-delete", "repair-quic"):
        for ref_key in ((key, arg) if op == "merge" else (key,)):
            entry = view.get(ref_key, {})
            if ref_key not in groups and entry.get("connection_rules"):
                groups[ref_key] = dict(refs=[entry["profiles"][0]["ref"]], description="", public=[],
                                       connections=entry["connection_rules"])
    return view


def _card_details(root: Path, path: Path, key: str, view: Record, groups: Record,
                  inventory: Record, quotas: dict[str, bool | None]) -> Record:
    if key not in view:
        raise ValueError("Карточка недоступна")
    view[key]["connections"] = connection_matrix(view[key])
    routers = router_scope(view[key])
    if routers:
        view[key]["router_capable"] = True
        if routers == "off":
            view[key]["router_disabled"] = True
        view[key]["router_files"] = groups.get(key, {}).get("router_policy", {}).get("files", True)
    for row in view[key]["profiles"]:
        if "connection_rules" in view[key]:
            row["disabled_modes"] = disabled_modes(view[key], row)
        if row.get("wg_delivery") or row["source"] == "vless":
            scope = app_scope(view[key], row)
            if scope:
                row["app_scope"] = scope
        if row["source"] == "vless":
            row["exhausted"] = quotas.get(row["traffic_id"])
    info = access_module().status(path, key, groups.get(key, {})) if ((path.parent / "access-status.json").exists()
        or "access" in view[key] or "connection_rules" in view[key] or view[key].get("budget",{}).get("limit")) else {}
    if root == Path("/"):
        group = groups.get(key, {})
        info.update(speed_module().details(root, view[key], group.get("speed"), group=group))
    if view[key]["missing"]:
        # Inventory may already have changed since the last timer tick.
        if "access_checked" in info or "quota_checked" in info:
            info.pop("access_checked", None)
            info.pop("quota_checked", None)
            info.setdefault("access_warning", access_module().MISSING_PROFILES)
        info["missing_labels"] = missing_peer_labels(root, view[key], groups[key])
    return dict(view[key], mode_access=True, traffic=traffic(root, view[key], inventory["peer_keys"]), **info)


def _edit_limits(root: Path, path: Path, op: str, key: str, arg: str, confirm: str,
                 groups: Record, view: Record, inventory: Record, interfaces: dict[str, tuple[str, str]] | None,
                 authorize: Callable[[], None] | None) -> Record:
    def save_policy() -> None:
        # The speed backend uses this callback inside its rollback guard.
        if authorize:
            authorize()
        save(path, groups)

    if op == "speed":
        if key not in view:
            raise ValueError("Откройте карточку заново")
        module = speed_module()
        if root == Path("/") and confirm:
            import az_queues
            with az_queues.network_lock():
                import az_ovpn_speed
                if authorize:
                    authorize()
                result = module.change(root, view[key], arg, confirm, groups, interfaces, save_policy)
                az_ovpn_speed.refresh_limits(groups, view)
                return result
        return module.change(root, view[key], arg, confirm, groups, interfaces, save_policy)
    if op == "budget":
        if key not in view:
            raise ValueError("Откройте карточку заново")
        result = quota_module().change(root,groups,inventory,view[key],arg,confirm)
        if root == Path("/") and arg.startswith("slow-"):
            speed_module()
            import az_queues
            az_queues.selectors(view[key], interfaces, {}, preview=True)
            if confirm:
                with az_queues.network_lock():
                    if authorize:
                        authorize()
                    if az_queues.sync(groups, view, interfaces, only={key}):
                        raise ValueError("Не удалось подготовить ограничение скорости. Проверьте подключения и свободную память.")
                    try:
                        save_policy()
                    except (OSError,ValueError,TypeError):
                        az_queues.sync(load(path), view, interfaces, only={key})
                        raise
                    import az_ovpn_speed
                    az_ovpn_speed.refresh_limits(groups, view)
                    return result
        if confirm:
            save_policy()
        return result
    if key not in view:
        raise ValueError("Откройте карточку заново")
    result = access_module().change(Path(root).resolve(), groups, view[key], arg, confirm)
    if confirm:
        save_policy()
    return result


_DELIVERY = ("options", "share", "share-keep", "link", "unshare", "repair-quic", "wg-policy",
             "router-policy", "wg-native-files")


def _delivery(root: Path, path: Path, op: str, key: str, arg: str, confirm: str,
              groups: Record, view: Record, inventory: Record,
              authorize: Callable[[], None] | None) -> Record:
    import sys
    here = str(Path(__file__).resolve().parent)
    if here not in sys.path:
        sys.path.insert(0, here)
    import az_share
    if op == "wg-native-files":
        # Private local export for the admin's existing stock WG download.
        result = {}
        for row in inventory["records"]:
            if (row["name"] != arg or row["source"] not in ("wg/antizapret", "wg/vpn")
                    or not az_share.allowed(row, inventory["issues"])):
                continue
            mode = "az" if row["source"] == "wg/antizapret" else "vpn"
            try:
                _, raw, _ = az_share.source(root, row, "wg", mode, {})
            except az_share.ERRORS:
                continue
            result[mode] = raw.decode("utf-8")
        return result
    if op == "repair-quic":
        count = az_share.repair_quic(Path(root).resolve(), groups, inventory)
        if count:
            if authorize:
                authorize()
            save(path, groups)
        return dict(repaired=count)
    # Revocation must still work after the last underlying peer disappears.
    if op == "unshare" and key not in view and groups.get(key, {}).get("share"):
        view[key] = dict(id=key, profiles=[], revision=fingerprint(groups[key]))
    if key not in view:
        raise ValueError("Откройте карточку заново")
    if op == "router-policy":
        plan = az_share.router_policy(root, groups, view[key], arg, confirm, inventory["issues"])
    elif op == "wg-policy":
        plan = az_share.wg_policy(root, groups, view[key], arg, confirm, inventory["issues"])
    else:
        plan = az_share.issue(Path(root).resolve(), groups, view[key], op, arg, confirm, inventory["issues"])
        if op == "options" and arg == "preview":
            from az_share_policy import landing_summary
            page = az_share.landing(root, key, groups.get(key, {}), inventory)
            keep = ("shared", "blocked_reason", "proxy_unavailable", "card_ready",
                    "card_page", "needs_sync", "selection_revision")
            return dict({field: plan[field] for field in keep if field in plan}, summary=landing_summary(page))
    if confirm:
        if authorize:
            authorize()
        save(path, groups)
    return plan


def _edit_membership(root: Path, path: Path, op: str, key: str, arg: str, confirm: str,
                     groups: Record, view: Record, inventory: Record, short_ref: bool,
                     authorize: Callable[[], None] | None) -> tuple[Record, bool]:
    previous = {}
    sync_access = False
    baseline: set[str] = set()
    if op=="merge" and confirm and arg in view and key in view:
        for item in (view[key],view[arg]):
            if not item.get("budget",{}).get("limit"):
                baseline.update(r["ref"] for r in item["profiles"])
    # Resolve the isolated reader's display ID in the same inventory
    # that supplies the plan and its revision. CLI uses full references.
    value = arg
    if short_ref:
        if op != "detach" or not re.fullmatch("[0-9a-f]{20}", arg):
            raise ValueError("Профиль изменился")
        matches = [r["ref"] for r in view.get(key, {}).get("profiles", []) if r["ref"].startswith(arg)]
        if len(matches) != 1:
            raise ValueError("Профиль изменился")
        value = matches[0]
    if op == "merge" and arg in view and arg != key:
        from az_registry_store import check_proxy_detach
        check_proxy_detach(root, arg, view[arg]["client_id"])
    if confirm and op in ("merge", "detach", "forget"):
        previous = {k: groups[k] for k in ([key, arg] if op == "merge" else [key])
                    if groups.get(k, {}).get("telegram_anchor")}
    plan = change(groups, view, op, key, value, confirm)
    if confirm and op in ("merge", "detach") and (
            groups[key].get("connections") or view[key].get("connection_rules")):
        sync_access = True
    if baseline and groups[key].get("budget",{}).get("limit"):
        quota_module().account(root,{key:groups[key]},inventory,baseline=baseline)
    if confirm:
        if authorize:
            authorize()
        if previous:
            import az_registry_delete
            az_registry_delete.save_unlinked(root, path, groups, previous)
        else:
            save(path, groups)
    return plan, sync_access


def request(root: Path | str, op: str, key: str = "", arg: str = "", confirm: str = "", *,
            authorize: Callable[[], None] | None = None, wake: Callable[[], None] | None = None,
            short_ref: bool = False, list_presence: bool = False) -> Record:
    path = Path(root) / STORE
    root = Path(root).resolve()
    if op == "access-prune":
        return access_module().prune(Path(root).resolve())
    if op == "access-sync":
        return access_module().scheduled_sync(root, speed_sync)
    if op == "speed-boot":
        if root != Path("/"):
            raise ValueError("Защита запуска доступна только на установленной системе")
        speed_module()
        import az_queues
        return dict(protected=az_queues.boot_start(load(path)))
    if op == "speed-sync":
        return dict(errors=speed_sync(root))
    sync_access = op in ("access", "budget")

    def execute(lock: TextIO | None = None) -> Record:
        nonlocal sync_access
        quotas: dict[str, bool | None] = {}
        interfaces: dict[str, tuple[str, str]] | None = (
            {} if op == "speed" or (op == "budget" and arg.startswith("slow-")) else None)
        inventory = inspect(root, interfaces=interfaces, quota_state=quotas if op == "show" else None,
                            with_peer_keys=(op == "show" or bool(confirm) or (op == "list" and list_presence)
                                            or (op == "options" and arg == "preview")))
        groups = load(path)
        if confirm and op in ("device-issue", "device-recover", "device-revoke", "device-clean"):
            group = groups.get(key, {})
            sync_access = bool(group.get("access") or group.get("connections") or group.get("budget", {}).get("limit"))
        # Recheck after quota sampling, inventory and waiting for both registry locks.
        if authorize:
            authorize()
        view = _prepare_view(root, path, groups, inventory, op, key, arg, confirm)
        if op == "client-delete":
            import az_registry_delete
            if arg or key not in view:
                raise ValueError(az_registry_delete.CHANGED)
            return az_registry_delete.apply(root, path, groups, inventory, view[key], confirm, lock, authorize)
        if op == "list":
            if list_presence:
                mark_online(root, view.values(), inventory["peer_keys"])
            return dict(clients=sorted(view.values(), key=lambda c: (c["name"].casefold(), c["id"])),
                        issues=inventory["issues"])
        if op == "show":
            return _card_details(root, path, key, view, groups, inventory, quotas)
        if groups.get(key, {}).get("deleting") == "manual":
            import az_registry_delete
            raise ValueError(az_registry_delete.INCOMPLETE)
        if groups.get(key, {}).get("deleting"):
            raise ValueError("Удаление уже началось. Проверьте журнал az-hub-prune.service")
        if op in ("speed", "budget", "access"):
            return _edit_limits(root, path, op, key, arg, confirm, groups, view, inventory, interfaces, authorize)
        if op in ("attach", "device-issue", "share", "share-keep", "link") and closed(groups.get(key, {})):
            raise ValueError("Сначала возобновите доступ в карточке")
        if op in DEVICE_OPS:
            return device_action(root, path, groups, view, op, key, arg, confirm, lock, authorize)
        if op == "attach":
            result = attach(groups, view, key, arg, confirm)
            if confirm:
                new_refs = set(groups[key]["refs"]) - {r["ref"] for r in view[key]["profiles"]}
                issued = [r for r in inventory["records"] if r["ref"] in new_refs]
                set_initial_apps(root, groups[key], issued, previous=view[key]["profiles"])
                if groups[key].get("share", {}).get("follows_card"):
                    import az_share
                    az_share.extend_card(root, groups[key], issued)
                sync_access = bool(groups[key].get("access") or groups[key].get("connections"))
                if authorize:
                    authorize()
                save(path, groups)
            return result
        if op in _DELIVERY:
            return _delivery(root, path, op, key, arg, confirm, groups, view, inventory, authorize)
        plan, sync_access = _edit_membership(root, path, op, key, arg, confirm, groups, view, inventory,
                                             short_ref, authorize)
        return plan

    if op=="merge" and confirm and any(g.get("budget",{}).get("limit") for k,g in load(path).items() if k in (key,arg)):
        quota_module().sample(root)
    if op=="budget" and confirm and arg!="0":
        quota_module().sample(root)
    if not confirm and op != "repair-quic":
        if op == "show":
            import az_metrics
            with az_metrics.measure(root, "card"):
                return execute()
        return execute()
    with writer(path) as lock:
        result = execute(lock)
    if root == Path("/") and op in ("merge","detach","forget","attach","client-delete","device-clean","device-revoke","device-issue","device-recover"):
        warnings = speed_sync(root)
        if warnings:
            result["speed_warnings"] = warnings
    if root == Path("/") and sync_access:
        (wake or access_module().wake_limited)()
    return result


def identities(root: Path) -> Record:
    """Local handles mapped to portable IDs. No keys, URLs or Telegram data."""
    groups = load(root / STORE)
    inventory = inspect(root)
    view = cards(inventory, groups)
    result = {}
    for key in sorted(view.keys() | groups.keys()):
        group = groups.get(key, {})
        if group.get("retired") or (key not in view and not missing_refs(group, set())):
            continue
        result[key] = dict(client_id=az_identity.client_id(key, group),
                           devices={did: dev["device_id"] for did, dev in group.get("devices", {}).items()},
                           missing=view[key]["missing"] if key in view else len(missing_refs(group, set())))
    return dict(server_id=az_identity.server_id(root), clients=result, issues=len(inventory["issues"]))


def main() -> int:
    parser = argparse.ArgumentParser(description="Карточки AZ Hub. Для записи повторите команду с --confirm из плана.")
    parser.add_argument("--root", type=Path, default=Path("/"))
    parser.add_argument("action", choices=["speed-boot", "speed-sync", "speed", "budget", "access", "access-sync", "access-prune", "list", "show", "merge", "detach", "describe", "publish", "hide", "forget", "client-delete", "options", "share", "share-keep", "link", "unshare", "wg-policy", "router-policy", "request", *DEVICE_OPS])
    parser.add_argument("id", nargs="?", default="")
    parser.add_argument("value", nargs="?", default="", help="speed: Мбит/с, например 20, 20/5 (скачивание/отдача), 0 (без лимита). budget: ГБ, +ГБ, reset, 0 (без лимита), period-day, period-week, period-month, period-off, slow-2, block. access: matrix:REV:vless.vpn.off (REV из show → connections.revision), mode-vpn-off, mode-vpn-on, mode-az-off, mode-az-on, pause, resume, unlimited, temporary:7 (удаление через 3 дня после срока), retain (отменить удаление), 30m, 6h, +30 (дни) или ГГГГ-ММ-ДД включительно, UTC")
    parser.add_argument("--confirm", default="")
    args = parser.parse_args()
    try:
        data = (json.load(sys.stdin) if args.action == "request" else
                dict(op=args.action, key=args.id, arg=args.value, confirm=args.confirm))
        if args.action == "request" and isinstance(data, dict) and data.get("op") == "list":
            data["list_presence"] = True
        if args.action != "request" and args.confirm:
            import az_audit
            with az_audit.console(args.root, args.action, args.id, args.value):
                result = request(args.root, **data)
        else:
            result = request(args.root, **data)
        if args.action == "access-sync":
            # A completed pass with a card-level warning is not a failed
            # systemd job. The private report still alerts Doctor and the bot.
            missing = access_module().isolated_missing(result)
            result = {k:v for k,v in result.items() if k not in ("quota", "missing_cards")}
            if missing:
                result.update(missing_count=len(missing), warnings=result["errors"], errors=[])
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if result.get("errors"):
            return 1
    except (OSError, KeyError, TypeError, ValueError) as exc:
        message = str(exc) if type(exc) is ValueError else "Не удалось прочитать или сохранить реестр"
        print(json.dumps(dict(error=message), ensure_ascii=False))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
