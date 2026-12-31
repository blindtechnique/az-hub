"""Manual removal of exactly one client, shared by the CLI and the profiles worker."""
from collections.abc import Callable
from contextlib import ExitStack, nullcontext
import fcntl
import os
import re
import secrets
from pathlib import Path
import sqlite3
import subprocess
import time
from typing import TextIO

from az_identity import Record
from az_registry_inventory import fingerprint, inspect
from az_registry_store import access_module, load, save

CHANGED = "Карточка изменилась или подтверждение устарело. Откройте удаление заново."
PROXY = "Привязан MTProxyL. В карточке откройте «Управление клиентом → Удалить клиента» и выберите, что сделать с прокси."
MANAGER = "Привязан MTProxyL. Удалить карточку может владелец или суперадминистратор."
BUSY = "Проверьте состояние MTProxyL перед удалением клиента."
INCOMPLETE = "Удаление не завершено. Проверьте оставшиеся профили и откройте «Продолжить удаление»."
INVALID = "Не удалось сверить все ключи. Проверьте отсутствующие профили и незавершённый выпуск устройств."
ERRORS = {CHANGED, PROXY, MANAGER, BUSY, INCOMPLETE, INVALID, "Штатная пара WG неполна",
          "Проверьте префикс имени штатного клиента", "Имя требует ручной проверки",
          "Одноимённый ключ принадлежит другой карточке", "Неоднозначный профиль"}


def proxy_binding(root: Path, client: str) -> str:
    # Only the components worker may change a proxy. The profiles worker
    # needs the opaque binding ID, never a secret or a vendor write path.
    import az_mt_store as mt
    if os.path.lexists(root / mt.PENDING):
        raise ValueError(BUSY)
    if os.path.lexists(root / mt.BINDINGS):
        try:
            rows = mt.bindings(mt.read(root, mt.BINDINGS))
        except (ValueError, OSError, TypeError, KeyError) as exc:
            raise ValueError(BUSY) from exc
        for row in rows.values():
            if row["client"] == client:
                return str(row["id"])
    return ""


def check_proxy(root: Path, client: str) -> None:
    if proxy_binding(root, client):
        raise ValueError(PROXY)


def save_unlinked(root: Path, path: Path, groups: dict[str, Record], previous: dict[str, Record]) -> None:
    """Release only superseded Telegram grants, rolling back the SQL on registry write failure."""
    grants = [(key, group.get("delete_binding") or group.get("telegram_anchor"))
              for key, group in previous.items()]
    stale = [(key, handle) for key, handle in grants
             if handle and handle != groups.get(key, {}).get("telegram_anchor")]
    if not stale or not os.path.lexists(root / "var/lib/az-hub-schedules/client-telegram.db"):
        save(path, groups)
        return
    try:
        import az_bot_clients
        with az_bot_clients.database(root) as db:
            for key, handle in stale:
                if db.execute("DELETE FROM bindings WHERE card=? AND handle=?", (key, handle)).rowcount:
                    db.execute("DELETE FROM client_files WHERE handle=?", (handle,))
            save(path, groups)
    except (ImportError, sqlite3.Error) as exc:
        raise ValueError("Проверьте хранилище привязок Telegram") from exc


def profile_plan(root: Path, name: str, svc: str, *, preview_card: bool = False) -> tuple[str, list[tuple[str, Record]]]:
    """The CLI and Telegram must agree on every identity a protocol command touches."""
    import az_clients as hub
    import az_console
    if not re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}", name) or svc not in az_console.protocols(root):
        raise ValueError("Проверьте имя профиля и состояние службы протокола.")
    inventory = hub.inspect(root)
    groups = load(root / hub.STORE)
    view = hub.cards(inventory, groups)
    rows = [(key, row) for key, card in view.items() for row in card["profiles"]
            if row["name"] == name and row["service"] == svc and row.get("certificate_record", "V") == "V"]
    if not rows or inventory["issues"]:
        raise ValueError(INVALID)
    removed = {row["ref"] for _, row in rows}
    # The stock script works by name and always removes both WireGuard modes.
    access_module().removal_jobs({"refs": list(removed)}, inventory)
    owners = {key for key, _ in rows}
    for owner in owners:
        group = groups.get(owner, {})
        if group.get("deleting") or any(d.get("pending") for d in group.get("devices", {}).values()):
            raise ValueError(INVALID)
        remaining = [p for p in view[owner]["profiles"] if p["ref"] not in removed
                     and p.get("certificate_record", "V") == "V"]
        # The interactive CLI hands the last profile to the whole-card flow.
        # A standalone profile delete must still refuse any linked proxy.
        if not remaining and not preview_card:
            from az_registry_store import check_proxy_detach
            check_proxy_detach(root, owner, view[owner]["client_id"])
            check_proxy(root, view[owner]["client_id"])
        if group.get("devices") and not any(not p.get("device") for p in remaining):
            raise ValueError("Сначала отзовите устройства или добавьте основной профиль")
    if len(owners) != 1:
        raise ValueError("Штатная пара WG находится в разных карточках. Сначала проверьте владельцев.")
    key = rows[0][0]
    group = groups.get(key, {})
    return fingerprint("profile-delete", name, svc, key, view[key]["client_id"], view[key]["revision"],
                       sorted(removed), group.get("share"), group.get("telegram_anchor")), rows


def _unregister(root: Path, rows: list[tuple[str, Record]]) -> str:
    import az_clients as hub
    path = root / hub.STORE
    groups = hub.load(path)
    inventory = hub.inspect(root)
    if inventory["issues"]:
        raise ValueError(INVALID)
    active = {r["ref"] for r in inventory["records"] if r.get("certificate_record", "V") == "V"}
    removed = {r["ref"] for _, r in rows}
    if removed.intersection(active):
        raise ValueError("Профиль остался активным. Проверьте службы и карточку.")
    owners = {owner for owner, _ in rows}
    retired = {}
    for owner in owners.intersection(groups):
        group = groups[owner]
        # Keep historical traffic, policies and any unaffected page grants.
        for meta in (group, *group.get("devices", {}).values()):
            meta["refs"] = [ref for ref in meta["refs"] if ref not in removed]
        if not group["refs"]:
            if group.get("devices"):
                raise ValueError(INVALID)
            retired[owner] = groups.pop(owner)
            continue
        group["public"] = [ref for ref in group["public"] if ref not in removed]
        for ref in removed:
            group.get("wg_delivery", {}).pop(ref, None)
            group.get("expired_awg", {}).pop(ref, None)
        grant = group.get("share")
        if grant and "items" in grant:
            grant["items"] = [item for item in grant["items"] if item["ref"] not in removed]
        group["generation"] = secrets.token_hex(12)
    # OpenVPN retains revoked certificates in the CA index. Preserve history
    # without creating an empty client in the list (same convention as prune).
    archived = [r["ref"] for r in inventory["records"] if r["ref"] in removed and
                r.get("certificate_record") in ("R", "E")]
    if archived:
        groups[secrets.token_hex(10)] = dict(refs=archived, description="", public=[], retired=True)
    save_unlinked(root, path, groups, retired)
    return next(iter(owners)) if len(owners) == 1 else ""


def remove_profile(root: Path, name: str, svc: str, digest: str, authorize: Callable[[], None] | None = None) -> str:
    """Revalidate the plan with the writer lock and keep it through protocol revocation."""
    import az_clients as hub
    from az_template_issue import locked, STOCK
    path = root / hub.STORE
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with locked(path.with_suffix(".actions.lock")), (
            locked(root / "run/antizapret-client.lock") if svc in STOCK else nullcontext()):
        current, rows = profile_plan(root, name, svc)
        if current != digest:
            raise ValueError(CHANGED)
        if authorize:
            authorize()
        with locked(path.with_suffix(".lock")):
            groups = load(path)
            affected = {owner: groups[owner] for owner, _ in rows if owner in groups}
            if any(g.get("budget", {}).get("limit") for g in affected.values()):
                try:
                    changed = hub.quota_module().account(root, affected, hub.inspect(root, with_peer_keys=True))
                except ValueError:
                    changed = False  # Missing counters must not block a revocation.
                if authorize:
                    authorize()
                if changed:
                    save(path, groups)
        if authorize:
            authorize()
        access_module().remove_one(root, svc, name, rows[0][1])
        with locked(path.with_suffix(".lock")):
            key = _unregister(root, rows)
    if root == Path("/"):
        hub.speed_sync(root)
    return key


def preview(card: Record, group: Record) -> str:
    lines = ["Удалить клиента «" + card["name"] + "»?"]
    if card.get("delete_pending"):
        lines = ["Продолжить удаление клиента «" + card["name"] + "»?",
                 "Удаление прервалось. Проверьте оставшиеся ключи."]
    active = [r for r in card["profiles"] if r.get("certificate_record", "V") == "V"]
    lines.append(f"Профили · {len(active)}")
    for row in active:
        label = row["label"] + (" · оба режима" if row["service"] == "vless" else "")
        lines.append("• " + label + " · " + row["name"])
    for device in card["devices"].values():
        lines.append("Устройство · " + device["label"])
    if card["shared"]:
        lines.append("Страница подключения и её ссылки перестанут работать.")
    if any(row["service"] == "vless" for row in active):
        lines.append("Подписки и отдельные ссылки VLESS будут отозваны.")
    if group.get("telegram_anchor"):
        lines.append("Карточка исчезнет из /my. Права администраторов сохранятся.")
    lines.append("Карточка и её лимиты будут удалены. Отменить удаление нельзя.")
    return "\n".join(lines)


def apply(root: Path, path: Path, groups: dict[str, Record], inventory: Record, card: Record,
          confirm: str, lock: TextIO | None, authorize: Callable[[], None] | None) -> Record:
    key = card["id"]
    group = groups.get(key, dict(refs=[r["ref"] for r in card["profiles"]], description="", public=[]))
    if (group.get("retired") or (group.get("deleting") and not card.get("delete_pending"))
            or (card["missing"] and not card.get("delete_pending")) or inventory["issues"]
            or any(d.get("pending") for d in card["devices"].values())):
        raise ValueError(INVALID)
    binding = proxy_binding(root, card["client_id"])
    if confirm and binding:
        raise ValueError(PROXY)
    access = access_module()
    jobs = access.removal_jobs(group, inventory)
    now = int(time.time())
    stamp = confirm.partition(".")[0] if confirm else str(now)
    token = stamp + "." + fingerprint("client-delete", stamp, key, card["client_id"], card["revision"],
                                      group["refs"], group.get("share"), group.get("telegram_anchor"),
                                      group.get("devices"), group.get("wg_delivery"), group.get("router_policy"))
    if not confirm:
        plan = dict(text=preview(card, group), confirm=token)
        if binding:
            plan["proxy"] = binding
        return plan
    if (lock is None or token != confirm or len(stamp) > 12 or not stamp.isdecimal()
            or not 0 <= now - int(stamp) <= 120):
        raise ValueError(CHANGED)

    with ExitStack() as stack:
        if any(svc in ("vanilla", "ovpn") for svc, _ in jobs):
            stock = stack.enter_context((root / "run/antizapret-client.lock").open("a"))
            fcntl.flock(stock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if access.removal_jobs(group, inspect(root)) != jobs:
            raise ValueError(CHANGED)
        if authorize:
            authorize()
        # Persist an interrupted deletion even for an implicit, single-profile
        # card. Timers must never pick up or continue this manual operation.
        group.update(deleting="manual", owner_name=card["name"],
                     access=dict(group.get("access", {"until": 0}), paused=True))
        group.pop("temporary", None)
        group.pop("share", None)
        if group.get("telegram_anchor"):
            group["delete_binding"] = group.pop("telegram_anchor")
        groups[key] = group
        save(path, groups)
        try:
            remaining = jobs.copy()
            current = inspect(root)
            for (svc, name), row in jobs.items():
                if access.removal_jobs(group, current) != remaining:
                    raise ValueError(CHANGED)
                if authorize:
                    authorize()
                # Keep .actions.lock, release the inner lock for protocol helpers.
                fcntl.flock(lock, fcntl.LOCK_UN)
                try:
                    access.remove_one(root, svc, name, row)
                finally:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                groups = load(path)
                if groups.get(key) != group:
                    raise ValueError(CHANGED)
                # A successful command is not proof of revocation. Verify its
                # effect before attempting any subsequent, irreversible step.
                del remaining[svc, name]
                current = inspect(root)
            access.retire_card(root, groups, key, current)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise ValueError(INCOMPLETE) from exc
    return dict(id=key, saved=True, deleted=True, name=card["name"])
