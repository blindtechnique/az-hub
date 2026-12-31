"""Explicit local repair of a VLESS pair replaced outside the client registry.

Called only after checking a locally signed snapshot and taking Hub.locked().
The snapshot proves identity. All rights and counters come from the live host.
"""
import contextlib
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import sqlite3
import time

from awg_archive import log, require
import az_clients as registry


def _account(hub, data, key, group, inventory, before, after, prior_id, new_id):
    budget = group.get("budget")
    if not budget:
        return
    # Removing a cap retains historical usage, but clears its cursors.
    if not budget["limit"]:
        budget["marks"].pop(before, None)
        budget["vless"].pop(before, None)
        return
    require(budget["vless"].get(before) == prior_id,
            "Не совпадают идентификаторы учёта VLESS")
    quota = registry.quota_module()
    starts, recent = {}, {}
    if budget.get("period"):
        now = int(time.time())
        start, end = quota.bounds(budget["period"], now)
        require(budget["next_reset"] == end, "Дождитесь плановой сверки периода квоты")
        today = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
        starts = {ref: (start, today) for ref in (before, after)}
    archive_db = data / hub.db.name
    require(archive_db.is_file(), "В копии нет истории для сверки квоты")
    with contextlib.closing(sqlite3.connect(archive_db.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        require(not db.execute("SELECT 1 FROM vless_clients WHERE identity=?", (new_id,)).fetchone(),
                "Новый профиль уже встречался в истории")
    # Collect the last delta on the missing old pair and the first delta
    # on the new pair in one read transaction. No data is written to SQLite.
    probe = dict(group, refs=[before, after])
    totals, ids = quota.totals(hub.root, {key: probe}, inventory, database=hub.db, starts=starts, recent=recent)
    require(ids[before] == prior_id and ids[after] == new_id
            and totals.get(before, 0) >= budget["marks"].get(before, 0),
            "Нельзя подтвердить расход до смены UUID")
    for ref in (before, after):
        delta = totals.get(ref, 0) - budget["marks"].pop(ref, 0)
        # Keep lifetime watermarks, but never bill a previous period again.
        budget["used"] += min(delta, recent.get(ref, 0)) if starts else delta
    budget["marks"][after] = totals.get(after, 0)
    del budget["vless"][before]
    budget["vless"][after] = new_id
    quota.validate(budget)


def run(hub, data, name, confirm):
    import manage
    old = json.loads((data / hub.v.name).read_bytes())
    state = hub.v.read_bytes()
    live = json.loads(state)
    for cfg in (old, live):
        manage.p.validate(cfg)
        require(name in cfg["users"], "Профиль VLESS не найден в обоих состояниях")
    require(all(old.get(k) == live.get(k) for k in ("private", "subscription_key", "base", "host")),
            "Копия не принадлежит действующей установке VLESS")
    source, target = old["users"][name], live["users"][name]
    require(not source.get("device_binding") and not target.get("device_binding")
            and not source.get("legacy_links") and not target.get("legacy_links"),
            "Для связанных устройств и прежних форматов ссылок нужна ручная сверка")
    # Compare the per-client token, expiry, grants, application policy and
    # quota limit. A recreated account with the same name is not proof.
    expected = dict(source, az=target["az"], vpn=target["vpn"])
    require(manage.access_policy(expected) == manage.access_policy(target),
            "Не совпали личная ссылка или права профиля VLESS")
    before, after = manage.device_ref(source), manage.device_ref(target)
    live_registry = hub.reg.read_bytes()
    groups = registry.load(hub.reg)
    archived = registry.load(data / hub.reg.name)
    keys = [k for k, g in groups.items() if before in g["refs"]]
    new_id = manage.traffic_snapshot(live, "", {})["users"][name]["identity"]
    require(len(keys) == 1 and not any(
        after in g["refs"] or after in g.get("budget", {}).get("marks", {})
        or new_id in g.get("budget", {}).get("vless", {}).values()
        for collection in (groups, archived) for g in collection.values()),
            "Нужны отсутствующая старая пара и свободная новая пара UUID")
    key, = keys
    group = groups[key]
    original = archived.get(key, {})
    require(before in original.get("refs", ()) and original["client_id"] == group["client_id"]
            and not group.get("deleting") and not group.get("retired")
            and not any(before in d["refs"] or d.get("pending")
                        for g in (original, group) for d in g.get("devices", {}).values()),
            "Не подтверждён прежний владелец профиля или менялся ключ устройства")
    inventory = registry.inspect(hub.root)
    present = {row["ref"] for row in inventory["records"]}
    require(not inventory["issues"] and after in present and registry.missing_refs(group, present) == {before}
            and target.get("hub_access") == registry.profile_access(group, "vless"),
            "Проверьте состав карточки и действующие ограничения VLESS")
    policy = dict(group)
    if "budget" in group:
        policy["budget"] = {k:v for k,v in group["budget"].items() if k not in ("used", "marks", "ovpn")}
    code = registry.fingerprint("relink-vless", key, before, after, policy, manage.access_policy(target))[:24]
    for item in group.get("share", {}).get("items", []):
        if item["ref"] != before:
            continue
        scope = item["mode"]
        require(item["fmt"] == "vless" and scope in ("az", "vpn", "both")
                and item["digest"] == registry.fingerprint(manage.mobile_path(old, source, "page-" + scope)),
                "Старая ссылка уже отозвана или изменилась. Сначала проверьте выдачу")
        item.update(ref=after, digest=registry.fingerprint(manage.mobile_path(live, target, "page-" + scope)))
    _account(hub, data, key, group, inventory, before, after,
             manage.traffic_snapshot(old, "", {})["users"][name]["identity"],
             new_id)
    for field in ("refs", "public"):
        group[field] = [after if ref == before else ref for ref in group[field]]
    log(f"VLESS · {name} → карточка {key}. Будут действовать её права, скорость и общая квота. "
        "Старые ключи и личные подписки не вернутся. Архив не восстанавливается.")
    if not confirm:
        log("Проверьте владельца. Для подтверждения повторите с --apply --confirm-relink " + code)
        return code
    require(secrets.compare_digest(code, confirm) and hub.reg.read_bytes() == live_registry
            and hub.v.read_bytes() == state, "План сопоставления изменился. Откройте заново")
    group["generation"] = secrets.token_hex(12)
    registry.save(hub.reg, groups)
    if hub.root == Path("/"):
        try:
            registry.access_module().wake_limited()
        except (ValueError, OSError):
            log("Досрочная сверка недоступна. Проверьте применение ограничений после срабатывания таймера.")
    log("Сопоставление сохранено. Проверьте статус ограничений в карточке.")
