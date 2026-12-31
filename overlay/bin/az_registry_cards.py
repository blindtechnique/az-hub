"""Build client cards and prepare or confirm changes to their membership."""
from collections.abc import Callable
import json
import secrets

import az_identity
import az_connections
from az_identity import Record
from az_registry_inventory import fingerprint
from az_registry_store import missing_refs, quota_module, speed_module


def exhausted(group: Record) -> bool:
    q = group.get("budget", {})
    return bool(q.get("limit") and q["used"] >= q["limit"])


def needs_speed(group: Record) -> bool:
    return bool(group.get("speed") or group.get("budget", {}).get("throttle"))


def effective(group: Record) -> Record | None:
    rule = group.get("access")
    if exhausted(group) and not group["budget"].get("throttle"):
        return dict(rule or {"until":0}, paused=True)
    return rule


profile_modes = az_connections.profile_modes


def profile_access(group: Record, row: Record | str) -> Record | None:
    return az_connections.project(group, row, effective(group))


def closed(group: Record, now: float | None = None) -> bool:
    import time
    rule = effective(group) or {}
    end = rule.get("until", 0)
    return bool(rule.get("paused") or (end and end <= (time.time() if now is None else now)))


def service(row: Record) -> str:
    origin, _, mode = row["source"].partition("/")
    if origin == "wg":
        return "vanilla"
    if origin.startswith("awg"):
        return mode + {"awg2": "", "awg3": "3", "awg31": "31"}[origin]
    return "ovpn" if origin == "openvpn" else origin


def label(row: Record) -> str:
    origin, _, mode = row["source"].partition("/")
    title = {"wg": "WireGuard / AWG 1.5", "openvpn": "OpenVPN", "vless": "VLESS"}.get(
        origin, "AWG " + row.get("version", ""))
    return title + ({"vpn": " · VPN", "antizapret": " · AntiZapret"}.get(mode, ""))


def cards(inventory: Record, groups: dict[str, Record], *, only: str | None = None,
          profile_keys: set[str] | None = None) -> dict[str, Record]:
    """Resolve ownership globally. Optionally collect keys with live records without rendering sibling cards."""
    owners = {ref: key for key, group in groups.items() for ref in group["refs"]}
    reserved = {g["client_id"] for g in groups.values() if "client_id" in g}
    reserved.update(d["device_id"] for g in groups.values() for d in g.get("devices", {}).values()
                    if "device_id" in d)
    # Profiles outside the saved groups also own a key and a portable ID.
    # Detect their collisions even when neither profile is being displayed.
    standalone: dict[str, str] = {}
    result: dict[str, Record] = {}
    for row in inventory["records"]:
        ref = row["ref"]
        key = owners.get(ref, ref[:20])
        if groups.get(key, {}).get("retired") and row.get("certificate_record") in ("R","E"):
            continue
        # A detached/missing original member may later return after "forget".
        # Its former ID still belongs to the group, so give it a separate card.
        if ref not in owners:
            while key in groups:
                key = fingerprint("separate", key, ref)[:20]
            if key in standalone:
                raise ValueError("Конфликт идентификаторов")
            client = az_identity.client_id(key, {})
            if client in reserved:
                raise ValueError("Повтор постоянного идентификатора в реестре AZ Hub")
            standalone[key] = client
        if profile_keys is not None:
            profile_keys.add(key)
        if only is not None and key != only:
            continue
        meta = groups.get(key, {})
        card = result.setdefault(key, dict(id=key, description=meta.get("description", ""),
                                           public=meta.get("public", []), shared=bool(meta.get("share")), profiles=[]))
        card["profiles"].append(dict(row, service=service(row), label=label(row)))
    # An expired last peer must not hide a device awaiting cleanup.
    for key, meta in groups.items():
        manual = meta.get("deleting") == "manual"
        if (only is None or key == only) and (meta.get("devices") or manual) and key not in result:
            if not manual and not missing_refs(meta, set()) and not any(
                    d.get("pending") or d["refs"] for d in meta["devices"].values()):
                continue  # Only history and empty device slots remain.
            result[key] = dict(id=key, description=meta["description"], public=meta["public"],
                               shared=bool(meta.get("share")), profiles=[])
    quota = None
    for key, card in result.items():
        meta = groups.get(key, {})
        if "access" in meta:
            card["access"] = meta["access"]
        if "connections" in meta:
            card["connection_rules"] = meta["connections"]
        elif key in standalone:
            disabled = inventory.get("initial_vless", {}).get(card["profiles"][0]["ref"])
            if disabled:
                card["connection_rules"] = {"vless": {disabled: False}}
        if meta.get("temporary"):
            card["temporary"] = True
            card["delete_at"] = meta["access"]["until"] + 3*86400
        if meta.get("deleting"):
            card["deleting"] = True
            if meta["deleting"] == "manual":
                card["delete_pending"] = True
        # Preserve the digest of plans issued by a pre-UUID bot or CLI.
        devices = meta.get("devices", {})
        card["devices"] = {did: {k: v for k, v in device.items() if k != "device_id"}
                           for did, device in devices.items()}
        card["device_limit"] = meta.get("device_limit", 0)
        owners_by_key = {ref: did for did,d in card["devices"].items() for ref in d["refs"]}
        for row in card["profiles"]:
            if row["ref"] in owners_by_key:
                row["device"] = owners_by_key[row["ref"]]
            elif row["source"].partition("/")[0] in ("wg", "awg2", "awg3", "awg31"):
                row["wg_delivery"] = True
        names = sorted({r["name"] for r in card["profiles"] if r["name"] and "device" not in r}, key=lambda s: (s.casefold(), s))
        card["names"] = names
        card["name"] = " / ".join(names) or meta.get("owner_name") or "Без имени"
        if card.get("delete_pending"):
            card["name"] = meta.get("owner_name") or card["name"]
        card["missing"] = len(missing_refs(meta, {row["ref"] for row in card["profiles"]})) if meta else 0
        budget = meta.get("budget", {})
        # Polling changes usage constantly. Only changes of policy or access
        # invalidate the administrator's pending confirmation.
        card["revision"] = fingerprint(card, meta.get("generation"),budget.get("limit",0),exhausted(meta))
        if meta.get("speed"):
            card["revision"] = fingerprint(card["revision"], meta["speed"])
        if budget:
            if quota is None:
                quota = quota_module()
            card["budget"] = quota.public(budget)
            if budget.get("throttle"):
                card["normal_speed"] = meta.get("speed",dict(down=0, up=0))
            if budget.get("period") or budget.get("throttle"):
                card["revision"] = fingerprint(card["revision"], *(budget.get(k) for k in
                                                ("period","next_reset","base_limit","throttle")))
        client = card["client_id"] = standalone.get(key) or az_identity.client_id(key, meta)
        if meta.get("share", {}).get("follows_card") is True:
            card["follows_card"] = True
        for did, device in card["devices"].items():
            device["device_id"] = az_identity.device_id(client, did, devices[did])
    return result


def change(groups: dict[str, Record], view: dict[str, Record], op: str, key: str,
           arg: str = "", confirm: str = "") -> Record:
    """Preview first. The digest binds confirmation to the exact inputs and membership."""
    if key not in view:
        raise ValueError("Карточка изменилась. Откройте список заново")
    card = view[key]
    refs = [r["ref"] for r in card["profiles"]]
    if card["missing"] and op not in ("describe", "hide", "forget"):
        raise ValueError("Часть профилей недоступна. Проверьте источники перед изменением")
    keep = op in ("describe", "publish", "hide")
    if keep and (card["missing"] or groups.get(key, {}).get("expired_awg")):
        refs = groups[key]["refs"]
    note = card["description"]
    target = None
    connections = az_connections.overrides(card)
    public: list[str] = []
    if op == "describe":
        note = arg.strip()
        if len(note) > 400 or any(ord(ch) < 32 and ch != "\n" for ch in note):
            raise ValueError("Описание должно содержать не более 400 символов")
    elif op == "publish":
        public = [r["ref"] for r in card["profiles"] if r["source"] == "vless"]
        if card["shared"]:
            public = list(refs)
        if not note or not public:
            raise ValueError("Нужны описание и страница подключения")
    elif op == "merge":
        target = view.get(arg)
        if not target or key == arg or target["missing"]:
            raise ValueError("Выберите другую доступную карточку")
        if target.get("deleting"):
            raise ValueError("Удаление уже началось")
        if target.get("temporary") and not card.get("temporary"):
            raise ValueError("Откройте временную карточку первой или сначала отключите автоудаление")
        if card.get("access") != target.get("access") and not (card.get("temporary") and not target.get("access")):
            raise ValueError("Перед объединением задайте обеим карточкам одинаковую дату и состояние паузы")
        if connections or target.get("connection_rules"):
            connections = az_connections.merged(card, target)
        refs += [r["ref"] for r in target["profiles"]]
        note = "\n".join(dict.fromkeys(x for x in (note, target["description"]) if x))
        if len(note) > 400:
            raise ValueError("Сократите описания перед объединением")
    elif op == "detach":
        if len(refs) < 2 or arg not in refs:
            raise ValueError("Выберите профиль из объединённой карточки")
        refs.remove(arg)
    elif op not in ("hide", "forget"):
        raise ValueError("Неизвестное действие")
    if op == "forget" and not card["missing"]:
        raise ValueError("Отсутствующих профилей больше нет. Обновите карточку")
    if op == "forget" and (card.get("access") or connections):
        raise ValueError("Нельзя отвязать отсутствующие профили с общим ограничением")
    owners = [x for x in (card, target) if x and (x.get("devices") or x.get("device_limit"))]
    if len(owners) > 1:
        raise ValueError("У обеих карточек свои устройства или лимиты. Проверьте их перед объединением")
    metadata = groups.get(owners[0]["id"], {}) if owners else {}
    if any(not set(d["refs"]) <= set(refs) for d in metadata.get("devices", {}).values()):
        raise ValueError("Для ключей устройства используйте меню «Устройства»")
    managed = {ref for d in metadata.get("devices", {}).values() for ref in d["refs"]}
    if not set(refs) - managed:
        raise ValueError("Оставьте исходный профиль в карточке, пока в ней есть устройства")
    anchors = [(k, groups[k]["telegram_anchor"]) for k in ([key, arg] if target else [key])
               if not keep and groups.get(k, {}).get("telegram_anchor")]
    token = fingerprint(op, key, arg, card["revision"], target and target["revision"], *anchors)[:24]
    share = groups.get(key, {}).get("share")
    revoke = not keep and bool(share or target and target["shared"])
    plan: Record = dict(action=op, client=key, description=note, visible=bool(public), confirm=token,
                revoke_shared=revoke, delete_at=card.get("delete_at"),
                profiles=card["profiles"] + (target["profiles"] if target else []))
    if anchors:
        plan["relink_telegram"] = True
    rate = groups.get(key, {}).get("speed")
    other = groups.get(arg, {}).get("speed") if target else None
    if rate and other and rate != other:
        raise ValueError("Перед объединением задайте одинаковые лимиты скорости")
    if (target or op == "detach") and (rate or other):
        plan["speed_policy"] = rate or other
    owner_budget: Record = groups.get(key, {}).get("budget") or {}
    other_budget: Record = (groups.get(arg, {}).get("budget") or {}) if target else {}
    if op == "merge" and (owner_budget or other_budget):
        if owner_budget.get("limit") and other_budget.get("limit") and any(
                owner_budget.get(k) != other_budget.get(k) for k in ("period", "throttle")):
            raise ValueError("Перед объединением выберите одинаковый период и действие после исчерпания квоты")
        primary = owner_budget if owner_budget.get("limit") else other_budget or owner_budget
        plan["budget_merge"] = quota_module().public(dict(primary,
            used=sum(q["used"] for q in (owner_budget,other_budget) if q)))
    if target and any(needs_speed(groups.get(k,{})) for k in (key,arg)):
        speed_module()
        import az_queues
        if not az_queues.eligible(card) or not az_queues.eligible(target):
            raise ValueError("Сначала снимите ограничение скорости для объединения разных протоколов")
    if op == "detach" and owner_budget.get("limit"):
        plan["pause_detached"] = True
    if not confirm:
        return plan
    if confirm != token:
        raise ValueError("План изменился. Проверьте его заново")
    delivery = dict(groups.get(key, {}).get("wg_delivery", {}))
    router = groups.get(key, {}).get("router_policy")
    if target:
        other_router = groups.get(arg, {}).get("router_policy")
        # A merge revokes the links. Do not copy private device grants across
        # owners or silently drop a ban on prepared router files.
        if router or other_router:
            router = dict(files=all(r["files"] for r in (router, other_router) if r), devices=[])
        delivery.update(groups.get(arg, {}).get("wg_delivery", {}))
        groups.pop(arg, None)
    policy: Record = {"access": card["access"]} if "access" in card else {}
    if rate or other:
        policy["speed"] = rate or other
    if card.get("temporary"):
        policy["temporary"] = True
    if op == "detach":
        separated = dict(az_identity.issued([arg]), **policy)
        if connections:
            own = az_connections.scoped(connections, [r for r in card["profiles"] if r["ref"] == arg])
            if own:
                separated["connections"] = own
            connections = az_connections.scoped(connections, [r for r in card["profiles"] if r["ref"] != arg])
        if arg in delivery:
            separated["wg_delivery"] = {arg: delivery.pop(arg)}
        if router:
            separated["router_policy"] = dict(files=router["files"], devices=[])
        if plan.get("pause_detached"):
            separated["access"] = dict(policy.get("access", {"until":0}), paused=True)
        groups[secrets.token_hex(10)] = separated
    if connections:
        policy["connections"] = connections
    if owner_budget or other_budget:
        q = dict(owner_budget if owner_budget.get("limit") else other_budget or owner_budget)
        if target:
            q["used"] = plan["budget_merge"]["used"]
        for field in ("marks","vless","ovpn"):
            q[field] = {r:v for original in (owner_budget,other_budget) if original
                        for r,v in original.get(field, {}).items() if r in refs}
        policy["budget"] = q
    groups[key] = dict(groups.get(key, {}) if keep else {}, refs=refs, description=note, public=public, generation=secrets.token_hex(12))
    groups[key]["client_id"] = card["client_id"]
    groups[key].update(policy)
    if router:
        groups[key]["router_policy"] = router
    if delivery:
        groups[key]["wg_delivery"] = {ref: delivery[ref] for ref in refs if ref in delivery}
    for field in ("devices", "device_limit", "owner_name"):
        if field in metadata:
            groups[key][field] = metadata[field]
    if keep and share:
        groups[key]["share"] = share
    return dict(saved=True, id=key)


def check_profile_speed(group: Record, svc: str) -> None:
    if needs_speed(group) and svc == "ovpn":
        speed_module()
        import az_ovpn_speed
        if not az_ovpn_speed.configured():
            raise ValueError("Сначала настройте ограничитель скорости OpenVPN")
    if needs_speed(group) and svc == "vless":
        speed_module()
        import az_vless_speed
        if not az_vless_speed.configured():
            raise ValueError("Сначала обновите модуль VLESS")


def attach(groups: dict[str, Record], view: dict[str, Record], key: str, arg: str, confirm: str,
           *, check_speed: Callable[[Record, str], None]) -> Record:
    """Bind only the newly created service. Existing grants retain their exact scope."""
    card = view.get(key)
    name, svc = json.loads(arg)
    if not card or card["missing"] or name not in card["names"]:
        raise ValueError("Карточка изменилась. Выберите клиента заново.")
    check_speed(groups.get(key, {}), svc)
    matches = [(owner, r) for owner, other in view.items() for r in other["profiles"]
               if r["service"] == svc and r["name"] == name and r.get("certificate_record", "V") == "V"]
    token = fingerprint("attach", card["revision"], name, svc)[:24]
    if not confirm:
        if matches:
            raise ValueError("Профиль уже существует. Для связи с другой карточкой используйте «Объединить».")
        return dict(confirm=token)
    sources = [r["source"] for _, r in matches]
    valid = (len(sources) == 1 if svc != "vanilla" else
             sorted(sources) == ["wg/antizapret", "wg/vpn"])
    if confirm != token or not valid or any(owner == key or owner in groups for owner, _ in matches):
        raise ValueError("Не удалось однозначно определить новый профиль. Проверьте карточки.")
    group = groups.setdefault(key, dict(refs=[r["ref"] for r in card["profiles"]], description="", public=[]))
    group["refs"].extend(r["ref"] for _, r in matches)
    group["generation"] = secrets.token_hex(12)
    return dict(saved=True, id=key)
