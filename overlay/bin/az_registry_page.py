"""Derive a single page from card permissions. Device keys always need an explicit grant."""
import re
from typing import Any

Item = dict[str, Any]
Catalog = dict[str, Item]


def regular(available: Catalog) -> list[str]:
    """The VLESS combined scope replaces, rather than duplicates, its two single scopes."""
    combined = {v["ref"] for v in available.values() if v["fmt"] == "vless" and v["mode"] == "both"}
    return [k for k, v in available.items()
            if v["fmt"] != "vless" or v["ref"] not in combined or v["mode"] == "both"]


def validate(group: Item) -> None:
    if "router_policy" in group:
        policy = group["router_policy"]
        keys = policy.get("devices") if isinstance(policy, dict) else None
        if (not isinstance(keys, list) or type(policy.get("files")) is not bool
                or not all(isinstance(k, str) and re.fullmatch("[a-f0-9]{20}", k) for k in keys)
                or len(keys) != len(set(keys)) or len(keys) > 32 or (keys and not policy["files"])):
            raise ValueError("Повреждены правила выдачи ключей роутеров")
    grant = group.get("share") or {}
    if not isinstance(grant, dict) or type(grant.get("follows_card", False)) is not bool:
        raise ValueError("Повреждены настройки страницы")


def menus(available: Catalog, devices: set[str], selected: list[str], old: Item | None,
          sync_apps: bool, standalone: bool, approved: list[str], files: bool) -> Item:
    desired = regular({k: v for k, v in available.items() if k not in devices or k in approved})
    ready = bool(desired)
    follows = bool(old and old.get("follows_card") is True)
    # Never infer permission to expand an old address from a coincidental match.
    differs = not follows or sync_apps or set(selected) != set(desired)
    return dict(card_page=True, card_ready=ready, follows_card=follows,
                needs_sync=bool(old and bool(old.get("standalone")) == standalone and differs and ready),
                router_files=files)


def approved_keys(group: Item, available: Catalog, devices: set[str]) -> list[str]:
    """No implicit device access. Keep only exact legacy grants until the first edit."""
    if "router_policy" in group:
        return [k for k in group["router_policy"]["devices"] if k in devices]
    prior = {(v["ref"], v["fmt"], v["mode"], v["digest"]) for v in group.get("share", {}).get("items", [])}
    return [k for k, item in available.items() if k in devices and
            (item["ref"], item["fmt"], item["mode"], item["digest"]) in prior]


def bound_items(catalog: Catalog, visible: list[Item], devices: set[str]) -> list[Item]:
    # A disabled OpenVPN mode or WG representation can be re-enabled later. Pin
    # its identity now, but resolution still checks live ACLs on every request.
    # A VLESS "both" URL follows the actual modes in the current signed-off
    # card. A stale feed containing a forbidden mode is rejected by vless_mode.
    scopes = {v["ref"]: v["mode"] for v in visible if v["fmt"] == "vless"}
    visible_devices = {(v["ref"], v["fmt"], v["mode"], v["digest"]) for v in visible}
    result = []
    for key in regular(catalog):
        item = catalog[key]
        if key in devices:
            identity = (item["ref"], item["fmt"], item["mode"], item["digest"])
            if identity not in visible_devices:
                continue
        if item["fmt"] == "vless" and item["mode"] != "both" and scopes.get(item["ref"]) != item["mode"]:
            continue
        result.append(dict(item))
    if not result or len(result) > 32:
        raise ValueError("На одной странице можно разместить от 1 до 32 подключений.")
    return result
