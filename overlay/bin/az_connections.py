"""Per-protocol permissions shared by the registry, delivery and network enforcement."""
import re
from collections.abc import Iterable
from typing import Any

Record = dict[str, Any]
Rules = dict[str, dict[str, bool]]
PROTOCOLS = ("wg", "awg2", "awg3", "awg31", "openvpn", "vless")
MODES = {"az": "AntiZapret", "vpn": "Полный VPN"}
_CELL = r"(?:" + "|".join(PROTOCOLS) + r")\.(?:az|vpn)\.(?:on|off)"
MATRIX_ACTION = rf"matrix:[0-9a-f]{{24}}:{_CELL}(?:,{_CELL}){{0,11}}"


def validate(rules: Rules) -> None:
    """Reject malformed policies as a whole. A truthy string must never grant access."""
    if not isinstance(rules, dict) or not rules or any(
        key not in PROTOCOLS or not isinstance(row, dict) or not row
        or any(mode not in MODES or type(value) is not bool for mode, value in row.items())
        for key, row in rules.items()
    ):
        raise ValueError("Повреждены права подключений в реестре")


def origin(row: Record | str) -> str:
    return (row if isinstance(row, str) else row["source"]).partition("/")[0]


def overrides(record: Record) -> Rules:
    # 'connections' in the view is a display matrix, never an input policy.
    return record.get("connection_rules", {}) if "profiles" in record else record.get("connections", {})


def first_vless(group: Record, previous: Iterable[Record]) -> None:
    """Only the first VLESS credential sets the card-wide default, including device keys."""
    if not any(origin(row) == "vless" for row in previous):
        group.setdefault("connections", {}).setdefault("vless", {}).setdefault("vpn", False)


def disabled_modes(record: Record, row: Record | str) -> list[str]:
    rule = record.get("access") or {}
    default = rule.get("disabled_modes", ())
    cells = overrides(record).get(origin(row), {})
    return [mode for mode in MODES if not cells.get(mode, mode not in default)]


def project(group: Record, row: Record | str, base: Record | None) -> Record | None:
    """Overlay the mode ACL only. Never undo expiry, quota holds or a global pause."""
    if origin(row) not in overrides(group):
        return base
    rule = dict(base or {"until": 0, "paused": False})
    blocked = disabled_modes(group, row)
    if blocked:
        rule["disabled_modes"] = blocked
    else:
        rule.pop("disabled_modes", None)
    return rule if rule != {"until": 0, "paused": False} else None


def profile_modes(row: Record) -> tuple[str, ...]:
    protocol, _, tunnel = row["source"].partition("/")
    if protocol in ("vless", "openvpn"):
        return ("az", "vpn")
    if tunnel in ("antizapret", "vpn"):
        return ("az" if tunnel == "antizapret" else "vpn",)
    raise ValueError("Нет обработчика режимов для " + protocol)


def app_scope(card: Record, row: Record) -> str:
    """A WG row is one tunnel. A single VLESS policy covers both modes."""
    modes = profile_modes(row)
    blocked = disabled_modes(card, row)
    available = [mode for mode in modes if mode not in blocked]
    if not available:
        return "off"
    return available[0] if len(available) < len(modes) else ""


def router_scope(card: Record) -> str:
    """An archived certificate cannot keep the router editor available."""
    capable = [row for row in card["profiles"] if origin(row) in ("wg", "awg2", "awg3", "awg31", "openvpn")
               and row.get("certificate_record", "V") == "V"]
    if not capable:
        return ""
    return "on" if any(app_scope(card, row) != "off" for row in capable) else "off"


def connection_matrix(card: Record) -> Record:
    from az_registry_inventory import fingerprint

    rows: dict[str, Record] = {}
    for profile in card["profiles"]:
        key = origin(profile)
        if key not in PROTOCOLS or profile.get("certificate_record", "V") != "V":
            continue
        label = profile["label"].partition(" · ")[0]
        item = rows.setdefault(key, dict(id=key, label=label, az=None, vpn=None))
        disabled = disabled_modes(card, profile)
        for mode in profile_modes(profile):
            item[mode] = mode not in disabled
    if "awg3" in rows and "awg31" in rows and rows["awg3"]["label"] == rows["awg31"]["label"]:
        rows["awg31"]["label"] += " (параллельный)"
    ordered = [rows[k] for k in PROTOCOLS if k in rows]
    revision = fingerprint("matrix", card["id"], card["client_id"], card["revision"], ordered)[:24]
    return dict(revision=revision, rows=ordered)


def edit(card: Record, action: str) -> tuple[Rules, list[str]]:
    """Only explicit differences to issued profiles may be applied to this revision."""
    if not re.fullmatch(MATRIX_ACTION, action):
        raise ValueError("Некорректное изменение подключений")
    _, revision, edits = action.split(":")
    current = connection_matrix(card)
    if revision != current["revision"]:
        raise ValueError("Карточка изменилась. Откройте подключения заново")
    rows = {r["id"]: r for r in current["rows"]}
    rules = {key: dict(value) for key, value in overrides(card).items()}
    default = card.get("access", {}).get("disabled_modes", [])
    changed = set()
    labels = []
    for value in edits.split(","):
        key, mode, state = value.split(".")
        enabled = state == "on"
        current_value = rows.get(key, {}).get(mode)
        if (key, mode) in changed or current_value is None or current_value == enabled:
            raise ValueError("Проверьте выбранные подключения и обновите карточку")
        if enabled and card.get("missing"):
            raise ValueError("Часть профилей недоступна. Проверьте их перед включением")
        changed.add((key, mode))
        if enabled == (mode not in default):
            rules.get(key, {}).pop(mode, None)
        else:
            rules.setdefault(key, {})[mode] = enabled
        verb = "Включить" if enabled else "Отключить"
        labels.append(f"{verb} {rows[key]['label']} · {MODES[mode]}")
    return {k: v for k, v in rules.items() if v}, labels


def scoped(rules: Rules, profiles: list[Record]) -> Rules:
    """Keep only exceptions owned by this side of a split."""
    result: Rules = {}
    for row in profiles:
        key = origin(row)
        for mode in profile_modes(row):
            if mode in rules.get(key, {}):
                result.setdefault(key, {})[mode] = rules[key][mode]
    return result


def merged(card: Record, target: Record) -> Rules:
    """Combine compatible grants. Never silently widen a shared protocol/mode."""
    rules = {key: dict(value) for key, value in overrides(card).items()}
    occupied = {(origin(r), m) for r in card["profiles"] for m in profile_modes(r)}
    for row in target["profiles"]:
        key = origin(row)
        for mode in profile_modes(row):
            disabled = mode in disabled_modes(target, row)
            if (key, mode) in occupied and disabled != (mode in disabled_modes(card, row)):
                raise ValueError("Перед объединением согласуйте права для " + row["label"] + " · " + MODES[mode])
            # A temporary card can absorb an unrestricted profile. Preserve its
            # inherited restrictions instead of opening a disabled mode.
            if disabled != (mode in card.get("access", {}).get("disabled_modes", [])):
                if disabled or mode in overrides(target).get(key, {}):
                    rules.setdefault(key, {})[mode] = not disabled
            else:
                rules.get(key, {}).pop(mode, None)
    return {k: v for k, v in rules.items() if v}
