"""VLESS profile limits and access settings. The caller supplies live counters."""
from collections.abc import Callable, Mapping
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, TypedDict

import profiles as p


Config = dict[str, Any]
Sample = tuple[str, Mapping[str, int]]


class Quota(TypedDict):
    limit: int
    run: str
    raw: list[int]
    up: int
    down: int


def usage(q: Mapping[str, Any]) -> dict[str, int]:
    return {k: q[k] for k in ("up", "down", "limit")}


def meter(name: str, limit: int, sample: Sample, previous: Quota | None = None) -> Quota:
    # Xray counters are shared with statistics. Never read with reset=true.
    run, raw = sample
    values = [raw.get(f"user>>>{name}@{mode}>>>traffic>>>{direction}", 0)
              for mode in p.MODES for direction in ("uplink", "downlink")]
    p.require(all(type(v) is int and v >= 0 for v in values), "Некорректные счётчики Xray")
    up = down = 0
    if previous:
        old = previous["raw"] if previous["run"] == run else [0] * 4
        delta = [v - b if v >= b else v for v, b in zip(values, old)]
        up = previous["up"] + sum(delta[::2])
        down = previous["down"] + sum(delta[1::2])
    return dict(limit=limit, run=run, raw=values, up=up, down=down)


def collect_quotas(c: Config, quota_sample: Callable[[], Sample]) -> None:
    limited = [(name, u) for name, u in c["users"].items() if "quota" in u]
    if limited:
        sample = quota_sample()
        for name, u in limited:
            u["quota"] = meter(name, u["quota"]["limit"], sample, u["quota"])


def access_policy(u: Config) -> Config:
    # Ignore moving cursors when comparing an archive or confirming a change.
    return dict(u, quota=u.get("quota", {}).get("limit"), active=p.active(u))


def parse_limit(text: str) -> int:
    # Bare numbers in the bot and CLI are GiB. Support smaller units for testing.
    match = re.fullmatch(r"([0-9]{1,10})(?:[.,]([0-9]{1,3}))?\s*(B|KB|MB|GB|TB)?", text.strip().upper())
    if not match:
        raise ValueError("Укажите объём в ГБ или 0 для снятия лимита")
    whole, fraction, unit = match.groups()
    size = 1024 ** ("B", "KB", "MB", "GB", "TB").index(unit or "GB")
    milli = int(whole)*1000 + int((fraction or "").ljust(3, "0"))
    value, rest = divmod(milli * size, 1000)
    value += bool(rest)
    p.require(value < 2**63, "Слишком большой лимит")
    return value


def change_access(c: Config, name: str, action: str, value: str | None, now: int,
                  quota_sample: Callable[[], Sample]) -> None:
    user = c["users"][name]
    if value is None:
        if action != "reset-quota":
            raise ValueError("Укажите значение")
        value = ""
    if action == "page-policy":
        names, _, settings = value.partition(":")
        download, sep, option = settings.partition(":")
        p.require(download in ("on", "off"), "Укажите приложения и :on или :off для JSON")
        changes = dict(user, page_apps=names.split(",") if names else [], page_json=download == "on")
        if sep:
            p.require(option in ("amnezia=on", "amnezia=off"), "Проверьте настройку AmneziaVPN")
            changes["page_amnezia"] = option == "amnezia=on"
            if user.get("device_binding"):
                p.require(changes["page_amnezia"] == p.page_amnezia(user) or not changes["page_amnezia"],
                          "При HWID недоступен импорт ключа AmneziaVPN")
        apps, files = p.page_policy(changes)
        p.require(apps or (sep and p.allow_amnezia(changes)), "Оставьте хотя бы одно приложение")
        if user.get("device_binding"):
            p.require("happ" in apps, "Оставьте Happ для привязки HWID")
        if sep:
            user["page_amnezia"] = changes["page_amnezia"]
        user["page_apps"], user["page_json"] = apps, files
    elif action == "transport":
        key, choice = value.split(":", 1)
        p.require(key in p.transports(user), "Неизвестный формат")
        overrides = dict(user.get("transport", {}))
        if choice == "default":
            overrides.pop(key, None)
        else:
            fp, split = choice.split(":")
            p.require(split in ("on", "off"), "Укажите on или off")
            overrides[key] = [fp, split == "on"]
        p.transports(dict(user, transport=overrides))
        if overrides:
            user["transport"] = overrides
        else:
            user.pop("transport", None)
    elif action == "renew":
        days = int(value)
        p.require(0 <= days <= 36500, "Срок от 0 до 36500 дней")
        user["expires"] = max(now, user["expires"]) + days * 86400 if days else 0
    elif action in ("quota", "reset-quota"):
        old = user.get("quota")
        reset = action == "reset-quota"
        p.require(not reset or old, "Лимит не установлен")
        limit = old["limit"] if reset else parse_limit(value)
        if limit:
            user["quota"] = meter(name, limit, quota_sample(), None if reset else old)
        else:
            user.pop("quota", None)
    else:
        raise ValueError("Неизвестное изменение доступа")


def connection_policy(group: Config, rule: Config | None) -> Config | None:
    # Standalone VLESS does not require the management package. Never load code
    # from the registry directory. Use the same resolver for CLI and Xray.
    code = Path(__file__).resolve().parents[1] / "overlay/bin"
    if not (code / "az_connections.py").is_file():
        code = Path("/opt/antizapret-awg")
    sys.path.insert(0, str(code))
    try:
        import az_connections
    finally:
        sys.path.pop(0)
    az_connections.validate(group["connections"])
    return az_connections.project(group, "vless", rule)


def credential_ref(user: Config) -> str:
    raw = json.dumps(["vless", [user["az"], user["vpn"]]], separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def check_replacement(old: Config, new: Config, path: Path) -> None:
    """A plain VLESS write must not orphan the registry's ACL or billing identity."""
    shared = old["users"].keys() & new["users"].keys()
    changed = [old["users"][name] for name in shared
               if any(old["users"][name][m] != new["users"][name][m] for m in ("az", "vpn"))]
    if not changed:
        return
    try:
        data = json.loads(path.read_bytes())
        if data.get("version") != 1:
            raise ValueError
        registered = {ref for g in data["groups"].values() for ref in g["refs"]}
    except FileNotFoundError:
        if path.is_symlink() or any(u.get("hub_access") or u.get("device_binding") for u in changed):
            raise ValueError("Для замены UUID проверьте реестр AZ Hub") from None
        return
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        raise ValueError("Для замены UUID проверьте реестр AZ Hub") from None
    if any(credential_ref(u) in registered for u in changed):
        raise ValueError("Нельзя подменить UUID привязанного профиля VLESS. Для смены ссылки "
                         "используйте az-vless rotate. Для замены ключей используйте карточку клиента.")


def project_access(c: Config, path: Path) -> None:
    """Match both immutable credentials. Keep a prior hold if metadata is unavailable."""
    try:
        data = json.loads(path.read_bytes())
        if data.get("version") != 1:
            return
        rules = {}
        for group in data["groups"].values():
            rule = group.get("access")
            budget = group.get("budget", {})
            throttle = budget.get("throttle")
            if (budget.get("limit") and budget["used"] >= budget["limit"]
                    and not (type(throttle) is int and 1 <= throttle <= 10000)):
                rule = dict(rule or {"until":0}, paused=True)
            if rule is not None and (type(rule["paused"]) is not bool or type(rule["until"]) is not int
                                     or rule.get("disabled_modes", []) not in ([], ["az"], ["vpn"], ["az","vpn"])
                                     or not 0 <= rule["until"] <= 253402300799):
                return
            if "connections" in group:
                rule = connection_policy(group, rule)
            for ref in group["refs"]:
                if ref in rules:
                    return
                rules[ref] = rule
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return
    for user in c["users"].values():
        ref = credential_ref(user)
        if ref in rules:
            if rules[ref] is None:
                user.pop("hub_access", None)
            else:
                user["hub_access"] = rules[ref]
