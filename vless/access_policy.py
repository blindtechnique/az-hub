"""VLESS profile limits and access settings. The caller supplies live counters."""
import re

import profiles as p


def usage(q):
    return {k: q[k] for k in ("up", "down", "limit")}


def meter(name, limit, sample, previous=None):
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


def collect_quotas(c, quota_sample):
    limited = [(name, u) for name, u in c["users"].items() if "quota" in u]
    if limited:
        sample = quota_sample()
        for name, u in limited:
            u["quota"] = meter(name, u["quota"]["limit"], sample, u["quota"])


def access_policy(u):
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


def change_access(c, name, action, value, now, quota_sample):
    user = c["users"][name]
    if action == "page-policy":
        names, _, download = value.partition(":")
        p.require(download in ("on", "off"), "Укажите приложения и :on или :off для JSON")
        apps, files = p.page_policy(dict(page_apps=names.split(","), page_json=download == "on"))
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
