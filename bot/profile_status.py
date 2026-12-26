"""Live profile status for client cards and detailed OpenVPN statistics."""
import asyncio
import html
from message_format import presence as status_text, traffic, utc

import bot_jobs
import registry_reader


def ovpn_snapshot():
    """Use the same socket, status versions and fallback as the collector."""
    import awg_stats
    readable, missing = [], []
    if getattr(awg_stats, "OVPN_READABLE_STATUS", False):
        rows = awg_stats.parse_openvpn_status(missing, readable=readable)
    else:
        # A bot-only update may precede the collector update.
        rows = awg_stats.parse_openvpn_status(missing)
    by_name = {}
    for r in rows:
        by_name.setdefault(r["cn"], []).append((r["tunnel"], r["ip"], r["since"], r["tx"], r["rx"]))
    return by_name, bool(readable and not missing)


async def ovpn_sessions(name):
    """One management read across overlapping cards. No cache between requests."""
    by_name, complete = await bot_jobs.shared_read(asyncio.to_thread, ovpn_snapshot)
    if name in by_name:
        return list(by_name[name])
    return [] if complete else None


async def ovpn_status(name: str) -> str:
    if registry_reader.enabled():
        try:
            info = await registry_reader.profile("ovpn", name)
        except (OSError, ValueError, KeyError, TypeError, asyncio.TimeoutError):
            info = {}
        if info.get("online") is None:
            return "⚪ Статус OpenVPN недоступен"
        if not info["online"]:
            return status_text(False)
        sessions = info["sessions"]
        count = info["session_count"]
        down, up = info["session_down"], info["session_up"]
    else:
        sessions = await ovpn_sessions(name)
        if sessions is None:
            return "⚪ Статус OpenVPN недоступен"
        if not sessions:
            return status_text(False)
        count = len(sessions)
        down = sum(row[3] for row in sessions)
        up = sum(row[4] for row in sessions)
    out = [status_text(True), f"Активные сессии    {traffic(down, up)}"]
    visible = sessions[:8]
    for tunnel, ip, since, received, sent in visible:
        if since.isdecimal() and len(since) <= 10:
            since = utc(int(since))
        out.append(f"🔌 {html.escape(tunnel[:45])} · <code>{html.escape(ip[:64])}</code> · с {html.escape(since[:40])}")
        if count > 1:
            out.append(traffic(received, sent))
    if len(visible) < count:
        out.append(f"Показано сессий · {len(visible)} из {count}")
    return "\n".join(out)


async def presence(row, info, vl_call):
    if registry_reader.enabled():
        # Isolated callers supply preloaded data via card_statuses or device_presence.
        return registry_reader.status(row, info, {})
    addresses = list(info.get("recent", []))
    online = info.get("online")
    if row["service"] == "vless" and row["name"]:
        try:
            data = await asyncio.wait_for(bot_jobs.shared_read(
                vl_call, "online", row["name"], presence_ref=row.get("ref")), timeout=8)
            online = data["online"]
            for item in data.get("addresses", []) + ([data["last_seen"]] if data.get("last_seen") else []):
                location = " · ".join(filter(None, (item.get("provider"), item.get("city"))))
                addresses.append(dict(ip=item["ip"], location=location, seen=item.get("seen", 0), live=online))
        except (RuntimeError, ValueError, OSError, KeyError, TypeError, asyncio.TimeoutError):
            pass
    elif row["service"] == "ovpn" and row["name"] and row.get("certificate_record") == "V":
        sessions = await ovpn_sessions(row["name"])
        if sessions is not None:
            online = bool(sessions)
            addresses.extend(dict(ip=s[1], live=True) for s in sessions)
    elif online and addresses:
        addresses[0] = dict(addresses[0], live=True)
    return online, addresses


async def card_statuses(card, card_presence, timeout):
    traffic = card.get("traffic", {})
    if registry_reader.enabled():
        live = await registry_reader.indicators(card)
        return [registry_reader.status(p, traffic.get(p["ref"], {}), live) for p in card["profiles"]]
    slots = asyncio.Semaphore(3)

    async def presence(row):
        async with slots:
            return await card_presence(row, traffic.get(row["ref"], {}))

    profiles = card["profiles"]
    tasks = [asyncio.create_task(presence(row)) for row in profiles]
    try:
        if tasks:
            await asyncio.wait(tasks, timeout=timeout if any(p["service"] == "vless" for p in profiles)
                               else min(timeout, 0.65))
        statuses = []
        for row, task in zip(profiles, tasks):
            if task.done():
                statuses.append(task.result())
            else:
                cached = traffic.get(row["ref"], {})
                statuses.append((cached.get("online"), cached.get("recent", [])))
        return statuses
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
