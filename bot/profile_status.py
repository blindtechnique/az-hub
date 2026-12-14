"""Live profile status for client cards and detailed OpenVPN statistics."""
import asyncio
import html
import time

import bot_jobs


def human_bytes(n: int) -> str:
    f = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if f < 1024 or u == "TB":
            return f"{int(f)}B" if u == "B" else f"{f:.1f}{u}"
        f /= 1024
    return f"{f:.1f}TB"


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
    sessions = await ovpn_sessions(name)
    name = html.escape(name)
    if sessions is None:
        return "OpenVPN · статус недоступен"
    if not sessions:
        return (f"📄 <b>{name}</b> · OpenVPN ⚪️ офлайн\n"
                "Активных сессий нет. Накопленный трафик доступен в карточке клиента.")
    total_rx = sum(row[3] for row in sessions)
    total_tx = sum(row[4] for row in sessions)
    out = [f"📄 <b>{name}</b> · OpenVPN 🟢 онлайн",
           f"Трафик сессий: ↓{human_bytes(total_rx)} ↑{human_bytes(total_tx)}", ""]
    for tunnel, ip, since, rx, tx in sessions:
        if since.isdecimal() and len(since) <= 10:
            since = time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(int(since)))
        out.append(f"🔌 {html.escape(tunnel)} · <code>{html.escape(ip)}</code> · с {html.escape(since)}\n"
                   f"    ↓{human_bytes(rx)} ↑{human_bytes(tx)}")
    return "\n".join(out)


async def presence(row, info, vl_call):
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
    slots = asyncio.Semaphore(3)

    async def presence(row):
        async with slots:
            return await card_presence(row, traffic.get(row["ref"], {}))

    profiles = card["profiles"]
    tasks = [asyncio.create_task(presence(row)) for row in profiles]
    try:
        if tasks:
            await asyncio.wait(tasks, timeout=timeout)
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
