"""Pre-registry client lists and existing per-profile Telegram buttons."""
import asyncio

import bot_jobs
import client_sharing
import vless_delivery
from bot_keyboard import back, kb
from client_list import CLIENTS_PER_PAGE, position, remember
from message_format import heading


SVC_TAG = {"antizapret": "🌐", "vpn": "🔒", "antizapret3": "🌐³", "vpn3": "🔒³", "antizapret31": "🌐³·¹", "vpn31": "🔒³·¹"}


def is_list(data):
    return data in ("clients:menu", "clients:list") or data.startswith(("legacy:list:", "clients:list:"))


def page_number(data):
    try:
        return max(0, int(data.rsplit(":", 1)[1]))
    except (ValueError, IndexError):
        return 0


def clients_menu(versions, wg, ovpn, vless):
    rows = []
    if versions:
        # подпись зависит от того, какие слои подняты: 2.0, 3.0 или оба
        _lbl = "➕ AmneziaWG " + " / ".join(versions)
        rows.append([(_lbl, "awg:menu")])
    row2 = []
    if wg:
        row2.append(("➕ WireGuard / AWG 1.5", "vanilla:add"))
    if ovpn:
        row2.append(("➕ OpenVPN", "ovpn:menu"))
    if row2:
        rows.append(row2)
    # временные клиенты — только для слоя (наш механизм TTL) или OpenVPN
    if versions or ovpn:
        rows.append([("⏳ Временный клиент", "temp:menu")])
    if vless:
        rows.append([("➕ VLESS", "vl:add")])
    rows.append([("📋 Список клиентов", "clients:list")])
    rows.append(back())
    return kb(rows)


ROUTERS = {"mikrotik": "MikroTik / RouterOS", "openwrt": "OpenWrt", "tplink": "TP-Link"}


def download_menu(svc, name, target, *, mobile, keenetic):
    rows = [[("📄 Обычный конфиг", f"cldl:{svc}:{name}")]]
    if svc == "ovpn" and keenetic:
        rows.append([("📡 Keenetic / Netcraze · AntiZapret UDP", f"clkn:{svc}:{name}")])
    elif keenetic and (svc in SVC_TAG or svc == "vanilla"):
        action = "clkv" if svc == "vanilla" and keenetic == "vpn" else "clkn"
        rows.append([("📡 Keenetic / Netcraze · .conf", f"{action}:{svc}:{name}")])
    if keenetic:
        action = "clrv" if svc == "vanilla" and keenetic == "vpn" else "clrt"
        for vendor, title in ROUTERS.items():
            if svc not in ("vanilla", "ovpn") and vendor != "openwrt":
                continue
            proto = "OpenVPN UDP" if svc == "ovpn" else "WG / AWG" if svc == "vanilla" and vendor == "openwrt" else "WG" if svc == "vanilla" else "AWG"
            rows.append([(f"📡 {title} · {proto}", f"{action}:{vendor}:{svc}:{name}")])
    if mobile:
        rows.append([("📱 Мобильный профиль · MTU до 1280", f"clmob:{svc}:{name}")])
    return kb(rows + [back(target)])


def client_menu(svc: str, name: str, *, target=None, detail=None, delivery=(), download=None, can_remove=True):
    rows = [
        [("ℹ️ Информация", detail or f"clinfo:{svc}:{name}")],
        [("📥 Скачать конфиг", download or f"cldl:{svc}:{name}")]]
    rows.extend([button] for button in delivery)
    if can_remove:
        rows.append([("🗑 Удалить", f"cldel:{svc}:{name}")])
    rows.append(back(target) if target else [("⬅️ К списку", "clients:list")])
    return kb(rows)


def collect(run, stock, client_sh, name_re):
    rows = []
    for svc in ("antizapret", "antizapret3", "vpn3", "antizapret31", "vpn31", "vpn"):
        rc, out, _ = run([client_sh, "list", svc])
        if not rc:
            rows.extend((svc, n) for n in map(str.strip, out.splitlines()) if name_re.fullmatch(n))
    for svc, option, skip in (("vanilla", "6", {"antizapret", "vpn"}), ("ovpn", "3", {"antizapret-server"})):
        rc, out, _ = stock([option], timeout=60)
        if not rc:
            rows.extend((svc, n) for n in map(str.strip, out.splitlines()) if n not in skip and name_re.fullmatch(n))
    return rows


def page(items, number, titles, *, message=None):
    pages = max(1, (len(items) + CLIENTS_PER_PAGE - 1) // CLIENTS_PER_PAGE)
    number = max(0, min(number, pages - 1))
    if message is not None:
        remember(message, (number, ""))
    start = number * CLIENTS_PER_PAGE
    chunk = items[start:start + CLIENTS_PER_PAGE]
    tags = {**SVC_TAG, "vanilla": "🅰️", "ovpn": "📄"}
    rows = [[(f"{tags[svc]} {name}", f"cli:{svc}:{name}")] for svc, name in chunk]
    if pages > 1:
        rows.append([("⬅️", f"clients:list:{(number-1) % pages}"),
                     (f"стр. {number+1}/{pages}", f"clients:list:{number}"),
                     ("➡️", f"clients:list:{(number+1) % pages}")])
    rows.append(back("clients:menu"))
    lines = [heading("👥", "Клиенты", str(len(items))), ""]
    names = {**titles, "vanilla": "WireGuard / AWG 1.5", "ovpn": "OpenVPN"}
    lines.extend(f"{tags[svc]} {names[svc]}" for svc in dict.fromkeys(s for s, _ in chunk))
    if not chunk:
        lines.append("Клиентов пока нет.")
    if pages > 1:
        lines.append(f"\nПоказаны {start + 1}–{start + len(chunk)} из {len(items)}")
    return "\n".join(lines), kb(rows)


async def menu(c, state, data, *, show, menu_buttons, read_list, titles, name_re, has_registry,
               browse, info, send, bot, home):
    if is_list(data):
        await state.clear()
        if data == "clients:menu":
            remember(c.message, (0, ""))
            return await show(c, heading("👥", "Клиенты"), await asyncio.to_thread(menu_buttons))
        items = await asyncio.to_thread(read_list)
        number = position(c.message)[0] if data == "clients:list" else page_number(data)
        return await show(c, *page(items, number, titles, message=c.message))

    op, _, profile = data.partition(":")
    vendor = ""
    if op in ("clrt", "clrv"):
        vendor, _, profile = profile.partition(":")
        if vendor not in ROUTERS:
            return await show(c, "Откройте профиль заново.", kb([back("clients:menu")]))
    svc, _, name = profile.partition(":")
    services = {**titles, "vanilla": "WireGuard / AWG 1.5 · оба режима", "ovpn": "OpenVPN"}
    if svc not in services or not name_re.fullmatch(name):
        return await show(c, "Откройте профиль заново.", kb([back("clients:menu")]))
    if op == "cli":
        delivery = []
        if svc != "ovpn" and has_registry:
            delivery = await client_sharing.legacy_buttons(svc, name, browse)
        return await show(c, heading("👤", name, services[svc]), client_menu(svc, name, delivery=delivery))
    if op == "clinfo":
        return await info(c, svc, name, data, f"cli:{svc}:{name}")
    if op in ("cldl", "clmob", "clkn", "clkv", "clrt", "clrv"):
        if op in ("clkv", "clrv") and svc != "vanilla":
            return await show(c, "Откройте профиль WireGuard заново.", kb([back("clients:menu")]))
        if op == "clmob" and svc not in SVC_TAG:
            return await show(c, "Откройте профиль AWG заново.", kb([back("clients:menu")]))
        async with bot_jobs.activity(bot, c.message.chat.id):
            options = {"clmob": {"mobile": True}, "clkn": {"keenetic": True}, "clkv": {"keenetic": "vpn"}}.get(op, {})
            if vendor:
                options = {"router": vendor + ("-vpn" if op == "clrv" else "")}
            if await send(c.message.chat.id, svc, name, **options) is False:
                return
        return await vless_delivery.finish_delivery(c.message, home)
