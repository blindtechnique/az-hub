"""Information, geolocation settings and traffic panels for Telegram."""
import asyncio
import html
import secrets
from pathlib import Path

import bot_admins
import bot_jobs
import registry_reader
import profile_status
from bot_keyboard import back, kb


async def section(c, action, *, stats, manager, show, backup):
    uid = c.from_user.id
    full = manager(uid)
    if action == "menu:settings":
        text = "⚙️ <b>Настройки</b>"
        rows = [[("🔔 Уведомления", "notify:menu")]]
        if full:
            rows.insert(0, [("👤 Администраторы и права", "admins:list")])
    elif action == "menu:reports":
        text = await bot_jobs.shared_read(asyncio.to_thread, stats, "traffic")
        rows = [[("🔄 Обновить", action)]]
        if full:
            rows.append([("📊 Отчёты за период и расписание", "schedule:report")])
    else:
        text = "🖥 <b>Обслуживание</b>"
        rows = [[("ℹ️ Информация о сервере", "info:server")]]
        if registry_reader.isolated() and Path(registry_reader.NODES_SOCKET).is_socket():
            try:
                available = await registry_reader.nodes(uid, "access")
            except (OSError, ValueError):
                available = {}
            if available.get("allowed") is True:
                rows.append([("🖥 Серверы", "nodes:list")])
        if full:
            rows.append([("🔄 Обновления", "upd:menu")])
        if backup:
            rows.append([("💾 Резервные копии", "archive:save")])
            if full:
                rows.append([("♻️ Восстановить из копии", "archive:restore")])
        if full and registry_reader.isolated():
            rows.append([("📋 Журнал действий", "admins:history:0")])
    return await show(c, text, kb(rows + [back()]))


async def node_screen(uid, token, state, prompt, text=None):
    standalone = registry_reader.features().get("controller")
    home = not token
    try:
        result = await registry_reader.nodes(uid, token, text)
        home = home or result.get("home", False)
        lines = []
        for line in result["lines"]:
            safe = html.escape(line)
            lines.append("<code>" + safe + "</code>" if line.startswith("az-hub --join ") else safe)
        body = "\n".join(lines)
        rows = [[(label, "nodes:" + key)] for label, key in result["buttons"]]
        if result.get("input"):
            await state.set_state(prompt)
            await state.update_data(node_token=result["input"])
        if any(line.startswith("az-hub --join ") for line in result["lines"]):
            rows = [[("Обновить список", "nodes:list")]]
    except (OSError, ValueError, KeyError):
        body = ("Экран устарел или управление недоступно. После изменения проверьте список серверов. "
                "Не повторяйте подтверждение.")
        rows = [[("Обновить сводку", "nodes:list")]]
    if home:
        rows.append(back("menu:main" if standalone else "menu:service"))
    return "🖥 <b>Серверы</b>\n\n" + body, kb(rows)


async def node_name(message, state, prompt):
    uid = message.from_user.id
    data = await state.get_data()
    token = data.get("node_token")
    if not token or bot_admins.request_actor() != uid:
        return
    await state.clear()
    title, markup = await node_screen(uid, token, state, prompt, message.text.strip())
    if bot_admins.request_actor() == uid and bot_jobs.current_visit():
        await message.answer(title, parse_mode="HTML", reply_markup=markup)


async def nodes(c, action, *, show, state, prompt):
    uid = c.from_user.id
    if not registry_reader.isolated() or bot_admins.request_actor() != uid:
        return
    token = action.partition(":")[2]
    if token != "list" and (len(token) != 24 or any(ch not in "0123456789abcdef" for ch in token)):
        return
    title, markup = await node_screen(uid, "" if token == "list" else token, state, prompt)
    return await show(c, title, markup)


async def server(c, *, stats, versions, manager, show, stats_py, geo=None):
    body, installed = await asyncio.gather(
        bot_jobs.shared_read(asyncio.to_thread, stats, "server"),
        bot_jobs.shared_read(asyncio.to_thread, versions),
    )
    rows = [[("🔄 Обновить", "info:server")]]
    if manager(c.message.chat.id):
        if geo is None:
            geo = Path(stats_py).with_name("az_geo.py").is_file()
        if geo:
            rows.append([("🌍 Геолокация", "geo:status")])
    lines = [body, "", "🗒 <b>Версии</b>"]
    for row in installed.splitlines():
        name, sep, version = row.partition(" · ")
        lines.append(f"<b>{html.escape(name)}</b>{sep}<i>{html.escape(version)}</i>")
    return await show(c, "\n".join(lines), kb(rows + [back("menu:service")]), stamp=True)


async def geo_request(uid, op, token=""):
    if bot_admins.request_actor() != uid:
        raise PermissionError
    result = await asyncio.to_thread(registry_reader.exchange, "/run/az-hub-bot-ipc/geo.sock",
                                     dict(actor=uid, op=op, confirm=token), 12)
    if bot_admins.request_actor() != uid:
        raise PermissionError
    return result


async def geo_menu(c, action, *, private_admin, manager, run, show, stats_py, state=None):
    if not private_admin(c) or not manager(c.from_user.id):
        return await show(c, "Настройки доступны владельцу и суперадминам.", kb([back("info:server")]))
    uid = c.from_user.id
    isolated = registry_reader.isolated()
    pending = None
    if state is not None:
        if isolated and action.startswith("https:"):
            pending = (await state.get_data()).get("geo_pending")
        await state.clear()
    retry = kb([[("Проверить состояние", "geo:status")], back("info:server")])
    unavailable = "Не удалось выполнить запрос. Проверьте состояние геолокации."
    token = ""
    if isolated and (action == "https" or action.startswith("https:")):
        if not pending or pending[:2] != (uid, action):
            return await show(c, "Подтверждение устарело. Откройте настройки заново.", retry)
        token = pending[2]
        action = "https"
    if action == "external":
        key = "https"
        if isolated:
            if state is None:
                return await show(c, unavailable, retry)
            try:
                ticket = (await geo_request(uid, "https"))["confirm"]
            except (OSError, ValueError, KeyError):
                return await show(c, unavailable, retry)
            key += ":" + secrets.token_hex(8)
            await state.update_data(geo_pending=(uid, key, ticket))
        return await show(c, "Передавать публичные IP клиентов сервису ipinfo.io по HTTPS? "
                          "Сервис увидит каждый запрошенный адрес.",
                          kb([[("Да, включить", "geo:"+key)], back("geo:status")]))
    choosing_period = action == "period"
    if choosing_period:
        action = "status"
    if action not in ("status", "local", "https", "off", "refresh",
                      "auto-daily", "auto-weekly", "auto-monthly", "auto-off"):
        return
    if isolated:
        try:
            result = await geo_request(uid, action, token)
            if result.get("error") == "validation":
                return await show(c, html.escape(result["message"]), retry)
            rc, out, err = 0, result["text"], ""
        except (OSError, ValueError, KeyError):
            return await show(c, unavailable, retry)
    else:
        script = Path(stats_py).with_name("az_geo.py")
        rc, out, err = await asyncio.to_thread(run, ["/usr/bin/python3", "-IB", str(script), action])
    status = (err or "Не удалось получить настройки") if rc else out
    if choosing_period and not rc and out.startswith("Локальная база"):
        period = next((line for line in out.splitlines() if line.startswith("Автообновление · ")), "")
        return await show(c, "<b>Геобаза</b>\n" + html.escape(period or "Период не определён") + "\n\n"
                          "Выберите, как часто проверять обновления. Ручная проверка останется доступна.",
                          kb([[("Ежедневно", "geo:auto-daily"), ("Еженедельно", "geo:auto-weekly")],
                              [("Ежемесячно", "geo:auto-monthly"), ("Выключить", "geo:auto-off")],
                              back("geo:status")]))
    rows = [[("Локальная база", "geo:local")], [("Внешний HTTPS", "geo:external")],
            [("Выключить", "geo:off")]]
    if not rc and out.startswith("Локальная база"):
        rows.insert(0, [("🔄 Обновить сейчас", "geo:refresh"), ("📅 Автообновление", "geo:period")])
    if rc or action == "refresh":
        rows.insert(0, [("Проверить состояние", "geo:status")])
    rows.append(back("info:server"))
    return await show(c, "<b>Геолокация</b>\n" + html.escape(status[:400]) +
                      "\n\nЛокальная база определяет город и сеть на сервере. "
                      "Внешний сервис получает IP клиентов. При отключении остаётся только IP.",
                      kb(rows))


async def profile_info(c, svc, name, refresh, target, *, stats, show):
    if svc == "ovpn":
        live, hist = await asyncio.gather(
            profile_status.ovpn_status(name),
            bot_jobs.shared_read(asyncio.to_thread, stats, "client", name, "openvpn"),
        )
        body = hist + "\n\n" + live if hist and "не найден" not in hist else f"📊 <b>{html.escape(name)}</b> · OpenVPN\n{live}"
    else:
        # Names are only unique within a layer.
        origin = {"vanilla": "vanilla", "antizapret3": "awg3", "vpn3": "awg3",
                  "antizapret31": "awg31", "vpn31": "awg31"}.get(svc, "awg2")
        body = await bot_jobs.shared_read(asyncio.to_thread, stats, "client", name, origin)
    return await show(c, body, kb([[("🔄 Обновить", refresh)], back(target)]), stamp=True)
