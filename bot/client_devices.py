"""Telegram menus for devices belonging to a client card."""
import html
import time

from client_confirm import confirmation
from bot_keyboard import back, kb
from message_format import address_lines, heading, presence as status_text
from client_card import access_hold, card_age, card_traffic, deletion_date


PROMPTS = {
    "dadd": ("device-add", "Введите название устройства, например «Телефон»."),
    "drename": ("device-rename", "Введите новое название устройства."),
    "dlimit": ("device-limit", "Сколько устройств разрешить этому клиенту? 0 снимает ограничение."),
}
ACTIONS = {
    "drevoke": "device-revoke",
    "dhwid": "device-hwid",
    "dclean": "device-clean",
    "drecover": "device-recover",
}
MENU_OPS = {"devices", "phone", *PROMPTS, *ACTIONS}
PAGE_SIZE = 10


async def plan(state, key, op, arg, call):
    result = await call(op, key, arg)
    apply = await confirmation(state, op, key, arg, result["confirm"], reset=True)
    target = ("hub:limits:" if op == "device-limit" else "hub:devices:") + key
    if op not in ("device-add", "device-limit"):
        target = f"hub:phone:{key}:{arg.partition(' ')[0]}"
    return heading("📱", "Подтверждение") + "\n\n" + html.escape(result["title"]), kb([[("Подтвердить", apply)], back(target)])


async def typed_value(text, pending, state, call):
    key, op, did = pending
    return await plan(state, key, op, (did + " " + text.strip()).strip(), call)


async def issue_plan(state, card, did, service, duration, preset, call):
    arg = f"{did} {service} {duration or '0'} {preset}"
    text, markup = await plan(state, card["id"], "device-issue", arg, call)
    if card.get("delete_at"):
        text += "\n⚠️ Без продления профиль удалится вместе с карточкой " + deletion_date(card["delete_at"])
    return text, markup


def device_list(card, page):
    key = card["id"]
    devices = card.get("devices", {})
    home = "hub:devices:" + key
    limit = card.get("device_limit")
    count = f"{len(devices)} из {limit}" if limit else f"{len(devices)} · без лимита"
    text = (heading("📱", "Устройства", card["name"][:80]) + f"\n\nЗарегистрировано · {count}\n\n"
            "<i>Смена IP и старые профили не занимают места. Копии одного ключа не различаются.</i>")
    last_page = max(0, (len(devices) - 1) // PAGE_SIZE)
    page = max(0, min(int(page or 0), last_page))
    start = page * PAGE_SIZE
    rows = [[(device["label"], f"hub:phone:{key}:{did}")]
            for did, device in list(devices.items())[start:start + PAGE_SIZE]]
    arrows = []
    if page:
        arrows.append(("←", f"{home}:{page - 1}"))
    if page < last_page:
        arrows.append(("→", f"{home}:{page + 1}"))
    if arrows:
        rows.append(arrows)
    if not card.get("device_limit") or len(devices) < card["device_limit"]:
        rows.append([("➕ Добавить устройство", "hub:dadd:"+key)])
    if not card.get("connections") or "device_limit" not in card:
        rows.append([("Лимит устройств", "hub:dlimit:"+key)])
    rows.append(back("hub:card:" + key))
    return text, kb(rows)


async def device_card(card, did, device, presence):
    key = card["id"]
    lines = [heading("📱", device["label"], card["name"][:80])]
    now = int(time.time())
    has_vless = False
    rows = []
    profiles = []
    traffic = card.get("traffic", {})
    for row in card["profiles"]:
        if row.get("device") != did:
            continue
        profiles.append(dict(row, protocol=html.escape(row["label"])))
        online, recent = await presence(row, traffic.get(row["ref"], {}))
        lines.extend(["", "<b>" + html.escape(row["label"]) + "</b> · " + status_text(online)])
        if recent:
            last = max(recent, key=lambda a: (bool(a.get("live")), a.get("seen") or 0))
            when = "сейчас" if last.get("live") else card_age(last.get("seen") or 0, now)
            lines.extend(address_lines(last["ip"], last.get("location"), when))
        rows.append([(row["label"], f"hub:dopen:{key}:{row['ref'][:20]}")])
        if row["service"] == "vless":
            mode = row.get("hwid")
            binding = {"bound": "включена", "waiting": "ожидается первый запрос"}.get(mode, "выключена")
            lines.append("Привязка устройства (HWID) · " + binding)
            has_vless = True
            prefix = f"hub:dhwid:{key}:{did}:"
            if not device.get("pending"):
                rows.append([("Сбросить привязку", prefix+"reset"), ("Отключить привязку", prefix+"off")] if mode else
                            [("Включить привязку", prefix+"bind")])
    if profiles:
        lines.extend(card_traffic(profiles, traffic, compact=True))
        if has_vless:
            lines.extend(["", "<i>HWID проверяется при обновлении подписки VLESS. Нужна поддержка X-HWID. "
                          "При привязке JSON на сайте недоступен. Для замены ключей отзовите устройство.</i>"])
    if device.get("pending"):
        lines.append("⚠️ Выпуск был прерван. Проверьте результат перед продолжением.")
        rows.append([("Проверить выпуск", f"hub:drecover:{key}:{did}")])
    else:
        missing = device.get("profile_count", len(device.get("refs", ()))) != len(profiles)
        if missing:
            lines.append("⚠️ Часть профилей отсутствует. Проверьте диагностику.")
            rows.append([("Отвязать отсутствующие записи", f"hub:dclean:{key}:{did}")])
        elif not card.get("missing") and not access_hold(card, now):
            if not profiles:
                lines.extend(["", "Добавьте протокол для выпуска отдельного ключа."])
            rows.append([("➕ Добавить протокол устройству", f"hub:dissue:{key}:{did}")])
        actions = [("Переименовать", f"hub:drename:{key}:{did}")]
        if not missing:
            actions.append(("Отозвать", f"hub:drevoke:{key}:{did}"))
        rows.append(actions)
    devices = list(card.get("devices", {}))
    page = devices.index(did) // PAGE_SIZE if did in devices else 0
    rows.append(back("hub:devices:" + key + (f":{page}" if page else "")))
    return "\n".join(lines), kb(rows)


async def menu(op, arg, card, *, state, input_state, call, presence):
    key = card["id"]
    if op == "devices":
        return device_list(card, arg)
    if op in PROMPTS:
        action, prompt = PROMPTS[op]
        await state.set_state(input_state)
        await state.update_data(device_input=(key, action, arg if op == "drename" else ""))
        target = f"hub:phone:{key}:{arg}" if op == "drename" else "hub:devices:" + key
        if op == "dlimit" and card.get("connections"):
            target = "hub:limits:" + key
        return prompt, kb([back(target)])
    did, _, value = arg.partition(":")
    if did not in card.get("devices", {}):
        raise ValueError("Откройте список устройств заново")
    if op in ACTIONS:
        return await plan(state, key, ACTIONS[op], (did + " " + value).strip(), call)
    return await device_card(card, did, card["devices"][did], presence)
