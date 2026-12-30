"""Access term, suspension and shared traffic quota for a client card."""
import html
import re
import time

from client_confirm import confirmation
from bot_keyboard import back, kb
from message_format import heading
from client_card import access_reason, access_text, budget_text, card_access, deletion_date, hub_profile, speed_text


def budget_summary(plan, value):
    text = ("<b>Изменить квоту всей карточки?</b>\n" + budget_text(plan)
            + "\n\nУчитываются скачивание и отправка на всех устройствах. "
              "Сроки, ручная пауза и отдельные лимиты VLESS сохранятся.")
    if value == "reset":
        text += "\nОбнулится только расход общей квоты. История трафика сохранится."
    if value == "block":
        text += "\nПосле исчерпания квоты доступ закроется."
    if value.startswith("period-"):
        text += "\nТекущий расход сохранится." if value != "period-off" else "\nАвтоматический сброс отключится."
    if value.startswith("+") and plan.get("period"):
        text += "\nПополнение действует до ближайшего сброса."
    if plan["exhausted"] and not plan.get("slowed"):
        text += "\n⚠️ Лимит исчерпан. Доступ закроется при синхронизации."
    return text


def access_summary(plan):
    rule = plan["access"]
    reason = access_reason(rule, time.time())
    lines = ["<b>Изменить доступ всей карточки?</b>",
             "Профилей вместе с устройствами — " + str(len(plan["profiles"])),
             "📅 " + access_text(rule),
             "Ручная пауза — " + ("включена" if rule["paused"] else "выключена")]
    if reason or plan.get("closed"):
        lines.append("Доступ закрыт по общему правилу.")
    for row in plan["profiles"][:10]:
        _, date, _ = card_access(row, time.time())
        details = " · " + date if row.get("expires") else ""
        lines.append("• " + html.escape(hub_profile(row) + details))
    if len(plan["profiles"]) > 10:
        lines.append("Остальные профили видны в карточке.")
    lines.extend("⚠️ " + html.escape(w) for w in plan.get("warnings", []))
    if plan.get("delete_at"):
        lines.append("🗑 Без продления вся карточка будет удалена " + deletion_date(plan["delete_at"]))
    if plan.get("missing"):
        lines.append("⚠️ Часть профилей не найдена. Проверьте применение.")
    lines.append("Ключи сохранятся. Личные сроки, сертификаты и квоты продолжают действовать. "
                 "Изменения применяются при синхронизации.")
    if any(r["source"] == "vless" for r in plan["profiles"]):
        lines.append("При блокировке Xray закроет и текущие соединения этого клиента."
                     if plan.get("selective_disconnect") else
                     "Открытые потоки VLESS могут продолжить работу.")
    if any(r["source"].startswith("awg") and r.get("expires") for r in plan["profiles"]):
        lines.append("⚠️ У AWG есть отдельный срок удаления. Общее продление его не меняет.")
    return "\n".join(lines)


MODES = {"az": "AntiZapret", "vpn": "Полный VPN"}


def mode_menu(card):
    key = card["id"]
    rule = card.get("access", {})
    disabled = rule.get("disabled_modes", [])
    lines = [heading("🔐", "Режимы доступа", card["name"][:120]), ""]
    rows = []
    for mode, label in MODES.items():
        on = mode not in disabled
        lines.append(("✅ " if on else "⏸ ") + label)
        action = "off" if on else "on"
        title = "полный VPN" if mode == "vpn" else label
        rows.append([(("Отключить " if on else "Включить ") + title,
                      f"hub:modes:{key}:mode-{mode}-{action}")])
    lines.extend(["", "Для всех устройств клиента и всех его протоколов. Ссылка на страницу сохранится."])
    reason = access_reason(rule, time.time()) or ("квота исчерпана" if (card.get("budget",{}).get("exhausted") and not card["budget"].get("slowed")) else "")
    if reason:
        lines.extend(["", "⏸ Общая блокировка · " + reason])
    if card.get("access_warning"):
        lines.extend(["", "⚠️ " + html.escape(card["access_warning"])])
    return "\n".join(lines), kb(rows + [back("hub:card:" + key)])


def mode_summary(result, name, value):
    _, mode, action = value.split("-")
    verb = "Отключить" if action == "off" else "Включить"
    lines = [f"<b>{verb} «{MODES[mode]}» для {html.escape(name[:120])}?</b>", ""]
    if action == "off":
        lines.append("Старые конфиги этого режима перестанут передавать трафик после применения. "
                     "Из общей подписки режим исчезнет при её обновлении.")
        if not result["selective_disconnect"] and any(r["source"] == "vless" for r in result["profiles"]):
            lines.append("Эта сборка Xray может сохранить уже открытые соединения до разрыва.")
    else:
        lines.append("Старые конфиги снова заработают в пределах срока и квоты. "
                     "Общая пауза сохранится. Обновите подписку, чтобы вернуть режим в приложение.")
    lines.extend(["", "Изменение коснётся всех устройств клиента. Второй режим и ссылка останутся прежними."])
    if result.get("missing"):
        lines.append("⚠️ Часть профилей не найдена. Проверьте применение.")
    lines.extend("⚠️ " + html.escape(w) for w in result.get("warnings", []))
    return "\n".join(lines)


async def plan(op, key, value, state, call, *, name=None):
    result = await call(op, key, value)
    if op == "speed":
        text = ("<b>Изменить скорость всех устройств?</b>\n" + speed_text(result)
                + "\nОбщий лимит для всех протоколов. Переход займёт несколько секунд.")
        if result.get("warning"):
            text += "\n" + result["warning"]
    elif name is not None:
        text = mode_summary(result, name, value)
    else:
        text = budget_summary(result, value) if op == "budget" else access_summary(result)
    apply = await confirmation(state, op, key, value, result["confirm"], reset=True)
    parent = "modes" if name is not None else op
    if op == "access" and value in ("pause", "resume"):
        parent = "card"
    return text, kb([[("Подтвердить в течение 2 минут", apply)], back(f"hub:{parent}:{key}")])


async def typed_value(text, data, state, call):
    value = text.strip()
    if data.get("speed_input"):
        return await plan("speed", data["speed_input"], value, state, call)
    if data.get("budget_input"):
        owner, prefix = data["budget_input"]
        return await plan("budget", owner, prefix + value, state, call)
    if re.fullmatch(r"[0-9]{2}\.[0-9]{2}\.[0-9]{4}", value):
        value = "-".join(reversed(value.split(".")))
    if not re.fullmatch(r"[0-9]{1,5}|[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("Введите число дней или дату ДД.ММ.ГГГГ")
    return await plan("access", data["access_input"], value, state, call)


async def menu(op, key, arg, card, *, state, input_state, call):
    parent = ("hub:limits:" if card.get("connections") else "hub:card:") + key
    if op == "speed":
        if card.get("speed_unavailable"):
            return (heading("🚦", "Скорость", card["name"][:120]) + "\n\n"
                    + html.escape(card["speed_unavailable"])
                    + "\n\nДля общего лимита нужны все протоколы клиента.",
                    kb([[("🔄 Проверить снова", "hub:speed:"+key)], back(parent)]))
        if not card.get("speed"):
            raise ValueError("Ограничитель скорости недоступен. Откройте карточку заново.")
        prefix = f"hub:speed:{key}:"
        if arg == "custom":
            await state.set_state(input_state)
            await state.update_data(speed_input=key)
            return ("Укажите скорость в Мбит/с. Например, 20 в обе стороны или 20/5 для скачивания и отдачи.",
                    kb([back(f"hub:speed:{key}")]))
        if arg:
            return await plan(op, key, arg, state, call)
        normal = card.get("normal_speed",card["speed"])
        body = (heading("🚦", "Скорость", card["name"][:120]) + "\n\n" + speed_text(normal)
                + "\n\nСкорость делится между всеми протоколами и устройствами клиента.")
        rows = [[(n + " Мбит/с", prefix+n) for n in ("5","10","20")],
                [("Своя скорость", prefix+"custom")]]
        if card.get("budget",{}).get("slowed"):
            body += "\nСейчас действует ограничение по квоте. Здесь меняется обычная скорость."
        if normal["down"] or normal["up"]:
            rows.append([("Без ограничений", prefix+"0")])
        return body, kb(rows + [back(parent)])
    if op == "modes":
        if not arg:
            return mode_menu(card)
        if not re.fullmatch("mode-(az|vpn)-(on|off)", arg):
            raise ValueError("Откройте режимы доступа заново")
        return await plan("access", key, arg, state, call, name=card["name"])
    if op == "budget":
        quota = card.get("budget", {})
        prefix = f"hub:budget:{key}:"
        if arg == "period":
            return ("<b>Когда обновлять квоту?</b>\nВ 00:00 UTC. Текущий расход сохранится.",
                    kb([[("Каждый день", prefix+"period-day")], [("По понедельникам", prefix+"period-week")],
                        [("1-го числа месяца", prefix+"period-month")], [("Без сброса", prefix+"period-off")],
                        back(prefix[:-1])]))
        if card.get("speed_unavailable") and (arg in ("action", "slower") or arg.startswith("slow-")):
            return ("<b>Снижение скорости недоступно</b>\n" + html.escape(card["speed_unavailable"]),
                    kb([[("Закрыть доступ", prefix+"block")], back(prefix[:-1])]))
        if arg == "action":
            return ("<b>Когда квота исчерпана</b>\nПополнение или сброс вернут обычную скорость, если снова есть остаток.",
                    kb([[("Закрыть доступ", prefix+"block")],
                        [(v+" Мбит/с", prefix+"slow-"+v) for v in ("1","2","5")],
                        [("Своя скорость", prefix+"slower")],back(prefix[:-1])]))
        if arg == "slower":
            await state.set_state(input_state)
            await state.update_data(budget_input=(key,"slow-"))
            return "Введите скорость в Мбит/с от 1 до 10000 для обоих направлений.", kb([back(prefix+"action")])
        if arg in ("custom", "add"):
            await state.set_state(input_state)
            await state.update_data(budget_input=(key, "+" if arg == "add" else ""))
            question = "Сколько ГБ добавить?" if arg == "add" else "Какой общий лимит установить в ГБ?"
            return question + " Например, 12,5.", kb([back(f"hub:budget:{key}")])
        if arg:
            return await plan(op, key, arg, state, call)
        body = (heading("📦", "Лимит трафика", card["name"][:120]) + "\n\n" + budget_text(quota, card.get("quota_checked"))
                +"\n\nОдна квота на все устройства и протоколы. Считаются оба направления через сервер. "
                 "Первый отсчёт начинается при включении. Продление и смена лимита сохраняют расход. "
                 "При отключённом лимите счётчик квоты стоит. Возможен перерасход между опросами.")
        rows = [[(n + " ГБ", prefix + n) for n in ("10", "50", "100")],
                [("Свой объём", prefix + "custom")]]
        if quota.get("limit"):
            rows.append([("Период",prefix+"period"),("После исчерпания",prefix+"action")])
            if not quota.get("throttle"):
                body += "\nПосле исчерпания доступ закрывается."
            rows.extend([[("Пополнить", prefix + "add")], [("Без лимита", prefix + "0")]])
        if quota.get("used") or quota.get("limit"):
            rows.append([("Обнулить расход квоты", prefix + "reset")])
        return body, kb(rows + [back(parent)])

    if arg.startswith(("matrix:", "mode-")):
        raise ValueError("Откройте подключения заново.")
    if arg == "custom":
        await state.set_state(input_state)
        await state.update_data(access_input=key)
        return ("Введите число дней для продления или последнюю дату доступа "
                          "включительно в формате ДД.ММ.ГГГГ (UTC).", kb([back("hub:access:"+key)]))
    if arg:
        return await plan(op, key, arg, state, call)
    rule = card.get("access", {})
    prefix = "hub:access:" + key + ":"
    toggle = ("▶️ Снять паузу", prefix+"resume") if rule.get("paused") else ("⏸ Приостановить", prefix+"pause")
    reason = access_reason(rule, time.time())
    budget = card.get("budget", {})
    if not reason and budget.get("exhausted") and not budget.get("slowed"):
        reason = "общая квота исчерпана"
    status = "⏸ Доступ приостановлен · " + reason if reason else "🟢 Общей блокировки нет"
    body = (heading("📅", "Доступ и срок", card["name"][:120]) + "\n\n" + access_text(rule)
            + "\n" + status
            + "\n\nДля всех протоколов и устройств. Дни добавляются к оставшемуся сроку "
              "или отсчитываются с текущего момента. Продление сохраняет ручную паузу. "
              "Отдельные ограничения профилей остаются в силе.")
    if card.get("access_warning"):
        body += "\n⚠️ " + html.escape(card["access_warning"])
    extra = []
    if card.get("delete_at"):
        body += "\n🗑 Удаление всей карточки " + deletion_date(card["delete_at"])
        extra.append([("Сохранить после истечения",prefix+"retain")])
    return body, kb(extra + [[("+"+n+" дн.", prefix+n) for n in ("7","30","90")],
                                   [("Другой срок или дата", prefix+"custom")],
                                   [("Убрать общий срок", prefix+"unlimited")],
                                   *([] if card.get("connections") else [[toggle]]), back(parent)])
