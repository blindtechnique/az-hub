"""Presentation of the unified AZ Hub client card."""
import html
import os
import re
import time

from message_format import address_lines, heading, presence as status_text, traffic as traffic_line, utc, volume as card_bytes

# Keep old profiles readable. New names must also pass the profile worker.
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
NEW_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,31}")


def hub_profile(row):
    archive = " · архив" if row.get("certificate_record", "V") != "V" else ""
    return (row["name"] or "Без имени") + " · " + row["label"] + archive


def card_age(seen, now):
    if not seen:
        return "время неизвестно"
    delta = max(0, now - int(seen))
    if delta < 60:
        return "меньше минуты назад"
    if delta < 3600:
        return f"{delta//60} мин назад"
    if delta < 86400:
        return f"{delta//3600} ч назад"
    return time.strftime("%d.%m.%Y", time.gmtime(seen))


def card_access(row, now):
    from datetime import datetime, timezone
    end = row.get("expires", 0)
    if row["service"] == "ovpn":
        try:
            fmt = "%Y%m%d%H%M%SZ" if len(end) == 15 else "%y%m%d%H%M%SZ"
            end = datetime.strptime(end, fmt).replace(tzinfo=timezone.utc).timestamp()
        except (ValueError, TypeError, OverflowError):
            end = None
    if row.get("certificate_record", "V") != "V":
        reason = "архивный сертификат"
    elif end and end <= now:
        reason = "сертификат истёк" if row["service"] == "ovpn" else "срок истёк"
    elif row.get("exhausted"):
        reason = "лимит исчерпан"
    elif end is None or (row.get("limit_bytes") and row.get("exhausted") is None):
        reason = "статус неизвестен"
    else:
        reason = ""
    if row["service"] == "ovpn":
        end = 0  # The certificate affects usability, not the card's access deadline.
    date = ("Срок неизвестен" if end is None else
            time.strftime("До %d.%m.%Y", time.gmtime(end)) if end else "Без ограничения срока")
    limit = row.get("limit_bytes", 0)
    return reason, date, ("Лимит " + card_bytes(limit) if limit else "Без лимита трафика")


def card_traffic(profiles, traffic, *, compact=False):
    lines = ["", "📊 <b>Трафик</b>"]
    totals = {}
    counters = []
    for row in profiles:
        proto = row["protocol"]
        info = traffic.get(row["ref"], {})
        if "up" not in info:
            continue
        totals[proto] = totals.get(proto, 0) + info["total"]
        counters.append(info)
    if not counters:
        return []
    for title, prefix in (("Всего", ""), ("Сегодня", "today_")):
        if all(prefix + "up" in item and prefix + "down" in item for item in counters):
            down, up = (sum(item[prefix + k] for item in counters) for k in ("down", "up"))
            lines.append(f"{title}    {traffic_line(down, up)}")
    if not compact:
        lines.append("<i>За сутки по UTC · ↓ скачано, ↑ отправлено клиентом</i>")
        lines.append("")
        lines.extend(f"{proto}    {card_bytes(n)}" for proto, n in totals.items())
    return lines


def deletion_date(stamp):
    return utc(stamp)


def access_text(rule):
    end = rule.get("until", 0)
    return "До " + utc(end) if end else "Без ограничения срока"


def access_reason(rule, now):
    if rule.get("paused"):
        return "ручная пауза"
    if rule.get("until") and rule["until"] <= now:
        return "общий срок истёк"
    return ""


def access_hold(card, now):
    budget = card.get("budget", {})
    return access_reason(card.get("access", {}), now) or (
        "общая квота исчерпана" if budget.get("exhausted") and not budget.get("slowed") else "")


def can_add_profile(card, hold):
    return (not hold and not card.get("missing") and not card.get("deleting")
            and any(NEW_NAME_RE.fullmatch(n) for n in card.get("names", [])))


def configurable_profiles(card):
    return [p for p in card["profiles"] if not p.get("device")
            and (p.get("wg_delivery") or p["service"] == "vless")]


def speed_text(rate):
    if not rate["down"] and not rate["up"]:
        return "Скорость без ограничений"
    down, up = rate["down"] or "∞", rate["up"] or "∞"
    return f"Скорость ↓ {down}  ↑ {up} Мбит/с"


def remaining_text(limit, used):
    left = max(0, limit-used)
    # Avoid showing 0% when a small usable balance is still present.
    tenths = left*1000//limit
    percent = f"{tenths//10},{tenths%10}" if tenths%10 else str(tenths//10)
    if left and not tenths:
        percent = "менее 0,1"
    return f"{card_bytes(left)} ({percent}%)"


def budget_text(q, checked=None):
    limit,used = q.get("limit",0),q.get("used",0)
    if not limit:
        return "Общий трафик · без лимита" + ("\nУчтено ранее · " + card_bytes(used) if used else "")
    extra = ""
    if q.get("period"):
        label = {"day":"Сутки","week":"Неделя","month":"Месяц"}[q["period"]]
        extra = "\n" + label + " · сброс " + utc(q["next_reset"])
        if limit != q["base_limit"]:
            extra += "\nСледующая квота · " + card_bytes(q["base_limit"])
    if q.get("throttle"):
        extra += ("\nКвота исчерпана · до " if q.get("slowed") else "\nПосле исчерпания · до ") + str(q["throttle"]) + " Мбит/с"
    if checked:
        extra += "\nСверка квоты · " + time.strftime("%d.%m.%Y %H:%M:%S UTC", time.gmtime(checked))
    return ("Общий лимит · " + card_bytes(limit) + "\nПотрачено · " + card_bytes(used)
            + " · осталось " + remaining_text(limit, used) + extra)


def profile_labels(card, source):
    proto, _, mode = source["label"].partition(" · ")
    if proto.startswith("AWG "):
        proto = "AmneziaWG " + proto[4:]
    prefix = (source["name"] + " · " if len(card["names"]) > 1 and source["name"] else "")
    if source.get("device"):
        prefix = card["devices"][source["device"]]["label"] + " · "
    title = prefix + proto
    mode = "Полный VPN" if mode == "VPN" else mode
    button = title + (" · " + mode if mode else "")
    modes = ("az", "vpn") if source["service"] in ("vless","ovpn") else (
        "vpn" if mode == "Полный VPN" else "az",)
    return proto, button, modes


def render_protocols(card, presence, now, hold, *, from_give=False):
    key = card["id"]
    rule = card.get("access", {})
    lines = card_heading(card)
    rows, links = [], []
    for source, (online, _) in zip(card["profiles"], presence, strict=True):
        _, button, modes = profile_labels(card, source)
        blocked = source.get("disabled_modes", rule.get("disabled_modes", []))
        reason, date, limit = card_access(source, now)
        reason = hold or reason
        ref = source["ref"]
        dot = "🟢 " if online else "⚪ "
        if all(m in blocked for m in modes) or (reason and reason != "статус неизвестен"):
            dot = "⏸ "
        rows.append([(dot + button[:90], f"hub:open:{key}:{ref[:20]}" + (":give" if from_give else ""))])
        extra = []
        if card.get("connections"):
            extra.extend(label + " выключен" for m, label in (("az", "AntiZapret"), ("vpn", "Полный VPN"))
                         if m in modes and m in blocked)
        if reason and not hold:
            extra.append(reason)
        end = source.get("expires", 0)
        if source["service"] != "ovpn" and (end is None or end and (
                not rule.get("until") or end < rule["until"])):
            extra.append(date)
        if source.get("limit_bytes"):
            extra.append(limit)
        if extra:
            links.append(html.escape(button) + " · " + " · ".join(extra))

    parent = "extra" if card.get("connections") else "card"
    nav = [("⬅️ Назад", f"hub:{'give' if from_give else parent}:{key}")]
    title = "📁 Профили и ключи" if card.get("connections") else "🔌 Протоколы"
    lines.append("<b>" + ("📥 Скачать конфиги" if from_give else title) + "</b>")
    if hold:
        lines.append("⏸ Доступ приостановлен · " + hold)
    if rule.get("until"):
        lines.append("📅 " + access_text(rule))
    if card.get("access_warning"):
        lines.append("⚠️ " + html.escape(card["access_warning"]))
    if not rows:
        lines.append("Нет подключений")
    else:
        for mode_id, label in (("az", "AntiZapret"), ("vpn", "Полный VPN")):
            if not card.get("connections") and mode_id in rule.get("disabled_modes", []):
                lines.append("⏸ " + label + " выключен для всех протоколов")
        for item in links:
            if len(html.unescape("\n".join(lines + [item]))) > 3850:
                lines.append("Остальные ограничения смотрите в профилях.")
                break
            lines.append(item)
    matrix = card.get("connections")
    if not from_give and (not matrix or (not matrix.get("rows") and can_add_profile(card, hold))):
        rows.append([("➕ Добавить протокол", "hub:new:" + key)])
    rows.append(nav)
    return "\n".join(lines), rows


def card_heading(card):
    return [heading("👤", card["name"][:120]), ""]


def render_stats(card, profiles, addresses, now):
    key = card["id"]
    lines = card_heading(card)
    lines.extend(card_traffic(profiles, card.get("traffic", {})) or ["📊 <b>Статистика</b>"])
    append_addresses(lines, addresses, now, compact=False)
    return "\n".join(lines).rstrip(), [[("🔄 Обновить", "hub:stats:" + key)], [("⬅️ Назад", "hub:card:" + key)]]


def render_card(card, presence, *, page_available, view="card", checking=False, mtproxyl=False):
    now = int(time.time())
    rule = card.get("access", {})
    budget = card.get("budget", {})
    hold = access_hold(card, now)
    if view in ("protocols", "give-files"):
        return render_protocols(card, presence, now, hold, from_give=view == "give-files")
    profiles, addresses, states, reasons, dates = [], {}, [], [], set()
    for source, (online, recent) in zip(card["profiles"], presence, strict=True):
        proto, _, modes = profile_labels(card, source)
        blocked = source.get("disabled_modes", rule.get("disabled_modes", []))
        profiles.append(dict(source, protocol=html.escape(proto)))
        states.append(online)
        for item in recent:
            ip = item["ip"]
            old = addresses.get(ip, {})
            rank = (bool(item.get("live")), int(item.get("seen") or 0))
            if ip:
                addresses[ip] = dict(rank=max(rank, old.get("rank", (False, 0))),
                                     location=item.get("location") or old.get("location", ""))
        reason, date, _ = card_access(source, now)
        dates.add(date)
        reasons.extend(hold or reason or ("режим выключен" if m in blocked else "") for m in modes)
    if view == "stats":
        return render_stats(card, profiles, addresses, now)

    lines = card_heading(card)
    notes = html.escape(card["description"])
    traffic = card.get("traffic", {})
    if card.get("access_warning"):
        lines.append("⚠️ " + html.escape(card["access_warning"]))
    if rule.get("until"):
        lines.append("📅 До " + deletion_date(rule["until"]))
    if card.get("delete_pending"):
        lines.append("🗑 Удаление не завершено. Проверьте оставшиеся профили.")
    elif card.get("delete_at"):
        lines.append("🗑 " + ("Удаление началось. Проверьте журнал." if card.get("deleting") else
                              "Удаление без продления · " + deletion_date(card["delete_at"])))
    if hold:
        lines.append("⏸ Доступ приостановлен · " + hold)
    elif not profiles:
        lines.append("Нет доступных профилей")
    elif card.get("access_warning"):
        lines.append("❔ Проверьте фактический доступ")
    elif not any(reasons):
        lines.append("🟢 Доступ открыт")
    elif "статус неизвестен" in reasons:
        lines.append("❔ Доступ известен не для всех подключений")
    elif all(reasons):
        lines.append("⏸ Доступ приостановлен")
    else:
        lines.append("🟡 Доступ открыт частично")
    if not hold and "лимит исчерпан" in reasons:
        lines.append("📦 Исчерпан отдельный лимит VLESS")
    if card.get("connections"):
        for mode, title in (("az", "AntiZapret"), ("vpn", "Полный VPN")):
            allowed = [r["label"] for r in card["connections"]["rows"] if r[mode] is True]
            if allowed or any(r[mode] is False for r in card["connections"]["rows"]):
                lines.append(title + " · " + (", ".join(map(html.escape, allowed)) or "выключен"))
    elif rule.get("disabled_modes"):
        off = rule["disabled_modes"]
        lines.append("⏸ Выключено · " + ", ".join(label for m, label in
                     (("az", "AntiZapret"), ("vpn", "Полный VPN")) if m in off))
    profile_menu = "«Управление клиентом → Профили и ключи»" if card.get("connections") else "«Протоколы»"
    if rule.get("until"):
        if any(r["service"] != "ovpn" and r.get("expires") and r["expires"] < rule["until"] for r in profiles):
            lines.append("📅 У части профилей срок короче")
    elif len(dates) == 1:
        lines.append("📅 " + next(iter(dates)))
    elif dates:
        lines.append("📅 Разные сроки · см. " + profile_menu)
    limited = [r for r in profiles if r.get("limit_bytes")]
    per_limit = bool(limited) and sum(r["service"] == "vless" for r in profiles) > 1
    lines.append("📦 " + budget_text(budget, card.get("quota_checked")))
    speed = card.get("speed")
    if card.get("speed_warning"):
        lines.append("⚠️ Проверьте ограничитель скорости")
    elif speed and (speed["down"] or speed["up"]):
        lines.append("🚦 " + speed_text(speed))
    if limited and not per_limit:
        lines.append("Лимит " + card_bytes(limited[0]["limit_bytes"]) + " · VLESS")
    elif limited:
        lines.append("Отдельные лимиты VLESS · см. " + profile_menu)
    online = True if any(states) else None if None in states else False
    if states:
        lines.append("⚪️ <i>Проверка</i>" if checking and online is None else status_text(online))
    if notes:
        lines.extend(["", "📝 <b>Описание</b>", notes, "<i>" + ("Видно на странице подключения" if card["public"] else
                                         "Только для администратора") + "</i>"])
    if card["missing"]:
        previous = card.get("missing_labels", [])
        if previous:
            label = "Профиль не найден" if len(previous) == 1 else "Профили не найдены"
            lines.append("⚠️ " + label + " · " + ", ".join(map(html.escape, previous)))
        unknown = card["missing"] - len(previous)
        if unknown > 0:
            lines.append("⚠️ На сервере не найден 1 профиль" if unknown == 1 else
                         f"⚠️ Отсутствуют профили · {unknown}")
    lines.extend(card_traffic(profiles, traffic, compact=True))
    append_addresses(lines, addresses, now, compact=True)
    return "\n".join(lines).rstrip(), card_actions(card, page_available=page_available, mtproxyl=mtproxyl,
        speed_action="hub:speed:" + card["id"] if speed or card.get("speed_unavailable") else None)


def card_actions(card, *, page_available, speed_action=None, mtproxyl=False):
    """Only show a speed control when the caller provides a working action."""
    key = card["id"]
    if card.get("delete_pending"):
        return [[("🗑 Продолжить удаление", "hub:client-delete:" + key)], [("⬅️ К списку", "clients:list")]]
    devices = ("📱 Устройства · " + str(len(card.get("devices", {}))), "hub:devices:" + key)
    matrix = bool(card.get("connections"))
    rows = []
    if matrix:
        return compact_actions(card, devices, mtproxyl)
    rows.append([("🔌 Протоколы", "hub:protocols:" + key), devices])
    access = [("📅 Доступ и срок", "hub:access:" + key)]
    if card.get("mode_access"):
        access.insert(0, ("🔐 Режимы доступа", "hub:modes:" + key))
    rows.append(access)
    limits = [("📦 Квота", "hub:budget:" + key)]
    if speed_action:
        limits.append(("🚦 Скорость", speed_action))
    rows.append(limits)
    rows.append([("📊 Статистика", "hub:stats:" + key), ("📝 Описание", "hub:edit:" + key)])
    telegram = []
    if os.environ.get("AZ_HUB_BOT_ISOLATED") == "1":
        from client_portal import menu_enabled
        if menu_enabled():
            telegram.append(("💬 Telegram", "hub:tg:" + key))
        if mtproxyl:
            telegram.append(("✈️ MTProxyL", "hub:mtp:" + key))
    if telegram:
        rows.append(telegram)
    if page_available or card.get("shared"):
        rows.append([("🔗 Страница подключения", "hub:sharing:" + key)])
    rows.extend(extra_actions(card))
    rows.append([("🔄 Обновить", "hub:card:" + key), ("⬅️ К списку", "clients:list")])
    return rows


def portal_enabled():
    if os.environ.get("AZ_HUB_BOT_ISOLATED") != "1":
        return False
    from client_portal import menu_enabled
    return menu_enabled()


def compact_actions(card, devices, mtproxyl):
    key = card["id"]
    rows = []
    if card["profiles"] or card.get("shared"):
        rows.append([("🔗 Выдать доступ", "hub:give:" + key)])
    actions = [devices]
    if card["connections"]["rows"] or (card["profiles"] and (mtproxyl or configurable_profiles(card) or card.get("router_capable"))):
        actions.insert(0, ("🔌 Подключения", "hub:matrix:" + key))
    rows.append(actions)
    rows.append([("📅 Срок и лимиты", "hub:limits:" + key), ("📊 Статистика", "hub:stats:" + key)])
    paused = card.get("access", {}).get("paused")
    pause = "hub:access:" + key + (":resume" if paused else ":pause")
    rows.append([("▶️ Снять паузу" if paused else "⏸ Приостановить доступ", pause)])
    rows.append([("⚙️ Управление клиентом", "hub:extra:" + key)])
    rows.append([("🔄 Обновить", "hub:card:" + key), ("⬅️ К списку", "clients:list")])
    return rows


def limit_rows(card):
    key = card["id"]
    until = card.get("access", {}).get("until")
    deadline = deletion_date(until) if until else "без срока"
    limit = card.get("budget", {}).get("limit")
    rows = [[("📅 Срок · " + deadline, "hub:access:" + key)],
            [("📦 Трафик · " + (card_bytes(limit) if limit else "без лимита"), "hub:budget:" + key)]]
    rate = card.get("normal_speed") or card.get("speed")
    if rate or card.get("speed_unavailable"):
        label = "Скорость · недоступно" if card.get("speed_unavailable") else speed_text(rate)
        rows.append([("🚦 " + label, "hub:speed:" + key)])
    if "device_limit" in card:
        cap = str(card["device_limit"] or "без лимита")
        rows.append([("📱 Лимит устройств · " + cap, "hub:dlimit:" + key)])
    return rows


def description_panel(card, *, editing=False):
    key = card["id"]
    note = card["description"]
    lines = [heading("📝", "Описание", card["name"][:120]), ""]
    if note:
        lines.append("<blockquote>" + html.escape(note) + "</blockquote>")
        lines.append("Видно на странице подключения." if card["public"] else "Видно только администраторам.")
    else:
        lines.append("Описания пока нет.")
    if editing:
        lines.append("\nВведите описание до 400 символов.")
        if note:
            lines.append("Чтобы удалить описание, отправьте минус (-).")
        if card["public"]:
            lines.append("После изменения публикацию нужно подтвердить заново.")
        return "\n".join(lines), [[("⬅️ Назад", "hub:edit:" + key)]]
    rows = [[("✏️ Изменить описание" if note else "➕ Добавить описание", "hub:edit:" + key + ":text")]]
    if card["public"]:
        rows.append([("☑ Показывать описание на странице", "hub:hide:" + key)])
    elif note and not card["missing"] and (card.get("shared") or any(r["service"] == "vless" for r in card["profiles"])):
        rows.append([("☐ Показывать описание на странице", "hub:publish:" + key)])
    elif note:
        lines.append("Для публикации проверьте отсутствующие профили." if card["missing"] else
                     "Для публикации нужна страница подключения.")
    rows.append([("⬅️ Назад", ("hub:extra:" if card.get("connections") else "hub:card:") + key)])
    return "\n".join(lines), rows


def extra_actions(card):
    key = card["id"]
    rows = []
    if card["missing"]:
        rows.append([("Отвязать отсутствующие профили", "hub:forget:" + key)])
    else:
        grouping = [("Объединить", "hub:pick:" + key + ":0")]
        if sum(not r.get("device") for r in card["profiles"]) > 1:
            grouping.append(("Отделить профиль", "hub:split:" + key))
        rows.append(grouping)
    if not card.get("deleting"):
        origin = ":extra" if card.get("connections") else ""
        rows.append([("🗑 Удалить клиента", "hub:client-delete:" + key + origin)])
    return rows


def card_section(card, section, *, page_available, mtproxyl):
    key = card["id"]
    if section == "extra":
        text = heading("⚙️", "Управление клиентом", card["name"][:120])
        rows = [[("📝 Описание", "hub:edit:" + key)]]
        if card["profiles"] or (not card.get("connections", {}).get("rows")
                                and can_add_profile(card, access_hold(card, time.time()))):
            rows.append([("📁 Профили и ключи", "hub:protocols:" + key)])
        if not card["profiles"]:
            if not card.get("shared") and portal_enabled():
                rows.append([("💬 Личный кабинет Telegram", "hub:tg:" + key)])
            if mtproxyl:
                rows.append([("✈️ Прокси Telegram", "hub:mtp:" + key + ":extra")])
        rows.extend(extra_actions(card))
    elif section == "limits":
        text = heading("📅", "Срок и лимиты", card["name"][:120])
        rows = limit_rows(card)
    else:
        text = heading("🔗", "Выдать доступ", card["name"][:120])
        rows = []
        if page_available or card.get("shared"):
            title = "Ссылка и QR-код" if card.get("shared") else "Создать страницу подключения"
            rows.append([("🔗 " + title, "hub:sharing:" + key + ":give")])
        if portal_enabled():
            rows.append([("💬 Личный кабинет Telegram", "hub:tg:" + key + ":give")])
        if card["profiles"]:
            rows.append([("📥 Скачать конфиги себе", "hub:protocols:" + key + ":give")])
        rows.append([("👁 Что увидит клиент", "hub:preview:" + key)])
    return text, rows + [[("⬅️ Назад", "hub:card:" + key)]]


def append_addresses(lines, addresses, now, *, compact):
    if addresses:
        lines.extend(["", "🌐 <b>Последний IP</b>" if compact else "🌐 <b>Последние IP</b>"])
    for ip in sorted(addresses, key=lambda k: addresses[k]["rank"], reverse=True)[:1 if compact else 5]:
        live, seen = addresses[ip]["rank"]
        when = "сейчас" if live else card_age(seen, now)
        lines.extend(address_lines(ip, addresses[ip]["location"], when))
        lines.append("")
