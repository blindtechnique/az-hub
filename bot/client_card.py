"""Presentation of the unified AZ Hub client card."""
import html
import time


def hub_profile(row):
    archive = " · архив" if row.get("certificate_record", "V") != "V" else ""
    return (row["name"] or "Без имени") + " · " + row["label"] + archive


def card_bytes(value):
    n = float(value)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ"):
        if n < 1024 or unit == "ПБ":
            return f"{n:.1f}".removesuffix(".0").replace(".", ",") + " " + unit
        n /= 1024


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


def card_traffic(profiles, traffic):
    lines = ["", "📊 <b>Трафик</b>"]
    totals = {}
    counters = []
    for row in profiles:
        info = traffic.get(row["ref"], {})
        if "up" not in info:
            continue
        proto = row["protocol"]
        totals[proto] = totals.get(proto, 0) + info["total"]
        counters.append(info)
    if counters:
        for title, prefix in (("Всего", ""), ("Сегодня", "today_")):
            if all(prefix + "up" in item for item in counters):
                down, up = (card_bytes(sum(item[prefix + k] for item in counters)) for k in ("down", "up"))
                lines.append(f"{title}    ↓ {down}    ↑ {up}")
            else:
                lines.append(title + "    Нет данных")
        lines.append("<i>За сутки по UTC · ↓ скачано, ↑ отправлено клиентом</i>")
        lines.append("")
        lines.extend(f"{proto}    {card_bytes(n)}" for proto, n in totals.items())
    else:
        lines.append("Нет накопленной статистики")
    if counters and any("up" not in traffic.get(row["ref"], {}) for row in profiles):
        lines.append("Итог только по подключениям с данными")
    return lines


def deletion_date(stamp):
    return time.strftime("%d.%m.%Y %H:%M UTC",time.gmtime(stamp))


def access_text(rule):
    end = rule.get("until", 0)
    date = time.strftime("%d.%m.%Y %H:%M:%S UTC", time.gmtime(end)) if end else ""
    return "до " + date if end else "без общего срока"


def access_reason(rule, now):
    if rule.get("paused"):
        return "ручная пауза"
    if rule.get("until") and rule["until"] <= now:
        return "общий срок истёк"
    return ""


def budget_text(q):
    limit,used = q.get("limit",0),q.get("used",0)
    if not limit:
        return "Общий трафик · без лимита" + ("\nУчтено ранее · " + card_bytes(used) if used else "")
    return ("Общий лимит · " + card_bytes(limit) + "\nПотрачено · " + card_bytes(used)
            + " · осталось " + card_bytes(max(0,limit-used)))


def render_card(card, presence, *, page_available):
    key = card["id"]
    now = int(time.time())
    notes = html.escape(card["description"])
    lines = ["👤 <b>" + html.escape(card["name"][:120]) + "</b>", ""]
    rule = card.get("access", {})
    budget = card.get("budget", {})
    hold = access_reason(rule, now) or ("общая квота исчерпана" if budget.get("exhausted") else "")
    traffic = card.get("traffic", {})
    profiles, rows, links, addresses, states, conditions = [], [], [], {}, [], []
    for source, (online, recent) in zip(card["profiles"], presence, strict=True):
        proto, _, mode = source["label"].partition(" · ")
        if proto.startswith("AWG "):
            proto = "AmneziaWG " + proto[4:]
        prefix = (source["name"] + " · " if len(card["names"]) > 1 and source["name"] else "")
        if source.get("device"):
            prefix = card["devices"][source["device"]]["label"] + " · "
        title = prefix + proto
        mode = "Полный VPN" if mode == "VPN" else mode
        button = title + (" · " + mode if mode else "")
        ref = source["ref"]
        profiles.append(dict(source, protocol=html.escape(proto)))
        reason, date, limit = card_access(source, now)
        reason = hold or reason
        blocked = rule.get("disabled_modes", [])
        states.append(online)
        dot = "🟢 " if online else "⚪ "
        if not source.get("device"):
            rows.append([(dot + button[:90], f"hub:open:{key}:{ref[:20]}")])
        for item in recent:
            ip = item["ip"]
            old = addresses.get(ip, {})
            rank = (bool(item.get("live")), int(item.get("seen") or 0))
            if ip:
                addresses[ip] = dict(rank=max(rank, old.get("rank", (False, 0))),
                                     location=item.get("location") or old.get("location", ""))
        mark = "✅" if not reason else "❔" if reason == "статус неизвестен" else "⏸"
        extra = " · " + reason if reason else ""
        modes = (("az","AntiZapret"), ("vpn","Полный VPN")) if source["service"] in ("vless","ovpn") else (
            ("vpn" if mode == "Полный VPN" else "az", mode),)
        labels = []
        for key_mode, m in modes:
            disabled = key_mode in blocked
            conditions.append((reason or ("режим выключен" if disabled else ""), date, limit))
            labels.append(("⏸ " if disabled else f"{mark} ") + html.escape(title + (" · " + m if m else ""))
                          + (" · выключен" if disabled else extra))
        links.append((labels, date, limit))

    reasons = [r for r, _, _ in conditions]
    if card.get("access_warning"):
        lines.append("⚠️ " + html.escape(card["access_warning"]))
    if rule:
        lines.append("Общий срок — " + access_text(rule))
    if card.get("delete_at"):
        lines.append("🗑 " + ("Удаление началось. Проверьте журнал." if card.get("deleting") else
                              "Без продления удаление всей карточки " + deletion_date(card["delete_at"])))
    if hold:
        lines.append("⏸ " + hold.capitalize())
    elif not conditions:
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
    dates = {d for _, d, _ in conditions}
    if len(dates) == 1:
        if not rule or "Без ограничения срока" not in dates:
            lines.append("📅 " + ("У профилей — " if rule else "") + next(iter(dates)))
    else:
        lines.append("📅 Сроки указаны у подключений")
    limited = [r for r in profiles if r.get("limit_bytes")]
    per_limit = bool(limited) and sum(r["service"] == "vless" for r in profiles) > 1
    lines.append("📦 " + budget_text(budget))
    if limited and not per_limit:
        lines.append("Лимит " + card_bytes(limited[0]["limit_bytes"]) + " · VLESS")
    elif limited:
        lines.append("Отдельные лимиты VLESS указаны у подключений")
    if any(states):
        lines.append("🟢 Онлайн")
    elif None in states:
        lines.append("⚪ Активность известна не для всех подключений" if len(states) > 1 else "⚪ Активность неизвестна")
    else:
        lines.append("⚪ Офлайн")
    if notes:
        lines.extend(["", notes, "<i>" + ("Видно на странице подключения" if card["public"] else
                                         "Только для администратора") + "</i>"])
    if card["missing"]:
        previous = card.get("missing_labels", [])
        if previous:
            lines.append("Ранее в карточке · " + ", ".join(map(html.escape, previous)))
        unknown = card["missing"] - len(previous)
        if unknown:
            lines.append(f"Ранее привязанные профили без записи на сервере · {unknown}")
    lines.extend(card_traffic(profiles, traffic))
    lines.extend(["", "🌐 <b>Последние IP</b>"])
    if not addresses:
        lines.append("Нет данных")
    for ip in sorted(addresses, key=lambda k: addresses[k]["rank"], reverse=True)[:5]:
        live, seen = addresses[ip]["rank"]
        location = html.escape(addresses[ip]["location"][:100])
        lines.extend(["<code>" + html.escape(ip) + "</code>",
                      (location + " · " if location else "") + ("сейчас" if live else card_age(seen, now)), ""])
    if lines[-1]:
        lines.append("")
    lines.append("🔌 <b>Подключения</b>")
    for labels, date, limit in links:
        details = ([date] if len(dates) > 1 else []) + ([limit] if per_limit else [])
        block = labels + ([" · ".join(details)] if details else [])
        if len(html.unescape("\n".join(lines + block))) > 3850:
            lines.append("Остальные подключения доступны по кнопкам ниже.")
            break
        lines.extend(block)
    rows.append([("➕ Добавить протокол", "hub:new:" + key)])
    if card.get("mode_access"):
        rows.append([("🔐 Режимы доступа", "hub:modes:" + key)])
    rows.append([("📅 Доступ и срок", "hub:access:" + key), ("📦 Квота", "hub:budget:" + key)])
    rows.append([("📱 Устройства · " + str(len(card.get("devices", {}))), "hub:devices:" + key)])
    rows.append([("📝 Описание", "hub:edit:" + key), ("Объединить", "hub:pick:" + key + ":0")])
    if page_available or card.get("shared"):
        rows.append([("🔗 Протоколы страницы подключения", "hub:sharing:" + key)])
    if card["public"] or notes and (card.get("shared") or any(r["service"] == "vless" for r in card["profiles"])):
        rows.append([("Скрыть на странице", "hub:hide:" + key) if card["public"] else
                     ("Показать на странице", "hub:publish:" + key)])
    if len(card["profiles"]) > 1:
        rows.append([("Отделить профиль", "hub:split:" + key)])
    if card["missing"]:
        rows.append([("Отвязать отсутствующие профили", "hub:forget:" + key)])
    rows.extend([[("🔄 Обновить", "hub:card:" + key)], [("⬅️ К списку", "clients:menu")]])
    return "\n".join(lines), rows
