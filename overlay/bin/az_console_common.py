"""Shared CLI views and confirmation checks for a single client card."""
from collections.abc import Collection
from datetime import datetime, timezone
from pathlib import Path
import re
import time

import az_audit
import az_clients as hub
import az_console as ui
from az_connections import MODES
from az_identity import Record
from az_reports import volume

PRESETS = {"default": "Стандартный", "testa": "Имитация QUIC", "testb": "Имитация DNS",
           "testc": "Случайный пакет"}


def profile_label(card: Record, row: Record) -> str:
    prefix = ""
    if row.get("device"):
        prefix = card["devices"][row["device"]]["label"]
    elif len(card["names"]) > 1:
        prefix = row["name"]
    return ui.clean((prefix + " · " if prefix else "") + row["label"].replace(" · VPN", " · Полный VPN"))


def traffic_lines(counters: Collection[Record]) -> list[str]:
    lines = []
    for prefix, title in (("", "Всего"), ("today_", "Сегодня")):
        if any(prefix+"down" in value or prefix+"up" in value for value in counters):
            down, up = (sum(value.get(prefix+k) or 0 for value in counters) for k in ("down", "up"))
            lines.append(f"{title}   ↓ {volume(down)}   ↑ {volume(up)}")
    return lines


def addresses(counters: Collection[Record], limit: int) -> list[str]:
    rows = sorted((item for value in counters for item in value.get("recent", []) if item.get("ip")),
                  key=lambda item: item.get("seen", 0), reverse=True)
    by_ip: dict[str, str] = {}
    for item in rows:
        ip = item["ip"]
        stamp = item.get("seen", 0)
        age = max(0, int(time.time()-stamp)) if stamp else None
        seen = ("" if age is None else "сейчас" if age < 60 else f"{age//60} мин назад" if age < 3600
                else f"{age//3600} ч назад" if age < 86400 else ui.when(stamp))
        by_ip.setdefault(ip, ui.clean(" · ".join(filter(None, (ip, item.get("location"), seen)))))
    return list(by_ip.values())[:limit]


def activity(card: Record, row: Record, recent: Record) -> bool | None:
    return card.get("traffic", {}).get(row["ref"], {}).get("online", recent.get(row["ref"]))


def overview(card: Record, recent: Record) -> str:
    state, color = ui.access(card)
    flags = [activity(card, row, recent) for row in card["profiles"]]
    live = ui.paint("● Онлайн", "32") if any(flags) else "○ Офлайн" if False in flags else ""
    lines = [ui.paint(state, color) + ("   " + live if live else ""),
             "Срок   " + ui.when(card.get("access", {}).get("until", 0)),
             "Лимит трафика   " + ui.quota(card.get("budget", {}))]
    if card.get("quota_checked"):
        lines.append("Сверка квоты   " + time.strftime("%d.%m.%Y %H:%M:%S UTC", time.gmtime(card["quota_checked"])))
    if "connections" in card:
        from az_console_connections import summary
        lines.extend(summary(card["connections"]["rows"]))
    elif disabled := card.get("access", {}).get("disabled_modes", []):
        lines.append("Отключено   " + ", ".join(MODES[m] for m in disabled))
    if card.get("speed_warning"):
        lines.append(ui.paint("Проверьте ограничитель скорости", "33"))
    elif card.get("speed"):
        lines.append("Скорость   " + ui.speed_label(card["speed"]))
    if card.get("delete_pending"):
        lines.append(ui.paint("Удаление не завершено. Проверьте оставшиеся профили.", "31"))
    elif card.get("delete_at"):
        lines.append(ui.paint("Автоудаление всей карточки " + ui.when(card["delete_at"]), "31"))
    if card.get("missing"):
        lines.append(ui.paint(f"Не найдено профилей · {card['missing']}", "33"))
    if card.get("access_warning"):
        lines.append(ui.paint(ui.clean(card["access_warning"]), "33"))
    if card["description"]:
        text = ui.clean(card["description"])
        visibility = "На странице подключения" if card.get("public") else "Только для администратора"
        lines.extend(["Описание   " + text, visibility])
    counters = card.get("traffic", {}).values()
    lines.extend(traffic_lines(counters))
    lines.extend("IP   " + item for item in addresses(counters, 1))
    return "\n".join(lines)


def profile_problem(row: Record) -> str:
    end = row.get("expires", 0)
    if row["service"] == "ovpn":
        if row.get("certificate_record") != "V":
            return "Сертификат недействителен"
        try:
            fmt = "%Y%m%d%H%M%SZ" if len(end) == 15 else "%y%m%d%H%M%SZ"
            end = datetime.strptime(end, fmt).replace(tzinfo=timezone.utc).timestamp()
        except (ValueError, TypeError, OverflowError):
            return "Проверьте сертификат"
    if end and end <= time.time():
        return "Сертификат истёк" if row["service"] == "ovpn" else "Срок профиля истёк"
    if row.get("exhausted"):
        return "Квота профиля исчерпана"
    return ""


def profile_info(root: Path, card: Record, row: Record, recent: Record, *, manage: bool = False,
                 delivery_only: bool = False) -> str | None:
    lines = [ui.clean(row["name"])]
    disabled = ui.disabled_modes(card, row)
    lines += [MODES[m] + (" · выключен" if m in disabled else " · включён") for m in hub.profile_modes(row)]
    if hub.closed(card):
        lines.append("Действует общая блокировка")
    reason = profile_problem(row)
    if reason:
        lines.append(ui.paint(reason, "31"))
    if isinstance(row.get("expires"), int) and row["expires"]:
        lines.append("Срок профиля   " + ui.when(row["expires"]))
    if row.get("limit_bytes"):
        lines.append("Квота профиля   " + volume(row["limit_bytes"]))
    active = activity(card, row, recent)
    if active is not None:
        lines.append("● Онлайн" if active else "○ Офлайн")
    counters = [card.get("traffic", {}).get(row["ref"], {})]
    lines += traffic_lines(counters) + addresses(counters, 3)
    from az_console_files import profile
    can_remove = (manage and not delivery_only and not card.get("deleting") and not card.get("missing")
                  and not row.get("device") and row.get("certificate_record", "V") == "V")
    return profile(root, card, row, profile_label(card, row), "\n".join(lines), can_remove=can_remove,
                   delivery_only=delivery_only)


def fresh(root: Path, card: Record) -> Record:
    current = hub.request(root, "show", card["id"])
    if (current["revision"] != card["revision"]
            or card.get("client_id") and current.get("client_id") != card["client_id"]):
        raise ValueError("Карточка изменилась. Проверьте её заново.")
    return current


def apply(root: Path, card: Record, op: str, arg: str, title: str, lines: list[str] | None = None,
          plan: Record | None = None) -> Record | None:
    if plan is None:
        plan = hub.request(root, op, card["id"], arg)
    if lines is None:
        lines = [ui.clean(line) for line in plan["title"].splitlines()]
    fresh(root, card)
    if not ui.approve(title, lines):
        return None
    with az_audit.console(root, op, card["id"], arg):
        return hub.request(root, op, card["id"], arg, plan["confirm"])


def result_note(result: Record) -> str:
    return "\n".join(["Сохранено.", *(ui.clean(w) for w in result.get("speed_warnings", []))])


def profile_names(card: Record) -> list[str]:
    return [n for n in card.get("names", []) if re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}", n)]


def can_add_profile(card: Record) -> bool:
    return not (card.get("missing") or card.get("deleting") or hub.closed(card)) and bool(profile_names(card))
