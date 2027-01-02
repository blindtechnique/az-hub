"""Shared Telegram display conventions. No bot runtime or configuration imports."""
from collections.abc import Callable, Mapping, Sequence
from html import escape
from ipaddress import ip_address
import time


def heading(icon: str, title: str, subject: str = "") -> str:
    """Build a Telegram heading from plain labels, including user-entered names."""
    suffix = " · " + escape(subject) if subject else ""
    return f"{icon} <b>{escape(title)}</b>{suffix}"


def address_lines(ip: str, location: str | None, when: str) -> list[str]:
    return [f"<code>{escape(ip)}</code>", " · ".join(filter(None, (escape((location or "")[:100]), when)))]


def number(value: float, digits: int = 1) -> str:
    return f"{value:.{digits}f}".rstrip("0").rstrip(".").replace(".", ",") if digits else f"{value:.0f}"


def volume(value: float | None) -> str:
    if value is None:
        return "—"
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if value < 1024:
            return f"{number(value)} {unit}"
        value /= 1024
    return f"{number(value)} ПБ"


def traffic(down: float | None, up: float | None) -> str:
    return f"↓ {volume(down)}    ↑ {volume(up)}"


def utc(stamp: float | None) -> str:
    return time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(stamp)) if stamp else "—"


def presence(online: bool | None) -> str:
    if online is None:
        return "⚪ Активность неизвестна"
    return "🟢 Онлайн" if online else "⚪ Офлайн"


# Rows from awg_stats_views, in the collector's order (upload before download).
ModeTotals = tuple[int, int, int, int, int | None]
Peer = tuple[str, str, int, int, int, str, str]
Session = tuple[int, str, int, int]


def vless(name: str, active: int, seen: int | None, parts: Mapping[str, ModeTotals]) -> str:
    lines = [f"📊 <b>{escape(name)}</b> · VLESS" + ("" if active else " · архив")]
    if not parts:
        return "\n".join(lines + ["Пока нет сохранённых показаний."])
    up, down = sum(row[0] for row in parts.values()), sum(row[1] for row in parts.values())
    day_up, day_down = sum(row[2] for row in parts.values()), sum(row[3] for row in parts.values())
    lines.extend([f"Всего    {traffic(down, up)}    Σ {volume(down + up)}",
                  f"Сегодня (UTC)    {traffic(day_down, day_up)}", ""])
    for mode, title in (("az", "AntiZapret"), ("vpn", "Полный VPN")):
        if mode in parts:
            sent, received, *_ = parts[mode]
            lines.append(f"{title}    {traffic(received, sent)}")
    last = max(row[4] or 0 for row in parts.values())
    if last:
        lines.append(f"\nПоследний трафик · <i>{utc(last)}</i>")
    lines.append(f"Снимок · <i>{utc(seen)}</i>")
    return "\n".join(lines)


def peers(name: str, layer: str, rows: Sequence[Peer], today: tuple[int, int],
          history: Sequence[tuple[int, str]], location: Callable[[str], str], now: int,
          window: int, session: Session | None) -> str:
    # The collector records server RX/TX. The arrows always describe the client.
    lines = [f"📊 <b>{escape(name)}</b> · {escape(layer)}"]
    latest = max(rows, key=lambda row: row[4])
    online = bool(latest[4] and now - latest[4] < window)
    if layer != "OpenVPN":  # Live OpenVPN sessions are shown separately.
        lines.append(presence(online))
    sent, received = sum(row[2] for row in rows), sum(row[3] for row in rows)
    lines.extend([f"Всего    {traffic(received, sent)}    Σ {volume(received + sent)}",
                  f"Сегодня (UTC)    {traffic(*today)}"])
    if len(rows) > 1:
        lines.append("")
        for iface, _, rx, tx, hs, *_ in sorted(rows, key=lambda r: -(r[2] + r[3])):
            dot = "🟢 " if hs and now - hs < window else "⚪ "
            if layer == "OpenVPN":
                dot = ""
            lines.append(f"{dot}{escape(iface)}    {traffic(tx, rx)}")
    if online and session and layer != "OpenVPN":
        ts, _, rx, tx = session
        lines.append(f"Сессия с {utc(ts)}    {traffic(max(0, latest[3]-tx), max(0, latest[2]-rx))}")
    if latest[4]:
        lines.append(f"\nПоследняя активность · <i>{utc(latest[4])}</i>")
    ip = latest[5].rsplit(":", 1)[0].strip("[]")
    if ip:
        lines.extend(["", "🌐 <b>Последний IP</b>", f"<code>{escape(ip)}</code>"])
        if place := location(ip):
            lines.append(escape(place[:100]))
    if history:
        lines.extend(["", "🔌 <b>Последние подключения</b>"])
        for stamp, addr in history:
            place = location(addr)
            suffix = f" · {escape(place[:100])}" if place else ""
            lines.append(f"{utc(stamp)} · <code>{escape(addr)}</code>{suffix}")
    return "\n".join(lines)


def server(cpu: float, ram: tuple[int, int], disk: str, uptime: str, load: str,
           counts: tuple[int, int, int] | None, vl: tuple[int, int, int] | None) -> str:
    used, capacity = ram
    mem = f"{number(100*used/capacity, 0)}% ({volume(used)} / {volume(capacity)})" if capacity else "—"
    lines = ["🖥 <b>Сервер</b>", f"<b>CPU</b> {number(cpu)}% · <b>RAM</b> {mem}",
             f"<b>Диск</b> {disk} · <b>Аптайм</b> {escape(uptime)}",
             "<b>Средняя нагрузка</b> · " + escape(load.replace(".", ",")), ""]
    if counts is not None:
        clients, profiles, online = counts
        lines.extend([f"👥 <b>Клиенты</b> · {clients}    Профили · {profiles}",
                      f"Онлайн без VLESS · {online}"])
    else:
        lines.append("👥 Число клиентов недоступно")
    if vl:
        active, recent, stamp = vl
        lines.extend(["", f"<b>VLESS</b> · профили {active} · активны за 3 мин {recent}",
                      f"<i>Последний снимок VLESS · {utc(stamp)}</i>"])
    return "\n".join(lines)


def traffic_report(today: int | None, total: int | None, vl: tuple[int, int] | None,
                   top: Sequence[tuple[str, str, int]]) -> str:
    lines = ["📊 <b>Отчёты</b>", f"Сегодня (UTC) {volume(today)} · всего {volume(total)}"]
    if vl:
        lines.append(f"Из них VLESS · сегодня {volume(vl[0])} · всего {volume(vl[1])}")
    if top:
        lines.extend(["", "🔝 <b>Топ-5 по трафику за всё время</b>"])
        for badge, (name, label, amount) in zip(("🥇", "🥈", "🥉", "🏅", "🏅"), top):
            lines.append(f"{badge} <b>{escape(name[:56])}</b> · <i>{escape(label)}</i> — {volume(amount)}")
    elif not total:
        lines.append("Пока нет данных о трафике.")
    return "\n".join(lines)


def headings(text: str) -> str:
    """Report/notification bodies are plain text, including user-supplied names."""
    lines = []
    ssh = False
    for line in text.splitlines():
        safe = escape(line)
        if line.startswith(("📊 ", "👥 ", "👤 ", "🖥 ", "🔌 ", "🏆 ")):
            icon, _, title = safe.partition(" ")
            safe = f"{icon} <b>{title}</b>"
        elif ssh and " · " in line:
            address, _, stamp = line.partition(" · ")
            try:
                ip_address(address)
            except ValueError:
                pass
            else:
                safe = f"<code>{escape(address)}</code> · {escape(stamp)}"
        ssh = line.startswith("🔑 Вход по SSH")
        lines.append(safe)
    return "\n".join(lines)


def notice_rows(kind: str, key: str) -> list[list[tuple[str, str]]]:
    rows = []
    if kind == "doctor":
        rows = [[("🩺 Открыть диагностику", "doctor:run")]]
    elif kind == "load":
        rows = [[("Нагрузка сервера", "dx:load")]]
    elif kind == "geo":
        rows = [[("🌍 Геолокация", "geo:status")]]
    elif key or kind in ("created", "deleted"):
        rows = [[("👤 Открыть карточку", "notify:card:"+key if key else "notify:missing")]]
    return rows
