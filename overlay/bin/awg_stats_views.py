"""CLI and Telegram views over a caller-provided statistics connection.

Reads and formatting are shared. The caller chooses the connection mode
and the permitted inventory and geolocation lookups for the request.
"""

import sqlite3
import time
from collections.abc import Callable
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Protocol

from awg_stats_vless import vless_rows

RankKey = str | tuple[str, str]
ServerInventory = tuple[tuple[int, int, int] | None, list[tuple[str, str, int]]]


class MessageView(Protocol):
    """Formatting operations exposed by the optional Telegram bot."""

    def vless(self, name: str, active: int, seen: int, parts: dict) -> str: ...

    def peers(self, name: str, layer: str, rows: list, today: tuple, history: list,
              location: Callable[[str], str], now: int, window: int, session: tuple | None) -> str: ...

    def server(self, cpu: float, ram: tuple, disk: str, uptime: str, load: str,
               counts: tuple | None, vl: tuple | None) -> str: ...

    def traffic_report(self, today: int | None, total: int | None, vl: tuple | None, top: list) -> str: ...


def human(n: int) -> str:
    size = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024:
            return f"{size:.1f}{u}" if u != "B" else f"{int(size)}B"
        size /= 1024
    return f"{size:.1f}PB"


def ago(ts: int) -> str:
    if not ts:
        return "никогда"
    d = int(time.time()) - ts
    if d < 60:
        return f"{d}с назад"
    if d < 3600:
        return f"{d//60}м назад"
    if d < 86400:
        return f"{d//3600}ч назад"
    return f"{d//86400}д назад"


def dt(ts: int) -> str:
    """Точные дата и время (до минуты), локальное время сервера."""
    if not ts:
        return "—"
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except Exception:  # noqa: BLE001
        return "—"


# как подписывать слой клиента в карточке
LAYER_TITLE = {"vanilla": "стоковый WG", "awg2": "AmneziaWG 2.0",
               "awg31": "AmneziaWG 3.1", "awg3": "AmneziaWG 3.x", "openvpn": "OpenVPN"}


def telegram_layer(origin: str) -> str:
    return "WireGuard / AWG 1.5" if origin == "vanilla" else LAYER_TITLE.get(origin, "WG/AWG")


def vless_card(c: sqlite3.Connection, name: str, view: MessageView | None = None) -> str:
    row = c.execute("""SELECT identity,active,seen FROM vless_clients WHERE name=?
                       ORDER BY active DESC,seen DESC,rowid DESC LIMIT 1""", (name,)).fetchone()
    if not row:
        return f"📊 <b>{escape(name)}</b> · VLESS\nПока нет сохранённых показаний."
    uid, active, seen = row
    today = datetime.now(timezone.utc).date().isoformat()
    parts = {mode: (up, down, today_up, today_down, ts) for mode, up, down, today_up, today_down, ts in c.execute(
        """SELECT mode,sum(up),sum(down),sum(CASE WHEN day=? THEN up ELSE 0 END),
                  sum(CASE WHEN day=? THEN down ELSE 0 END),max(activity)
           FROM vless_daily WHERE identity=? GROUP BY mode""", (today, today, uid))}
    if view:
        return view.vless(name, active, seen, parts)
    up, down, day_up, day_down = (sum(x[i] for x in parts.values()) for i in range(4))
    day = day_up + day_down
    ts = max((x[4] or 0 for x in parts.values()), default=0)
    lines = [f"📊 <b>{name}</b> · VLESS" + ("" if active else " · архив"),
             f"Всего ↓{human(down)} ↑{human(up)} (Σ {human(up+down)})",
             f"Сегодня (UTC) {human(day)}", "", "↓ скачано · ↑ отправлено клиентом"]
    for mode, label in (("az", "AntiZapret"), ("vpn", "VPN (full)")):
        u, d, *_ = parts.get(mode, (0, 0))
        lines.append(f"{label} ↓{human(d)} ↑{human(u)}")
    lines += ["", "Последний трафик " + dt(ts), "Снимок " + dt(seen)]
    return "\n".join(lines)


def overview(c: sqlite3.Connection, online_window: int) -> str:
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    now = int(time.time())
    rows = c.execute("""
        SELECT p.name, p.iface, p.origin, t.rx_life, t.tx_life, t.last_handshake, p.pubkey
        FROM peers p LEFT JOIN totals t ON p.pubkey=t.pubkey
        ORDER BY (t.rx_life+t.tx_life) DESC""").fetchall()
    vl = vless_rows(c, today)
    if not rows and not vl:
        return "Пока нет данных (клиенты не подключались)."
    ranked = []
    online = 0
    for name, iface, origin, rxl, txl, hs, pk in rows:
        is_on = hs and (now - hs) < online_window
        online += 1 if is_on else 0
        dot = "🟢" if is_on else "⚪️"
        # 🅰️ ваниль AntiZapret · 🅾️ наш слой 2.0 · 🅾️³ наш слой 3.0
        tag = {"vanilla": "🅰️", "awg31": "🅾️³·¹", "awg3": "🅾️³"}.get(origin, "🅾️")
        drow = c.execute("SELECT rx,tx FROM daily WHERE pubkey=? AND day=?",
                         (pk, today)).fetchone()
        td = human((drow[0] if drow else 0) + (drow[1] if drow else 0))
        ranked.append(((rxl or 0)+(txl or 0), f"{dot}{tag} {name} [{iface}]  ↓{human(rxl)} ↑{human(txl)} "
                       f"· сегодня {td} · {ago(hs)}"))
    for name, active, seen, up, down, day, ts in vl:
        label = "VLESS" if active else "VLESS · архив"
        ranked.append((up+down, f"{name} [{label}] ↓{human(up)} ↑{human(down)} "
                       f"· сегодня {human(day)} · трафик {ago(ts)}"))
    out = ["👥 Клиенты (по объёму трафика):", ""]
    if vl:
        out.append("На сервере ↓ получено от клиента, ↑ отправлено клиенту")
    out.extend(line for _, line in sorted(ranked, key=lambda row: -row[0]))
    tot = c.execute("SELECT SUM(rx_life),SUM(tx_life) FROM totals").fetchone()
    # Existing totals use the server perspective (RX from the client).
    rx = (tot[0] or 0) + sum(r.up for r in vl)
    tx = (tot[1] or 0) + sum(r.down for r in vl)
    out += ["", f"Онлайн: {online}/{len(rows)}" + (" (без VLESS)" if vl else "") +
            f" · всего ↓{human(rx)} ↑{human(tx)}"]
    if vl:
        out.append(f"VLESS · клиентов {sum(r.active for r in vl)} · снимок {dt(max(r.seen for r in vl))}")
    return "\n".join(out)


def telegram_peers(c: sqlite3.Connection, view: MessageView, name: str, layer: str, rows: list, now: int,
                   *, lookup: Callable[[str], dict], online_window: int) -> str:
    marks = ",".join("?" for _ in rows)
    keys = tuple(row[6] for row in rows)
    day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
    today = c.execute(f"""SELECT coalesce(sum(tx),0),coalesce(sum(rx),0)
                          FROM daily WHERE day=? AND pubkey IN ({marks})""", (day, *keys)).fetchone()
    history = c.execute(f"""SELECT ts,ip FROM connections WHERE pubkey IN ({marks})
                            ORDER BY ts DESC LIMIT 10""", keys).fetchall()
    latest = max(rows, key=lambda row: row[4])
    session = c.execute("""SELECT ts,ip,rx_start,tx_start FROM connections WHERE pubkey=?
                           ORDER BY ts DESC LIMIT 1""", (latest[6],)).fetchone()

    from functools import lru_cache

    @lru_cache(maxsize=12)
    def location(ip: str) -> str:
        geo = lookup(ip)
        return " · ".join(filter(None, (geo.get("isp"), geo.get("city") or geo.get("country"))))

    return view.peers(name, layer, rows, today, history, location, now, online_window, session)


def client(c: sqlite3.Connection, name: str, origin: str | None, now: int, *, view: MessageView | None, readonly: bool,
           load_names: Callable[[], dict], geo_str: Callable[[str], str],
           telegram_peers: Callable, online_window: int) -> str:
    """Карточка клиента: сводка по ВСЕМ его интерфейсам внутри слоя.

    Одно имя — это, как правило, несколько peer'ов с разными ключами. У
    ванильного AntiZapret их сразу два (antizapret и vpn), у нашего слоя тоже
    может быть два. Раньше здесь стоял `LIMIT 1` без сортировки, то есть бралась
    произвольная строка — фактически первая по rowid. Если человек ходил через
    полный VPN, а первой оказывалась запись antizapret, карточка показывала
    нули при живом трафике: ровно то, что выглядит как «статистика не работает».
    Топ-5 в информации о сервере этим не страдал, потому что считает JOIN'ом по
    всем строкам сразу.
    """
    if origin == "vless":
        return vless_card(c, name, view)
    if origin:
        prows = c.execute("""SELECT pubkey,iface,origin FROM peers
                             WHERE name=? AND origin=? ORDER BY iface""",
                          (name, origin)).fetchall()
    else:
        prows = c.execute("""SELECT pubkey,iface,origin FROM peers
                             WHERE name=? ORDER BY origin, iface""",
                          (name,)).fetchall()
    if not prows:
        if origin is None and c.execute("SELECT 1 FROM vless_clients WHERE name=?", (name,)).fetchone():
            return vless_card(c, name, view)
        # клиент может существовать в серверном конфиге, но ещё ни разу
        # не подключался — тогда его нет в БД статистики
        for pk2, (nm, ifc, org2) in load_names().items():
            if nm == name and (origin is None or org2 == origin):
                layer2 = LAYER_TITLE.get(org2, "AmneziaWG 2.0")
                if view:
                    return f"📊 <b>{escape(name)}</b> · {layer2}\nПока нет сохранённых показаний."
                return (f"📊 <b>{name}</b> [{ifc} · {layer2}] ⚪️\n"
                        "Клиент создан, но ещё ни разу не подключался —\n"
                        "статистика появится после первого handshake.")
        return f"Клиент '{name}' не найден."

    # Отсеиваем peer'ов, которых уже нет в серверных конфигах. del_client
    # не трогает stats.db, поэтому клиент, пересозданный под тем же именем,
    # тащил бы в сумму трафик своего удалённого предшественника. Если живых
    # не осталось вовсе — показываем что есть, чтобы история не пропала.
    live_keys = set(load_names())
    alive = [p for p in prows if p[0] in live_keys]
    if alive:
        prows = alive

    # по каждому peer'у собираем итоги, потом складываем
    per = []          # (iface, origin, rx, tx, hs, endpoint, pubkey)
    for pk, ifc, org in prows:
        r = c.execute("""SELECT rx_life,tx_life,last_handshake,endpoint
                         FROM totals WHERE pubkey=?""", (pk,)).fetchone() or (0, 0, 0, "")
        per.append((ifc, org, r[0] or 0, r[1] or 0, r[2] or 0, r[3] or "", pk))

    rx = sum(p[2] for p in per)
    tx = sum(p[3] for p in per)
    hs = max(p[4] for p in per)
    is_on = hs and (now - hs) < online_window
    # адрес и слой берём у самого свежего peer'а — именно через него человек
    # ходит сейчас (или ходил последним)
    live = max(per, key=lambda p: p[4])
    cur_ip = (live[5] or "").rsplit(":", 1)[0].strip("[]")
    layer = LAYER_TITLE.get(live[1], "AmneziaWG 2.0")
    if view:
        return telegram_peers(c, view, name, telegram_layer(live[1]), per, now, readonly=readonly)
    ifaces = "+".join(dict.fromkeys(p[0] for p in per))

    out = [f"📊 <b>{name}</b> [{ifaces} · {layer}] {'🟢 онлайн' if is_on else '⚪️ офлайн'}",
           f"Последняя активность: {dt(hs)} ({ago(hs)})",
           f"Всего трафика: ↓{human(rx)} ↑{human(tx)} (Σ {human(rx + tx)})"]

    # разбивка по интерфейсам — без неё непонятно, каким конфигом человек
    # реально пользуется, а какой лежит мёртвым грузом
    if len(per) > 1:
        out.append("По интерфейсам:")
        for ifc, org, prx, ptx, phs, _ep, _pk in sorted(per, key=lambda p: -(p[2] + p[3])):
            mark = "🟢" if phs and (now - phs) < online_window else ("·" if phs else "⚪️")
            tail = "" if phs else " — ни разу не подключался"
            out.append(f"  {mark} {ifc}: ↓{human(prx)} ↑{human(ptx)}{tail}")

    conn = c.execute("""SELECT ts,ip,rx_start,tx_start FROM connections
                        WHERE pubkey=? ORDER BY ts DESC LIMIT 1""", (live[6],)).fetchone()
    if conn and is_on:
        srx = max(0, live[2] - conn[2]); stx = max(0, live[3] - conn[3])
        out.append(f"Сессия с {dt(conn[0])}: ↓{human(srx)} ↑{human(stx)}")
    if cur_ip:
        out.append(f"IP сейчас: <code>{cur_ip}</code> · {escape(geo_str(cur_ip))}")

    # история подключений — общая по всем ключам клиента
    marks = ",".join("?" for _ in per)
    conns = c.execute(f"""SELECT ts,ip FROM connections WHERE pubkey IN ({marks})
                          ORDER BY ts DESC LIMIT 10""",
                      tuple(p[6] for p in per)).fetchall()
    if conns:
        out.append("\n🔌 Подключения (последние 10):")
        for ts, ip in conns:
            out.append(f"  {dt(ts)} · <code>{ip}</code> · {escape(geo_str(ip))}")
    return "\n".join(out)


def telegram_inventory(c: sqlite3.Connection, now: int, root: Path, online_window: int, *, rank: bool = True) -> ServerInventory:
    """Match the report's credential ownership, never merge people by display name."""
    from collections import Counter, defaultdict
    try:
        from az_reports import inventory
        data, cards = inventory(root)
    except (ImportError, OSError, ValueError, KeyError):
        return None, []
    refs = {p["ref"]: key for key, card in cards.items() for p in card["profiles"]
            if p.get("certificate_record", "V") == "V"}
    owners = {pk: refs[ref] for ref, pk in data["peer_keys"].items() if ref in refs}
    owners.update({pk: refs[ref] for pk, ref in c.execute("SELECT pubkey,ref FROM ovpn_owner") if ref in refs})
    if not rank:
        # The service screen needs activity counts only. Avoid loading names and calculating a ranking.
        active = {owners[pk] for pk, in c.execute("SELECT pubkey FROM totals WHERE last_handshake > ? "
                                                 "AND last_handshake <= ?", (now - online_window, now)) if pk in owners}
        return (None if data["issues"] else (len(cards), len(refs), len(active))), []
    identities = {p["traffic_id"]: key for key, card in cards.items()
                  for p in card["profiles"] if p["source"] == "vless"}
    online = set()
    totals: Counter[RankKey] = Counter()
    labels: defaultdict[RankKey, set[str]] = defaultdict(set)
    names: dict[RankKey, str] = {}

    def add(owner: str | None, name: str, proto: str, amount: int | None, archived: bool) -> None:
        if not amount:
            return
        key = owner if owner is not None else (proto, name)
        names[key] = cards[owner]["name"] if owner is not None else name
        totals[key] += amount
        labels[key].add(proto + (" · архив" if archived else ""))

    for pk, name, origin, amount, last in c.execute("""
            SELECT p.pubkey,p.name,p.origin,t.rx_life+t.tx_life,t.last_handshake
            FROM peers p JOIN totals t USING(pubkey)"""):
        key = owners.get(pk)
        if key is not None and last and 0 <= now-last < online_window:
            online.add(key)
        add(key, name or "Без имени", telegram_layer(origin), amount, key is None)
    for uid, name, active, amount in c.execute("""
            SELECT identity,name,active,sum(up+down) FROM vless_clients
            JOIN vless_daily USING(identity) GROUP BY identity"""):
        add(identities.get(uid), name, "VLESS", amount, not active)
    ranking = [(names[k], ", ".join(sorted(labels[k])), n) for k, n in totals.most_common(5)]
    counts = None if data["issues"] else (len(cards), len(refs), len(online))
    return counts, ranking


def telegram_server(c: sqlite3.Connection, view: MessageView, now: int, cpu: float, memory: tuple, disk: str,
                    load: str, *, inventory: ServerInventory, uptime: Callable[[], str], online_window: int) -> str:
    counts, _ = inventory
    day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
    vl = vless_rows(c, day)
    stats = None
    if vl:
        active = [r for r in vl if r.active]
        recent = sum(bool(r.activity and 0 <= now-r.activity < online_window) for r in active)
        stats = len(active), recent, max(r.seen for r in vl)
    return view.server(cpu, memory, disk, uptime(), load, counts, stats)


def traffic_totals(c: sqlite3.Connection, now: int) -> tuple[int | None, int | None, tuple[int, int] | None]:
    day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
    vl = vless_rows(c, day)
    total = c.execute("SELECT sum(rx_life+tx_life) FROM totals").fetchone()[0]
    today = c.execute("SELECT sum(rx+tx) FROM daily WHERE day=?", (day,)).fetchone()[0]
    if vl:
        daily, life = sum(r.today for r in vl), sum(r.up+r.down for r in vl)
        return (today or 0) + daily, (total or 0) + life, (daily, life)
    return (0 if today is None and total is not None else today), total, None


def server_info(c: sqlite3.Connection, now: int, cpu: float, memory: tuple, dpct: float, load: str,
                *, live: dict, uptime: Callable[[], str], online_window: int) -> str:
    muse, mtot = memory
    total_configs = len(live)
    total_clients = len({v[0] for v in live.values()})
    if live:
        marks = ",".join("?" for _ in live)
        online = len({live[pk][0] for (pk,) in c.execute(
            f"SELECT pubkey FROM totals WHERE last_handshake > ? "
            f"AND pubkey IN ({marks})",
            (now - online_window, *live)).fetchall()})
    else:
        # конфиги не прочитались — честнее показать счётчик по базе, чем ноль
        total_configs = total_clients = c.execute(
            "SELECT COUNT(*) FROM peers").fetchone()[0]
        online = c.execute("SELECT COUNT(*) FROM totals WHERE last_handshake > ?",
                           (now - online_window,)).fetchone()[0]
    tot = c.execute("SELECT SUM(rx_life),SUM(tx_life) FROM totals").fetchone()
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    d24 = c.execute("SELECT SUM(rx),SUM(tx) FROM daily WHERE day=?", (day,)).fetchone()
    top = c.execute("""SELECT p.name, (t.rx_life+t.tx_life) tot FROM peers p
                       JOIN totals t ON p.pubkey=t.pubkey ORDER BY tot DESC LIMIT 5""").fetchall()
    vl = vless_rows(c, day)
    active = [r for r in vl if r.active]
    recent = sum(bool(r.activity and now-r.activity < online_window) for r in active)
    total_clients += len(active)
    total_configs += 2 * len(active)
    volume = sum(r.up+r.down for r in vl)
    vl_today = sum(r.today for r in vl)
    tot_all = human(sum(n or 0 for n in tot) + volume)
    d24_all = human(sum(n or 0 for n in d24) + vl_today)
    top += [(r.name + (" · VLESS" if r.active else " · VLESS, архив"), r.up+r.down)
            for r in vl if r.up+r.down]
    top = sorted(top, key=lambda r: -r[1])[:5]
    count = f"👥 Клиентов: {total_clients}"
    if total_configs != total_clients:
        count += f" ({total_configs} конфигов)"
    out = [
        "🖥 <b>Сервер</b>",
        f"CPU {cpu:.1f}% · RAM {100.0*muse/mtot if mtot else 0:.0f}% "
        f"({human(muse)} / {human(mtot)})",
        f"Диск {dpct:.0f}% · аптайм {uptime()}",
        f"Load avg: {load}",
        "",
        count + f" · онлайн {online}" + (" (без VLESS)" if vl else ""),
        f"Сегодня (UTC) {d24_all} · всего {tot_all}",
    ]
    if vl:
        out += [f"VLESS · клиентов {len(active)} · активны за 3 мин {recent}",
                f"Сегодня {human(vl_today)} · всего {human(volume)}",
                f"Последний снимок VLESS {dt(max(r.seen for r in vl))}"]
    if top:
        out.append("\n🔝 Топ-5 по трафику:")
        for nm, tt in top:
            out.append(f"  {nm} — {human(tt)}")
    return "\n".join(out)
