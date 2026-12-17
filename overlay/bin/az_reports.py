"""Read only client counters. Keep separate external-interface deltas for 35 days."""
from collections import Counter
import contextlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import shutil
import socket
import time

ORIGINS = {"vanilla": "WG / AWG 1.5", "awg2": "AWG 2.0", "awg3": "AWG 3.x",
           "awg31": "AWG 3.1", "openvpn": "OpenVPN", "vless": "VLESS"}


def volume(n):
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ"):
        if n < 1024 or unit == "ПБ":
            return f"{n:.1f}".rstrip("0").rstrip(".").replace(".", ",") + " " + unit
        n /= 1024


def counters():
    routes = [line.split() for line in Path("/proc/net/route").read_text().splitlines()[1:]]
    paths = [(int(r[6]), r[0]) for r in routes if len(r) >= 8 and r[1] == r[7] == "00000000" and int(r[3], 16) & 1]
    if not paths:
        return None
    iface = min(paths)[1]
    dev = Path("/sys/class/net") / iface
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    return (boot + ":" + (dev / "ifindex").read_text().strip(),
            *(int((dev / "statistics" / name).read_text()) for name in ("rx_bytes", "tx_bytes")))


def resources(db, now, activity):
    """Bounded aggregates only. Do not retain client identifiers or raw minute samples."""
    db.execute("""CREATE TABLE IF NOT EXISTS metrics (day INTEGER, name TEXT, samples INTEGER,
                total REAL, peak REAL, latest INTEGER, PRIMARY KEY(day,name))""")
    db.execute("CREATE TABLE IF NOT EXISTS cpu_base (ts INTEGER, busy INTEGER, total INTEGER, boot TEXT)")
    values = dict(activity or {})
    with contextlib.suppress(OSError, IndexError, ValueError):
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        ticks = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
        total = sum(ticks)
        busy = total - ticks[3] - ticks[4]
        old = db.execute("SELECT * FROM cpu_base").fetchone()
        db.execute("DELETE FROM cpu_base")
        db.execute("INSERT INTO cpu_base VALUES (?,?,?,?)", (now, busy, total, boot))
        if (old and old[3] == boot and 0 < now - old[0] <= 300 and total > old[2]
                and 0 <= busy - old[1] <= total - old[2]):
            values["cpu"] = 100 * (busy - old[1]) / (total - old[2])
    with contextlib.suppress(OSError, KeyError, ValueError, ZeroDivisionError):
        memory = {line.split(":")[0]: int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines()
                  if line.startswith(("MemTotal:", "MemAvailable:"))}
        values["ram"] = 100 * (1 - memory["MemAvailable"] / memory["MemTotal"])
    with contextlib.suppress(OSError, ZeroDivisionError):
        disk = shutil.disk_usage("/")
        values["disk"] = 100 * disk.used / disk.total
    for key, value in values.items():
        db.execute("""INSERT INTO metrics VALUES (?,?,1,?,?,?) ON CONFLICT(day,name) DO UPDATE SET
                    samples=samples+1, total=total+excluded.total, peak=max(peak,excluded.peak),
                    latest=excluded.latest WHERE latest < excluded.latest""", (now // 86400, key, value, value, now))
    db.execute("DELETE FROM metrics WHERE day<?", (now // 86400 - 35,))


def summary(tasks, start, end, *, view=None):
    if not tasks.path.exists():
        return []
    with tasks.connect() as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='metrics'").fetchone():
            return []
        latest = db.execute("SELECT max(latest) FROM metrics").fetchone()[0]
        rows = {name: (avg, peak, count) for name, avg, peak, count in db.execute(
            """SELECT name,sum(total)/sum(samples),max(peak),sum(samples)
               FROM metrics WHERE day>=? AND day<? GROUP BY name""", (start // 86400, end // 86400))}
    result = []
    if rows:
        result.append("Среднее / пик")
        for key, name in (("cpu", "CPU"), ("ram", "RAM"), ("disk", "Диск"),
                          ("wg", "WG/AWG · активные ключи"), ("ovpn", "OpenVPN · сессии"),
                          ("vless", "VLESS · активные профили")):
            if key in rows:
                avg, peak, _ = rows[key]
                unit = "%" if key in ("cpu", "ram", "disk") else ""
                if view:
                    result.append(f"{name} · {view.number(avg)}{unit} / {view.number(peak)}{unit}")
                    continue
                result.append(f"{name}   {avg:.1f}{unit} / {peak:g}{unit}" if not unit else
                              f"{name}   {avg:.1f}% / {peak:.1f}%")
        if any(count * 65 < end - start for _, _, count in rows.values()):
            result.append("Часть замеров отсутствует.")
    if latest:
        stamp = view.utc(latest) if view else time.strftime("%d.%m %H:%M UTC", time.gmtime(latest))
        result.append("Последний замер · " + stamp)
    return result


def sample(db, now=None, activity=None):
    now = int(time.time()) if now is None else now
    resources(db, now, activity)
    reading = counters()
    if not reading:
        return
    key, rx, tx = reading
    db.execute("CREATE TABLE IF NOT EXISTS baseline (device TEXT, ts INTEGER, rx INTEGER, tx INTEGER)")
    db.execute("CREATE TABLE IF NOT EXISTS network (day INTEGER PRIMARY KEY, rx INTEGER, tx INTEGER, seconds INTEGER)")
    old = db.execute("SELECT * FROM baseline").fetchone()
    db.execute("DELETE FROM baseline")
    db.execute("INSERT INTO baseline VALUES (?,?,?,?)", (key, now, rx, tx))
    db.execute("DELETE FROM network WHERE day<?", (now // 86400 - 35,))
    if not old or old[0] != key or rx < old[2] or tx < old[3] or not 0 < now - old[1] <= 300:
        return
    start, received, sent = old[1], rx - old[2], tx - old[3]
    # A minute straddling midnight contributes only its share to each day.
    while start < now:
        day = start // 86400
        length = min(now, (day + 1) * 86400) - start
        r, t = received * length // (now - start), sent * length // (now - start)
        db.execute("""INSERT INTO network VALUES (?,?,?,?) ON CONFLICT(day) DO UPDATE SET
                    rx=rx+excluded.rx, tx=tx+excluded.tx, seconds=seconds+excluded.seconds""", (day, r, t, length))
        received, sent, start = received - r, sent - t, start + length


def network(tasks, start, end, *, size=volume):
    if tasks.path.exists():
        with tasks.connect() as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='network'").fetchone():
                rx, tx, seconds = db.execute(
                    "SELECT sum(rx),sum(tx),sum(seconds) FROM network WHERE day>=? AND day<?",
                    (start // 86400, end // 86400)).fetchone()
                if seconds:
                    suffix = " · неполные данные" if seconds < end - start else ""
                    return f"Входящий {size(rx)} · исходящий {size(tx)}{suffix}"
    return "За этот период ещё нет замеров"


def inventory(root):
    import az_clients
    data = az_clients.inspect(root, with_peer_keys=True)
    view = az_clients.cards(data, az_clients.load(root / az_clients.STORE))
    return data, view


def report(tasks, period, stamp, root=Path("/"), *, view=None):
    size = view.volume if view else volume
    import az_clients
    end = datetime.fromtimestamp(stamp, timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    days = 7 if period == "weekly" else 1
    start = end - timedelta(days=days)
    title = start.strftime("%d.%m.%Y")
    if days > 1:
        title += " — " + (end - timedelta(days=1)).strftime("%d.%m.%Y")
    seconds = (int(start.timestamp()), int(end.timestamp()))
    lines = [f"📊 AZ Hub · {socket.gethostname()[:64]}", f"{'Неделя' if days > 1 else 'Сутки'} · {title} UTC",
             "", "🖥 Сервер · основной интерфейс", network(tasks, *seconds, size=size),
             *summary(tasks, *seconds, view=view), "", "👥 Клиенты"]
    info, cards = inventory(root)
    owners = {p["ref"]: key for key, card in cards.items() for p in card["profiles"]}
    peers = {pk: owners[ref] for ref, pk in info["peer_keys"].items() if ref in owners}
    versions = {info["peer_keys"][p["ref"]]: "AWG " + p["version"] for card in cards.values()
                for p in card["profiles"] if p.get("version") and p["ref"] in info["peer_keys"]}
    identities = {p["traffic_id"]: key for key, card in cards.items()
                  for p in card["profiles"] if p["source"] == "vless"}
    by_card, protocols, sent, by_proto_up = Counter(), Counter(), Counter(), Counter()
    previous = history = 0
    previous_days, current_days = set(), set()
    upload = download = 0
    bounds = (start.date().isoformat(), end.date().isoformat())
    dbfile = root / az_clients.STORE.parent / "stats.db"
    if not dbfile.is_file():
        return "\n".join(lines + ["Статистика пока недоступна"])
    with contextlib.closing(sqlite3.connect(dbfile.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        queries = []
        if {"daily", "peers"} <= tables:
            if "ovpn_owner" in tables:
                peers.update({pk: owners[ref] for pk, ref in db.execute("SELECT pubkey,ref FROM ovpn_owner") if ref in owners})
            queries.append((peers, """SELECT d.pubkey,p.origin,sum(d.rx),sum(d.tx) FROM daily d
                           LEFT JOIN peers p USING(pubkey) WHERE day>=? AND day<? GROUP BY d.pubkey,p.origin"""))
        if "vless_daily" in tables:
            queries.append((identities, """SELECT identity,'vless',sum(up),sum(down) FROM vless_daily
                            WHERE day>=? AND day<? GROUP BY identity"""))
        prior = (start - timedelta(days=days)).date().isoformat()
        for table, columns in (("daily", "rx+tx"), ("vless_daily", "up+down")):
            if table in tables:
                for day, daily_bytes in db.execute(f"SELECT day,sum({columns}) FROM {table} WHERE day>=? AND day<? GROUP BY day",
                                            (prior, bounds[1])):
                    if day < bounds[0]:
                        previous_days.add(day)
                        previous += daily_bytes or 0
                    else:
                        current_days.add(day)
                history += db.execute(f"SELECT coalesce(sum({columns}),0) FROM {table} WHERE day<?",
                                      (bounds[1],)).fetchone()[0]
        for index, sql in queries:
            for identity, origin, up, down in db.execute(sql, bounds):
                if up or down:
                    upload += up
                    download += down
                    label = versions.get(identity, ORIGINS.get(origin, "Другие"))
                    protocols[label] += up + down
                    by_proto_up[label] += up
                    key = index.get(identity)
                    by_card[key] += up + down
                    sent[key] += up
    orphan = by_card.pop(None, 0)
    lines += [f"С трафиком {len(by_card)} из {len(cards)}",
              f"Всего {size(upload + download)} · ↓ {size(download)} · ↑ {size(upload)}"]
    if previous and len(previous_days) == len(current_days) == days:
        delta = (upload + download - previous) * 100 / previous
        lines.append(f"{delta:+.0f}% к " + ("прошлой неделе" if days > 1 else "предыдущим суткам"))
    if days > 1:
        lines.append("За всю доступную историю до конца периода · " + size(history))
    exhausted = sum(bool(c.get("budget", {}).get("exhausted")) for c in cards.values())
    if exhausted:
        lines.append(f"Сейчас исчерпали общую квоту · {exhausted}")
    if protocols:
        lines += ["", "🔌 По протоколам"]
    lines.extend(f"{label} · {size(total)}  ↓ {size(total-by_proto_up[label])}  ↑ {size(by_proto_up[label])}"
                 for label, total in protocols.most_common())
    if by_card:
        lines += ["", "🏆 По объёму трафика"]
        for i, (key, total) in enumerate(by_card.most_common(10), 1):
            lines.append(f"{i}. {cards[key]['name'][:56]} · {size(total)}  ↓ {size(total-sent[key])}  ↑ {size(sent[key])}")
        if len(by_card) > 10:
            lines.append(f"Ещё клиентов с трафиком · {len(by_card)-10}")
    if orphan:
        lines.append(f"Без текущей карточки · {size(orphan)}")
    if info["issues"] or len(queries) != 2 or any(card["missing"] for card in cards.values()):
        lines.append("⚠️ Данные по клиентам неполные.")
    return "\n".join(lines)
