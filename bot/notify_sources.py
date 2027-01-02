"""Read-only observations for the notification worker. No Telegram or server changes."""
import ipaddress
import time
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
from urllib.parse import urlsplit

from client_card import remaining_text
from hub_update import state_dir
from message_format import number, utc, volume as card_bytes

from telegram_store import DEFAULT_REMAINING, allowed, threshold, write_json

DAY = 86400


def card_events(card, now, remaining=DEFAULT_REMAINING):
    """Use actual access deadlines, never the validity of an OpenVPN certificate."""
    if card.get("deleting"):
        return {}
    key, name = card["id"], card["name"][:220]
    events = {}
    def add(kind, stamp, body):
        events[kind, key] = (str(stamp), f"👤 {name}\n{body}")

    rule = card.get("access", {})
    end = rule.get("until", 0)
    if not rule.get("paused") and (not end or end > now):
        if now < end <= now + DAY:
            add("expiry", end, "📅 Доступ закончится " + utc(end))
        else:
            dates = [r["expires"] for r in card["profiles"] if r["service"] != "ovpn"
                     and type(r.get("expires")) is int and now < r["expires"] <= now + DAY
                     and (not end or r["expires"] < end)]
            if dates:
                add("expiry", min(dates), "📅 Срок отдельного подключения истечёт " + utc(min(dates)))
    deletion = card.get("delete_at", 0)
    if now < deletion <= now + DAY:
        add("deletion", deletion, "🗑 Без продления карточка будет удалена " + utc(deletion))

    q = card.get("budget", {})
    limit, used = q.get("limit", 0), q.get("used", 0)
    if limit > 0 and q.get("next_reset", now+1) > now:
        cycle = f"{q.get('next_reset', 0)}:{limit}"
        if (limit-used)*100 <= limit*remaining:
            rate = q.get("throttle")
            if used >= limit:
                kind = "quota"
                if rate or q.get("slowed"):
                    action = "🚦 Скорость ограничена" + (f" до {rate} Мбит/с" if rate else "")
                else:
                    action = "⏸ Доступ приостановлен"
                title = "📦 Общая квота исчерпана"
            else:
                kind = "warning"
                title = f"📦 Осталось {remaining_text(limit, used)}"
                action = (f"После исчерпания скорость снизится до {rate} Мбит/с" if rate
                          else "После исчерпания квоты доступ приостановится")
            details = f"Израсходовано {card_bytes(used)} из {card_bytes(limit)}"
            lines = [title, details, action]
            if q.get("next_reset"):
                lines.append("Обновление квоты · " + utc(q["next_reset"]))
            add(kind, cycle, "\n".join(lines))
    return events


def run(*args):
    env = {k:v for k,v in os.environ.items() if not k.startswith("AWG_BOT_")}
    result = subprocess.run(args, capture_output=True, timeout=6, text=True, env=dict(env, LC_ALL="C"))
    # Optional components can be absent while the other units are still reported.
    if args[0] == "journalctl" and result.returncode == 1 and not result.stderr:
        return ""  # No matches for --grep in this interval.
    if args[:2] != ("systemctl", "show") or not result.stdout:
        result.check_returncode()
    return result.stdout


def ssh_events(start, end):
    """Restrict to verified local sshd process metadata and accepted logins."""
    raw = run("journalctl", "--no-pager", "-q", "-o", "json", "--since=@"+str(start),
              "--until=@"+str(end), "--output-fields=MESSAGE,_COMM,_UID",
              "_COMM=sshd", "_COMM=sshd-session", "--grep=^Accepted ")
    result = []
    for line in raw.splitlines():
        try:
            row = json.loads(line)
            if row["_COMM"] not in ("sshd", "sshd-session") or row["_UID"] != "0":
                continue
            match = re.match(r"^Accepted [\w./+-]+ for ([^\s\x00-\x1f]{1,64}) from (\S+) port \d+\b",
                             row["MESSAGE"])
            if not match:
                continue
            ip = ipaddress.ip_address(match[2])
            stamp = int(row["__REALTIME_TIMESTAMP"]) // 1000000
            result.append((row["__CURSOR"], f"🔑 Вход по SSH · {match[1]}\n{ip} · {utc(stamp)}"))
        except (ValueError, KeyError, TypeError):
            continue
    return result


def units(now):
    fields = "Id,LoadState,UnitFileState,ActiveState,Result,ExecMainExitTimestampMonotonic"
    output = run("systemctl", "show", "--property="+fields, "antizapret.service", "az-vless.service",
                 "az-hub-access.timer", "az-hub-access.service", "awg-stats.timer",
                 "az-hub-whatsapp-wg.service", "az-hub-whatsapp-wg-vpn.service", "az-hub-whatsapp-dco.service",
                 "awg-quick@*.service", "awg3@*.service", "wg-quick@*.service", "openvpn-server@*.service")
    rows = {}
    for block in output.strip().split("\n\n"):
        row = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        unit = row.get("Id", "")
        if "@" in unit and not re.fullmatch(
                r"(?:awg-quick|awg3|wg-quick|openvpn-server)@(?:antizapret|vpn)(?:-awg(?:31|3)?|-tcp|-udp)?\.service",
                unit):
            continue
        if unit and row.get("LoadState") == "loaded":
            rows[unit] = row
    statuses = {}
    for unit, row in rows.items():
        state = row.get("ActiveState")
        if unit == "az-hub-access.service" or state not in ("active", "inactive", "failed"):
            continue
        if row.get("UnitFileState") in ("enabled", "enabled-runtime") or state in ("active","failed"):
            statuses["services", unit] = (state != "active", "Служба " + unit)
    timer = rows.get("az-hub-access.timer", {})
    if timer.get("ActiveState") == "active":
        job = rows.get("az-hub-access.service", {})
        age = float(Path("/proc/uptime").read_text().split()[0]) - int(job.get("ExecMainExitTimestampMonotonic") or 0)/1e6
        failed = job.get("Result", "success") != "success"
        if int(job.get("ExecMainExitTimestampMonotonic") or 0):
            failed |= age > 300
        report = state_dir(Path("/opt/antizapret-awg")) / "access-status.json"
        if report.is_file():
            last = json.loads(report.read_bytes())
            if last.get("cards") or last.get("pending") or last.get("errors"):
                failed |= now - last.get("time", 0) > 300
                failed |= bool(last.get("errors")) and last["errors"] != ["Идёт применение"]
        statuses["sync", "access"] = (failed, "Сверка доступа и квот")
    return statuses


def certificates(now):
    found = {}
    for path in (Path("/etc/antizapret-vless/state.json"), Path("/etc/az-hub/page.json")):
        if not path.is_file():
            continue
        cfg = json.loads(path.read_bytes())
        if not isinstance(cfg, dict) or cfg.get("enabled") is False:
            continue
        host = cfg.get("host") or urlsplit(cfg.get("base","")).hostname
        if not host or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", host):
            continue
        pem = Path("/etc/letsencrypt/live") / host / "cert.pem"
        if pem.is_file():
            value = run("openssl","x509","-noout","-enddate","-in",str(pem)).strip().split("=",1)[1]
            until = ssl.cert_time_to_seconds(value)
            found["cert",host] = (until <= now+14*DAY, f"Сертификат {host} · до {utc(until)}")
    return found


def modules():
    found = {}
    # The privileged admin worker ships the same read-only diagnostics as
    # awg-doctor. The isolated Telegram front end has no need for this import.
    try:
        import az_kmod
    except ImportError:
        return found
    if az_kmod.STATE.is_file():
        if not az_kmod.layer_enabled():
            return found
    elif not (Path("/sys/module/amneziawg").is_dir()
              or any(Path("/etc/amnezia/amneziawg").glob("*-awg.conf"))):
        return found
    running = os.uname().release
    isolated = os.environ.get("AZ_HUB_MODINFO_VIEW") == "1"
    try:
        for version, reason in az_kmod.observations(isolated):
            if reason is None:
                continue
            label = "AWG 2.0 · " + ("текущее ядро " if version == running else "ядро ") + version
            if reason:
                label += (f" · {reason}.\nПеред перезагрузкой проверьте DKMS и modprobe. "
                          "После перезагрузки AWG может не запуститься.")
            found["kernel", version] = (bool(reason), label)
    except OSError:
        return found  # An unreadable index is not evidence of recovery.
    return found


def health(now):
    disk = shutil.disk_usage("/")
    found = {("disk","root"): (disk.used*10 >= disk.total*9, f"Диск / · занято {number(100*disk.used/disk.total)}%")}
    for probe in (lambda: units(now), lambda: certificates(now), modules):
        try:
            found.update(probe())
        except (OSError, ValueError, TypeError, IndexError, subprocess.SubprocessError):
            continue  # An unreadable source does not prove a recovery.
    return found


def queue(db, owner, kind, stamp, body, key="", now=None):
    if allowed(db, owner, kind):
        db.execute("INSERT OR IGNORE INTO notice_queue VALUES (?,?,?,?,?,?)",
                   (owner, kind, stamp, body, key, int(time.time() if now is None else now)))


def minimum_threshold(card):
    q = card["budget"]
    # Round up so an actual balance of 10.01% cannot trigger a 10% alert.
    return ((q["limit"]-q["used"])*100 + q["limit"]-1)//q["limit"]


def pending_cards(tasks, cards, admins, now):
    candidates = []
    with tasks.connect() as db:
        # Only clear a long-lived quota marker on a real reset. A partial
        # inventory (e.g. unavailable VLESS) need not mean a client was removed.
        prior = {row["entity"] for row in db.execute(
            "SELECT DISTINCT entity FROM notice_seen WHERE kind IN ('quota','warning')")}
        levels = {uid: threshold(db, uid) for uid in admins}
        highest = max(levels.values(), default=DEFAULT_REMAINING)
        for card in cards:
            current = card_events(card, now, highest)
            key = card["id"]
            q = card.get("budget", {})
            if key in prior:
                prior.discard(key)
                if not q.get("limit") or not q["used"]:
                    db.execute("DELETE FROM notice_seen WHERE entity=? AND kind IN ('quota','warning')", (key,))
            for (kind, key), (stamp, _) in current.items():
                for uid in admins:
                    if kind == "warning" and minimum_threshold(card) > levels[uid]:
                        continue
                    if allowed(db, uid, kind) and not seen(db, uid, kind, key, stamp):
                        candidates.append((uid,kind,key,stamp))
        db.executemany("DELETE FROM notice_seen WHERE entity=? AND kind IN ('quota','warning') AND created<?",
                       [(key, now-30*DAY) for key in prior])
    return candidates


def seen(db, uid, kind, key, stamp):
    return db.execute("SELECT 1 FROM notice_seen WHERE uid=? AND kind=? AND entity=? AND stamp=?",
                      (uid,kind,key,stamp)).fetchone()


def claim_event(tasks, uid, kind, key, stamp, queued, minimum=None):
    with tasks.connect() as db:
        if not allowed(db, uid, kind):
            return False
        if kind == "warning" and (minimum is None or minimum > threshold(db, uid)):
            return False
        if queued and not db.execute("DELETE FROM notice_queue WHERE uid=? AND kind=? AND stamp=?",
                                     (uid,kind,stamp)).rowcount:
            return False
        if queued and kind == "doctor":
            # The atomic queue deletion is the claim. Keep the active checks
            # until a subsequent report clears them, including across restarts.
            return True
        if queued:
            key = stamp
        if seen(db,uid,kind,key,stamp):
            return False
        db.execute("INSERT OR REPLACE INTO notice_seen VALUES (?,?,?,?,?)",
                   (uid,kind,key,stamp,int(time.time())))
        return True


DOCTOR_INTERVAL = 300
DOCTOR_SNAPSHOT = Path("run/az-hub/doctor-notices.json")
# Only fixed titles cross the notification boundary. The original messages can
# contain paths, changing counts, addresses, client names and repair commands.
DOCTOR_SECTIONS = {
    "Ванильный AntiZapret": "AntiZapret",
    "Оборванные операции": "Незавершённые операции",
    "План против диска": "Состав компонентов",
    "Слой AmneziaWG 2.0 (kernel-модуль)": "AWG 2.0",
    "Слой AmneziaWG 3.0 (userspace)": "AWG 3.0",
    "Слой AmneziaWG 3.1 (userspace)": "AWG 3.1",
    "Отдельный слой AmneziaWG 3.1": "AWG 3.1",
    "Профиль обфускации": "Профиль AWG",
    "DNS": "DNS", "VLESS Reality": "VLESS",
}
DOCTOR_REASONS = (
    ("az-vless-entry.socket", "Общий вход"),
    ("az-vless.service", "Служба Xray"),
    ("az-vless-dns.service", "Служба DNS"),
    ("az-vless-sync.timer", "Таймер синхронизации"),
    ("az-vless-xhttp.socket", "Вход XHTTP"),
    ("Проверка VLESS не пройдена", "Общая проверка"),
    ("Неполная установка", "Комплектность установки"),
    ("Нет ответа за", "Время ответа"),
    ("IP forwarding", "Пересылка IP-пакетов"),
    ("client.sh", "Скрипт управления клиентами"),
    ("восстановление не доведено", "Восстановление"),
    ("миграция", "Миграция"),
    ("модуль amneziawg", "Модуль ядра"),
    ("amneziawg-go", "Движок amneziawg-go"),
    ("не активен", "Служба"),
    ("отсутствует", "Интерфейс"),
    ("не слушается", "Порт подключения"),
    ("Fake IP", "Соединение через Fake IP"),
    ("DNS", "Проверка DNS"),
    ("Endpoint", "Адрес подключения"),
    ("порт", "Настройки порта"),
    ("подсет", "Подсеть"),
    ("ключ", "Ключи"),
    ("пиров", "Состав клиентов"),
    ("профил", "Параметры профиля"),
)


DOCTOR_LABELS = {section + " · " + reason for section in (*DOCTOR_SECTIONS.values(), "AZ Hub")
                 for reason in ("Проверка", *(label for _, label in DOCTOR_REASONS))}


def publish_doctor(root, data):
    """Only complete, ordinary reports can advance the last known state."""
    if not isinstance(data, dict):
        return
    checks = data.get("checks")
    if not isinstance(checks, list) or type(data.get("problems")) is not int:
        return
    section, failed, issues = "AZ Hub", 0, set()
    complete = False
    for row in checks:
        if not isinstance(row, dict) or not isinstance(row.get("text"), str):
            return
        status, text = row.get("status"), row["text"]
        if status == "SECTION":
            section = DOCTOR_SECTIONS.get(text, "AZ Hub")
            complete |= text == "VLESS Reality"
        elif status == "FAIL":
            # A failed subprobe gives us no reliable state of its services.
            if text.startswith(("Нет ответа за ", "Не удалось прочитать диагностику VLESS",
                                "Нет результата диагностики VLESS")):
                return
            failed += 1
            reason = next((title for part, title in DOCTOR_REASONS if part in text), "Проверка")
            issues.add(section + " · " + reason)
        elif status not in ("OK", "INFO", "WARN"):
            return
    if not complete or data["problems"] != failed or not any(c["status"] in ("OK", "FAIL") for c in checks):
        return
    path = root / DOCTOR_SNAPSHOT
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_json(path, dict(time=int(time.time()), issues=sorted(issues)))


def doctor_enabled(tasks, managers):
    with tasks.connect() as db:
        return any(allowed(db, uid, "doctor") for uid in managers)


def doctor_events(db, recipients, now, root):
    # Read the atomic snapshot inside the existing BEGIN IMMEDIATE transaction.
    # An absent, stale or malformed sample never means recovery.
    try:
        sample = json.loads((root / DOCTOR_SNAPSHOT).read_bytes())
        if not isinstance(sample, dict) or type(sample.get("time")) is not int:
            return
        if not 0 <= now - sample["time"] <= 2 * DOCTOR_INTERVAL:
            return
        values = sample.get("issues")
        if not isinstance(values, list):
            return
        if any(not isinstance(v, str) or v not in DOCTOR_LABELS for v in values):
            return
    except (OSError, ValueError):
        return
    current = set(values)
    for uid in recipients:
        if not allowed(db, uid, "doctor"):
            continue
        previous = {r[0] for r in db.execute(
            "SELECT entity FROM notice_seen WHERE uid=? AND kind='doctor'", (uid,))}
        if current == previous:
            continue
        lines = []
        for title, changes in (("🔴 Доктор · критические ошибки", current - previous),
                               ("✅ Доктор · ошибки устранены", previous - current)):
            if changes:
                lines.append(title)
                lines.extend("• " + label for label in sorted(changes)[:12])
                if len(changes) > 12:
                    lines.append(f"Ещё {len(changes)-12} · откройте диагностику")
        if previous - current and current:
            lines.append(f"Осталось проблемных проверок · {len(current)}")
        lines.append(utc(sample["time"]))
        queue(db, uid, "doctor", os.urandom(16).hex(), "\n".join(lines), now=now)
        db.execute("DELETE FROM notice_seen WHERE uid=? AND kind='doctor'", (uid,))
        db.executemany("INSERT INTO notice_seen VALUES (?, 'doctor', ?, 'active', ?)",
                       ((uid, label, now) for label in current))


def calls_driver(root):
    """Cheap live evidence only. A successful loader oneshot also permits native fallback."""
    if root != Path("/"):
        return None
    try:
        import az_calls as calls
        import az_calls_linux as linux
        if os.path.lexists(root / calls.PENDING):
            return None
        spec = calls.read(root, calls.STATE)
        if not spec or not spec.get("module"):
            return "off"
        devs = [d for d in spec["devices"] if linux.UNITS[d][0] == "ovpn"]
        if not devs or not set(devs).issubset(linux.devices()):
            return None
        if linux.dco_ready(spec["module"]):
            return "calls"
        if linux.native_dco(linux.driver()):
            return "stock"
    except (ImportError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return None
    return None


def driver_change(old, new):
    if (old, new) == ("calls", "stock"):
        return "OpenVPN работает со штатным DCO без обработки звонков. Проверьте «Диагностика → Звонки WhatsApp»."
    if (old, new) == ("stock", "calls"):
        return "OpenVPN снова использует DCO с обработкой звонков."
    return ""


# One observation per worker tick. A restart, a missing reading or a burst of
# requests must never count as a series of independent measurements.
LOAD_LIMITS = {"cpu": (150, 100, "нагрузка на ядро"), "ram": (90, 80, "занято памяти")}


def load_events(db, owner, now, boot, values):
    db.execute("DELETE FROM notice_queue WHERE kind='load' AND uid<>?", (owner,))
    if not allowed(db, owner, "load"):
        db.execute("DELETE FROM notice_state WHERE name IN ('load-cpu','load-ram')")
        db.execute("DELETE FROM notice_queue WHERE kind='load'")
        return
    for name, (high, low, label) in LOAD_LIMITS.items():
        key = "load-" + name
        row = db.execute("SELECT value FROM notice_state WHERE name=?", (key,)).fetchone()
        try:
            previous, last, active, streak = json.loads(row[0]) if row else (None, 0, False, 0)
            if type(last) is not int or type(active) is not bool or type(streak) is not int:
                raise ValueError
        except (ValueError, TypeError):
            previous, last, active, streak = None, 0, False, 0
        if previous != [owner, boot]:
            active, streak = False, 0
            db.execute("DELETE FROM notice_queue WHERE kind='load' AND stamp LIKE ?", (key + ":%",))
        elif 0 <= now-last < 45:
            continue
        elif not 0 < now-last <= 150:
            streak = 0
        value = values.get(name)
        changed = value is not None and (value <= low if active else value >= high)
        streak = streak + 1 if changed else 0
        if streak >= (2 if active else 3):
            active, streak = not active, 0
            stale = db.execute("DELETE FROM notice_queue WHERE kind='load' AND stamp LIKE ?",
                               (key + ":%",)).rowcount
            if active or not stale:
                title = "⚠️ Высокая нагрузка" if active else "✅ Нагрузка снизилась"
                reading = f"{value/100:.2f}" if name == "cpu" else f"{value}%"
                queue(db, owner, "load", f"{key}:{now}:{int(active)}",
                      f"{title} · {label} {reading}\nДиагностика → Нагрузка сервера\n{utc(now)}", now=now)
        saved = json.dumps([[owner, boot], now, active, streak])
        db.execute("INSERT OR REPLACE INTO notice_state VALUES (?,?)", (key, saved))


def server_events(tasks, owner, now, managers=None, *, root=Path("/")):
    recipients = {owner} if managers is None else managers
    with tasks.connect() as db:
        state = {r["name"]:r["value"] for r in db.execute("SELECT * FROM notice_state")}
        ssh_on = any(allowed(db, uid, "ssh") for uid in recipients)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    start = max(int(state.get("ssh",now)),now-DAY)
    ssh = []
    if ssh_on and start < now:
        try:
            ssh = ssh_events(start,now)
        except (OSError, subprocess.SubprocessError):
            now_ssh = start
        else:
            now_ssh = now
    else:
        now_ssh = now
    status = health(now)
    driver = calls_driver(root)
    try:
        from az_metrics import pressure
        loads = pressure(root)
    except ImportError:
        loads = {}
    with tasks.connect() as db:
        def save(key, val):
            db.execute("INSERT OR REPLACE INTO notice_state VALUES (?,?)", (key,str(val)))
        def broadcast(kind, stamp, body):
            for uid in recipients:
                queue(db, uid, kind, stamp, body, now=now)

        db.execute("DELETE FROM notice_queue WHERE created<?", (now-DAY,))
        db.execute("DELETE FROM notice_seen WHERE created<? AND kind NOT IN ('quota','warning','doctor')",
                   (now-7*DAY,))
        if owner in recipients:
            load_events(db, owner, now, boot, loads)
        doctor_events(db, recipients, now, root)
        changed = ""
        if driver is not None:
            if state.get("calls-boot", boot) != boot:
                changed = driver_change(state.get("calls-driver"), driver)
            if state.get("calls-driver") != driver or state.get("calls-boot") != boot:
                save("calls-driver", driver)
                save("calls-boot", boot)
        if state.get("boot", boot) != boot:
            for uid in recipients:
                lines = ["🔄 Сервер перезагружен · " + utc(now)]
                if uid == owner and changed:
                    lines.append(changed)
                queue(db, uid, "boot", boot, "\n".join(lines), now=now)
        elif changed and owner in recipients:
            # DCO was still starting when the generic boot notice went out.
            queue(db, owner, "boot", "calls-" + boot, changed + "\n" + utc(now), now=now)
        save("boot",boot)
        save("ssh",now_ssh)
        for cursor, body in ssh:
            broadcast("ssh",cursor,body)
        for (kind,unit),(failed,label) in status.items():
            name = kind+":"+unit
            value = "bad" if failed else "ok"
            if state.get(name,"ok") != value:
                prefix = "⚠️ Проверьте" if failed else "✅ Снова в норме"
                text = f"⚠️ {label}" if kind == "kernel" and failed else f"{prefix} · {label}"
                broadcast(kind,f"{name}:{now}:{value}",f"{text}\n{utc(now)}")
            if state.get(name) != value:
                save(name,value)
        return [dict(row) for row in db.execute("SELECT * FROM notice_queue ORDER BY created")
                if row["uid"] in recipients and (row["kind"] != "load" or row["uid"] == owner)]
