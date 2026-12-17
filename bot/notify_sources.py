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
        report = Path("/opt/antizapret-awg/access-status.json")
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
    if not (Path("/sys/module/amneziawg").is_dir()
            or any(Path("/etc/amnezia/amneziawg").glob("*-awg.conf"))):
        return found
    running = os.uname().release
    for target in {Path("/vmlinuz").resolve().name, Path("/boot/vmlinuz").resolve().name,
                   "vmlinuz-"+running}:
        if not target.startswith("vmlinuz-"):
            continue
        version = target.removeprefix("vmlinuz-")
        if not re.fullmatch(r"[\w.+-]+",version):
            continue
        try:
            view = "/run/az-hub-bot-ipc/kmod"
            isolated = os.environ.get("AZ_HUB_MODINFO_VIEW") == "1"
            if isolated and not Path(view, "lib/modules").is_dir():
                continue  # No readable index. Do not report the module as missing.
            run("modinfo", *(("-b", view) if isolated else ()), "-k", version, "amneziawg")
            missing = False
        except subprocess.CalledProcessError as exc:
            # The command runs in the C locale. Permission and I/O errors are
            # inconclusive, and must not close a previous missing-module alert.
            if "module amneziawg not found" not in (exc.stderr or "").lower():
                continue
            missing = True
        except (OSError, subprocess.TimeoutExpired):
            continue
        label = "Модуль AmneziaWG для ядра " + version
        if missing:
            if version == running:
                label += " не найден на диске. Проверьте DKMS и заголовки текущего ядра."
            else:
                label += (" не найден. Перед перезагрузкой проверьте заголовки и сборку DKMS "
                          "для этого ядра. После смены ядра AWG может не запуститься.")
        found["kernel",version] = (missing, label)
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
    with tasks.connect() as db:
        def save(key, val):
            db.execute("INSERT OR REPLACE INTO notice_state VALUES (?,?)", (key,str(val)))
        def broadcast(kind, stamp, body):
            for uid in recipients:
                queue(db, uid, kind, stamp, body, now=now)

        db.execute("DELETE FROM notice_queue WHERE created<?", (now-DAY,))
        db.execute("DELETE FROM notice_seen WHERE created<? AND kind NOT IN ('quota','warning','doctor')",
                   (now-7*DAY,))
        doctor_events(db, recipients, now, root)
        if state.get("boot",boot) != boot:
            broadcast("boot",boot,"🔄 Сервер перезагружен · " + utc(now))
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
                if row["uid"] in recipients]
