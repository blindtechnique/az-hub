"""Read-only observations for the notification worker. No Telegram or server changes."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import time
from urllib.parse import urlsplit

from client_card import card_bytes, remaining_text

from telegram_store import DEFAULT_REMAINING

DAY = 86400


def utc(when):
    return time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(when))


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
    for target in {Path("/vmlinuz").resolve().name, Path("/boot/vmlinuz").resolve().name,
                   "vmlinuz-"+os.uname().release}:
        if not target.startswith("vmlinuz-"):
            continue
        version = target.removeprefix("vmlinuz-")
        if not re.fullmatch(r"[\w.+-]+",version):
            continue
        try:
            run("modinfo", "-k", version, "amneziawg")
            missing = False
        except subprocess.CalledProcessError:
            missing = True
        found["kernel",version] = (missing, "Модуль AmneziaWG для ядра "+version)
    return found


def health(now):
    disk = shutil.disk_usage("/")
    found = {("disk","root"): (disk.used*10 >= disk.total*9, f"Диск / · занято {100*disk.used/disk.total:.1f}%")}
    for probe in (lambda: units(now), lambda: certificates(now), modules):
        try:
            found.update(probe())
        except (OSError, ValueError, TypeError, IndexError, subprocess.SubprocessError):
            continue  # An unreadable source does not prove a recovery.
    return found
