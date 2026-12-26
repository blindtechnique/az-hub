"""Read-only local snapshots for the SSH console. No Telegram or network access."""
from contextlib import closing, suppress
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import time
import zipfile

import az_clients as hub
from az_reports import volume

WINDOW = 180
UNITS = (
    "antizapret.service", "wg-quick@*.service", "awg-quick@*.service", "awg3@*.service",
    "openvpn-server@*.service", "az-vless.service", "az-hub-page.socket", "awg-bot.service",
    "awg-stats.timer", "az-hub-access.timer",
)
LABELS = {
    "antizapret.service": "AntiZapret", "az-vless.service": "VLESS",
    "az-hub-page.socket": "Страница подключения", "awg-bot.service": "Telegram-бот",
    "awg-stats.timer": "Сбор статистики", "az-hub-access.timer": "Сверка доступа",
}


def read(path):
    try:
        return path.read_text().strip()
    except (OSError, UnicodeError):
        return ""


def version(root):
    """Use a build label only for the installed revision, even after a bot-only update."""
    base = root / "opt/antizapret-awg"
    branch = read(base / ".layer-branch") or read(root / hub.STORE.parent / ".hub-channel")
    layer = (root / "etc/amnezia/amneziawg/services.env").is_file()
    rev = read(base / (".layer-rev" if layer else ".hub-rev"))
    if not re.fullmatch("[0-9a-f]{7,40}", rev):
        return branch if branch in ("main", "alpha") else "локальная сборка"
    label = build_label(base, rev, branch)
    if not label and branch == "alpha":
        marker = base / (".layer-rev" if layer else ".hub-rev")
        with suppress(OSError, OverflowError):
            label = time.strftime("%Y%m%d%H%M UTC · установка", time.gmtime(marker.stat().st_mtime))
    label = label or rev[:12]
    return label + (" · " + branch if branch in ("main", "alpha") else "")


def build_label(base, rev, branch):
    if not re.fullmatch("[0-9a-f]{7,40}", rev):
        return None
    with suppress(OSError, ValueError, TypeError, zipfile.BadZipFile):
        with zipfile.ZipFile(base / "components.pyz") as bundle:
            for filename in ("revision.txt", "installed-revision.txt"):
                if filename not in bundle.namelist():
                    continue
                info = bundle.getinfo(filename)
                if info.file_size >= 128:
                    continue
                sha, stamp, tag = bundle.read(info).decode("ascii").splitlines()
                if re.fullmatch("[0-9a-f]{40}", sha) and sha.startswith(rev):
                    if branch == "main" and re.fullmatch(r"v\d+\.\d+\.\d+", tag):
                        return tag
                    if branch == "alpha" and re.fullmatch(r"\d{12}", stamp):
                        return stamp + " UTC"
    return None


def online(root, data, cards, now):
    """Count each live card once, even with multiple active profiles and devices."""
    path = root / hub.STORE.parent / "stats.db"
    if not path.is_file():
        return None
    profiles = {p["ref"]: (key, p) for key, card in cards.items() for p in card["profiles"]}
    keys = {pk: profiles[ref][0] for ref, pk in data["peer_keys"].items() if ref in profiles}
    vless = {p["traffic_id"]: key for key, p in profiles.values() if p["source"] == "vless"}
    active = set()
    interval = (now - WINDOW, now)
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=.2)) as db:
            if keys:
                rows = db.execute("SELECT pubkey FROM totals WHERE last_handshake>? AND last_handshake<=?", interval)
                active.update(keys[pk] for pk, in rows if pk in keys)
            if "openvpn" in data["sources"]:
                rows = db.execute("SELECT ref FROM ovpn_owner JOIN totals USING(pubkey) "
                                  "WHERE last_handshake>? AND last_handshake<=?", interval)
                active.update(profiles[ref][0] for ref, in rows if ref in profiles)
            if vless:
                rows = db.execute("SELECT DISTINCT identity FROM vless_daily WHERE activity>? AND activity<=?", interval)
                active.update(vless[identity] for identity, in rows if identity in vless)
    except sqlite3.Error:
        return None
    return len(active)


def clients(root):
    try:
        data = hub.inspect(root, with_peer_keys=True)
        cards = hub.cards(data, hub.load(root / hub.STORE))
        if data["issues"]:
            return "Проверьте реестр клиентов"
        count = online(root, data, cards, int(time.time()))
        return f"Клиентов  {len(cards)}    Онлайн  {count if count is not None else '—'}"
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error):
        return "Реестр клиентов недоступен"


def unit_label(unit, modern):
    if unit in LABELS:
        return LABELS[unit]
    if re.fullmatch(r"wg-quick@(?:antizapret|vpn)\.service", unit):
        return "WG / AWG 1.5"
    if re.fullmatch(r"openvpn-server@(?:antizapret|vpn)-(?:udp|tcp)\.service", unit):
        return "OpenVPN"
    layer = re.fullmatch(r"(?:awg-quick|awg3)@(?:antizapret|vpn|az)-awg(3|31)?\.service", unit)
    if layer:
        return "AWG " + {None: "2.0", "3": modern, "31": "3.1"}[layer[1]]
    return None


def units(root):
    if root != Path("/") or not (root / "run/systemd/system").is_dir():
        return {}
    try:
        result = subprocess.run(["systemctl", "show", "--no-pager",
                                 "--property=Id,ActiveState,LoadState,UnitFileState", *UNITS],
                                capture_output=True, text=True, timeout=1.5)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return {}
    settings = read(root / "etc/amnezia/amneziawg/obfuscation3.env")
    modern = "3.1" if re.search(r"""(?m)^(?:AWG_)?RandomTrailers=['"]?on\b""", settings) else (
        "3.0" if settings else "3.x")
    groups = {}
    for block in result.stdout.split("\n\n"):
        row = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        name = row.get("Id", "")
        label = unit_label(name, modern)
        if not label or row.get("LoadState") not in ("loaded", "masked", "error", "bad-setting"):
            continue
        state = row.get("ActiveState", "unknown")
        if "@" in name and state == "inactive" and not row.get("UnitFileState", "").startswith("enabled"):
            continue
        groups.setdefault(label, []).append((name, state))
    return groups


def state(rows):
    states = {s for _, s in rows}
    if "failed" in states:
        return "ошибка", "31"
    if states == {"active"}:
        return "работает", "32"
    if states == {"activating"}:
        return "запускается", "33"
    if states == {"deactivating"}:
        return "останавливается", "33"
    if states == {"inactive"}:
        return "остановлено", "33"
    if "active" in states:
        return "частично", "33"
    return "проверьте", "33"


def server(root):
    host = read(root / "proc/sys/kernel/hostname") or read(root / "etc/hostname")
    lines = [host or "Имя сервера неизвестно"]
    for row in read(root / "etc/os-release").splitlines():
        if row.startswith("PRETTY_NAME="):
            lines.append(row.split("=", 1)[1].strip('"'))
            break
    kernel = read(root / "proc/sys/kernel/osrelease")
    if kernel:
        lines.append("Ядро   " + kernel)
    xray = root / "opt/antizapret-vless/current/xray"
    if root == Path("/") and xray.is_file():
        with suppress(OSError, subprocess.SubprocessError, UnicodeError):
            output = subprocess.run([xray, "version"], capture_output=True, text=True, check=True, timeout=2)
            match = re.match(r"Xray ([\w.-]+)", output.stdout)
            if match:
                lines.append("Xray   " + match[1])
    with suppress(ValueError, OverflowError, IndexError):
        minutes = int(float(read(root / "proc/uptime").split()[0])) // 60
        lines.append(f"Аптайм   {minutes//1440} д {minutes//60%24} ч {minutes%60} мин")
    load = read(root / "proc/loadavg").split()[:3]
    if load:
        lines.append("Нагрузка   " + " / ".join(load))
    with suppress(ValueError, KeyError, IndexError):
        memory = {k: int(v.split()[0]) * 1024 for k, v in
                  (line.split(":", 1) for line in read(root / "proc/meminfo").splitlines()
                   if line.startswith(("MemTotal:", "MemAvailable:")))}
        total = memory["MemTotal"]
        lines.append(f"RAM   {volume(total-memory['MemAvailable'])} / {volume(total)}")
    with suppress(OSError):
        disk = shutil.disk_usage(root)
        lines.append(f"Диск /   {volume(disk.used)} / {volume(disk.total)}")
    return lines
