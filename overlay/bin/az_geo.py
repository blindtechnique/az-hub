"""Optional address enrichment. Only an explicit HTTPS selection sends an IP."""
import argparse
import calendar
from datetime import datetime, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from http.client import HTTPException

CONFIG = Path("/etc/az-hub")
DATA = Path("/var/lib/az-hub/geo")
MODES = {"local": "Локальная база", "https": "Внешний HTTPS", "off": "Выключено"}
PERIODS = {"daily": "ежедневно", "weekly": "еженедельно", "monthly": "ежемесячно", "off": "выключено"}
RELEASE = "https://api.github.com/repos/P3TERX/GeoLite.mmdb/releases/latest"
FILES = ("GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb")
EMPTY = dict(city="", country="", isp="")


class PolicyError(ValueError):
    """Fixed explanations that may be shown in the operator interface."""


def mode(config=None):
    config = config or CONFIG
    try:
        if os.environ.get("AZ_GEO_LOOKUP") == "0" or (config/"no-geo").exists():
            return "off"
        path = config/"geo-mode"
        value = path.read_text().strip() if path.exists() else "local"
        return value if value in MODES else "off"
    except (OSError, UnicodeError):
        return "off"


def write(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write((value + "\n").encode())
            f.flush()
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def select(value):
    if value not in MODES:
        raise ValueError("Неизвестный режим")
    if value != "off" and ((CONFIG/"no-geo").exists() or os.environ.get("AZ_GEO_LOOKUP") == "0"):
        raise PolicyError("Действует прежний запрет геолокации. Проверьте /etc/az-hub/no-geo и AZ_GEO_LOOKUP.")
    write(CONFIG/"geo-mode", value)


def reader():
    # The bot venv and the isolated system interpreter share the distro reader.
    if "/usr/lib/python3/dist-packages" not in sys.path:
        sys.path.append("/usr/lib/python3/dist-packages")
    import maxminddb
    return maxminddb


def generation():
    value = (DATA/"current").read_text().strip()
    if not re.fullmatch(r"db-[a-zA-Z0-9_-]+", value):
        raise ValueError("Повреждён указатель базы")
    return DATA/value


def local(ip):
    try:
        return read_local(ip)
    except Exception as exc:
        # Both the C extension and Python reader can raise decoder-specific errors.
        raise ValueError("Локальная база недоступна") from exc


def read_local(ip):
    folder = generation()
    mm = reader()
    with mm.open_database(str(folder/FILES[0])) as city, mm.open_database(str(folder/FILES[1])) as net:
        place = city.get(ip) or {}
        def name(key):
            names = place.get(key, {}).get("names", {})
            return names.get("ru") or names.get("en", "")
        return dict(city=name("city"), country=name("country"),
                    isp=(net.get(ip) or {}).get("autonomous_system_organization", ""))


class SecureRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://") or req.full_url.startswith("https://ipinfo.io/"):
            raise ValueError("Перенаправление запрещено")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get(url, timeout):
    if not url.startswith("https://"):
        raise ValueError("Нужен HTTPS")
    return urllib.request.build_opener(SecureRedirect()).open(url, timeout=timeout)


def clean(data):
    return {k: " ".join(v.split())[:160] if isinstance(v := data.get(k), str) else "" for k in EMPTY}


def lookup(ip, db=None, timeout=4, *, cached_only=False, config=None):
    selected = mode(config)
    if selected == "off":
        return EMPTY.copy()
    try:
        address = ipaddress.ip_address(ip)
        if not address.is_global or address.is_multicast or "%" in str(address):
            return EMPTY.copy()
        ip = str(address)
        if selected == "local":
            return clean(local(ip))
        key = "ipinfo:" + ip
        if db is not None:
            row = db.execute("SELECT city,country,isp FROM geoip WHERE ip=? AND ts>?",
                             (key, int(time.time()) - 30*86400)).fetchone()
            if row:
                return dict(zip(EMPTY, row))
        if cached_only or mode(config) != "https":
            return EMPTY.copy()
        with get("https://ipinfo.io/" + ip + "/json", timeout) as r:
            data = json.loads(r.read(16384))
        if ipaddress.ip_address(data.get("ip", "")) != address:
            return EMPTY.copy()
        result = clean(dict(data, isp=re.sub(r"^AS\d+\s+", "", data.get("org", ""))))
        if db is not None and any(result.values()):
            db.execute("INSERT OR REPLACE INTO geoip(ip,city,country,isp,ts) VALUES(?,?,?,?,?)",
                       (key, result["city"], result["country"], result["isp"], int(time.time())))
        return result
    except (OSError, HTTPException, sqlite3.Error, ImportError, ValueError, TypeError, AttributeError,
            RuntimeError, OverflowError):
        return EMPTY.copy()


def download(asset, dest):
    expected = asset.get("digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", expected):
        raise ValueError("Нет SHA256")
    url = asset["browser_download_url"]
    if not url.startswith("https://github.com/P3TERX/GeoLite.mmdb/releases/download/"):
        raise ValueError("Неизвестный источник")
    digest = hashlib.sha256()
    with get(url, 30) as src, dest.open("xb") as dst:
        while chunk := src.read(262144):
            if dst.tell() + len(chunk) > min(asset["size"], 128*1024**2):
                raise ValueError("Превышен размер базы")
            dst.write(chunk)
            digest.update(chunk)
    if "sha256:" + digest.hexdigest() != expected or dest.stat().st_size != asset["size"]:
        raise ValueError("Не совпадает SHA256 или размер")


def discard(folder):
    for name in (*FILES, "release"):
        (folder/name).unlink(missing_ok=True)
    folder.rmdir()


def trusted_directory():
    # Opt in with an explicit marker. Never silently fall back to a mirror
    # when the local provider is temporarily missing or incomplete.
    return CONFIG/"geo-source"


def local_asset(path: Path) -> dict:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o022 or not 0 < info.st_size <= 128 * 1024**2):
        raise ValueError("Проверьте владельца, права и размер локальной базы")
    with path.open("rb") as f:
        return dict(size=info.st_size, digest="sha256:" + hashlib.file_digest(f, "sha256").hexdigest())


def update():
    if mode() != "local":
        return
    DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (DATA/"attempt").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.utime(lock.fileno())
        mm = reader()
        source = trusted_directory()
        own = source.exists() or source.is_symlink()
        if own:
            info = source.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("Небезопасный каталог локальных баз")
            assets = {n: local_asset(source/n) for n in FILES}
        else:
            with get(RELEASE, 20) as r:
                assets = {a["name"]: a for a in json.loads(r.read(1048576))["assets"]}
        version = " ".join(assets[n]["digest"] for n in FILES)
        old = generation() if (DATA/"current").exists() else None
        def matches(name):
            if not (old/name).is_file():
                return False
            with (old/name).open("rb") as f:
                return "sha256:" + hashlib.file_digest(f, "sha256").hexdigest() == assets[name]["digest"]
        if old and all(matches(n) for n in FILES):
            (DATA/"checked").touch()
            return
        folder = Path(tempfile.mkdtemp(prefix="db-", dir=DATA))
        try:
            for name in FILES:
                if own:
                    with (source/name).open("rb") as src, (folder/name).open("xb") as dst:
                        while chunk := src.read(262144):
                            if dst.tell() + len(chunk) > assets[name]["size"]:
                                raise ValueError("Размер базы изменился")
                            dst.write(chunk)
                    if local_asset(folder/name) != assets[name]:
                        raise ValueError("Исходная база изменилась во время импорта")
                else:
                    download(assets[name], folder/name)
                with mm.open_database(str(folder/name)) as db:
                    if db.metadata().database_type != name[:-5]:
                        raise ValueError("Неверный тип базы")
                    db.get("8.8.8.8")
            write(folder/"release", version)
            write(DATA/"current", folder.name)
        except Exception:
            discard(folder)
            raise
        (DATA/"checked").touch()
        if old and old.is_dir() and not old.is_symlink():
            discard(old)


def period(config=None):
    config = config or CONFIG
    try:
        value = (config/"geo-period").read_text().strip()
    except FileNotFoundError:
        return "weekly"
    except UnicodeError:
        return "off"
    return value if value in PERIODS else "off"


def stamp(name):
    try:
        return (DATA/name).stat().st_mtime
    except FileNotFoundError:
        return 0


def next_check():
    choice = period()
    if choice == "off":
        return None
    checked = stamp("checked")
    attempt = stamp("attempt")
    if attempt > checked:
        return attempt + 86400
    if not checked:
        return 0
    if choice == "monthly":
        last = datetime.fromtimestamp(checked, timezone.utc)
        year, month = last.year + (last.month == 12), last.month % 12 + 1
        day = min(last.day, calendar.monthrange(year, month)[1])
        return last.replace(year=year, month=month, day=day).timestamp()
    return checked + (86400 if choice == "daily" else 7*86400)


def running():
    try:
        with (DATA/"attempt").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except FileNotFoundError:
        pass
    except BlockingIOError:
        return True
    return False


def pending_alert():
    # One notification per incident, including an interrupted download.
    if mode() != "local" or (DATA.parent/"recovery/state.json").exists():
        return None
    attempt = stamp("attempt")
    checked = stamp("checked")
    if attempt <= checked or running():
        return None
    incident = str(checked)
    try:
        if (DATA/"alerted").read_text().strip() == incident:
            return None
    except FileNotFoundError:
        pass
    return incident


def schedule(force=False):
    if mode() != "local" or (DATA.parent/"recovery/state.json").exists():
        return False
    if not force:
        due = next_check()
        if due is None or due > time.time():
            return False
    if running():
        return False
    try:
        subprocess.run(["systemd-run", "--quiet", "--collect", "--unit=az-hub-geo-update",
                        "--property=RuntimeMaxSec=300", "--property=CapabilityBoundingSet=",
                        "--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict",
                        "--property=StateDirectory=az-hub/geo", "--property=StateDirectoryMode=0700",
                        "--property=ProtectHome=yes", "--property=PrivateTmp=yes", "--property=PrivateDevices=yes",
                        "--property=ProtectKernelModules=yes", "--property=ProtectKernelTunables=yes",
                        "--property=ProtectControlGroups=yes", "--property=RestrictNamespaces=yes",
                        "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
                        "--property=InaccessiblePaths=-/etc/shadow -/etc/gshadow -/opt/antizapret-awg/bot.env "
                        "-/etc/antizapret-vless -/etc/amnezia -/etc/openvpn -/etc/wireguard -/etc/letsencrypt "
                        "-/run/az-hub-bot-ipc -/run/systemd/private -/run/dbus -/var/lib/az-hub-schedules "
                        "-/var/backups -/opt/antizapret-awg/clients -/opt/antizapret-awg/client-registry.json "
                        "-/opt/antizapret-awg/stats.db -/var/lib/az-hub/backup.key",
                        "--property=UMask=0077", "--property=LimitCORE=0",
                        "/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "update"],
                       check=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        if not running():
            DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
            (DATA/"attempt").touch()
        raise
    return True


def status():
    current = mode()
    if current != "local":
        return MODES[current]

    def date(ts):
        return time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(ts)) if ts else "—"

    lines = [MODES[current]]
    if trusted_directory().exists():
        lines.append("Источник · файлы администратора")
    try:
        local("8.8.8.8")
        lines.append("Последнее обновление · " + date(stamp("current")))
    except (ImportError, OSError, ValueError, RuntimeError):
        lines.append("Локальная база пока недоступна.")
    checked = stamp("checked")
    lines.append("Последняя успешная проверка · " + date(checked))
    lines.append("Автообновление · " + PERIODS[period()])
    due = next_check()
    if running():
        lines.append("Проверка выполняется…")
    else:
        if stamp("attempt") > checked:
            lines.append("⚠️ Последняя попытка не удалась.")
        if due is not None:
            lines.append("Следующая проверка · " + (date(due) if due > time.time() else "при опросе статистики"))
    return "\n".join(lines)


def manage(action):
    if action in MODES:
        select(action)
    if action.startswith("auto-"):
        if mode() != "local":
            raise PolicyError("Расписание доступно только для локальной базы.")
        write(CONFIG/"geo-period", action[5:])
    if action == "setup":
        try:
            reader()
        except ImportError:
            subprocess.run(["apt-get", "install", "-y", "--no-upgrade", "--no-install-recommends", "python3-maxminddb"],
                           env=dict(os.environ, NEEDRESTART_MODE="l"), check=True)
    if action == "update":
        update()
    elif action == "refresh":
        if mode() != "local":
            raise PolicyError("Обновление доступно только для локальной базы.")
        if not schedule(force=True) and not running():
            raise PolicyError("Проверка временно недоступна во время восстановления.")
        return status() + "\nОткройте раздел позже для проверки результата."
    elif action in ("setup", "local"):
        schedule()
    return status()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=[*MODES, *("auto-"+p for p in PERIODS), "status", "update", "refresh", "setup"], nargs="?", default="status")
    action = parser.parse_args().action
    print(manage(action))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (ValueError, KeyError, ImportError, OSError, HTTPException, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"Геолокация недоступна. {exc}")
