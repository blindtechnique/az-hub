"""Optional address enrichment. Only an explicit HTTPS selection sends an IP."""
import argparse
import calendar
from datetime import datetime, timezone
import fcntl
import gzip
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
import urllib.error
import urllib.request
import zlib
from http.client import HTTPException

CONFIG = Path("/etc/az-hub")
DATA = Path("/var/lib/az-hub/geo")
MODES = {"local": "Локальная база", "https": "Внешний HTTPS", "off": "Выключено"}
PERIODS = {"daily": "ежедневно", "weekly": "еженедельно", "monthly": "ежемесячно", "off": "выключено"}
DBIP = "https://download.db-ip.com/free/"
MAX_BYTES = 192 * 1024**2
# Preserve the installed filenames used by the restore checker and older readers.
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
    try:
        return read_pair(folder, ip)
    except FileNotFoundError:
        # The updater may have retired the previous pair between opens.
        current = generation()
        if current == folder:
            raise
        return read_pair(current, ip)


def read_pair(folder: Path, ip: str):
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
        if (not newurl.startswith("https://") or req.full_url.startswith("https://ipinfo.io/")
                or (req.full_url.startswith(DBIP) and not newurl.startswith(DBIP))):
            raise ValueError("Перенаправление запрещено")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get(url, timeout):
    if not url.startswith("https://"):
        raise ValueError("Нужен HTTPS")
    # DB-IP may reject urllib's generic user agent. Identify this updater only
    # to the database publisher, never on a per-address lookup.
    request = urllib.request.Request(url)
    if url.startswith(DBIP):
        request.add_header("User-Agent", "AZ-Hub/1.5 (GeoIP updater; +https://github.com/blindtechnique/az-hub)")
    return urllib.request.build_opener(SecureRedirect()).open(request, timeout=timeout)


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


def download(kind: str, month: str, dest: Path) -> str:
    """Only request public monthly archives. Never interpolate a client address."""
    url = f"{DBIP}dbip-{kind}-lite-{month}.mmdb.gz"
    digest = hashlib.sha256()
    with get(url, 30) as src, dest.open("xb") as dst:
        # Read through EOF to verify the gzip checksum, even for streamed HTTP.
        with gzip.GzipFile(fileobj=src) as stream:
            while chunk := stream.read(262144):
                if dst.tell() + len(chunk) > MAX_BYTES:
                    raise ValueError("Превышен размер базы")
                dst.write(chunk)
                digest.update(chunk)
        dst.flush()
        os.fsync(dst.fileno())
    return "sha256:" + digest.hexdigest()


def validate(mm, path: Path, month: str) -> None:
    with mm.open_database(str(path)) as db:
        meta = db.metadata()
        kind = path.stem.removeprefix("GeoLite2-")
        if month:
            expected = f"DBIP-{kind}-Lite"
            if meta.database_type not in (expected, f"{expected} (compat=GeoLite2-{kind})"):
                raise ValueError("Неверный тип базы DB-IP")
            if time.strftime("%Y-%m", time.gmtime(meta.build_epoch)) != month:
                raise ValueError("Месяц сборки базы не совпадает с выпуском")
        elif meta.database_type != path.stem:
            raise ValueError("Неверный тип базы GeoLite2")
        # These are local lookups only, including when testing the active pair.
        for ip in ("8.8.8.8", "1.1.1.1"):
            record = db.get(ip)
            if not isinstance(record, dict):
                continue
            if kind == "City" and isinstance(record.get("country"), dict):
                return
            if kind == "ASN" and isinstance(record.get("autonomous_system_number"), int):
                return
        raise ValueError("Контрольное чтение базы не удалось")


def sync_dir(folder: Path) -> None:
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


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
            or info.st_mode & 0o022 or not 0 < info.st_size <= MAX_BYTES):
        raise ValueError("Проверьте владельца, права и размер локальной базы")
    with path.open("rb") as f:
        return dict(size=info.st_size, digest="sha256:" + hashlib.file_digest(f, "sha256").hexdigest())


def installed_month(folder: Path) -> str:
    try:
        version = (folder/"release").read_text().split()
    except (OSError, UnicodeError):
        return ""
    if version and re.fullmatch(r"dbip:\d{4}-\d{2}", version[0]):
        return version[0][5:]
    return ""


def already_installed(old, assets, month, mm):
    if not old or not old.is_dir() or old.is_symlink():
        return False
    if month:
        if installed_month(old) != month:
            return False
        expected = (old/"release").read_text().split()[1:]
    else:
        expected = [assets[name]["digest"] for name in FILES]
    if not all((old/name).is_file() for name in FILES):
        return False
    try:
        if [local_asset(old/name)["digest"] for name in FILES] != expected:
            return False
    except (OSError, ValueError):
        return False
    for name in FILES:
        validate(mm, old/name, month)
    return True


def import_pair(folder: Path, source: Path, assets, month: str, mm):
    hashes = []
    for name, kind in zip(FILES, ("city", "asn")):
        path = folder/name
        if month:
            hashes.append(download(kind, month, path))
        else:
            with (source/name).open("rb") as src, path.open("xb") as dst:
                while chunk := src.read(262144):
                    if dst.tell() + len(chunk) > assets[name]["size"]:
                        raise ValueError("Размер базы изменился")
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            hashes.append(assets[name]["digest"])
        if local_asset(path)["digest"] != hashes[-1]:
            raise ValueError("Не совпадает SHA256 базы")
        validate(mm, path, month)
    write(folder/"release", (f"dbip:{month} " if month else "") + " ".join(hashes))
    sync_dir(folder)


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
        assets = {}
        month = ""
        old = generation() if (DATA/"current").exists() else None
        if own:
            info = source.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                raise ValueError("Небезопасный каталог локальных баз")
            assets = {n: local_asset(source/n) for n in FILES}
        else:
            month = time.strftime("%Y-%m", time.gmtime())
            if old and installed_month(old) > month:
                raise ValueError("Проверьте системное время. Установлена более новая база")
        if already_installed(old, assets, month, mm):
            (DATA/"checked").touch()
            return
        folder = Path(tempfile.mkdtemp(prefix="db-", dir=DATA))
        try:
            try:
                import_pair(folder, source, assets, month, mm)
            except urllib.error.HTTPError as error:
                # The publisher can still be building this month's dataset.
                # Only bootstrap from last month on a fresh machine, never
                # downgrade an existing pair or mix files from two releases.
                error.close()
                if error.code != 404 or not month or old:
                    raise
                for name in FILES:
                    (folder/name).unlink(missing_ok=True)
                first = datetime.strptime(month, "%Y-%m").replace(tzinfo=timezone.utc)
                previous = time.strftime("%Y-%m", time.gmtime(first.timestamp() - 1))
                import_pair(folder, source, assets, previous, mm)
            if (mode() != "local" or own != (source.exists() or source.is_symlink())
                    or (DATA.parent/"recovery/state.json").exists()):
                raise ValueError("Настройки изменились или началось восстановление")
            write(DATA/"current", folder.name)
        except Exception:
            discard(folder)
            raise
        # The pointer has been replaced. Never discard the active generation
        # on a late error. Retire the old pair only after the rename is durable.
        sync_dir(DATA)
        (DATA/"checked").touch()
        if old and old.is_dir() and not old.is_symlink():
            try:
                discard(old)
            except OSError:
                print("Не удалось удалить прежнюю копию геобазы", file=sys.stderr)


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
                        "--property=InaccessiblePaths=-/etc/shadow -/etc/gshadow -/opt/antizapret-awg/bot.env -/var/lib/az-hub/state "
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
    if trusted_directory().exists() or trusted_directory().is_symlink():
        lines.append("Источник · файлы администратора")
    else:
        lines.append("Источник · DB-IP Lite · https://db-ip.com")
    try:
        local("8.8.8.8")
        month = installed_month(generation())
        if month:
            lines.append("Установлено · DB-IP Lite · " + month)
        else:
            lines.append("Установлено · GeoLite2")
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
    except (ValueError, KeyError, ImportError, OSError, HTTPException, RuntimeError, EOFError, zlib.error,
            OverflowError, subprocess.SubprocessError) as exc:
        sys.exit(f"Геолокация недоступна. {exc}")
