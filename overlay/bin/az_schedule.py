#!/usr/bin/python3 -IB
"""Opt-in schedules. UTC slots and leases are local to this host, never restored."""
import argparse
import contextlib
import os
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

BASE = Path("/opt/antizapret-awg")
STATE = Path("/var/lib/az-hub-schedules")
MODES = {"off": "Выключено", "daily": "Ежедневно", "weekly": "По понедельникам",
         "monthly": "1-го числа месяца", "both": "Ежедневно и по понедельникам"}
LABELS = {"personal": "Мои копии в Telegram", "vps": "Копии на VPS", "report": "Мои отчёты"}
HOURS = {"personal": 4, "vps": 3, "report": 6}


def periods(kind, mode):
    if mode == "off":
        return ()
    if mode in ("daily", "weekly") or (kind != "report" and mode == "monthly"):
        return (mode,)
    if kind == "report" and mode == "both":
        return ("daily", "weekly")
    raise ValueError("Недопустимый период")


def slot(kind, period, now):
    """Latest eligible instant. Catch up only once even after a long downtime."""
    date = datetime.fromtimestamp(now, timezone.utc)
    at = date.replace(hour=HOURS[kind], minute=0, second=0, microsecond=0)
    if at > date:
        at -= timedelta(days=1)
    if period == "weekly":
        at -= timedelta(days=at.weekday())
    if period == "monthly":
        at = at.replace(day=1)
    return int(at.timestamp())


class Schedules:
    def __init__(self, directory=STATE):
        self.directory = directory
        self.path = directory / "tasks.db"

    @contextlib.contextmanager
    def connect(self):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if (self.directory.is_symlink() or self.directory.stat().st_mode & 0o077
                or self.directory.stat().st_uid != os.geteuid() or self.path.is_symlink()):
            raise PermissionError("Проверьте каталог расписаний")
        with contextlib.closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS jobs (
                kind TEXT, uid INTEGER, period TEXT, generation TEXT, stamp INTEGER,
                status TEXT, PRIMARY KEY(kind,uid,period))""")
            db.execute("""CREATE TABLE IF NOT EXISTS notice_options (
                uid INTEGER, kind TEXT, enabled INTEGER, PRIMARY KEY(uid,kind))""")
            db.execute("""CREATE TABLE IF NOT EXISTS notice_threshold (
                uid INTEGER PRIMARY KEY, remaining INTEGER NOT NULL CHECK(remaining BETWEEN 1 AND 99))""")
            db.execute("""CREATE TABLE IF NOT EXISTS notice_seen (
                uid INTEGER, kind TEXT, entity TEXT, stamp TEXT, created INTEGER, PRIMARY KEY(uid,kind,entity))""")
            db.execute("""CREATE TABLE IF NOT EXISTS notice_queue (
                uid INTEGER, kind TEXT, stamp TEXT, body TEXT, card TEXT, created INTEGER, PRIMARY KEY(uid,kind,stamp))""")
            db.execute("CREATE TABLE IF NOT EXISTS notice_state (name TEXT PRIMARY KEY,value TEXT)")
            db.execute("CREATE TABLE IF NOT EXISTS archive_keys (uid INTEGER PRIMARY KEY, credential BLOB NOT NULL)")
            yield db

    def change(self, kind, uid, mode, now=None, *, authorize=None):
        if kind not in HOURS or (uid != 0 if kind == "vps" else uid <= 0):
            raise ValueError("Проверьте адресата")
        now = time.time() if now is None else now
        wanted = periods(kind, mode)
        with self.connect() as db:
            if authorize is not None:
                authorize()
            for period in ("daily", "weekly", "monthly"):
                if period in wanted:
                    # Reopening an existing choice does not discard its history.
                    db.execute("INSERT OR IGNORE INTO jobs VALUES (?,?,?,?,?,?)",
                               (kind, uid, period, secrets.token_hex(12), slot(kind, period, now), ""))
                else:
                    db.execute("DELETE FROM jobs WHERE kind=? AND uid=? AND period=?", (kind, uid, period))

    def revoke(self, uid):
        if self.path.exists() and uid > 0:
            with self.connect() as db:
                db.execute("DELETE FROM jobs WHERE uid=?", (uid,))
                self.clear_notices(db, uid)

    @staticmethod
    def clear_notices(db, uid):
        db.execute("DELETE FROM archive_keys WHERE uid=?", (uid,))
        db.execute("DELETE FROM notice_options WHERE uid=?", (uid,))
        db.execute("DELETE FROM notice_threshold WHERE uid=?", (uid,))
        db.execute("DELETE FROM notice_seen WHERE uid=?", (uid,))
        db.execute("DELETE FROM notice_queue WHERE uid=?", (uid,))

    @staticmethod
    def clear_server_notices(db, uid):
        # A regular administrator keeps personal client notices across restarts and demotions.
        for table in ("notice_queue", "notice_seen", "notice_options"):
            db.execute(f"DELETE FROM {table} WHERE uid=? AND kind NOT IN ('expiry','deletion','warning','quota','hwid')", (uid,))

    def clear_manager(self, uid):
        if self.path.exists():
            with self.connect() as db:
                db.execute("DELETE FROM jobs WHERE kind='report' AND uid=?", (uid,))
                self.clear_server_notices(db, uid)

    def reconcile(self, admins, owner, managers=None):
        managers = {owner} if managers is None else managers
        # A CLI update may have changed bot.env while the bot was stopped.
        if self.path.exists():
            with self.connect() as db:
                known = db.execute("SELECT uid FROM notice_options UNION SELECT uid FROM notice_seen "
                                   "UNION SELECT uid FROM notice_queue UNION SELECT uid FROM notice_threshold UNION SELECT uid FROM archive_keys").fetchall()
                for row in known:
                    if row["uid"] not in admins:
                        self.clear_notices(db, row["uid"])
                    elif row["uid"] not in managers:
                        self.clear_server_notices(db, row["uid"])
                for row in db.execute("SELECT kind,uid,generation FROM jobs WHERE kind!='vps'").fetchall():
                    if row["uid"] not in admins or (row["kind"] == "report" and row["uid"] not in managers):
                        db.execute("DELETE FROM jobs WHERE generation=?", (row["generation"],))

    def describe(self, kind, uid):
        rows = []
        if self.path.exists():
            with self.connect() as db:
                rows = db.execute("SELECT * FROM jobs WHERE kind=? AND uid=? ORDER BY period", (kind, uid)).fetchall()
        desc = []
        for row in rows:
            text = MODES[row["period"]] + f" в {HOURS[kind]:02}:00 UTC"
            if row["status"]:
                text += time.strftime(" · %d.%m ", time.gmtime(row["stamp"])) + row["status"]
            desc.append(text)
        return "\n".join(desc) or MODES["off"]

    def due(self, vps, now=None):
        if not self.path.exists():
            return []
        now = time.time() if now is None else now
        with self.connect() as db:
            return [dict(row, stamp=at) for row in db.execute(
                "SELECT * FROM jobs WHERE (kind='vps')=? ORDER BY kind DESC,uid,period", (vps,))
                    if (at := slot(row["kind"], row["period"], now)) > row["stamp"]]

    def claim(self, job):
        # Commit before the first side effect. Never resend private keys on restart.
        with self.connect() as db:
            return db.execute("""UPDATE jobs SET stamp=:stamp,status='запуск без подтверждения'
                WHERE generation=:generation AND stamp<:stamp""", job).rowcount == 1

    def current(self, job):
        with self.connect() as db:
            return bool(db.execute("SELECT 1 FROM jobs WHERE generation=:generation AND stamp=:stamp", job).fetchone())

    def finish(self, job, ok):
        with self.connect() as db:
            db.execute("UPDATE jobs SET status=:result WHERE generation=:generation AND stamp=:stamp",
                       dict(job, result="готово" if ok else "ошибка"))


def server_password(directory=STATE, *, create=True):
    """The host schedule is independent of every Telegram account and its lifetime."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = directory.lstat()
    if directory.is_symlink() or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise PermissionError("Проверьте каталог расписаний")
    path = directory / "vps-password"
    if create and not path.exists():
        import tempfile
        with tempfile.NamedTemporaryFile(dir=directory) as out:
            out.write(secrets.token_urlsafe(32).encode())
            out.flush()
            os.fsync(out.fileno())
            with contextlib.suppress(FileExistsError):
                os.link(out.name, path)
                fd = os.open(directory, os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
    st = path.lstat()
    if (path.is_symlink() or not path.is_file() or st.st_uid != os.geteuid()
            or st.st_mode & 0o077 or not 1 <= st.st_size <= 512):
        raise PermissionError("Проверьте пароль копий VPS")
    value = path.read_text().rstrip("\r\n")
    if not value.strip() or any(c in value for c in "\r\n\0"):
        raise ValueError("Проверьте пароль копий VPS")
    return value


def run_vps(tasks, base=BASE):
    for job in tasks.due(True):
        if not tasks.claim(job):
            continue
        ok = False
        try:
            for delay in (0, 5, 30, 60):
                if delay:
                    time.sleep(delay)
                if not tasks.current(job):
                    return
                result = subprocess.run(["/usr/bin/python3", "-IB", base / "components.pyz",
                                         "hub-backup", "bundle", "--scheduled"], timeout=900)
                if result.returncode != os.EX_TEMPFAIL:
                    result.check_returncode()
                    ok = True
                    break
            if not ok:
                raise RuntimeError("Резервное копирование занято")
        finally:
            tasks.finish(job, ok)


def tick(activity=None):
    from az_reports import sample

    tasks = Schedules()
    if tasks.due(True):
        from az_job_limits import code_paths
        subprocess.run(["systemd-run", "--quiet", "--collect", "--no-block",
                        "--unit=az-hub-scheduled-backup",
                        # az_stock uses a private bind mount for native client.sh.
                        "--property=CapabilityBoundingSet=CAP_SYS_ADMIN", "--property=RestrictNamespaces=mnt",
                        "--property=NoNewPrivileges=yes", "--property=PrivateTmp=yes",
                        "--property=ProtectSystem=strict", "--property=ProtectHome=tmpfs",
                        "--property=BindReadOnlyPaths=/root/antizapret",
                        "--property=StateDirectory=az-hub-schedules", "--property=StateDirectoryMode=0700",
                        "--property=ReadWritePaths=/run /var/backups /var/lib/az-hub/state -/etc/az-hub",
                        "--property=" + code_paths(),
                        "--property=InaccessiblePaths=-/etc/shadow -/etc/gshadow -/run/systemd/private "
                        "-/run/dbus -/run/az-hub-bot-ipc -/run/credentials",
                        "--property=ProtectKernelModules=yes", "--property=ProtectKernelTunables=yes",
                        "--property=ProtectControlGroups=yes", "--property=RestrictSUIDSGID=yes",
                        "--property=RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6",
                        "--property=IPAddressDeny=any", "--property=LimitCORE=0", "--property=UMask=0077",
                        "/usr/bin/python3", "-IB",
                        BASE / "az_schedule.py", "run-vps"], timeout=5, check=True)
    with tasks.connect() as db:
        # Local console reports need history even on hosts without Telegram.
        sample(db, activity=activity)


def owner_id(base):
    import az_paths
    config = az_paths.data(base) / "bot.env"
    if not config.is_file():
        return None
    fields = re.findall(r"""(?m)^AWG_BOT_ADMINS=(['"]?)([0-9, ]+)\1$""", config.read_text())
    if len(fields) == 1 and fields[0][1].split(",")[0].strip().isdigit():
        return int(fields[0][1].split(",")[0])
    return None


def bot_installed(root):
    """Removal can leave bot.env, schedules or the code directory behind."""
    import az_paths
    base = root / BASE.relative_to("/")
    files = (root / "etc/systemd/system/awg-bot.service", base / "bot/awg_bot.py", az_paths.data(base) / "bot.env")
    try:
        if not all(p.is_file() and not p.is_symlink() for p in files):
            return False
        return bool(owner_id(base) and re.search(r"""(?m)^AWG_BOT_TOKEN=['"]?[^'"\s]+""", files[-1].read_text()))
    except (OSError, UnicodeError):
        return False


def configure(tasks, base, kind, mode):
    uid = 0 if kind == "vps" else owner_id(base)
    if uid is None:
        raise ValueError("Сначала настройте владельца Telegram-бота.")
    if mode != "off" and not all((base / name).is_file() for name in
                                 ("az_schedule.py", "az_reports.py", "components.pyz")):
        raise ValueError("Сначала обновите инструменты AZ Hub на этом сервере.")
    if kind == "vps" and mode != "off":
        server_password(tasks.directory)
    tasks.change(kind, uid, mode)


def status(tasks, base):
    owner = owner_id(base)
    return "\n".join(f"{LABELS[kind]}  ·  " + (tasks.describe(kind, uid) if uid is not None
                       else "Бот не настроен") for kind, uid in (("vps", 0), ("report", owner)))


def main(argv, root=Path("/")):
    cli = argparse.ArgumentParser(description="AZ Hub · консоль и расписания", allow_abbrev=False)
    options = cli.add_mutually_exclusive_group(required=True)
    options.add_argument("--check-awg", metavar="ФАЙЛ", help="Проверить структуру клиентского .conf локально, доступен --json")
    if argv[:1] == ["--check-awg"]:
        import az_awg_import
        raise SystemExit(az_awg_import.main(argv[1:]))
    options.add_argument("--uninstall", action="store_true", help="Удаление AZ Hub. Для просмотра добавьте --plan")
    if argv[:1] == ["--uninstall"]:
        here = Path(__file__).resolve().parent
        program = (["-IB", str(here / "az_uninstall.py")] if (here / "az_uninstall.py").is_file()
                   else ["-IB", str(here / "components.pyz"), "uninstall"])
        os.execv("/usr/bin/python3", ["python3", *program, *argv[1:]])
    options.add_argument("--base-update", choices=("adopt", "plan", "apply", "status", "recover"),
                         help="Обновление AntiZapret с резервной копией и восстановлением")
    options.add_argument("--check-base-update", action="store_true", help="Проверить код AntiZapret без установки")
    options.add_argument("--mtproxyl", choices=("status", "plan", "adopt", "recover", "detach", "selfmask"),
                         help="MTProxyL · состояние, подключение, Selfmask, откат или снятие потерянной привязки")
    options.add_argument("--approval", help="Подтверждения Telegram · on | off | status | номер запроса | "
                         "категория:on или :off (roles, restore, hub, base, components)")
    options.add_argument("--nodes", nargs="?", const="menu", choices=("menu", "bot", "status"),
                         help="Серверы и резервирование · меню, доступ из Telegram или сводка")
    options.add_argument("--join", metavar="КОД", help="Подключить этот VPN к управляющему серверу")
    options.add_argument("--accept", metavar="КОД", help="Сверить и добавить сервер по ответу на приглашение")
    # Keep explicit single-pair recovery available even without a controller.
    options.add_argument("--move-vps", nargs="?", const="", metavar="ID", help=argparse.SUPPRESS)
    options.add_argument("--audit", action="store_true", help="Журнал действий администраторов, UTC")
    cli.add_argument("--card", help="Для --audit · ID карточки")
    cli.add_argument("--export", help="Для --audit · CSV за 1, 7, 30 дней или за даты «ДД.ММ.ГГГГ ДД.ММ.ГГГГ» UTC")
    options.add_argument("--identities", action="store_true",
                         help="Постоянные ID сервера, карточек и устройств в JSON")
    options.add_argument("--menu", action="store_true", help="Открыть консоль")
    options.add_argument("--ovpn-speed", choices=("status", "enable", "disable"),
                         help="Сопоставление адресов OpenVPN для ограничения скорости")
    options.add_argument("--ovpn-events", choices=("status", "enable", "disable"),
                         help="Итоговые счётчики OpenVPN при отключении")
    options.add_argument("--schedule", nargs="*", metavar="ПАРАМЕТР",
                         help="status | vps daily/weekly/monthly/off | report daily/weekly/both/off")
    args = cli.parse_args(argv)
    if args.check_awg is not None:
        cli.error("Используйте --check-awg ФАЙЛ отдельной командой")
    if not args.audit and (args.card is not None or args.export is not None):
        cli.error("--card и --export доступны только с --audit")
    if args.card is not None and not re.fullmatch("[0-9a-f]{20}", args.card):
        cli.error("Укажите полный локальный ID карточки из az-hub --identities.")
    if args.join is not None or args.accept is not None:
        import az_nodes_join
        return az_nodes_join.terminal(root, args.join, args.accept)
    if args.nodes:
        import az_nodes_console
        az_nodes_console.main(root, args.nodes)
        return
    if args.move_vps is not None:
        import az_move_console
        az_move_console.menu(root, args.move_vps)
        return
    if args.identities:
        import json
        import az_clients
        print(json.dumps(az_clients.identities(root), indent=2))
        return
    if args.approval is not None:
        import az_approval
        return az_approval.cli(root, args.approval)
    if args.base_update:
        import az_base_update
        return az_base_update.cli(root, args.base_update)
    if args.mtproxyl:
        import az_mtproxyl
        return az_mtproxyl.cli(root, args.mtproxyl)
    if args.check_base_update:
        from az_setup_runner import show_review
        raise SystemExit(show_review(root))
    if args.audit:
        if root == Path("/") and os.geteuid():
            raise PermissionError("Нужен root.")
        if not (root/"var/lib/az-hub-audit/actions.db").exists():
            print("Пока нет записей.")
            return
        import az_audit
        if args.export is not None:
            print(az_audit.save_export(root, args.card or "", args.export))
            return
        for offset in range(0, az_audit.LIMIT, az_audit.PAGE):
            data = az_audit.page(root, offset, args.card or "")
            for row in data["rows"]:
                who = "Клиент" if row[1] is None else (row[1] or "CLI")
                print(" · ".join(str(item) for item in [row[0], who, *row[2:]] if item))
            if not data["more"]:
                break
        return
    if args.ovpn_speed:
        import az_ovpn_speed
        return az_ovpn_speed.manual(args.ovpn_speed)
    if args.ovpn_events:
        import az_ovpn_events
        return az_ovpn_events.main([args.ovpn_events])
    base = root / BASE.relative_to("/")
    tasks = Schedules(root / STATE.relative_to("/"))
    if args.menu:
        if (root / "var/lib/az-hub/controller-only").exists():
            import az_nodes_console
            return az_nodes_console.main(root, "menu")
        from az_console import console
        return console(tasks, root)
    if len(args.schedule) == 2 and args.schedule[0] in ("vps", "report"):
        if args.schedule[0] == "report" and args.schedule[1] != "off" and not bot_installed(root):
            raise ValueError("Для отправки отчётов нужен установленный Telegram-бот.")
        import az_audit
        with az_audit.console(root, args.schedule[0], value=args.schedule[1]):
            configure(tasks, base, *args.schedule)
    elif args.schedule not in ([], ["status"]):
        cli.error("Проверьте параметры расписания. Справка доступна с --schedule --help")
    print(status(tasks, base))


if __name__ == "__main__":
    os.umask(0o077)
    if os.geteuid() and "--help" not in sys.argv and sys.argv[1:2] != ["--check-awg"]:
        sys.exit("Нужен root")
    try:
        if sys.argv[1:] == ["run-vps"]:
            run_vps(Schedules())
        else:
            main(sys.argv[1:] or ["--menu"])
    except (KeyboardInterrupt, EOFError):
        print()
    except (ValueError, OSError, sqlite3.Error) as exc:
        sys.exit(str(exc))
