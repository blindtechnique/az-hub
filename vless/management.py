"""Install only shared management tools. Never invoke AWG installation or expiry."""
import argparse
import fcntl
import getpass
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess as sp
import sys
import tempfile
import time
from contextlib import closing

ROOT = Path(__file__).resolve().parents[1]
DEST = Path("/opt/antizapret-awg")
UNITS = Path("/etc/systemd/system")
BIN = Path("/usr/local/bin")
AWG = Path("/etc/amnezia/amneziawg/services.env")
LOCK = Path("/run/antizapret-awg.lock")
BACKUPS = Path("/var/backups/az-vless-tools")
BOT = "awg-bot.service"
TIMER = "awg-stats.timer"
SCRIPTS = ("az_setup_runner.py", "az_base_update.py", "awg_state.py", "awg_archive.py", "awg_stats.py", "az_geo.py", "az_audit.py", "az_approval.py", "az_schedule.py", "az_reports.py", "az_ovpn_events.py", "az_console.py", "az_console_info.py", "az_console_card.py", "az_console_delivery.py", "az_console_files.py", "az_console_components.py", "az_console_protocols.py", "az_job_limits.py", "az_clients.py", "az_access.py", "az_quota.py", "az_speed.py", "az_queues.py", "az_ovpn_speed.py", "az_vless_speed.py", "az_share.py", "az_router.py", "awg-doctor.sh", "awg-doctor-deep.py", "awg-doctor-vless.py", "awg2-verify-profile.py")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ctl(*args, check=True):
    return sp.run(["systemctl", *args], check=check, capture_output=True, text=True).stdout.strip()


def state(unit):
    return (ctl("is-enabled", unit, check=False), ctl("is-active", unit, check=False))


def wizard_ui():
    path = str(ROOT / "overlay/bin")
    if path not in sys.path:
        sys.path.insert(0, path)
    import az_prompt
    return az_prompt


def confirm(prompt, default=False):
    return wizard_ui().confirm(prompt, default)


def credentials():
    require(sys.stdin.isatty(), "Для создания бота нужен терминал")
    token = getpass.getpass("Токен Telegram-бота (ввод скрыт): ").strip()
    admins = wizard_ui().field("Telegram ID администраторов через запятую").replace(" ", "")
    require(re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token), "Неверный формат токена")
    require(re.fullmatch(r"[1-9][0-9]*(,[1-9][0-9]*)*", admins), "Неверные ID")
    return f"AWG_BOT_TOKEN={token}\nAWG_BOT_ADMINS={admins}\n".encode()


def prepare_bot():
    if sp.run([sys.executable, "-c", "import ensurepip,venv"], capture_output=True).returncode:
        sp.run(["apt-get", "install", "-y", "--no-upgrade", "--no-install-recommends", "python3-venv"],
               env=dict(os.environ, NEEDRESTART_MODE="l"), check=True)
    sys.path.insert(0, str(ROOT / "overlay/bin"))
    try:
        import az_bot_runtime
        return az_bot_runtime.prepare(DEST)
    finally:
        sys.path.pop(0)


def bot_payload(files, existing):
    # Use the same frontend, worker set and unit as the AWG installer.
    sys.path.insert(0, str(ROOT / "overlay/bin"))
    try:
        import bot_upgrade
        edits = bot_upgrade.bot_files(ROOT, DEST)
        if existing:
            unit = (UNITS / BOT).read_text()
            env = DEST / "bot.env"
            inline = bot_upgrade.field(unit, "Environment=AWG_BOT_TOKEN")
            if inline:
                require(not env.exists() and "EnvironmentFile=" not in unit, "Проверьте настройки бота")
                admins = bot_upgrade.field(unit, "Environment=AWG_BOT_ADMINS")
                bot_upgrade.ids(admins)
                files[env] = (f"AWG_BOT_TOKEN={inline}\nAWG_BOT_ADMINS={admins}\n".encode(), 0o600)
            else:
                require(env.is_file() and re.search(r"(?m)^EnvironmentFile=-?" + re.escape(str(env)) + r"$", unit),
                        "Проверьте EnvironmentFile бота")
        edits += bot_upgrade.isolated_files(DEST, UNITS, edits, prepare_bot())
        files.update({path: (data, mode) for path, data, mode in edits})
    finally:
        sys.path.pop(0)


def snapshot(db, target):
    if db.exists():
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as src, \
                closing(sqlite3.connect(target)) as dst:
            src.backup(dst)
            require(dst.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
                    "Копия базы не прошла проверку")


def replace(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def deploy(files, start_bot, existing):
    link = BIN / "awg-doctor"
    target = DEST / "awg-doctor.sh"
    require(not os.path.lexists(link) or (link.is_symlink() and link.resolve() == target),
            f"Занят путь {link}")
    for path in files:
        require(not path.is_symlink() and (not path.exists() or path.is_file()), f"Проверьте {path}")
    before = {u: state(u) for u in (TIMER, BOT)}
    for unit in ([TIMER] + ([BOT] if start_bot or existing else [])):
        require(before[unit][0] in ("enabled", "disabled", "not-found", "") and
                before[unit][1] in ("active", "inactive", "failed"), f"Проверьте состояние {unit}")
    restart = existing and before[BOT][1] == "active"
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup = Path(tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S-"), dir=BACKUPS))
    print("Резервная копия", backup)
    db = DEST / "stats.db"
    snapshot(db, backup / "stats.db")
    changed, touched = [], []
    created_links = []
    reload_units = False
    try:
        for path, (data, mode) in files.items():
            saved = backup / path.relative_to("/")
            if path.exists():
                if path.read_bytes() == data and path.stat().st_mode & 0o777 == mode:
                    continue
                saved.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, saved)
            replace(path, data, mode)
            changed.append((path, saved))
            reload_units |= path.parent == UNITS
        for path, source in ((link, target), (BIN / "az-hub", DEST / "az_schedule.py")):
            if not os.path.lexists(path):
                path.symlink_to(source)
                created_links.append(path)
        sp.run([sys.executable, "-I", DEST / "awg_stats.py", "init"],
               env=dict(os.environ, AWG_STATS_DB=str(db)), umask=0o077, check=True)
        if reload_units:
            ctl("daemon-reload")
        if before[TIMER] != ("enabled", "active"):
            touched.append(TIMER)
            ctl("enable", "--now", TIMER)
        ctl("is-active", "--quiet", TIMER)
        if start_bot or (restart and any((p.parent in (DEST / "bot", UNITS) or p.name.startswith("az_bot_")) for p, _ in changed)):
            touched.append(BOT)
            if start_bot:
                ctl("enable", "--now", BOT)
            else:
                ctl("restart", BOT)
            time.sleep(2)
            ctl("is-active", "--quiet", BOT)
        if start_bot or restart:
            import az_bot_runtime
            az_bot_runtime.verify_frontend(DEST, [(p, data, mode) for p, (data, mode) in files.items()])
    except BaseException:
        # Undo unit changes while newly installed unit files still exist.
        # Schema changes are additive. Never roll live counters back to the snapshot.
        for unit in reversed(touched):
            if before[unit][1] != "active":
                ctl("stop", unit, check=False)
            if before[unit][0] != "enabled":
                ctl("disable", unit, check=False)
        for path in created_links:
            path.unlink(missing_ok=True)
        for path, saved in reversed(changed):
            if saved.exists():
                replace(path, saved.read_bytes(), saved.stat().st_mode & 0o777)
            else:
                path.unlink(missing_ok=True)
        if reload_units:
            ctl("daemon-reload")
        for unit in touched:
            if before[unit][1] == "active":
                ctl("restart", unit)
        raise


def install(args, *, setup_speed=False):
    az = BIN / "az-vless"
    page_only = getattr(args, "page_tools", False)
    if not page_only:
        require(os.access(az, os.X_OK), "Сначала установите VLESS через bash install.sh --vless")
        help_text = sp.run([az, "stats", "--help"], capture_output=True, timeout=10).stdout
        require(b"--record" in help_text, "Сначала обновите старый модуль через --vless-update")
    bot_unit = UNITS / BOT
    original = bot_unit.read_bytes() if bot_unit.is_file() else None
    existing = original is not None
    env = DEST / "bot.env"
    print("Общий Доктор и накопительная статистика. Включим ежеминутный сбор.")
    print("Копия базы и заменяемых файлов будет в", BACKUPS)
    print("Интерфейсы, ключи, клиенты, таймер истечения и ветка AWG сохраняются.")
    if existing:
        print("Сохраним настройки бота. При смене кода работающий бот перезапустится, остановленный останется выключенным.")
        print("Состояние бота", ctl("is-active", BOT, check=False))
    else:
        print("Можно подключить Telegram-бота отдельно. Для нового бота могут понадобиться python3-venv и зависимости.")
    files = {DEST / name: ((ROOT / "overlay/bin" / name).read_bytes(), 0o755) for name in SCRIPTS}
    # Stock AWG 1.5 export on a server without the optional AWG layer.
    if not os.path.lexists(DEST / "awg-export.py"):
        files[DEST / "awg-export.py"] = ((ROOT / "overlay/bin/awg-export.py").read_bytes(), 0o755)
    import runpy
    bundle = runpy.run_path(str(ROOT / "overlay/bin/component_bundle.py"))
    files[DEST / "components.pyz"] = (bundle["build"](ROOT), 0o600)
    if not AWG.exists() and not (DEST / ".layer-branch").exists():
        files[DEST / ".vless-tools"] = (b"standalone\n", 0o600)
        label = bundle["revision"](ROOT)
        if label:
            channel = os.environ.get("AWG_REPO_BRANCH") or bundle["checkout_channel"](ROOT)
            saved = DEST / ".hub-channel"
            if not channel and saved.is_file():
                channel = saved.read_text().strip()
            channel = channel or bundle["archive_channel"](ROOT)
            if channel in ("main", "alpha"):
                files[DEST / ".hub-channel"] = ((channel + "\n").encode(), 0o600)
                files[DEST / ".hub-rev"] = (label.splitlines()[0] + b"\n", 0o600)
    for name in ("awg-stats.service", TIMER):
        unit = UNITS / name
        if not unit.exists():
            data = (ROOT / "bot" / name).read_bytes()
            data = data.replace(b"/opt/antizapret-awg/venv/bin/python", b"/usr/bin/python3")
            files[unit] = (data.replace(b"/opt/antizapret-awg", os.fsencode(DEST)), 0o644)
        elif name.endswith(".service"):
            require(f"{DEST}/awg_stats.py poll" in unit.read_text(), f"Проверьте {unit}")
            dbs = re.findall(r'AWG_STATS_DB=([^\s"\']+)', unit.read_text())
            require(all(Path(path) == DEST / "stats.db" for path in dbs),
                    "Нестандартная база AWG. Проверьте AWG_STATS_DB до обновления")
    if args.plan:
        print("Бот", "обновить" if existing else ("подключить" if args.bot else "по выбору"))
        return
    visual = not args.yes and wizard_ui().interactive()
    if not visual and not args.yes and not confirm("Установить или обновить инструменты?", True):
        return
    start = not existing and (args.bot or (not args.yes and confirm(
        "Запустить бота с сохранённым bot.env?" if env.exists() else "Добавить Telegram-бота?", not env.exists())))
    if visual:
        preview = ["Статистика · сбор каждую минуту", "Диагностика · Доктор", f"Резервная копия · {BACKUPS}",
                   "Бот · " + ("обновить с сохранением настроек" if existing else
                                "запустить" if start else "не устанавливать"),
                   "Действующие профили и ключи сохраняются."]
        if setup_speed:
            preview.append("При настройке учёта OpenVPN подключения могут ненадолго прерваться.")
        if not wizard_ui().review("Проверка инструментов", preview, "Установить инструменты"):
            return
    if start or existing:
        if start and not env.exists():
            files[env] = (credentials(), 0o600)
            if visual:
                import az_approval
                az_approval.offer(Path("/"))
        bot_payload(files, existing)
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = bot_unit.read_bytes() if bot_unit.is_file() else None
        require(original == current and not (env in files and env.exists()),
                "Настройки бота изменились. Повторите запуск")
        deploy(files, start, existing)
        if start or existing:
            import az_bot_envs
            az_bot_envs.collect(DEST, bot_unit, BACKUPS)
    if DEST == Path("/opt/antizapret-awg"):
        if setup_speed and sp.run(["/usr/bin/python3", "-IB", DEST / "az_ovpn_speed.py", "--install"]).returncode:
            print("Скорость OpenVPN недоступна. Проверьте az-hub --ovpn-speed status.")
        if sp.run(["/usr/bin/python3", "-IB", DEST / "az_geo.py", "setup"]).returncode:
            print("Геолокация пока недоступна. Остальные инструменты установлены.")
    if page_only:
        return
    # ingest-vless takes the same lock. Run it only after releasing ours.
    if sp.run([az, "stats", "--record"], capture_output=True, timeout=20).returncode:
        raise ValueError("Инструменты установлены, но первый опрос не удался. Проверьте az-vless stats --record")
    print("Статистика VLESS записана. Проверка через awg-doctor.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--page-tools",action="store_true",help="Управление клиентами без требования VLESS")
    parser.add_argument("--plan", action="store_true", help="показать план без записи")
    parser.add_argument("--yes", action="store_true", help="обновить инструменты без подтверждения")
    parser.add_argument("--bot", action="store_true", help="также подключить нового бота, если его ещё нет")
    args = parser.parse_args()
    try:
        require(os.geteuid() == 0, "Нужен root")
        install(args, setup_speed=True)
    except (KeyboardInterrupt, EOFError):
        sys.exit("Ввод прерван")
    except (ValueError, OSError, sqlite3.Error, sp.SubprocessError) as exc:
        sys.exit(f"Инструменты VLESS: {exc}. Повторный запуск: bash install.sh --vless-tools")
