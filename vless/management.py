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
from contextlib import ExitStack, closing, contextmanager, nullcontext
from contextvars import ContextVar

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
from az_install_manifest import checkout_paths

az_paths = checkout_paths(ROOT)

DEST = Path("/opt/antizapret-awg")
UNITS = Path("/etc/systemd/system")
BIN = Path("/usr/local/bin")
AWG = Path("/etc/amnezia/amneziawg/services.env")
LOCK = Path("/run/antizapret-awg.lock")
BACKUPS = Path("/var/backups/az-vless-tools")
BOT = "awg-bot.service"
TIMER = "awg-stats.timer"
SCRIPTS = (
    *az_paths.MTPROXYL_MODULES, *az_paths.CALL_MODULES, *az_paths.MOVE_MODULES, *az_paths.NODE_READERS,
    "az_paths.py", "az_state_readers.py", "az_setup_runner.py", "az_base_update.py", "awg_state.py", "awg_archive.py",
    "az_list_guard.py", "az_dns_guard.py", "az_warp.py",
    *az_paths.STATS_MODULES, "awg_stats.py", "az_geo.py", "az_audit.py", "az_approval.py", "az_schedule.py", "az_awg_import.py", "az_reports.py", "az_ovpn_events.py",
    "az_console.py", "az_console_info.py", "az_console_common.py", "az_console_card.py", "az_console_connections.py", "az_console_delivery.py", "az_console_files.py", "az_console_components.py", "az_console_protocols.py", "az_job_limits.py", "az_identity.py",
    *az_paths.REGISTRY_MODULES, "az_clients.py", "az_access.py", "az_quota.py", "az_speed.py", "az_queues.py", "az_ovpn_speed.py", "az_vless_speed.py", "az_share.py", "az_incy.py", "az_router.py",
    *az_paths.DOCTOR_MODULES, "az_kmod.py", "awg-doctor.sh", "awg-doctor-deep.py", "awg-doctor-vless.py", "awg2-verify-profile.py",
)
# The update journal wraps deploy(files, start_bot, existing). Pass migration
# state through its existing call without changing the saved rollback API.
MIGRATION = ContextVar("tools_migration", default=(False, None))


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


def bot_payload(files, existing, *, migrating=False, runtime=None):
    # Use the same frontend, worker set and unit as the AWG installer.
    sys.path.insert(0, str(ROOT / "overlay/bin"))
    try:
        import bot_upgrade
        edits = bot_upgrade.bot_files(ROOT, DEST)
        if existing:
            unit = (UNITS / BOT).read_text()
            env = az_paths.data(DEST) / "bot.env"
            inline = bot_upgrade.field(unit, "Environment=AWG_BOT_TOKEN")
            if inline:
                require(not env.exists() and "EnvironmentFile=" not in unit, "Проверьте настройки бота")
                admins = bot_upgrade.field(unit, "Environment=AWG_BOT_ADMINS")
                bot_upgrade.ids(admins)
                files[env] = (f"AWG_BOT_TOKEN={inline}\nAWG_BOT_ADMINS={admins}\n".encode(), 0o600)
            else:
                allowed = {str(env)}
                if migrating:
                    allowed.add(str(DEST / "bot.env"))
                entries = re.findall(r"(?m)^EnvironmentFile=-?(.+)$", unit)
                require(env.is_file() and len(entries) == 1 and entries[0] in allowed,
                        "Проверьте EnvironmentFile бота")
        edits += bot_upgrade.isolated_files(DEST, UNITS, edits, runtime or prepare_bot())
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
    resume, undo = MIGRATION.get()
    restart = existing and (before[BOT][1] == "active" or resume)
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    backup = Path(tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S-"), dir=BACKUPS))
    print("Резервная копия", backup)
    db = az_paths.data(DEST) / "stats.db"
    snapshot(db, backup / "stats.db")
    changed, touched = [], []
    created_links = []
    reload_units = False

    def rollback():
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

    if undo is not None:
        # A failed restart of the remaining workers must undo the tool
        # files as well as their data, while the writers are still stopped.
        undo.callback(rollback)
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
            reload_units |= UNITS in path.parents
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
        if start_bot or (restart and (resume or any(
                (p.parent == DEST / "bot" or UNITS in p.parents or p.name.startswith("az_bot_"))
                for p, _ in changed))):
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
        if undo is None:
            rollback()
        raise


def existing_layout(base):
    """Include standalone web/VLESS readers even on a host without a bot."""
    from az_state_readers import edits
    return (any((base / name).exists() for name in ("az_clients.py", "client-awg.sh", az_paths.TRANSFER))
            or any(az_paths.managed(p.name) for p in base.glob("*"))
            or bool(edits(base.parent.parent)))


@contextmanager
def dropin_rollback():
    # timer_edits prepares missing directories before deploy starts tracking
    # files. On failure remove only those directories, and only if empty.
    import az_access
    missing = {p.parent for p in az_access.code_dropins(UNITS) if not os.path.lexists(p.parent)}
    try:
        yield
    except BaseException:
        for folder in missing:
            if folder.is_dir() and not folder.is_symlink() and not any(folder.iterdir()):
                folder.rmdir()
        raise


def install_tools(files, start, original, runtime):
    bot_unit = UNITS / BOT
    existing = original is not None
    active = existing and ctl("is-active", BOT, check=False) == "active"
    standalone = not AWG.exists() and not any((DEST / f).exists() for f in (".layer-rev", ".layer-branch"))
    if not standalone and DEST == az_paths.PROGRAM and az_paths.data(DEST) == DEST:
        # A tools upgrade on an older AWG layer must not put just the bot
        # and its workers on the new paths while expiry still uses old ones.
        require(original == (bot_unit.read_bytes() if bot_unit.is_file() else None),
                "Настройки бота изменились. Повторите запуск")
        az_paths.deploy()
        original = bot_unit.read_bytes() if bot_unit.is_file() else None
        require((original is not None) == existing, "Состав служб изменился. Повторите запуск")
    migrating = standalone and DEST.parts[-2:] == ("opt", "antizapret-awg") and az_paths.data(DEST) == DEST
    if migrating and DEST == az_paths.PROGRAM and Path("/var/lib/az-hub/update/pending.json").is_file():
        # The installed updater may predate the layout change. Arm its frozen
        # watchdog from this same checkout before touching the first file.
        import runpy
        runpy.run_path(str(ROOT / "bot/update_recovery.py"))["prepare_layout"](az_paths)
    if migrating and not existing and not (UNITS / "awg-stats.service").exists():
        # A first installation has neither legacy data nor programs still
        # reading the old paths. Preserve old readers when adding tools later.
        if not existing_layout(DEST):
            az_paths.activate(DEST)
    upgrading = migrating and az_paths.data(DEST) == DEST
    undo = ExitStack() if upgrading else None
    transition = az_paths.upgrade(DEST, undo=undo) if upgrading else nullcontext()
    with dropin_rollback() if start or existing else nullcontext(), transition:
        base = az_paths.data(DEST)
        for name in (".hub-channel", "bot.env"):
            if base != DEST and DEST / name in files:
                files[base / name] = files.pop(DEST / name)
        env = base / "bot.env"
        stats_unit = UNITS / "awg-stats.service"
        if migrating and stats_unit.exists():
            # Keep the interpreter from this installation. Never leave an old
            # writable path or its AWG_STATS_DB setting active after migration.
            raw = (ROOT / "bot/awg-stats.service").read_bytes()
            if f"{DEST}/venv/bin/python" not in stats_unit.read_text():
                raw = az_paths.system_stats_unit(raw)
            files[stats_unit] = (raw.replace(b"/opt/antizapret-awg", os.fsencode(DEST)), 0o644)
        if stats_unit in files:
            data, mode = files[stats_unit]
            files[stats_unit] = (data.replace(b"/var/lib/az-hub/state", os.fsencode(base)), mode)
        if start or existing:
            bot_payload(files, existing, migrating=migrating, runtime=runtime)
        current = bot_unit.read_bytes() if bot_unit.is_file() else None
        require(original == current and not (env in files and env.exists()),
                "Настройки бота изменились. Повторите запуск")
        token = MIGRATION.set((upgrading and active, undo))
        try:
            deploy(files, start, existing)
        finally:
            MIGRATION.reset(token)
    if undo is not None:
        undo.pop_all()
    if start or existing:
        import az_bot_envs
        az_bot_envs.collect(DEST, bot_unit, BACKUPS)


def install(args):
    az = BIN / "az-vless"
    page_only = getattr(args, "page_tools", False)
    if not page_only:
        require(os.access(az, os.X_OK), "Сначала установите VLESS через bash install.sh --vless")
        help_text = sp.run([az, "stats", "--help"], capture_output=True, timeout=10).stdout
        require(b"--record" in help_text, "Сначала обновите старый модуль через --vless-update")
    bot_unit = UNITS / BOT
    original = bot_unit.read_bytes() if bot_unit.is_file() else None
    existing = original is not None
    env = az_paths.data(DEST) / "bot.env"
    node_only = os.environ.get("AZ_HUB_NODE_INSTALL") == "1"
    if node_only:
        require(not existing and not env.exists() and not args.bot,
                "Подключаемый сервер работает без второго бота. Проверьте прежнюю установку.")
    print("Общий Доктор и накопительная статистика. Включим ежеминутный сбор.")
    print("Для настройки скорости экземпляры OpenVPN без обработчика перезапустятся. Подключения к ним прервутся.")
    print("Копия базы и заменяемых файлов будет в", BACKUPS)
    print("Интерфейсы, ключи, клиенты, таймер истечения и ветка AWG сохраняются.")
    if existing:
        print("Сохраним настройки бота. При смене кода работающий бот перезапустится, остановленный останется выключенным.")
        current = ctl("is-active", BOT, check=False)
        print("Состояние бота", current)
    elif node_only:
        print("Подключаемый сервер · управление через общий бот после приглашения.")
    else:
        print("Можно подключить Telegram-бота отдельно. Для нового бота могут понадобиться python3-venv и зависимости.")
    files = {DEST / name: ((ROOT / "overlay/bin" / name).read_bytes(), 0o755) for name in SCRIPTS}
    # The standalone CLI starts the same restricted base-update job as the bot.
    files[DEST / "hub_update.py"] = ((ROOT / "bot/hub_update.py").read_bytes(), 0o644)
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
            saved = az_paths.data(DEST) / ".hub-channel"
            if not channel and saved.is_file():
                channel = saved.read_text().strip()
            channel = channel or bundle["archive_channel"](ROOT)
            if channel in ("main", "alpha"):
                files[saved] = ((channel + "\n").encode(), 0o600)
                files[DEST / ".hub-rev"] = (label.splitlines()[0] + b"\n", 0o600)
    for name in ("awg-stats.service", TIMER):
        unit = UNITS / name
        if not unit.exists():
            data = (ROOT / "bot" / name).read_bytes()
            if name == "awg-stats.service":
                data = az_paths.system_stats_unit(data)
            files[unit] = (data.replace(b"/opt/antizapret-awg", os.fsencode(DEST)), 0o644)
        elif name.endswith(".service"):
            require(f"{DEST}/awg_stats.py poll" in unit.read_text(), f"Проверьте {unit}")
            dbs = re.findall(r'AWG_STATS_DB=([^\s"\']+)', unit.read_text())
            require(all(Path(path) == az_paths.data(DEST) / "stats.db" for path in dbs),
                    "Нестандартная база AWG. Проверьте AWG_STATS_DB до обновления")
    if args.plan:
        print("Бот", "на управляющем сервере" if node_only else "обновить" if existing else ("подключить" if args.bot else "по выбору"))
        return
    visual = not args.yes and wizard_ui().interactive()
    if not visual and not args.yes and not confirm("Установить или обновить инструменты?", True):
        return
    start = not existing and not node_only and (args.bot or (not args.yes and confirm(
        "Запустить бота с сохранённым bot.env?" if env.exists() else "Добавить Telegram-бота?", not env.exists())))
    if visual:
        preview = ["Статистика · сбор каждую минуту", "Диагностика · Доктор", f"Резервная копия · {BACKUPS}",
                   "Бот · " + ("обновить с сохранением настроек" if existing else
                                "запустить" if start else "не устанавливать"),
                   "Действующие профили и ключи сохраняются."]
        preview.append("Для настройки скорости возможен перезапуск OpenVPN с разрывом подключений.")
        if not wizard_ui().review("Проверка инструментов", preview, "Установить инструменты"):
            return
    if start and not env.exists():
        files[env] = (credentials(), 0o600)
        if visual:
            import az_approval
            az_approval.offer(Path("/"))
    # Resolve dependencies before stopping the old bot. Hold the state lock
    # from the first move until all files and workers are committed.
    runtime = prepare_bot() if start or existing else None
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        install_tools(files, start, original, runtime)
    warning = None
    if DEST == Path("/opt/antizapret-awg"):
        # The older parent process may have cached the previous speed module.
        try:
            speed_ok = not sp.run(["/usr/bin/python3", "-IB", DEST / "az_ovpn_speed.py", "--install"]).returncode
        except OSError:
            speed_ok = False
        if not speed_ok:
            warning = "speed"
            print("Скорость OpenVPN недоступна. Проверьте az-hub --ovpn-speed status.")
        if sp.run(["/usr/bin/python3", "-IB", DEST / "az_geo.py", "setup"]).returncode:
            print("Геолокация пока недоступна. Остальные инструменты установлены.")
    if page_only:
        return warning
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
        install(args)
    except (KeyboardInterrupt, EOFError):
        sys.exit("Ввод прерван")
    except (ValueError, OSError, sqlite3.Error, sp.SubprocessError) as exc:
        sys.exit(f"Инструменты VLESS: {exc}. Повторный запуск: bash install.sh --vless-tools")
