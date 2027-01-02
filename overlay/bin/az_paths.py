"""Location and reversible transfer of AZ Hub's private state (installer only)."""
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

PROGRAM = Path("/opt/antizapret-awg")
REL = Path("var/lib/az-hub/state")
BACKUP_KEY = REL.parent / "backup.key"
MARKER = ".state-v1"
TRANSFER = ".state-transfer-v1"
# Keep these lists self-contained for standalone copies and layout recovery.
# An older updater reads the target lists via az_install_manifest.checkout_paths.
# The standalone page needs only the registry. Install dependencies before entry points.
REGISTRY_MODULES = (
    "az_entrypoints.py",
    "az_metrics.py", "az_access_units.py", "az_access_network.py", "az_share_files.py", "az_share_policy.py",
    "az_connections.py", "az_guide.py", "az_registry_store.py", "az_registry_inventory.py", "az_registry_cards.py",
    "az_registry_devices.py", "az_registry_delete.py", "az_registry_traffic.py", "az_registry_page.py",
    "az_templates.py", "az_template_issue.py", "az_template_menu.py",
)
STATS_MODULES = (
    "awg_stats_wg.py", "awg_stats_ovpn.py", "az_openvpn_status.py", "awg_stats_vless.py", "awg_stats_views.py",
)
DIAGNOSIS_MODULES = ("az_boot.py", "az_diagnosis_reboot.py",
                     "az_diagnosis_net.py", "az_diagnosis_compare.py", "az_diagnosis_operations.py",
                     "az_diagnosis_route.py", "az_diagnosis.py", "az_diagnosis_ip.py",
                     "az_diagnosis_repair.py", "az_console_doctor.py")
DOCTOR_MODULES = (
    *DIAGNOSIS_MODULES,
    "awg-doctor-endpoints.sh", "awg-doctor-profiles.sh", "awg-doctor-kernel.sh",
)
BASE_UPDATE_MODULES = ("az_list_guard.py", "az_dns_guard.py", "az_base_update.py", "az_warp.py")
NODE_CORE_READERS = ("az_bot_reader.py", "az_bot_presence.py")
NODE_READERS = (*NODE_CORE_READERS, "az_bot_clients.py",
                "az_bot_files.py", "az_bot_hwid.py", "az_bot_requests.py")
MOVE_MODULES = (
    "az_move_protocol.py", "az_move_transport.py", "az_move_traffic.py",
    "az_move_native_traffic.py", "az_move_telegram.py", "az_move_wg.py",
    "az_move_ovpn.py", "az_move_vless.py", "az_move.py",
    "az_move_session.py", "az_move_console.py",
    "az_nodes.py", "az_reserve.py", "az_nodes_menu.py", "az_nodes_console.py",
    "az_nodes_monitor.py", "az_nodes_portal.py", "az_nodes_gateway.py",
    "az_nodes_join.py", "az_nodes_admin.py", "az_nodes_workflow.py",
    "az_nodes_groups.py", "az_nodes_group_menu.py",
    "az_nodes_keys.py", "az_relay_stream.py", "az_relay.py", "az_relay_menu.py",
    "az_ingress.py", "az_scan_watch.py",
    "az_recovery.py", "az_recovery_address.py", "az_recovery_control.py", "az_recovery_console.py",
    "az_recovery_network.py", "az_recovery_doctor.py",
)
CALL_MODULES = ("az_release.py", "az_calls_assets.py", "az_calls_delivery.py", "az_calls_kernels.py", "az_calls_linux.py", "az_calls.py")
MT_DELIVERY_MODULES = (
    "az_mtproxyl.py", "az_mt_telemt.py", "az_mt_store.py", "az_mt_delivery.py",
    "az_mt_docker.py",
)
MTPROXYL_MODULES = (*MT_DELIVERY_MODULES, "az_mt_users.py", "az_mt_policy.py", "az_mt_selfmask.py",
                    "az_mt_status.py")
FILES = {
    "connection-templates.json",
    "clients", "client-registry.json", "client-registry.lock", "client-registry.actions.lock",
    "client-registry.access.lock", "access-status.json", "install-state.env", "bot.env", "expiry.tsv",
    ".bot-superadmins.json", ".release-alerts.json", ".backup-signing-key", ".hub-channel", ".kmod-blockers",
    ".isolated-update-results.json", ".console-update.json", "az-update-status.json",
    "az-update-status.json.safe", "stats.db", "stats.db-shm", "stats.db-wal", "stats.db-journal",
}


def managed(name: str) -> bool:
    return name in FILES or bool(re.fullmatch(r"\.release-alerts-[0-9]+\.json", name))


def _known(name: str) -> bool:
    return managed(name) or bool(re.fullmatch(r"\.before-restore-[\w-]+", name))


def code(base: Path) -> Path:
    base = Path(base)
    if base.parts[-len(REL.parts):] == REL.parts:
        return base.parents[len(REL.parts)-1] / PROGRAM.relative_to("/")
    return base


def _target(base: Path) -> Path:
    if base.parts[-2:] != PROGRAM.parts[-2:]:
        raise ValueError("Неизвестный каталог AZ Hub")
    return base.parent.parent / REL


def data(base: Path) -> Path:
    base = Path(base)
    if base.parts[-2:] != PROGRAM.parts[-2:]:
        return base
    flag = base / MARKER
    if flag.is_symlink():
        raise ValueError("Проверьте маркер каталога данных")
    if not flag.exists():
        return base
    dest = _target(base)
    if not flag.is_file() or dest.is_symlink() or dest.parent.is_symlink() or not dest.is_dir():
        raise ValueError("Недоступен каталог данных AZ Hub")
    return dest


BOT_RECEIPT = "az-update-status.json.safe"


def late_receipt(base: Path, state: Path) -> bool:
    """A running 1.5.1 installer can finish at its original path after the move."""
    if base == state:
        return False
    try:
        old, new = ((folder / BOT_RECEIPT).lstat() for folder in (base, state))
        return old.st_mtime_ns >= new.st_mtime_ns and all(
            stat.S_ISREG(s.st_mode) and not s.st_mode & 0o077 and s.st_uid == os.geteuid()
            and s.st_nlink == 1 and 0 < s.st_size <= 8192 for s in (old, new))
    except OSError:
        return False


def _sync(directory: Path) -> None:
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish(path: Path, raw: bytes) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)
    _sync(path.parent)


def _inspect(path: Path) -> None:
    info = path.lstat()
    if stat.S_ISDIR(info.st_mode):
        for child in path.iterdir():
            _inspect(child)
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"Недопустимый файл при переносе {path.name}")


def _move(src: Path, dst: Path) -> None:
    # The source and target are private directories and the writers are stopped.
    if src.parent.stat().st_dev == dst.parent.stat().st_dev:
        os.rename(src, dst)
    else:
        # Keep the original until the complete copy has reached the second FS.
        import filecmp
        def copy(a: str | Path, b: str | Path) -> str | Path:
            info = os.stat(a)
            shutil.copy2(a, b)
            os.chown(b, info.st_uid, info.st_gid)
            if not filecmp.cmp(a, b, shallow=False):
                raise ValueError("Копия данных отличается от оригинала")
            with open(b, "rb") as f:
                os.fsync(f.fileno())
            return b

        with tempfile.TemporaryDirectory(dir=dst.parent) as tmp:
            out = Path(tmp) / "copy"
            if src.is_dir():
                shutil.copytree(src, out, copy_function=copy)
                for parent, _, _ in os.walk(out, topdown=False):
                    info = (src / Path(parent).relative_to(out)).stat()
                    os.chown(parent, info.st_uid, info.st_gid)
                    _sync(Path(parent))
            else:
                copy(src, out)
            os.rename(out, dst)
            _sync(dst.parent)
            if src.is_dir():
                shutil.rmtree(src)
            else:
                src.unlink()
    _sync(dst.parent)
    _sync(src.parent)


def _private(path: Path, *, parent: bool = False) -> None:
    if not path.exists():
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    # Older installs may already have a root-owned 0755 parent for geo/.
    # Never chmod a shared parent. The state directory itself must be private.
    forbidden = 0o022 if parent else 0o077
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & forbidden:
        raise ValueError(f"Проверьте владельца и права {path}")


def prepare_backup_key(root: Path, *, create: bool = True) -> None:
    """Provision the local Hub signer outside the archive worker's writable state."""
    key = root / BACKUP_KEY
    if not create and not os.path.lexists(key):
        raise ValueError("Нет местного ключа подписи AZ-Hub. Обновите бота через консоль.")
    _private(key.parent, parent=True)
    if create and not os.path.lexists(key):
        # A concurrent installer or CLI backup may win. Never replace its key,
        # even on retry after an interrupted installation.
        with tempfile.NamedTemporaryFile(dir=key.parent) as tmp:
            tmp.write(os.urandom(32))
            tmp.flush()
            os.fsync(tmp.fileno())
            try:
                os.link(tmp.name, key)
            except FileExistsError:
                pass
        _sync(key.parent)
    info = key.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_size != 32):
        raise ValueError(f"Проверьте ключ подписи AZ-Hub {key}. Файл оставлен без изменений.")


def _transfer(base: Path, forward: bool) -> Path:
    dest = _target(base)
    if base.is_symlink() or dest.parent.is_symlink() or dest.is_symlink():
        raise ValueError("Отказ от переноса по символической ссылке")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    if base.stat().st_uid != os.geteuid() or base.stat().st_mode & 0o022:
        raise ValueError("Проверьте права на каталог программ")
    _private(dest.parent, parent=True)
    _private(dest)
    lock_path = dest.parent / ".state.lock"
    if os.path.lexists(lock_path):
        info = lock_path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
            raise ValueError("Проверьте блокировку переноса данных")
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        pending = base / TRANSFER
        if pending.is_symlink() or (base / MARKER).is_symlink():
            raise ValueError("Некорректный журнал переноса")
        if pending.exists():
            journal = json.loads(pending.read_bytes())
            names = journal["names"]
            if not all(_known(n) for n in names):
                raise ValueError("Неверное имя в журнале переноса")
        else:
            if (data(base) == dest) == forward:
                return dest if forward else base
            source, target = (base, dest) if forward else (dest, base)
            names = sorted(p.name for p in source.iterdir() if _known(p.name))
            for p in target.iterdir():
                if p.name not in names and (p.name == "clients" or p.name.endswith(".lock")) and _known(p.name):
                    _inspect(p)
                    if p.stat().st_uid == os.geteuid() and (
                            (p.is_file() and p.stat().st_size == 0 and p.name.endswith(".lock")) or
                            (p.is_dir() and p.name == "clients" and all(c.is_dir() for c in p.rglob("*")))):
                        continue
                if _known(p.name) and not (p.name.startswith(".before-restore-") and p.name not in names):
                    raise ValueError(f"Уже есть данные в {target} — {p.name}")
            for name in names:
                _inspect(source / name)
            _publish(pending, json.dumps(dict(names=names)).encode())
        source, target = (base, dest) if forward else (dest, base)
        for name in names:
            src, dst = source / name, target / name
            if os.path.lexists(src) == os.path.lexists(dst):
                raise ValueError(f"Сверьте обе копии файла {name}")
            if os.path.lexists(src):
                _inspect(src)
                _move(src, dst)
            else:
                _inspect(dst)
        if forward:
            _publish(base / MARKER, b"1\n")
        else:
            (base / MARKER).unlink(missing_ok=True)
        pending.unlink()
        _sync(base)
        return target


def activate(base: Path) -> Path:
    """Called for a fresh installation or with the state writers quiesced."""
    return _transfer(base, True)


def revert(base: Path) -> Path:
    return _transfer(base, False)


def _ctl(*args: str, check: bool = True) -> str:
    return subprocess.run(["systemctl", *args], check=check, text=True, timeout=90,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.strip()


def _writers() -> set[str]:
    import az_bot_runtime
    units = {name for name in az_bot_runtime.UNITS if name.endswith(".socket")}
    units.update(("awg-bot.service", "awg-stats.timer", "awg-expire.timer", "az-hub-access.timer",
                  "az-vless-sync.timer"))
    return units


def _active(names: set[str]) -> set[str]:
    return {name for name in names if _ctl("is-active", name, check=False) == "active"}


def _quiesce(writers: set[str] | None = None) -> None:
    active = _active(_writers() if writers is None else writers)
    if active:
        _ctl("stop", *sorted(active))
    # Do not terminate an in-flight privileged request or a database writer.
    deadline = time.monotonic() + 40
    while _ctl("list-units", "--state=activating,active,deactivating", "--no-legend", "--plain",
               "az-hub-*@*.service", "awg-stats.service", "awg-expire.service",
               "az-hub-access.service", "az-vless-sync.service"):
        if time.monotonic() >= deadline:
            raise ValueError("Дождитесь завершения активных операций AZ Hub")
        time.sleep(.2)


def _start(names: set[str]) -> None:
    _ctl("daemon-reload")
    if names:
        _ctl("start", *sorted(names))


@contextmanager
def upgrade(base: Path, *, undo: ExitStack | None = None) -> Iterator[Path]:
    """Stop only control-plane writers for the first switch. Never touch VPN listeners."""
    if data(base) != base and not (base / TRANSFER).exists():
        yield data(base)
        return
    from az_state_readers import edits
    live = base == PROGRAM
    before = _active(_writers()) if live else set()
    changed = []
    try:
        if live:
            _quiesce()
        for path, body in edits(base.parent.parent):
            old = path.read_bytes()
            mode = stat.S_IMODE(path.stat().st_mode)
            _publish(path, body)
            changed.append((path, old, mode))
            path.chmod(mode)
        yield activate(base)
        if live:
            _start(before)
    except BaseException:
        if live and (base / MARKER).exists():
            _quiesce()
        if undo is not None:
            undo.close()
        if (base / TRANSFER).exists() or (base / MARKER).exists():
            revert(base)
        for path, old, mode in reversed(changed):
            _publish(path, old)
            path.chmod(mode)
        if live:
            _start(before)
        raise


def _state_consumers(directory: Path, base: Path) -> list[Path]:
    """Include new dependencies of existing helpers on pre-state-layout hosts."""
    required = ["az_paths.py", "az_state_readers.py", "az_release.py", "az_identity.py", "az_job_limits.py", "az_incy.py"]
    # A CLI-only host never runs the second deployment pass for bot workers.
    # Publish both embedded guards before the updater and the console entry point.
    if any((base / name).is_file() for name in ("az_base_update.py", "az_console_protocols.py", "az_bot_settings.py")):
        required.extend(BASE_UPDATE_MODULES)
    if any((base / name).is_file() for name in ("bot_upgrade.py", "parallel31.py")):
        required.append("az_install_manifest.py")
    if (base / "az_schedule.py").is_file():
        required.append("az_awg_import.py")
    proxy = any((base / name).is_file() for name in (
        "az_console_components.py", "az_console_card.py", "az_bot_reader.py",
        "az_bot_components.py", "az_schedule.py", "az_mtproxyl.py",
    ))
    if any((base / name).is_file() for name in ("az_backup.py", "az_audit.py", "az_access.py", "az_diagnosis.py")):
        required.append("az_metrics.py")
    if proxy or (base / "az_clients.py").is_file():
        required.extend(REGISTRY_MODULES)
    if (base / "az_console_card.py").is_file():
        required.extend(("az_console_common.py", "az_console_connections.py"))
    if proxy:
        # A partial pre-layout console has no client menu. It needs the strict
        # JSON reader, but must not gain Telegram handlers during this migration.
        has_cards = any((base / name).is_file() for name in (
            "az_console_card.py", "az_bot_components.py", "az_nodes_console.py", "az_move.py", *NODE_READERS,
        ))
        readers = NODE_READERS if has_cards else NODE_CORE_READERS
        required.extend(("az_approval.py", "az_audit.py", *MTPROXYL_MODULES, *CALL_MODULES, *MOVE_MODULES, *readers))
    elif (base / "az_share.py").is_file():
        required.extend(("az_entrypoints.py", *MT_DELIVERY_MODULES))
    if (base / "awg_stats.py").is_file():
        required.extend(STATS_MODULES)
    if (base / "awg-doctor.sh").is_file():
        required.extend(("az_kmod.py", *DOCTOR_MODULES))
    elif proxy or (base / "az_console.py").is_file():
        required.extend(("az_kmod.py", *DIAGNOSIS_MODULES))
    sources = [directory / name for name in dict.fromkeys(required)] + [
        path for path in sorted(directory.iterdir())
        if path.suffix in (".py", ".sh") and path.name not in required and (base / path.name).is_file()
    ]
    for src in sources:
        if src.is_symlink() or not src.is_file() or not src.stat().st_size:
            raise ValueError(f"Неполный комплект обновления AZ Hub — {src.name}")
    return sources


def system_stats_unit(template: bytes) -> bytes:
    """Render the standalone collector from the shipped AWG unit."""
    return template.replace(b"ExecStart=/opt/antizapret-awg/venv/bin/python ",
                            b"ExecStart=/usr/bin/python3 ", 1)


def deploy(branch: str = "") -> None:
    """Switch helpers, systemd policies and state together on the first update."""
    import az_access
    import az_bot_runtime
    import bot_upgrade
    from parallel31 import replace

    base = PROGRAM
    if data(base) != base and not (base / TRANSFER).exists():
        return
    repo = Path(__file__).resolve().parents[2]
    units = Path("/etc/systemd/system")
    bot = units / "awg-bot.service"
    branch = branch or os.environ.get("AWG_REPO_BRANCH", "")
    for source in (base / ".layer-branch", data(base) / ".hub-channel"):
        if not branch and source.is_file() and not source.is_symlink():
            branch = source.read_text().strip()
    if branch not in ("alpha", "main"):
        branch = "main"
    # Check the checkout before stopping writers or changing the state layout.
    consumers = _state_consumers(repo / "overlay/bin", base)
    running = _active({bot.name})
    with ExitStack() as stack:
        with upgrade(base, undo=stack):
            # Also handle --install-bot on an older layer. Switch all previously
            # installed state consumers, without installing optional components.
            for src in consumers:
                dst = base / src.name
                content = src.read_bytes()
                if not dst.is_file() or dst.read_bytes() != content:
                    replace(stack, dst, content, 0o755)
            for name in ("awg-stats.service", "awg-expire.service"):
                if (units / name).exists():
                    unit = (repo / "bot" / name).read_bytes()
                    if name == "awg-stats.service" and not (base / "venv/bin/python").is_file():
                        unit = system_stats_unit(unit)
                    replace(stack, units / name, unit, 0o644)
            if (base / "hub_update.py").is_file():
                replace(stack, base / "hub_update.py", (repo / "bot/hub_update.py").read_bytes(), 0o644)
            edits = bot_upgrade.prepare(base, units, False, branch)
            if not edits and (units / "az-hub-access.service").exists():
                edits = az_access.timer_edits(units)
            for path, content, mode in edits:
                replace(stack, path, content, mode)
            if running:
                _start(running)
                az_bot_runtime.verify_frontend(base, edits)
        stack.pop_all()


if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    if sys.argv[1:] != ["--deploy"]:
        sys.exit(2)
    deploy()
