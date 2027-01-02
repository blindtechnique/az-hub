"""Prepare an immutable bot runtime before touching the active service."""
from collections.abc import Iterable
import fcntl
import grp
import hashlib
import os
from pathlib import Path
import pwd
import re
import subprocess as sp
import sys
import tempfile
from typing import TextIO, TypedDict

Edit = tuple[Path, bytes, int]


class BuildOptions(TypedDict):
    check: bool
    stdout: TextIO
    umask: int
    pass_fds: tuple[int, ...]

ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "bot/requirements.txt"


def directory(dest: Path) -> Path:
    digest = hashlib.sha256(LOCK.read_bytes()).hexdigest()
    return dest / "bot-envs" / f"{sys.implementation.cache_tag}-{digest}-isolated"


def smoke(python: Path) -> bool:
    if not python.is_file():
        return False
    env = dict(os.environ, AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="1")
    return sp.run([python, "-IB", "-c", "import runpy,segno,sys; runpy.run_path(sys.argv[1])",
                   ROOT / "bot/awg_bot.py"], env=env, capture_output=True, timeout=30).returncode == 0


_staged: dict[Path, TextIO] = {}
_plans: dict[Path, tuple[bytes, set[str]]] = {}


def stage(parent: Path, python: Path) -> Path:
    # Bridge the gap between prepare() releasing .install.lock and the
    # service actually adopting its mounts. Process exit also drops the lock.
    if parent not in _staged:
        with_lock = (parent / ".stage.lock").open("a")
        fcntl.flock(with_lock, fcntl.LOCK_SH)
        _staged[parent] = with_lock
    return python


def sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_tree(path: Path) -> None:
    """Persist file contents before marking a new generation ready for reuse."""
    for item in path.iterdir():
        if item.is_symlink():
            continue  # Persist the link via its parent, never follow it outside the venv.
        if item.is_dir():
            sync_tree(item)
        elif item.is_file():
            with item.open("rb") as stream:
                os.fsync(stream.fileno())
        else:
            raise ValueError(f"Неожиданный файл в окружении бота {item}")
    sync_dir(path)


def discard_unpublished(target: Path) -> None:
    # A second interruption during cleanup must leave the canonical name
    # either marked or absent, never half-deleted.
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        target.rename(Path(tmp) / "unfinished")
        sync_dir(target.parent)


def prepare(dest: Path) -> Path:
    target = directory(dest)
    parent = target.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if parent.is_symlink() or parent.stat().st_uid != os.geteuid() or parent.stat().st_mode & 0o077:
        raise ValueError(f"Проверьте владельца и права 0700 каталога {parent}")
    if target.is_symlink():
        raise ValueError(f"Проверьте путь {target}")
    with (parent / ".install.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        python = target / "bin/python"
        marker = target / ".az-hub-building"
        # A killed pip can leave an importable but incomplete environment.
        # Rebuild only a directory explicitly marked as unpublished by us.
        if os.path.lexists(marker):
            import az_bot_envs
            if (target.is_symlink() or marker.is_symlink() or not marker.is_file()
                    or marker.stat().st_uid != os.geteuid() or marker.stat().st_size
                    or target.name in az_bot_envs.pinned(parent, az_bot_envs.UNIT, az_bot_envs.BACKUPS)):
                raise ValueError(f"Проверьте незавершённое окружение бота {target}")
            discard_unpublished(target)
        if target.exists():
            if not smoke(python):
                raise ValueError("Повреждено окружение бота. Проверьте " + str(target))
            return stage(parent, python)
        # The final path is persisted in the unit only after all checks pass.
        # Build at that path so pip entry point shebangs remain valid.
        with tempfile.TemporaryDirectory(dir=parent) as tmp:
            tree = Path(tmp) / "runtime"
            tree.mkdir()
            tree.chmod(0o755)
            (tree / marker.name).touch(mode=0o600)
            sync_dir(tree)
            tree.rename(target)
            sync_dir(parent)
        try:
            # Keep the install lock until any surviving writer has exited.
            build: BuildOptions = dict(check=True, stdout=sys.stderr, umask=0o022, pass_fds=(lock.fileno(),))
            sp.run([sys.executable, "-Im", "venv", target], **build)
            flags = ["--disable-pip-version-check", "--no-input", "--require-hashes",
                     "--only-binary=:all:", "--timeout", "20", "--retries", "2"]
            wheels = os.environ.get("AZ_BOT_WHEELS")
            if wheels:
                if not Path(wheels).is_absolute() or not Path(wheels).is_dir():
                    raise ValueError("AZ_BOT_WHEELS должен указывать на локальный каталог")
                flags.extend(["--no-index", "--find-links", wheels])
            sp.run([python, "-Im", "pip", "install", "-q", *flags, "-r", LOCK], timeout=300, **build)
            sp.run([python, "-Im", "pip", "check"], check=True, stdout=sys.stderr, timeout=30)
            if not smoke(python):
                raise ValueError("Проверка модулей бота не пройдена")
            sync_tree(target)
            marker.unlink()
            sync_dir(target)
            return stage(parent, python)
        except BaseException:
            discard_unpublished(target)
            raise


USER = "az-hub-bot"
WORKERS = "reader limits profiles delivery archive components settings doctor updates admin geo".split()
TRANSPORT = "az-hub-telegram.service"
UNITS = ("az-hub-quic-repair.service", "az-hub-nodes.service", "az-hub-telegram.socket", TRANSPORT,
         "az-hub-outbound.socket", "az-hub-outbound@.service", *(f"az-hub-{w}{suffix}" for w in WORKERS
                                         for suffix in (".socket", "@.service")))
SCRIPTS = ("az_bot_outbound.py", "az_audit.py", "az_approval.py", "restore_guide.py", "az_bot_presence.py",
           "az_bot_clients.py", "az_bot_requests.py", "az_bot_support.py", "az_bot_decisions.py",
           "az_bot_files.py", "az_bot_hwid.py", "az_console_requests.py",
           *(f"az_bot_{w}.py" for w in WORKERS))


def account() -> None:
    # A second member of this group would gain access to all worker sockets.
    try:
        user = pwd.getpwnam(USER)
    except KeyError:
        sp.run(["useradd", "--system", "--user-group", "--no-create-home", "--home-dir",
                "/nonexistent", "--shell", "/usr/sbin/nologin", USER], check=True)
        user = pwd.getpwnam(USER)
    group = grp.getgrnam(USER)
    if not (0 < user.pw_uid < 1000 and user.pw_gid == group.gr_gid != 0
            and user.pw_shell in ("/usr/sbin/nologin", "/sbin/nologin")
            and user.pw_dir == "/nonexistent" and not set(group.gr_mem) - {USER}
            and set(os.getgrouplist(USER, user.pw_gid)) == {user.pw_gid}
            and not any(u.pw_name != USER and (u.pw_gid == user.pw_gid or u.pw_uid == user.pw_uid)
                        for u in pwd.getpwall())):
        raise ValueError(f"Занят системный пользователь или группа {USER}")


def frontend_files(dest: Path, edits: Iterable[Edit]) -> dict[Path, bytes]:
    return {path.relative_to(dest): data for path, data, _ in edits
            if path.parent == dest / "bot" or path in (dest / "az_reports.py", dest / "az_schedule.py")}


def verify_frontend(dest: Path, edits: Iterable[Edit], proc: Path = Path("/proc")) -> None:
    """Compare the planned payload with the read-only mount seen by the running bot."""
    def main_pid() -> str:
        value = sp.check_output(["systemctl", "show", "awg-bot.service", "-p", "MainPID", "--value"],
                                text=True, timeout=10).strip()
        if not re.fullmatch(r"[1-9][0-9]*", value):
            raise ValueError("Нет запущенного процесса Telegram-бота")
        return value

    expected = frontend_files(dest, edits)
    if Path("bot/awg_bot.py") not in expected:
        raise ValueError("В плане обновления отсутствует код Telegram-бота")
    pid = main_pid()
    tree = proc / pid / "root/run/az-hub-frontend"
    for name, data in expected.items():
        path = tree / name
        if path.is_symlink() or not path.is_file() or path.read_bytes() != data:
            raise ValueError(f"Запущенный Telegram-бот использует другую версию файла {name}")
    if main_pid() != pid:
        raise ValueError("Во время проверки Telegram-бот перезапустился")
    if dest == Path("/opt/antizapret-awg") and os.path.lexists("/var/lib/az-hub/nodes.enabled"):
        import az_nodes_monitor
        az_nodes_monitor.verify(Path("/"))
        if os.path.lexists("/var/lib/az-hub/nodes.json"):
            az_nodes_monitor.migrate_catalog(Path("/"))
    parent = dest / "bot-envs"
    plan = _plans.pop(parent, None)
    if plan:
        import az_bot_envs
        try:
            az_bot_envs.active(parent, plan[0].decode(), tree)
            if main_pid() != pid:
                raise ValueError("Во время проверки окружения Telegram-бот перезапустился")
            try:
                az_bot_envs.verified(parent, *plan, pid)
            except OSError:
                print("Не удалось записать результат проверки bot-envs", file=sys.stderr)
        finally:
            guard = _staged.pop(parent, None)
            if guard:
                guard.close()


def frontend(dest: Path, edits: Iterable[Edit]) -> str:
    # Publish a complete read-only tree. Old units keep their original code
    # until restart, and a rollback only needs to restore the previous unit.
    files = frontend_files(dest, edits)
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(str(path).encode() + b"\0" + hashlib.sha256(files[path]).digest())
    target = dest / "bot-envs" / ("frontend-" + digest.hexdigest())
    if not target.exists():
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
            tree = Path(tmp) / "code"
            for folder in (tree, tree / "bot", tree / "venv"):
                folder.mkdir()
                folder.chmod(0o755)
            for path, data in files.items():
                (tree / path).write_bytes(data)
                (tree / path).chmod(0o644)
            sync_tree(tree)
            tree.rename(target)
            sync_dir(target.parent)
    if (target.is_symlink() or any(p.is_symlink() or p.stat().st_mode & 0o022 for p in target.rglob("*"))
            or any((target / p).read_bytes() != data for p, data in files.items())):
        raise ValueError(f"Повреждены модули бота в {target}")
    return target.name


def matches(template: str, service: str) -> bool:
    if "LoadCredential=bot.env:" in template:
        # Permit upgrade from the exact 1.8 transport, never a partial policy.
        old = template.replace('Requires=az-hub-outbound.socket\nAfter=az-hub-outbound.socket\n', "").replace(
            'BindReadOnlyPaths=/run/az-hub-outbound/check.sock:/run/az-hub-verify.sock\n', "")
        return matches_mounts(template, service) or matches_mounts(old, service)
    if "Wants=az-hub-nodes.service\n" not in service:
        template = template.replace("Wants=az-hub-nodes.service\nConditionPathExists=!/var/lib/az-hub/node-portal.json\n", "")
    if "UnsetEnvironment=AWG_BOT_TOKEN\n" in template and "UnsetEnvironment=" not in service:
        # Exact pre-transport unit only. Do not accept partially disabled protection.
        template = (template.replace("UnsetEnvironment=AWG_BOT_TOKEN\n", "")
                    .replace("Environment=AZ_HUB_TELEGRAM_TRANSPORT=unix\n", "")
                    .replace(" az-hub-telegram.socket\n", "\n")
                    .replace("RestrictAddressFamilies=AF_UNIX\n", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n"))
    # Also recognize the two exact generations before Docker and MTProxyL.
    if "InaccessiblePaths=-/run/docker.sock\n" not in service:
        template = template.replace("InaccessiblePaths=-/run/docker.sock\n", "")
        if "InaccessiblePaths=-/opt/mtproxyl\n" not in service:
            template = template.replace("InaccessiblePaths=-/opt/mtproxyl\n", "")
    # Accept only the exact older EnvironmentFile when retiring an old unit.
    if "EnvironmentFile=/opt/antizapret-awg/bot.env\n" in service:
        template = template.replace("EnvironmentFile=/var/lib/az-hub/state/bot.env\n",
                                    "EnvironmentFile=/opt/antizapret-awg/bot.env\n")
    return matches_mounts(template, service)


def matches_mounts(template: str, service: str) -> bool:
    pattern = re.escape(template).replace("@RUNTIME@", r"cpython-\d+-[0-9a-f]{64}-isolated")
    return bool(re.fullmatch(pattern.replace("@SOURCE@", r"frontend-[0-9a-f]{64}"), service))


def deployment(dest: Path, units: Path, edits: Iterable[Edit], python: Path) -> list[Edit]:
    result = []
    for name in SCRIPTS:
        result.append((dest / name, (ROOT / "overlay/bin" / name).read_bytes(), 0o644))
    for name in UNITS:
        if name == TRANSPORT:
            continue  # The same immutable mounts as the frontend, rendered below.
        path = units / name
        data = (ROOT / "overlay/systemd" / name).read_bytes()
        if path.is_symlink() or (path.exists() and not path.read_bytes().startswith(b"# Managed by AZ Hub Telegram\n")):
            raise ValueError(f"Проверьте стороннюю службу {path}")
        result.append((path, data, 0o644))
    # The limits worker cannot create units in /etc. Install definitions
    # here, retaining lazy activation on the first confirmed restriction.
    import az_access
    from az_install_manifest import checkout_paths
    az_paths = checkout_paths(ROOT)
    result.extend(az_access.timer_edits(units))
    account()
    if dest.parts[-2:] == az_paths.PROGRAM.parts[-2:]:
        # The archive service can read the key but cannot create it on first use.
        az_paths.prepare_backup_key(dest.parent.parent)
        # Reserve the mount point at deployment so a confirmed download never
        # needs write access to /opt, the hub itself or systemd definitions.
        calls = dest.parent / "az-hub-whatsapp"
        if not os.path.lexists(calls):
            calls.mkdir(mode=0o755)
            calls.chmod(0o755)
    source = frontend(dest, edits)

    def render(template: str) -> bytes:
        unit = template.replace("@RUNTIME@", python.parents[1].name).replace("@SOURCE@", source)
        unit = unit.replace("/opt/antizapret-awg", str(dest))
        return unit.replace("/var/lib/az-hub/state/bot.env", str(az_paths.data(dest) / "bot.env")).encode()

    gateway = units / TRANSPORT
    template = (ROOT / "bot" / TRANSPORT).read_text()
    transport = render(template)
    if gateway.is_symlink() or (gateway.exists() and not gateway.is_file()):
        raise ValueError(f"Проверьте путь службы {gateway}")
    if gateway.exists() and gateway.read_bytes() != transport:
        previous_unit = gateway.read_text().replace(str(az_paths.data(dest) / "bot.env"), "/var/lib/az-hub/state/bot.env")
        if not matches(template, previous_unit.replace(str(dest), "/opt/antizapret-awg")):
            raise ValueError(f"Проверьте стороннюю службу {gateway}")
    result.append((gateway, transport, 0o644))
    service = render((ROOT / "bot/awg-bot.service").read_text())
    import az_bot_envs
    path = units / "awg-bot.service"
    parent = dest / "bot-envs"
    previous = az_bot_envs.references(parent, path.read_text()) if path.exists() else set()
    _plans[parent] = (service, previous)
    result.append((path, service, 0o644))
    return result


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        print(prepare(Path(sys.argv[1])))
    except (ValueError, OSError, sp.SubprocessError) as exc:
        sys.exit(f"Не удалось подготовить окружение бота. Прежнее сохранено. {exc}")
