"""Prepare an immutable bot runtime before touching the active service."""
import fcntl
import grp
import hashlib
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "bot/requirements.txt"


def directory(dest):
    digest = hashlib.sha256(LOCK.read_bytes()).hexdigest()
    return dest / "bot-envs" / f"{sys.implementation.cache_tag}-{digest}-isolated"


def smoke(python):
    if not python.is_file():
        return False
    env = dict(os.environ, AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="1")
    return sp.run([python, "-IB", "-c", "import runpy,segno,sys; runpy.run_path(sys.argv[1])",
                   ROOT / "bot/awg_bot.py"], env=env, capture_output=True, timeout=30).returncode == 0


_staged = {}
_plans = {}


def stage(parent: Path, python: Path) -> Path:
    # Bridge the gap between prepare() releasing .install.lock and the
    # service actually adopting its mounts. Process exit also drops the lock.
    if parent not in _staged:
        with_lock = (parent / ".stage.lock").open("a")
        fcntl.flock(with_lock, fcntl.LOCK_SH)
        _staged[parent] = with_lock
    return python


def prepare(dest):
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
        if target.exists():
            if not smoke(python):
                raise ValueError("Повреждено окружение бота. Проверьте " + str(target))
            return stage(parent, python)
        # The final path is persisted in the unit only after all checks pass.
        # Build at that path so pip entry point shebangs remain valid.
        target.mkdir(mode=0o755)
        target.chmod(0o755)
        try:
            sp.run([sys.executable, "-Im", "venv", target], check=True, stdout=sys.stderr, umask=0o022)
            flags = ["--disable-pip-version-check", "--no-input", "--require-hashes",
                     "--only-binary=:all:", "--timeout", "20", "--retries", "2"]
            wheels = os.environ.get("AZ_BOT_WHEELS")
            if wheels:
                if not Path(wheels).is_absolute() or not Path(wheels).is_dir():
                    raise ValueError("AZ_BOT_WHEELS должен указывать на локальный каталог")
                flags.extend(["--no-index", "--find-links", wheels])
            sp.run([python, "-Im", "pip", "install", "-q", *flags, "-r", LOCK],
                   check=True, stdout=sys.stderr, timeout=300, umask=0o022)
            sp.run([python, "-Im", "pip", "check"], check=True, stdout=sys.stderr, timeout=30)
            if not smoke(python):
                raise ValueError("Проверка модулей бота не пройдена")
            return stage(parent, python)
        except BaseException:
            shutil.rmtree(target)
            raise


USER = "az-hub-bot"
WORKERS = "reader limits profiles delivery archive components settings doctor updates admin geo".split()
UNITS = ("az-hub-quic-repair.service", *(f"az-hub-{w}{suffix}" for w in WORKERS
                                         for suffix in (".socket", "@.service")))
SCRIPTS = ("az_audit.py", "az_approval.py", "restore_guide.py", "az_bot_presence.py", *(f"az_bot_{w}.py" for w in WORKERS))


def account():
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


def frontend_files(dest, edits):
    return {path.relative_to(dest): data for path, data, _ in edits
            if path.parent == dest / "bot" or path in (dest / "az_reports.py", dest / "az_schedule.py")}


def verify_frontend(dest: Path, edits, proc: Path = Path("/proc")) -> None:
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
    parent = dest / "bot-envs"
    plan = _plans.pop(parent, None)
    if plan:
        import az_bot_envs
        try:
            az_bot_envs.verified(parent, *plan, pid)
        except OSError:
            print("Не удалось записать результат проверки bot-envs", file=sys.stderr)
        finally:
            guard = _staged.pop(parent, None)
            if guard:
                guard.close()


def frontend(dest, edits):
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
            tree.rename(target)
    if (target.is_symlink() or any(p.is_symlink() or p.stat().st_mode & 0o022 for p in target.rglob("*"))
            or any((target / p).read_bytes() != data for p, data in files.items())):
        raise ValueError(f"Повреждены модули бота в {target}")
    return target.name


def matches(template, service):
    pattern = re.escape(template).replace("@RUNTIME@", r"cpython-\d+-[0-9a-f]{64}-isolated")
    return bool(re.fullmatch(pattern.replace("@SOURCE@", r"frontend-[0-9a-f]{64}"), service))


def deployment(dest, units, edits, python):
    result = []
    for name in SCRIPTS:
        result.append((dest / name, (ROOT / "overlay/bin" / name).read_bytes(), 0o644))
    for name in UNITS:
        path = units / name
        data = (ROOT / "overlay/systemd" / name).read_bytes()
        if path.is_symlink() or (path.exists() and not path.read_bytes().startswith(b"# Managed by AZ Hub Telegram\n")):
            raise ValueError(f"Проверьте стороннюю службу {path}")
        result.append((path, data, 0o644))
    # The limits worker cannot create units in /etc. Install definitions
    # here, retaining lazy activation on the first confirmed restriction.
    import az_access
    for ext, body in az_access.timer_units().items():
        path = units / f"{az_access.UNIT}.{ext}"
        if path.is_symlink() or (path.exists() and path.read_text() != body):
            raise ValueError(f"Конфликт службы {path.name}")
        if not path.exists():
            result.append((path, body.encode(), 0o644))
    account()
    source = frontend(dest, edits)
    template = (ROOT / "bot/awg-bot.service").read_text()
    unit = template.replace("@RUNTIME@", python.parents[1].name).replace("@SOURCE@", source)
    import az_bot_envs
    path = units / "awg-bot.service"
    parent = dest / "bot-envs"
    previous = az_bot_envs.references(parent, path.read_text()) if path.exists() else set()
    service = unit.replace("/opt/antizapret-awg", str(dest)).encode()
    _plans[parent] = (service, previous)
    result.append((path, service, 0o644))
    return result


if __name__ == "__main__":
    try:
        print(prepare(Path(sys.argv[1])))
    except (ValueError, OSError, sp.SubprocessError) as exc:
        sys.exit(f"Не удалось подготовить окружение бота. Прежнее сохранено. {exc}")
