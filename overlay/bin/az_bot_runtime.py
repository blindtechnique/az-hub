"""Prepare an immutable bot runtime before touching the active service."""
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys

ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "bot/requirements.txt"


def directory(dest):
    digest = hashlib.sha256(LOCK.read_bytes()).hexdigest()
    return dest / "bot-envs" / f"{sys.implementation.cache_tag}-{digest}"


def smoke(python):
    if not python.is_file():
        return False
    env = dict(os.environ, AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="1")
    return sp.run([python, "-IB", "-c", "import runpy,segno,sys; runpy.run_path(sys.argv[1])",
                   ROOT / "bot/awg_bot.py"], env=env, capture_output=True, timeout=30).returncode == 0


def prepare(dest):
    target = directory(dest)
    parent = target.parent
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (parent / ".install.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        python = target / "bin/python"
        if target.exists():
            if not smoke(python):
                raise ValueError("Повреждено окружение бота. Проверьте " + str(target))
            return python
        # The final path is persisted in the unit only after all checks pass.
        # Build at that path so pip entry point shebangs remain valid.
        target.mkdir(mode=0o700)
        try:
            sp.run([sys.executable, "-Im", "venv", target], check=True, stdout=sys.stderr)
            flags = ["--disable-pip-version-check", "--no-input", "--require-hashes",
                     "--only-binary=:all:", "--timeout", "20", "--retries", "2"]
            wheels = os.environ.get("AZ_BOT_WHEELS")
            if wheels:
                if not Path(wheels).is_absolute() or not Path(wheels).is_dir():
                    raise ValueError("AZ_BOT_WHEELS должен указывать на локальный каталог")
                flags.extend(["--no-index", "--find-links", wheels])
            sp.run([python, "-Im", "pip", "install", "-q", *flags, "-r", LOCK],
                   check=True, stdout=sys.stderr, timeout=300)
            sp.run([python, "-Im", "pip", "check"], check=True, stdout=sys.stderr, timeout=30)
            if not smoke(python):
                raise ValueError("Проверка модулей бота не пройдена")
            return python
        except BaseException:
            shutil.rmtree(target)
            raise


if __name__ == "__main__":
    try:
        print(prepare(Path(sys.argv[1])))
    except (ValueError, OSError, sp.SubprocessError) as exc:
        sys.exit(f"Не удалось подготовить окружение бота. Прежнее сохранено. {exc}")
