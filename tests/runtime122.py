"""Offline integration test. AZ_BOT_WHEELS must contain the pinned wheels."""
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile

from check_suites import checked_run

ROOT = Path(__file__).resolve().parents[1]


def measure_dialogs(python: Path, work: Path) -> None:
    # Keep coverage out of the signed-off bot environment. The extra pass uses
    # the system test runner with the same aiogram as the isolated checks above.
    site = sp.check_output([python, "-IB", "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
                           text=True).strip()
    env = dict(os.environ, COVERAGE_FILE=str(work / ".coverage-dialogs"))
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (site, env.get("PYTHONPATH"))))
    command = [sys.executable, "-B", "-m", "coverage"]
    for module, suite in (("bot/dialog_storage.py", "tests/test_dialog_storage.py"),
                          ("bot/client_support.py", "tests/support_dispatch.py"),
                          ("bot/quick_keyboard.py", "tests/keyboard_dispatch.py")):
        checked_run([*command, "run", "--branch", "--include=" + module, suite], cwd=ROOT, env=env)
        sp.run([*command, "report", "--precision=1", "--fail-under=75", module], cwd=ROOT, env=env, check=True)


def main():
    if not os.environ.get("AZ_BOT_WHEELS"):
        sys.exit("Укажите AZ_BOT_WHEELS с проверенными пакетами")
    with tempfile.TemporaryDirectory() as work:
        base = Path(work)
        dest = base / "installed"
        helper = base / "overlay/bin/az_bot_runtime.py"
        for folder in ("overlay/bin", "vless", "bot"):
            (base / folder).mkdir(parents=True)
            for module in (ROOT / folder).glob("*.py"):
                shutil.copyfile(module, base / folder / module.name)
        shutil.copyfile(ROOT / "bot/requirements.txt", base / "bot/requirements.txt")
        lock = base / "bot/requirements.txt"
        cmd = [sys.executable, "-IB", helper, dest]
        env = dict(os.environ, PIP_NO_INDEX="1", PIP_NO_CACHE_DIR="1")
        old = Path(sp.check_output(cmd, env=env, text=True).strip())
        assert old.is_file()
        assert sp.check_output(cmd, env=env, text=True).strip() == str(old)
        for script in ("test_telegram_transport.py", "test_dialog_storage.py", "reader_dispatch.py", "portal_dispatch.py", "support_dispatch.py",
                       "keyboard_dispatch.py"):
            checked_run([old, "-IB", ROOT / "tests" / script])
        if sys.argv[1:] == ["--coverage"]:
            measure_dialogs(old, base)
        original = lock.read_text()
        lock.write_text(re.sub(r"(?<=sha256:)[0-9a-f]{64}", "0"*64, original, count=1))
        failure = sp.run(cmd, env=env, capture_output=True, text=True)
        assert failure.returncode and "hashes" in failure.stderr.lower(), failure.stderr
        assert [p for p in (dest / "bot-envs").iterdir() if p.is_dir()] == [old.parents[1]]
        lock.write_text(original + "\n# next revision\n")
        new = Path(sp.check_output(cmd, env=env, text=True).strip())
        assert old != new
        for python in (new, old):
            sp.run([python, "-IB", "-c", "import aiogram,segno"], check=True)
        lock.write_text(original)
        assert sp.check_output(cmd, env=env, text=True).strip() == str(old)
        print("Pinned bot runtime, offline install, failed hash, upgrade and rollback OK")


if __name__ == "__main__":
    main()
