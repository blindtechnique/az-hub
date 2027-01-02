"""One-time compatibility with the VPN_DNS=2 detector shipped in AZ Hub 1.8.0."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess as sp
import sys

SRC = Path(__file__).resolve().parent
CURRENT = Path("/opt/antizapret-vless/current")
PENDING = Path("/etc/antizapret-vless/pending.json")
OWNER = 0
JOURNAL = Path("/var/lib/az-hub/update/pending.json")
OLD_INSTALLER = "2b7e26153a892151d7d38cb8a30cf0850c4d70cef53dbba417ab7e7388d9ba8e"
OLD_DETECTOR = "a300c021c9f89d7dbb1969801e6e1cca11b644b7d4aa7724570ef1867989c7ef"
FIXED_DETECTOR = "7f6e91eba3045a5a35d68f3b23a1d54186b836610a8d787d9e70d9cf386d082b"
REASON = "Нельзя определить сеть VPN без DNS DNAT и однозначной второй половины сети"


def preflight(check, command, old):
    try:
        check()
    except sp.CalledProcessError as exc:
        reason = exc.stderr or ""
        if isinstance(reason, bytes):
            reason = reason.decode(errors="replace")
        if exc.returncode != 1 or reason.strip() != REASON:
            raise
        # Run separately so imports from the checkout never replace installed
        # doctor modules in the updater. Keep the official post-check unchanged.
        command("/usr/bin/python3", "-IB", SRC / "update_preflight.py", old,
                stdout=sp.DEVNULL, timeout=125)
        check()


def attach_180():
    """The old bot script and CLI zip import page_setup after verifying the checkout.

    Register only their first doctor call. The actual repair requires the
    encrypted backup, journal, administrator and Xray checks to have passed.
    """
    for name in ("update_install", "__main__"):
        worker = sys.modules.get(name)
        if getattr(worker, "lock_fd", None) is None:
            continue
        path = getattr(worker, "__file__", "")
        if not path or Path(path).name != "update_install.py":
            continue
        if hashlib.sha256(worker.__loader__.get_data(path)).hexdigest() != OLD_INSTALLER:
            continue
        original = worker.check_vless

        def first_check(worker=worker, original=original):
            worker.check_vless = original
            preflight(original, worker.command, worker.hub.CURRENT.resolve(strict=True))

        worker.check_vless = first_check
        return


def validate(old):
    journal = json.loads(JOURNAL.read_bytes())
    if (journal.get("step") != "vless" or not journal.get("has_vless")
            or os.path.lexists(PENDING) or not CURRENT.is_symlink()
            or old.parent != CURRENT.parent or CURRENT.resolve(strict=True) != old
            or old.is_symlink() or old.stat().st_uid != OWNER or old.stat().st_mode & 0o022):
        raise ValueError("Проверьте этап обновления VLESS")
    target = old / "upstream.py"
    info = target.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o644
            or hashlib.sha256(target.read_bytes()).hexdigest() != OLD_DETECTOR):
        raise ValueError("Изменён установленный модуль определения сетей VLESS")
    corrected = (SRC / "upstream.py").read_bytes()
    if hashlib.sha256(corrected).hexdigest() != FIXED_DETECTOR:
        raise ValueError("Проверьте версию исправления VPN_DNS=2")
    return target, corrected


def reconcile_closed(runtime):
    """Retry the regular policy sync only if the legacy timer closed access."""
    if runtime.live(runtime.CORE):
        return
    unit = "az-vless-sync.service"
    if (not runtime.live(runtime.TIMER)
            or runtime.system("show", "-p", "Result", "--value", unit).strip() != "exit-code"
            or runtime.system("show", "-p", "ExecMainStatus", "--value", unit).strip() != "1"):
        raise ValueError("Сначала проверьте состояние VLESS")
    config = runtime.read()
    report = {}
    nets = runtime.net.discover(config, report=report)
    if not runtime.net.healthy(config):
        raise ValueError("Проверьте сеть VLESS")
    runtime.upstream.check_routes(runtime.net.run, config, runtime.net.DEV, report["warp"], False)
    for path, data in runtime.build(config, nets, runtime.XR).items():
        if path.is_symlink() or path.read_bytes() != data:
            raise ValueError("Устарел " + path.name)
    # Never start Xray directly with yesterday's access list. Sync reconciles
    # expiry, revocations and quotas and closes the listeners on failure.
    runtime.sync()


def repair(old):
    with open("/run/az-vless.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        target, corrected = validate(old)
        # Import the installed runtime except for the one pinned module.
        sys.path.insert(0, str(old))
        import profiles
        sys.path.insert(0, str(SRC))
        try:
            import upstream
        finally:
            sys.path.pop(0)
        import manage
        if manage.SRC != old or upstream is not manage.upstream or profiles is not manage.p:
            raise ValueError("Проверьте модули диагностики VLESS")
        reconcile_closed(manage)
        manage.main(manage.parser().parse_args(["doctor"]))
        validate(old)
        # A rollback also needs to recognise the unchanged live network.
        # Publish this prerequisite atomically before capturing the undo hashes.
        manage.write(target, corrected, 0o644)


if __name__ == "__main__":
    if os.geteuid() or len(sys.argv) != 2:
        sys.exit("Запустите штатное обновление AZ Hub")
    try:
        repair(Path(sys.argv[1]))
    except (OSError, KeyError, ValueError, sp.SubprocessError) as exc:
        sys.exit(str(exc) if isinstance(exc, ValueError) else type(exc).__name__)
