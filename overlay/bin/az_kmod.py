# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the disk module after DKMS. Never reload the running driver."""
from collections.abc import Callable, Iterator, Sequence
import fcntl
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile

LOCK = Path("/run/az-hub-awg-kernel.lock")
VIEW = Path("/run/az-hub-bot-ipc/kmod")
STATE = Path("/etc/amnezia/amneziawg/services.env")
MODULES = Path("/lib/modules")
SOURCE = Path("/var/lib/dkms/amneziawg")
POLICY = Path("/etc/dkms/amneziawg.conf")
BUILDER = Path("/usr/local/lib/awg-dkms/build.py")
BOOT = Path("/boot")
KERNEL = re.compile(r"[0-9][A-Za-z0-9.+_~-]{0,126}")
READ_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
HOOK = b"""#!/bin/sh
# AZ Hub AWG 2.0
guard=/opt/antizapret-awg/az_kmod.py
[ -f "$guard" ] || exit 0
/usr/bin/python3 -IB "$guard" --kernel "$1" ||
    echo "AZ Hub: check AmneziaWG before reboot (awg-doctor)" >&2
exit 0
"""
DPKG_HOOK = b"""# AZ Hub AWG 2.0
post-invoke=case "$DPKG_HOOK_ACTION" in configure|install) if [ -f /opt/antizapret-awg/az_kmod.py ]; then /usr/bin/python3 -IB /opt/antizapret-awg/az_kmod.py --post-invoke || echo 'AZ Hub: check AmneziaWG before reboot (awg-doctor)' >&2; fi;; esac
"""


def hooks(etc: Path = Path("/etc")) -> list[Path]:
    return [etc / "kernel" / part / "zz-az-hub-awg"
            for part in ("postinst.d", "header_postinst.d")] + [etc / "dpkg/dpkg.cfg.d/az-hub-awg"]


def hook_spec(path: Path) -> tuple[bytes, int]:
    return (DPKG_HOOK, 0o644) if path.name == "az-hub-awg" else (HOOK, 0o755)


def atomic(path: Path, data: bytes, mode: int) -> None:
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".az-") as directory:
        temp = Path(directory) / "new"
        temp.write_bytes(data)
        temp.chmod(mode)
        os.replace(temp, path)


def install(paths: Sequence[Path], replace: Callable[[Path, bytes, int], None] = atomic) -> None:
    for path in paths:
        if path.parent.resolve() != path.parent or path.is_symlink() or (
                path.exists() and (not path.is_file() or path.read_bytes() != hook_spec(path)[0])):
            raise ValueError(f"Сторонний обработчик ядра {path}. Файл сохранён.")
    for path in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        body, mode = hook_spec(path)
        if not path.exists() or path.stat().st_mode & 0o777 != mode:
            replace(path, body, mode)


def vermagic(kernel: str, view: Path | None = None) -> str:
    cmd = ["modinfo"]
    if view:
        cmd.extend(["-b", str(view)])
    result = sp.run([*cmd, "-k", kernel, "-F", "vermagic", "amneziawg"],
                    capture_output=True, text=True, timeout=6, env=READ_ENV)
    if result.returncode:
        detail = result.stderr.lower()
        if ("module amneziawg not found" in detail
                or "could not get modinfo from 'amneziawg': no such file or directory" in detail):
            return ""
        if "exec format error" in detail:
            raise ValueError("неверный формат файла модуля amneziawg")
        raise OSError("не удалось прочитать версию модуля")
    if not result.stdout.strip():
        raise ValueError("модуль без vermagic")
    return result.stdout.split()[0]


def check_load_plan(kernel: str, view: Path | None = None) -> None:
    """Inspect dependencies and install overrides. Only a real boot tests insertion."""
    cmd = ["modprobe", "--dry-run", "--show-depends", "--set-version", kernel]
    if view:
        cmd.extend(["--dirname", str(view)])
    result = sp.run([*cmd, "amneziawg"], capture_output=True, text=True, timeout=6, env=READ_ENV)
    if result.returncode:
        if "Permission denied" in result.stderr:
            raise OSError("недостаточно прав для проверки modprobe")
        raise ValueError("modprobe не подтвердил зависимости модуля")
    for line in result.stdout.splitlines():
        if re.fullmatch(r"install\s+(?:/(?:usr/)?bin/)?(?:false|true)\s*", line):
            raise ValueError("загрузка модуля отключена в modprobe.d")
    if not re.search(r"(?m)^insmod\s+\S*/amneziawg\.ko(?:\.\w+)?(?:\s|$)", result.stdout):
        raise ValueError("проверьте правила загрузки amneziawg в modprobe.d")


def ensure(kernel: str, *, repair: bool, view: Path | None = None) -> None:
    """Only repair a missing module for an inactive kernel with one known source."""
    if not KERNEL.fullmatch(kernel):
        raise ValueError("Некорректное имя ядра")
    actual = vermagic(kernel, view)
    if actual == kernel:
        return
    if actual:
        raise ValueError("версия модуля не соответствует ядру")
    modules = (view / "lib/modules" if view else MODULES) / kernel
    if not (modules / "build/Makefile").is_file():
        raise ValueError(f"нет заголовков linux-headers-{kernel}")
    if not repair or view or kernel == os.uname().release:
        raise ValueError("модуль на диске не найден")
    expected = ('# Managed by az-awg2 / awg3 UDP compatibility\n'
                f'MAKE[0]="{BUILDER} --build $kernelver"\n')
    if (POLICY.is_symlink() or not POLICY.is_file() or POLICY.read_text() != expected
            or BUILDER.is_symlink() or not os.access(BUILDER, os.X_OK)):
        raise ValueError("проверьте обработчик сборки DKMS")
    versions = [p.name for p in SOURCE.iterdir()
                if not p.is_symlink() and KERNEL.fullmatch(p.name) and (p / "source/dkms.conf").is_file()]
    if len(versions) != 1:
        raise ValueError("не удалось однозначно определить версию amneziawg в DKMS")
    for suffix in ("", f"-{kernel}", f"-{kernel}-{os.uname().machine}"):
        override = POLICY.with_name(f"amneziawg-{versions[0]}{suffix}.conf")
        if os.path.lexists(override):
            raise ValueError(f"найдена отдельная настройка DKMS {override.name}")
    # A stale DKMS registration makes a plain install silently skip a lost
    # .ko. Never overwrite another module, even with a missing depmod index.
    if modules.is_symlink() or any((modules / sub).is_symlink() for sub in ("updates", "updates/dkms")):
        raise ValueError("нестандартный путь установки модуля")
    if any(modules.rglob("amneziawg.ko*")):
        raise ValueError("проверьте индекс depmod, файл модуля уже существует")
    cmd = ["dkms", "install", "-m", "amneziawg", "-v", versions[0], "-k", kernel]
    arch = os.uname().machine
    registered = SOURCE / f"kernel-{kernel}-{arch}"
    if registered.is_symlink():
        target = SOURCE / versions[0] / kernel / arch
        if not target.is_dir() or registered.resolve() != target:
            raise ValueError("проверьте регистрацию модуля DKMS")
        cmd.append("--force")
    result = sp.run(cmd)
    if result.returncode or vermagic(kernel) != kernel:
        raise ValueError("сборка не подтверждена, проверьте dkms status и make.log")


def layer_enabled() -> bool:
    return STATE.is_file() and not re.search(r"""(?m)^LAYER2=['"]?0""", STATE.read_text())


def protect(kernel: str, *, installing: bool = False) -> None:
    if not installing and not layer_enabled():
        return
    with os.fdopen(os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        ensure(kernel, repair=True)
        check_load_plan(kernel)
        print(f"AZ Hub · amneziawg · {kernel} · vermagic OK")


def targets() -> list[str]:
    # DKMS may abort before the package updates the vmlinuz symlink or
    # runs zz-az-hub-awg. Check all newer images and explicit boot links.
    running = os.uname().release
    kernels = {running}
    for link in (BOOT.parent / "vmlinuz", BOOT / "vmlinuz"):
        if link.is_file():
            target = link.resolve().name
            kernel = target.removeprefix("vmlinuz-")
            if target != kernel and KERNEL.fullmatch(kernel):
                kernels.add(kernel)
    for image in BOOT.glob("vmlinuz-*"):
        kernel = image.name.removeprefix("vmlinuz-")
        if kernel in kernels or not KERNEL.fullmatch(kernel) or not image.is_file():
            continue
        if sp.run(["dpkg", "--compare-versions", kernel, "gt", running], env=READ_ENV).returncode == 0:
            kernels.add(kernel)
    return sorted(kernels)


def incomplete(kernel: str) -> bool:
    status = sp.run(["dpkg-query", "-W", "-f=${db:Status-Status}\\n",
                     "linux-headers-" + kernel, "linux-image-" + kernel,
                     "linux-image-unsigned-" + kernel],
                    capture_output=True, text=True, timeout=10, env=READ_ENV)
    # Missing optional packages give rc=1, with results for the installed ones.
    if status.returncode not in (0, 1):
        raise OSError("не удалось проверить состояние пакетов ядра")
    return "half-configured" in status.stdout.splitlines()


def after_dpkg() -> None:
    """Ubuntu run-parts --exit-on-error skips our kernel hooks if DKMS fails."""
    if (os.environ.get("DPKG_ROOT", "") not in ("", "/")
            or os.environ.get("DPKG_ADMINDIR", "/var/lib/dpkg") != "/var/lib/dpkg"
            or not layer_enabled()):
        return
    running = os.uname().release
    errors = []
    for kernel in targets():
        if kernel == running:
            continue
        # Never configure packages recursively or conceal dpkg's error.
        # Limit the fallback to interrupted kernel packages, even if a
        # different kernel happens to be missing its module as well.
        try:
            if not incomplete(kernel):
                continue
            print(f"AZ Hub · пакет ядра {kernel} не настроен. Проверьте dpkg --audit перед перезагрузкой.",
                  file=sys.stderr)
            protect(kernel)
        except (OSError, ValueError, sp.SubprocessError) as exc:
            errors.append(f"{kernel} · {exc}")
    if errors:
        raise ValueError("\n".join(errors))


def observations(isolated: bool) -> Iterator[tuple[str, str | None]]:
    """Empty reason means healthy. Unknown results must not clear existing alerts."""
    view = VIEW if isolated else None
    if view and not (view / "lib/modules").is_dir():
        raise OSError("Индекс модулей недоступен в службе диагностики")
    for kernel in targets():
        try:
            ensure(kernel, repair=False, view=view)
            check_load_plan(kernel, view)
            if incomplete(kernel):
                raise ValueError("настройка пакета ядра не завершена, проверьте dpkg --audit")
        except ValueError as exc:
            yield kernel, str(exc)
        except (OSError, sp.SubprocessError):
            yield kernel, None
        else:
            yield kernel, ""


def warnings(isolated: bool) -> Iterator[str]:
    try:
        for kernel, reason in observations(isolated):
            if reason != "":
                yield f"{kernel} · {reason or 'проверка модуля недоступна'}"
    except OSError as exc:
        yield str(exc)


if __name__ == "__main__":
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    try:
        if sys.argv[1:] == ["--install"]:
            install(hooks())
        elif sys.argv[1:] == ["--post-invoke"]:
            after_dpkg()
        elif sys.argv[1:] == ["--check"]:
            for warning in warnings(os.getenv("AZ_DOCTOR_ISOLATED") == "1"):
                print(warning)
        elif len(sys.argv) == 3 and sys.argv[1] == "--prepare":
            protect(sys.argv[2], installing=True)
        elif len(sys.argv) == 3 and sys.argv[1] == "--kernel":
            protect(sys.argv[2])
        else:
            sys.exit(2)
    except (OSError, ValueError, sp.SubprocessError) as error:
        sys.exit(f"AZ Hub · AWG 2.0 · {error}")
