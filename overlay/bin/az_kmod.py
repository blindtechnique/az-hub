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
HOOK = b"""#!/bin/sh
# AZ Hub AWG 2.0
guard=/opt/antizapret-awg/az_kmod.py
[ -f "$guard" ] || exit 0
/usr/bin/python3 -IB "$guard" --kernel "$1" ||
    echo "AZ Hub: check AmneziaWG before reboot (awg-doctor)" >&2
exit 0
"""


def hooks(etc: Path = Path("/etc")) -> list[Path]:
    return [etc / "kernel" / part / "zz-az-hub-awg"
            for part in ("postinst.d", "header_postinst.d")]


def atomic(path: Path, data: bytes, mode: int) -> None:
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".az-") as directory:
        temp = Path(directory) / "new"
        temp.write_bytes(data)
        temp.chmod(mode)
        os.replace(temp, path)


def install(paths: Sequence[Path], replace: Callable[[Path, bytes, int], None] = atomic) -> None:
    for path in paths:
        if path.parent.resolve() != path.parent or path.is_symlink() or (
                path.exists() and (not path.is_file() or path.read_bytes() != HOOK)):
            raise ValueError(f"Сторонний обработчик ядра {path}. Файл сохранён.")
    for path in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists() or path.stat().st_mode & 0o777 != 0o755:
            replace(path, HOOK, 0o755)


def vermagic(kernel: str, view: Path | None = None) -> str:
    cmd = ["modinfo"]
    if view:
        cmd.extend(["-b", str(view)])
    result = sp.run([*cmd, "-k", kernel, "-F", "vermagic", "amneziawg"],
                    capture_output=True, text=True, timeout=15, env={**os.environ, "LC_ALL": "C"})
    if result.returncode and "module amneziawg not found" in result.stderr.lower():
        return ""
    if result.returncode or not result.stdout.strip():
        raise ValueError("не удалось прочитать версию модуля")
    return result.stdout.split()[0]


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


def protect(kernel: str, *, installing: bool = False) -> None:
    if not installing and (not STATE.is_file() or re.search(r"""(?m)^LAYER2=['"]?0""", STATE.read_text())):
        return
    with os.fdopen(os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        ensure(kernel, repair=True)
        print(f"AZ Hub · amneziawg · {kernel} · vermagic OK")


def warnings(isolated: bool) -> Iterator[str]:
    running = os.uname().release
    view = VIEW if isolated else None
    if view and not (view / "lib/modules").is_dir():
        yield "Индекс модулей недоступен в службе диагностики"
        return
    for image in sorted(BOOT.glob("vmlinuz-*")):
        kernel = image.name.removeprefix("vmlinuz-")
        if not KERNEL.fullmatch(kernel) or not image.is_file():
            continue
        if sp.run(["dpkg", "--compare-versions", kernel, "gt", running]).returncode != 0:
            continue
        try:
            ensure(kernel, repair=False, view=view)
        except ValueError as exc:
            yield f"{kernel} · {exc}"


if __name__ == "__main__":
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    try:
        if sys.argv[1:] == ["--install"]:
            install(hooks())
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
