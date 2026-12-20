"""Plan owned VLESS units and publish files without touching unrelated services."""
from collections.abc import Callable, Collection, Mapping
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
from typing import Any

import profiles as p
import units

Files = dict[Path, bytes | None]
Writer = Callable[[Path, bytes, int], None]


def durable(path: Path) -> None:
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path: Path, data: bytes, mode: int = 0o600) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        durable(path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def order_legacy_recovery(directory: Path, source: Path,
                          pending: Path = Path("/var/lib/az-hub/update/pending.json")) -> bool:
    """Order the already armed 1.5.0 watchdog before publishing the first new VLESS release."""
    # The installed coordinator freezes recover.py and writes its own service
    # before it invokes this checkout. Only amend that exact service, and only
    # for the forward leg of its recorded update. Never replace frozen code.
    unit = directory / "az-hub-update-recover.service"
    if not pending.is_file() or pending.is_symlink() or unit.is_symlink() or not unit.is_file():
        return False
    raw = unit.read_bytes()
    if hashlib.sha256(raw).hexdigest() != "277119138f9dec61ab87e475f46473119e20dc674805a271dc990b690ff8abcd":
        return False
    data = json.loads(pending.read_bytes())
    target = data.get("vless", {}).get("new", {}).get("manage.py")
    if data.get("step") != "vless" or target != hashlib.sha256((source / "manage.py").read_bytes()).hexdigest():
        return False
    st = unit.lstat()
    p.require(st.st_uid == os.geteuid() and st.st_mode & 0o7777 == 0o644 and not unit.is_symlink()
              and unit.read_bytes() == raw, "Проверьте службу восстановления AZ Hub")
    # After= only orders jobs already in the boot transaction. It must not
    # activate optional components or wait for the Xray we may have to repair.
    extra = b"After=antizapret.service nginx.service az-vless-sync.service az-hub-page.socket awg-bot.service\n"
    write(unit, raw.replace(b"Wants=network-online.target", extra + b"Wants=network-online.target"), 0o644)
    return True


def point(path: Path, target: Path | None) -> None:
    if target is None:
        path.unlink(missing_ok=True)
        return
    tmp = path.with_name("." + path.name + secrets.token_hex(8))
    tmp.symlink_to(target)
    os.replace(tmp, path)
    durable(path)


def plan_units(c: dict[str, Any], files: Files, directory: Path, owned: Collection[str],
               entry: str, proxy: str) -> None:
    files.update({directory / name: content.encode() for name, content in units.units(c).items()})
    # These two units predate ownership markers. Only retire our own legacy files.
    for name, prefix in ((entry, (b"[Unit]\nDescription=Public Reality TCP listener\n", b"[Unit]\nDescription=AZ Hub HTTPS listener\n")),
                         (proxy, b"[Unit]\nRequires=az-vless.service\nAfter=az-vless.service\n")):
        path = directory / name
        if path not in files and (path.exists() or path.is_symlink()):
            p.require(not path.is_symlink() and path.read_bytes().startswith(prefix), "Чужой файл службы " + name)
            files[path] = None
    for name in (units.XSOCKET, units.XPROXY):
        path = directory / name
        if name in owned:
            files.setdefault(path, None)  # disabling XHTTP, also covered by rollback
        elif path in files:
            p.require(not path.exists() and not path.is_symlink(), "Чужой файл службы " + name)


def publish(paths: list[Path], files: Mapping[Path, bytes | None], *,
            mode: Callable[[Path], int], write: Writer, rollback: bool = False) -> None:
    for path in paths:
        data = files[path]
        if data is None:
            path.unlink(missing_ok=rollback)
        else:
            write(path, data, mode(path))


def refresh_request_units(etc: Path, files: Files, changed: list[Path], *,
                          write: Writer, system: Callable[[str], object]) -> None:
    """Update templates for future requests without cycling any running service."""
    marker = etc / ".request-units-reload"
    try:
        if changed:
            # A crash after the last rename must not leave systemd using the old template.
            write(marker, b"pending\n", 0o600)
            for path in changed:
                data = files[path]
                if path.is_symlink() or data is None:
                    raise ValueError("Unsafe unit replacement")
                write(path, data, 0o644)
        elif not marker.exists():
            return
        system("daemon-reload")
        marker.unlink()
        durable(marker)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        # Membership, expiry and quota changes are already applied. Retrying a
        # template reload must not trigger sync()'s fail-closed ACL error path.
        print("Не удалось обновить шаблоны служб VLESS. Повтор при следующей синхронизации "
              f"({type(exc).__name__}).", file=sys.stderr)
