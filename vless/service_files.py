"""Plan owned VLESS units and publish files without touching unrelated services."""
from collections.abc import Callable, Collection, Mapping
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
