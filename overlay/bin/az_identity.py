"""Portable registry identities and a host-local server identity. Never access tokens."""
import os
from pathlib import Path
import stat
import tempfile
from typing import Any
from uuid import UUID, uuid4, uuid5


# Fixed forever. Pre-UUID registries and independent restores of their archives
# must agree even if the primary profile has since been removed from the card.
LEGACY = UUID("f0cdc75b-6e8d-4c3e-979c-246997b1df82")
SERVER = Path("var/lib/az-hub/server-id")
Record = dict[str, Any]


def new_id() -> str:
    return str(uuid4())


def issued(refs: list[str]) -> Record:
    """Only for verified new credentials. Imports use the existing registry key."""
    return dict(client_id=new_id(), refs=refs, description="", public=[])


def checked(value: object, versions: tuple[int, ...] = (4, 5)) -> str:
    if isinstance(value, str) and len(value) == 36:
        try:
            parsed = UUID(value)
        except ValueError:
            pass
        else:
            if str(parsed) == value and parsed.version in versions:
                return value
    raise ValueError("Повреждён постоянный идентификатор AZ Hub")


def client_id(key: str, group: Record) -> str:
    if "client_id" in group:
        return checked(group["client_id"])
    return str(uuid5(LEGACY, "client/" + key))


def device_id(client: str, short: str, device: Record) -> str:
    if "device_id" in device:
        return checked(device["device_id"])
    return str(uuid5(LEGACY, "device/" + client + "/" + short))


def prepare(groups: dict[str, Record]) -> None:
    """Upgrade in memory only. A normal registry commit persists the extra fields."""
    seen: set[str] = set()

    def claim(value: str) -> str:
        if value in seen:
            raise ValueError("Повтор постоянного идентификатора в реестре AZ Hub")
        seen.add(value)
        return value

    for key, group in groups.items():
        client = group["client_id"] = claim(client_id(key, group))
        for short, device in group.get("devices", {}).items():
            device["device_id"] = claim(device_id(client, short, device))


def server_id(root: Path) -> str:
    """Create on first privileged inventory, outside both portable archives."""
    path = root / SERVER
    directory = path.parent
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = directory.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or parent.st_mode & 0o022):
        raise ValueError("Проверьте каталог идентификатора сервера AZ Hub")
    try:
        info = path.lstat()
    except FileNotFoundError:
        # Publish only a complete file. Concurrent first reads must agree, and
        # a broken ID must never be replaced with a different one on startup.
        with tempfile.NamedTemporaryFile(dir=directory) as tmp:
            tmp.write((new_id() + "\n").encode("ascii"))
            tmp.flush()
            os.fsync(tmp.fileno())
            try:
                os.link(tmp.name, path)
            except FileExistsError:
                pass
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_size != 37):
        raise ValueError("Проверьте файл идентификатора сервера AZ Hub")
    return checked(path.read_bytes().removesuffix(b"\n").decode("ascii"), (4,))
