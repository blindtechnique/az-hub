"""Restricted per-host SSH keys shared by VPN and relay enrolment."""
from __future__ import annotations

import base64
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from typing import Any

Record = dict[str, Any]
TTL = 600


def require(value: object) -> None:
    if not value:
        raise ValueError("Проверьте параметры приглашения SSH.")


def sync_dir(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


TAG = r"joined-[a-f0-9]{32}"


def pack(values: list[Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(values, separators=(",", ":")).encode()).decode().rstrip("=")


def unpack(text: str, length: int) -> list[Any]:
    require(re.fullmatch(r"[a-zA-Z0-9_-]{1,1200}", text))
    values = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
    require(type(values) is list and len(values) == length and pack(values) == text)
    return values


def public(value: str) -> str:
    require(type(value) is str)
    raw = base64.b64decode(value, validate=True)
    require(len(raw) == 51 and raw.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20")
            and base64.b64encode(raw).decode() == value)
    return "ssh-ed25519 " + value


def fresh(expires: int) -> bool:
    return type(expires) is int and 0 < expires - int(time.time()) <= TTL + 60


def authorized_line(record: Record, address: str) -> bytes:
    address = str(ipaddress.IPv4Address(address))
    require(re.fullmatch(TAG, record["tag"]) and public(record["key"].split()[1]) == record["key"])
    program = ("az-hub-relay/az_relay_agent.py" if record.get("role") == "relay"
               else "antizapret-awg/az_move.py")
    command = "/usr/bin/python3 -IBu /opt/" + program + " --managed-v1 " + record["tag"]
    return f'restrict,from="{address}",command="{command}" {record["key"]} az-hub-{record["tag"]}\n'.encode()


def authorize(root: Path, record: Record, address: str) -> None:
    line = authorized_line(record, address)
    directory = root / "root/.ssh"
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    require(directory.resolve() == directory and info.st_uid == os.geteuid() and not info.st_mode & 0o022)
    path = directory / "authorized_keys"
    fd = os.open(path, os.O_APPEND | os.O_RDWR | os.O_NOFOLLOW | os.O_CREAT | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "a+b") as output:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and not info.st_mode & 0o022 and info.st_size < 2**20)
        output.seek(0)
        existing = output.read()
        require(record["key"].encode() not in existing)
        output.write((b"\n" if existing and not existing.endswith(b"\n") else b"") + line)
        output.flush()
        os.fsync(fd)


def remove_entry(root: Path, record: Record) -> None:
    """Only our byte-exact entry. Leave a manually edited or shared file alone."""
    path = root / "root/.ssh/authorized_keys"
    if not os.path.lexists(path):
        return
    require(path.resolve() == path and not path.parent.stat().st_mode & 0o022
            and path.parent.stat().st_uid == os.geteuid())
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and not info.st_mode & 0o022 and info.st_size < 2**20)
        original = stream.read()
        if record["key"].encode() not in original:
            return
        line = authorized_line(record, record["address"])
        lines = original.splitlines(keepends=True)
        require(lines.count(line) == 1 and original.count(record["key"].encode()) == 1
                and not os.listxattr(stream.fileno()))
        lines.remove(line)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            temp = Path(out.name)
            try:
                out.writelines(lines)
                out.flush()
                os.fchown(out.fileno(), info.st_uid, info.st_gid)
                os.fchmod(out.fileno(), info.st_mode & 0o777)
                os.fsync(out.fileno())
                current = path.lstat()
                require(os.path.samestat(info, current) and current.st_ctime_ns == info.st_ctime_ns)
                os.replace(temp, path)
                sync_dir(path.parent)
            finally:
                temp.unlink(missing_ok=True)
