"""Verify the manager's stock host-network Telemt. No Docker writes, exec or restarts."""
from pathlib import Path
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
from typing import Any

import az_mtproxyl as proxy
from az_mtproxyl import Refused
from az_registry_inventory import fingerprint

UNVERIFIED = "Проверьте контейнер mtproxyl, сеть host и подключение config.toml только для чтения."
CHANGED = "Файл Docker изменился. Проверьте конфигурацию и состояние Telemt."
# A fixed local inspect, never an image/container or a format supplied by a caller.
_FIELDS = ("Id", "Name", "State.Running", "State.Paused", "State.Restarting", "State.Pid",
           "State.StartedAt", "Image", "Config.Image", "HostConfig.NetworkMode", "Mounts", "Args")
_FORMAT = "[" + ",".join("{{json ." + key + "}}" for key in _FIELDS) + "]"
INSPECT = ("/usr/bin/docker", "--host=unix:///run/docker.sock", "inspect", "--type=container",
           "--format=" + _FORMAT, "mtproxyl")
TAG = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}")


def _tag(text: str) -> str:
    if not TAG.fullmatch(text):
        raise Refused(UNVERIFIED)
    return text[1:] if re.match(r"v[0-9]", text) else text


def declared(root: Path) -> str:
    # MTProxyL can start an existing tagged image without creating the
    # .telemt_version file. File-only page readers never contact Docker.
    path = root / proxy.DOCKER_VERSION
    return _tag(proxy._read(path, 132).decode().strip()) if os.path.lexists(path) else ""


def group(invocation: str) -> str:
    return invocation.split(":", 1)[0]


def runtime(root: Path, port: int) -> str:
    """Bind the host listener and API to one immutable container generation."""
    try:
        raw = proxy._query(root, *INSPECT)
        cid, name, live, paused, restarting, pid, started, image, tag, network, mounts, args = json.loads(raw)
        repo, _, label = tag.partition(":")
        observed = _tag(label)
        expected = declared(root)
        source = "/" + str(proxy.DOCKER_CONFIG)
        if (not re.fullmatch(r"[a-f0-9]{64}", cid) or name != "/mtproxyl" or live is not True
                or paused is not False or restarting is not False or type(pid) is not int or pid <= 1
                or not isinstance(started, str) or not started or network != "host"
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", image)
                or repo not in ("mtproxyl-telemt", "ghcr.io/liafanx/mtproxyl-telemt")
                or (expected and observed != expected)
                or args not in ([proxy.DOCKER_TARGET], ["run", proxy.DOCKER_TARGET])):
            raise Refused(UNVERIFIED)
        bound = [row for row in mounts if row["Destination"] == proxy.DOCKER_TARGET]
        if (len(bound) != 1 or bound[0]["Type"] != "bind" or bound[0]["Source"] != source
                or bound[0]["RW"] is not False):
            raise Refused(UNVERIFIED)
        proc = root / "proc" / str(pid)
        groups = [line[3:] for line in (proc / "cgroup").read_text().splitlines() if line.startswith("0::")]
        if len(groups) != 1 or groups[0] not in (f"/system.slice/docker-{cid}.scope", f"/docker/{cid}"):
            raise Refused(UNVERIFIED)
        cmdline = (proc / "cmdline").read_bytes().split(b"\0")
        if (not cmdline or cmdline[0].rsplit(b"/", 1)[-1] != b"telemt" or
                cmdline[1:] != [a.encode() for a in args] + [b""]):
            raise Refused(UNVERIFIED)
        sockets = proxy._query(root, "/usr/bin/ss", "-Hltn", "--cgroup", f"sport = :{port}").splitlines()
        if not sockets or any("cgroup:" + groups[0] not in line.split() for line in sockets):
            raise Refused(UNVERIFIED)
        generation = hashlib.sha256(f"{pid}:{started}:{image}".encode()).hexdigest()
        return f"{groups[0]}:{pid}:{generation}:{observed}"
    except (OSError, ValueError, IndexError, KeyError, TypeError, AttributeError, RecursionError,
            subprocess.SubprocessError):
        raise Refused(UNVERIFIED) from None


def identity(path: Path) -> list[int]:
    row = proxy._trusted(path)
    if row.st_nlink != 1 or stat.S_IMODE(row.st_mode) not in (0o600, 0o640, 0o644):
        raise Refused(proxy.UNSAFE)
    return [row.st_dev, row.st_ino, row.st_uid, row.st_gid, row.st_mode]


def reload_config(root: Path, port: int, invocation: str) -> None:
    """Only HUP the verified live Telemt. A PID reuse cannot redirect the signal."""
    if root != Path("/") or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise Refused(UNVERIFIED)
    pid = int(invocation.split(":")[1])
    fd = os.pidfd_open(pid)
    try:
        if runtime(root, port) != invocation:
            raise Refused(proxy.STALE)
        signal.pidfd_send_signal(fd, signal.SIGHUP)
    finally:
        os.close(fd)


def journal(path: Path, before: str, after: str) -> dict[str, Any]:
    # The only additional crash state is a complete padded TOML before truncate.
    padded = after.encode().ljust(len(before.encode())).decode()
    return dict(file=identity(path), padded=fingerprint(padded))


def publish(path: Path, before: str, after: str, pin: list[int]) -> None:
    """Keep the inode that is bind-mounted by Docker. Caller holds the durable undo journal."""
    raw, target = before.encode(), after.encode()
    if not target or len(target) > 1 << 20 or identity(path) != pin:
        raise Refused(CHANGED)
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        def verify(expected: bytes) -> None:
            if (not os.path.samestat(path.lstat(), os.fstat(fd)) or identity(path) != pin
                    or os.pread(fd, len(expected) + 1, 0) != expected):
                raise Refused(CHANGED)

        verify(raw)
        # One bounded write. Whitespace keeps a shorter TOML valid before ftruncate.
        data = target.ljust(len(raw))
        written = os.pwrite(fd, data, 0)
        if written != len(data):
            # A short write can leave a mixture of two TOMLs. Repair only
            # that exact mixture, never an intervening edit by the operator.
            verify(data[:written] + raw[written:])
            if written and os.pwrite(fd, raw, 0) != len(raw):
                raise Refused(CHANGED)
            if written > len(raw):
                verify(raw + data[len(raw):written])
                os.ftruncate(fd, len(raw))
            os.fsync(fd)
            verify(raw)
            raise Refused(CHANGED)
        if len(data) != len(target):
            verify(data)
            os.ftruncate(fd, len(target))
        os.fsync(fd)
        verify(target)
    finally:
        os.close(fd)
