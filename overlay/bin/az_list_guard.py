"""Publish one complete batch. Embedded in the reviewed update.sh for standalone boots."""
import ctypes
import fcntl
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile


EXTRA = "antifilter-download-domain.txt"


def regular(path: Path) -> bool:
    info = path.lstat()
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid == os.geteuid() and not info.st_mode & 0o7022)


def valid(path: Path) -> bool:
    if not path.exists() or not regular(path) or not path.stat().st_size:
        return False
    with path.open("rb") as stream:
        head = stream.read(65536).removeprefix(b"\xef\xbb\xbf").strip().lower()
        if not head or head.startswith((b"<", b"{")) or b"<html" in head or b"\0" in head:
            return False
        rows = (line.strip() for line in head.splitlines() if not line.startswith((b"#", b"!", b";", b"[")))
        if path.name.endswith("-ips.txt"):
            return any(re.fullmatch(rb"(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}", row) for row in rows)
        if path.name in (EXTRA, "bol-van-domain.txt"):
            return any(b"." in row and not re.search(rb"[\s/:<>]", row) for row in rows)
        # This includes RPZ records and AdGuard rules, which are not bare names.
        return any(b"." in row for row in rows)


def publish(staged: Path, live: Path) -> None:
    # Both directories are on the same filesystem. Never remove the live set
    # first, even on a filesystem without RENAME_EXCHANGE support.
    for path in staged.iterdir():
        if not regular(path) or path.suffix != ".txt":
            raise ValueError
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
    sync_dir(staged)
    if live.exists():
        exchange = ctypes.CDLL(None, use_errno=True).renameat2
        if exchange(-100, os.fsencode(staged), -100, os.fsencode(live), 2):
            raise OSError(ctypes.get_errno(), "renameat2")
    else:
        staged.rename(live)
    sync_dir(live.parent)


def sync_dir(folder: Path) -> None:
    fd = os.open(folder, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def refresh(script: str, args: list[str]) -> None:
    home = Path.cwd()
    live = home / "download"
    marker = home / ".az-hub-managed"
    proof = f"AZ Hub v1 {home.stat().st_ino} install\n".encode()
    if (not regular(marker) or marker.read_bytes() != proof or live.is_symlink()
            or home.stat().st_uid != os.geteuid() or home.stat().st_mode & 0o022):
        raise ValueError
    lock = os.open(home, os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix=".az-lists-", dir=home) as tmp:
            work = Path(tmp)
            staged = work / "download"
            staged.mkdir(mode=0o755)
            # Run the pinned upstream selection logic, including its intentional
            # empty files for disabled features. Only collect requests here.
            with (work / "requests").open("xb") as requests:
                subprocess.run(["/bin/bash", "-e", "-s", "--", *args], input=script.encode(),
                               cwd=work, stdout=requests, check=True)
            fields = (work / "requests").read_bytes().split(b"\0")
            if fields.pop() or len(fields) % 2:
                raise ValueError
            for raw, url in zip(fields[::2], fields[1::2]):
                path = work / os.fsdecode(raw)
                if path.parent != staged or path.suffix != ".txt" or path.exists() or not url.startswith(b"https://"):
                    raise ValueError
                load(path, live / path.name, os.fsdecode(url))
            # A hosts-only invocation must not discard the IP inputs and vice versa.
            ip = any(a in ("ip", "ips") for a in args)
            host = any(a in ("host", "hosts") for a in args)
            if not fields and not (ip and not host):
                raise ValueError
            if live.exists():
                for old in live.iterdir():
                    if not regular(old):
                        raise ValueError
                    if ip != host and old.suffix == ".txt" and old.name.endswith("ips.txt") == host:
                        shutil.copy2(old, staged / old.name)
            if not regular(marker) or marker.read_bytes() != proof:
                raise ValueError
            publish(staged, live)
    finally:
        os.close(lock)


def load(path: Path, previous: Path, url: str) -> None:
    print("download/" + path.name, flush=True)
    for options in ([], ["--http1.1"]):
        response = subprocess.run(
            ["/usr/bin/curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
             "--connect-timeout", "15", "--max-time", "180", "--speed-time", "25",
             "--speed-limit", "1024", "--max-filesize", "268435456", *options,
             "-w", "%{http_code}", "-o", str(path), "--", url], stdout=subprocess.PIPE)
        if response.returncode == 0 and response.stdout == b"200" and valid(path):
            # A broken upstream may serve a short prefix with HTTP 200 and
            # no Content-Length. Do not silently drop most of a large feed.
            if (previous.exists() and regular(previous) and previous.stat().st_size >= 65536
                    and path.stat().st_size * 2 < previous.stat().st_size):
                path.unlink()
                continue
            return
        path.unlink(missing_ok=True)
    # Only the upstream optional feed may degrade to a previously completed file.
    if path.name == EXTRA and valid(previous):
        shutil.copyfile(previous, path)
        print("AZ_LIST_CACHED: использован предыдущий список antifilter.download", flush=True)
        return
    raise ValueError


def main(script: str) -> None:
    try:
        refresh(script, sys.argv[1:])
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit("AZ_LIST_FAILED: не удалось подготовить списки AntiZapret")
