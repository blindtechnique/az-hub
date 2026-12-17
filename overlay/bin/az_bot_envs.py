"""Retire immutable bot generations only after the installer commits."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile

DEST = Path("/opt/antizapret-awg")
UNIT = Path("/etc/systemd/system/awg-bot.service")
BACKUPS = Path("/var/backups/az-vless-tools")
JOURNALS = tuple(map(Path, ("/var/lib/az-awg2-update", "/var/lib/az-hub/update",
                            "/var/lib/az-hub-base-update", "/etc/antizapret-vless")))
CODE = re.compile(r"frontend-[0-9a-f]{64}")
VENV = re.compile(r"cpython-[0-9]+-[0-9a-f]{64}-isolated")
MOUNT = "/run/az-hub-frontend"
HISTORY = ".generations.json"
RECEIPT = ".verified.json"


def atomic(path: Path, data: dict) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w") as out:
        json.dump(data, out)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def references(parent: Path, text: str) -> set[str]:
    return set(re.findall(re.escape(str(parent)) + r"/([a-z0-9-]+)", text))


def verified(parent: Path, unit: bytes, previous: set[str], pid: str) -> None:
    atomic(parent / RECEIPT, {"pid": pid, "unit": hashlib.sha256(unit).hexdigest(),
                              "rollback": sorted(previous)})


def pending() -> bool:
    return any(os.path.lexists(root / name) for root in JOURNALS for name in ("pending.json", "manual"))


def running(pid: str) -> bool:
    return bool(re.fullmatch("[1-9][0-9]*", pid)) and sp.check_output(
        ["systemctl", "show", "awg-bot.service", "-p", "MainPID", "--value"],
        text=True, timeout=10).strip() == pid


def active(parent: Path, unit: str, tree: Path) -> list[str]:
    pair = []
    for pattern, suffix in ((CODE, ""), (VENV, "/venv")):
        prefix = "BindReadOnlyPaths=" + str(parent) + "/"
        names = re.findall("^" + re.escape(prefix) + "(" + pattern.pattern + "):" + MOUNT + suffix + "$", unit, re.M)
        if len(names) != 1:
            raise ValueError("unexpected service mounts")
        path = parent / names[0]
        if path.is_symlink() or not path.is_dir() or not path.samefile(Path(str(tree) + suffix)):
            raise ValueError("live bot mount differs from service")
        pair.append(path.name)
    return pair


def pinned(parent: Path, unit: Path, backups: Path) -> set[str]:
    keep = set()
    for path in (unit, parent.parent / "bot.env"):
        files = list(path.parent.glob(path.name + "*"))
        if backups.exists():
            files.extend(backups.glob("*/" + str(path.relative_to("/"))))
        for file in files:
            if file.is_file():
                keep.update(references(parent, file.read_text()))
    return keep


def managed(path: Path) -> bool:
    if not (CODE.fullmatch(path.name) or VENV.fullmatch(path.name)):
        return False
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.geteuid():
        return False
    if VENV.fullmatch(path.name):
        return (path / "pyvenv.cfg").is_file() and (path / "bin/python").is_file()
    return (path / "bot/awg_bot.py").is_file() and (path / "venv").is_dir()


def mounted(parent: Path, proc: Path) -> set[str]:
    keep = set()
    for line in (proc / "self/mountinfo").read_text().splitlines():
        target = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), line.split()[4])
        path = Path(target)
        if parent in path.parents:
            keep.add(path.relative_to(parent).parts[0])
    return keep


def generations(path: Path, pair: list[str]) -> dict:
    # Remember successful activations, not creation times. Reusing the same
    # environment for many code revisions must not evict both older Pythons.
    old = json.loads(path.read_text()) if path.exists() else {"pairs": [], "runtimes": []}
    pairs, runtimes = old["pairs"], old["runtimes"]
    if (not isinstance(pairs, list) or not isinstance(runtimes, list)
            or any(not isinstance(p, list) or len(p) != 2 or not CODE.fullmatch(p[0])
                   or not VENV.fullmatch(p[1]) for p in pairs)
            or any(not VENV.fullmatch(name) for name in runtimes)):
        raise ValueError("invalid generation history")
    pairs = [p for p in pairs if p != pair and all(managed(path.parent / name) for name in p)]
    return {"pairs": [pair, *pairs[:2]],
            "runtimes": [pair[1], *[name for name in runtimes if name != pair[1]][:2]]}


def collect(dest: Path = DEST, unit: Path = UNIT, backups: Path = BACKUPS,
            proc: Path = Path("/proc")) -> int:
    """Best effort. A failure must never undo a committed update."""
    parent = dest / "bot-envs"
    receipt = parent / RECEIPT
    removed = 0
    try:
        if not receipt.is_file() or parent.is_symlink() or receipt.is_symlink() or pending():
            return 0
        if parent.stat().st_uid != os.geteuid() or parent.stat().st_mode & 0o077:
            return 0
        with (parent / ".install.lock").open("a") as lock, (parent / ".stage.lock").open("a") as staging:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(staging, fcntl.LOCK_EX | fcntl.LOCK_NB)
            data = json.loads(receipt.read_text())
            service = unit.read_bytes()
            pid = data["pid"]
            if hashlib.sha256(service).hexdigest() != data["unit"] or not running(pid):
                return 0
            pair = active(parent, service.decode(), proc / pid / "root" / MOUNT[1:])
            if not all(managed(parent / name) for name in pair):
                return 0
            history = parent / HISTORY
            state = generations(history, pair)
            keep = set(data["rollback"]) | set(state["runtimes"])
            keep.update(name for p in state["pairs"] for name in p)
            keep |= pinned(parent, unit, backups) | mounted(parent.resolve(), proc)
            # On migration there is no trustworthy history for existing
            # folders. Never guess which of them worked from a timestamp.
            candidates = [] if len(state["pairs"]) < 3 else list(parent.iterdir())
            if not running(pid) or pending() or unit.read_bytes() != service:
                return 0
            atomic(history, state)
            receipt.unlink()
            if not shutil.rmtree.avoids_symlink_attacks:
                return 0
            for path in candidates:
                if path.name not in keep and managed(path):
                    shutil.rmtree(path)
                    removed += 1
    except BlockingIOError:
        pass  # A different installer is preparing a generation.
    except (OSError, ValueError, TypeError, KeyError, IndexError, sp.SubprocessError) as exc:
        print(f"Очистка bot-envs отложена ({type(exc).__name__})", file=sys.stderr)
    return removed


if __name__ == "__main__":
    collect()
