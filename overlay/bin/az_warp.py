"""Change only the stock reconnect-on-parse flag, never the running tunnels."""
from collections.abc import Callable
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

import az_base_update as base


SETTING = re.compile(rb"""(?m)^RECONNECT_WARP=(['"]?)([yn])\1(?:[ \t]+(?:#[^\n]*)?)?$""")
UNAVAILABLE = "Настройка доступна только для AntiZapret, установленного через AZ Hub."
STALE = "Настройки AntiZapret изменились. Откройте подтверждение заново."


def _read(root: Path) -> tuple[bytes, list, int, str]:
    base.check(base.installed_here(root), UNAVAILABLE)
    path = root / base.AZ / "setup"
    raw, meta = base.snapshot(path)
    match = SETTING.search(raw or b"")
    if not raw or not match or len(re.findall(rb"(?m)^[^#\n]*?\bRECONNECT_WARP\b", raw)) != 1:
        raise base.Stop("Проверьте RECONNECT_WARP в настройках AntiZapret.")
    stamp = hashlib.sha256(base.identity(root) + json.dumps(meta).encode()).hexdigest()
    return raw, meta, match.start(2), stamp


def status(root: Path) -> dict[str, str | bool]:
    try:
        if not base.installed_here(root):
            return {}
        protected = base.digest(base.read(root / base.UPDATE)) == base.GUARDED_UPDATE
    except (OSError, ValueError):
        return {}
    try:
        raw, _, pos, _ = _read(root)
    except (OSError, ValueError):
        return {"protected": protected}
    return {"protected": protected, "reconnect": chr(raw[pos])}


def plan(root: Path, value: str) -> str:
    raw, _, pos, stamp = _read(root)
    base.check(value in ("y", "n") and chr(raw[pos]) != value, STALE)
    return stamp


def idle(root: Path) -> None:
    if any((root / p).exists() for p in (base.STATE / "pending.json", "var/lib/az-hub/update/pending.json")):
        raise base.Stop("Сначала завершите обновление.")
    for name in ("antizapret-update", "az-doall", base.WORKER, "az-awg-update"):
        try:
            state = subprocess.check_output(["systemctl", "show", "-p", "ActiveState", "--value", name],
                                            stdin=subprocess.DEVNULL, env=base.ENV, timeout=5).strip()
        except subprocess.SubprocessError as exc:
            raise base.Stop("Не удалось проверить состояние служб. Повторите позже.") from exc
        base.check(state in (b"inactive", b"failed"), "Дождитесь завершения обновления.")


def apply(root: Path, value: str, expected: str, check_role: Callable[[], None]) -> None:
    check_role()
    with (root / "run/az-hub-components.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        directory = os.open(root / base.AZ, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            idle(root)
            raw, meta, pos, stamp = _read(root)
            base.check(value in ("y", "n") and chr(raw[pos]) != value and stamp == expected, STALE)
            updated = raw[:pos] + value.encode() + raw[pos + 1:]
            check_role()
            base.check(base.installed_here(root), UNAVAILABLE)
            base.replace(root, base.AZ + "setup", meta, updated)
        finally:
            os.close(directory)
