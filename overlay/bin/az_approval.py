"""One-time root approval for Telegram role changes and recovery plans."""
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time

POLICY = "etc/az-hub-approvals"
SCOPES = ("admin-roles", "archives")
VERBS = {"add": "добавить администратора", "remove": "удалить администратора",
         "promote": "назначить суперадмином", "demote": "снять права суперадмина"}


def policy(root: Path) -> str:
    path = root / POLICY
    try:
        info = path.lstat()
    except FileNotFoundError:
        return ""
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError("Проверьте права файла подтверждений.")
    value = path.read_text()
    if not re.fullmatch("(on|off)-[0-9a-f]{32}", value):
        raise ValueError("Повреждены настройки подтверждений.")
    return value


def store(path: Path, value: str) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as tmp:
        tmp.write(value)
        tmp.flush()
        os.fsync(tmp.fileno())
    try:
        os.replace(tmp.name, path)
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def prepare(root: Path, record: dict, result: dict) -> None:
    mode = record["policy"] = policy(root)
    if mode.startswith("on-"):
        result["approval"] = record["approval"] = secrets.token_hex(8)


def check(root: Path, record: dict) -> None:
    mode = policy(root)
    if mode != record.get("policy", "") or (mode.startswith("on-") and record.get("approved") is not True):
        raise PermissionError("Требуется новое подтверждение через консоль.")


def summary(actor: int, request: dict, scope: str) -> str:
    if scope == "admin-roles":
        text = f'{VERBS[request["op"]]} · ID {int(request["target"])}'
    else:
        text = "восстановить " + str(request["kind"])
        for name, digest in request["hashes"].items():
            text += f"\n{name} SHA-256 {digest}"
    return f"Telegram ID инициатора {actor} · {text}"


def cli(root: Path, action: str) -> None:
    if root == Path("/") and os.geteuid():
        raise PermissionError("Нужен root.")
    if action in ("on", "off"):
        store(root / POLICY, action + "-" + secrets.token_hex(16))
    mode = policy(root)
    if action in ("status", "on", "off"):
        print("Подтверждение в консоли " + ("включено" if mode.startswith("on-") else "выключено"))
        return
    if not mode.startswith("on-") or not re.fullmatch("[0-9a-f]{16}", action):
        raise ValueError("Проверьте режим и номер запроса.")
    for scope in SCOPES:
        folder = root / "run/az-hub" / scope
        for path in folder.glob("[0-9]*"):
            if not path.name.isdecimal() or path.is_symlink():
                continue
            try:
                raw = path.read_bytes()
                record = json.loads(raw)
            except (FileNotFoundError, json.JSONDecodeError):
                continue
            if (record.get("approval") != action or record.get("approved")
                    or record.get("policy") != mode or record["deadline"] <= time.monotonic()):
                continue
            print(summary(int(path.name), record["request"], scope))
            if input("Для разрешения введите номер запроса ещё раз · ").strip() != action:
                raise ValueError("Отменено.")
            # Never hold a service lock while waiting for the terminal.
            with path.with_suffix(".lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if raw != path.read_bytes() or policy(root) != mode or record["deadline"] <= time.monotonic():
                    raise ValueError("Запрос изменился или истёк.")
                store(path, json.dumps(dict(record, approved=True)))
            print("Разрешено один раз. Подтвердите действие в Telegram.")
            return
    raise ValueError("Запрос не найден, уже разрешён или истёк.")
