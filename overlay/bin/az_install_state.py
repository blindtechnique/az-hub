"""Read legacy AWG settings and durably publish a validated installation."""
import os
from pathlib import Path
import re
import stat
import tempfile

FIELDS = ("PRESET", "TEMPLATE", "PRESET3", "TEMPLATE3", "FP", "BOT_INSTALL",
          "BOT_TOKEN", "BOT_ADMINS", "MTU", "HOST", "VER")


def require(ok: object, message: str) -> None:
    if not ok:
        raise ValueError(message)


def answers(text: str) -> dict[str, str]:
    # Checkpoint files must contain exactly the generated, credential-free assignments.
    rows = text.splitlines()
    values = {}
    require(len(rows) == len(FIELDS), "Неполный набор параметров AWG")
    for field, row in zip(FIELDS, rows):
        m = re.fullmatch("AWG_" + field + r"='([a-zA-Z0-9.,_-]*)'", row)
        if not m:
            raise ValueError("Проверьте сохранённые параметры AWG")
        values[field] = m[1]
    require(not values["BOT_TOKEN"] and values["VER"] in ("2", "3", "both") and
            values["BOT_INSTALL"] in ("0", "1") and values["MTU"].isdigit(), "Ошибка параметров AWG")
    return values


def saved(path: Path) -> dict[str, str]:
    """Read old quoted and unquoted literal assignments without executing them."""
    if path.is_symlink():
        raise ValueError("Проверьте путь к install-state.env.")
    if not path.exists():
        return {}
    values = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"""(?:export\s+)?AWG_([A-Z0-9_]+)=(['"]?)([a-zA-Z0-9.,_:-]*)\2(?:\s+#.*)?""", line)
        if not match:
            raise ValueError("Проверьте формат install-state.env. Установка остановлена.")
        key, _, value = match.groups()
        if key != "BOT_TOKEN":
            values[key] = value
    return values


def atomic_write(path: Path, text: str) -> None:
    """A failed write must never truncate the previous answers or checkpoint."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or (path.exists() and not stat.S_ISREG(path.stat().st_mode)):
        raise ValueError("Проверьте файл параметров установки.")
    tmp = tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(text)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
