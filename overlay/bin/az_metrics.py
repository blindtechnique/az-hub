"""Volatile aggregate counters. No actor, target, request, exception or traffic data."""
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
import os
import sqlite3
import time

DIRECTORY = "run/az-hub/metrics"
PERIOD = 300
WINDOW = 86400
SERIES = {"card": "Открытие карточки", "access": "Сверка доступа и квот",
          "action": "Журналируемые операции", "restore": "Восстановление"}
BOUNDS = (10, 25, 50, 100, 250, 500, 1000, 1500, 3000, 5000, 10000, 30000, 60000)
ERRORS = (OSError, sqlite3.Error, ValueError, OverflowError, TypeError, KeyError)
SCHEMA = """CREATE TABLE IF NOT EXISTS samples (
    slot INTEGER, kind TEXT, bound INTEGER, n INTEGER, millis INTEGER, peak INTEGER,
    errors INTEGER, denied INTEGER, deferred INTEGER, PRIMARY KEY (slot,kind,bound)
) WITHOUT ROWID"""


def _path(root: Path, create: bool) -> Path:
    folder = root / DIRECTORY
    if folder.parent.is_symlink():
        raise PermissionError
    if create:
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = folder.lstat()
    path = folder / "local.db"
    if (folder.is_symlink() or not folder.is_dir() or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or path.is_symlink()):
        raise PermissionError
    return path


def record(root: Path, kind: str, duration: int, status: str, deferred: int = 0) -> bool:
    """Drop the sample on contention; never retry the business operation."""
    if kind not in SERIES or status not in ("ok", "error", "denied"):
        return False
    try:
        now = time.time_ns() // 10**9
        duration = min(max(duration, 0), WINDOW * 1000)
        bound = next((v for v in BOUNDS if duration <= v), WINDOW * 1000)
        with closing(sqlite3.connect(_path(root, True), timeout=0)) as db, db:
            db.execute(SCHEMA)
            db.execute("DELETE FROM samples WHERE slot<=? OR slot>?", (now-WINDOW, now))
            db.execute("""INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?)
                          ON CONFLICT(slot,kind,bound) DO UPDATE SET
                          n=n+1,millis=millis+excluded.millis,peak=max(peak,excluded.peak),
                          errors=errors+excluded.errors,denied=denied+excluded.denied,
                          deferred=deferred+excluded.deferred""",
                       (now-now%PERIOD, kind, bound, 1, duration, duration, status == "error",
                        status == "denied", min(max(0, deferred), 10**6)))
        return True
    except ERRORS:
        return False


@contextmanager
def measure(root: Path, kind: str) -> Iterator[dict[str, int]]:
    counters: dict[str, int] = {}
    start = time.perf_counter_ns()
    status = "error"
    try:
        yield counters
        status = "error" if counters.get("errors") else "ok"
    except PermissionError:
        status = "denied"
        raise
    finally:
        record(root, kind, (time.perf_counter_ns() - start + 999999) // 10**6,
               status, counters.get("deferred", 0))


def totals(root: Path) -> dict[str, dict[str, int]] | None:
    result: dict[str, dict[str, int]] = {}
    try:
        path = _path(root, False)
        if not path.exists():
            return {}
        now = time.time_ns() // 10**9
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.02)) as db:
            rows = db.execute("""SELECT kind,bound,sum(n),sum(millis),max(peak),sum(errors),
                                 sum(denied),sum(deferred) FROM samples WHERE slot>? AND slot<=?
                                 GROUP BY kind,bound ORDER BY bound""", (now-WINDOW, now)).fetchall()
        for kind in SERIES:
            parts = [tuple(map(int, row[1:])) for row in rows if row[0] == kind]
            if not parts:
                continue
            count = sum(p[1] for p in parts)
            if count <= 0:
                return None
            seen = 0
            peak = max(p[3] for p in parts)
            for bound, n, *_ in parts:
                seen += n
                if seen*100 >= count*95:
                    break
            result[kind] = dict(count=count, average=sum(p[2] for p in parts)//count,
                                p95=min(peak, bound), peak=peak, errors=sum(p[4] for p in parts),
                                denied=sum(p[5] for p in parts), deferred=sum(p[6] for p in parts))
    except FileNotFoundError:
        return {}
    except ERRORS:
        return None
    return result


def pressure(root: Path) -> dict[str, int]:
    """One-minute load per logical CPU and RAM in use. Missing != healthy."""
    values = {}
    try:
        cores = sum(line.startswith("cpu") and line[3:4].isdigit()
                    for line in (root/"proc/stat").read_text().splitlines())
        avg = float((root/"proc/loadavg").read_text().split()[0])
        if cores and avg >= 0:
            values["cpu"] = int(100 * avg / cores)
    except (OSError, ValueError, IndexError, OverflowError):
        # Unavailable load must not clear an active alert.
        pass
    try:
        ram = {k: int(v.split()[0]) for line in (root/"proc/meminfo").read_text().splitlines()
               for k, _, v in [line.partition(":")] if k in ("MemTotal", "MemAvailable")}
        if ram["MemTotal"] > 0 and 0 <= ram["MemAvailable"] <= ram["MemTotal"]:
            values["ram"] = 100*(ram["MemTotal"]-ram["MemAvailable"])//ram["MemTotal"]
    except (OSError, ValueError, IndexError, KeyError):
        # Memory and load can be unavailable independently.
        pass
    return values


def backlog(root: Path) -> tuple[int, int] | None:
    """Only scalar counts from the existing scheduler. No claim, DDL or message text."""
    import az_schedule
    directory = root / az_schedule.STATE.relative_to("/")
    dbfile = directory / "tasks.db"
    try:
        if not dbfile.exists():
            return 0, 0
        info = directory.lstat()
        if (directory.is_symlink() or dbfile.is_symlink() or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or not dbfile.is_file()):
            return None
        now = time.time_ns() // 10**9
        with closing(sqlite3.connect(dbfile.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.02)) as db:
            notices = db.execute("SELECT COUNT(*) FROM notice_queue").fetchone()[0]
            due = sum(az_schedule.slot(kind, period, now) > stamp for kind, period, stamp in
                      db.execute("SELECT kind,period,stamp FROM jobs"))
            return due, notices
    except ERRORS:
        return None


def report(root: Path) -> str:
    import az_diagnosis_operations as operations
    values = pressure(root)
    lines = ["Нагрузка сервера"]
    if "cpu" in values:
        lines.append(f"Средняя нагрузка за минуту на ядро · {values['cpu']/100:.2f}")
    if "ram" in values:
        lines.append(f"Занято памяти · {values['ram']}%")
    if not values:
        lines.append("Системные показатели недоступны.")
    waiting = backlog(root)
    if waiting is not None:
        lines.append(f"Ожидают запуска по расписанию · {waiting[0]}\nУведомлений в очереди · {waiting[1]}")
    else:
        lines.append("Очередь временно недоступна.")
    locks = [operations.busy(root, name) for name, _ in operations.LOCKS]
    if None not in locks:
        lines.append(f"Занято блокировок обслуживания · {locks.count(True)} из {len(locks)}")
    lines.append("\nОперации с загрузки сервера за последние 24 часа")
    stats = totals(root)
    if not stats:
        lines.append("Данных пока нет." if stats == {} else "Счётчики временно недоступны.")
    for key, row in (stats or {}).items():
        lines.append(f"\n{SERIES[key]} · {row['count']}\nСреднее {row['average']} мс · "
                     f"95% до {row['p95']} мс · максимум {row['peak']} мс\n"
                     f"Ошибок {row['errors']} · отказов в доступе {row['denied']}")
        if key == "access":
            lines.append(f"Отложено при сверках · {row['deferred']}")
    return "\n".join(lines)
