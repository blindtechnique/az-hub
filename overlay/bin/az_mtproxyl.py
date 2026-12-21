"""Read the installed MTProxyL manager without sourcing settings or running it.

Adoption pins the verified installation in AZ Hub's own state. The original
manager remains the only writer of proxy settings, credentials and units.
"""
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import dataclass, replace
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import tomllib
from typing import Any

BASE = Path("opt/mtproxyl")
MARKER = Path("var/lib/az-hub/components/mtproxyl.json")
CONFIG = BASE / "mtproxy/telemt.toml"
UNSAFE = "Проверьте владельца, права и тип файлов MTProxyL."
INCOMPLETE = "Не удалось проверить файлы MTProxyL. Проверьте установку и права."
UNSUPPORTED = "Подключить можно штатную службу Telemt в режиме manager с прямым входом MTProxy."
STALE = "Состояние MTProxyL изменилось. Проверьте новый план."
UNIT = re.compile(r"[a-z][a-z0-9-]{2,31}")
VERSION = re.compile(r"v?([0-9]{1,4}(?:\.[0-9]{1,4}){2,3}(?:-custom)?)")
FIELDS = frozenset(("ENGINE_BACKEND", "ENGINE_KIND", "MTPROXYL_MODE", "ENGINE_SERVICE_NAMING",
                    "ENGINE_SERVICE_NAME", "PROXY_MODE", "WEB_ENABLED", "PROXY_PORT",
                    "SELFMASK_ENABLED", "SUPEREXPERT_ENABLED"))


class Refused(ValueError):
    """Only these fixed messages may be sent to a client."""


def present(root: Path) -> bool:
    # Called by the inventory reader. Do not open the configuration here.
    return any(os.path.lexists(root / path) for path in (BASE, MARKER))


def _trusted(path: Path, *, directory: bool = False) -> os.stat_result:
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise Refused(UNSAFE)
    return info


def _read(path: Path, limit: int = 1024 * 1024) -> bytes:
    info = _trusted(path)
    if info.st_size > limit or info.st_nlink != 1:
        raise Refused(UNSAFE)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if os.fstat(fd) != info:
            raise Refused(STALE)
        data = stream.read(limit + 1)
        if len(data) != info.st_size or path.lstat().st_ctime_ns != info.st_ctime_ns:
            raise Refused(STALE)
        return data


def _settings(raw: bytes, *, override: bool = False) -> dict[str, str]:
    result: dict[str, str] = {}
    for line in raw.decode().splitlines():
        key, sep, value = line.partition("=")
        if key not in FIELDS or (override and key != "SELFMASK_ENABLED"):
            continue
        if not sep or key in result:
            raise Refused(INCOMPLETE)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'" if override else "'\""):
            value = value[1:-1]
        elif override or not re.fullmatch(r"[a-zA-Z0-9_-]*", value):
            raise Refused(INCOMPLETE)
        result[key] = value
    return result


def _service(settings: dict[str, str]) -> str:
    if (settings.get("MTPROXYL_MODE") != "manager" or settings.get("ENGINE_KIND") != "telemt"
            or settings.get("ENGINE_BACKEND") != "binary" or settings.get("PROXY_MODE", "mtproto") != "mtproto"
            or settings.get("WEB_ENABLED", "false") != "false" or settings.get("SUPEREXPERT_ENABLED", "false") != "false"):
        raise Refused(UNSUPPORTED)
    style = settings.get("ENGINE_SERVICE_NAMING", "")
    if style in ("standard", ""):
        return "mtproxyl-telemt"
    name = settings.get("ENGINE_SERVICE_NAME", "")
    if style != "random" or not UNIT.fullmatch(name):
        raise Refused("Проверьте имя службы в настройках MTProxyL.")
    return name


def _version(data: bytes) -> str:
    match = VERSION.fullmatch(data.decode().strip())
    if not match:
        raise Refused("Не удалось определить версии MTProxyL и Telemt.")
    return match[1]


def _config(raw: bytes, port: int) -> tuple[int, bool]:
    doc = tomllib.loads(raw.decode())
    server = doc["server"]
    users = doc["access"]["users"]
    tls = doc["general"]["modes"]["tls"]
    if not isinstance(users, dict) or type(tls) is not bool:
        raise Refused(INCOMPLETE)
    listeners = server.get("listeners", [server])
    if (type(server.get("port")) is not int or server["port"] != port or not 1 <= port <= 65535
            or not isinstance(listeners, list) or not listeners
            or any(not isinstance(row, dict) or row.get("transport", "mtproxy") != "mtproxy"
                   or type(row.get("port")) is not int or row["port"] != port for row in listeners)):
        raise Refused("Проверьте порт MTProxy в settings.conf и telemt.toml.")
    return len(users), tls


def _query(root: Path, *args: str) -> str:
    if root != Path("/"):
        raise Refused("Состояние службы доступно только на работающей системе.")
    result = subprocess.run(args, timeout=5, stdin=subprocess.DEVNULL, capture_output=True,
                            check=True, env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    return result.stdout.decode()


def _runtime(root: Path, name: str, port: int) -> str:
    # No host probes for an offline root. A sandboxed worker cannot read
    # another service's /proc/PID/exe. Match systemd, argv and socket cgroup
    # without granting CAP_SYS_PTRACE or running any executable from MTProxyL.
    unit = name + ".service"
    fields = "ActiveState,MainPID,FragmentPath,NeedDaemonReload,ControlGroup,DropInPaths,InvocationID"
    output = _query(root, "/usr/bin/systemctl", "show", "--property=" + fields, unit)
    props = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    pid = props.get("MainPID", "")
    group = "/system.slice/" + unit
    if props.get("ActiveState") != "active" or not re.fullmatch(r"[1-9][0-9]*", pid):
        raise Refused("Служба Telemt не запущена. Проверьте её в MTProxyL.")
    if (props.get("FragmentPath") != "/etc/systemd/system/" + unit or props.get("ControlGroup") != group
            or props.get("NeedDaemonReload") != "no" or props.get("DropInPaths", "")
            or not re.fullmatch("[0-9a-f]{32}", props.get("InvocationID", ""))):
        raise Refused("Не удалось подтвердить штатную службу MTProxyL.")
    proc = root / "proc" / pid
    expected = f"/{BASE}/engine/{name}"
    if ((proc / "cmdline").read_bytes() != f"{expected}\0run\0/{CONFIG}\0".encode()
            or "0::" + group not in (proc / "cgroup").read_text().splitlines()):
        raise Refused("Процесс Telemt не соответствует установке MTProxyL.")
    sockets = _query(root, "/usr/bin/ss", "-Hltn", "--cgroup", f"sport = :{port}").splitlines()
    if not sockets or any("cgroup:" + group not in line.split() for line in sockets):
        raise Refused("Не удалось подтвердить, что TCP-порт принадлежит службе MTProxyL.")
    return props["InvocationID"]


@dataclass(frozen=True)
class Snapshot:
    service: str
    port: int
    revision: str
    summary: str
    invocation: str = ""


def _inspect(root: Path, *, replacement: bytes | None = None) -> Snapshot:
    if root == Path("/") and os.geteuid():
        raise Refused("Для проверки MTProxyL требуются права администратора сервера.")
    for path in ("opt", BASE):
        _trusted(root / path, directory=True)
    base = root / BASE
    raw = _read(base / "settings.conf")
    settings = _settings(raw)
    name = _service(settings)
    for path in (BASE / "engine", CONFIG.parent, "etc/systemd/system"):
        _trusted(root / path, directory=True)
    proxy_port = settings["PROXY_PORT"]
    if not re.fullmatch("[0-9]{1,5}", proxy_port):
        raise Refused("Проверьте порт в настройках MTProxyL.")
    port = int(proxy_port)
    override = base / "selfmask-manager.conf"
    mask = _read(override) if os.path.lexists(override) else b""
    settings.update(_settings(mask, override=True))
    if settings.get("SELFMASK_ENABLED", "false") not in ("true", "false"):
        raise Refused(INCOMPLETE)
    config = _read(root / CONFIG) if replacement is None else replacement
    count, tls = _config(config, port)
    version = _version(_read(base / "version", 80))
    engine = _version(_read(base / "engine/.version", 80))
    binary = _trusted(base / "engine" / name)
    unit = _read(root / f"etc/systemd/system/{name}.service")
    starts = [row.strip() for row in unit.decode().splitlines() if row.lstrip().startswith("ExecStart=")]
    if not binary.st_mode & 0o100 or not binary.st_size or starts != [f"ExecStart=/{BASE}/engine/{name} run /{CONFIG}"]:
        raise Refused("Проверьте путь службы Telemt и её конфигурации.")
    # Pin all settings, including private fields, without storing their values.
    digest = hashlib.sha256()
    for data in (raw, mask, config, unit, version.encode(), engine.encode(),
                 f"{binary.st_ino}:{binary.st_size}:{binary.st_ctime_ns}".encode()):
        digest.update(hashlib.sha256(data).digest())
    selfmask = "включён" if settings.get("SELFMASK_ENABLED") == "true" else "выключен"
    summary = (f"MTProxyL {version} · Telemt {engine}\nСлужба {name} · работает · TCP {port}\n"
               f"Записей доступа · {count}\nFakeTLS · {'включён' if tls else 'выключен'}\nSelfmask · {selfmask}")
    if (base / "settings.conf").stat().st_mode & 0o004:
        summary += "\n\nВнимание · settings.conf допускает чтение другими пользователями. Права сохранятся."
    return Snapshot(name, port, digest.hexdigest(), summary)


def _previous(root: Path) -> str:
    path = root / MARKER
    if not os.path.lexists(path):
        return ""
    _trusted(path.parent, directory=True)
    if _trusted(path).st_mode & 0o077:
        raise Refused(UNSAFE)
    record = json.loads(_read(path, 1024))
    if (not isinstance(record, dict) or record.keys() != {"format", "revision"} or record["format"] != 1
            or not isinstance(record["revision"], str) or not re.fullmatch("[0-9a-f]{64}", record["revision"])):
        raise Refused("Проверьте запись AZ Hub об установке MTProxyL.")
    return record["revision"]


def _check(root: Path, *, confirming: bool = False) -> tuple[Snapshot, str]:
    try:
        info = _inspect(root)
        invocation = _runtime(root, info.service, info.port)
        # A manager outside AZ Hub does not take our lock. Re-read its files
        # after potentially slow systemd queries before publishing a receipt.
        if confirming and info != _inspect(root):
            raise Refused(STALE)
        return replace(info, invocation=invocation), _previous(root)
    except Refused:
        raise
    except subprocess.SubprocessError:
        raise Refused("Не удалось проверить службу и порт MTProxyL.") from None
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise Refused(INCOMPLETE) from None


def _view(info: Snapshot, previous: str) -> dict[str, Any]:
    if previous == info.revision:
        state, note = "managed", "Подключён к AZ Hub · управление пользователями в карточках клиентов"
    elif previous:
        state, note = "changed", "Установка изменилась. Для подключения нужен новый план."
    else:
        state, note = "external", "Установлен отдельно"
    return dict(state=state, text=f"{note}\n\n{info.summary}", can_adopt=state != "managed")


def status(root: Path) -> dict[str, Any]:
    if os.path.lexists(root / MARKER.with_name("mt-users.pending")):
        return dict(state="blocked", text="Завершите az-hub --mtproxyl recover в консоли.", can_adopt=False)
    if not present(root):
        return dict(state="absent", text="MTProxyL не обнаружен.", can_adopt=False)
    try:
        return _view(*_check(root))
    except Refused as exc:
        return dict(state="blocked", text=f"Подключение MTProxyL недоступно.\n{exc}", can_adopt=False)


def _stamp(info: Snapshot, previous: str) -> str:
    # A second confirmation must not overwrite an intervening adoption.
    return hashlib.sha256(f"{info.revision}:{info.invocation}:{previous}".encode()).hexdigest()


def plan(root: Path) -> tuple[dict[str, Any], str]:
    if os.path.lexists(root / MARKER.with_name("mt-users.pending")):
        raise Refused("Сначала завершите az-hub --mtproxyl recover в консоли.")
    info, previous = _check(root)
    view = _view(info, previous)
    if not view["can_adopt"]:
        raise Refused("MTProxyL уже подключён к AZ Hub.")
    text = (view["text"] + "\n\nAZ Hub запомнит установку и будет проверять её состояние. "
            "Настройки, пользователи и ссылки сохранятся. Перезапуска не будет. "
            "Прежние записи останутся в MTProxyL. В карточке клиента их можно привязать отдельно.")
    return dict(text=text), _stamp(info, previous)


def adopt(root: Path, stamp: str, authorize: Callable[[], None] | None = None) -> dict[str, Any]:
    import az_approval
    import az_audit
    if root == Path("/") and os.geteuid():
        raise Refused("Для подключения MTProxyL нужны права администратора сервера.")
    audit = az_audit.console(root, "adopt_mtproxyl") if authorize is None else nullcontext()
    with audit, (root / "run/az-hub-components.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("Дождитесь завершения операции с компонентами.") from None
        if any((root / pending).exists() for pending in
               ("var/lib/az-hub/update/pending.json", "var/lib/az-hub-base-update/pending.json",
                MARKER.with_name("mt-users.pending"))):
            raise Refused("Сначала завершите восстановление AZ Hub или AntiZapret.")
        info, previous = _check(root, confirming=True)
        if previous == info.revision or _stamp(info, previous) != stamp:
            raise Refused(STALE)
        path = root / MARKER
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        _trusted(path.parent, directory=True)
        if authorize is not None:
            authorize()
        az_approval.store(path, json.dumps(dict(format=1, revision=info.revision)))
        return _view(info, info.revision)


def cli(root: Path, action: str) -> None:
    if action == "detach":
        from az_mt_users import detach
        detach(root)
        return
    if action == "recover":
        from az_mt_store import recover
        recover(root)
        return
    if action == "status":
        print(status(root)["text"])
        return
    if action not in ("plan", "adopt"):
        raise Refused("Неизвестная операция MTProxyL.")
    if action == "adopt" and not sys.stdin.isatty():
        raise Refused("Для подключения MTProxyL нужен интерактивный терминал.")
    preview, stamp = plan(root)
    print(preview["text"])
    if action == "plan":
        return
    started = time.monotonic()
    if input("Для подтверждения в течение двух минут введите ПРИНЯТЬ · ").strip() != "ПРИНЯТЬ":
        raise Refused("Отменено.")
    if time.monotonic() - started >= 120:
        raise Refused(STALE)
    print(adopt(root, stamp)["text"])
