"""MTProxyL manager files. Only change generated records, never run vendor shell."""
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time
import tomllib
from typing import Any

import az_mt_telemt as engine
import az_paths
import az_mtproxyl as proxy
from az_mtproxyl import Refused
from az_registry_inventory import fingerprint

DB = proxy.BASE / "secrets.conf"
BINDINGS = proxy.MARKER.with_name("mt-users.json")
REFERENCES = "mt-references.json"
HINTS = az_paths.REL / REFERENCES
PENDING = BINDINGS.with_suffix(".pending")
POLICIES = BINDINGS.with_name("mt-policies.json")
FILES = (DB, proxy.CONFIG, BINDINGS, proxy.MARKER, POLICIES)
# VLESS also journals ordinary ACL changes. They block MTProxyL writes,
# but cannot change a verified proxy grant on their own.
SHARED_UPDATES = ("var/lib/az-hub/update/pending.json", "var/lib/az-hub-base-update/pending.json",
                  "var/lib/az-awg2-update/pending.json", "var/lib/az-hub/recovery/state.json",
                  "etc/amnezia/amneziawg/.restore-in-progress")
UPDATES = (*SHARED_UPDATES, "etc/antizapret-vless/pending.json")
BUSY = "MTProxyL занят. Повторите после завершения операции."
ACTIVE = "Есть активные подключения. Повторите после отключения пользователя."
RECOVER = "Изменение не завершено. Проверьте az-hub --mtproxyl recover в консоли."
DRIFT = "Настройки MTProxyL изменились. Проверьте установку в компонентах."
INVALID = "Проверьте пользователей MTProxyL и конфигурацию Telemt."
OWNER = "Этот доступ изменён в MTProxyL. Проверьте его и привяжите заново."
LABEL = re.compile(r"[A-Za-z0-9_-]{1,32}")
GENERATED = re.compile(r"az_[0-9a-f]{16}")
NAMED = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,31}")
HEX = re.compile(r"[0-9a-f]{16}")
Rows = dict[str, dict[str, Any]]


def paths_for(info: proxy.Snapshot) -> tuple[Path, ...]:
    return (DB, info.config, *FILES[2:])


def _unlock(path: Path, owner: os.stat_result, *, stale: bool = False) -> None:
    """Release only our own manager lock, including after an interrupted job."""
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not os.path.samestat(owner, os.fstat(fd)) or owner.st_mode & 0o077:
            raise Refused(BUSY)
        if set(os.listdir(fd)) != {"cmd", "pid"} or proxy._read(path / "cmd", 32) != b"az-hub\n":
            raise Refused(BUSY)
        pid = proxy._read(path / "pid", 32)
        if stale:
            if not re.fullmatch(rb"[1-9][0-9]{0,8}\n", pid):
                raise Refused(BUSY)
            try:
                os.kill(int(pid), 0)  # Existence check only, no signal.
            except ProcessLookupError:
                pass
            else:
                raise Refused(BUSY)
        elif pid != f"{os.getpid()}\n".encode():
            raise Refused(BUSY)
        for item in ("cmd", "pid"):
            os.unlink(item, dir_fd=fd)
        if not os.path.samestat(owner, path.lstat()):
            raise Refused(BUSY)
        path.rmdir()
    finally:
        os.close(fd)


@contextmanager
def locked(root: Path, *, vendor: bool, recovering: bool = False, read_only: bool = False) -> Iterator[None]:
    # The upstream CLI serializes writes via mkdir + a PID, not flock.
    updates = SHARED_UPDATES if read_only and not (vendor or recovering) else UPDATES
    path = root / "run/mtproxyl.lock"
    with (root / "run/az-hub-components.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if recovering and os.path.lexists(path):
                _unlock(path, proxy._trusted(path, directory=True), stale=True)
            if not recovering and os.path.lexists(root / PENDING):
                raise Refused(RECOVER)
            if vendor:
                path.mkdir(mode=0o700)
            elif os.path.lexists(path):
                raise Refused(BUSY)
        except (FileExistsError, BlockingIOError):
            raise Refused(BUSY) from None
        if vendor:
            owner = path.lstat()
            try:
                with (path / "pid").open("x") as output:
                    output.write(f"{os.getpid()}\n")
                with (path / "cmd").open("x") as output:
                    output.write("az-hub\n")
            except OSError:
                if os.path.samestat(owner, path.lstat()):
                    (path / "cmd").unlink(missing_ok=True)
                    (path / "pid").unlink(missing_ok=True)
                    path.rmdir()
                raise
        try:
            if any(os.path.lexists(root / p) for p in updates):
                raise Refused(BUSY)
            yield
        finally:
            if vendor:
                _unlock(path, owner)


@dataclass(frozen=True)
class Record:
    line: int
    values: list[str]

    @property
    def enabled(self) -> bool:
        return self.values[3] == "true"

    @property
    def identity(self) -> str:
        return fingerprint(*self.values[:3])

    def plain(self) -> bool:
        return self.values[4:] == ["0", "0", "0", "0", "", "", ""]


def parse(raw: str, config: dict[str, Any]) -> dict[str, Record]:
    rows: dict[str, Record] = {}
    seen: set[str] = set()
    for i, line in enumerate(raw.splitlines()):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.split("|")
        if (len(parts) < 4 or len(parts) > 11 or not LABEL.fullmatch(parts[0])
                or not re.fullmatch("[a-fA-F0-9]{32}", parts[1]) or parts[1].lower() in seen
                or parts[0] in rows or parts[3] not in ("true", "false")):
            raise Refused(INVALID)
        seen.add(parts[1].lower())
        rows[parts[0]] = Record(i, parts)
    if {n: r.values[1] for n, r in rows.items() if r.enabled} != config["access"]["users"]:
        raise Refused(INVALID)
    return rows


def bindings(data: str | None) -> Rows:
    if data is None:
        return {}
    result = json.loads(data)
    if not isinstance(result, dict):
        raise Refused(INVALID)
    clients: set[str] = set()
    for name, row in result.items():
        if (not LABEL.fullmatch(name) or not isinstance(row, dict)
                or set(row) - {"grants", "named"} != {"client", "identity", "owned", "id"}
                or type(row["owned"]) is not bool or not HEX.fullmatch(row["id"])
                or not re.fullmatch("[0-9a-f]{64}", row["identity"])
                or "named" in row and (row["named"] is not True or not row["owned"] or not NAMED.fullmatch(name))
                or row["owned"] and not (row.get("named") or GENERATED.fullmatch(name))
                or not isinstance(row["client"], str) or row["client"] in clients):
            raise Refused(INVALID)
        grants = row.get("grants", {})
        if not isinstance(grants, dict) or set(grants) - {"menu", "page"} or (grants and not row["client"]):
            raise Refused(INVALID)
        for value in grants.values():
            if (not isinstance(value, dict) or set(value) != {"host", "nonce", "proof"}
                    or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", value["host"])
                    or not HEX.fullmatch(value["nonce"]) or not re.fullmatch("[0-9a-f]{64}", value["proof"])):
                raise Refused(INVALID)
        if row["client"]:
            import az_identity
            clients.add(az_identity.checked(row["client"]))
    return result


def _pin(name: str, row: dict[str, Any]) -> str:
    # A new binding always has a new id, even for the same card and user.
    return fingerprint("mt-policy-v1", name, row["id"], row["client"], row["identity"])


def with_policy(data: str | None, raw: str | None) -> Rows:
    rows = bindings(data)
    if raw is None:
        return rows
    settings = json.loads(raw)
    if not isinstance(settings, dict):
        raise Refused(INVALID)
    for pin, policy in settings.items():
        if (not re.fullmatch("[0-9a-f]{64}", pin) or not isinstance(policy, dict)
                or set(policy) != {"card", "state"} or policy["state"] not in ("follow", "held", "manual")
                or not isinstance(policy["card"], str) or not re.fullmatch("[0-9a-f]{20}", policy["card"])):
            raise Refused(INVALID)
    for name, row in rows.items():
        if row["owned"] and row["client"] and (match := settings.get(_pin(name, row))):
            row["policy"] = match
    return rows


def serialize(rows: Rows) -> tuple[str, str | None]:
    # Preserve the binding format for old builds, page readers and recovery.
    data = {n: {k: v for k, v in row.items() if k != "policy"} for n, row in rows.items()}
    settings = {_pin(n, row): row["policy"] for n, row in rows.items() if "policy" in row}
    return json.dumps(data, sort_keys=True), json.dumps(settings, sort_keys=True) if settings else None


def reference(client: str, name: str, identity: str) -> str:
    """A recovery hint cannot act as a grant, ownership marker or Telemt credential."""
    return fingerprint("mt-reference-v1", client, name, identity)


def export_references(root: Path) -> list[str]:
    if os.path.lexists(root / PENDING):
        raise Refused(RECOVER)
    data = read(root, BINDINGS)
    result = [reference(row["client"], name, row["identity"])
              for name, row in bindings(data).items() if row["client"]]
    if os.path.lexists(root / PENDING) or data != read(root, BINDINGS):
        raise Refused(BUSY)
    return sorted(result)


def references(path: Path) -> frozenset[str]:
    if not os.path.lexists(path):
        return frozenset()
    values = json.loads(proxy._read(path))
    if (not isinstance(values, list) or not values or len(values) > 10000
            or not all(isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v) for v in values)
            or values != sorted(set(values))):
        raise Refused(INVALID)
    return frozenset(values)


def edit_toml(raw: str, config: dict[str, Any], name: str, secret: str | None, *, named: bool = False) -> str:
    """Restrict the TOML diff to one access key and the manager's display list."""
    if not (NAMED if named else GENERATED).fullmatch(name):
        raise Refused(INVALID)
    # Never discard vendor rules (including manually added quotas and expiry).
    for section, table in config["access"].items():
        if section != "users" and isinstance(table, dict) and name in table:
            raise Refused(OWNER)
    users = dict(config["access"]["users"])
    shown = config["general"]["links"]["show"]
    if not isinstance(shown, list) or set(shown) != users.keys() or len(shown) != len(users):
        raise Refused(INVALID)
    labels = [x for x in shown if x != name]
    if secret is None:
        users.pop(name)
        if not users:
            raise Refused("Нельзя выключить последнюю активную запись MTProxyL.")
    else:
        users[name] = secret
        labels.append(name)
    section = ""
    output = []
    for line in raw.splitlines(keepends=True):
        if line.strip().startswith("["):
            section = line.strip()
        if section == "[general.links]" and re.fullmatch(r"show\s*=\s*\[[^\]]*\]", line.strip()):
            line = "show = " + json.dumps(labels) + "\n"
        if section == "[access.users]":
            if secret is None and re.fullmatch(rf'{name}\s*=\s*"[A-Fa-f0-9]{{32}}"', line.strip()):
                continue
            if line.strip() == section and secret is not None:
                line = line.rstrip("\n") + f'\n{name} = "{secret}"\n'
        output.append(line)
    target = "".join(output)
    goal = dict(config, access=dict(config["access"], users=users),
                general=dict(config["general"], links=dict(config["general"]["links"], show=labels)))
    if tomllib.loads(target) != goal:
        raise Refused(INVALID)
    return target


def edit(db: str, raw: str, name: str, op: str, *, named: bool = False) -> tuple[str, str]:
    config = tomllib.loads(raw)
    rows = parse(db, config)
    lines = db.splitlines(keepends=True)
    secret: str | None = None
    if op == "create":
        if name in rows:
            raise Refused(proxy.STALE)
        secret = secrets.token_hex(16)
        db = db + ("\n" if db and not db.endswith("\n") else "")
        db += f"{name}|{secret}|{int(time.time())}|true|0|0|0|0|||\n"
    else:
        row = rows[name]
        if not row.plain():
            raise Refused(OWNER)
        if op == "delete":
            lines.pop(row.line)
        elif op in ("enable", "disable"):
            row.values[3] = "true" if op == "enable" else "false"
            if op == "enable":
                secret = row.values[1]
            lines[row.line] = "|".join(row.values) + "\n"
        else:
            raise Refused(INVALID)
        db = "".join(lines)
        if op == "delete" and not row.enabled:
            return db, raw
    updated = edit_toml(raw, config, name, secret, named=named)
    parse(db, tomllib.loads(updated))
    return db, updated


def read(root: Path, path: Path) -> str | None:
    full = root / path
    if path in (BINDINGS, POLICIES) and not os.path.lexists(full):
        return None
    if path not in (proxy.CONFIG, proxy.DOCKER_CONFIG) and proxy._trusted(full).st_mode & 0o077:
        raise Refused(proxy.UNSAFE)
    return proxy._read(full, 6 << 20 if path == PENDING else 1 << 20).decode()


def replace(path: Path, value: str | None) -> None:
    if value is None:
        path.unlink()
    else:
        mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o600
        if mode not in (0o600, 0o640, 0o644) or len(value.encode()) > 1 << 20:
            raise Refused(proxy.UNSAFE)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            tmp = Path(out.name)
            try:
                out.write(value.encode())
                out.flush()
                if path.exists() and path.stat().st_gid != os.getegid():
                    os.fchown(out.fileno(), -1, path.stat().st_gid)
                os.fchmod(out.fileno(), mode)
                os.fsync(out.fileno())
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def wait(root: Path, info: proxy.Snapshot, data: str) -> Rows:
    config = tomllib.loads(data)
    deadline = time.monotonic() + 6
    while True:
        try:
            if engine.applied(root, info, config):
                return engine.users(root, info, config)
        except Refused:
            if time.monotonic() >= deadline:
                raise
        if time.monotonic() >= deadline:
            raise Refused("Telemt не подтвердил применение изменений.")
        time.sleep(0.2)


def finish(root: Path) -> None:
    path = root / PENDING
    path.unlink()
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def rollback(root: Path) -> None:
    # Never overwrite concurrent out-of-band changes, even during recovery.
    data = json.loads(read(root, PENDING) or "")
    old, checks = data["old"], data["new"]
    # An interrupted transaction from before optional card policies has four entries.
    if len(old) not in (4, len(FILES)) or len(checks) != len(old):
        raise Refused(RECOVER)
    info = proxy._inspect(root, replacement=old[1].encode())
    paths = paths_for(info)[:len(old)]
    docker = data.get("docker")
    if info.service == proxy.DOCKER:
        import az_mt_docker
        if not isinstance(docker, dict) or docker.get("file") != az_mt_docker.identity(root / info.config):
            raise Refused(DRIFT)
    elif docker is not None:
        raise Refused(DRIFT)
    if info.revision != json.loads(old[3])["revision"]:
        raise Refused(DRIFT)
    invocation = proxy._runtime(root, info.service, info.port)
    current = [read(root, name) for name in paths]
    for i, current_value in enumerate(current):
        if i == 1 and docker and fingerprint(current_value) == docker["padded"]:
            continue
        if current_value != old[i] and fingerprint(current_value) != checks[i]:
            raise Refused(DRIFT)
    # Restore the mounted TOML before releasing the journal. A stale Docker
    # mount or an unconfirmed reload must leave the undo record in place.
    for i, name in enumerate(paths):
        if old[i] != current[i]:
            if read(root, name) != current[i]:
                raise Refused(DRIFT)
            if i == 1 and docker:
                az_mt_docker.publish(root / name, current[i] or "", old[i], docker["file"])
            else:
                replace(root / name, old[i])
    checked, previous = proxy._check(root, confirming=True)
    if previous != info.revision or checked.revision != previous:
        raise Refused(DRIFT)
    # Recovery may itself have stopped between restoring the file and HUP.
    if docker and (current[1] != old[1] or not engine.applied(root, checked, tomllib.loads(old[1]))):
        az_mt_docker.reload_config(root, info.port, invocation)
    wait(root, checked, old[1])
    finish(root)


def recover(root: Path) -> None:
    import az_audit
    if root == Path("/") and os.geteuid():
        raise Refused(proxy.UNSAFE)
    try:
        with locked(root, vendor=True, recovering=True):
            if not os.path.lexists(root / PENDING):
                print("Нет незавершённых изменений MTProxyL.")
                return
            with az_audit.console(root, "mt-recover"):
                rollback(root)
        print("Прежние записи MTProxyL восстановлены.")
    except Refused:
        raise
    except (OSError, KeyError, TypeError, ValueError, AttributeError):
        raise Refused(RECOVER) from None


def commit(root: Path, info: proxy.Snapshot, old: list[str | None], db: str,
           config: str, links: Rows, authorize: Callable[[], None], verify: Callable[[], None],
           *, existing: Rows, expected_link: tuple[str, str] | None = None) -> Rows:
    import az_approval
    # Persist a bounded undo record, root-only and only for the transaction.
    planned = proxy._inspect(root, replacement=config.encode())
    previous = tomllib.loads(old[1] or "")
    removed = previous["access"]["users"].keys() - tomllib.loads(config)["access"]["users"].keys()
    receipt = json.dumps(dict(format=1, revision=planned.revision))
    saved, policies = serialize(links)
    new = [db, config, saved, receipt, policies]
    paths = paths_for(info)
    if (proxy._check(root, confirming=True) != (info, info.revision)
            or [read(root, f) for f in paths] != old or os.path.lexists(root / PENDING)):
        raise Refused(proxy.STALE)
    length = 4 if old[4] is None and policies is None else len(FILES)
    undo: dict[str, Any] = dict(old=old[:length], new=[fingerprint(x) for x in new[:length]])
    if info.service == proxy.DOCKER:
        import az_mt_docker
        undo["docker"] = az_mt_docker.journal(root / info.config, old[1] or "", config)
    pending = json.dumps(undo, ensure_ascii=False)
    if len(pending.encode()) > 6 << 20:
        raise Refused(INVALID)
    authorize()
    az_approval.store(root / PENDING, pending)
    try:
        for i, name in enumerate(paths):
            if i == 2:
                # The watcher must publish the new access table before we acknowledge it.
                current = wait(root, info, config)
                if any(current.get(name, {}).get("link") != item["link"]
                       for name, item in existing.items() if name not in removed):
                    raise Refused(DRIFT)
                if expected_link and current.get(expected_link[0], {}).get("link") != expected_link[1]:
                    raise Refused(DRIFT)
            if new[i] != old[i]:
                if name == info.config and removed:
                    # Check after persisting the manager's DB, immediately before
                    # the only write that can withdraw a live Telemt credential.
                    online = engine.users(root, info, previous)
                    if any(online[n]["connections"] for n in removed):
                        raise Refused(ACTIVE)
                if read(root, name) != old[i]:
                    raise Refused(proxy.STALE)
                authorize()
                if name == proxy.DOCKER_CONFIG:
                    if proxy._runtime(root, info.service, info.port) != info.invocation:
                        raise Refused(proxy.STALE)
                    authorize()
                    az_mt_docker.publish(root / name, old[1] or "", config, undo["docker"]["file"])
                    authorize()
                    az_mt_docker.reload_config(root, info.port, info.invocation)
                else:
                    replace(root / name, new[i])
        now, pin = proxy._check(root, confirming=True)
        if (pin != planned.revision or now.revision != pin or now.invocation != info.invocation
                or [read(root, f) for f in paths] != new):
            raise Refused(proxy.STALE)
        verify()
    except Exception as exc:
        try:
            rollback(root)
        except Exception:
            raise Refused(RECOVER) from None
        if isinstance(exc, Refused) and str(exc) == ACTIVE:
            raise
        raise Refused("Изменения не применены. Прежние записи MTProxyL восстановлены.") from None
    finish(root)
    return current
