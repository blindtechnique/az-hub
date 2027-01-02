"""Independent, bounded liveness observations. A missed probe is never proof of withdrawal."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, suppress
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Iterator

import az_identity
import az_nodes as nodes
import az_nodes_portal as portal

Record = dict[str, Any]
INTERVAL = 120
LIFETIME = 86400
STATUS = nodes.CONTROL / "health.json"
OVERVIEW = nodes.CONTROL / "overview.json"
REVISION = nodes.CONTROL / "overview-revision.json"
UNIT = "az-hub-nodes.service"


def migrate_catalog(root: Path) -> None:
    """Relocate only the controller catalogue. Do not acquire a VPN writer during upgrades."""
    with nodes.exclusive(root):
        source = root / nodes.CATALOG
        if not os.path.lexists(source):
            return
        dest = root / nodes.CONTROL
        nodes.require(nodes.agent.transaction_dir(root) == dest)
        nodes.load(root)  # Validates owner, mode, schema and absence of a competing catalogue.
        os.rename(source, dest / source.name)
        nodes.agent.sync_dir(dest)
        nodes.agent.sync_dir(dest.parent)


def prepare(root: Path) -> None:
    """Keep transaction files out of the portable backups and the program directory."""
    with nodes.exclusive(root), nodes.agent.locked(root):
        dest = root / nodes.CONTROL
        dest.mkdir(mode=0o700, exist_ok=True)
        info = dest.lstat()
        nodes.require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o077
                      and info.st_uid == os.geteuid() and dest.resolve() == dest)
        # Re-running after a power cut completes the move without overwriting a journal.
        for path in [*dest.parent.glob("standby-*.json"), dest.parent / "card-move.json"]:
            if not os.path.lexists(path):
                continue
            if path.name.startswith("standby-"):
                az_identity.checked(path.stem[8:])
            old = path.lstat()
            nodes.require(stat.S_ISREG(old.st_mode) and old.st_uid == os.geteuid() and old.st_nlink == 1
                          and not old.st_mode & 0o077 and not os.path.lexists(dest / path.name))
            os.rename(path, dest / path.name)
        nodes.agent.sync_dir(dest)
        nodes.agent.sync_dir(dest.parent)
        nodes.agent.journal(root)
    if os.path.lexists(root / nodes.CATALOG):
        migrate_catalog(root)


def verify(root: Path) -> None:
    """Wait for the actual controller, not an old socket or a successful exec of Python."""
    from az_nodes_gateway import exchange
    expected = nodes.read_private(root / nodes.ENABLED)
    nodes.require(expected == {"server": az_identity.server_id(root)})
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        with suppress(OSError, ValueError, subprocess.SubprocessError):
            status = exchange(root, {"status": True})
            pid = subprocess.check_output(["systemctl", "show", UNIT, "-p", "MainPID", "--value"],
                                          timeout=3, text=True).strip()
            if status["pid"] > 0 and str(status["pid"]) == pid and status["server"] == expected["server"]:
                return
        time.sleep(0.15)
    raise ValueError("Управляющая служба не подтвердила запуск. Проверьте журнал az-hub-nodes.")


def service(root: Path, enable: bool) -> None:
    if root != Path("/") or os.geteuid():
        raise PermissionError
    marker = root / nodes.ENABLED
    data = nodes.load(root)
    if enable:
        import az_move_console as console
        console.owner(root)
        nodes.require(not os.path.lexists(root / portal.RECEIVER))
        prepare(root)
        if not marker.exists():
            nodes.write_private(marker, {"server": data["local"]})
    if marker.exists():
        nodes.require(nodes.read_private(marker) == {"server": data["local"]})
    if not enable:
        marker.unlink(missing_ok=True)
    nodes.agent.sync_dir(marker.parent)
    try:
        subprocess.run(["systemctl", "start" if enable else "stop", UNIT], check=True, timeout=100)
        if enable:
            verify(root)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        if enable:
            marker.unlink(missing_ok=True)
            subprocess.run(["systemctl", "stop", UNIT], timeout=100, check=False)
        raise ValueError("Проверьте управляющую службу") from exc


def fresh(checked: int, now: int) -> bool:
    return -60 <= now - checked < LIFETIME


def health(root: Path) -> Record:
    # No registry inspection or writer lock. Read only the host ID and atomic receipts.
    server = az_identity.server_id(root)
    count = oldest = 0
    now = int(time.time())
    for path in nodes.agent.transaction_dir(root).glob("standby-*.json"):
        try:
            proof = nodes.read_private(path)
        except FileNotFoundError:
            continue  # Concurrent move consumed the receipt.
        checked = proof["checked"]
        nodes.require(proof["route"]["destination"] == server and type(checked) is int and checked > 0)
        if checked > now + 60:
            checked = 1  # Future timestamps cannot establish readiness.
        oldest = min(oldest or checked, checked)
        count += 1
    return dict(server=server, phase=nodes.agent.journal(root)["phase"], count=count, oldest=oldest)


def probe(root: Path, data: Record, server: str) -> Record:
    if server == data["local"]:
        result = health(root)
    else:
        item = data["nodes"][server]
        with nodes.move.pipe.connection(portal.command(root, server, item), portal.Short) as call:
            result = call("health")
    nodes.require(result.keys() == {"server", "phase", "count", "oldest"} and result["server"] == server
                  and result["phase"] in nodes.PHASES and type(result["count"]) is int
                  and type(result["oldest"]) is int and 0 <= result["oldest"] < 2**35
                  and 0 <= result["count"] <= nodes.MAX_CARDS and bool(result["count"]) == bool(result["oldest"]))
    return result


def last(root: Path, data: Record) -> Record:
    try:
        state = nodes.read_private(root / STATUS)
        if state["server"] == data["local"] and type(state["results"]) is dict:
            return state["results"]
    except (ValueError, KeyError, TypeError, OSError):
        return {}
    return {}


def sample(root: Path) -> None:
    data = nodes.load(root)
    previous = last(root, data)

    def check(server: str) -> Record:
        prior = previous.get(server, {})
        try:
            result = probe(root, data, server)
        except Exception:
            return dict(checked=int(time.time()), success=prior.get("success", 0),
                        failures=min(prior.get("failures", 0) + 1, 9999))
        now = int(time.time())
        return dict(checked=now, success=now, failures=0, oldest=result["oldest"], count=result["count"],
                    pending=result["phase"] not in nodes.move.protocol.IDLE)

    servers = nodes.servers(root, data)
    with ThreadPoolExecutor(max_workers=4) as executor:
        results = dict(zip(servers, executor.map(check, servers), strict=True))
    if nodes.load(root)["epoch"] == data["epoch"]:
        nodes.write_private(root / STATUS, dict(server=data["local"], results=results))


def collision(epoch: str, client: str) -> str:
    return nodes.move.protocol.digest([epoch, client])[:32]


def revision(root: Path) -> str:
    try:
        return nodes.read_private(root / REVISION)["id"]
    except FileNotFoundError:
        return ""
    except (OSError, ValueError, KeyError, TypeError):
        return az_identity.new_id()  # Never trust a cache with an unreadable marker.


def invalidate(root: Path) -> None:
    # Do not let a poll started before a move republish its old counters afterwards.
    if (root / nodes.ENABLED).is_file():
        with suppress(OSError, ValueError):
            nodes.write_private(root / REVISION, dict(id=az_identity.new_id()))


def cache_overview(root: Path, data: Record, observed: Record, *, generation: str | None = None) -> None:
    # Only aggregates. Never persist client names, individual counters, IDs or URLs.
    if not (root / nodes.ENABLED).is_file() or nodes.load(root) != data:
        return
    counts = {s: dict(count=len(row["cards"]), issues=row["issues"], phase=row["phase"]) if row else None
              for s, row in observed.items()}
    from collections import Counter
    ids = Counter(c["client"] for r in observed.values() if r for c in r["cards"])
    conflicts = [collision(data["epoch"], k) for k, count in ids.items() if count > 1]
    if len(conflicts) > nodes.MAX_CARDS:
        return
    current = revision(root)
    if generation is not None and current != generation:
        return
    nodes.write_private(root / OVERVIEW, dict(epoch=data["epoch"], revision=current, checked=int(time.time()), conflicts=conflicts,
                                             servers=counts, sums=nodes.totals(list(observed.values()))))


def overview(root: Path, data: Record, scope: nodes.Scope) -> Record:
    if not (root / nodes.ENABLED).is_file():
        return {}
    try:
        view = nodes.read_private(root / OVERVIEW)
        if (view.get("revision") == revision(root) and view["epoch"] == data["epoch"] and 0 <= time.time() - view["checked"] < INTERVAL * 2
                and len(view["conflicts"]) == view["sums"]["conflicts"]
                and set(view["servers"]) == set(nodes.servers(root, data))):
            return dict(checked=view["checked"], servers={s: view["servers"][s] for s in scope.visible},
                        conflicts=view["conflicts"] if scope.owner else [],
                        sums=view["sums"] if scope.owner else {})
    except (OSError, KeyError, TypeError, ValueError):
        return {}
    return {}


def notes(root: Path, data: Record, scope: nodes.Scope, server: str = "", *, details: bool = False) -> list[str]:
    if not (root / nodes.ENABLED).exists():
        return []
    entries = last(root, data)
    now = int(time.time())
    lines = []
    for key in scope.visible:
        if server and key != server:
            continue
        row = entries.get(key, {})
        prefix = "" if server else data["nodes"][key]["name"] + " · "
        if nodes.quarantined(root, key):
            lines.append(prefix + "прежний VPS изолирован. Для возврата нужен чистый узел с новым ID.")
            continue
        if scope.owner:
            import az_recovery_control
            lines.extend(prefix + line for line in az_recovery_control.notes(root, key))
        checked, success = row.get("checked", 0), row.get("success", 0)
        if not checked:
            lines.append(prefix + "ожидается первая проверка")
            continue
        when = time.strftime("%d.%m %H:%M UTC", time.gmtime(success)) if success else "ещё не было"
        if not 0 <= now - checked < 3 * INTERVAL:
            lines.append(prefix + "мониторинг устарел · связь " + when)
        elif row["failures"] >= 2:
            lines.append(prefix + "нет ответа · последняя связь " + when)
        elif server or details:
            lines.append(prefix + "Последняя успешная проверка · " + when)
        if scope.owner and row.get("oldest") and not fresh(row["oldest"], now):
            lines.append(prefix + "проверка резерва устарела · подготовьте заново")
        elif scope.owner and (server or details) and row.get("count"):
            lines.append(prefix + f"Проверок резерва за сутки · {row['count']}")
    return lines


@contextmanager
def polling(root: Path) -> Iterator[None]:
    stop = threading.Event()

    def loop() -> None:
        while not stop.is_set():
            try:
                sample(root)
                from az_nodes_menu import scan
                data = nodes.load(root)
                generation = revision(root)
                cache_overview(root, data, scan(root, data, nodes.scope(root, data, 0)), generation=generation)
            except Exception:
                print("Не удалось обновить состояние VPS", file=sys.stderr, flush=True)
            stop.wait(INTERVAL)

    def copies() -> None:
        import az_recovery_control
        while not stop.is_set():
            try:
                az_recovery_control.tick(root, stop)
            except Exception:
                print("Проверьте журнал аварийных копий", file=sys.stderr, flush=True)
            stop.wait(INTERVAL)

    copier = threading.Thread(target=copies, daemon=True)
    copier.start()
    worker = threading.Thread(target=loop, daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join(timeout=10)
        copier.join(timeout=10)
