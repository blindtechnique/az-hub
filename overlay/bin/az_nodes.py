"""Host-local catalogue, per-node grants and bounded, non-secret observations."""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import fcntl
from functools import partial
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any, Iterator

import az_identity
import az_move as agent
import az_move_session as move
import az_registry_traffic

Record = dict[str, Any]
CATALOG = Path("var/lib/az-hub/nodes.json")
CONTROL = CATALOG.parent / "node-control"
ENABLED = CATALOG.parent / "nodes.enabled"
CONTROLLER = CATALOG.parent / "controller-only"
MAX_NODES = 16
MAX_CARDS = 10000
NAME = r"[A-Za-zА-Яа-яЁё0-9][A-Za-zА-Яа-яЁё0-9 ._-]{0,30}"
SSH_KEY = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}"
PHASES = (*move.protocol.IDLE, *move.protocol.SENDING, "incoming", "returning", "restoring")
OBSERVE = move.COMMAND.removesuffix("--paired-v1") + "--observe-v1"


def require(condition: object) -> None:
    if not condition:
        raise ValueError("Проверьте настройки и идентификаторы VPS")


def read_private(path: Path) -> Record:
    from az_bot_reader import unique_fields
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_nlink == 1 and not info.st_mode & 0o077 and info.st_size < 2**20
            and path.resolve(strict=True) == path)
    result = json.loads(path.read_bytes(), object_pairs_hook=unique_fields)
    require(type(result) is dict)
    return result


def write_private(path: Path, data: Record) -> None:
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    require(len(raw) < 2**20)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
            os.replace(tmp, path)
            agent.sync_dir(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


@contextmanager
def exclusive(root: Path) -> Iterator[None]:
    # The directory exists and is protected by the same checks as server-id.
    az_identity.server_id(root)
    folder = root / CATALOG.parent
    require(folder.resolve(strict=True) == folder)
    # Linux flock works on a read descriptor. Only the console creates this
    # file, the persistent service has a read-only mount of the catalogue.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(folder / "nodes.lock", flags)
    except FileNotFoundError:
        fd = os.open(folder / "nodes.lock", flags | os.O_CREAT, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_nlink == 1 and not info.st_mode & 0o077)
        fcntl.flock(fd, fcntl.LOCK_NB | fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def quarantined(root: Path, server: str) -> bool:
    return os.path.lexists(root / CONTROL / ("fenced-" + az_identity.checked(server) + ".json"))


def quarantine(root: Path, server: str) -> None:
    require(server != az_identity.server_id(root) and agent.transaction_dir(root) == root / CONTROL)
    if not quarantined(root, server):
        write_private(root / CONTROL / ("fenced-" + server + ".json"), dict(server=server))


def entry(name: str, peer: move.Peer | None = None, *, observe: bool = False) -> Record:
    return dict(name=name, host=peer.host if peer else "", port=peer.port if peer else 0,
                key=peer.identity.name if peer else "", observe=observe, viewers=[], primary="", portal=False,
                inherit=False, dial="")


def validate(data: Record, local: str) -> None:
    require(data.keys() == {"version", "local", "nodes", "epoch"} and data["version"] == 1
            and data["local"] == local and az_identity.checked(data["epoch"], (4,)))
    items = data["nodes"]
    require(type(items) is dict and local in items and 1 <= len(items) <= MAX_NODES)
    labels, defaults = set(), set()
    for server, item in items.items():
        az_identity.checked(server, (4,))
        require(type(item) is dict and item.keys() == entry("").keys()
                and type(item["portal"]) is bool and not (item["portal"] and (item["observe"] or server == local))
                and re.fullmatch(NAME, item["name"]) and item["name"] == item["name"].strip()
                and item["name"].casefold() not in labels and type(item["observe"]) is bool
                and type(item["port"]) is int and type(item["viewers"]) is list
                and all(type(uid) is int and 0 < uid < 2**52 for uid in item["viewers"]))
        labels.add(item["name"].casefold())
        if server == local:
            require((item["host"], item["port"], item["key"], item["observe"]) == ("", 0, "", False))
        else:
            require(re.fullmatch(SSH_KEY, item["key"])
                    and item["key"] != "known_hosts" and 1 <= item["port"] <= 65535
                    and type(item["host"]) is str and 0 < len(item["host"]) <= 253)
        source = item["primary"]
        require(type(item["inherit"]) is bool and type(item["dial"]) is str)
        if item["inherit"]:
            require(source and source not in defaults)
            defaults.add(source)
        if item["dial"]:
            from az_share_files import public_ip
            require(source and public_ip(item["dial"]) == item["dial"])
        if source != "":
            require(source in items and source != server and not items[source]["primary"]
                    and not item["observe"] and not items[source]["observe"])


def catalog(root: Path) -> Path:
    # Older standalone consoles could write the parent. The sandboxed
    # controller can only replace files inside its private directory.
    legacy = root / CATALOG
    current = root / CONTROL / CATALOG.name
    if os.path.lexists(legacy):
        require(not os.path.lexists(current))
        return legacy
    return current if current.parent.is_dir() else legacy


def load(root: Path) -> Record:
    local = az_identity.server_id(root)
    try:
        data = read_private(catalog(root))
    except FileNotFoundError:
        return dict(version=1, local=local, nodes={local: entry("Этот VPS")}, epoch=local)
    require(type(data.get("nodes")) is dict)
    for item in data["nodes"].values():
        require(type(item) is dict)
        item.setdefault("portal", False)  # Existing pairs never opt in implicitly.
        item.setdefault("inherit", False)
        item.setdefault("dial", "")
    validate(data, local)
    return data


def save(root: Path, data: Record) -> None:
    with exclusive(root):
        save_locked(root, data)


def save_locked(root: Path, data: Record) -> None:
    previous = load(root)
    require(data["epoch"] == previous["epoch"])
    updated = dict(data, epoch=az_identity.new_id())
    validate(updated, previous["local"])
    write_private(catalog(root), updated)
    data["epoch"] = updated["epoch"]


def peer(root: Path, server: str, item: Record) -> move.Peer:
    if managed(item):
        folder = root / CONTROL / "peers" / item["key"]
        return move.Peer(item["host"], item["port"], server, folder / "identity", folder / "known_hosts")
    folder = root / "root/.ssh"
    return move.Peer(item["host"], item["port"], server, folder / item["key"], folder / "known_hosts")


def managed(item: Record) -> bool:
    return bool(re.fullmatch(r"joined-[a-f0-9]{32}", item["key"])) and not item["observe"]


def controller(root: Path) -> bool:
    return os.path.lexists(root / CONTROLLER)


def servers(root: Path, data: Record) -> tuple[str, ...]:
    return tuple(s for s in data["nodes"] if s != data["local"] or not controller(root))


@dataclass(frozen=True)
class Scope:
    actor: int
    owner: bool
    visible: tuple[str, ...]
    epoch: str


def scope(root: Path, data: Record, actor: int) -> Scope:
    from az_bot_reader import grant
    from az_move_console import owner
    credentials = (owner(root), grant(root, actor)) if actor else None
    full = credentials is None or actor == credentials[0][0]
    visible = tuple(k for k in servers(root, data) if full or actor in data["nodes"][k]["viewers"])
    if not visible and not full:
        raise PermissionError
    return Scope(actor, full, visible, move.protocol.digest([data, credentials, visible]))


def links(data: Record, server: str) -> list[str]:
    return [k for k, item in data["nodes"].items()
            if item["primary"] == server or data["nodes"][server]["primary"] == k]


def inventory(root: Path) -> Record:
    """One read of the registry and stats. Never pass on raw records, URLs, IPs or tokens."""
    hub = agent.hub
    groups = hub.load(root / hub.STORE)
    inv = hub.inspect(root, with_peer_keys=True)
    view = hub.cards(inv, groups)
    require(len(view) <= MAX_CARDS)
    stats = az_registry_traffic.traffic(root, dict(profiles=inv["records"]), inv["peer_keys"])
    rows = []
    for key, card in view.items():
        group = groups.get(key, {})
        profiles = card["profiles"]
        amounts = [stats[p["ref"]]["total"] for p in profiles if "total" in stats.get(p["ref"], {})]
        complete = bool(profiles) and not card["missing"] and len(amounts) == len(profiles)
        label = next((name for name in card["names"] if re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", name)), "")
        rows.append(dict(client=az_identity.client_id(key, group), key=key, label=label,
                         total=sum(amounts) if amounts else None, complete=complete, profiles=len(profiles),
                         movable=bool(group and profiles and not card["missing"] and not group.get("deleting"))))
    return dict(version=1, server=az_identity.server_id(root), phase=agent.journal(root)["phase"],
                issues=len(inv["issues"]), cards=rows)


def observation(server: str, value: Record) -> Record:
    require(value.keys() == {"version", "server", "phase", "issues", "cards"}
            and value["version"] == 1 and value["server"] == server and value["phase"] in PHASES
            and type(value["issues"]) is int and value["issues"] >= 0
            and type(value["cards"]) is list and len(value["cards"]) <= MAX_CARDS)
    ids, keys = set(), set()
    for row in value["cards"]:
        require(row.keys() == {"client", "key", "label", "total", "profiles", "movable", "complete"}
                and re.fullmatch("[a-f0-9]{20}", row["key"]) and row["key"] not in keys
                and az_identity.checked(row["client"]) not in ids
                and re.fullmatch(r"[a-zA-Z0-9._-]{0,64}", row["label"])
                and type(row["profiles"]) is int and 0 <= row["profiles"] <= 100000
                and type(row["movable"]) is bool and type(row["complete"]) is bool
                and (row["total"] is None or type(row["total"]) is int and 0 <= row["total"] < 2**96))
        keys.add(row["key"])
        ids.add(row["client"])
    return value


class Reader(move.pipe.Node):
    timeout = 15
    limit = 4 * 1024 * 1024


@contextmanager
def endpoints(root: Path, data: Record, *servers: str, monitor: bool = False) -> Iterator[tuple[move.Node, ...]]:
    """Also works when the controller is neither endpoint. Hold no locks over user input."""
    validate(data, az_identity.server_id(root))
    require(len(set(servers)) == len(servers))
    require(not controller(root) or data["local"] not in servers)
    handles = {}
    with ExitStack() as stack:
        for server in sorted(servers):
            item = data["nodes"][server]
            require(not quarantined(root, server))
            if item["observe"] and not monitor:
                raise PermissionError
            if server == data["local"]:
                stack.enter_context(agent.paired_lock(root))
                call = partial(agent.paired_request, root)
            else:
                command = peer(root, server, item).command()
                if item["observe"]:
                    command[-1] = OBSERVE
                call = stack.enter_context(move.pipe.connection(command, Reader if monitor else move.pipe.Node))
            require(call("status")["server"] == server)
            handles[server] = call
        yield tuple(handles[k] for k in servers)


def read_node(root: Path, data: Record, server: str) -> Record:
    with endpoints(root, data, server, monitor=True) as (call,):
        return observation(server, call("inventory"))


def totals(replies: list[Record | None]) -> Record:
    # Polls can straddle a move. Do not decide which copy is current, or turn a missing node into zero.
    rows = [r for result in replies if result for r in result["cards"]]
    counts = Counter(r["client"] for r in rows)
    usable = [r["total"] for r in rows if counts[r["client"]] == 1 and r["total"] is not None]
    partial = len(rows) != len(usable) or any(not r["complete"] for r in rows) or any(
        not result or result["issues"] or result["phase"] not in move.protocol.IDLE for result in replies)
    return dict(count=len(counts), total=sum(usable) if usable or not rows and not partial else None,
                partial=partial, conflicts=sum(n > 1 for n in counts.values()))
