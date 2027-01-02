"""Dedicated stream master. Never include, edit, reload or stop the system nginx."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import time
from typing import Any

from az_nodes_keys import require, sync_dir

Record = dict[str, Any]
UNIT = "az-hub-relay.service"
SERVICE = Path("etc/systemd/system") / UNIT
BASE = Path("var/lib/az-hub-relay")
CONF = Path("etc/az-hub-relay/stream.conf")
MODULE = Path("usr/lib/nginx/modules/ngx_stream_module.so")
NGINX = "/usr/sbin/nginx"
SYSTEMCTL = "/usr/bin/systemctl"
PREFIX = "# az-hub-relay-v1 "
PROTOCOL = {"tcp": "tcp", "udp": "udp", "wg": "udp", "vless": "tcp", "mt": "tcp"}
TEMPLATE = f"""[Unit]
Description=AZ Hub nginx-stream relay
After=network.target

[Service]
Type=simple
DynamicUser=yes
RuntimeDirectory=az-hub-relay
RuntimeDirectoryMode=0700
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ExecStartPre={NGINX} -e stderr -t -q -c /{CONF}
ExecStart={NGINX} -e stderr -c /{CONF}
ExecReload=/bin/kill -HUP $MAINPID
KillSignal=SIGQUIT
Restart=on-failure

[Install]
WantedBy=multi-user.target
""".encode()


class Refused(ValueError):
    """Only these public codes may cross the SSH boundary."""


def ip(value: str) -> str:
    require(type(value) is str)
    parsed = ipaddress.IPv4Address(value)
    require(str(parsed) == value and not (parsed.is_loopback or parsed.is_link_local
            or parsed.is_reserved or parsed.is_multicast or parsed.is_unspecified))
    return value


def sockets(ports: Record) -> set[tuple[str, int]]:
    require(type(ports) is dict and ports.keys() <= PROTOCOL.keys() | {"mt_to"})
    if "mt_to" in ports:
        require("mt" in ports and type(ports["mt_to"]) is int and 1 <= ports["mt_to"] <= 65535)
    result: set[tuple[str, int]] = set()
    for key, numbers in ports.items():
        if key == "mt_to":
            continue
        require(type(numbers) is list and 0 < len(numbers) <= (1 if key == "mt" else 32)
                and all(type(n) is int and 1 <= n <= 65535 for n in numbers)
                and sorted(set(numbers)) == numbers)
        for port in numbers:
            pair = PROTOCOL[key], port
            if pair in result:
                raise Refused("overlap")
            result.add(pair)
    return result


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def trusted(path: Path, *, private: bool = True) -> bytes:
    info = path.lstat()
    parent = path.parent.stat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
            and info.st_nlink == 1 and info.st_uid == parent.st_uid == os.geteuid()
            and not parent.st_mode & 0o022 and not info.st_mode & (0o077 if private else 0o022)
            and info.st_size < 65536)
    return path.read_bytes()


def atomic(path: Path, data: bytes, previous: bytes | None, *, private: bool = True) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), 0o600 if private else 0o644)
            os.fsync(out.fileno())
            if previous is None:
                os.link(tmp, path)
                tmp.unlink()
            else:
                require(trusted(path, private=private) == previous)
                os.replace(tmp, path)
            sync_dir(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def config(state: Record) -> bytes:
    require(state.keys() == {"server", "revision", "target", "ports", "previous"}
            and re.fullmatch("[a-f0-9-]{36}", state["server"])
            and re.fullmatch("[a-f0-9]{32}", state["revision"]))
    if state["previous"] is not None:
        sockets(state["previous"])
    pairs = sorted(sockets(state["ports"]))
    target = ip(state["target"]) if state["target"] else ""
    require(target or not pairs and state["previous"] is None)
    lines = [PREFIX + json.dumps(state, sort_keys=True, separators=(",", ":")),
             f"load_module /{MODULE};", "daemon off;", "worker_processes 1;",
             "pid /run/az-hub-relay/nginx.pid;", "error_log stderr warn;",
             "events { worker_connections 4096; }", "stream {",
             "    proxy_connect_timeout 8s;", "    proxy_timeout 1h;",
             "    server {", f"        listen unix:/run/az-hub-relay/{state['revision']};",
             f"        return '{state['revision']}';", "    }"]
    for proto, number in pairs:
        suffix = " udp" if proto == "udp" else ""
        dest = state["ports"].get("mt_to", number) if proto == "tcp" and state["ports"].get("mt") == [number] else number
        lines += ["    server {", f"        listen 0.0.0.0:{number}{suffix};",
                  f"        proxy_pass {target}:{dest};", "    }"]
    return ("\n".join([*lines, "}", ""])).encode()


def run(*args: str) -> str:
    return subprocess.run(args, timeout=9, check=True, capture_output=True, text=True,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}).stdout


def verify_service(root: Path) -> None:
    if trusted(root / SERVICE, private=False) != TEMPLATE:
        raise Refused("foreign")
    if root == Path("/"):
        fields = run(SYSTEMCTL, "show", UNIT, "-p", "FragmentPath,DropInPaths,NeedDaemonReload,ControlGroup")
        values = dict(row.split("=", 1) for row in fields.splitlines() if "=" in row)
        if (values.get("FragmentPath") != "/" + str(SERVICE) or values.get("DropInPaths") != ""
                or values.get("NeedDaemonReload") != "no"
                or values.get("ControlGroup", "") not in ("", "/system.slice/" + UNIT)):
            raise Refused("foreign")


def read(root: Path, server: str) -> Record:
    verify_service(root)
    raw = trusted(root / CONF, private=False)
    try:
        state = json.loads(raw.splitlines()[0].decode().removeprefix(PREFIX))
        require(state["server"] == server and raw == config(state))
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as exc:
        raise Refused("foreign") from exc
    return state


def occupied(output: str) -> tuple[set[tuple[str, int]], set[tuple[str, int]]]:
    ours, foreign = set(), set()
    for row in output.splitlines():
        fields = row.split()
        if not fields:
            continue
        require(len(fields) >= 6 and fields[0] in ("tcp", "udp"))
        pair = fields[0], int(fields[4].rsplit(":", 1)[1])
        (ours if "cgroup:/system.slice/" + UNIT in fields else foreign).add(pair)
    return ours, foreign


def listeners() -> tuple[set[tuple[str, int]], set[tuple[str, int]]]:
    return occupied(run("/usr/bin/ss", "-Hlnut", "--cgroup"))


def ready(state: Record) -> bool:
    # A successful kill -HUP alone proves nothing about the new workers.
    with socket.socket(socket.AF_UNIX) as probe:
        probe.settimeout(0.35)
        try:
            probe.connect("/run/az-hub-relay/" + state["revision"])
            return probe.recv(64) == state["revision"].encode() and listeners()[0] == sockets(state["ports"])
        except OSError:
            return False


def preflight(root: Path, new: Record, record: Record) -> None:
    pairs = sockets(new["ports"])
    if ("tcp", record["port"]) in pairs or ("tcp", 22) in pairs:
        raise Refused("ssh")
    if root != Path("/"):
        return
    if pairs:
        addresses = json.loads(run("/usr/sbin/ip", "-j", "-4", "addr", "show"))
        if any(a["local"] == new["target"] for device in addresses for a in device["addr_info"]):
            raise Refused("loop")
        busy = pairs & listeners()[1]
        if busy:
            proto, port = sorted(busy)[0]
            raise Refused(f"busy-{proto}-{port}")
    with tempfile.NamedTemporaryFile(dir=root / CONF.parent) as tmp:
        tmp.write(config(new))
        tmp.flush()
        run(NGINX, "-e", "stderr", "-t", "-q", "-c", tmp.name)


def reload_checked(state: Record) -> None:
    run(SYSTEMCTL, "reload", UNIT)
    for _ in range(45):
        if ready(state):
            return
        time.sleep(0.1)
    raise Refused("health")


def commit(root: Path, before: Record, after: Record) -> None:
    old, new = config(before), config(after)
    path = root / CONF
    verify_service(root)
    atomic(path, new, old, private=False)
    try:
        reload_checked(after)
        require(read(root, after["server"]) == after)
    except Exception as exc:
        try:
            atomic(path, old, new, private=False)
            reload_checked(before)
        except Exception as failure:
            raise Refused("uncertain") from failure
        raise Refused("restored") from exc


def operate(root: Path, record: Record, request: Record) -> Record:
    state = read(root, record["server"])
    require(state["target"] in ("", record["target"]))
    view = dict(revision=state["revision"], ports=state["ports"], previous=state["previous"],
                ready=ready(state) if root == Path("/") else True)
    if request == {"op": "status"}:
        return view
    require(request.keys() == {"op", "ports", "revision", "expires", "proof"}
            and request["op"] in ("preview", "apply") and type(request["expires"]) is int
            and 0 < request["expires"] - int(time.time()) <= 125)
    if request["revision"] != view["revision"]:
        raise Refused("stale")
    ports = request["ports"]
    sockets(ports)
    proof = digest([record["tag"], state, ports, request["expires"]])
    after = dict(state, target=record["target"], revision=proof[:32],
                 ports=ports, previous=state["ports"] if ports != state["ports"] else state["previous"])
    preflight(root, after, record)
    if request["op"] == "preview":
        return dict(proof=proof)
    require(request["proof"] == proof)
    commit(root, state, after)
    return dict(revision=after["revision"], ports=ports, previous=after["previous"], ready=True)
