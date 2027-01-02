"""Read the opt-in policy for this VPS. Never modify a source profile or a grant."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

PATH = Path("var/lib/az-hub/ingress/policy.json")
DATA = dict[str, Any]
TEST_NETS = tuple(ipaddress.ip_network(n) for n in
                  ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))


def address(text: str, *, v4: bool = False, local: bool = False) -> str:
    if type(text) is not str or "%" in text or len(text) > 45:
        raise ValueError
    ip = ipaddress.ip_address(text)
    if (v4 and ip.version != 4 or ip.is_multicast or ip.is_reserved or ip.is_loopback
            or ip.is_unspecified or getattr(ip, "ipv4_mapped", None)
            or not (local or ip.is_global or any(ip in net for net in TEST_NETS))):
        raise ValueError
    return str(ip)


def validate(policy: DATA) -> None:
    if (type(policy) is not dict or policy.keys() != {"since", "exclude", "relay"}
            or type(policy["since"]) is not int or not 0 <= policy["since"] < 2**35
            or type(policy["exclude"]) is not str):
        raise ValueError
    if policy["exclude"] and address(policy["exclude"], local=True) != policy["exclude"]:
        raise ValueError
    relay = policy["relay"]
    if relay is None:
        return
    if (type(relay) is not dict or relay.keys() - {"managed"} != {"host", "target", "wireguard", "ports"}
            or "managed" in relay and relay["managed"] is not True
            or type(relay["wireguard"]) is not bool or type(relay["target"]) is not str
            or relay["host"] != address(relay["host"], v4=True)
            or relay["target"] and (relay["target"] != address(relay["target"]) or relay["target"] == relay["host"])):
        raise ValueError
    ports = relay["ports"]
    if type(ports) is not dict or ports.keys() != {"wg", "udp", "tcp", "vless"}:
        raise ValueError
    for values in ports.values():
        if (type(values) is not list or len(values) > 32
                or any(type(p) is not int or not 1 <= p <= 65535 for p in values)
                or sorted(set(values)) != values):
            raise ValueError
    if (not any(ports.values()) or set(ports["wg"]) & set(ports["udp"])
            or set(ports["tcp"]) & set(ports["vless"]) or relay["wireguard"] and not ports["wg"]):
        raise ValueError


def read(root: Path) -> DATA:
    path = root / PATH
    if path.parent.resolve() != path.parent:
        raise ValueError
    try:
        parent = path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise ValueError
        info = path.lstat()
    except FileNotFoundError:
        return dict(version=1, revision="", current=dict(since=0, exclude="", relay=None), previous=None)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077
            or info.st_uid != os.geteuid() or info.st_size > 8192):
        raise ValueError
    data = json.loads(path.read_bytes())
    if (type(data) is not dict or data.get("version") != 1
            or data.keys() != {"version", "revision", "current", "previous"}
            or type(data["revision"]) is not str or not re.fullmatch("[0-9a-f]{32}", data["revision"])):
        raise ValueError
    validate(data["current"])
    if data["previous"] is not None:
        validate(data["previous"])
    return data


def relay(root: Path) -> DATA | None:
    try:
        return read(root)["current"]["relay"]
    except (OSError, ValueError, TypeError, KeyError, RecursionError, RuntimeError):
        return None  # The original direct profiles remain available.


def wireguard(root: Path, raw: bytes) -> bytes:
    via = relay(root)
    if not via or not via["wireguard"]:
        return raw
    endpoints = list(re.finditer(rb"(?im)^[ \t]*Endpoint[ \t]*=[ \t]*(\[[0-9a-f:]+\]|[a-z0-9._-]+):(\d{1,5})[ \t]*\r?$", raw))
    if (len(endpoints) != 1 or int(endpoints[0][2]) not in via["ports"]["wg"]
            or len(re.findall(rb"(?im)^[ \t]*Endpoint[ \t]*=", raw)) != 1):
        return raw
    start, end = endpoints[0].span(1)
    return raw[:start] + via["host"].encode("ascii") + raw[end:]
