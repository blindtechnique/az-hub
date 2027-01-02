"""Bind a recovery approval to the existing VPN hosts and HTTPS origins, never to bearer URLs."""
from __future__ import annotations

import base64
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
from typing import Any
from urllib.parse import urlsplit

import az_move as agent

Record = dict[str, Any]


def ipv4(text: str) -> str:
    ip = ipaddress.IPv4Address(text)
    agent.require(not (ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local
                       or ip.is_reserved) and str(ip) == text, "Нужен выделенный адрес IPv4")
    return str(ip)


def hostname(value: str) -> str:
    host = value.rstrip(".").lower()
    if re.fullmatch(r"[0-9.]+", host):
        return ipv4(host)
    agent.require(0 < len(host) <= 253 and all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in host.split(".")), "Проверьте адрес VPN")
    return host


def allocation(text: str) -> str:
    """A single floating address, or explicit destinations for separate HTTPS/VPN records."""
    if "=" not in text:
        return ipv4(text.strip())
    pairs: dict[str, str] = {}
    for pair in text.split(","):
        host, _, target = pair.partition("=")
        name = hostname(host.strip())
        agent.require(name not in pairs and len(pairs) < 16)
        pairs[name] = ipv4(target.strip())
    return ",".join(f"{host}={ip}" for host, ip in sorted(pairs.items()))


def targets(origins: Record, allocation_text: str) -> dict[str, str]:
    rule = allocation(allocation_text)
    entries = dict(p.split("=") for p in rule.split(",")) if "=" in rule else {}
    result: dict[str, str] = {}
    for host in sorted(set(origins["vpn"]) | {pair.split(":")[0] for pair in origins["https"]}):
        agent.require(not entries or host in entries, "Для адреса нет назначения на резерве")
        ip = entries.get(host, rule)
        agent.require(not re.fullmatch(r"[0-9.]+", host) or host == ip,
                      "Для профиля с IPv4 нужен перенос именно этого адреса")
        result[host] = ip
    agent.require(result)
    return result


def origins(root: Path, payload: Record) -> Record:
    hosts: set[str] = set()
    https: set[str] = set()

    def web(base: str) -> None:
        if base:
            url = urlsplit(base)
            agent.require(url.scheme == "https" and url.hostname and not url.username
                          and not url.password and url.port != 0, "Проверьте базовый URL подписки")
            https.add(hostname(url.hostname or "") + ":" + str(url.port or 443))

    web(payload["page"])
    if payload["names"]:
        cfg = json.loads((root / agent.vless.STATE).read_bytes())
        hosts.add(hostname(cfg["host"]))
        web(cfg.get("base", ""))
        if cfg.get("tls_port"):
            https.add(hostname(urlsplit(cfg["base"]).hostname or "") + ":" + str(cfg["tls_port"]))
    native = payload.get("native", {})
    for row in native.get("wg", {}).values():
        endpoints = set()
        for name, encoded in row["files"].items():
            if name.endswith(".conf"):
                raw = base64.b64decode(encoded, validate=True).decode("utf-8-sig")
                endpoint = agent.wg._field(raw, "Endpoint")
                host, _, port = endpoint.rpartition(":")
                agent.require(1 <= int(port) <= 65535)
                endpoints.add(hostname(host))
        agent.require(endpoints, "Не найден адрес WG/AWG")
        hosts.update(endpoints)
    for row in native.get("ovpn", {}).values():
        for path, (_, text) in row["files"].items():
            if path.endswith((".ovpn", ".inline")):
                for remote in re.findall(r"(?im)^[ \t]*remote[ \t]+([^ \t\r\n]+)", text):
                    hosts.add(hostname(remote.strip("'\"")))
    agent.require(hosts or https, "Не удалось определить прежний адрес подключения")
    return {"vpn": sorted(hosts), "https": sorted(https)}


def verify(origins: Record, address: str) -> None:
    """An upstream VIP must already be exclusively routed here. Never mutate DNS for a card."""
    mapping = targets(origins, address)
    local = json.loads(subprocess.check_output(
        ["/usr/sbin/ip", "-j", "-4", "address", "show", "up"], stderr=subprocess.DEVNULL, timeout=4))
    agent.require(set(mapping.values()) <= {entry.get("local") for link in local for entry in link["addr_info"]},
                  "Выделенный IP ещё не назначен резерву")
    for host, ip in mapping.items():
        # Keep NSS lookups bounded while the destination registry is locked.
        out = subprocess.check_output(["/usr/bin/getent", "ahosts", hostname(host)],
                                      stderr=subprocess.DEVNULL, text=True, timeout=5)
        agent.require({line.split()[0] for line in out.splitlines() if line.strip()} == {ip},
                      "Адрес VPN или подписки ещё указывает на другой VPS. Проверьте DNS и кэш.")
    context = ssl.create_default_context()
    for pair in origins["https"]:
        name, port = pair.split(":")
        # No subscription tokens, HTTP requests or redirects, even for a failed handshake.
        with socket.create_connection((mapping[name], int(port)), timeout=4) as channel:
            with context.wrap_socket(channel, server_hostname=hostname(name)):
                pass
