"""Read Telemt's loopback API without exporting its raw responses or IP history."""
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import tomllib
from typing import Any

import az_mtproxyl as proxy

_API = "Не удалось проверить локальный API Telemt. Проверьте службу и порт."
_STALE = "Список пользователей Telemt ещё не совпадает с настройками. Обновите карточку."
_LINK = "Не удалось проверить ссылку Telemt. Проверьте публичный адрес, порт и домен."
_LIMIT = 4 * 1024 * 1024
_ACCESS = "/v1/config/state?sections=access"
_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
           http.client.HTTPException, subprocess.SubprocessError)


def _require(condition: object, message: str = _API) -> None:
    if not condition:
        raise proxy.Refused(message)


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(items)
    _require(len(result) == len(items))
    return result


class _NoState(proxy.Refused):
    """Only an explicit 404 for the access-state route allows the alternate checks."""


def _request(root: Path, info: proxy.Snapshot, config: dict[str, Any], path: str) -> dict[str, Any]:
    # No credentials, environment proxies, DNS lookup of a supplied hostname or redirects.
    api = config["server"]["api"]
    _require(api["enabled"] is True and not api.get("auth_header"))
    listen = api["listen"]
    _require(re.fullmatch(r"(?:127\.0\.0\.1|\[::1\]):[1-9][0-9]{0,4}", listen))
    host, _, number = listen.rpartition(":")
    port = int(number)
    _require(port <= 65535 and port != info.port and info.invocation)

    def check() -> None:
        _require(proxy._runtime(root, info.service, info.port) == info.invocation)
        sockets = proxy._query(root, "/usr/bin/ss", "-Hltn", "--cgroup", f"sport = :{port}").splitlines()
        group = "cgroup:" + info.group
        _require(len(sockets) == 1 and sockets[0].split()[3:4] == [listen] and group in sockets[0].split())

    check()
    _require(root == Path("/"))
    conn = http.client.HTTPConnection(host.strip("[]"), port, timeout=2)
    try:
        conn.request("GET", path, headers={"Accept": "application/json", "Connection": "close"})
        with conn.getresponse() as response:
            if path == _ACCESS and response.status == 404:
                check()
                raise _NoState(_API)
            _require(response.status == 200 and response.headers.get_content_type() == "application/json")
            raw = response.read(_LIMIT + 1)
            _require(len(raw) <= _LIMIT)
    finally:
        conn.close()
    check()
    result: dict[str, Any] = json.loads(raw.decode(), object_pairs_hook=_unique)
    _require(isinstance(result, dict) and result.get("ok") is True)
    return result


def _config_path(info: proxy.Snapshot) -> str:
    return proxy.DOCKER_TARGET if info.service == proxy.DOCKER else "/" + str(info.config)


def _manifest(info: proxy.Snapshot, raw: bytes) -> str:
    digest = hashlib.sha256(b"telemt-config-manifest-v1\0")
    for value in (_config_path(info).encode(), raw):
        digest.update(len(value).to_bytes(8, "little"))
        digest.update(value)
    return digest.hexdigest()


def applied(root: Path, info: proxy.Snapshot, config: dict[str, Any]) -> bool:
    """Wait for the access section to be published, including deletions absent from /v1/users."""
    try:
        raw = proxy._read(root / info.config)
        revision = _manifest(info, raw)
        same_config = tomllib.loads(raw.decode()) == config
        try:
            result = _request(root, info, config, _ACCESS)
        except _NoState:
            # /users can reflect the file before a reload. Match the live
            # count AND every runtime name, including on pause and deletion.
            system = _request(root, info, config, "/v1/system/info")
            runtime = _request(root, info, config, "/v1/stats/summary")
            count = runtime["data"]["configured_users"]
            return bool(same_config and system["data"]["config_path"] == _config_path(info)
                        and system["data"]["config_hash"] == system["revision"] == runtime["revision"] == revision
                        and type(count) is int and count == len(config["access"]["users"])
                        and users(root, info, config, revision=revision)
                        and proxy._read(root / info.config) == raw)
        data = result["data"]
        return bool(same_config and data["sections"] == ["access"] and data["desired_status"] == "valid"
                    and data["runtime_sample_current"] is True
                    and data["comparison"]["status"] == "published_match"
                    and result["revision"] == data["desired_revision"] == revision
                    and proxy._read(root / info.config) == raw)
    except proxy.Refused:
        raise
    except _ERRORS:
        raise proxy.Refused(_API) from None


def _domain(host: str) -> bool:
    return bool(1 < len(host) <= 253 and "." in host and not host.rsplit(".", 1)[-1].isdigit()
                and all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                        for part in host.split(".")))


def _host(host: str, config: dict[str, Any]) -> bool:
    public = config["general"].get("links", {}).get("public_host", "").strip()
    if public and host != public:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return bool(public) and _domain(host)
    # With no public_host, Telemt uses the listening address or a startup-detected IP.
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        return False
    listeners = config["server"].get("listeners", [])
    return (bool(public) or not listeners
            or any((entry.get("announce") or entry.get("announce_ip") or entry["ip"])
                   in (host, "0.0.0.0", "::") for entry in listeners))


def _encoded(config: dict[str, Any], secret: str) -> tuple[str, str]:
    modes = config["general"]["modes"]
    _require(re.fullmatch(r"[a-fA-F0-9]{32}", secret), _LINK)
    if modes["tls"] is True:
        domain = config["censorship"]["tls_domain"]
        _require(_domain(domain), _LINK)
        kind, expected = "tls", "ee" + secret + domain.encode().hex()
    elif modes.get("secure") is True:
        kind, expected = "secure", "dd" + secret
    else:
        _require(modes.get("classic") is True, _LINK)
        kind, expected = "classic", secret
    return kind, expected


def published_link(config: dict[str, Any], host: str, secret: str, default_port: int) -> str:
    """Rebuild the approved link locally. Callers must also verify the grant digest."""
    port = config["general"].get("links", {}).get("public_port", default_port)
    _require(type(port) is int and 1 <= port <= 65535, _LINK)
    _require(re.fullmatch(r"[a-zA-Z0-9.:-]{1,253}", host) and _host(host, config), _LINK)
    return f"https://t.me/proxy?server={host}&port={port}&secret={_encoded(config, secret)[1]}"


def _link(config: dict[str, Any], links: dict[str, Any], secret: str, port: int) -> str:
    kind, expected = _encoded(config, secret)
    entries = links.get(kind)
    if not isinstance(entries, list):
        raise proxy.Refused(_LINK)
    for entry in entries:
        match = re.fullmatch(r"tg://proxy\?server=([a-zA-Z0-9.:-]{1,253})&port=([0-9]{1,5})&secret=([a-fA-F0-9]+)", entry)
        if (match and match[2] == str(port) and match[3] == expected and _host(match[1], config)):
            # Rebuild from validated values only. Keep the existing key unchanged.
            return f"https://t.me/proxy?server={match[1]}&port={port}&secret={expected}"
    raise proxy.Refused(_LINK)


def users(root: Path, info: proxy.Snapshot, config: dict[str, Any], *,
          revision: str = "") -> dict[str, dict[str, Any]]:
    """Return verified links, connections and optional display counters for admitted users."""
    try:
        desired = config["access"]["users"]
        _require(isinstance(desired, dict) and desired
                 and len({key.lower() for key in desired.values()}) == len(desired), _STALE)
        port = config["general"].get("links", {}).get("public_port", info.port)
        _require(type(port) is int and 1 <= port <= 65535, _LINK)
        response = _request(root, info, config, "/v1/users")
        if revision:
            _require(response["revision"] == revision, _STALE)
        rows = response["data"]
        _require(isinstance(rows, list) and len(rows) == len(desired), _STALE)
        result: dict[str, dict[str, Any]] = {}
        for row in rows:
            name, count = row["username"], row["current_connections"]
            _require(name in desired and name not in result and row["enabled"] is True
                     and row["in_runtime"] is True and type(count) is int and 0 <= count < 2**64, _STALE)
            result[name] = dict(link=_link(config, row["links"], desired[name], port), connections=count)
            # Optional on older builds. No session identity, final checkpoint or
            # proof that these octets did not already traverse a metered tunnel.
            octets = row.get("total_octets")
            if type(octets) is int and 0 <= octets < 2**64:
                result[name]["total_octets"] = octets
        return result
    except proxy.Refused:
        raise
    except _ERRORS:
        raise proxy.Refused(_API) from None
