"""Migrate stock OpenVPN credentials between offline, compatible AntiZapret nodes.

An EasyRSA index is *not* an OpenVPN allowlist. Reserve both CCDs before
exposing a clone and keep them blocked on the old host until the return trip.
The caller holds the writer lock and drains the selected sessions.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any

import az_access
import az_clients as hub
import az_ovpn_events as events
import az_ovpn_speed as speed
from az_share import openssl

Record = dict[str, Any]
File = list[Any]  # [mode, exact UTF-8 bytes as text], including trailing newlines
PKI = Path("etc/openvpn/easyrsa3/pki")
SERVER = Path("etc/openvpn/server")
CLIENT = Path("root/antizapret/client/openvpn")
CCDS = {"ccd": "antizapret", "ccd2": "vpn"}
INDEX = PKI / "index.txt"
CONFLICT = "Проверьте сертификаты, файлы и резервирование OpenVPN на обоих узлах"


class Gate(ValueError):
    """Fixed operator instructions only. Never include a CN, token or path."""


def _require(ok: object, reason: str = CONFLICT) -> None:
    if not ok:
        raise ValueError(reason)


def _read(path: Path) -> File | None:
    _require(path.resolve() == path and not path.is_symlink())
    if not path.exists():
        return None
    s = path.stat()
    _require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size <= 4 * 1024 * 1024)
    return [stat.S_IMODE(s.st_mode), path.read_bytes().decode("utf-8")]


def _file(path: Path) -> File:
    value = _read(path)
    if value is None:
        raise ValueError("Нет обязательного файла OpenVPN")
    return value


def _write(path: Path, old: File | None, new: File | None) -> None:
    _require(_read(path) == old)
    if old == new:
        return
    if new is None:
        path.unlink()
    else:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
            staging = Path(tmp.name)
            try:
                tmp.write(new[1].encode("utf-8"))
                tmp.flush()
                os.fchmod(tmp.fileno(), new[0])
                os.fsync(tmp.fileno())
                if old is None:
                    os.link(staging, path)
                else:
                    _require(_read(path) == old)
                    os.replace(staging, path)
            finally:
                staging.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def server_context(root: Path) -> str:
    """Compare, but never ship, the local server identity and routing context."""
    base = root / SERVER
    paths = [root / PKI / x for x in ("ca.crt", "issued/antizapret-server.crt", "private/antizapret-server.key")]
    _require(all(p.is_file() for p in paths))
    for dev in speed.TUNNELS:
        if root == Path("/"):
            # Validate the actual device, management socket and privilege drop.
            speed.network(dev)
        path = base / (dev + ".conf")
        folder = "ccd2" if dev.startswith("vpn-") else "ccd"
        opts = [s.split() for s in _file(path)[1].splitlines() if s.strip() and not s.lstrip().startswith(("#", ";"))]
        for k, v in (("cd", "/etc/openvpn/server"), ("client-config-dir", folder),
                     ("ca", "../easyrsa3/pki/ca.crt"), ("cert", "../easyrsa3/pki/issued/antizapret-server.crt"),
                     ("key", "../easyrsa3/pki/private/antizapret-server.key"), ("crl-verify", "../easyrsa3/pki/crl.pem")):
            _require([r[1:] for r in opts if r[0] == k] == [[v]])
        _require(not any(r[0].startswith("--") or r[0] in {
            "config", "chroot", "username-as-common-name", "x509-username-field", "verify-client-cert",
            "client-cert-not-required", "ifconfig-pool-persist", "plugin"} for r in opts))
        paths.append(path)
    for folder in CCDS:
        ccd = base / folder
        _require(ccd.resolve() == ccd and ccd.is_dir() and ccd.stat().st_mode & 0o001
                 and not ccd.stat().st_mode & 0o022 and not (ccd / "DEFAULT").is_symlink())
        paths.append(ccd / "DEFAULT")
    paths.extend(sorted((base / "scripts").glob("*.sh")))
    return hub.fingerprint([(str(p.relative_to(root)), hashlib.sha256(_file(p)[1].encode()).hexdigest()
                            if p.exists() else None) for p in paths])


def _stem(name: str) -> str:
    return name.casefold().removeprefix("antizapret-").removeprefix("vpn-")


def _name(name: str, ref: str) -> None:
    _require(re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", name) and re.fullmatch(r"[a-f0-9]{64}", ref))
    _require(_stem(name) not in ("", "server", "default", "ca"))


def _marker(ref: str) -> File:
    # Not an az_access temporary hold: its garbage collector must leave this in place.
    return [0o644, "# AZ Hub move " + ref + "\ndisable\n"]


def _hold(ref: str) -> File:
    return [0o644, az_access.marker(ref).decode()]


def verify_access(payload: Record, effective: Record | None) -> None:
    """Require synchronized denies for this exact certificate, including a spent quota."""
    closed = hub.closed({"access": effective})
    disabled = (effective or {}).get("disabled_modes", [])
    for ref, row in payload.items():
        for folder, mode in (("ccd", "az"), ("ccd2", "vpn")):
            value = row["ccd"][folder]
            if closed or mode in disabled or (value and value[1].startswith(az_access.MARK)):
                _require(value == _hold(ref), "Сначала выполните сверку прав и квот OpenVPN с реестром")


def _index(root: Path) -> tuple[File, dict[str, str], dict[int, str]]:
    index = _file(root / INDEX)
    names, serials = {}, {}
    for line in index[1].splitlines(keepends=True):
        fields = line.rstrip("\n").split("\t")
        _require(line.endswith("\n") and len(fields) == 6 and fields[0] in ("V", "R", "E"))
        cn = re.search(r"(?:^|/)CN=([^/]+)", fields[5])
        if not cn:
            raise ValueError(CONFLICT)
        k = _stem(cn[1])
        s = int(fields[3], 16)
        # Multiple historical certificates for other users are legitimate.
        names[k] = "" if k in names else line
        serials[s] = "" if s in serials else line
    return index, names, serials


def _paths(root: Path, name: str, serial: str, files: Record | None = None, *, empty: bool = False) -> set[str]:
    """Only derived relative paths; no caller-provided archive paths are extracted."""
    paths = {str(PKI / f"private/{name}.key"), str(PKI / f"issued/{name}.crt"),
             str(PKI / f"reqs/{name}.req"), str(PKI / f"certs_by_serial/{serial}.pem")}
    inline = PKI / f"inline/{name}.inline"
    if _read(root / inline) is not None or (files is not None and str(inline) in files):
        paths.add(str(inline))
    stem = name.removeprefix("antizapret-").removeprefix("vpn-")
    for mode in CCDS.values():
        for suffix in ("", "-udp", "-tcp"):
            folder = CLIENT / (mode + suffix)
            directory = root / folder
            _require(directory.resolve() == directory and directory.is_dir())
            pattern = re.compile(re.escape(mode + "-" + stem) + r"(?:-\([A-Za-z0-9.:-]+\))?" + suffix + r"\.ovpn")
            present = {str(folder / p.name) for p in directory.iterdir() if pattern.fullmatch(p.name)}
            if files is not None:
                present.update(k for k in files if Path(k).parent == folder and pattern.fullmatch(Path(k).name)
                               and k == str(folder / Path(k).name))
            _require(len(present) == (0 if empty else 1))
            paths.update(present)
    return paths


def _credentials(root: Path, name: str, serial: str, files: Record, expiry: str) -> None:
    for mode, value in files.values():
        _require(type(mode) is int and mode in (0o600, 0o640, 0o644, 0o400, 0o440, 0o444))
        _require(isinstance(value, str) and "\0" not in value and 0 < len(value) <= 1024 * 1024)
    cert = files[str(PKI / f"issued/{name}.crt")][1].encode()
    key = files[str(PKI / f"private/{name}.key")][1].encode()
    csr = files[str(PKI / f"reqs/{name}.req")][1].encode()
    ca = _file(root / PKI / "ca.crt")[1]
    result = openssl(cert, "x509", "-noout", "-nameopt", "RFC2253", "-subject", "-serial",
                     "-dateopt", "iso_8601", "-enddate", "-pubkey")
    subject, number, until, public = result.split(b"\n", 3)
    _require(subject == b"subject=CN=" + name.encode() and int(number.removeprefix(b"serial="), 16) == int(serial, 16))
    date = re.sub(r"\D", "", until.decode())
    _require(len(date) == 14 and expiry == date[-(len(expiry)-1):] + "Z")
    _require(public == openssl(key, "pkey", "-passin", "pass:", "-pubout"))
    # Some OpenSSL builds print a successful -verify diagnostic on stdout.
    openssl(csr, "req", "-noout", "-verify")
    _require(public.strip() == openssl(csr, "req", "-noout", "-pubkey").strip())
    openssl(cert, "verify", "-purpose", "sslclient", "-trusted", str(root / PKI / "ca.crt"),
            "-crl_check", "-CRLfile", str(root / PKI / "crl.pem"))

    def pem(text: str) -> str:
        found = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", text, re.S)
        _require(len(found) == 1)
        return found[0]

    leaf = pem(cert.decode())
    _require(leaf == pem(files[str(PKI / f"certs_by_serial/{serial}.pem")][1]))
    for path, (_, text) in files.items():
        if path.endswith(".ovpn"):
            for tag, expected in (("ca", pem(ca)), ("cert", leaf), ("key", key.decode().strip())):
                _require(re.findall(rf"(?is)<{tag}>\s*(.*?)\s*</{tag}>", text) == [expected])
            _require(text.count("-----BEGIN CERTIFICATE-----") == 2)
        if path.endswith((".ovpn", ".inline")):
            _require(leaf in text and key.decode().strip() in text and text.count("PRIVATE KEY-----") == 2)


def _addresses(root: Path, payload: Record) -> set[str]:
    """Accept only native denies or simple IPv4 reservations, never commands."""
    names = {r["name"] for r in payload.values()}
    addresses: set[str] = set()
    for folder, mode_name in CCDS.items():
        for ref, r in payload.items():
            value = r["ccd"][folder]
            if value is None or value == _hold(ref):
                continue
            mode, text = value
            _require(mode == 0o644 and not text.startswith((az_access.MARK, "# AZ Hub move ")))
            for line in text.splitlines():
                words = line.split()
                if not words or line.lstrip().startswith(("#", ";")) or words == ["disable"]:
                    continue
                _require(len(words) == 3 and words[0] == "ifconfig-push")
                addr = ipaddress.IPv4Address(words[1])
                _require(any(_usable(root, mode_name + suffix, addr, words[2]) for suffix in ("-udp", "-tcp")))
                _require(str(addr) not in addresses)
                addresses.add(str(addr))
    if addresses:
        for folder in CCDS:
            for path in (root / SERVER / folder).iterdir():
                if path.name not in names:
                    taken = re.findall(r"(?m)^\s*ifconfig-push\s+(\S+)", _file(path)[1])
                    _require(addresses.isdisjoint(taken), "Адрес OpenVPN уже занят другим клиентом")
    return addresses


def _usable(root: Path, dev: str, addr: ipaddress.IPv4Address, mask: str) -> bool:
    conf = _file(root / SERVER / (dev + ".conf"))[1]
    matches = re.findall(r"(?m)^[ \t]*server[ \t]+(\S+)[ \t]+(\S+)", conf)
    _require(len(matches) == 1)
    pool = ipaddress.IPv4Network(matches[0])
    return str(pool.netmask) == mask and pool.network_address + 1 < addr < pool.broadcast_address


def _idle(root: Path, names: set[str], addresses: set[str]) -> None:
    if root == Path("/"):
        import awg_stats
        for dev in speed.TUNNELS:
            if speed.process(dev)[0]:
                pairs = speed.live_pairs(awg_stats.ovpn_status(f"/run/openvpn-server/{dev}.sock"))
                if any(n in names or ip in addresses for n, ip in pairs):
                    raise Gate("Отключите переносимый профиль OpenVPN перед переносом")
        # A session gone from status can still have unaccounted final bytes.
        # Check after reading all sockets, including the second pass under both denies.
        if any(event["common_name"] in names for _, event in events.pending(audit=True)):
            raise Gate("Дождитесь учёта отключений OpenVPN на обеих ВМ. Сохраните изоляцию и проверьте очередь событий")


def retire_leases(payload: Record, snapshots: Record) -> None:
    """Under the network lock retire addresses of disconnected certificates only."""
    if not payload:
        return
    import az_queues
    selected = {(row["name"], speed.serial(row["index"].split("\t")[3])) for row in payload.values()}
    for dev in speed.TUNNELS:
        path = speed.state_file(dev)
        if not path.exists():
            continue
        data = json.loads(path.read_bytes())
        owners = data["owners"]
        remove = {ip for ip, owner in owners.items() if tuple(owner) in selected}
        if not remove:
            continue
        sample = snapshots.get(dev)
        if not sample or sample[0] != data or any((owners[ip][0], ip) in sample[1] for ip in remove):
            raise Gate("Повторите сверку адресов OpenVPN после завершения сеансов")
        az_queues.store(path, dict(data, owners={ip: v for ip, v in owners.items() if ip not in remove}))


def reserve(root: Path, rows: list[Record]) -> None:
    """Offline preparation on the peer, before it can accept the shared CA."""
    if not rows:
        return
    server_context(root)
    _, names, serials = _index(root)
    changes = {}
    for row in rows:
        name, ref = row["name"], row["ref"]
        _name(name, ref)
        _require(_stem(name) not in names)
        names[_stem(name)] = ""
        serial = row.get("serial", "")
        _require(not serial or (re.fullmatch("[0-9A-Fa-f]+", serial) and int(serial, 16) not in serials))
        for rel in _paths(root, name, serial, empty=True):
            _require(_read(root / rel) is None)
        for folder in CCDS:
            path = root / SERVER / folder / name
            old = _read(path)
            _require(old is None or old == _marker(ref))
            changes[path] = old, _marker(ref)
    _idle(root, {row["name"] for row in rows}, set())
    for path, (old, new) in changes.items():
        _write(path, old, new)


def export(root: Path, rows: list[Record], *, replica: bool = False) -> Record:
    if not rows:
        return {}
    context = server_context(root)
    _, names, _ = _index(root)
    payload: Record = {}
    for row in rows:
        name, ref, serial = row["name"], row["ref"], row["serial"]
        _name(name, ref)
        _require(row["source"] == "openvpn" and ref not in payload and re.fullmatch("[0-9A-Fa-f]+", serial))
        payload[ref] = dict(name=name, compatibility=context, index=names[_stem(name)],
                            files={rel: _file(root / rel) for rel in sorted(_paths(root, name, serial))},
                            ccd={folder: _read(root / SERVER / folder / name) for folder in CCDS})
    _plan(root, payload, "replica" if replica else "full")
    return payload


def _plan(root: Path, payload: Record, phase: str) -> tuple[dict, dict, tuple[File, File, File]]:
    """Preflight every record and collision before publishing even one file."""
    context = server_context(root)
    index, names, serials = _index(root)
    issuer = _file(root / PKI / "ca.crt")[1]
    files, guards = {}, {}
    missing, present = [], set()
    seen_names: set[str] = set()
    seen_serials: set[int] = set()
    for ref, row in payload.items():
        name = row["name"]
        _name(name, ref)
        _require(row["compatibility"] == context, "Не совпадают ключи или настройки серверов OpenVPN")
        line = row["index"]
        _require(re.fullmatch(r"V\t(?:\d{12}|\d{14})Z\t\t[0-9A-Fa-f]{1,64}\tunknown\t/CN=" + re.escape(name) + "\n", line))
        _, expiry, _, serial, _, _ = line.split("\t")
        number = int(serial, 16)
        _require(ref == hub.fingerprint("openvpn", [issuer, serial]))
        _require(_stem(name) not in seen_names and number not in seen_serials)
        seen_names.add(_stem(name))
        seen_serials.add(number)
        existing = names.get(_stem(name))
        _require(existing == serials.get(number) and existing in (None, line))
        if existing is None:
            missing.append(line)
        else:
            present.add(line)
        data = row["files"]
        _require(set(data) == _paths(root, name, serial, data))
        # A received card has already passed admission. On the old host we
        # only need proof of absence and both denies, even after cert expiry.
        if phase != "withdrawn":
            _credentials(root, name, serial, data, expiry)
        for rel, new in data.items():
            path = root / rel
            old = _read(path)
            _require(path.parent.is_dir() and old in (None, new) and path not in files)
            files[path] = old, new
        _require(set(row["ccd"]) == set(CCDS))
        for folder, original in row["ccd"].items():
            path = root / SERVER / folder / name
            old = _read(path)
            blocked = _marker(ref)
            # A blank receiver may lack both CCD files. Only the read-only
            # preflight may reach the reservation prompt in this state.
            _require(old in (original, blocked) or (phase == "blank" and old is None))
            guards[path] = old, blocked, original

    complete = not missing and all(old == data for old, data in files.values())
    blocked_all = all(old == block for old, block, _ in guards.values())
    if phase in ("full", "replica"):
        _require(complete and all(old == original for old, _, original in guards.values()))
    elif phase in ("blank", "withdrawn"):
        if not blocked_all and not present:
            raise Gate("На изолированной принимающей ВМ требуется предварительный шаг --reserve-openvpn")
        _require(blocked_all and not present and all(old is None for old, _ in files.values()))
    else:
        _require(complete or blocked_all)
    addresses = _addresses(root, payload)
    if phase != "replica":
        _idle(root, {row["name"] for row in payload.values()}, addresses)
    without = "".join(line for line in index[1].splitlines(keepends=True) if line not in present)
    return files, guards, (index, [index[0], without], [index[0], index[1] + "".join(missing)])


def check(root: Path, payload: Record, *, retry: bool = False) -> None:
    if payload:
        _plan(root, payload, "partial" if retry else "blank")


def check_absent(root: Path, payload: Record) -> None:
    """Only for the source of a transfer with a matching destination receipt."""
    if payload:
        _plan(root, payload, "withdrawn")


def replace(root: Path, expected: Record, desired: Record) -> None:
    """Retry a cutover in either direction without overwriting foreign data."""
    if not (expected or desired):
        return
    _require(not (expected and desired))
    files, guards, ledger = _plan(root, expected or desired, "partial")
    if expected:
        # A session can race the initial check. After installing both denies,
        # recheck before taking the certificate out of the local inventory.
        for path, (old, block, _) in guards.items():
            _write(path, old, block)
        _idle(root, {row["name"] for row in expected.values()}, _addresses(root, expected))
    for path, (old, new) in files.items():
        _write(path, old, new if desired else None)
    old_index, removed, installed = ledger
    _write(root / INDEX, old_index, installed if desired else removed)
    if desired:
        for path, (old, _, original) in guards.items():
            _write(path, old, original)
