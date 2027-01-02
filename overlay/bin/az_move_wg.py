"""Move individual AntiZapret WG and AZ Hub AWG peers between compatible offline nodes.

The coordinator owns the transfer journal, registry and access policy. Never copy a
server key or run syncconf: the only live mutation is a set for the selected peer.
"""
from __future__ import annotations

import base64
from contextvars import ContextVar
from contextlib import ExitStack, contextmanager
import fcntl
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
from typing import Any, Iterator

import awg_state
import az_access
import az_clients as hub
import az_move_traffic
import az_paths
import az_share

Record = dict[str, Any]
LIVE = Path("/")
AWG = Path("etc/amnezia/amneziawg")
SOURCE = re.compile(r"(wg|awg2|awg3|awg31)/(antizapret|vpn)")
KEY = r"[A-Za-z0-9+/]{43}="
CREDENTIALS = (rf"PublicKey = (?P<public>{KEY})\r?\nPresharedKey = (?P<psk>{KEY})\r?\n"
               r"AllowedIPs = (?P<ip>[0-9.]+/32)")
STOCK_PEER = re.compile(rf"# Client = (?P<name>\S+)\r?\n# PrivateKey = (?P<private>{KEY})\r?\n"
                        r"\[Peer\]\r?\n" + CREDENTIALS)
LAYER_PEER = re.compile(r"\[Peer\]\r?\n# (?P<name>\S+)\r?\n" + CREDENTIALS)
FIELDS = {"name", "source", "public", "ip", "iface", "expires", "files", "modes", "peer", "context"}


def _require(ok: object, reason: str = "Проверьте состав и ключи профиля WG/AWG") -> None:
    if not ok:
        raise ValueError(reason)


_held: ContextVar[tuple[Path, ...]] = ContextVar("move_native_locks", default=())


@contextmanager
def _locked(root: Path) -> Iterator[None]:
    if root in _held.get():
        yield
        return
    _require(root.resolve() == root)
    run = root / "run"
    _require(run.resolve() == run)
    run.mkdir(exist_ok=True)
    with ExitStack() as stack:
        for name in ("antizapret-client.lock", "antizapret-awg.lock"):
            fd = os.open(run / name, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            lock = stack.enter_context(os.fdopen(fd, "a"))
            _require(stat.S_ISREG(os.fstat(fd).st_mode) and os.fstat(fd).st_nlink == 1)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        token = _held.set((*_held.get(), root))
        try:
            yield
        finally:
            _held.reset(token)


def _read(path: Path) -> bytes | None:
    _require(path.resolve() == path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= az_share.LIMIT)
    return path.read_bytes()


def _mode(path: Path) -> int:
    mode = stat.S_IMODE(path.lstat().st_mode)
    _require(mode in (0o400, 0o440, 0o444, 0o600, 0o640, 0o644))
    return mode


def _write(path: Path, previous: bytes | None, data: bytes | None, mode: int) -> None:
    current = _read(path)
    if current is not None:
        _require(_mode(path) == mode)
    if current == data:
        return
    _require(current == previous, "Файл WG/AWG изменился во время переноса")
    if data is None:
        path.unlink()
    else:
        missing = []
        folder = path.parent
        while not folder.exists():
            missing.append(folder)
            folder = folder.parent
        for directory in reversed(missing):
            directory.mkdir(mode=0o700)
            az_paths._sync(directory.parent)
        with tempfile.NamedTemporaryFile(dir=folder, delete=False) as tmp:
            staging = Path(tmp.name)
            try:
                tmp.write(data)
                tmp.flush()
                os.fchmod(tmp.fileno(), mode)
                os.fsync(tmp.fileno())
                if previous is None:
                    os.link(staging, path)
                else:
                    _require(_read(path) == previous and _mode(path) == mode)
                    os.replace(staging, path)
            finally:
                staging.unlink(missing_ok=True)
    az_paths._sync(path.parent)


def _field(text: str, field: str) -> str:
    values = re.findall(r"(?im)^[ \t]*" + field + r"[ \t]*=[ \t]*(\S+)[ \t]*\r?$", text)
    _require(len(values) == 1)
    return values[0]


def _key(value: str) -> bytes:
    raw = base64.b64decode(value, validate=True)
    _require(len(raw) == 32 and base64.b64encode(raw).decode() == value)
    return raw


def _public(private: str) -> str:
    der = bytes.fromhex("302e020100300506032b656e04220420") + _key(private)
    pub = az_share.openssl(der, "pkey", "-inform", "DER", "-pubout", "-outform", "DER")
    return base64.b64encode(pub[-32:]).decode()


def _stock(row: Record) -> bool:
    return row["source"].startswith("wg/")


def _peer(row: Record) -> dict[str, str]:
    # Only a single upstream-generated peer block may be appended, never
    # arbitrary imported commands or extra peers in wg-quick configuration.
    match = (STOCK_PEER if _stock(row) else LAYER_PEER).fullmatch(row["peer"])
    if match is None:
        raise ValueError("Нестандартный блок клиента WG/AWG")
    fields = match.groupdict()
    _require(all(fields[k] == row[k] for k in ("name", "public", "ip")))
    _key(fields["public"])
    _key(fields["psk"])
    return fields


def _roster(root: Path, source: str, iface: str) -> Path:
    return root / ("etc/wireguard" if source.startswith("wg/") else AWG) / (iface + ".conf")


def _parts(text: str, stock: bool) -> list[str]:
    pattern = r"(?m)(?=^# Client = )" if stock else r"(?m)(?=^\[Peer\])"
    parts = re.split(pattern, text)
    _require(len(parts) - 1 == len(re.findall(r"(?im)^[ \t]*\[peer\]", text)))
    return parts


def _server(root: Path, source: str, iface: str) -> Record:
    data = _read(_roster(root, source, iface))
    _require(data)
    text = (data or b"").decode()
    parts = _parts(text, source.startswith("wg/"))
    header = parts[0]
    public = _public(_field(header, "PrivateKey"))
    origin = source.partition("/")[0]
    suffix = {"wg": "", "awg2": "", "awg3": "3", "awg31": "31"}[origin]
    extra = [] if origin == "wg" else [f"obfuscation{suffix}.env", f"{iface}.env"]
    if suffix:
        # AWG 3.x applies additional settings through UAPI after setconf.
        extra.append(f"{iface}.v3")
    # Include the public identity, address, ports and protocol settings.
    # The private server key is never part of the transfer, even in hashed form.
    settings = [header, *((_read(root / AWG / f) or b"").decode() for f in extra)]
    context = hub.fingerprint(public, [[line.strip() for line in text.splitlines()
                                       if line.strip() and not line.lstrip().startswith("#")
                                       and not re.match(r"(?i)^\s*privatekey\s*=", line)] for text in settings])
    peers = {_field(block, "PublicKey"): block.rstrip("\r\n") for block in parts[1:]}
    _require(len(peers) == len(parts) - 1)
    return dict(public=public, context=context, peers=peers,
                addr=ipaddress.IPv4Interface(_field(header, "Address")),
                port=int(_field(header, "ListenPort")),
                networks=az_access.peer_networks(source, iface, text))


def _files(root: Path, row: Record, incoming: dict[str, str] | None = None) -> dict[Path, bytes]:
    """Resolve locally generated names only. Check *all* alternate paths on retry too."""
    name, mode = row["name"], row["source"].partition("/")[2]
    choices: list[tuple[str, Path, str, bool]] = []
    if _stock(row):
        stem = re.escape(mode + "-" + name.removeprefix("antizapret-").removeprefix("vpn-"))
        host = r"(?:-\([A-Za-z0-9._:-]+\))?"
        for tree, tail in (("wireguard", r"(?:-wg)?\.conf"), ("amneziawg", r"-am\.conf")):
            folder = root / "root/antizapret/client" / tree / mode
            choices.append((tree, folder, stem + host + tail, True))
    else:
        svc = hub.service(row)
        folder = root / hub.STORE.parent / "clients" / svc
        stem = svc + "-" + name
        for ext in ("-am.conf", ".vpn", ".conf.png", ".vpn.png", ".png", "-vpn.png"):
            choices.append((svc, folder, re.escape(stem + ext), ext == "-am.conf"))

    out: dict[Path, bytes] = {}
    seen = set()
    for prefix, directory, pattern, required in choices:
        _require(directory.resolve() == directory)
        disk = [p for p in directory.iterdir() if re.fullmatch(pattern, p.name)] if directory.exists() else []
        if incoming is None:
            _require(len(disk) <= 1 and (disk or not required))
            for path in disk:
                raw = _read(path)
                _require(raw)
                out[path] = raw or b""
            continue
        matches = [k for k in incoming if re.fullmatch(re.escape(prefix) + "/" + pattern, k)]
        _require(len(matches) <= 1 and (matches or not required))
        seen.update(matches)
        wanted = [directory / key.partition("/")[2] for key in matches]
        _require(set(disk) <= set(wanted), "Имя файла клиента WG/AWG уже используется")
        for path, key in zip(wanted, matches):
            data = base64.b64decode(incoming[key], validate=True)
            _require(0 < len(data) <= az_share.LIMIT)
            out[path] = data
    _require(incoming is None or seen == set(incoming))
    return out


def _file_id(row: Record, path: Path) -> str:
    return (path.parent.parent.name if _stock(row) else path.parent.name) + "/" + path.name


def _check_file(ref: str, row: Record, server: Record, data: bytes) -> None:
    text = data.decode("utf-8-sig").replace("\r\n", "\n")
    mode = "az" if row["source"].endswith("/antizapret") else "vpn"
    az_share.check_wg(text, dict(source=row["source"], ref=ref), mode)
    peer = _peer(row)
    _require(_field(text, "PublicKey") == server["public"]
             and _field(text, "Address") == row["ip"]
             and _field(text, "PresharedKey") == peer["psk"])
    if _stock(row):
        _require(_field(text, "PrivateKey") == peer["private"])


def _wg(*args: str, data: str | None = None) -> str:
    return subprocess.run(list(args), input=data, text=True, capture_output=True,
                          timeout=8, check=True).stdout


def _runtime(row: Record, server: Record, *, wanted: bool | None = None) -> bool:
    """Check the live roster before any set. wg would silently steal a conflicting /32."""
    tool = "wg" if _stock(row) else "awg"
    iface, key, ip = row["iface"], row["public"], row["ip"]
    psk = _peer(row)["psk"]
    lines = _wg(tool, "show", iface, "dump").splitlines()
    header = lines[0].split("\t")
    _require(header[1] == server["public"] and int(header[2]) == server["port"],
             "Параметры работающего интерфейса WG/AWG отличаются")
    present = False
    counters = None
    for line in lines[1:]:
        fields = line.split("\t")
        _require(len(fields) >= 8)
        if fields[0] == key:
            _require(not present and fields[1] == psk and fields[3] == ip)
            present = True
            counters = (int(fields[5]), int(fields[6]))
        elif fields[3] != "(none)":
            for subnet in fields[3].split(","):
                net = ipaddress.ip_network(subnet.strip(), strict=False)
                _require(net.version != 4 or not net.overlaps(ipaddress.IPv4Network(ip)),
                         "Адрес занят на работающем интерфейсе WG/AWG")
    if wanted is not None and wanted != present:
        if wanted:
            _wg(tool, "set", iface, "peer", key, "preshared-key", "/dev/stdin", "allowed-ips", ip,
                data=psk + "\n")
        else:
            # A packet after the final checkpoint would be lost on peer removal.
            with hub.stats_reader(az_move_traffic._path(LIVE)) as db:
                prior = db.execute("SELECT last_rx,last_tx FROM totals WHERE pubkey=?",
                                   (key,)).fetchone() or (0, 0)
            _require(counters == prior, "Трафик WG/AWG изменился после последней сверки")
            _wg(tool, "set", iface, "peer", key, "remove")
        present = _runtime(row, server)
        _require(present == wanted, "Интерфейс WG/AWG не подтвердил изменение")
    return present


def _inventory(root: Path) -> tuple[Record, dict[str, tuple[str, str]]]:
    interfaces: dict[str, tuple[str, str]] = {}
    inv = hub.inspect(root, interfaces=interfaces, with_peer_keys=True)
    # Other protocols can temporarily be halfway through their own journal.
    _require(not any("expiry" in issue or ":wg/" in issue or ":awg" in issue
                     or "invalid-interface:" in issue for issue in inv["issues"]),
             "Неоднозначный список клиентов или сроков WG/AWG")
    _read(root / hub.STORE.parent / "expiry.tsv")
    return inv, interfaces


def _validate(root: Path, payload: Record, *, present: bool | None) -> list[tuple[Record, Record, dict[Path, bytes]]]:
    """True for export, False for a fresh destination, None for journal replay."""
    inv, interfaces = _inventory(root)
    local = {r["ref"]: r for r in inv["records"] if r["source"] in interfaces}
    refs = set()
    addresses = set()
    keys = set()
    paths: set[Path] = set()
    plans = []
    for ref, row in payload.items():
        _require(set(row) == FIELDS and SOURCE.fullmatch(row["source"])
                 and hub.SAFE_NAME.fullmatch(row["name"]) and row["name"] not in (".", "..")
                 and type(row["expires"]) is int and 0 <= row["expires"] <= 253402300799
                 and not (_stock(row) and row["expires"]) and isinstance(row["files"], dict))
        _peer(row)
        name, source, public, iface = row["name"], row["source"], row["public"], row["iface"]
        _require(source in interfaces and interfaces[source][0] == iface
                 and ref == hub.fingerprint(source, public))
        _require((source, name) not in refs and (iface, row["ip"]) not in addresses and public not in keys)
        refs.add((source, name))
        addresses.add((iface, row["ip"]))
        keys.add(public)
        server = _server(root, source, iface)
        _require(row["context"] == server["context"], "Параметры серверов WG/AWG отличаются")
        net = ipaddress.IPv4Network(row["ip"])
        addr = server["addr"]
        _require(net.network_address in addr.network and net.network_address not in
                 (addr.ip, addr.network.network_address, addr.network.broadcast_address))
        az_access.single_address(iface, ref, net, server["networks"])
        for other, rec in local.items():
            if other != ref:
                _require(not (rec["source"] == source and rec["name"] == name)
                         and inv["peer_keys"][other] != public, "Имя или ключ WG/AWG уже используется")
        found = public in server["peers"]
        _require(found == (ref in local) and (present is None or present == found),
                 "Состав клиентов WG/AWG изменился")
        if found:
            _require(server["peers"][public] == row["peer"] and local[ref]["name"] == name)
            expiry = local[ref].get("expires", 0)
            _require(expiry == row["expires"] or (present is None and not expiry),
                     "Срок профиля WG/AWG изменился")
        _require(isinstance(row["modes"], dict) and row["modes"].keys() == row["files"].keys())
        files = _files(root, row, row["files"])
        _require(not paths.intersection(files))
        paths.update(files)
        for path, data in files.items():
            actual = _read(path)
            mode = row["modes"][_file_id(row, path)]
            _require(type(mode) is int and mode in (0o400, 0o440, 0o444, 0o600, 0o640, 0o644))
            _require(actual is None or _mode(path) == mode)
            _require((actual is None and present is not True) or (actual == data and present is not False),
                     "Файл клиента WG/AWG уже существует или изменён")
            if path.suffix == ".conf":
                _check_file(ref, row, server, data)
            elif path.suffix == ".png":
                # A legacy alice.conf.png can also be the QR of another client
                # called alice.conf. Never remove or overwrite ambiguous exports.
                for ext in (".png", "-vpn.png", ".conf.png", ".vpn.png"):
                    if path.name.endswith(ext):
                        stem = path.name[:-len(ext)]
                        if stem != hub.service(row) + "-" + name:
                            _require(_read(path.with_name(stem + "-am.conf")) is None,
                                     "Неоднозначное имя QR-файла WG/AWG")
        if root == LIVE:
            active = _runtime(row, server)
            _require(present is None or active == present, "Проверьте работающий интерфейс WG/AWG")
        plans.append((row, server, files))
    return plans


def export(root: Path, rows: list[dict]) -> Record:
    if not rows:
        return {}
    with _locked(root):
        inv, interfaces = _inventory(root)
        current = {r["ref"]: r for r in inv["records"]}
        result = {}
        for record in rows:
            ref, source = record["ref"], record["source"]
            # cards() decorates inventory rows with their service and device.
            _require(ref not in result and SOURCE.fullmatch(source) and ref in current
                     and all(record.get(k) == v for k, v in current[ref].items()))
            iface = interfaces[source][0]
            server = _server(root, source, iface)
            public = inv["peer_keys"][ref]
            peer = server["peers"][public]
            row = dict(name=record["name"], source=source, public=public, ip=_field(peer, "AllowedIPs"),
                       iface=iface, expires=record.get("expires", 0), peer=peer, context=server["context"])
            files = _files(root, row)
            row["files"] = {_file_id(row, p): base64.b64encode(data).decode() for p, data in files.items()}
            row["modes"] = {_file_id(row, p): _mode(p) for p in files}
            result[ref] = row
        _validate(root, result, present=True)
        return result


def check(root: Path, payload: Record, *, retry: bool = False) -> None:
    if payload:
        with _locked(root):
            _validate(root, payload, present=None if retry else False)
            _check_deadlines(payload)


def check_absent(root: Path, payload: Record) -> None:
    """Recheck a completed withdrawal without admitting or renewing a peer."""
    if payload:
        with _locked(root):
            _validate(root, payload, present=False)


def _check_deadlines(payload: Record) -> None:
    now = time.time()
    _require(all(not row["expires"] or row["expires"] > now for row in payload.values()),
             "Срок профиля WG/AWG уже истёк")


def _deadline(root: Path, row: Record, add: bool) -> None:
    if row["expires"]:
        path = root / hub.STORE.parent / "expiry.tsv"
        end = str(row["expires"]) if add else ""
        prefix = f"{row['name']}\t{hub.service(row)}\t"
        lines = (_read(path) or b"").decode().splitlines()
        found = [line for line in lines if line.startswith(prefix)]
        _require(found in ([], [prefix + str(row["expires"])]), "Срок WG/AWG изменился во время переноса")
        if found != ([prefix + end] if end else []):
            awg_state.set_expiry(path, row["name"], hub.service(row), end)
            az_paths._sync(path.parent)


def _edit(root: Path, row: Record, add: bool) -> None:
    path = _roster(root, row["source"], row["iface"])
    data = _read(path)
    _require(data)
    text = (data or b"").decode()
    parts = _parts(text, _stock(row))
    index = next((i for i, block in enumerate(parts[1:], 1) if block.rstrip("\r\n") == row["peer"]), None)
    if add and index is None:
        _require(text.endswith("\n"))
        if _stock(row):
            text += row["peer"] + "\n\n"
        else:
            text += "\n" + row["peer"] + "\n"
    elif not add and index is not None:
        del parts[index]
        if not _stock(row) and index == len(parts) and parts[-1].endswith("\n\n"):
            parts[-1] = parts[-1][:-1]
        text = "".join(parts)
    _write(path, data, text.encode(), _mode(path))


def replace(root: Path, expected: Record, desired: Record) -> None:
    """Apply or resume a single direction. Every durable intermediate state is replayable."""
    if not (expected or desired):
        return
    _require(not (expected and desired))
    add = bool(desired)
    payload = desired or expected
    with _locked(root):
        plans = _validate(root, payload, present=None)
        if add:
            _check_deadlines(payload)
        for row, server, files in plans:
            if not add:
                if root == LIVE:
                    _runtime(row, server, wanted=False)
                _deadline(root, row, False)
                _edit(root, row, False)
            for path, data in files.items():
                _write(path, None if add else data, data if add else None, row["modes"][_file_id(row, path)])
            if add:
                _edit(root, row, True)
                _deadline(root, row, True)
                if root == LIVE:
                    _runtime(row, server, wanted=True)
        _validate(root, payload, present=add)
