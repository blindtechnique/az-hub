"""OpenVPN status readers and per-certificate accounting.

The caller supplies the installation paths and owns the transaction. A live
poll, a restored quota checkpoint and a disconnect share the same cursor.
"""

import csv
import hashlib
import ipaddress
import json
import re
import socket
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator
from datetime import datetime, timezone
from pathlib import Path

Owners = dict[str, tuple[str, bool, str]]
Sample = tuple[str, dict, int, int]
Checkpoints = dict[str, dict[str, list[int | str]]]


def ovpn_remote(value: str) -> str:
    # OpenVPN 2.7 includes the transport in Real Address, unlike earlier
    # status files and the trusted_ip / trusted_port disconnect fields.
    return re.sub(r"^(?:tcp[46]?(?:-server)?|udp[46]?):", "", value, flags=re.I)


def ovpn_rows(tunnel: str, text: str) -> Iterator[dict]:
    header = {}
    legacy = False
    for line in text.splitlines():
        if line.startswith("OpenVPN CLIENT LIST"):
            legacy = True
        if line.startswith(("ROUTING TABLE", "GLOBAL STATS", "END")):
            legacy = False
        fields = next(csv.reader([line], delimiter="\t" if "\t" in line else ","), [])
        if fields[:2] == ["HEADER", "CLIENT_LIST"]:
            header = {name: i+1 for i,name in enumerate(fields[2:])}
            continue
        try:
            if fields[:1] == ["CLIENT_LIST"]:
                cn, remote, raw_rx, raw_tx, since = (fields[header[k]] for k in
                    ("Common Name","Real Address","Bytes Received","Bytes Sent","Connected Since"))
                # status 2/3 can expose a certificate CN and TLS byte counts
                # before CCD admission. A denied probe on the standby must not
                # create an unowned session that blocks the later transfer.
                # Older status formats without address columns stay readable.
                if "Virtual Address" in header and not fields[header["Virtual Address"]].strip():
                    if "Virtual IPv6 Address" not in header or not fields[header["Virtual IPv6 Address"]].strip():
                        continue
                epoch = fields[header["Connected Since (time_t)"]] if "Connected Since (time_t)" in header else ""
                cid = fields[header["Client ID"]] if "Client ID" in header else ""
            elif legacy and len(fields) >= 5:
                cn, remote, raw_rx, raw_tx, since = fields[:5]
                epoch = cid = ""
            else:
                continue
            rx, tx = int(raw_rx), int(raw_tx)
            if min(rx,tx)<0 or cn in ("", "UNDEF"):
                continue
            if not epoch:
                for fmt in ("%Y-%m-%d %H:%M:%S", "%a %b %d %H:%M:%S %Y"):
                    try:
                        epoch = str(int(time.mktime(time.strptime(since,fmt))))
                        break
                    except ValueError:
                        continue
            yield dict(tunnel=tunnel,cn=cn,ip=ovpn_remote(remote).rsplit(":",1)[0].strip("[]"),remote=remote,
                       rx=rx,tx=tx,since=epoch or since,cid=cid)
        except (KeyError,IndexError,ValueError,OverflowError):
            continue


def ovpn_status(path: Path) -> str:
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(.45)
        sock.connect(str(path))
        sock.sendall(b"status 3\n")
        data = bytearray()
        deadline = time.monotonic()+1
        while len(data)<8388608 and time.monotonic()<deadline:
            part = sock.recv(65536)
            if not part:
                break
            data.extend(part)
            if data.endswith((b"\nEND\r\n", b"\nEND\n")):
                return data.decode("utf-8","replace")
        raise OSError("incomplete OpenVPN status")


def parse_openvpn_status(status_dir: str | Path, run: str | Path, read_status: Callable[[Path], str],
                         missing: list[str] | None = None, *, readable: list[str] | None = None) -> list[dict]:
    files = {path.name.removesuffix("-status.log"):path for path in Path(status_dir).glob("*-status.log")}
    sockets = {p.stem:p for p in Path(run).glob("*.sock")
               if re.fullmatch(r"(antizapret|vpn)-(tcp|udp)",p.stem) and p.is_socket()}
    out: list[dict] = []
    for tunnel in sorted(files.keys() | sockets.keys()):
        try:
            if tunnel not in sockets:
                raise OSError
            text = read_status(sockets[tunnel])
        except OSError:
            if tunnel not in files:
                if missing is not None:
                    missing.append(tunnel)
                continue
            try:
                text = files[tunnel].read_text(errors="replace")
            except OSError:
                if missing is not None:
                    missing.append(tunnel)
                continue
        if readable is not None:
            if re.search(r"(?m)^(?:OpenVPN CLIENT LIST|HEADER[,\t]CLIENT_LIST[,\t])", text):
                readable.append(tunnel)
            elif missing is not None:
                missing.append(tunnel)
        out.extend(ovpn_rows(tunnel,text))
    return out


def ovpn_owners(pki: str | Path, *, require_inventory: bool = False) -> Owners:
    # Match the inventory's CA + certificate serial, never bind an old CN to a new key.
    try:
        issuer = (Path(pki)/"ca.crt").read_text()
        lines = (Path(pki)/"index.txt").read_text().splitlines()
    except OSError:
        if require_inventory:
            raise
        return {}
    owners: dict[str, list[tuple[str, str]]] = {}
    seen: dict[str, int] = {}
    for line in lines:
        fields = line.split("\t")
        if len(fields)!=6:
            continue
        match = re.search(r"(?:^|/)CN=([^/]+)",fields[5])
        if not match:
            continue
        name = match[1]
        seen[name] = seen.get(name,0)+1
        if fields[0]=="V":
            raw = json.dumps(["openvpn",[issuer,fields[3]]],separators=(",",":"))
            owners.setdefault(name,[]).append((hashlib.sha256(raw.encode()).hexdigest(), fields[3]))
    return {name:(refs[0][0],seen[name]==1,refs[0][1]) for name,refs in owners.items() if len(refs)==1}


def adopt_ovpn_owners(c: sqlite3.Connection, owners: Owners) -> None:
    # Adopt existing lifetime rows only when the certificate history is unambiguous.
    for pk, name in c.execute("SELECT pubkey,name FROM peers WHERE origin='openvpn' AND pubkey NOT IN (SELECT pubkey FROM ovpn_owner)"):
        if name in owners and owners[name][1]:
            c.execute("INSERT OR IGNORE INTO ovpn_owner VALUES(?,?)",(pk,owners[name][0]))


def ovpn_cursor(ref: str, pk: str, remote: str, since: str) -> str:
    """Same identity for a management sample and its final disconnect."""
    identity = json.dumps([pk.split(":")[1], ovpn_remote(remote), since])
    return "quota:" + ref + ":" + hashlib.sha256(identity.encode()).hexdigest()


def ovpn_checkpoints(c: sqlite3.Connection, refs: Iterable[str], now: int) -> Checkpoints:
    """Mirror only recent metered cursors. No addresses or client names enter the registry."""
    owners = {pk: ref for pk, ref in c.execute("SELECT pubkey,ref FROM ovpn_owner") if ref in refs}
    out: Checkpoints = {}
    # A restored cursor supersedes an older raw session in the archived DB
    # until the first matching live sample or disconnect consumes it.
    for session, rx, tx, cid, seen in c.execute(
            "SELECT session,rx,tx,cid,seen FROM ovpn_sessions WHERE seen>=? ORDER BY session LIKE 'quota:%', seen",
            (now - 172800,)):
        if session.startswith("quota:"):
            _, ref, token = session.split(":")
            if ref not in refs:
                continue
        else:
            pk, remote, since = json.loads(session)
            if pk not in owners:
                continue
            ref = owners[pk]
            token = ovpn_cursor(ref, pk, remote, since).rsplit(":", 1)[1]
        # Avoid rewriting the registry every idle poll. The disconnect
        # acceptance window is 24 h, well inside the two-day retention.
        out.setdefault(ref, {})[token] = [rx, tx, cid or "", seen - seen % 300]
    return out


def ovpn_samples(c: sqlite3.Connection, entries: Iterable[dict], now: int, *,
                 owners: Owners, live_poll: bool = False) -> Iterator[Sample]:
    if live_poll:
        adopt_ovpn_owners(c, owners)
    seen = set()
    for entry in entries:
        name = entry["cn"]
        pk = f"ovpn:{entry['tunnel']}:{name}"
        if name in owners:
            ref, unique, _ = owners[name]
            old = c.execute("SELECT ref FROM ovpn_owner WHERE pubkey=?",(pk,)).fetchone()
            if (old and old[0]!=ref) or (not old and not unique):
                pk += ":"+ref
            c.execute("INSERT OR IGNORE INTO ovpn_owner VALUES(?,?)",(pk,ref))
        raw_remote = entry.get("remote", entry["ip"])
        remote = ovpn_remote(raw_remote)
        session = json.dumps([pk, remote, entry["since"]])
        cid = entry.get("cid","")
        if session in seen:
            continue
        seen.add(session)
        rx,tx = entry["rx"],entry["tx"]
        old = c.execute("SELECT rx,tx,cid FROM ovpn_sessions WHERE session=?",(session,)).fetchone()
        if old is None:
            # First read after upgrading a live 2.7 session. A disconnect
            # record can arrive before the first new management snapshot.
            family = "6" if ":" in entry["ip"] else "4"
            prefix = "tcp"+family+"-server:" if entry["tunnel"].endswith("-tcp") else "udp"+family+":"
            legacy = json.dumps([pk, raw_remote if raw_remote != remote else prefix+remote, entry["since"]])
            old = c.execute("SELECT rx,tx,cid FROM ovpn_sessions WHERE session=?", (legacy,)).fetchone()
            if old:
                c.execute("DELETE FROM ovpn_sessions WHERE session=?", (legacy,))
        if name in owners:
            saved = ovpn_cursor(ref, pk, remote, entry["since"])
            cursor = c.execute("SELECT rx,tx,cid FROM ovpn_sessions WHERE session=?", (saved,)).fetchone()
            if cursor:
                old = cursor
                c.execute("DELETE FROM ovpn_sessions WHERE session=?", (saved,))
        if old is None:
            # One-time handover of the last pre-upgrade snapshot. A new session starts at zero.
            prior = c.execute("SELECT last_rx,last_tx,last_handshake,endpoint FROM totals WHERE pubkey=?",(pk,)).fetchone()
            if prior and not c.execute("SELECT 1 FROM ovpn_started WHERE pubkey=?",(pk,)).fetchone():
                since = str(entry["since"])
                if ovpn_remote(prior[3] or "")==entry["ip"] and (not since.isdigit() or int(since)<=prior[2]):
                    old = (*prior[:2],"")
            c.execute("INSERT OR IGNORE INTO ovpn_started VALUES(?)",(pk,))
        if old and cid and old[2] and cid!=old[2]:
            old = None
        before_rx,before_tx,previous_id = old or (0,0,"")
        # A stale fallback file can lag the socket. Never count that regression as a restart.
        c.execute("INSERT OR REPLACE INTO ovpn_sessions VALUES(?,?,?,?,?)",
                  (session,max(rx,before_rx),max(tx,before_tx),cid or previous_id,now))
        yield pk,entry,max(0,rx-before_rx),max(0,tx-before_tx)
    if live_poll:
        c.execute("DELETE FROM ovpn_sessions WHERE seen < ?",(now-172800,))


def record_sessions(c: sqlite3.Connection, samples: Iterable[Sample], now: int,
                    day: str, new_ips: set[str]) -> None:
    """Write all live samples before acknowledging disconnects outside the poll."""
    for pk, entry, drx, dtx in samples:
        c.execute("""INSERT INTO peers(pubkey,name,iface,origin,first_seen,last_seen)
                     VALUES(?,?,?,?,?,?)
                     ON CONFLICT(pubkey) DO UPDATE SET name=?,iface=?,origin=?,last_seen=?""",
                  (pk, entry["cn"], entry["tunnel"], "openvpn", now, now,
                   entry["cn"], entry["tunnel"], "openvpn", now))
        rx,tx = entry["rx"],entry["tx"]
        c.execute("""INSERT INTO totals(pubkey,rx_life,tx_life,last_rx,last_tx,last_handshake,endpoint)
                     VALUES(?,?,?,?,?,?,?) ON CONFLICT(pubkey) DO UPDATE SET
                     rx_life=rx_life+excluded.rx_life,tx_life=tx_life+excluded.tx_life,
                     last_rx=excluded.last_rx,last_tx=excluded.last_tx,
                     last_handshake=excluded.last_handshake,endpoint=excluded.endpoint""",
                  (pk,drx,dtx,rx,tx,now,entry["ip"]))
        if drx or dtx:
            c.execute("""INSERT INTO daily(pubkey,day,rx,tx) VALUES(?,?,?,?)
                         ON CONFLICT(pubkey,day) DO UPDATE SET rx=rx+?, tx=tx+?""",
                      (pk, day, drx, dtx, drx, dtx))
        c.execute("INSERT INTO samples(ts,pubkey,rx,tx,handshake) VALUES(?,?,?,?,?)",
                  (now, pk, rx, tx, now))
        if entry["ip"] and entry["ip"] not in ("(none)", ""):
            last_conn = c.execute(
                "SELECT ip FROM connections WHERE pubkey=? ORDER BY ts DESC LIMIT 1",
                (pk,)).fetchone()
            if last_conn is None or last_conn[0] != entry["ip"]:
                c.execute("""INSERT INTO connections(pubkey,ts,ip,rx_start,tx_start)
                             VALUES(?,?,?,?,?)""", (pk, now, entry["ip"], rx, tx))
                new_ips.add(entry["ip"])


def apply_ovpn_final(c: sqlite3.Connection, event: dict, owners: Owners) -> int:
    """Reconcile a trusted disconnect with the last poll, never mark it online."""

    def number(field: str, maximum: int = 2**63-1) -> int:
        value = str(event.get(field, ""))
        if not re.fullmatch("[0-9]{1,19}", value) or int(value) > maximum:
            raise ValueError("Invalid OpenVPN counter")
        return int(value)

    if not isinstance(event, dict):
        raise ValueError("Invalid OpenVPN record")
    name, tunnel = event.get("common_name"), event.get("dev")
    if (not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", name)
            or not isinstance(tunnel, str) or not re.fullmatch(r"(antizapret|vpn)-(tcp|udp)", tunnel)):
        raise ValueError("Invalid OpenVPN profile")
    serial = event.get("tls_serial_hex_0")
    if (name not in owners or not isinstance(serial, str)
            or not re.fullmatch(r"[a-fA-F0-9]{1,64}", serial.replace(":", ""))
            or int(serial.replace(":", ""), 16) != int(owners[name][2], 16)):
        raise ValueError("OpenVPN certificate mismatch")
    ip = ipaddress.ip_address(str(event.get("trusted_ip") or event.get("trusted_ip6")))
    port = number("trusted_port", 65535)
    start = number("time_unix")
    end = start + number("time_duration")
    now = int(time.time())
    # Never replay an event after the two-day session checkpoint retention.
    if not port or not start or not now-86400 <= end <= now+5:
        raise ValueError("Invalid OpenVPN disconnect time or port")
    remote = f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"
    entry = dict(tunnel=tunnel, cn=name, ip=str(ip), remote=remote, since=str(start),
                 rx=number("bytes_received"), tx=number("bytes_sent"))
    day = datetime.fromtimestamp(end, timezone.utc).strftime("%Y-%m-%d")
    (pk, _, rx, tx), = ovpn_samples(c, [entry], now, owners=owners)
    if not (rx or tx):
        return 0
    c.execute("""INSERT INTO peers(pubkey,name,iface,origin,first_seen,last_seen)
                 VALUES(?,?,?,'openvpn',?,?) ON CONFLICT(pubkey) DO UPDATE SET
                 last_seen=max(last_seen,excluded.last_seen)""", (pk,name,tunnel,start,end))
    c.execute("""INSERT INTO totals(pubkey,rx_life,tx_life) VALUES(?,?,?)
                 ON CONFLICT(pubkey) DO UPDATE SET rx_life=rx_life+excluded.rx_life,
                 tx_life=tx_life+excluded.tx_life""", (pk,rx,tx))
    c.execute("""INSERT INTO daily(pubkey,day,rx,tx) VALUES(?,?,?,?)
                 ON CONFLICT(pubkey,day) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx""",
              (pk,day,rx,tx))
    if not c.execute("SELECT 1 FROM connections WHERE pubkey=? AND ip=? AND ts>=? LIMIT 1",
                     (pk,str(ip),start)).fetchone():
        c.execute("INSERT INTO connections(pubkey,ts,ip,rx_start,tx_start) VALUES(?,?,?,?,?)",
                  (pk,start,str(ip),0,0))
    return rx + tx
