"""CI and local network test. Run in a new namespace with loopback only.

unshare --map-root-user --net python3 -IB tests/vless_calls.py STOCK_XRAY CALLS_XRAY
"""
import argparse
import asyncio
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "vless"), str(ROOT / "overlay/bin")]
import android_profile
import profiles as p
import az_calls_assets as assets
import az_calls_linux as linux

LOCAL = "127.0.0.1"
RELAY = "157.240.27.52"
OTHER = "93.184.216.35"
HOST = "calls.test"
FAKE = "10.30.0.17"


def run(*cmd):
    return sp.check_output(cmd, stderr=sp.PIPE, timeout=8).decode()


@contextmanager
def process(*cmd, **env):
    with tempfile.TemporaryFile() as logs:
        proc = sp.Popen(cmd, stdout=logs, stderr=logs, env={**os.environ, **env})
        try:
            yield proc
        finally:
            proc.terminate()
            proc.wait(timeout=6)
            if proc.returncode not in (0, -15):
                logs.seek(0)
                print("process exited", proc.returncode, logs.read().decode(errors="replace")[-600:], file=sys.stderr)


def wait(port, proc, host=LOCAL):
    for _ in range(120):
        if proc.poll() is not None:
            raise RuntimeError("local Xray failed to start")
        try:
            with socket.create_connection((host, port), timeout=.2):
                return
        except OSError:
            time.sleep(.025)
    raise RuntimeError(f"listener {port} unavailable")


@contextmanager
def front(config, cert, key):
    """Stand in for HAProxy (PROXY v1) and nginx (terminate h2 TLS)."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.set_alpn_protocols(["h2"])
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever)
    thread.start()

    async def pump(reader, writer):
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        finally:
            writer.close()

    async def forward(src, client, port):
        try:
            back, dst = await asyncio.open_connection(p.addr(config, "transit"), port)
            if port != 14445:
                dst.write(b"PROXY TCP4 192.0.2.2 192.0.2.1 54321 443\r\n")
            await asyncio.gather(pump(src, dst), pump(back, client))
        finally:
            client.close()

    async def origin(reader, writer):
        writer.close()

    async def serve():
        servers.append(await asyncio.start_server(origin, LOCAL, 19443, ssl=tls))
        for name, internal in p.backends(config).items():
            port = {p.INBOUND: config["port"], p.XHTTP: config["xhttp_port"], p.TLS: config["tls_port"]}[name]
            servers.append(await asyncio.start_server(
                lambda r, w, n=internal: forward(r, w, n), LOCAL, port, ssl=tls if name == p.TLS else None))

    async def stop():
        for server in servers:
            server.close()
            await server.wait_closed()
        tasks = [t for t in asyncio.all_tasks() if t != asyncio.current_task()]
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    servers = []
    try:
        asyncio.run_coroutine_threadsafe(serve(), loop).result(5)
        yield
    finally:
        asyncio.run_coroutine_threadsafe(stop(), loop).result(5)
        loop.call_soon_threadsafe(loop.stop)
        thread.join()
        loop.close()


QUESTION = b"\5relay\10whatsapp\3net\0\0\1\0\1"


@contextmanager
def resolver(ip):
    """The existing AZ resolver returns a server Fake IP for this one domain."""
    done = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind((ip, 53))
        server.settimeout(.1)

        def reply():
            while not done.is_set():
                try:
                    query, sender = server.recvfrom(1024)
                except socket.timeout:
                    continue
                if query[12:].lower().startswith(QUESTION):
                    header = struct.pack("!5H", 0x8180, 1, 1, 0, 0)
                    answer = struct.pack("!HHHIH", 0xc00c, 1, 1, 60, 4) + socket.inet_aton(FAKE)
                    server.sendto(query[:2] + header + query[12:12 + len(QUESTION)] + answer, sender)

        thread = threading.Thread(target=reply)
        thread.start()
        try:
            yield
        finally:
            done.set()
            thread.join()


def fake_address():
    """Ask the generated mobile profile's DNS, then use the returned app address."""
    with socks() as udp:
        header = b"\0\0\0\1" + socket.inet_aton(OTHER) + struct.pack("!H", 53)
        question = struct.pack("!6H", 17, 256, 1, 0, 0, 0) + QUESTION
        udp.send(header + question)
        reply = udp.recv(2048)
        assert reply.startswith(header + question[:2])
        assert reply[-4:-2] in (bytes([198, 18]), bytes([198, 19])), reply
        return socket.inet_ntoa(reply[-4:])


def profile(config, user, mode, kind, cert, *, legacy=False):
    routes = [config["fake"]] if legacy else [config["fake"], RELAY + "/32"]
    result = p.client(config, user, mode, routes)
    if mode == "az":
        result = android_profile.android(result, "happ")
    if kind != "tcp":
        p.xhttp_profile(result, p.inputs(config)[kind], HOST if kind == "tls" else None)
    if kind == "tls":
        out = result["outbounds"][0]
        out["settings"]["vnext"][0]["address"] = LOCAL
        stream = out["streamSettings"]
        stream["xhttpSettings"]["host"] = HOST
        stream["tlsSettings"].update(disableSystemRoot=True,
            certificates=[dict(usage="verify", certificateFile=str(cert))])
    return result


@contextmanager
def socks():
    with socket.create_connection((LOCAL, 10808), timeout=3) as ctrl, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        ctrl.sendall(b"\5\1\0")
        assert ctrl.recv(2) == b"\5\0"
        ctrl.sendall(bytes.fromhex("05030001000000000000"))
        ack = ctrl.recv(50)
        assert ack[1] == 0
        udp.connect((LOCAL, int.from_bytes(ack[-2:], "big")))
        udp.settimeout(4)
        yield udp


def exchange(udp, receiver, data, answer=None, dest=None):
    host, port = receiver.getsockname()
    hdr = b"\0\0\0\1" + socket.inet_aton(dest or host) + struct.pack("!H", port)
    udp.send(hdr + data)
    got, sender = receiver.recvfrom(2048)
    assert got == data
    reply = answer or data
    receiver.sendto(reply, sender)
    packet = udp.recv(2048)
    assert packet == hdr + reply, (packet[:20], hdr)
    return sender


def stun(kind, attrs=b""):
    return struct.pack("!HHI", kind, len(attrs), 0x2112A442) + os.urandom(12) + attrs


def call(receiver, control, expected, dest=None):
    # TURN Allocate, ChannelBind and bidirectional ChannelData. The same
    # channel number is deliberately reused by all test accounts and tags.
    with socks() as first, socks() as second:
        allocate = stun(3)
        sender = exchange(first, receiver, allocate, b"\1\3" + allocate[2:], dest)
        assert sender[0] == expected, (sender[0], expected)
        bind = stun(9, bytes.fromhex("000c000440010000"))
        assert exchange(first, receiver, bind, b"\1\11\0\0" + bind[4:20], dest) == sender
        media = b"\x40\1\0\x40" + os.urandom(64)
        assert exchange(first, receiver, media, dest=dest) == sender
        assert exchange(second, receiver, media, dest=dest) == sender, "relay changed on a new client socket"
        assert exchange(second, control, b"ordinary")[0] == expected
        assert exchange(second, receiver, media, dest=dest) == sender
        return sender


def exercise(stock, core, folder):
    cert, key = folder / "cert.pem", folder / "key.pem"
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=" + HOST, "-addext", "subjectAltName=DNS:" + HOST, "-keyout", key, "-out", cert)
    keys = [line.partition(": ")[2] for line in run(stock, "x25519").splitlines()]
    config = dict(host=LOCAL, port=21443, xhttp_port=21444, tls_port=21445,
                  users={name: p.new_user() for name in ("alice", "bob", "legacy")},
                  fake="10.30.0.0/15", az="10.29.17.0/24", vpn="10.28.17.0/24",
                  transit="10.13.1.0/24", private=keys[0], public=keys[1], sid="12345678", sni=HOST)
    for ip in [p.addr(config, mode) for mode in ("az", "vpn", "transit")] + [RELAY, OTHER, FAKE, p.addr(config, "az", 1)]:
        run("ip", "addr", "add", ip + "/32", "dev", "lo")
    server = p.server(config)
    assert len(linux.vless_transports(server)) == 3
    for inbound in server["inbounds"]:
        stream = inbound["streamSettings"]
        if stream["security"] == "reality":
            stream["realitySettings"]["target"] = LOCAL + ":19443"
    path = folder / "server.json"
    path.write_text(json.dumps(server))
    with ExitStack() as stack:
        def listener(host, port):
            s = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            s.bind((host, port))
            # A cold REALITY listener can wait one five-second interval
            # for the local target probe before delivering its first frame.
            s.settimeout(11)
            return s
        relay, control, direct = listener(RELAY, 3478), listener(RELAY, 3479), listener(OTHER, 3478)
        fake, fake_control = listener(FAKE, 3478), listener(FAKE, 3479)
        stack.enter_context(resolver(p.addr(config, "az", 1)))
        stack.enter_context(front(config, cert, key))
        proc = stack.enter_context(process(core, "run", "-c", path, AZ_RELAY_CIDRS=RELAY + "/32"))
        wait(10085, proc)
        used = set()
        transports = tuple(p.inputs(config))
        assert set(transports) == {"tcp", "xhttp", "tls"} and len(transports) == 3
        completed = set()
        for kind in transports:
            for mode, name in (("az", "alice"), ("az", "bob"), ("vpn", "alice"), ("az", "legacy")):
                print(kind, name, mode, end=" ", flush=True)
                legacy = name == "legacy"
                payload = profile(config, config["users"][name], mode, kind, cert, legacy=legacy)
                cp = folder / "client.json"
                cp.write_text(json.dumps(payload))
                with process(stock, "run", "-c", cp, SSL_CERT_FILE=str(cert)) as client:
                    wait(10808, client)
                    if legacy:
                        # The unlisted literal must still bypass the tunnel.
                        with socks() as udp:
                            assert exchange(udp, relay, b"direct")[0] == RELAY
                    else:
                        sender = call(relay, control, p.addr(config, mode))
                        assert sender not in used, "cross-account, mode or transport reuse"
                        used.add(sender)
                    if mode == "az":
                        addr = fake_address()
                        via_dns = call(fake, fake_control, p.addr(config, mode), addr)
                        assert via_dns not in used
                        used.add(via_dns)
                    with socks() as udp:
                        addr = exchange(udp, direct, b"ordinary")[0]
                        assert addr == (p.addr(config, "vpn") if mode == "vpn" else OTHER), addr
                    with socks() as udp:
                        assert exchange(udp, fake, b"ordinary fake IP")[0] == p.addr(config, mode)
                completed.add((kind, mode, name))
                print("OK", flush=True)
        if len(completed) != 12:
            raise RuntimeError(f"VLESS calls · выполнено {len(completed)} из 12 сценариев")


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("stock", type=Path)
    args.add_argument("core", type=Path)
    opts = args.parse_args()
    if not __debug__ or socket.if_nameindex() != [(1, "lo")] or run("ip", "route", "show").strip():
        raise SystemExit("Use a new unshare --map-root-user --net namespace")
    assert assets.sha(opts.stock) == assets.XRAY
    assert assets.sha(opts.core) in (assets.HASHES["xray"], assets.PREVIOUS_ENGINES["xray"])
    run("ip", "link", "set", "lo", "up")
    with tempfile.TemporaryDirectory() as tmp:
        exercise(opts.stock, opts.core, Path(tmp))
