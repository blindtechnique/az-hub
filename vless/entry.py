"""Forward socket-activated IPv4 streams to the private Xray listener."""
import asyncio
import os
import socket
from pathlib import Path
import sys


# Only the root-owned, managed nginx site can turn on the shared listener.
# Never use client input as a path, upstream address or PROXY header.
FRONT = Path("/etc/nginx/conf.d/az-hub-public.conf")
MARKER = b"# AZ-Hub shared 443 "
WEB = "/run/az-hub-public.sock"
LIMIT = 65536
HALF_CLOSE_IDLE = 60.0
HTTPS = FRONT.with_name("az-tls.conf")
HTTPS_MARKER = b"# AZ-Hub HTTPS 443 "
PRIVATE = Path("/etc/az-hub-private")
SOCKET_DIR = PRIVATE / "web"
MOUNT = Path("/run/az-entry-web")


def https_name():
    try:
        with HTTPS.open("rb") as f:
            line = f.readline(300)
        if line.startswith(HTTPS_MARKER):
            return line[len(HTTPS_MARKER):].strip().lower()
    except OSError:
        pass
    return None


def public_name():
    try:
        with FRONT.open("rb") as f:
            line = f.readline(300)
        if line.startswith(MARKER):
            return line[len(MARKER):].strip().lower()
    except OSError:
        pass
    return None


def server_name(hello):
    """Read only the SNI extension from a complete ClientHello body."""
    def take(size):
        nonlocal data
        if size > len(data):
            raise ValueError
        part, data = data[:size], data[size:]
        return part

    def vector(width=2):
        return take(int.from_bytes(take(width), "big"))

    data = memoryview(hello)[34:]  # legacy_version and random
    try:
        vector(1)
        vector()
        vector(1)
        extensions = vector()
        if data:
            return None
        data = extensions
        name = None
        while data:
            kind, value = take(2), vector()
            if kind != b"\0\0":
                continue
            if name is not None:
                return None
            remaining, data = data, value
            names = vector()
            if data:
                return None
            data = names
            if take(1) != b"\0":
                return None
            name = bytes(vector()).lower().removesuffix(b".")
            if data or not name or len(name) > 253:
                return None
            data = remaining
        return name
    except ValueError:
        return None


async def inspect_hello(reader, prefix):
    # A TCP read can contain several TLS records or a fraction of one.
    # Preserve even incomplete reads on timeout for transparent forwarding.
    hello = bytearray()
    pos = 0
    while len(prefix) < LIMIT:
        chunk = await reader.read(min(8192, LIMIT - len(prefix)))
        if not chunk:
            return None
        prefix.extend(chunk)
        while pos < len(prefix):
            if prefix[pos] != 22:
                return None
            if len(prefix) - pos < 5:
                break
            size = int.from_bytes(prefix[pos+3:pos+5], "big")
            if prefix[pos+1] != 3 or not 0 < size <= 16384:
                return None
            end = pos + 5 + size
            if end > len(prefix):
                break
            hello.extend(prefix[pos+5:end])
            pos = end
            if hello[0] != 1:
                return None
            if len(hello) >= 4:
                length = int.from_bytes(hello[1:4], "big")
                if length > LIMIT:
                    return None
                if len(hello) >= length + 4:
                    return server_name(hello[4:length+4])
    return None


async def forward(reader, client, incoming, upstream):
    """Bound idle half-closes without timing out a live one-way response."""
    loop = asyncio.get_running_loop()
    deadline = None

    async def copy(source, dest):
        nonlocal deadline
        while chunk := await source.read(65536):
            dest.write(chunk)
            await dest.drain()
            if deadline is not None:
                deadline = loop.time() + HALF_CLOSE_IDLE
        dest.write_eof()

    tasks = (asyncio.create_task(copy(reader, upstream)),
             asyncio.create_task(copy(incoming, client)))
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
        if pending:
            # One FIN was forwarded. The peer may still send a long response,
            # or never close its side. Only progress in that direction counts.
            deadline = loop.time() + HALF_CLOSE_IDLE
            while pending:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    # close() alone can leave a blocked write buffer attached.
                    client.transport.abort()
                    upstream.transport.abort()
                    return
                done, pending = await asyncio.wait(pending, timeout=remaining)
                for task in done:
                    task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def relay(reader, client, target):
    upstream = None
    try:
        src, sport = client.get_extra_info("peername")
        dst, dport = client.get_extra_info("sockname")
        prefix = bytearray()
        shared = https_name() if dport == 443 else None
        host = (shared or public_name()) if dport == 443 else None
        if target is None and not shared:
            return
        website = target is None
        if host and target is not None:
            try:
                website = await asyncio.wait_for(inspect_hello(reader, prefix), 5) == host
            except asyncio.TimeoutError:
                pass
        header = f"PROXY TCP4 {src} {dst} {sport} {dport}\r\n".encode("ascii")
        if website:
            # systemd exposes only the socket directory in the entry mount namespace.
            # Root-only maintenance and the disposable lab can use the original path.
            folder = SOCKET_DIR if os.geteuid() == 0 else MOUNT
            path = folder / "https.sock" if shared else WEB
            incoming, upstream = await asyncio.wait_for(asyncio.open_unix_connection(path), 5)
            if shared:
                upstream.write(header)
        else:
            incoming, upstream = await asyncio.wait_for(asyncio.open_connection(*target), 10)
            upstream.write(header)
        upstream.write(prefix)
        del prefix
        await upstream.drain()
        await forward(reader, client, incoming, upstream)
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        client.close()
        if upstream:
            upstream.close()


async def main(target):
    count = int(os.environ["LISTEN_FDS"])
    if int(os.environ["LISTEN_PID"]) != os.getpid() or count < 1:
        raise SystemExit("Expected systemd listening sockets")
    active = set()

    def accept(reader, writer):
        if len(active) >= 4096:
            writer.close()
            return
        task = asyncio.create_task(relay(reader, writer, target))
        active.add(task)
        task.add_done_callback(active.discard)

    servers = [await asyncio.start_server(accept, sock=socket.socket(fileno=fd))
               for fd in range(3, 3 + count)]
    await asyncio.gather(*(server.serve_forever() for server in servers))


if __name__ == "__main__":
    if sys.argv[1:] == ["--https-only"]:
        asyncio.run(main(None))
    else:
        host, port = sys.argv[1].rsplit(":", 1)
        asyncio.run(main((host, int(port))))
