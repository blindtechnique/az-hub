"""Forward socket-activated IPv4 streams to the private Xray listener."""
import asyncio
import os
import socket
import sys


async def copy(reader, writer):
    while chunk := await reader.read(65536):
        writer.write(chunk)
        await writer.drain()
    writer.write_eof()


async def relay(reader, client, target):
    upstream = None
    tasks = []
    try:
        src, sport = client.get_extra_info("peername")
        dst, dport = client.get_extra_info("sockname")
        incoming, upstream = await asyncio.wait_for(asyncio.open_connection(*target), 10)
        # Always generate the first header here. Never consume one from the Internet.
        upstream.write(f"PROXY TCP4 {src} {dst} {sport} {dport}\r\n".encode("ascii"))
        await upstream.drain()
        tasks.append(asyncio.create_task(copy(reader, upstream)))
        tasks.append(asyncio.create_task(copy(incoming, client)))
        await asyncio.gather(*tasks)
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        for task in tasks:
            task.cancel()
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
    host, port = sys.argv[1].rsplit(":", 1)
    asyncio.run(main((host, int(port))))
