"""Root-only bridge between isolated Telegram workers and the node controller."""
from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import json
import os
from pathlib import Path
import socket
import stat
import struct
import threading
import time
from typing import Any, Iterator

import az_bot_clients as clients
import az_bot_reader as reader

Record = dict[str, Any]
IPC = "run/az-hub-bot-ipc/node-portal.sock"
LIMIT = 256 * 1024
require = clients.require
fingerprint = clients.registry.fingerprint


def exchange(root: Path, request: Record) -> Record:
    raw = json.dumps(request, separators=(",", ":")).encode()
    require(len(raw) <= LIMIT)
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(1 if request.get("status") else
                        100 if request["op"] == "my-hwid" and request["extra"][0] else 8)
        conn.connect(str(root / IPC))
        require(struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] == 0)
        conn.sendall(raw)
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as stream:
            reply = stream.read(reader.MAX_REPLY + 1)
    require(0 < len(reply) <= reader.MAX_REPLY)
    result = json.loads(reply, object_pairs_hook=reader.unique_fields)
    require(type(result) is dict and "error" not in result)
    return result


def read(root: Path, uid: int, op: str, value: list[Any], extra: list[str] | None = None) -> Record:
    """No network in admin, profiles or outbound workers. Never retry a remote write."""
    extra = extra or []
    bot, key, arg = value
    live = os.path.exists(root / IPC)
    if op == "mine":
        result = clients.respond(root, uid, op, value)
        if live and result.get("enabled") is not False:
            try:
                reply = exchange(root, dict(uid=uid, op=op, value=value, extra=[], local=result["cards"]))
                if reply.get("cards") or reply.get("partial"):
                    return reply
            except (OSError, ValueError):
                if not result["cards"]:
                    return dict(cards=[], partial=True, stamp=fingerprint("partial", bot, uid))
        return result
    if live:
        with clients.read_database(root) as db:
            local = db.execute("SELECT 1 FROM bindings WHERE bot=? AND uid=? AND handle=?", (bot, uid, key)).fetchone()
        if not local:
            return exchange(root, dict(uid=uid, op=op, value=value, extra=extra, local=[]))
    if op == "my-hwid":
        from az_bot_hwid import reset
        return reset(root, bot, uid, key, arg, extra[0])
    if op == "guide":
        return clients.respond(root, uid, "card", value, guide_event=(extra[0], extra[1]))
    result = clients.respond(root, uid, op, value)
    if live and op == "card":
        # A local read must still work if the controller was just stopped.
        with suppress(OSError, ValueError):
            nav = exchange(root, dict(uid=uid, op="index", value=value, extra=[], local=[]))
            if "index" in nav:
                result["menu_index"] = nav["index"]
    return result


@dataclass(frozen=True)
class Route:
    server: str
    handle: str
    generation: str


@dataclass
class Session:
    scope: str
    routes: dict[str, Route]
    expires: float


class Gateway:
    """Only expiring routing hints. No card, secret, conversation or authorization cache."""
    def __init__(self, executor: ThreadPoolExecutor) -> None:
        self.executor = executor
        self.lock = threading.Lock()
        self.views: OrderedDict[tuple[int, int], Session] = OrderedDict()

    def remember(self, bot: int, uid: int, scope: str, routes: dict[str, Route]) -> None:
        with self.lock:
            now = time.monotonic()
            self.views.pop((bot, uid), None)
            if routes:
                self.views[bot, uid] = Session(scope, routes, now + 1800)
            while self.views and (len(self.views) > 1024 or next(iter(self.views.values())).expires < now):
                self.views.popitem(last=False)

    def listing(self, root: Path, data: Record, owner: int, uid: int, bot: int, scope: str, local: list[Record]) -> Record:
        import az_nodes
        import az_nodes_portal as portal
        items = data["nodes"]
        home = data["local"]
        calls = {s: self.executor.submit(portal.rpc, root, data, s, owner,
                                         dict(action="mine", uid=uid, value=[bot, "", ""], extra=[]))
                 for s in items if items[s]["portal"] and not az_nodes.quarantined(root, s)}
        done, pending = wait(calls.values(), timeout=4)
        for task in pending:
            task.cancel()
        rows = [dict(card) for card in local]
        routes = {card["handle"]: Route(home, card["handle"], "") for card in local}
        partial = False
        for server, task in calls.items():
            try:
                require(task in done)
                generation, reply = task.result()
                cards = reply["cards"]
                require(type(cards) is list and len(cards) <= 10000)
                extra: dict[str, Route] = {}
                new = []
                for item in cards:
                    handle, name = item["handle"], item["name"]
                    require(clients.TAG.fullmatch(handle) and type(name) is str and 0 < len(name) <= 256)
                    alias = fingerprint("portal-v1", scope, server, uid, generation, handle)[:20]
                    require(alias not in routes and alias not in extra)
                    extra[alias] = Route(server, handle, generation)
                    new.append(dict(handle=alias, name=items[server]["name"] + " · " + name, remote=True))
                rows.extend(new)
                routes.update(extra)
            except Exception:
                partial = True
        if len(rows) > len(local):
            for row in rows[:len(local)]:
                row["name"] = items[home]["name"] + " · " + row["name"]
        self.remember(bot, uid, scope, routes)
        return dict(cards=rows, partial=partial, stamp=fingerprint(scope, uid, rows, partial))

    def dispatch(self, root: Path, data: Record, owner: int, scope: str, request: Record) -> Record:
        import az_nodes_portal as portal
        uid, op, value, extra = (request[x] for x in ("uid", "op", "value", "extra"))
        portal.validate(uid, "card" if op == "index" else op, value, extra)
        bot, key, arg = value
        if op == "mine":
            return self.listing(root, data, owner, uid, bot, scope, request["local"])
        with self.lock:
            session = self.views.get((bot, uid))
        if not session or session.expires < time.monotonic() or session.scope != scope or key not in session.routes:
            require(op == "index")
            return {}
        route = session.routes[key]
        index = list(session.routes).index(key)
        if op == "index":
            require(route.server == data["local"])
            return dict(index=index) if len(session.routes) > 1 else {}
        require(route.server != data["local"] and data["nodes"][route.server]["portal"])

        def send(action: str, params: list[str]) -> Record:
            payload = dict(action=action, uid=uid, value=[bot, route.handle, arg], extra=params, epoch=route.generation)
            return portal.rpc(root, data, route.server, owner, payload)[1]

        if op == "guide":
            current = send("card", [])
            require(fingerprint(scope, key, current["stamp"]) == extra[1])
            return send("guide", [extra[0], current["stamp"]])
        result = send(op, extra)
        if op == "card":
            require(result["handle"] == route.handle)
            result.update(handle=key, remote=True, requests=[])
            result.pop("menu_index", None)
            if len(session.routes) > 1:
                result["menu_index"] = index
        if "name" in result and op in ("card", "devices", "files"):
            result["name"] = data["nodes"][route.server]["name"] + " · " + result["name"]
        if op == "devices":
            result["remote"] = True
            for device in result["items"].values():
                device.update(remote=True, report=False, pending_loss="")
        if "stamp" in result:
            result["stamp"] = fingerprint(scope, key, result["stamp"])
        return result

    def request(self, root: Path, raw: bytes) -> Record:
        import az_nodes as nodes
        import az_nodes_portal as portal
        request = json.loads(raw, object_pairs_hook=reader.unique_fields)
        if request == {"status": True}:
            return dict(pid=os.getpid(), server=nodes.load(root)["local"])
        require(request.keys() == {"uid", "op", "value", "extra", "local"})
        bot = request["value"][0]
        data = nodes.load(root)
        if not any(item["portal"] for item in data["nodes"].values()):
            require(request["op"] in ("mine", "index"))
            return {}
        owner = clients.identity(root, bot)

        def scope(current: Record) -> str:
            return fingerprint(current["local"], current["epoch"], owner, bot, portal.enabled(root, owner, bot))

        revision = scope(data)
        result = self.dispatch(root, data, owner, revision, request)
        require(scope(nodes.load(root)) == revision)
        return result


@contextmanager
def bridge(root: Path) -> Iterator[None]:
    # The caller already owns the exclusive nodes.sock lock in this root-owned directory.
    path = root / IPC
    if os.path.lexists(path):
        info = path.lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0)
        path.unlink()
    stop = threading.Event()
    with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(8) as io, ThreadPoolExecutor(4) as workers:
        listener.bind(str(path))
        try:
            path.chmod(0o600)
            listener.listen(8)
            listener.settimeout(0.5)
            gateway = Gateway(io)
            slots = threading.BoundedSemaphore(8)

            def handle(conn: socket.socket) -> None:
                try:
                    with conn:
                        reader.serve_request(conn, 0, root, gateway.request, LIMIT, root_only=True)
                finally:
                    slots.release()

            def run() -> None:
                while not stop.is_set():
                    try:
                        conn, _ = listener.accept()
                    except TimeoutError:
                        continue
                    if slots.acquire(blocking=False):
                        workers.submit(handle, conn)
                    else:
                        conn.close()

            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            try:
                yield
            finally:
                stop.set()
                thread.join(timeout=2)
        finally:
            path.unlink(missing_ok=True)
