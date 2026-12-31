"""Telegram HTTPS endpoint. No registry, worker sockets or frontend state."""
import asyncio
import logging
import os
from pathlib import Path
import re
import socket
import ssl

import aiohttp
from aiohttp import web
import certifi

ORIGIN = "https://api.telegram.org"
METHODS = frozenset({
    "getMe", "getUpdates", "getFile", "getChat", "setMyCommands", "answerCallbackQuery",
    "sendChatAction", "sendMessage", "editMessageText", "editMessageReplyMarkup",
    "sendDocument", "sendPhoto", "deleteMessage",
})
MAX_UPLOAD = 52 * 1024**2
MAX_DOWNLOAD = 21 * 1024**2
MAX_JSON = 8 * 1024**2


def credential(path):
    text = path.read_text(encoding="utf-8")
    fields = re.findall(r"(?m)^[ \t]*AWG_BOT_TOKEN[ \t]*=[ \t]*(.*)$", text)
    if len(fields) == 1:
        token = fields[0].strip()
        if token[:1] in ("'", '"') and token.endswith(token[0]):
            token = token[1:-1]
        if re.fullmatch(r"[1-9][0-9]{0,15}:[A-Za-z0-9_-]{1,256}", token):
            return token
    raise ValueError("Проверьте настройки Telegram")


async def upload(request):
    size = 0
    async for block in request.content.iter_chunked(65536):
        size += len(block)
        if size > MAX_UPLOAD:
            raise ValueError("upload")
        yield block


def application(token):
    app = web.Application(client_max_size=MAX_UPLOAD)
    uid = token.split(":", 1)[0]
    slots = asyncio.Semaphore(24)
    downloads = asyncio.Semaphore(2)

    session = None

    async def client(_):
        nonlocal session
        connector = aiohttp.TCPConnector(ssl=ssl.create_default_context(cafile=certifi.where()))
        async with aiohttp.ClientSession(connector=connector, trust_env=False,
                                         cookie_jar=aiohttp.DummyCookieJar(),
                                         timeout=aiohttp.ClientTimeout(total=130, sock_connect=15)) as session:
            yield

    async def identity(_):
        return web.Response(text=uid)

    async def relay(request):
        # Construct the destination here. Never forward a client URL, headers,
        # redirects, cookies or exceptions containing the authenticated URL.
        path = request.raw_path
        if request.method == "POST" and path.startswith("/api/") and path[5:] in METHODS:
            mime = request.headers.get("Content-Type", "")
            if not re.fullmatch(r"application/x-www-form-urlencoded|multipart/form-data; boundary=[\w-]{1,70}", mime):
                raise web.HTTPUnsupportedMediaType()
            if (request.content_length or 0) > MAX_UPLOAD:
                raise web.HTTPRequestEntityTooLarge(max_size=MAX_UPLOAD, actual_size=request.content_length)
            url = f"{ORIGIN}/bot{token}/{path[5:]}"
            options = {"data": upload(request), "headers": {"Content-Type": mime}}
            limit, pool = MAX_JSON, slots
        elif request.method == "GET" and re.fullmatch(r"/file/(?:[A-Za-z0-9_-]+/){1,5}[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", path):
            url = f"{ORIGIN}/file/bot{token}/{path[6:]}"
            options = {}
            limit, pool = MAX_DOWNLOAD, downloads
        else:
            raise web.HTTPForbidden()
        try:
            async with pool, session.request(request.method, url, allow_redirects=False, **options) as reply:
                if 300 <= reply.status < 400 or (reply.content_length or 0) > limit:
                    raise ValueError("reply")
                body = bytearray()
                async for chunk in reply.content.iter_chunked(65536):
                    body.extend(chunk)
                    if len(body) > limit:
                        raise ValueError("reply")
                if token.encode() in body:
                    raise ValueError("credential")
                return web.Response(status=reply.status, body=bytes(body),
                                    content_type="application/json" if limit == MAX_JSON else "application/octet-stream")
        except (aiohttp.ClientError, OSError, ValueError):
            return web.Response(status=502, text="offline")

    app.cleanup_ctx.append(client)
    app.router.add_get("/identity", identity, allow_head=False)
    app.router.add_route("*", "/{path:.*}", relay)
    return app


if __name__ == "__main__":
    # Even debug tracebacks from the HTTP client may contain the authenticated URL.
    logging.disable(logging.CRITICAL)
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("Нужен локальный сокет Telegram")
    listener = socket.socket(fileno=3)
    if listener.family != socket.AF_UNIX or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
        raise SystemExit("Нужен локальный сокет Telegram")
    try:
        app = application(credential(Path(os.environ["CREDENTIALS_DIRECTORY"]) / "bot.env"))
    except (OSError, KeyError, ValueError):
        raise SystemExit("Не удалось прочитать настройки Telegram") from None
    web.run_app(app, sock=listener, access_log=None, print=None, handler_cancellation=True,
                shutdown_timeout=2, keepalive_timeout=20)
