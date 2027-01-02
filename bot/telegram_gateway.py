"""Telegram HTTPS endpoint. No registry, worker sockets or frontend state."""
import asyncio
from contextlib import ExitStack
import hashlib
import json
import logging
import sys
import tempfile
from urllib.parse import parse_qsl
import os
from pathlib import Path
import re
import socket
import ssl

import aiohttp
from aiohttp import web
import certifi

if __name__ == "__main__":
    # -I removes the script directory. Only use the two read-only application mounts.
    sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent)]
from telegram_policy import Policy, check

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


TARGETED = {"sendMessage", "editMessageText", "editMessageReplyMarkup", "sendDocument", "sendPhoto",
            "deleteMessage", "sendChatAction", "answerCallbackQuery"}


async def parse_fields(request, held):
    fields = {}
    file = None
    if request.content_type == "application/x-www-form-urlencoded":
        for key, value in parse_qsl((await request.read()).decode(), keep_blank_values=True,
                                    errors="strict", max_num_fields=40):
            check(key not in fields)
            fields[key] = value
    else:
        multi = await request.multipart()
        size = 0
        while part := await multi.next():
            check(isinstance(part, aiohttp.BodyPartReader))
            key = part.name
            check(key and key not in fields and len(fields) < 40 and (not file or file[0] != key))
            check(len(part.headers.getall("Content-Disposition", [])) == 1)
            check(not {"Content-Transfer-Encoding", "Content-Encoding"}.intersection(part.headers))
            name = part.filename
            if name is not None:
                check(not file and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", key))
                check(re.fullmatch(r'[^"/\\\x00-\x1f]{1,240}', name))
                target = held.enter_context(tempfile.TemporaryFile())
                h = hashlib.sha256()
            else:
                value = bytearray()
            while chunk := await part.read_chunk(size=65536):
                size += len(chunk)
                check(size <= MAX_UPLOAD)
                if name is None:
                    value.extend(chunk)
                    check(len(value) <= 65536)
                else:
                    h.update(chunk)
                    target.write(chunk)
            if name is None:
                fields[key] = value.decode("utf8")
            else:
                target.seek(0)
                file = (key, name, target, h.hexdigest())
    check(all(re.fullmatch(r"[a-z_]{1,50}", key) and len(value) <= 65536 for key, value in fields.items()))
    return fields, file


async def authorized_upload(request, method, policy, held):
    fields, file = await parse_fields(request, held)
    context = json.loads(fields.pop("az_context", "[null,null]"))
    check(type(context) is list and len(context) == 2)
    check(not fields.keys() & {"inline_message_id", "business_connection_id", "direct_messages_topic_id",
                               "message_thread_id", "thumbnail", "reply_parameters", "reply_to_message_id"})
    check("az_qr" not in fields or file and context[1] is None)
    attachment = {"sendDocument":"document", "sendPhoto":"photo"}.get(method)
    if attachment:
        check(file and fields.get(attachment) == "attach://" + file[0] and file[0] not in fields)
        check({"document", "photo"}.intersection(fields) == {attachment})
    else:
        check(not file and not fields.keys() & {"document", "photo"})
    if file:
        if file[2].read(10) == b"AWG-ENC-1\n":
            check(file[1].endswith(".tar.gz.enc") or file[1].endswith(".tar.gz.enc.part001"))
        file[2].seek(0)
    await policy.admit(method, fields, (file[1], file[3]) if file else None, context)
    check("az_qr" not in fields)
    # Forward only the parsed request that passed the checks. No extra fields from raw MIME.
    form = aiohttp.FormData(quote_fields=False)
    for key, value in fields.items():
        form.add_field(key, value)
    if file:
        form.add_field(file[0], file[2], filename=file[1])
    return {"data": form}


def application(token, *, policy=None):
    app = web.Application(client_max_size=MAX_UPLOAD)
    uid = token.split(":", 1)[0]
    policy = policy or Policy(int(uid))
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
        method = None
        if request.method == "POST" and path.startswith("/api/") and path[5:] in METHODS:
            mime = request.headers.get("Content-Type", "")
            if not re.fullmatch(r"application/x-www-form-urlencoded|multipart/form-data; boundary=[\w-]{1,70}", mime):
                raise web.HTTPUnsupportedMediaType()
            if (request.content_length or 0) > MAX_UPLOAD:
                raise web.HTTPRequestEntityTooLarge(max_size=MAX_UPLOAD, actual_size=request.content_length)
            method = path[5:]
            url = f"{ORIGIN}/bot{token}/{path[5:]}"
            options = {"data": upload(request), "headers": {"Content-Type": mime}}
            limit, pool = MAX_JSON, slots
        elif request.method == "GET" and re.fullmatch(r"/file/(?:[A-Za-z0-9_-]+/){1,5}[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", path):
            url = f"{ORIGIN}/file/bot{token}/{path[6:]}"
            options = {}
            limit, pool = MAX_DOWNLOAD, downloads
        else:
            raise web.HTTPForbidden()
        async with pool:
            with ExitStack() as held:
                if method in TARGETED:
                    try:
                        options = await authorized_upload(request, method, policy, held)
                    except (ValueError, KeyError, TypeError, IndexError, AttributeError, OSError, asyncio.TimeoutError,
                            aiohttp.ClientError, AssertionError, asyncio.IncompleteReadError):
                        return web.json_response({"ok": False, "error_code": 403,
                                                  "description": "Delivery not authorized"}, status=403)
                return await upstream(request, method, url, options, limit)

    async def upstream(request, method, url, options, limit):
        try:
            async with session.request(request.method, url, allow_redirects=False, **options) as reply:
                if 300 <= reply.status < 400 or (reply.content_length or 0) > limit:
                    raise ValueError("reply")
                body = bytearray()
                async for chunk in reply.content.iter_chunked(65536):
                    body.extend(chunk)
                    if len(body) > limit:
                        raise ValueError("reply")
                if token.encode() in body:
                    raise ValueError("credential")
                if method == "getMe" and reply.status == 200:
                    me = json.loads(body)
                    if me.get("ok") and me["result"]["id"] == policy.bot:
                        policy.username = me["result"].get("username")
                if method == "getUpdates" and reply.status == 200:
                    batch = json.loads(body)
                    if batch.get("ok"):
                        await policy.observe(batch["result"])
                return web.Response(status=reply.status, body=bytes(body),
                                    content_type="application/json" if limit == MAX_JSON else "application/octet-stream")
        except (aiohttp.ClientError, OSError, ValueError, TypeError, KeyError, AttributeError, asyncio.TimeoutError):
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
