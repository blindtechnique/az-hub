"""aiogram transport for the unprivileged AZ Hub frontend."""
import http.client
import os
from pathlib import Path
import re
import socket
import stat

from aiogram import Bot
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.client.telegram import TelegramAPIServer
from aiogram.exceptions import TelegramNetworkError
from aiohttp import ClientSession, UnixConnector

SOCKET = "/run/az-hub-bot-ipc/telegram.sock"
API = TelegramAPIServer(base="http://localhost/api/{method}", file="http://localhost/file/{path}")


class LocalSession(AiohttpSession):
    """Keep aiogram's multipart codec, response types and session middleware."""

    def __init__(self, path):
        super().__init__(api=API)
        self.path = path

    async def create_session(self):
        if self._session is None or self._session.closed:
            self._session = ClientSession(connector=UnixConnector(path=self.path, limit=24))
        return self._session

    def check_response(self, bot, method, status_code, content):
        if status_code == 502 and content == "offline":
            raise TelegramNetworkError(method=method, message="Нет связи с Telegram")
        return super().check_response(bot, method, status_code, content)


def check_socket(path):
    # asyncio calls listen() again after activation. Peer credentials can
    # then reflect the dynamic service uid instead of PID 1. Only root can
    # replace the socket in this fixed directory.
    parent = Path(path).parent.lstat()
    node = Path(path).lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid or parent.st_mode & 0o022
            or not stat.S_ISSOCK(node.st_mode) or node.st_uid or node.st_gid != os.getegid()
            or stat.S_IMODE(node.st_mode) != 0o660):
        raise ValueError("Проверьте владельца и права сокета Telegram")


def identity(path):
    check_socket(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(15)
        conn.connect(path)
        conn.sendall(b"GET /identity HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        with http.client.HTTPResponse(conn) as reply:
            reply.begin()
            value = reply.read(19)
            if reply.status != 200 or not re.fullmatch(rb"[1-9][0-9]{0,15}", value):
                raise ValueError("Не удалось определить ID бота")
            return value.decode("ascii")


def local_bot(path=SOCKET):
    # aiogram uses the numeric prefix for FSM keys. The suffix is not a credential.
    return Bot(identity(path) + ":local", session=LocalSession(path))
