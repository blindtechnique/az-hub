"""One bounded JSON pipe over an explicitly pinned OpenSSH connection."""
from contextlib import contextmanager, suppress
import json
import subprocess
from threading import Thread
from typing import Any, Iterator

LIMIT = 16 * 1024 * 1024
RPC_TIMEOUT = 120


def ssh(host: str, port: int, identity: str, known: str, remote: str) -> list[str]:
    # Hosts, key paths and remote command are supplied only by the local console.
    return [
        "/usr/bin/ssh", "-4", "-F", "/dev/null", "-T",
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
        "-o", "PreferredAuthentications=publickey", "-o", "ForwardAgent=no",
        "-o", "ProxyCommand=none", "-o", "ClearAllForwardings=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f'UserKnownHostsFile="{known}"', "-o", "UpdateHostKeys=no",
        "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3",
        "-i", identity, "-p", str(port), "root@" + host, remote,
    ]


class Uncertain(ValueError):
    """I/O stopped before a trustworthy reply. Do not retry or reverse blindly."""


class Refused(ValueError):
    """A complete, explicit rejection from the locked peer."""


class Node:
    limit = LIMIT
    timeout = RPC_TIMEOUT

    def __init__(self, process: subprocess.Popen[bytes]) -> None:
        self.process = process

    def __call__(self, op: str, **kwargs: Any) -> dict[str, Any]:
        data = json.dumps(dict(op=op, **kwargs), separators=(",", ":"), allow_nan=False).encode() + b"\n"
        if len(data) >= self.limit:
            raise Uncertain("Данные карточки превышают предел переноса")
        process = self.process
        response: list[bytes] = []

        def exchange() -> None:
            assert process.stdin is not None and process.stdout is not None
            with suppress(OSError, ValueError):
                process.stdin.write(data)
                process.stdin.flush()
                response.append(process.stdout.readline(self.limit + 1))

        # Bound both the write and the reply. A lost acknowledgement must
        # never trigger an implicit retry or an automatic reverse operation.
        io = Thread(target=exchange, daemon=True)
        io.start()
        try:
            io.join(self.timeout)
            if io.is_alive():
                raise Uncertain("Истекло время ожидания ВМ. Для продолжения сохраните прежнее подтверждение")
        except BaseException:
            # Interrupt a blocked pipe writer before closing its buffered stdin.
            process.kill()
            io.join(timeout=5)
            raise
        if not response or not response[0]:
            raise Uncertain("Нет ответа ВМ. Проверьте SSH, ключи и состояние обработчика")
        line = response[0]
        if len(line) > self.limit or not line.endswith(b"\n"):
            raise Uncertain("Неполный или слишком большой ответ ВМ")
        try:
            reply = json.loads(line.decode("utf-8"))
        except ValueError:
            raise Uncertain("Некорректный ответ ВМ") from None
        if isinstance(reply, dict):
            if reply.get("ok") is True and isinstance(reply.get("result"), dict):
                return reply["result"]
            error = reply.get("error")
            if (reply.get("ok") is False and isinstance(error, str)
                    and error.isprintable() and 0 < len(error) <= 500):
                # Only this field is explicitly public in the VM protocol.
                raise Refused(error)
        raise Uncertain("Неизвестный ответ ВМ")


@contextmanager
def connection(command: list[str], factory: type[Node] = Node) -> Iterator[Node]:
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as process:
        try:
            yield factory(process)
        finally:
            assert process.stdin is not None
            with suppress(OSError):
                process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
