#!/usr/bin/env python3
"""Host-side console for a transfer between two local SSH forwards."""
import argparse
from contextlib import contextmanager, suppress
import json
from pathlib import Path
import re
import subprocess
import sys
from threading import Thread
from typing import Any, Iterator, NoReturn
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parent))
from move_protocol import reserve_openvpn, transfer


LIMIT = 16 * 1024 * 1024
RPC_TIMEOUT = 120
REMOTE = "/usr/bin/python3 -IBu /opt/az-hub-move/az_move.py"


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse's default diagnostics echo invalid command-line arguments.
        self.exit(2, "Проверьте параметры команды. Справка доступна через --help.\n")


def _file(value: str) -> str:
    path = Path(value).resolve(strict=True)
    if not path.is_file() or not str(path).isprintable() or any(c in str(path) for c in ('"', '%', '$')):
        raise ValueError
    return str(path)


def parse(argv: list[str] | None) -> argparse.Namespace:
    parser = Parser(prog="move_card.py", allow_abbrev=False,
                    description="Перенос одной карточки между двумя локальными ВМ. По умолчанию выводится план.")
    parser.add_argument("--source", type=int, required=True, help="Локальный SSH-порт исходной ВМ")
    parser.add_argument("--destination", type=int, required=True, help="Локальный SSH-порт принимающей ВМ")
    parser.add_argument("--identity", required=True, help="Файл ключа SSH")
    parser.add_argument("--known-hosts", required=True, help="Файл с проверенными ключами обеих ВМ")
    parser.add_argument("--client", required=True, help="Постоянный UUID клиента")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--apply", metavar="SHA256", help="Применить план или продолжить по прежнему подтверждению")
    action.add_argument("--reserve-openvpn", action="store_true",
                        help="Заранее запретить сертификаты карточки на изолированной принимающей ВМ")
    args = parser.parse_args(argv)
    try:
        if args.source == args.destination or not all(1 <= port <= 65535 for port in (args.source, args.destination)):
            raise ValueError
        if str(UUID(args.client)) != args.client.lower():
            raise ValueError
        if args.apply is not None and not re.fullmatch("[0-9a-fA-F]{64}", args.apply):
            raise ValueError
        args.client = args.client.lower()
        args.apply = (args.apply or "").lower()
        args.identity = _file(args.identity)
        args.known_hosts = _file(args.known_hosts)
    except (OSError, ValueError, RuntimeError):
        parser.error("parameters")
    return args


def _ssh(args: argparse.Namespace, port: int) -> list[str]:
    # No hostnames, SSH configuration, agents, proxies or remote shell
    # fragments come from the payload. Pin both loopback host:port pairs.
    return [
        "/usr/bin/ssh", "-4", "-F", "/dev/null", "-T",
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
        "-o", "PreferredAuthentications=publickey", "-o", "ForwardAgent=no",
        "-o", "ProxyCommand=none", "-o", "ClearAllForwardings=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", f'UserKnownHostsFile="{args.known_hosts}"', "-o", "UpdateHostKeys=no",
        "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=10", "-o", "ServerAliveCountMax=3",
        "-i", args.identity, "-p", str(port), "root@127.0.0.1", REMOTE,
    ]


class Node:
    def __init__(self, process: subprocess.Popen[bytes]) -> None:
        self.process = process

    def __call__(self, op: str, **kwargs: Any) -> dict[str, Any]:
        data = json.dumps(dict(op=op, **kwargs), separators=(",", ":"), allow_nan=False).encode() + b"\n"
        if len(data) >= LIMIT:
            raise ValueError("Данные карточки превышают предел переноса")
        process = self.process
        response: list[bytes] = []

        def exchange() -> None:
            assert process.stdin is not None and process.stdout is not None
            with suppress(OSError, ValueError):
                process.stdin.write(data)
                process.stdin.flush()
                response.append(process.stdout.readline(LIMIT + 1))

        # Bound both the write and the reply. A lost acknowledgement must
        # never trigger an implicit retry or an automatic reverse operation.
        io = Thread(target=exchange, daemon=True)
        io.start()
        try:
            io.join(RPC_TIMEOUT)
            if io.is_alive():
                raise ValueError("Истекло время ожидания ВМ. Для продолжения сохраните прежнее подтверждение")
        except BaseException:
            # Interrupt a blocked pipe writer before closing its buffered stdin.
            process.kill()
            io.join(timeout=5)
            raise
        if not response or not response[0]:
            raise ValueError("Нет ответа ВМ. Проверьте SSH, ключи и состояние обработчика")
        line = response[0]
        if len(line) > LIMIT or not line.endswith(b"\n"):
            raise ValueError("Неполный или слишком большой ответ ВМ")
        try:
            reply = json.loads(line.decode("utf-8"))
        except ValueError:
            raise ValueError("Некорректный ответ ВМ") from None
        if isinstance(reply, dict):
            if reply.get("ok") is True and isinstance(reply.get("result"), dict):
                return reply["result"]
            error = reply.get("error")
            if (reply.get("ok") is False and isinstance(error, str)
                    and error.isprintable() and 0 < len(error) <= 500):
                # Only this field is explicitly public in the VM protocol.
                raise ValueError(error)
        raise ValueError("Неизвестный ответ ВМ")


@contextmanager
def connection(args: argparse.Namespace, port: int) -> Iterator[Node]:
    with subprocess.Popen(_ssh(args, port), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as process:
        try:
            yield Node(process)
        finally:
            assert process.stdin is not None
            with suppress(OSError):
                process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


def main(argv: list[str] | None = None) -> int:
    args = parse(argv)
    try:
        with connection(args, args.source) as source, connection(args, args.destination) as destination:
            if args.reserve_openvpn:
                result = reserve_openvpn(source, destination, args.client)
            else:
                result = transfer(source, destination, args.client, args.apply)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
    except (Exception, KeyboardInterrupt):
        print("Перенос прерван. Проверьте обе ВМ и используйте исходное подтверждение.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
