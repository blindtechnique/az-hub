#!/usr/bin/env python3
"""Host-side console for a transfer between two local SSH forwards."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import NoReturn
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parent))
from move_protocol import reserve_openvpn, transfer
import az_move_transport as transport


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
    return transport.ssh("127.0.0.1", port, args.identity, args.known_hosts, REMOTE)


class Node(transport.Node):
    def __init__(self, process: subprocess.Popen[bytes]) -> None:
        super().__init__(process)
        self.limit, self.timeout = LIMIT, RPC_TIMEOUT


def connection(args: argparse.Namespace, port: int):
    return transport.connection(_ssh(args, port), Node)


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
