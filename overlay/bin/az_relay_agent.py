#!/usr/bin/python3 -IB
"""Standalone relay role. No bot credentials, VPN clients or generic remote commands."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from typing import Any, Iterator
from uuid import uuid4

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import az_nodes_keys as keys
import az_relay_stream as stream
from az_nodes_keys import require
from az_relay_stream import BASE, CONF, SERVICE, SYSTEMCTL, UNIT, Refused, atomic, ip, run, trusted

Record = dict[str, Any]
CODE = Path("opt/az-hub-relay")
BIN = Path("usr/local/bin/az-hub")
FILES = ("az_nodes_keys.py", "az_relay_stream.py", "az_relay_agent.py")
ID = BASE / "server-id"
PAIR = BASE / "controller.json"


def server_id(root: Path) -> str:
    server = trusted(root / ID).decode()
    require(re.fullmatch("[a-f0-9-]{36}", server))
    return server


@contextmanager
def locked(root: Path) -> Iterator[None]:
    path = root / BASE
    require(path.resolve(strict=True) == path and path.stat().st_uid == os.geteuid()
            and not path.stat().st_mode & 0o077)
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def install(root: Path, source: Path) -> None:
    unit, binary = root / SERVICE, root / BIN
    scripts = {root / CODE / name: (source / name).read_bytes() for name in FILES}
    if root == Path("/"):
        if not (Path(stream.NGINX).is_file() and (root / stream.MODULE).is_file()
                and Path("/usr/bin/ss").is_file() and Path("/usr/sbin/ip").is_file()):
            raise ValueError("Нужны nginx, libnginx-mod-stream и iproute2. Установите недостающие пакеты "
                             "и повторите --role relay. Рабочий nginx установщик не меняет.")
    if (root / ID).exists():
        with locked(root):
            stream.read(root, server_id(root))
            if binary.is_symlink() and binary.readlink() == root / CODE / FILES[-1] and all(
                    trusted(p, private=False) == raw for p, raw in scripts.items()):
                return
            raise ValueError("Программа отличается от установленной. Существующие файлы сохранены.")
    dirs = (root / BASE, root / CODE, (root / CONF).parent)
    if any(os.path.lexists(root / name) for name in (
            *dirs, binary, unit, str(unit) + ".d", "opt/antizapret-awg", "var/lib/az-hub",
            "root/antizapret/client.sh", "etc/systemd/system/multi-user.target.wants/" + UNIT)):
        raise ValueError("Роль требует отдельный VPS. Обнаружены другие файлы или установка AZ Hub.")
    for path in (*dirs, binary, unit):
        parent = path.parent
        require(parent.resolve(strict=True) == parent and parent.stat().st_uid == os.geteuid()
                and not parent.stat().st_mode & 0o022)
    if root == Path("/"):
        require(run(SYSTEMCTL, "show", UNIT, "-p", "LoadState", "--value").strip() == "not-found")
    created: dict[Path, bytes] = {}
    folders = []
    server = str(uuid4())
    initial = dict(server=server, revision=secrets.token_hex(16), ports={}, previous=None, target="")
    try:
        for folder in dirs:
            folder.mkdir(mode=0o700 if folder != (root / CONF).parent else 0o755)
            folders.append(folder)
            folder.chmod(0o700 if folder != (root / CONF).parent else 0o755)
        for path, raw in {**scripts, root / ID: server.encode(), root / CONF: stream.config(initial),
                          unit: stream.TEMPLATE}.items():
            atomic(path, raw, None, private=path == root / ID)
            created[path] = raw
        (root / CODE / FILES[-1]).chmod(0o700)
        binary.symlink_to(root / CODE / FILES[-1])
        if root == Path("/"):
            run(SYSTEMCTL, "daemon-reload")
            stream.verify_service(root)
            run(SYSTEMCTL, "start", UNIT)
            for _ in range(40):
                if stream.ready(initial):
                    break
                time.sleep(0.1)
            else:
                raise ValueError("Не удалось запустить отдельный nginx-stream. Проверьте модуль stream.")
            run(SYSTEMCTL, "enable", UNIT)
    except Exception:
        if root == Path("/") and unit in created and trusted(unit, private=False) == created[unit]:
            subprocess.run([SYSTEMCTL, "disable", "--now", UNIT], timeout=20, capture_output=True)
        if binary.is_symlink() and binary.readlink() == root / CODE / FILES[-1]:
            binary.unlink()
        for path, raw in created.items():
            if trusted(path, private=path == root / ID) == raw:
                path.unlink()
        for directory in reversed(folders):
            directory.rmdir()
        if root == Path("/"):
            run(SYSTEMCTL, "daemon-reload")
        raise


def ticket(token: str) -> Record:
    controller, tag, expires, key, role, source = keys.unpack(token, 6)
    require(role == "relay" and keys.fresh(expires) and re.fullmatch(keys.TAG, tag)
            and all(re.fullmatch("[a-f0-9-]{36}", field) for field in (controller, source)))
    return dict(controller=controller, tag=tag, expires=expires, key=keys.public(key), role=role, source=source)


def join(root: Path, record: Record, address: str, host: str, port: int, target: str) -> str:
    server = server_id(root)
    require(server not in (record["source"], record["controller"]) and ip(target) != ip(host)
            and type(port) is int and 1 <= port <= 65535)
    fields = (root / "etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
    require(fields[0] == "ssh-ed25519" and keys.public(fields[1]))
    pending = dict(record, server=server, address=ip(address), target=target, port=port, active=False)
    with locked(root):
        path = root / PAIR
        require(keys.fresh(record["expires"]) and not stream.read(root, server)["ports"])
        if os.path.lexists(path):
            previous = json.loads(trusted(path))
            require(not previous["active"] and not keys.fresh(previous["expires"]))
            keys.remove_entry(root, previous)
            path.unlink()
        keys.authorize(root, pending, address)
        try:
            atomic(path, json.dumps(pending).encode(), None)
        except Exception:
            keys.remove_entry(root, pending)
            raise
    return "az-hub --accept " + keys.pack([record["tag"], server, host, port, fields[1], target])


def detach(root: Path, record: Record) -> None:
    state = stream.read(root, record["server"])
    if state["ports"]:
        raise Refused("active")
    if state["target"]:
        # Drop undo history when trust changes hands. No listener can be inherited.
        new = dict(state, revision=secrets.token_hex(16), previous=None, target="")
        stream.commit(root, state, new)
    keys.remove_entry(root, record)
    (root / PAIR).unlink()
    keys.sync_dir(root / BASE)


def respond(root: Path, tag: str, body: Record) -> Record:
    with locked(root):
        raw = trusted(root / PAIR)
        record = json.loads(raw)
        require(type(body) is dict and body.keys() == {"identity", "request"}
                and record["role"] == "relay" and record["tag"] == tag
                and record["server"] == server_id(root))
        identity = {k: record[k] for k in ("tag", "controller", "server", "source", "target", "port")}
        require(body["identity"] == identity and type(body["request"]) is dict)
        request = body["request"]
        if request == {"op": "enrol"}:
            require(keys.fresh(record["expires"]))
            if not record["active"]:
                atomic(root / PAIR, json.dumps(dict(record, active=True)).encode(), raw)
            result = dict(enrolled=True)
        else:
            require(record["active"] is True)
            if request == {"op": "detach"}:
                detach(root, record)
                result = dict(detached=True)
            else:
                result = stream.operate(root, record, request)
        return dict(identity=identity, result=result)


def serve(root: Path, tag: str) -> None:
    try:
        raw = sys.stdin.buffer.readline(8193)
        require(len(raw) <= 8192 and raw.endswith(b"\n"))
        query = json.loads(raw)
        require(query.keys() == {"op", "body"} and query["op"] == "relay")
        reply = dict(ok=True, result=respond(root, tag, query["body"]))
    except Refused as exc:
        reply = dict(ok=False, error=str(exc))
    except Exception:
        reply = dict(ok=False, error="invalid")
    print(json.dumps(reply), flush=True)


def main(args: list[str]) -> None:
    root = Path("/")
    require(os.geteuid() == 0)
    if args == ["--install"]:
        install(root, Path(__file__).resolve().parent)
        print("Ретранслятор готов. На управляющем VPS откройте «Серверы → Ретрансляторы» и создайте приглашение.")
    elif len(args) == 2 and args[0] == "--managed-v1":
        serve(root, args[1])
    elif len(args) == 2 and args[0] == "--join":
        item = ticket(args[1])
        print("Управление только nginx-stream · " + item["controller"] + "\nVPN · " + item["source"])
        address = ip(input("IPv4 управляющего VPS, с которого приходит SSH › ").strip())
        host = ip(input("Публичный IPv4 этого ретранслятора для SSH и клиентов › ").strip())
        port = int(input("Порт SSH этого ретранслятора [22] › ").strip() or "22")
        target = ip(input("IPv4 выбранного VPN для пересылки трафика › ").strip())
        print(f"Управляющий VPS {address} получит отдельный ключ с фиксированной командой. "
              f"Он сможет открывать порты на {host} для передачи на {target}. Сверьте адреса.")
        if input("Разрешить управление? [да/Нет] › ").strip().lower() == "да":
            print("Выполните на управляющем VPS по SSH до истечения приглашения.")
            print(join(root, item, address, host, port, target))
    elif args == ["--detach"]:
        with locked(root):
            record = json.loads(trusted(root / PAIR))
            if input("Отозвать выделенный ключ управления? [да/Нет] › ").strip().lower() == "да":
                detach(root, record)
                print("Управление отключено.")
    elif args in ([], ["--status"]):
        state = stream.read(root, server_id(root))
        print("Ретранслятор nginx-stream · " + ("работает" if stream.ready(state) else "проверьте службу"))
        print("VPN · " + (state["target"] or "не задан"))
        for proto, number in sorted(stream.sockets(state["ports"])):
            print(proto.upper(), number)
        print("Для подключения выполните приглашение из «Серверы → Ретрансляторы». Для отвязки · az-hub --detach.")
    else:
        raise ValueError("Доступны --status, --join и --detach.")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (ValueError, OSError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(str(error) if type(error) is ValueError else
              "Проверьте приглашение, службу az-hub-relay и права. Перед отвязкой выключите правила.", file=sys.stderr)
        sys.exit(1)
