"""Private console and one short-lived owner confirmation. No permanent SSH worker."""
from __future__ import annotations

import fcntl
from collections.abc import Iterator
from contextlib import contextmanager
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import stat
import time
from typing import Any

import az_approval
import az_move_session as move
import az_schedule

IPC = "run/az-hub-bot-ipc/move.sock"
TTL = 300
Record = dict[str, Any]


def owner(root: Path) -> tuple[int, list[int], str]:
    from az_bot_reader import grant
    uid = az_schedule.owner_id(root / "opt/antizapret-awg")
    if type(uid) is not int or not 0 < uid < 2**52:
        raise PermissionError
    return uid, grant(root, uid), az_approval.policy(root)


class Offer:
    """Root approves one action on one exact plan. Only a short random handle crosses IPC."""
    def __init__(self, root: Path, peer: move.Peer, plan: Record, action: str) -> None:
        if action not in move.actions(plan):
            raise PermissionError
        self.root, self.peer, self.plan, self.action = root, peer, plan, action
        self.epoch = owner(root)
        self.deadline = time.monotonic() + TTL
        self.ticket = ""
        self.result = ""

    def check(self) -> None:
        if time.monotonic() >= self.deadline or owner(self.root) != self.epoch:
            raise PermissionError

    def request(self, root: Path, raw: bytes) -> Record:
        from az_bot_reader import unique_fields
        req = json.loads(raw, object_pairs_hook=unique_fields)
        if (root != self.root or self.result or type(req) is not dict or req.keys() != {"actor", "key", "ticket"}
                or type(req["actor"]) is not int or req["actor"] != self.epoch[0]
                or req["key"] not in (self.plan["key"], "pending") or type(req["ticket"]) is not str):
            raise PermissionError
        self.check()
        if not req["ticket"]:
            self.ticket = secrets.token_hex(12)
            return dict(lines=move.describe(self.plan), button=move.ACTIONS[self.action],
                        key=self.plan["key"], ticket=self.ticket)
        if (req["key"] != self.plan["key"] or not self.ticket
                or not secrets.compare_digest(self.ticket, req["ticket"])):
            raise PermissionError
        self.ticket = ""
        self.result = move.UNCERTAIN
        try:
            status = move.commit(root, self.peer, self.plan, self.action, self.check, req["actor"])
            self.result = move.OUTCOMES[status]
        except move.protocol.PlanChanged:
            self.result = "Данные карточки изменились. Откройте новый план в консоли."
        except Exception:
            # Paths, profile data and arbitrary errors must never reach Telegram.
            return dict(message=self.result)
        return dict(message=self.result)


@contextmanager
def local_listener(root: Path, ipc: str = IPC) -> Iterator[tuple[socket.socket, int]]:
    user = pwd.getpwnam("az-hub-bot")
    path = root / ipc
    folder = path.parent
    info = folder.lstat()
    if (folder.resolve() != folder or info.st_uid != 0 or info.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode)
            or not user.pw_uid):
        raise PermissionError
    if ipc == IPC:
        fd = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
    elif ipc == "run/az-hub-bot-ipc/nodes.sock":
        fd = os.open(folder / "nodes.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    else:
        raise PermissionError
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(path):
            node = path.lstat()
            if not stat.S_ISSOCK(node.st_mode) or node.st_uid or node.st_gid != user.pw_gid:
                raise PermissionError
            # The exclusive lock excludes a second listener at this path.
            path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(path))
            try:
                os.chown(path, 0, user.pw_gid)
                path.chmod(0o660)
                listener.listen(2)
                yield listener, user.pw_uid
            finally:
                path.unlink(missing_ok=True)
    finally:
        os.close(fd)


def listen(offer: Offer) -> str:
    from az_bot_reader import serve_request
    with local_listener(offer.root) as (listener, uid):
        print("В течение 5 минут отправьте /start move_vps в личном чате с ботом от имени владельца. "
              "Не закрывайте консоль. Ctrl+C отменяет ожидание.", flush=True)
        while not offer.result:
            remaining = offer.deadline - time.monotonic()
            if remaining <= 0:
                return "Время подтверждения истекло. Изменений нет."
            listener.settimeout(remaining)
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                return "Время подтверждения истекло. Изменений нет."
            with connection:
                serve_request(connection, uid, offer.root, offer.request, 256)
        return offer.result


def prompt(root: Path, *, catalog: bool = False) -> move.Peer | None:
    print("Нужен проверенный ключ хоста в /root/.ssh/known_hosts.\n"
          "Сверьте server_id на втором VPS через az-hub --identities.")
    if not catalog:
        print("В плане данные карточки, включая ключи, проверяются в памяти второго VPS по SSH. "
              "Исключите посторонний доступ.")
    host = input("  Имя или IPv4 второго VPS · Enter для отмены › ").strip()
    if not host:
        return None
    port = input("  Порт SSH · 22 › ").strip() or "22"
    server = input("  server_id второго VPS › ").strip()
    name = input("  Имя ключа в /root/.ssh · id_ed25519 › ").strip() or "id_ed25519"
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]{0,99}", name) or not re.fullmatch("[0-9]{1,5}", port):
        raise ValueError("Проверьте имя ключа и порт")
    folder = root / "root/.ssh"
    return move.Peer(host, int(port), server, folder / name, folder / "known_hosts")


def menu(root: Path, key: str = "") -> bool:
    """Return true if the caller must refresh its client list, including uncertain results."""
    import az_console as ui
    if root == Path("/") and os.geteuid():
        raise PermissionError
    if key and not re.fullmatch("[a-f0-9]{20}", key):
        raise ValueError("Укажите локальный ID карточки из az-hub --identities")
    started = False
    try:
        peer = prompt(root)
        if not peer:
            return False
        plan = move.preview(root, peer, key)
        lines = move.describe(plan)
        actions = move.actions(plan)
        title = "Перенос между VPS"
        pos = ui.choose(title, [move.ACTIONS[a] for a in actions], "\n".join(lines)) if len(actions) > 1 else 1
        if not pos:
            return False
        action = actions[pos-1]
        channels = ["Подтвердить в консоли"]
        if (root / IPC).parent.is_dir() and az_schedule.bot_installed(root):
            channels.append("Подтвердить в Telegram")
        channel = ui.choose(move.ACTIONS[action], channels, "\n".join(lines)) if len(channels) > 1 else 1
        if not channel:
            return False
        if channel == 2:
            offer = Offer(root, peer, plan, action)
            if not ui.approve("Разрешить владельцу на 5 минут", [move.ACTIONS[action], *lines]):
                return False
            offer.check()
            offer.deadline = time.monotonic() + TTL
            started = True
            print(listen(offer))
        else:
            if not ui.approve(move.ACTIONS[action], lines):
                return False
            started = True
            print(move.OUTCOMES[move.commit(root, peer, plan, action, lambda: None)])
    except (KeyboardInterrupt, EOFError):
        print(move.UNCERTAIN if started else "Отменено.")
    except move.protocol.PlanChanged:
        print("Данные карточки изменились. Откройте новый план.")
    except (move.agent.Conflict, move.agent.ovpn.Gate, move.agent.telegram.OpenConversation, move.pipe.Refused) as exc:
        print(move.UNCERTAIN if started else str(exc))
    except Exception:
        print(move.UNCERTAIN if started else
              "План недоступен. Проверьте SSH, ID и версии AZ Hub, блокировки, профили и настройки обоих VPS.")
    return started
