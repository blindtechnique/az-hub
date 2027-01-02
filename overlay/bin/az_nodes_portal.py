"""One read or device action, on the VPS that owns the binding. No polling here."""
from __future__ import annotations

import os
from pathlib import Path
import re
import secrets
import subprocess
from typing import Any

import az_identity
import az_nodes as nodes

Record = dict[str, Any]
RECEIVER = nodes.CATALOG.parent / "node-portal.json"
READS = {"mine", "card", "page", "files", "file", "mt", "devices"}
ACTIONS = READS | {"hwid-cancel", "my-hwid", "guide"}
require = nodes.require


def number(value: object) -> bool:
    return type(value) is int and 0 < value < 2**52


def receiver(root: Path) -> Record:
    data = nodes.read_private(root / RECEIVER)
    require(data.keys() == {"server", "controller", "owner", "bot", "epoch"}
            and data["server"] == az_identity.server_id(root)
            and data["server"] != az_identity.checked(data["controller"], (4,))
            and az_identity.checked(data["epoch"], (4,))
            and number(data["owner"]) and number(data["bot"]) and data["owner"] != data["bot"])
    return data


def offline(root: Path) -> None:
    require(not os.path.lexists(root / nodes.ENABLED))
    if root == Path("/"):
        state = subprocess.check_output(["systemctl", "show", "awg-bot.service", "-p", "ActiveState",
                                         "--value"], timeout=4, text=True).strip()
        require(state in ("inactive", "failed"))


def register(root: Path, controller: str, owner: int, bot: int) -> None:
    """On a fresh agent store only public IDs. Never replace an unrelated bot or re-enable a disabled portal."""
    import az_bot_clients as clients
    offline(root)
    server = az_identity.server_id(root)
    require(server != az_identity.checked(controller, (4,)) and number(owner) and number(bot) and bot != owner)
    with nodes.exclusive(root):
        require(not os.path.lexists(root / RECEIVER))
        if os.path.lexists(clients.az_paths.data(root / clients.CODE) / "bot.env"):
            require(clients.configured_bot(root) == (owner, bot))
        with clients.database(root) as db:
            require(not db.execute("SELECT 1 FROM bindings WHERE bot<>? LIMIT 1", (bot,)).fetchone())
            require(not db.execute("SELECT 1 FROM portal WHERE bot<>? OR enabled<>1", (bot,)).fetchone())
            require(db.execute("SELECT 1 FROM portal WHERE bot=?", (bot,)).fetchone()
                    or not db.execute("SELECT 1 FROM bindings LIMIT 1").fetchone())
            db.execute("INSERT OR IGNORE INTO portal VALUES (?,1,?)", (bot, secrets.token_hex(16)))
        nodes.write_private(root / RECEIVER, dict(server=server, controller=controller, owner=owner, bot=bot,
                                                  epoch=az_identity.new_id()))
        try:
            hello(root)
        except Exception:
            (root / RECEIVER).unlink()
            raise


def enabled(root: Path, owner: int, bot: int) -> str:
    import az_bot_clients as clients
    require(clients.configured_bot(root) == (owner, bot))
    with clients.read_database(root) as db:
        row = db.execute("SELECT epoch FROM portal WHERE bot=? AND enabled=1", (bot,)).fetchone()
        require(row and row[0])
        return str(row[0])


def hello(root: Path) -> Record:
    data = receiver(root)
    offline(root)
    epoch = enabled(root, data["owner"], data["bot"])
    return dict(server=data["server"], controller=data["controller"],
                identity=nodes.move.protocol.digest([data["owner"], data["bot"]]),
                epoch=nodes.move.protocol.digest([data["epoch"], epoch]))


def validate(uid: int, op: str, value: list[Any], extra: list[str]) -> None:
    import az_bot_clients as clients
    require(number(uid) and op in ACTIONS and type(extra) is list and all(type(x) is str for x in extra))
    if op == "my-hwid":
        require(len(extra) == 1 and (not extra[0] or clients.TAG.fullmatch(extra[0])))
        require(re.fullmatch("[0-9a-f]{12}", value[2]))
        clients.validate("devices", [value[0], value[1], ""])
    else:
        require(len(extra) == (2 if op == "guide" else 0))
        clients.validate("card" if op == "guide" else op, value)


def answer(root: Path, request: Record) -> Record:
    from az_bot_clients import respond
    require(request.keys() == {"hello", "uid", "action", "value", "extra"})
    check, uid, op = request["hello"], request["uid"], request["action"]
    value, extra = request["value"], request["extra"]
    validate(uid, op, value, extra)
    require(check == hello(root))
    bot, key, arg = value
    require(bot == receiver(root)["bot"])
    if op == "my-hwid":
        from az_bot_hwid import reset
        result = reset(root, bot, uid, key, arg, extra[0])
    elif op == "guide":
        result = respond(root, uid, "card", value, guide_event=(extra[0], extra[1]))
    else:
        result = respond(root, uid, op, value)
    require(check == hello(root))
    if op == "mine":
        # No invitations, request history or other local conversations leave the serving node.
        return dict(cards=result["cards"])
    return result


class Short(nodes.Reader):
    timeout = 3


def command(root: Path, server: str, item: Record) -> list[str]:
    require(not nodes.quarantined(root, server))
    args = nodes.peer(root, server, item).command()
    if item["observe"]:
        args[-1] = nodes.OBSERVE
    return ["ConnectTimeout=2" if x == "ConnectTimeout=10" else x for x in args]


def rpc(root: Path, data: Record, server: str, owner: int, request: Record) -> tuple[str, Record]:
    item = data["nodes"][server]
    require(item["portal"] and not item["observe"] and server != data["local"])
    with nodes.move.pipe.connection(command(root, server, item), Short) as call:
        # Check both host and portal before sending even the Telegram user ID.
        check = call("portal-status")
        require(not nodes.quarantined(root, server))
        require(check["server"] == server and check["controller"] == data["local"]
                and check["identity"] == nodes.move.protocol.digest([owner, request["value"][0]])
                and re.fullmatch("[a-f0-9]{64}", check["epoch"]))
        if request.get("epoch"):
            require(request["epoch"] == check["epoch"])
        if request["action"] == "probe":
            return check["epoch"], {}
        if request["action"] == "my-hwid" and request["extra"][0]:
            call.timeout = 90
        payload = {k: request[k] for k in ("uid", "action", "value", "extra")}
        result = call("portal", request=dict(payload, hello=check))
        require(not nodes.quarantined(root, server))
        return check["epoch"], result
