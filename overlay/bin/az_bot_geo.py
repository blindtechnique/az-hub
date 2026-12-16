"""Manager-only geolocation settings for the isolated Telegram frontend."""
import fcntl
import json
from pathlib import Path
from typing import Any
import pwd
import re
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import az_geo
from az_bot_components import manager, require
from az_bot_limits import Authorize, Outcome, confirmed
from az_bot_reader import Payload, serve_request, unique_fields

MAX_REQUEST = 256
# setup and update are CLI-only. refresh asks systemd to start the fixed downloader.
ACTIONS = ("status", "off", "local", "https", "refresh",
           "auto-daily", "auto-weekly", "auto-monthly", "auto-off")


def decode(raw: bytes) -> tuple[int, str, str]:
    require(0 < len(raw) <= MAX_REQUEST)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    require(type(data) is dict and data.keys() == {"actor", "op", "confirm"})
    actor, op, token = data["actor"], data["op"], data["confirm"]
    require(type(actor) is int and 0 < actor < 2**52 and op in ACTIONS)
    require(type(token) is str and (not token or (op == "https" and re.fullmatch("[0-9a-f]{64}", token))))
    return actor, op, token


def external(root: Path, request: Payload, saved: Any, authorize: Authorize | None, directory: Path) -> Outcome:
    path = az_geo.CONFIG / "geo-mode"
    try:
        info = path.lstat()
        revision = [info.st_ino, info.st_ctime_ns]
    except FileNotFoundError:
        revision = []
    snapshot = dict(mode=az_geo.mode(), revision=revision)
    if not saved:
        return {}, snapshot
    require(saved == snapshot)
    if authorize is None:
        raise PermissionError
    authorize()
    require(manager(root, request["actor"]) == request["epoch"])
    return dict(text=az_geo.manage("https"))


def respond(root: Path, raw: bytes) -> Payload:
    actor, op, token = decode(raw)
    epoch = manager(root, actor)
    # Serialize settings and confirmations between managers. The actual download
    # runs outside this lock, using the existing generation lock in az_geo.
    with (root/"run/az-hub/geo.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        require(manager(root, actor) == epoch)
        try:
            if op == "https":
                result = confirmed(root, "geo-https", actor, dict(actor=actor, epoch=epoch), token, external)
            else:
                from contextlib import nullcontext
                import az_audit
                with nullcontext() if op == "status" else az_audit.action(root, actor, "geo"):
                    result = dict(text=az_geo.manage(op))
        except az_geo.PolicyError as exc:
            result = dict(error="validation", message=str(exc))
        require(manager(root, actor) == epoch)
        return result


if __name__ == "__main__":
    with socket.socket(fileno=0) as accepted:
        serve_request(accepted, pwd.getpwnam("az-hub-bot").pw_uid, Path("/"), respond, MAX_REQUEST)
