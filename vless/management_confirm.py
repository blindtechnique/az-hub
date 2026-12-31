"""One-use Telegram confirmations bound to a specific administrator and VLESS policy."""
from argparse import Namespace
from collections.abc import Callable
import hashlib
import json
from pathlib import Path
import re
import secrets
import time

from access_policy import Config, access_policy
import profiles as p
from subscription_links import encode

Revision = str | list[int | str | None]
Write = Callable[[Path, bytes], None]
Ticket = Callable[[Config, str, str, int, str | None], Config]
TTL = 120


def ticket(c: Config, action: str, name: str, admin: int, value: str | None, *,
           change_access: Callable[[Config, str, str, str | None, int], None],
           revision: Callable[[Config], Revision]) -> Config:
    p.require(name in c["users"], "Клиент не найден")
    if action == "page-policy":
        blocked = (c["users"][name].get("hub_access") or {}).get("disabled_modes", [])
        p.require(not {"az", "vpn"}.issubset(blocked), "Профиль выключен в «Подключениях».")
    if action in ("renew", "quota", "reset-quota", "transport", "page-policy"):
        p.require(action == "reset-quota" or value, "Укажите значение")
        change_access({"users": {name: dict(c["users"][name])}}, name, action, value, int(time.time()))
    return dict(action=action, name=name, admin=admin, value=value, revision=revision(c))


def confirmation(c: Config, a: Namespace, *, directory: Path, ticket: Ticket, write: Write) -> None:
    directory.mkdir(mode=0o700, exist_ok=True)
    now = time.time()
    for path in directory.glob("*.json"):
        if now - path.stat().st_mtime > TTL:
            path.unlink(missing_ok=True)
    if a.cmd == "prepare":
        nonce = secrets.token_hex(16)
        write(directory / (nonce + ".json"), encode(dict(
            ticket(c, a.action, a.name, a.admin, getattr(a, "value", None)), until=now + TTL)))
        print(json.dumps(nonce))
        return
    p.require(re.fullmatch("[0-9a-f]{32}", a.nonce), "Неверное подтверждение")
    path = directory / (a.nonce + ".json")
    saved = json.loads(path.read_bytes())
    path.unlink()
    p.require(saved.pop("until") >= now and saved == ticket(c, saved["action"], saved["name"], a.admin, saved.get("value")),
              "Подтверждение устарело")
    a.cmd, a.name = saved["action"], saved["name"]
    a.value = saved["value"]


def revision(c: Config, state: Path) -> Revision:
    if "policy_revision" in c:
        users = {n: access_policy(u) for n, u in c["users"].items()}
        return hashlib.sha256(encode(dict(c, users=users))).hexdigest()
    stat = state.stat() if state.exists() else None
    return [stat.st_ino if stat else None, stat.st_ctime_ns if stat else None, hashlib.sha256(encode(c)).hexdigest()]


def confirmed_settings(c: Config, a: Namespace, *, directory: Path,
                       revision: Callable[[Config], Revision]) -> Namespace:
    p.require(not a.plan and not a.prepare, "Подтверждение нельзя совместить с планом")
    p.require(a.admin and re.fullmatch("[0-9a-f]{32}", a.confirm), "Неверное подтверждение")
    path = directory / ("settings-" + a.confirm + ".json")
    saved = json.loads(path.read_bytes())
    path.unlink()
    p.require(saved["until"] >= time.time() and saved["admin"] == a.admin
              and saved["revision"] == revision(c), "Подтверждение устарело")
    return Namespace(**saved["args"])


def prepare_settings(c: Config, a: Namespace, *, directory: Path, write: Write,
                     revision: Callable[[Config], Revision]) -> str:
    directory.mkdir(mode=0o700, exist_ok=True)
    for path in directory.glob("settings-*.json"):
        if time.time() - path.stat().st_mtime > TTL:
            path.unlink(missing_ok=True)
    nonce = secrets.token_hex(16)
    write(directory / ("settings-" + nonce + ".json"), encode(dict(
        admin=a.prepare, revision=revision(c), args=vars(a), until=time.time() + TTL)))
    return nonce
