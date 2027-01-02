"""Socket clients for registry reads and confirmed changes in isolated mode. No local CLI fallback."""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
import errno
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
import json
import os
import secrets
import socket
import struct
from typing import TYPE_CHECKING, Any, TypeVar, TypedDict

if TYPE_CHECKING:
    from aiogram.types import InlineKeyboardMarkup

import bot_jobs

from client_card import render_card
from client_list import hub_list

SOCKET = "/run/az-hub-bot-ipc/registry.sock"
MOVE_SOCKET = "/run/az-hub-bot-ipc/move.sock"
NODES_SOCKET = "/run/az-hub-bot-ipc/nodes.sock"
PROFILES_SOCKET = "/run/az-hub-bot-ipc/profiles.sock"
LIMITS_SOCKET = "/run/az-hub-bot-ipc/limits.sock"
MAX_REPLY = 1024 * 1024
CARD_READ_TIMEOUT = 2.5  # Includes service activation, inventory and the 1.5s Xray probe.
# systemd counts a worker until it exits, even after it has sent the response.
# Keep two of the eight slots free for teardown and overlapping requests.
_read_slots = threading.BoundedSemaphore(6)


# The workers validate operation-specific JSON. Keep the envelopes separate
# from the per-update grant and the opaque, single-use VLESS confirmations.
Payload = dict[str, Any]
Presence = tuple[bool | None, list[Payload]]
Buttons = list[list[tuple[str, str]]]
Reply = TypeVar("Reply")


class DeliveryScope(TypedDict, total=False):
    actor: int
    grant: str


_context: ContextVar[Payload] = ContextVar("registry_features", default={})
_delivery: ContextVar[DeliveryScope | None] = ContextVar("delivery_scope", default=None)


_actor: ContextVar[int | None] = ContextVar("registry_actor", default=None)


@contextmanager
def reading_as(uid: int) -> Iterator[None]:
    """Bind reads (including work in asyncio.to_thread) to the current administrator."""
    if type(uid) is not int or not 0 < uid < 2**52:
        raise PermissionError
    token = _actor.set(uid)
    try:
        yield
    finally:
        _actor.reset(token)


def isolated() -> bool:
    return os.environ.get("AZ_HUB_BOT_ISOLATED") == "1"


def enabled() -> bool:
    return isolated() or os.environ.get("AZ_HUB_BOT_READER") == "1"


def features() -> Payload:
    return _context.get()


def refresh_roles(roster: Payload) -> None:
    # The same callback redraws the list after a successful change.
    _context.set(dict(features(), role_owner=roster["owner"],
                      delegates=[x for x in roster["managers"] if x != roster["owner"]]))


class Restricted(Exception):
    """No direct privileged fallback in the isolated service."""


def needs_worker(action: str) -> bool:
    if action in ("azcfg:menu", "azcfg:openvpn", "azcfg:patch", "azcfg:dco",
                  "obf:show", "obf:show:3", "parallel31:show"):
        return False
    # Never acknowledge a change to an isolated copy as a server change.
    return action.startswith((
        "azcfg:", "component:install:",
        "obf:", "reconf:", "reconf3:", "parallel31:",
    ))


async def middleware(handler: Callable[[Any, Payload], Awaitable[Any]], event: Any, data: Payload) -> Any:
    from bot_keyboard import kb, back
    message = getattr(event, "message", None) or event
    try:
        try:
            values = await snapshot("features")
        except (OSError, ValueError):
            if message is not event:
                await event.answer()
            return await message.answer("Служба чтения недоступна. Повторите позже.", reply_markup=kb([back()]))
        token = _context.set(values)
        # The same per-update scope is inherited by asyncio.to_thread.
        scope = _delivery.set({})
        try:
            return await handler(event, data)
        finally:
            _delivery.reset(scope)
            _context.reset(token)
    except Restricted:
        text = "Тестовый запуск без root. Для этого действия нужна служба управления."
        if message is not event:
            return await message.edit_text(text, reply_markup=kb([back()]))
        return await message.answer(text, reply_markup=kb([back()]))


def report(*args: str) -> str:
    if args == ("traffic",):
        return fetch("traffic")["text"]
    if args == ("server",):
        return fetch("overview")["text"]
    if len(args) != 3 or args[0] != "client":
        raise ValueError
    _, name, origin = args
    services = {"openvpn": ("ovpn",), "vless": ("vless",), "vanilla": ("vanilla",),
                "awg2": ("antizapret", "vpn"), "awg3": ("antizapret3", "vpn3"),
                "awg31": ("antizapret31", "vpn31")}
    for card in fetch("list")["clients"]:
        for row in card["profiles"]:
            if row["name"] == name and row["service"] in services.get(origin, ()):
                return fetch("profile", row["ref"])["text"]
    raise ValueError


def fetch(op: str, key: str = "") -> Payload:
    if op in ("list", "features", "vless", "overview", "traffic", "versions") and not key:
        request = {"op": op}
    elif op in ("show", "profile") and key:
        request = {"op": op, "key": key}
    else:
        raise ValueError("Запрос к службе чтения не поддерживается")
    actor = _actor.get()
    if actor is None:
        raise PermissionError
    deadline = time.monotonic() + (CARD_READ_TIMEOUT if op == "show" else 2)
    if not _read_slots.acquire(timeout=2):
        raise TimeoutError("Служба чтения занята")

    def read_once() -> Payload:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Служба чтения занята")
        return exchange(SOCKET, dict(request, actor=actor), remaining)

    try:
        try:
            return read_once()
        except OSError as exc:
            if exc.errno not in (errno.ECONNRESET, errno.EPIPE, errno.ENOTCONN):
                raise
            time.sleep(0.05)
        return read_once()
    finally:
        _read_slots.release()


COMPONENT_SOCKET = "/run/az-hub-bot-ipc/components.sock"


def component(actor: int, op: str, **params: Any) -> Payload:
    request: Payload
    if op == "plan":
        request = dict(op=op, kind=params["kind"], value=params["value"])
    elif op in ("start", "adopt_mtproxyl"):
        request = dict(op=op, confirm=params["confirm"])
    elif op in ("mt_selfmask", "whatsapp"):
        request = dict(op=op, mode=params["mode"], confirm=params["confirm"])
    elif op == "ingress":
        request = dict(op=op, mode=params["mode"], value=params["value"], confirm=params["confirm"])
    elif op == "doctor_fix":
        if params.keys() != {"fix", "confirm"}:
            raise Restricted()
        request = dict(op=op, fix=params["fix"], confirm=params["confirm"])
    elif op == "view":
        request = dict(op=op, kind=params["kind"])
    elif op in ("status", "mtproxyl"):
        request = dict(op=op)
    elif op == "mt_user":
        request = dict(op=op, key=params["key"], command=params["command"],
                       user=params["user"], confirm=params["confirm"])
    elif op == "appearance" and params.get("key") == "public":
        request = dict(op="home", enabled=params["value"],
                       confirm=params["revision"] if params.get("apply") else "")
    else:
        raise Restricted()
    try:
        timeout = {"plan":205, "start":255, "home":100, "mt_selfmask":240, "whatsapp":255, "doctor_fix":90}.get(request["op"], 50)
        result = exchange(COMPONENT_SOCKET, dict(request, actor=actor), timeout)
    except (OSError, ValueError):
        raise ValueError("Служба компонентов не ответила. Проверьте результат перед повтором.") from None
    if result.get("error") == "validation":
        raise ValueError(result["message"])
    if op == "appearance" and not params.get("apply"):
        result["revision"] = result.pop("confirm")
    return result


PROFILE_OPS = {
    "template-view", "template-save", "template-delete", "template-new",
    "merge", "detach", "forget", "client-delete",
    "profile-new", "profile-attach", "profile-delete", "device-add", "device-limit", "device-rename",
    "device-issue", "device-hwid", "device-revoke", "device-clean", "device-recover",
}


DELIVERY_SOCKET = "/run/az-hub-bot-ipc/delivery.sock"
PAGE_OPS = {"options", "link", "share", "share-keep", "unshare", "wg-policy", "router-policy", "describe", "publish", "hide"}
_pending: dict[int, tuple[str, tuple[str, str, str], str]] = {}


async def guard_delivery(make_request: Callable[[Any, Any], Awaitable[Reply]],
                         bot: Any, method: Any) -> Reply:
    """Stop multipart sends when the ACL changes even if the UI has a stale admin list."""
    scope = _delivery.get()
    if scope and method.__api_method__ in ("sendMessage", "sendDocument", "sendPhoto"):
        from bot_admins import Revoked
        actor = scope["actor"]
        if actor != method.chat_id:
            raise Revoked()
        try:
            request = dict(actor=actor, op="recheck", key=scope["grant"], arg="", confirm="")
            result = await asyncio.to_thread(exchange, DELIVERY_SOCKET, request, 6)
        except (OSError, ValueError):
            raise Revoked() from None
        if result.get("valid") is not True:
            raise Revoked()
    return await make_request(bot, method)


def deliver(actor: int, op: str, key: str = "", arg: str = "", confirm: str = "") -> Payload:
    try:
        result = exchange(DELIVERY_SOCKET, dict(actor=actor, op=op, key=key, arg=arg, confirm=confirm), 95)
    except (OSError, ValueError):
        result = {}
    if result.get("error") == "validation" and isinstance(result.get("message"), str):
        raise ValueError(result["message"])
    if "payload" in result and result.get("grant"):
        scope = _delivery.get()
        if scope is not None:
            scope.update({"actor": actor, "grant": result["grant"]})
        result = result["payload"]
    if not result or result.get("error") or (confirm and op != "appearance" and result.get("saved") is not True):
        if confirm:
            raise ValueError("Результат не подтверждён. Проверьте настройки перед повтором.")
        raise ValueError("Не удалось выполнить выдачу. Проверьте доступ и обновите карточку.")
    return result


def cancel_vless(actor: int) -> None:
    _pending.pop(actor, None)


async def vless_delivery(actor: int, args: Sequence[str]) -> Payload | str:
    op = args[0]
    try:
        if op in ("export", "subscriptions"):
            return await asyncio.to_thread(deliver, actor, op, args[1], json.dumps(args[2:]))
        if (op == "prepare" and ((len(args) == 4 and args[1] in ("rotate", "reset-quota"))
                                 or (len(args) == 5 and args[1] in ("renew", "quota", "transport", "page-policy")))
                and args[3] == str(actor)):
            params = (args[1], args[2], args[4] if len(args) == 5 else "")
            plan = await asyncio.to_thread(deliver, actor, *params)
            # Telegram callback_data is limited to 64 bytes. Never accept a raw
            # az-vless confirm token supplied by an old message.
            nonce = secrets.token_hex(16)
            _pending[actor] = (nonce, params, plan["confirm"])
            return nonce
        if op == "confirm" and len(args) == 3 and args[2] == str(actor):
            pending = _pending.get(actor)
            if pending and pending[0] == args[1]:
                del _pending[actor]
                try:
                    return await asyncio.to_thread(deliver, actor, *pending[1], pending[2])
                finally:
                    bot_jobs.invalidate_reads()
            raise ValueError
    except (ValueError, KeyError):
        raise RuntimeError("VLESS") from None
    raise Restricted()


def change_profile(actor: int, op: str, key: str, arg: str, confirm: str) -> Payload:
    request = dict(actor=actor, op=op, key=key, arg=arg, confirm=confirm)
    try:
        result = exchange(PROFILES_SOCKET, request, 890 if confirm else 20)
    except (OSError, ValueError):
        result = {}
    if result.get("error") == "validation" and isinstance(result.get("message"), str):
        raise ValueError(result["message"])
    if op == "template-view" and not confirm:
        if not (result.get("text") or result.get("op")):
            raise ValueError("Шаблоны недоступны. Откройте создание заново.")
        return result
    if confirm:
        if result.get("saved") is not True or "id" not in result:
            raise ValueError("Результат не подтверждён. Проверьте карточку перед повтором.")
    elif not result.get("confirm"):
        raise ValueError("Не удалось подготовить изменение. Проверьте данные и обновите карточку.")
    return result


def change_limits(actor: int, op: str, key: str, arg: str, confirm: str) -> Payload:
    # Never cache, retry or coalesce a plan or its confirmation.
    request = dict(actor=actor, op=op, key=key, arg=arg, confirm=confirm)
    try:
        result = exchange(LIMITS_SOCKET, request, 80 if confirm else 15)
    except (OSError, ValueError):
        result = {}
    if result.get("error") == "validation" and isinstance(result.get("message"), str):
        raise ValueError(result["message"])
    if confirm:
        if result != {"saved": True, "id": key}:
            raise ValueError("Не удалось подтвердить результат. Проверьте карточку перед повтором.")
    elif not result.get("confirm"):
        raise ValueError("Не удалось подготовить изменение. Проверьте значение и обновите карточку.")
    return result


async def nodes(actor: int, token: str, text: str | None = None) -> Payload:
    if not isolated() or actor != _actor.get():
        raise PermissionError
    request: Payload = dict(actor=actor, token=token)
    if text is not None:
        if not 1 <= len(text) <= 64 or not text.isprintable():
            raise ValueError
        request["text"] = text
    return await asyncio.to_thread(exchange, NODES_SOCKET, request,
                                   2 if token == "access" else 300)


async def move(actor: int, key: str, ticket: str) -> Payload:
    if not isolated() or actor != _actor.get():
        raise PermissionError
    return await asyncio.to_thread(exchange, MOVE_SOCKET, dict(actor=actor, key=key, ticket=ticket),
                                   300 if ticket else 5)


def exchange(path: str, request: Mapping[str, object], timeout: float) -> Payload:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(path)
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 0:
            raise PermissionError("Не удалось проверить службу реестра")
        conn.sendall(json.dumps(request).encode())
        conn.shutdown(socket.SHUT_WR)
        buf = bytearray()
        while len(buf) <= MAX_REPLY:
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
        if not buf and path == SOCKET:
            raise ConnectionResetError(errno.ECONNRESET, "Нет ответа службы реестра")
        if not 0 < len(buf) <= MAX_REPLY:
            raise ValueError("Нет ответа службы реестра")
        result = json.loads(buf)
        if not isinstance(result, dict) or result.get("error") == "unavailable":
            raise ValueError("Реестр временно недоступен")
        return result


async def snapshot(op: str, key: str = "") -> Payload:
    return await bot_jobs.shared_read(asyncio.to_thread, fetch, op, key, actor=_actor.get())


async def browse(page: int = 0, query: str = "", parent: str = "") -> tuple[str, InlineKeyboardMarkup]:
    data = await snapshot("list")
    return hub_list(data, page=page, query=query, parent=parent)


async def profile(service: str, name: str) -> Payload:
    """Resolve legacy detail buttons without passing arbitrary names to the service."""
    inventory = await snapshot("list")
    matches = [(c["id"], p["ref"]) for c in inventory["clients"] for p in c["profiles"]
               if p["name"] == name and p["service"] == service]
    if len(matches) != 1:
        raise ValueError("Профиль недоступен")
    key, ref = matches[0]
    detail = await snapshot("show", key)
    if not any(p["ref"] == ref and p["service"] == service and p["name"] == name for p in detail["profiles"]):
        raise ValueError("Профиль изменился")
    return detail["traffic"][ref]


async def vless_online(name: str) -> Payload:
    info = await profile("vless", name)
    data: Payload = dict(online=info.get("online"), addresses=[], total=info.get("address_count", 0))
    for item in info["recent"]:
        provider, _, city = item.get("location", "").partition(" · ")
        row = dict(ip=item["ip"], provider=provider, city=city, seen=item.get("seen", 0))
        if item.get("live"):
            data["addresses"].append(dict(row, modes=item["modes"]))
        elif not data["online"] and row["seen"] and "last_seen" not in data:
            data["last_seen"] = row
    return data


async def indicators(card: Payload) -> dict[str, Payload]:
    """One read per card, including all devices. Never probe locally on failure."""
    try:
        data = await asyncio.wait_for(snapshot("show", card["id"]), timeout=CARD_READ_TIMEOUT)
        return data["traffic"]
    except (OSError, ValueError, KeyError, TypeError, asyncio.TimeoutError):
        return {}


def status(row: Payload, history: Payload, indicators: Mapping[str, Payload]) -> Presence:
    info = indicators.get(row["ref"][:20])
    if info is None:
        return None, [dict(a, live=False) for a in history.get("recent", [])]
    return info.get("online"), info.get("recent", [])


async def device_presence(row: Payload, info: Payload) -> Presence:
    # Both values come from the same projected show response.
    return info.get("online"), info.get("recent", [])


async def card(key: str, *, page_available: bool = False, view: str = "card",
               mtproxyl: bool = False) -> tuple[str, Buttons]:
    data = await snapshot("show", key)
    statuses = [status(p, {}, data["traffic"]) for p in data["profiles"]]
    return render_card(data, statuses, page_available=page_available, view=view, mtproxyl=mtproxyl,
                       checking=bot_jobs.checking_activity())
