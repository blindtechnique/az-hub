"""Opt-in proxy delivery. No raw proxy credentials, page URLs or Telegram IDs in grants."""
from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import re
import secrets
import tomllib
from typing import Any

import az_mt_store as store
import az_mt_telemt as engine
import az_mtproxyl as proxy
from az_mtproxyl import Refused
import az_registry_cards as cards
import az_registry_inventory as inventory
import az_registry_store as registry
from az_registry_inventory import fingerprint

Payload = dict[str, Any]
CHANNELS = {"page": "на странице подключения", "menu": "в меню клиента"}
COMMANDS = {f"{channel}-{state}" for channel in CHANNELS for state in ("on", "off")}
UNAVAILABLE = "Выдача прокси недоступна. Откройте карточку заново."


def targets(group: Payload) -> dict[str, str]:
    result = {}
    share = group.get("share") or {}
    if share.get("items") and re.fullmatch("[0-9a-f]{64}", share.get("token", "")):
        result["page"] = share["token"]
    handle = group.get("telegram_anchor", "")
    if re.fullmatch("[0-9a-f]{20}", handle):
        result["menu"] = handle
    return result


def _proof(binding: Payload, channel: str, anchor: str, link: str, nonce: str) -> str:
    return fingerprint(binding["client"], binding["id"], binding["identity"], channel, anchor, link, nonce)


def authorized(binding: Payload, channel: str, anchor: str, link: str) -> bool:
    grant = binding.get("grants", {}).get(channel)
    return bool(grant and anchor and link and secrets.compare_digest(
        grant["proof"], _proof(binding, channel, anchor, link, grant["nonce"])))


def change(binding: Payload, command: str, anchors: dict[str, str], link: str) -> None:
    channel, _, state = command.partition("-")
    if state == "off":
        del binding["grants"][channel]
        if not binding["grants"]:
            del binding["grants"]
        return
    match = re.fullmatch(r"https://t\.me/proxy\?server=([a-zA-Z0-9.:-]{1,253})&port=\d{1,5}&secret=[a-fA-F0-9]+", link)
    if not match or channel not in anchors:
        raise Refused(UNAVAILABLE)
    nonce = secrets.token_hex(8)
    binding.setdefault("grants", {})[channel] = dict(
        nonce=nonce, host=match[1], proof=_proof(binding, channel, anchors[channel], link, nonce))


def _read(root: Path, key: str, channel: str, anchor: str) -> tuple[str, str, str]:
    # The HTTP worker has a read-only filesystem. The client worker cannot open
    # internet sockets. Neither needs to run systemctl, query Telemt or write a lock.
    if channel not in CHANNELS or not anchor or not (root / store.BINDINGS).is_file():
        raise Refused(UNAVAILABLE)
    with ExitStack() as stack:
        for path in (root / "run/az-hub-components.lock", (root / registry.STORE).with_suffix(".lock")):
            if os.path.lexists(path):
                proxy._trusted(path)
                fd = stack.enter_context(path.open("rb"))
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        busy = (store.PENDING, "run/mtproxyl.lock", *store.UPDATES)
        if any(os.path.lexists(root / p) for p in busy):
            raise Refused(UNAVAILABLE)
        groups = registry.load(root / registry.STORE)
        group = groups[key]
        if (targets(group).get(channel) != anchor or group.get("deleting") or cards.closed(group)):
            raise Refused(UNAVAILABLE)
        raw = store.read(root, store.BINDINGS)
        bindings = store.bindings(raw)
        for name, binding in bindings.items():
            if binding["client"] == group["client_id"]:
                break
        else:
            raise Refused(UNAVAILABLE)
        grant = binding["grants"][channel]
        card = cards.cards(inventory.inspect(root), groups, only=key)[key]
        if not card["profiles"] or card["missing"] or card["client_id"] != binding["client"]:
            raise Refused(UNAVAILABLE)
        info = proxy._inspect(root)
        if info.revision != proxy._previous(root):
            raise Refused(store.DRIFT)
        config = tomllib.loads(store.read(root, proxy.CONFIG) or "")
        db = store.read(root, store.DB)
        row = store.parse(db or "", config)[name]
        if not row.enabled or row.identity != binding["identity"]:
            raise Refused(UNAVAILABLE)
        link = engine.published_link(config, grant["host"], row.values[1], info.port)
        if (not authorized(binding, channel, anchor, link)
                or any(os.path.lexists(root / p) for p in busy)
                or raw != store.read(root, store.BINDINGS) or db != store.read(root, store.DB)
                or info != proxy._inspect(root) or info.revision != proxy._previous(root)
                or group != registry.load(root / registry.STORE).get(key) or cards.closed(group)):
            raise Refused(UNAVAILABLE)
        return grant["nonce"], card["name"], link


_ERRORS = (OSError, KeyError, TypeError, ValueError, IndexError, AttributeError, RecursionError)


def shared(root: Path, key: str, channel: str, *, anchor: str) -> str:
    try:
        return _read(root, key, channel, anchor)[0]
    except _ERRORS:
        return ""


def deliver(root: Path, key: str, channel: str, token: str, *, anchor: str) -> dict[str, str]:
    try:
        nonce, name, link = _read(root, key, channel, anchor)
        if secrets.compare_digest(nonce, token):
            return dict(name=name, link=link)
    except _ERRORS:
        pass
    raise Refused(UNAVAILABLE)


def page(root: Path, key: str, anchor: str, client: str) -> dict[str, str] | None:
    # Publish only on the already resolved, nonempty landing page. Never add
    # profile names that were excluded from the recipient's original grant.
    try:
        link = _read(root, key, "page", anchor)[2]
        return dict(name=client, link=link)
    except _ERRORS:
        return None
