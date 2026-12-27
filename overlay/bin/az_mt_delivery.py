"""Opt-in proxy delivery. No raw proxy credentials, page URLs or Telegram IDs in grants."""
from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import re
import secrets
import time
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
CHANNELS = {"page", "menu"}
COMMANDS = {"card-on", "card-off"}
UNAVAILABLE = "Выдача прокси недоступна. Откройте карточку заново."
_ERRORS = (OSError, KeyError, TypeError, ValueError, IndexError, AttributeError, RecursionError)
_LINK = re.compile(r"https://t\.me/proxy\?server=([a-zA-Z0-9.:-]{1,253})&port=\d{1,5}&secret=[a-fA-F0-9]+")


def targets(group: Payload) -> dict[str, str]:
    result = {}
    share = group.get("share") or {}
    # Removing a profile can leave a synchronized page with only its proxy.
    # _read still verifies ownership, the card grant and proxy_only_ready.
    has_page = share.get("items") or (share.get("items") == [] and share.get("follows_card") is True)
    if has_page and re.fullmatch("[0-9a-f]{64}", share.get("token", "")):
        result["page"] = share["token"]
    handle = group.get("telegram_anchor", "")
    if re.fullmatch("[0-9a-f]{20}", handle):
        result["menu"] = handle
    return result


def _proof(binding: Payload, channel: str, anchor: str, link: str, nonce: str) -> str:
    return fingerprint(binding["client"], binding["id"], binding["identity"], channel, anchor, link, nonce)


def _card_proof(binding: Payload, link: str, retained: bool) -> bool:
    # Keep the original file schema for rollback. The old page reader checks a
    # different purpose and anchor, so it cannot mistake this for a page grant.
    grant = binding.get("grants", {}).get("page")
    purpose = "card+page" if retained else "card"
    return bool(grant and link and secrets.compare_digest(
        grant["proof"], _proof(binding, purpose, binding["client"], link, grant["nonce"])))


def enabled(binding: Payload, link: str) -> bool:
    return _card_proof(binding, link, False) or _card_proof(binding, link, True)


def _retained(binding: Payload, anchor: str, link: str) -> str:
    # Preserve the single previously approved URL when replacing its storage
    # slot. A new or narrower URL cannot inherit this permission.
    return _proof(binding, "retained-page", anchor, link, "")[:16]


def authorized(binding: Payload, channel: str, anchor: str, link: str) -> bool:
    """Only the old recipient-specific permission, never general card access."""
    grant = binding.get("grants", {}).get(channel)
    if not grant or not anchor or not link:
        return False
    if channel == "page" and _card_proof(binding, link, True):
        return secrets.compare_digest(grant["nonce"], _retained(binding, anchor, link))
    return secrets.compare_digest(grant["proof"], _proof(binding, channel, anchor, link, grant["nonce"]))


def host(link: str) -> str:
    match = _LINK.fullmatch(link)
    if not match:
        raise Refused(UNAVAILABLE)
    return match[1]


def change(binding: Payload, command: str, anchors: dict[str, str], link: str) -> None:
    if command == "card-off":
        binding.pop("grants", None)
        return
    if command != "card-on" or not binding["client"]:
        raise Refused(UNAVAILABLE)
    endpoint = host(link)
    page = anchors.get("page", "")
    retain = authorized(binding, "page", page, link)
    nonce = _retained(binding, page, link) if retain else secrets.token_hex(8)
    purpose = "card+page" if retain else "card"
    grant = dict(nonce=nonce, host=endpoint, proof=_proof(binding, purpose, binding["client"], link, nonce))
    grants = {"page": grant}
    if authorized(binding, "menu", anchors.get("menu", ""), link):
        grants["menu"] = binding["grants"]["menu"]
    binding["grants"] = grants


def _verified(root: Path, name: str, binding: Payload, grant: Payload) -> tuple[proxy.Snapshot, str, bool, str]:
    """Reconstruct a credential from the pinned manager snapshot only."""
    info = proxy._inspect(root)
    if info.revision != proxy._previous(root):
        raise Refused(store.DRIFT)
    config = tomllib.loads(store.read(root, info.config) or "")
    db = store.read(root, store.DB) or ""
    row = store.parse(db, config)[name]
    if row.identity != binding["identity"]:
        raise Refused(store.OWNER)
    link = engine.published_link(config, grant["host"], row.values[1], info.port)
    return info, db, row.enabled, link


def _preview(root: Path, client_id: str, channel: str = "", anchor: str = "") -> tuple[bool, str]:
    """Inspect grants without another registry lock or contacting Telemt.

    Pausing suppresses delivery, not the underlying permission. Never treat a
    failed inspection as a safe negative in a plan that could widen access.
    """
    try:
        if not client_id:
            return False, ""
        if os.path.lexists(root / store.PENDING):
            raise Refused(store.BUSY)
        bindings = store.bindings(store.read(root, store.BINDINGS))
        for name, binding in bindings.items():
            if binding["client"] == client_id:
                break
        else:
            return False, ""
        grant = binding.get("grants", {}).get(channel or "page")
        if not grant:
            return False, fingerprint(binding)
        if os.path.lexists(root / "run/mtproxyl.lock"):
            raise Refused(store.BUSY)
        info, _, active, link = _verified(root, name, binding, grant)
        allowed = authorized(binding, channel, anchor, link) if channel else enabled(binding, link)
        return allowed, fingerprint(binding, info.revision, active)
    except Refused:
        raise
    except _ERRORS:
        raise Refused(UNAVAILABLE) from None


def card_access(root: Path, client_id: str) -> tuple[bool, str]:
    return _preview(root, client_id)


def page_access(root: Path, client_id: str, page_anchor: str) -> bool:
    return _preview(root, client_id, "page", page_anchor)[0]


def menu_access(root: Path, client_id: str, handle: str) -> bool:
    return _preview(root, client_id, "menu", handle)[0]


def wait_registry(root: Path) -> bool:
    """Wait for a short card edit with no component lock or credentials held."""
    path = (root / registry.STORE).with_suffix(".lock")
    proxy._trusted(path)
    deadline = time.monotonic() + 0.4
    with path.open("rb") as stream:
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
                return True
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    return False
                time.sleep(0.025)


def _read(root: Path, key: str, channel: str, anchor: str, follows_card: bool = False,
          *, proxy_only: bool = False) -> tuple[str, str, str]:
    # The HTTP worker has a read-only filesystem. The client worker cannot open
    # internet sockets. Neither needs to run systemctl, query Telemt or write a lock.
    if channel not in CHANNELS or not anchor or not (root / store.BINDINGS).is_file():
        raise Refused(UNAVAILABLE)
    with ExitStack() as stack:
        component = root / "run/az-hub-components.lock"
        for path in (component, (root / registry.STORE).with_suffix(".lock")):
            if os.path.lexists(path):
                proxy._trusted(path)
                fd = stack.enter_context(path.open("rb"))
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    if path == component:
                        raise Refused(store.BUSY) from None
                    raise
        busy = (store.PENDING, "run/mtproxyl.lock", *store.SHARED_UPDATES)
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
        if channel == "page":
            # Never accept a caller's assertion about rights on a public URL.
            follows_card = group["share"].get("follows_card") is True
        grant = binding["grants"]["page" if follows_card is True else channel]
        current = inventory.inspect(root)
        card = cards.cards(current, groups, only=key)[key]
        if not card["profiles"] or card["missing"] or card["client_id"] != binding["client"]:
            raise Refused(UNAVAILABLE)
        info, db, active, link = _verified(root, name, binding, grant)
        allowed = follows_card is True and enabled(binding, link)
        if proxy_only:
            import az_share
            # Never revive a scoped link or a failed export as a proxy page.
            if (channel != "page" or not allowed
                    or not az_share.proxy_only_ready(root, group, card["profiles"], current["issues"])):
                raise Refused(UNAVAILABLE)
        if (channel == "page" or follows_card is False) and not allowed:
            allowed = authorized(binding, channel, anchor, link)
        if (not active or not allowed
                or any(os.path.lexists(root / p) for p in busy)
                or raw != store.read(root, store.BINDINGS) or db != store.read(root, store.DB)
                or info != proxy._inspect(root) or info.revision != proxy._previous(root)
                or group != registry.load(root / registry.STORE).get(key) or cards.closed(group)):
            raise Refused(UNAVAILABLE)
        return grant["nonce"], card["name"], link


def shared(root: Path, key: str, channel: str, *, anchor: str, follows_card: bool = False) -> str:
    try:
        return _read(root, key, channel, anchor, follows_card)[0]
    except _ERRORS:
        return ""


def deliver(root: Path, key: str, channel: str, token: str, *, anchor: str,
            follows_card: bool = False) -> dict[str, str]:
    try:
        nonce, name, link = _read(root, key, channel, anchor, follows_card)
        if secrets.compare_digest(nonce, token):
            return dict(name=name, link=link)
    except _ERRORS:
        pass
    raise Refused(UNAVAILABLE)


def page(root: Path, key: str, anchor: str, client: str | None) -> dict[str, str] | None:
    # Keep the existing landing page's public name for scoped grants. Only a
    # verified card-wide grant may use the same name as /my without VPN rows.
    try:
        _, name, link = _read(root, key, "page", anchor, proxy_only=client is None)
        return dict(name=name if client is None else client, link=link)
    except BlockingIOError:
        raise  # The public reader can rebuild the entire page after a short edit.
    except _ERRORS:
        return None
