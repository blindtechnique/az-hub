"""Apply a confirmed card policy to one Hub-created proxy account at a time."""
from pathlib import Path
import os
import sqlite3
import time

import az_audit
import az_identity
import az_mt_store as store
import az_mt_users as users
from az_mtproxyl import Refused
import az_registry_cards as cards
import az_registry_store as registry

CHECK = "Проверьте правила карточки и пользователя MTProxyL."
ERRORS = (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError, sqlite3.Error)


def _check(state: users.State, name: str, expected: users.Payload, command: str) -> bool:
    row = state.rows.get(name)
    if (state.name != name or state.bindings.get(name) != expected or not row
            or row.identity != expected["identity"] or not row.plain() or not expected["owned"]
            or state.card.get("missing") or state.card["id"] != expected["policy"]["card"]
            or cards.closed(state.card) != (command == "disable")):
        raise Refused(CHECK)
    if not row.enabled and command == "disable":
        # A manual pause must never acquire an automatic resume marker.
        return False
    state.select(command, expected["id"])
    return True


def _apply(root: Path, name: str, binding: users.Payload, command: str) -> None:
    key = binding["policy"]["card"]
    # Don't take the vendor's writer lock on every tick for a connected user.
    if not _check(users.snapshot(root, key), name, binding, command):
        return
    with users._guard(root, command, True):
        state = users.snapshot(root, key)
        if not _check(state, name, binding, command):
            return
        user = binding["id"]
        plan = state.preview(command, user)

        def verify() -> None:
            # Time can cross the expiry boundary even with the registry locked.
            if cards.closed(state.card) != (command == "disable"):
                raise Refused(CHECK)

        with az_audit.console(root, "mt-auto-" + command, key):
            state.apply(root, command, user, plan["digest"], verify, automatic=True)


def sync(root: Path, *, allow_resume: bool = True, skip_resume: frozenset[str] = frozenset()) -> list[str]:
    """Run outside VPN locks. Missing cards, foreign users and manual pauses are never adopted."""
    try:
        if not users.available(root) or not os.path.lexists(root / store.POLICIES):
            return []
        rows = store.with_policy(store.read(root, store.BINDINGS), store.read(root, store.POLICIES))
        opted = {n: b for n, b in rows.items() if b.get("policy")}
        if not opted:
            return []
        groups = registry.load(root / registry.STORE)
    except ERRORS:
        return [CHECK]
    warnings: set[str] = set()
    deadline = time.monotonic() + 8
    for name, binding in opted.items():
        policy = binding["policy"]
        if policy["state"] == "manual":
            continue
        key = policy["card"]
        group = groups.get(key)
        if group is None:
            # A standalone profile need not have registry metadata yet.
            if policy["state"] == "held":
                warnings.add(CHECK)
            continue
        if group.get("deleting") or az_identity.client_id(key, group) != binding["client"]:
            warnings.add(CHECK)
            continue
        closed = cards.closed(group)
        if closed == (policy["state"] == "held") or (not closed and (not allow_resume or key in skip_resume)):
            continue
        if time.monotonic() >= deadline:
            warnings.add(CHECK)
            break
        try:
            _apply(root, name, binding, "disable" if closed else "enable")
        except ERRORS as exc:
            warnings.add(store.ACTIVE if str(exc) == store.ACTIVE else CHECK)
    return sorted(warnings)
