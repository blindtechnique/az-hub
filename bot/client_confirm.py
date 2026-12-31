"""One-use Telegram previews for changes to a client card.

Only a random lookup token is sent to Telegram. Worker confirmations and
the optional MTProxyL approval stay in the initiating user's volatile FSM.
"""
import asyncio
import secrets
import time
from typing import Any

import bot_admins

STALE = "Подтверждение устарело. Откройте карточку заново."
TTL = 120
_lock = asyncio.Lock()


async def confirmation(state: Any, op: str, key: str, arg: str, digest: str, *,
                       reset: bool = False, matrix: dict[str, Any] | None = None,
                       proxy: tuple[str, str, str] | None = None) -> str:
    nonce = secrets.token_hex(8)
    until = time.monotonic() + TTL
    pending: tuple[Any, ...] = (nonce, until, op, key, arg, digest)
    if proxy is not None:
        pending += (proxy,)
    context = {"hub_pending": pending, "hub_actor": bot_admins.request_actor()}
    if matrix is not None:
        context["matrix"] = dict(matrix, until=until)
    async with _lock:
        if reset:
            await state.clear()
        await state.update_data(**context)
    return "hub:apply:" + nonce


async def claim_confirmation(state: Any, pending: tuple[Any, ...], *, actor: int | None = None) -> None:
    """Recheck the live preview and consume it before calling either worker."""
    async with _lock:
        current = await state.get_data()
        owner = current.get("hub_actor")
        now = time.monotonic()
        if (current.get("hub_pending") != pending or pending[1] <= now
                or owner is not None and (owner != bot_admins.request_actor()
                                           or actor is not None and owner != actor)):
            raise ValueError(STALE)
        if pending[2] == "access" and pending[4].startswith("matrix:"):
            draft = current.get("matrix", {})
            if (actor is None or draft.get("actor") != actor or draft.get("key") != pending[3]
                    or draft.get("until", 0) <= now):
                raise ValueError("Подтверждение устарело. Откройте подключения заново.")
        await state.clear()
