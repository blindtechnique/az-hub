"""Short-lived, resumable input prompts. Confirmation tickets are process-local."""
from __future__ import annotations

import asyncio
from collections.abc import Collection, Mapping
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import logging
import time
from contextlib import closing
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aiogram.fsm.storage.base import StateType, StorageKey as Key

from aiogram.fsm.storage.memory import MemoryStorage


TTL = 15 * 60
CARD = re.compile(r"[a-zA-Z0-9_-]{1,48}")
NAME = re.compile(r"[a-zA-Z0-9_-]{1,32}")


SavedPrompt = tuple[int, str, str]
DialogRow = tuple[int, int, str, str]


def safe_prompt(state: object, data: object) -> bool:
    """Whitelist the next input's routing metadata, never arbitrary Telegram text."""
    if not isinstance(data, dict):
        return False
    if state == "Flow:vless_access":
        return (set(data) == {"client", "operation"} and data["operation"] in ("quota", "renew")
                and isinstance(data["client"], str) and bool(NAME.fullmatch(data["client"])))
    if state != "Flow:hub_input" or len(data) != 1:
        return False
    if data.get("search_prompt") is True:
        return True
    field, value = next(iter(data.items()))
    if field in ("hub_edit", "access_input", "speed_input"):
        return isinstance(value, str) and bool(CARD.fullmatch(value))
    if field == "new_client" and isinstance(value, dict) and type(value.get("temporary")) is bool:
        if set(value) == {"temporary"}:
            return True
        return (set(value) == {"temporary", "name", "service", "custom"}
                and value["temporary"] and value["custom"] is True
                and all(isinstance(value[k], str) and NAME.fullmatch(value[k]) for k in ("name", "service")))
    if isinstance(value, (tuple, list)) and value and all(isinstance(v, str) for v in value) and CARD.fullmatch(value[0]):
        if field == "budget_input":
            return len(value) == 2 and value[1] in ("", "+", "slow-")
        if field == "device_input" and len(value) == 3:
            return (value[1] in ("device-add", "device-limit") and not value[2]
                    or value[1] == "device-rename" and bool(re.fullmatch("[a-f0-9]{12}", value[2])))
    return False


class DialogStorage(MemoryStorage):
    def __init__(self, path: Path = Path("/var/lib/az-hub-bot/dialogs.db")) -> None:
        super().__init__()
        self.path = path
        self.saved: dict[Key, int] = {}
        self.epoch: str | None = None
        self.lock = asyncio.Lock()

    def _check_file(self) -> None:
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                    or meta.st_mode & 0o077 or meta.st_nlink != 1):
                raise PermissionError("Unsafe dialog storage")
        finally:
            os.close(fd)

    def _keyboard(self, bot: int, uid: int, toggle: bool, show: bool, hide: bool) -> bool:
        # Legacy versions only recorded opt-outs. Keep them readable on rollback.
        # An unknown chat has not yet requested a keyboard in the new menu.
        self._check_file()
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS hidden_keyboards (bot INTEGER, uid INTEGER, PRIMARY KEY(bot,uid))")
            db.execute("CREATE TABLE IF NOT EXISTS shown_keyboards (bot INTEGER, uid INTEGER, PRIMARY KEY(bot,uid))")
            key = (bot, uid)
            if toggle or show or hide:
                db.execute("BEGIN IMMEDIATE")
            hidden = db.execute("SELECT 1 FROM hidden_keyboards WHERE bot=? AND uid=?", key).fetchone()
            shown = db.execute("SELECT 1 FROM shown_keyboards WHERE bot=? AND uid=?", key).fetchone()
            if not (toggle or show or hide):
                return bool(hidden or not shown)
            if show or (toggle and (hidden or not shown)):
                db.execute("DELETE FROM hidden_keyboards WHERE bot=? AND uid=?", key)
                db.execute("INSERT OR IGNORE INTO shown_keyboards VALUES(?,?)", key)
                return False
            db.execute("DELETE FROM shown_keyboards WHERE bot=? AND uid=?", key)
            db.execute("INSERT OR IGNORE INTO hidden_keyboards VALUES(?,?)", key)
            return True

    async def keyboard_hidden(self, bot: int, uid: int, *, toggle: bool = False, show: bool = False,
                              hide: bool = False) -> bool:
        if sum((toggle, show, hide)) > 1:
            raise ValueError("Conflicting keyboard actions")
        async with self.lock:
            return await asyncio.to_thread(self._keyboard, bot, uid, toggle, show, hide)

    def _transaction(self, uid: int | None = None, row: SavedPrompt | None = None) -> list[DialogRow]:
        self._check_file()
        now = int(time.time())
        with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS dialogs (uid INTEGER PRIMARY KEY, epoch TEXT, "
                       "expires INTEGER, state TEXT, payload TEXT)")
            db.execute("DELETE FROM dialogs WHERE epoch<>? OR expires<=? OR expires>?", (self.epoch, now, now+TTL))
            if uid is None:
                return db.execute("SELECT uid,expires,state,payload FROM dialogs").fetchall()
            if row:
                db.execute("INSERT OR REPLACE INTO dialogs VALUES(?,?,?,?,?)", (uid, self.epoch, *row))
            else:
                db.execute("DELETE FROM dialogs WHERE uid=?", (uid,))
        return []

    async def _disk(self, uid: int | None = None, row: SavedPrompt | None = None) -> list[DialogRow]:
        try:
            return await asyncio.to_thread(self._transaction, uid, row)
        except (OSError, sqlite3.Error):
            self.epoch = None
            logging.getLogger(__name__).warning("Dialog storage unavailable, using memory")
            return []

    async def activate(self, bot_id: int, admins: Collection[int], generation: str | None) -> None:
        from aiogram.fsm.storage.base import StorageKey
        if not generation:
            return
        async with self.lock:
            await self._activate(StorageKey, bot_id, admins, generation)

    async def _activate(self, StorageKey: type[Key], bot_id: int, admins: Collection[int], generation: str) -> None:
        for key in self.saved:
            await super().set_state(key, None)
            await super().set_data(key, {})
        self.saved.clear()
        self.epoch = f"{bot_id}/{generation}"
        self.keys = {StorageKey(bot_id=bot_id, chat_id=uid, user_id=uid) for uid in admins}
        for uid, expires, state, raw in await self._disk():
            key = StorageKey(bot_id=bot_id, chat_id=uid, user_id=uid)
            if (key not in self.keys or type(expires) is not int
                    or not isinstance(raw, str) or len(raw) > 1024):
                continue
            try:
                data = json.loads(raw)
            except (ValueError, RecursionError):
                continue
            if safe_prompt(state, data):
                await super().set_data(key, data)
                await super().set_state(key, state)
                self.saved[key] = expires

    async def checkpoint(self, key: Key) -> None:
        if not self.epoch:
            return
        async with self.lock:
            if not self.epoch or key not in self.keys:
                return
            state = await super().get_state(key)
            data = await super().get_data(key)
            if state is not None and safe_prompt(state, data):
                expires = int(time.time()) + TTL
                await self._disk(key.user_id, (expires, state, json.dumps(data)))
                self.saved[key] = expires
            elif key in self.saved:
                await self._disk(key.user_id)
                self.saved.pop(key, None)

    async def set_state(self, key: Key, state: StateType = None) -> None:
        await super().set_state(key, state)
        await self.checkpoint(key)

    async def set_data(self, key: Key, data: Mapping[str, Any]) -> None:
        await super().set_data(key, data)
        await self.checkpoint(key)

    async def get_state(self, key: Key) -> str | None:
        if key in self.saved and self.saved[key] <= time.time():
            await self.set_state(key, None)
            await super().set_data(key, {})
        return await super().get_state(key)
