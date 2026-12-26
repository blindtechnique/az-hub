"""Run with the real pinned aiogram runtime, without Telegram or live profiles."""
from pathlib import Path
import sys
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from aiogram.fsm.context import FSMContext
from aiogram.fsm.storage.base import StorageKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bot"))
from dialog_storage import DialogStorage, TTL


class DialogTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "dialogs.db"
        self.key = StorageKey(bot_id=18, user_id=42, chat_id=42)
        self.first = await self.open()

    async def open(self, epoch="a", admins=(42, 43), key=None):
        store = DialogStorage(self.db)
        await store.activate(18, admins, epoch)
        return FSMContext(storage=store, key=key or self.key)

    async def test_bad_database_keeps_navigation_available(self):
        for broken in (False, True):
            self.db.chmod(0o600 if broken else 0o644)
            if broken:
                self.db.write_bytes(b"broken" * 100)
            with self.assertLogs("dialog_storage", level="WARNING"):
                session = await self.open()
            self.assertIsNone(session.storage.epoch)
            await session.set_state("Flow:hub_input")
            await session.update_data(search_prompt=True)
            self.assertEqual(await session.get_state(), "Flow:hub_input")
            await session.clear()
            self.assertIsNone(await session.get_state())

    async def test_keyboard_preference_survives_restart_but_never_crosses_bots_or_users(self):
        store = self.first.storage
        self.assertTrue(await store.keyboard_hidden(18, 42))
        self.assertFalse(await store.keyboard_hidden(18, 42, show=True))
        self.assertFalse(await store.keyboard_hidden(18, 42, show=True))
        self.assertFalse(await (await self.open()).storage.keyboard_hidden(18, 42))
        await self.first.set_state("Flow:hub_input")
        await self.first.update_data(search_prompt=True)
        self.assertTrue(await store.keyboard_hidden(18, 42, toggle=True))
        self.assertEqual(await (await self.open()).get_state(), "Flow:hub_input")
        fresh = (await self.open(epoch="new")).storage
        self.assertTrue(await fresh.keyboard_hidden(18, 42))
        self.assertTrue(await fresh.keyboard_hidden(18, 43))
        self.assertTrue(await fresh.keyboard_hidden(19, 42))
        self.assertFalse(await fresh.keyboard_hidden(18, 42, toggle=True))
        self.assertFalse(await store.keyboard_hidden(18, 42))
        self.db.chmod(0o644)
        with self.assertRaises(PermissionError):
            await store.keyboard_hidden(18, 42, toggle=True)

    async def test_keyboard_preserves_legacy_opt_out_until_explicit_request(self):
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE hidden_keyboards (bot INTEGER, uid INTEGER, PRIMARY KEY(bot,uid))")
            db.executemany("INSERT INTO hidden_keyboards VALUES(?,?)", [(18,42),(18,43)])
        storage = self.first.storage
        self.assertTrue(await storage.keyboard_hidden(18, 42))
        self.assertFalse(await storage.keyboard_hidden(18, 42, toggle=True))
        self.assertTrue(await storage.keyboard_hidden(18, 43))
        self.assertTrue(await storage.keyboard_hidden(18, 42, toggle=True))

    async def test_real_restart_and_clear(self):
        for data in (dict(search_prompt=True), dict(hub_edit="client"),
                     dict(new_client=dict(temporary=True)), dict(budget_input=["card","+"]),
                     dict(access_input="abc"), dict(speed_input="abc"),
                     dict(device_input=["card","device-rename","a"*12]),
                     dict(new_client=dict(temporary=True,name="test",service="vless",custom=True))):
            await self.first.clear()
            await self.first.set_state("Flow:hub_input")
            await self.first.update_data(**data)
            new = await self.open()
            self.assertEqual(await new.get_state(), "Flow:hub_input")
            self.assertEqual(await new.get_data(), data)
            await new.clear()
            self.assertIsNone(await (await self.open()).get_state())
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)

    async def test_isolation_and_revocation(self):
        await self.first.set_state("Flow:vless_access")
        await self.first.update_data(client="demo", operation="renew")
        other = StorageKey(bot_id=18, user_id=43, chat_id=43)
        self.assertIsNone(await (await self.open(key=other)).get_state())
        self.assertIsNone(await (await self.open(admins=[43])).get_state())
        self.assertIsNone(await (await self.open(epoch="changed")).get_state())
        self.assertIsNone(await (await self.open()).get_state())

    async def test_invalid_saved_data_does_not_block_a_different_admin(self):
        await self.first.set_state("Flow:hub_input")
        await self.first.update_data(hub_edit="client")
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO dialogs SELECT 43,epoch,expires,state,'{' FROM dialogs WHERE uid=42")
        store = DialogStorage(self.db)
        await store.activate(18, {42, 43}, "a")
        self.assertEqual(await store.get_state(self.key), "Flow:hub_input")
        self.assertIsNone(await store.get_state(StorageKey(bot_id=18, user_id=43, chat_id=43)))
        await store.activate(18, {43}, "b")
        self.assertIsNone(await store.get_state(self.key))
        self.assertEqual(await store.get_data(self.key), {})

    async def test_expiry(self):
        await self.first.set_state("Flow:hub_input")
        await self.first.update_data(hub_edit="client")
        with patch("dialog_storage.time.time", return_value=time.time()+TTL+1):
            self.assertIsNone(await self.first.get_state())
            self.assertEqual(await self.first.get_data(), {})
            self.assertIsNone(await (await self.open()).get_state())

    async def test_sensitive_data_never_written(self):
        for state, data in (("Flow:archive_password", dict(stamp="secret-value")),
                            ("Flow:hub_input", dict(hub_pending=["secret-value"])),
                            ("Flow:hub_input", dict(new_client=dict(temporary=True,password="secret-value"))),
                            ("Flow:style_input", dict(upload="secret-value")),
                            ("Flow:admin_id", dict(admin_change="secret-value"))):
            await self.first.set_state("Flow:hub_input")
            await self.first.set_data(dict(hub_edit="client"))
            await self.first.set_state(state)
            await self.first.set_data(data)
            self.assertEqual(await self.first.get_data(), data)
            self.assertIsNone(await (await self.open()).get_state())
            self.assertNotIn(b"secret-value", self.db.read_bytes())


if __name__ == "__main__":
    unittest.main()
