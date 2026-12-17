"""Offline test with pinned aiogram and the real per-admin registry read handler."""
import asyncio
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from aiogram import Bot, Dispatcher
from aiogram.types import Update

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bot"), str(ROOT / "overlay/bin")]
import az_bot_reader as service
import bot_admins
import registry_reader as reader


def event(uid, callback=False, chat=None):
    sender = dict(id=uid, first_name="Fixture", is_bot=False)
    message = {"message_id": uid, "date": 1700000000, "from": sender,
               "chat": {"id": chat or uid, "type": "private"}, "text": "/start"}
    if callback:
        return Update.model_validate({"update_id": uid, "callback_query": {
            "id": str(uid), "from": sender, "message": message,
            "chat_instance": "fixture", "data": "clients:menu"}})
    return Update.model_validate({"update_id": uid, "message": message})


class DispatcherReads(unittest.IsolatedAsyncioTestCase):
    async def test_filtered_private_updates_and_parallel_callbacks(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            acl = root / "opt/antizapret-awg/bot.env"
            acl.parent.mkdir(parents=True)
            acl.write_text("AWG_BOT_ADMINS=42,43\n")
            acl.chmod(0o600)
            dp = Dispatcher()
            bot = Bot("123456:offline")
            self.addAsyncCleanup(bot.session.close)
            bot_admins.install_guards(dp, bot, lambda uid: uid in {42, 43} and bot_admins.current(uid))
            dp.message.middleware(reader.middleware)
            dp.callback_query.middleware(reader.middleware)
            both_ready = asyncio.Barrier(2)
            observed = []

            async def visit(update):
                uid = update.from_user.id
                self.assertEqual(bot_admins.request_actor(), uid)
                await asyncio.wait_for(both_ready.wait(), timeout=3)
                await reader.snapshot("list")
                return uid

            dp.message.register(visit)
            dp.callback_query.register(visit)

            def exchange(path, req, timeout):
                self.assertEqual(path, reader.SOCKET)
                observed.append((req["actor"], req["op"]))
                return service.read_view(root, json.dumps(req).encode())

            with patch.object(reader, "exchange", side_effect=exchange):
                await dp.feed_update(bot, event(99))
                await dp.feed_update(bot, event(42, callback=True, chat=43))
                self.assertFalse(observed)
                results = await asyncio.gather(dp.feed_update(bot, event(42)),
                                               dp.feed_update(bot, event(43, callback=True)))
                self.assertEqual(results, [42, 43])
                self.assertCountEqual(observed, [(uid, op) for uid in (42, 43) for op in ("features", "list")])
                self.assertIsNone(bot_admins.request_actor())
                with self.assertRaises(PermissionError):
                    await reader.snapshot("list")


if __name__ == "__main__":
    unittest.main()
