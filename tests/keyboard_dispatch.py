"""Real dispatcher, fixture IPC and private keyboards. No Telegram or external servers."""
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from aiogram.types import BotFullInfo, ReplyKeyboardMarkup, ReplyKeyboardRemove

sys.path.insert(0, str(Path(__file__).resolve().parent))
from portal_dispatch import (BOT, app, az_bot_reader, bot_admins, buttons, client_portal,
                             dispatch, json, registry_reader)
import quick_keyboard as keys
import test_client_portal


class KeyboardFlow(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        portal = self.portal = test_client_portal.ClientPortal()
        portal.setUp()
        self.addCleanup(portal.doCleanups)
        (portal.root / "run").mkdir()
        portal.toggle()
        self.handle = portal.bind(portal.a)
        self.sent, self.keyboards, self.calls = [], [], []
        self.sequence = 0
        self.fail_send = False
        bot = app.bot
        self.addAsyncCleanup(bot.session.close)
        bot._me = BotFullInfo.model_construct(id=BOT, first_name="Offline", is_bot=True,
                                              username="fixture_bot", active_usernames=None)
        # Each test has its own dispatcher, including its FSM, handlers and middleware.
        from aiogram import Dispatcher
        dp = Dispatcher(storage=app.DialogStorage(portal.root / "dialogs.db"))
        for observer in ("message", "callback_query"):
            getattr(dp, observer).handlers.extend(getattr(app.dp, observer).handlers)
        self.enterContext(patch.object(app, "dp", dp))
        from dispatch_policy import DispatchPolicy
        self.gate = DispatchPolicy(bot, portal.root)
        app.install_handlers()
        self.enterContext(patch.object(client_portal, "time", SimpleNamespace(
            time=time.time, monotonic=lambda: float(self.sequence))))
        self.enterContext(patch.object(registry_reader, "exchange", side_effect=self.exchange))
        self.enterContext(patch.object(bot.session, "make_request", side_effect=self.telegram))
        await client_portal.startup_commands(bot, 42)

    def exchange(self, path, req, timeout):
        uid, op = req["actor"], req["op"]
        self.calls.append((uid, op))
        if path == registry_reader.SOCKET:
            self.assertIn(uid, app.ADMINS)
            return az_bot_reader.read_view(self.portal.root, json.dumps(req).encode())
        self.assertTrue(path.endswith("/admin.sock"))
        try:
            return dispatch(self.portal.root, **req)
        except PermissionError:
            raise ValueError from None

    async def telegram(self, bot, method, **kwargs):
        await self.gate.send(bot, method)
        if method.__api_method__ == "answerCallbackQuery":
            return True
        self.assertIn(method.__api_method__, ("editMessageText", "editMessageReplyMarkup", "sendMessage"))
        if isinstance(method.reply_markup, (ReplyKeyboardMarkup, ReplyKeyboardRemove)):
            self.assertTrue(method.protect_content and method.disable_notification)
            self.assertTrue(method.text.startswith("⌨️"))
            self.keyboards.append(method)
            if self.fail_send:
                raise TimeoutError
        else:
            self.sent.append(method)
        return True

    async def feed(self, uid, text="/start", *, callback="", forwarded=False, group=False, repeat=False,
                   source=BOT, attached=True):
        self.sequence += not repeat
        sender = dict(id=uid, first_name="Test", is_bot=False)
        message = {"message_id": self.sequence, "from": sender, "date": 1700000000, "text": text,
                   "chat": dict(id=uid, type="group" if group else "private")}
        if forwarded:
            message["forward_origin"] = dict(type="hidden_user", date=1700000000, sender_user_name="Anna")
        update = dict(update_id=self.sequence)
        if callback:
            message["from"] = dict(id=source, first_name="Bot", is_bot=True)
            if attached:
                message["reply_markup"] = dict(inline_keyboard=[[dict(text="button", callback_data=callback)]])
            update["callback_query"] = {"id": str(self.sequence), "from": sender, "message": message,
                                        "chat_instance": "test", "data": callback}
        else:
            update["message"] = message
        before = len(self.sent)
        await self.gate.feed(app.dp, app.bot, update)
        return self.sent[-1] if len(self.sent) > before else None

    def layout(self, uid):
        method = next(m for m in reversed(self.keyboards) if m.chat_id == uid)
        if isinstance(method.reply_markup, ReplyKeyboardRemove):
            return []
        self.assertTrue(method.reply_markup.resize_keyboard and method.reply_markup.is_persistent)
        return [[b.text for b in row] for row in method.reply_markup.keyboard]

    async def show(self, uid, screen):
        await self.feed(uid, callback=buttons(screen)[keys.SHOW])

    async def test_first_start_only_one_menu_then_explicit_show_for_each_role(self):
        for uid in (42, 43, 44, 71):
            with self.subTest(uid=uid):
                before = len(self.sent), len(self.keyboards)
                home = await self.feed(uid)
                self.assertEqual((len(self.sent), len(self.keyboards)), (before[0]+1, before[1]))
                self.assertEqual(buttons(home)[keys.SHOW], keys.CLIENT_SHOW if uid == 71 else keys.ADMIN_SHOW)
                edited = await self.feed(uid, callback=buttons(home)[keys.SHOW])
                self.assertEqual(buttons(edited)[keys.HIDE], keys.CLIENT_HIDE if uid == 71 else keys.ADMIN_HIDE)
                self.assertEqual(edited.message_id, self.sequence)
                layout = [[keys.MINE, keys.SUPPORT]] if uid == 71 else [[keys.CLIENTS, keys.REQUESTS], [keys.HOME]]
                self.assertEqual(self.layout(uid), layout)
                self.assertEqual((len(self.sent), len(self.keyboards)), (before[0]+2, before[1]+1))
                await self.feed(uid, callback=buttons(home)[keys.SHOW], repeat=True)
                self.assertIn(keys.HIDE, buttons(await self.feed(uid)))
                self.assertEqual(len(self.keyboards), before[1]+1)
                await self.show(uid, home)
                self.assertEqual(self.layout(uid), layout)
                self.assertFalse(await app.dp.fsm.storage.keyboard_hidden(BOT, uid))
                for _ in range(2):
                    restored = await self.feed(uid, callback=buttons(edited)[keys.HIDE])
                    self.assertIn(keys.SHOW, buttons(restored))
                    self.assertEqual(self.layout(uid), [])
                self.assertIn(keys.SHOW, buttons(await self.feed(uid)))

    async def test_search_back_create_cancel_and_main_never_change_keyboard(self):
        menu = await self.feed(43)
        for visible in (False, True):
            if visible:
                await self.show(43, menu)
            original = self.keyboards.copy()
            for _ in range(2):
                count = len(self.sent)
                await self.feed(43, callback="hub:search")
                result = await self.feed(43, "anna")
                self.assertIn("Результаты поиска", result.text)
                self.assertEqual(len(self.sent), count+2)
            await self.feed(43, callback="hub:search")
            await self.feed(43, callback="clients:menu")
            await self.feed(43, callback="hub:begin:temporary")
            await self.feed(43)
            await self.feed(43, callback="menu:main")
            self.assertEqual(self.keyboards, original)
        self.assertFalse(any("⌨️ /keyboard" in getattr(m, "text", "") for m in self.sent + self.keyboards))

    async def test_no_keyboard_for_wrong_sender_or_forged_action(self):
        for uid, action in ((43, keys.ADMIN_SHOW), (71, keys.CLIENT_SHOW), (43, keys.ADMIN_HIDE), (71, keys.CLIENT_HIDE)):
            for bad in (dict(group=True), dict(source=7000), dict(attached=False)):
                await self.feed(uid, callback=action, **bad)
        await self.feed(71, callback=keys.ADMIN_SHOW)
        self.assertFalse(self.keyboards)

    async def test_revocation_during_lookup_blocks_pending_keyboard(self):
        main = await self.feed(43)

        async def revoke(*args):
            app.ADMINS.discard(43)
            return {"cards": []}

        self.addCleanup(app.ADMINS.add, 43)
        with patch.object(client_portal, "_read", side_effect=revoke):
            await self.show(43, main)
        self.assertFalse(self.keyboards)
        self.assertTrue(await app.dp.fsm.storage.keyboard_hidden(BOT, 43))

    async def test_roles_and_same_screens_as_inline_navigation(self):
        for uid in (42, 43, 44):
            main = await self.feed(uid)
            await self.show(uid, main)
            self.assertEqual(self.layout(uid), [[keys.CLIENTS, keys.REQUESTS], [keys.HOME]])
            for label in (keys.CLIENTS, keys.REQUESTS):
                normal = await self.feed(uid, callback=buttons(main)[label])
                quick = await self.feed(uid, label)
                self.assertEqual((normal.text, buttons(normal)), (quick.text, buttons(quick)))
            expected = buttons(main)
            del expected[keys.SHOW]
            self.assertEqual(buttons(await self.feed(uid, keys.HOME)), {**expected, keys.HIDE: keys.ADMIN_HIDE})
        self.assertEqual(len(self.keyboards), 3)
        self.portal.bind(self.portal.b, 43)
        menu = await self.feed(43, keys.MINE)
        self.assertIn("boris", menu.text)
        self.assertNotIn("boris", buttons(menu))
        self.assertIn(keys.HIDE, buttons(menu))
        menu = await self.feed(43, callback=keys.CLIENT_HIDE)
        self.assertEqual(self.layout(43), [])
        self.assertIn(keys.SHOW, buttons(await self.feed(43, keys.HOME)))
        await self.show(43, menu)
        self.assertEqual(self.layout(43), [[keys.CLIENTS, keys.REQUESTS], [keys.HOME, keys.MINE]])
        self.assertIn(keys.CLIENTS, buttons(await self.feed(43, keys.HOME)))
        self.portal.act("unlink", self.portal.b)
        await self.show(43, menu)
        self.assertEqual(self.layout(43)[1], [keys.HOME])

    async def test_client_support_uses_only_current_bindings(self):
        menu = await self.feed(71)
        self.assertIn("anna", menu.text)
        self.assertNotIn("anna", buttons(menu))
        self.assertIn(keys.SHOW, buttons(menu))
        await self.show(71, menu)
        self.assertEqual(self.layout(71), [[keys.MINE, keys.SUPPORT]])
        one = await self.feed(71, keys.SUPPORT)
        self.assertEqual(buttons(one)["⬅️ Назад"], "mine:card:" + self.handle)
        self.assertNotIn("boris", one.text)
        other = self.portal.bind(self.portal.b)
        picker = buttons(await self.feed(71, keys.MINE))
        self.assertEqual(picker["boris"], "mine:card:" + other)
        second = buttons(await self.feed(71, callback=picker["boris"]))
        self.assertEqual(second["👤 Сменить профиль"], "mine:list:0")
        choose = buttons(await self.feed(71, keys.SUPPORT))
        self.assertEqual(choose["boris"], "mine:s:mine:" + other)
        self.assertEqual(choose["anna"], "mine:s:mine:" + self.handle)
        self.assertIn("boris", (await self.feed(71, callback=choose["boris"])).text)
        self.portal.act("unlink", self.portal.b)
        self.assertNotIn("boris", (await self.feed(71, callback=choose["boris"])).text)
        for label in (keys.CLIENTS, keys.REQUESTS, keys.HOME):
            self.assertIsNone(await self.feed(71, label))
        self.assertNotIn((71, "tg-rq-list"), self.calls)
        self.assertNotIn((71, "list"), self.calls)
        with self.assertRaises(bot_admins.Revoked):
            await app.bot(self.keyboards[0])
        self.portal.act("unlink", self.portal.a)
        self.assertEqual((await self.feed(71, keys.MINE)).text, client_portal.EMPTY)
        await self.show(71, menu)
        self.assertEqual(self.layout(71), [])

    async def test_hidden_is_personal_and_preserves_inline_commands(self):
        for uid in (43, 71):
            await self.show(uid, await self.feed(uid))
            await self.feed(uid, "/keyboard")
            await self.feed(uid, "/keyboard", repeat=True)
            self.assertEqual(self.layout(uid), [])
            original = len(self.keyboards)
            self.assertIn(keys.SHOW, buttons(await self.feed(uid)))
            self.assertEqual(len(self.keyboards), original)
            self.assertTrue(await app.dp.fsm.storage.keyboard_hidden(BOT, uid))
        await self.feed(42, "/keyboard")
        self.assertTrue(self.layout(42))
        await self.feed(71, "/keyboard")
        self.assertEqual(self.layout(71), [[keys.MINE, keys.SUPPORT]])
        self.assertEqual(self.layout(43), [])
        personal = await self.feed(71, "/my")
        self.assertIn("anna", personal.text)
        self.assertIn(keys.HIDE, buttons(personal))
        self.assertIn(keys.HIDE, buttons(await self.feed(42)))
        self.assertIn(keys.SHOW, buttons(await self.feed(43)))

    async def test_navigation_never_becomes_a_form_value(self):
        await self.show(43, await self.feed(43))
        state = app.dp.fsm.get_context(bot=app.bot, chat_id=43, user_id=43)
        await self.feed(43, callback="hub:search")
        self.assertTrue(self.layout(43))
        self.assertEqual(await state.get_state(), app.Flow.hub_input.state)
        found = await self.feed(43, "anna")
        self.assertIn("Результаты поиска", found.text)
        self.assertTrue(self.layout(43))
        for flow, label in ((app.Flow.archive_password, keys.HOME), (app.Flow.name, keys.CLIENTS),
                            (app.Flow.admin_id, keys.REQUESTS), (app.Flow.vless_setting, keys.MINE)):
            await state.set_state(flow)
            await state.set_data({"client_decision": {"nonce": "old"}})
            await self.feed(43, label)
            self.assertIsNone(await state.get_state())
            self.assertEqual(await state.get_data(), {})
        self.assertFalse(any(op in ("tg-rq-apply", "add", "remove") for _, op in self.calls))

    async def test_stale_buttons_and_untrusted_inputs(self):
        for uid in (43, 71):
            for label in (*keys.BUTTONS, "/keyboard"):
                for kind in (dict(group=True), dict(forwarded=True)):
                    self.assertIsNone(await self.feed(uid, label, **kind))
        self.assertFalse(self.keyboards)
        main = await self.feed(43)
        client = await self.feed(71)
        self.portal.toggle("disable")
        await client_portal.startup_commands(app.bot, 42)
        self.assertIn("выключено", (await self.feed(43, keys.REQUESTS)).text)
        self.assertNotIn((43, "tg-rq-list"), self.calls)
        self.assertFalse(self.keyboards)
        await self.show(43, main)
        self.assertEqual(self.layout(43), [[keys.CLIENTS], [keys.HOME]])
        self.assertEqual((await self.feed(71, keys.MINE)).text, client_portal.UNAVAILABLE)
        await self.show(71, client)
        self.assertEqual(self.layout(71), [])
        app.ADMINS.discard(43)
        self.addCleanup(app.ADMINS.add, 43)
        count = len(self.keyboards)
        await self.show(43, main)
        self.assertEqual(len(self.keyboards), count)
        self.assertIsNone(await self.feed(43, keys.CLIENTS))
        self.assertEqual(self.layout(43), [])

    async def test_toggle_while_typing_keeps_the_prompt(self):
        await self.show(43, await self.feed(43))
        await self.feed(43, callback="hub:search")
        before = len(self.keyboards)
        await self.feed(43, "/keyboard")
        self.assertTrue(await app.dp.fsm.storage.keyboard_hidden(BOT, 43))
        await self.feed(43, "/keyboard@fixture_bot")
        self.assertFalse(await app.dp.fsm.storage.keyboard_hidden(BOT, 43))
        self.assertEqual(len(self.keyboards), before + 2)
        self.assertIsInstance(self.keyboards[before].reply_markup, ReplyKeyboardRemove)
        self.assertTrue(self.layout(43))
        self.assertIn("Результаты поиска", (await self.feed(43, "anna")).text)
        self.assertTrue(self.layout(43))

    async def test_failed_preference_or_personal_lookup_preserves_admin_menu(self):
        with patch.object(app.dp.fsm.storage, "keyboard_hidden", side_effect=PermissionError):
            home = await self.feed(43)
            with self.assertLogs("quick_keyboard", level="WARNING"):
                await self.show(43, home)
            self.assertIn(keys.CLIENTS, buttons(home))
            self.assertEqual(self.layout(43), [])
        self.portal.bind(self.portal.b, 43)
        with patch.object(client_portal, "_read", side_effect=TimeoutError):
            self.assertIn(keys.REQUESTS, buttons(await self.feed(43)))
            await self.show(43, home)
            self.assertEqual(self.layout(43)[1], [keys.HOME])
        await self.show(43, home)
        self.assertEqual(self.layout(43)[1], [keys.HOME, keys.MINE])

    async def test_stale_personal_key_after_restart_is_denied(self):
        self.portal.act("unlink", self.portal.a)
        self.assertEqual((await self.feed(71, keys.SUPPORT)).text, client_portal.EMPTY)
        self.assertFalse(self.keyboards)
        self.assertFalse(any(op.startswith("tg-help") for _, op in self.calls))

    async def test_keyboard_timeout_does_not_repeat_or_lose_the_menu(self):
        self.fail_send = True
        home = await self.feed(43)
        self.assertFalse(self.keyboards)
        with self.assertLogs("quick_keyboard", level="WARNING"):
            await self.show(43, home)
        self.assertIn(keys.CLIENTS, buttons(home))
        self.assertEqual(len(self.keyboards), 1)
        self.fail_send = False
        await self.feed(43)
        self.assertEqual(len(self.keyboards), 1)
        await self.show(43, home)
        self.assertEqual(len(self.keyboards), 2)
        self.assertTrue(self.layout(43))


if __name__ == "__main__":
    unittest.main()
