"""Exercise existing Telegram keyboards without executing server commands."""
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from test_vless import bot


class ProfileActions(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        chat = SimpleNamespace(id=42, type="private")
        self.msg = SimpleNamespace(chat=chat, from_user=chat, message_id=15, text="alex",
                                   delete=AsyncMock(), answer=AsyncMock())
        self.cb = SimpleNamespace(message=self.msg, from_user=chat, answer=AsyncMock())
        self.data = {}
        self.state = AsyncMock()
        self.state.clear.side_effect = self.data.clear
        self.state.get_data.side_effect = lambda: dict(self.data)
        self.state.set_data.side_effect = self.data.update
        self.state.update_data.side_effect = lambda **kw: self.data.update(kw)
        self.allowed = True
        self.service = "ovpn"
        stack = ExitStack()
        self.addCleanup(stack.close)
        def mock(name, **kwargs):
            return stack.enter_context(patch.object(bot, name, **kwargs))
        mock("is_admin", side_effect=lambda uid: self.allowed and uid == 42)
        mock("standalone_vless", return_value=False)
        mock("hub_script", return_value=Path(__file__))
        self.registry = mock("hub_call", side_effect=self.lookup)
        self.show = mock("show")
        self.stock = mock("run_client_sh", return_value=(0, "", ""))
        self.awg = mock("run", return_value=(0, "", ""))
        self.sent = mock("send_profile")
        self.notice = mock("client_notice")
        mock("after_creation")
        mock("menu_header", return_value="home")
        mock("main_menu", return_value=None)
        stack.enter_context(patch.object(bot.bot, "edit_message_text", AsyncMock(), create=True))

    def lookup(self, action):
        self.assertEqual(action, "list")
        item = dict(service=self.service, name="alex", ref="key")
        return {"clients":[{"id":"owner","profiles":[item]}]}

    async def click(self, data):
        self.cb.data = data
        await bot.on_cb(self.cb, self.state)

    async def confirm_button(self):
        await self.click(f"cldel:{self.service}:alex")
        return self.show.await_args.args[2].inline_keyboard[0][0].callback_data

    async def test_stock_creation_and_delivery(self):
        for action, svc, args in (("vanilla:add","vanilla",["4","alex"]),
                                  ("ovpndays:3650","ovpn",["1","alex","3650"]),
                                  ("tempod:7","ovpn",["1","alex","7"])):
            await self.click(action)
            await bot.on_name(self.msg, self.state)
            self.stock.assert_called_with(args)
            self.sent.assert_awaited_with(42, svc, "alex")
            self.notice.assert_awaited_with(self.msg, "created", "alex", service=svc)
            self.assertFalse(self.data)
        self.assertEqual(self.stock.call_count, 3)

    async def test_cleanup_and_edit_errors_keep_creation_and_menu(self):
        await self.click("vanilla:add")
        self.msg.delete.side_effect = RuntimeError("private alex")
        bot.bot.edit_message_text.side_effect = [bot.TelegramBadRequest(), RuntimeError("private alex")]
        with self.assertLogs("profile_actions", "WARNING") as logs:
            await bot.on_name(self.msg, self.state)
        self.assertEqual(len(logs.output), 2)
        for line in logs.output:
            self.assertNotIn("alex", line)
            self.assertNotIn("42", line)
        self.assertFalse(self.data)
        self.stock.assert_called_once_with(["4", "alex"])
        self.sent.assert_awaited_once_with(42, "vanilla", "alex")
        self.notice.assert_awaited_once()
        progress, result, menu = self.msg.answer.await_args_list
        self.assertIn("Создаю профиль", progress.args[0])
        self.assertIn("Профиль создан", result.args[0])
        self.assertEqual(menu.args[0], "home")
        self.assertIs(menu.kwargs["reply_markup"], bot.after_creation.return_value)

    async def test_already_visible_status_is_not_sent_again(self):
        await self.click("vanilla:add")
        self.msg.delete.side_effect = bot.TelegramBadRequest()
        unchanged = bot.TelegramBadRequest()
        unchanged.args = ("message is not modified",)
        bot.bot.edit_message_text.side_effect = unchanged
        with self.assertNoLogs("profile_actions", "WARNING"):
            await bot.on_name(self.msg, self.state)
        self.stock.assert_called_once_with(["4", "alex"])
        self.msg.answer.assert_awaited_once()
        self.assertEqual(self.msg.answer.await_args.args[0], "home")

    async def test_revoked_during_edit_skips_fallback_and_creation(self):
        async def revoke(*args, **kwargs):
            self.allowed = False
            raise bot.TelegramNetworkError("connection lost")

        await self.click("vanilla:add")
        bot.bot.edit_message_text.side_effect = revoke
        await bot.on_name(self.msg, self.state)
        self.msg.answer.assert_not_awaited()
        self.stock.assert_not_called()
        self.sent.assert_not_awaited()

    async def test_unknown_buttons_do_not_create_or_delete(self):
        for action in ("ovpndays:0","tempod:3650","temptype:missing","cldel:other:alex","cldel:ovpn:"):
            await self.click(action)
        self.state.set_state.assert_not_awaited()
        self.registry.assert_not_awaited()
        self.awg.assert_not_called()
        self.stock.assert_not_called()

    async def test_delete_once_per_confirmation(self):
        for service in ("vanilla", "ovpn", "vpn31"):
            self.service = service
            token = await self.confirm_button()
            await self.click(token)
            self.notice.assert_awaited_with(self.cb, "deleted", "alex", "owner", service)
            await self.click(token)
            self.assertIn("устарело", self.show.await_args.args[1])
        self.assertEqual(self.stock.call_count, 2)
        self.assertEqual([c.args[0] for c in self.stock.call_args_list], [["5","alex"], ["2","alex"]])
        self.awg.assert_called_once_with([bot.CLIENT_SH, "del", "alex", "vpn31"])
        self.assertEqual(self.notice.await_count, 3)

    async def test_stale_button_keeps_new_confirmation(self):
        old = await self.confirm_button()
        current = await self.confirm_button()
        await self.click(old)
        self.stock.assert_not_called()
        self.assertEqual(self.data["profile_delete"][0], current)
        await self.click(current)
        self.stock.assert_called_once_with(["2", "alex"], timeout=120)

    async def test_expired_confirmation(self):
        token = await self.confirm_button()
        self.data["profile_delete"] = (token, 0, self.service, "alex", ["key"])
        await self.click(token)
        self.stock.assert_not_called()
        self.notice.assert_not_awaited()

    async def test_revoked_during_registry_read(self):
        token = await self.confirm_button()
        def revoke(action):
            self.allowed = False
            return self.lookup(action)
        self.registry.side_effect = revoke
        await self.click(token)
        self.stock.assert_not_called()
        self.notice.assert_not_awaited()
        self.assertFalse(self.data)


if __name__ == "__main__":
    unittest.main()
