"""Real aiogram + local gateway + offline Telegram stub. No Telegram credentials."""
import asyncio
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from aiohttp import web
from aiogram.exceptions import TelegramBadRequest, TelegramNetworkError, TelegramRetryAfter
from aiogram.types import BotFullInfo, BufferedInputFile, InlineKeyboardButton, InlineKeyboardMarkup

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bot"))
import telegram_transport as frontend
import telegram_gateway as gateway

SECRET = "123456:offline_credential"
USER = {"id": 123456, "first_name": "Lab", "is_bot": True, "username": "lab_bot"}
USER.update({k: False for k, f in BotFullInfo.model_fields.items() if f.is_required() and k not in USER})
MESSAGE = {"message_id": 14, "date": 1234, "chat": {"id": 42, "type": "private"}, "text": "test"}


class Transport(unittest.IsolatedAsyncioTestCase):
    async def upstream(self, request):
        if request.method == "GET":
            self.assertEqual(request.path, f"/file/bot{SECRET}/documents/archive.enc")
            return web.Response(body=b"restored")
        path = request.path.split("/")
        self.assertEqual(path[:2], ["", "bot" + SECRET])
        method = path[-1]
        self.calls.append(method)
        data = await request.post()
        if method in {"sendDocument", "sendPhoto"}:
            attach = data["document" if method == "sendDocument" else "photo"]
            file = data[attach.removeprefix("attach://")]
            self.files.append((file.filename, file.file.read()))
        elif method == "getUpdates":
            self.poll.set()
            await self.answered.wait()
        elif method == "sendMessage":
            text = data["text"]
            if text == "redirect":
                raise web.HTTPFound(location="/unexpected")
            if text == "secret":
                return web.Response(status=500, text=SECRET)
            if text == "retry":
                return web.json_response({"ok": False, "description": "slow", "parameters": {"retry_after": 4}}, status=429)
            if text == "bad":
                return web.json_response({"ok": False, "description": "invalid"}, status=400)
            self.assertIn("callback_data", data["reply_markup"])
        elif method == "answerCallbackQuery":
            self.answered.set()
        result = {
            "getMe": USER, "getUpdates": [{"update_id": 19, "message": MESSAGE}],
            "getFile": {"file_id": "id", "file_unique_id": "abc", "file_path": "documents/archive.enc"},
            "getChat": {"id": 42, "type": "private", "accent_color_id": 1, "max_reaction_count": 0,
                        "accepted_gift_types": {"unlimited_gifts": False, "limited_gifts": False,
                                                "unique_gifts": False, "gifts_from_channels": False,
                                                "premium_subscription": False}},
            "sendDocument": MESSAGE, "sendPhoto": MESSAGE, "sendMessage": MESSAGE,
            "editMessageText": MESSAGE, "editMessageReplyMarkup": MESSAGE,
        }.get(method, True)
        return web.json_response({"ok": True, "result": result})

    async def asyncSetUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name) / "telegram.sock")
        self.calls, self.files = [], []
        self.poll, self.answered = asyncio.Event(), asyncio.Event()
        tg = web.Application()
        tg.router.add_route("*", "/{tail:.*}", self.upstream)
        stub = web.AppRunner(tg, access_log=None)
        await stub.setup()
        self.addAsyncCleanup(stub.cleanup)
        site = web.TCPSite(stub, "127.0.0.1", 0)
        await site.start()
        self.enterContext(patch.object(gateway, "ORIGIN", f"http://127.0.0.1:{stub.addresses[0][1]}"))
        service = web.AppRunner(gateway.application(SECRET), access_log=None)
        await service.setup()
        self.addAsyncCleanup(service.cleanup)
        await web.UnixSite(service, self.path).start()
        Path(self.path).chmod(0o600)
        with self.assertRaises(ValueError):
            await asyncio.to_thread(frontend.identity, self.path)
        # Production's listener is created by PID 1, unlike this test socket.
        with patch.object(frontend, "check_socket"):
            self.bot = await asyncio.to_thread(frontend.local_bot, self.path)
        self.addAsyncCleanup(self.bot.session.close)

    async def test_poll_commands_and_uploads(self):
        bot = self.bot
        self.assertEqual((bot.id, bot.token), (123456, "123456:local"))
        self.assertEqual(self.calls, [])
        self.assertEqual((await bot.me()).id, bot.id)
        await bot.set_my_commands([{"command": "start", "description": "Start"}])
        self.assertEqual((await bot.get_chat(42)).id, 42)
        pending = asyncio.ensure_future(bot.get_updates(timeout=4))
        await asyncio.wait_for(self.poll.wait(), 3)
        await bot.answer_callback_query("abc")
        self.assertEqual((await pending)[0].message.text, "test")
        keys = InlineKeyboardMarkup(inline_keyboard=[[InlineKeyboardButton(text="Menu", callback_data="menu")]])
        msg = await bot.send_message(42, "test", reply_markup=keys)
        await msg.edit_text("edited")
        await msg.edit_reply_markup(reply_markup=keys)
        await bot.send_chat_action(42, "typing")
        await msg.delete()
        for name, body in [("profile.conf", b"profile"), ("backup.enc", b"\x00" * 170000), ("qr.png", b"QR")]:
            send = bot.send_photo if name.endswith(".png") else bot.send_document
            await send(42, BufferedInputFile(body, filename=name))
            self.assertEqual(self.files[-1], (name, body))
        out = io.BytesIO()
        await bot.download("id", destination=out)
        self.assertEqual(out.getvalue(), b"restored")
        self.assertEqual(set(self.calls), gateway.METHODS)

    async def test_closed_api_and_errors(self):
        session = await self.bot.session.create_session()
        for path in ("/api/setWebhook", "/api/logOut", "/api/sendMessage?method=getUpdates", "/api/getUpdates/x"):
            async with session.post("http://localhost" + path, data={"x": "1"}) as response:
                self.assertEqual(response.status, 403)
        for path in ("/file/https://example.org", "/file/documents/a?b", "/file/documents//a"):
            async with session.get("http://localhost" + path) as response:
                self.assertEqual(response.status, 403)
        self.assertEqual(self.calls, [])
        for text, exc in (("bad", TelegramBadRequest), ("retry", TelegramRetryAfter),
                          ("redirect", TelegramNetworkError), ("secret", TelegramNetworkError)):
            with self.assertRaises(exc) as error:
                await self.bot.send_message(42, text)
            self.assertNotIn(SECRET, str(error.exception))
        self.assertEqual(self.calls, ["sendMessage"] * 4)

    def test_credentials(self):
        path = Path(self.path).with_name("bot.env")
        line = f"AWG_BOT_TOKEN='{SECRET}'\n"
        path.write_text(line + "AWG_BOT_ADMINS=42\n")
        self.assertEqual(gateway.credential(path), SECRET)
        for bad in (line * 2, "", "AWG_BOT_TOKEN=1:bad/token"):
            path.write_text(bad)
            with self.assertRaises(ValueError):
                gateway.credential(path)


if __name__ == "__main__":
    unittest.main()
