"""Real aiogram + local gateway + offline Telegram stub. No Telegram credentials."""
import asyncio
from base64 import b64encode
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import json

from aiohttp import web
from aiogram.methods import SendDocument
from aiogram.exceptions import TelegramForbiddenError, TelegramBadRequest, TelegramNetworkError, TelegramRetryAfter
from aiogram.types import BotFullInfo, BufferedInputFile, InlineKeyboardButton, InlineKeyboardMarkup

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bot"))
import telegram_transport as frontend
import telegram_gateway as gateway
from telegram_policy import Policy

SECRET = "123456:offline_credential"
USER = {"id": 123456, "first_name": "Lab", "is_bot": True, "username": "lab_bot"}
USER.update({k: False for k, f in BotFullInfo.model_fields.items() if f.is_required() and k not in USER})
MESSAGE = {"message_id": 14, "date": 1234, "from": {"id": 42, "first_name":"x", "is_bot":False}, "chat": {"id": 42, "type": "private"}, "text": "test"}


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
        self.assertNotIn("az_context", data)
        self.assertNotIn("az_qr", data)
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
            if "reply_markup" in data:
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
        self.acl = dict(admins=[42, 77], managers=[77], owner=77, generation="r1")
        self.reads = {}
        async def policy_read(bot, uid, op, args):
            self.assertEqual(bot, 123456)
            if op == "roles":
                return self.acl
            return self.reads[(uid, op, *args)]
        self.policy = Policy(123456, policy_read)
        await self.policy.observe([{"update_id":18, "callback_query":dict(id="abc", data="menu",
                                   message=dict(MESSAGE, **{"from":USER}), **{"from":MESSAGE["from"]})}])
        self.addCleanup(frontend._update.reset, frontend._update.set(18))
        service = web.AppRunner(gateway.application(SECRET, policy=self.policy), access_log=None)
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
            from telegram_policy import sha
            operation = "sendPhoto" if name.endswith(".png") else "sendDocument"
            self.reads[42,"take","asset",operation,sha(body),True] = {"ok": True}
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

    async def test_only_observed_private_event_with_unchanged_role(self):
        session = await self.bot.session.create_session()
        async def submit(uid="42", event=18, *extras):
            fields = [("chat_id", uid), ("az_context", json.dumps([event, None])), ("text", "menu"), *extras]
            async with session.post("http://localhost/api/sendMessage", data=fields) as response:
                return response.status
        for uid in ("43", "77", "-42", "@user"):
            self.assertEqual(await submit(uid), 403)
        self.assertEqual(await submit("42", 18, ("chat_id", "77")), 403)
        self.assertEqual(await submit("42", 18, ("reply_parameters", "{}")), 403)
        self.assertEqual(await submit("42", None), 403)
        for i, chat in enumerate((dict(id=-1, type="group"), dict(id=77, type="private")), 20):
            await self.policy.observe([dict(update_id=i, message=dict(MESSAGE, chat=chat))])
            self.assertEqual(await submit("42", i), 403)
        self.acl.update(admins=[77], generation="r2")
        self.assertEqual(await submit(), 403)
        self.acl.update(admins=[42,77], generation="r3")
        await self.policy.observe([dict(update_id=18, message=MESSAGE)])
        self.assertEqual(await submit(), 403)
        self.assertEqual(self.calls, [])
        await self.policy.observe([dict(update_id=39, message=MESSAGE)])
        self.assertEqual(await submit("42", 39), 200)
        with patch("telegram_policy.WINDOW", -1):
            await self.policy.observe([dict(update_id=40, message=MESSAGE)])
        self.assertEqual(await submit("42", 40), 403)
        self.assertEqual(self.calls, ["sendMessage"])

    async def test_guide_log_only_after_valid_private_choice_once(self):
        import client_guide as guide
        from telegram_policy import buttons
        handle = "a"*20
        card = dict(stamp="bind1", name="A", handle=handle, profiles=[], page=True, budget={},
                    guide=[dict(proto="vless", mode="az", app="happ", slot=0, wifi=1, mobile=1)])
        tag = next(iter(guide._options(card, "Android", "az", "n")))
        page = dict(stamp="bind2", url="https://example.org/secret")
        support = dict(stamp="bind3", available=True, limited=False, name="A")
        logs = []
        async def rpc(bid, uid, op, args):
            if op == "roles":
                return self.acl
            if op == "guide":
                logs.append((uid, args))
                return {"ok": True}
            if op in ("page", "help-mine"):
                return page if op == "page" else support
            self.assertEqual((uid, op, args), (42, "card", [handle, ""]))
            return card

        policy = Policy(123456, rpc)
        for idx, (choice, kind) in enumerate((("s", "save"), ("f", "forget"), ("issue1", "issue")), 101):
            action = f"mine:g:{handle}:0:az:n:{choice}{tag}"
            callback = dict(id=str(idx), data=action, message=dict(MESSAGE, **{"from":USER}),
                            **{"from":MESSAGE["from"]})
            await policy.observe([dict(update_id=idx, callback_query=callback)])
            text, rows = guide.screen(card, 42, guide.ACTION.fullmatch(action))
            fields = dict(chat_id="42", message_id="14", text=text, parse_mode="HTML",
                          reply_markup=json.dumps(buttons(rows)))
            proof = (idx, ["card", handle, card["stamp"]])
            before = len(logs)
            with self.assertRaises(PermissionError):
                await policy.admit("editMessageText", dict(fields, text="x"), None, proof)
            self.assertEqual(len(logs), before)
            await policy.admit("editMessageText", fields, None, proof)
            with self.assertRaises(PermissionError):
                await policy.admit("editMessageText", fields, None, proof)
            self.assertEqual(logs[before:], [(42, [handle, "guide-"+kind, "bind1"])])

        from telegram_policy import page_text
        from client_support import prompt_text
        item = card["guide"][0]
        link = page_text(page, guide._fragment(item, "Android", "az", "n"))
        question = prompt_text(support, handle, "new", guide._summary(item, "Android", "n", 1),
                               False, "администраторам")
        for idx, choice, op, kind, message, rev in ((110, "open", "page", "open", link, "bind2"),
                                                    (111, "ask1", "help-mine", "support", question, "bind3")):
            callback = dict(id=str(idx), data=f"mine:g:{handle}:0:az:n:{choice}{tag}",
                            message=dict(MESSAGE, **{"from":USER}), **{"from":MESSAGE["from"]})
            await policy.observe([dict(update_id=idx, callback_query=callback)])
            fields = dict(chat_id="42", text=message, parse_mode="HTML")
            if choice == "ask1":
                fields["reply_markup"] = json.dumps(dict(force_reply=True, input_field_placeholder="Введите сообщение"))
            await policy.admit("sendMessage", fields, None, (idx, [op, handle, rev]))
            self.assertEqual(logs[-1], (42, [handle, "guide-"+kind, "bind1"]))
        self.assertNotIn("secret", str(logs))

    async def test_gateway_checks_live_file_and_claims_once(self):
        import client_portal
        from client_downloads import caption
        handle, fid = "a"*20, "d"*20
        self.acl.update(admins=[77])
        body = b"fixture profile"
        row = dict(stamp="bind1", filename="device.conf", label="device", content=b64encode(body).decode())
        self.reads[42,"file",handle,fid] = row
        async def visit(i):
            cb = dict(id=str(i), data=f"mine:file:{handle}:{fid}", message=dict(MESSAGE, **{"from":USER}),
                      **{"from":MESSAGE["from"]})
            await self.policy.observe([dict(update_id=i, callback_query=cb)])
        async def send(i, data=body, uid=42, suffix="", filename="device.conf"):
            method = SendDocument(chat_id=uid, document=BufferedInputFile(data, filename=filename),
                                  caption=caption(row)+suffix, parse_mode="HTML")
            ticket = frontend._update.set(i)
            scope = client_portal._reply.set((method,uid,("file",handle,"bind1",fid)))
            try:
                await self.bot(method)
            finally:
                frontend._update.reset(ticket)
                client_portal._reply.reset(scope)
        await visit(101)
        for options in [dict(uid=77), dict(data=b"another"), dict(filename="another"), dict(suffix="changed")]:
            with self.assertRaises(TelegramForbiddenError):
                await send(101, **options)
        self.assertFalse(self.files)
        first, second = await asyncio.gather(send(101),send(101),return_exceptions=True)
        self.assertEqual(sum(isinstance(item, TelegramForbiddenError) for item in (first,second)), 1)
        self.assertEqual(self.files, [("device.conf",body)])
        await visit(102)
        row["stamp"] = "bind2"
        with self.assertRaises(TelegramForbiddenError):
            await send(102)
        del self.reads[42,"file",handle,fid]
        with self.assertRaises(TelegramForbiddenError):
            await send(102)
        self.assertEqual(self.calls, ["sendDocument"])

    async def test_real_worker_receipts_for_document_link_and_rendered_qr(self):
        sys.path.insert(0, str(ROOT / "overlay/bin"))
        self.addCleanup(sys.path.pop, 0)
        import az_bot_outbound as outbound
        from telegram_policy import qr_file
        from vless_delivery import qr_png
        root = Path(self.path).parent
        base = root / "opt/antizapret-awg"
        base.mkdir(mode=0o700,parents=True)
        for name in ("bot.env","install-state.env"):
            (base/name).write_text("AWG_BOT_ADMINS=42,77\nAWG_BOT_TOKEN=" + SECRET + "\n")
            (base/name).chmod(0o600)
        async def rpc(bid, uid, op, args):
            return outbound.respond(root, json.dumps([bid,uid,op,args]).encode())
        self.policy.rpc = rpc
        await self.policy.observe([dict(update_id=88, message=MESSAGE)])
        self.addCleanup(frontend._update.reset,frontend._update.set(88))
        doc = b"fixture text"
        link = "https://example.invalid/s/fixture"
        outbound.assets(root,42,dict(files=[dict(text=doc.decode(),fmt="awg")]),"files")
        outbound.assets(root,42,dict(url=link),"link")
        def file(data):
            return BufferedInputFile(data,filename="sample.conf")
        def photo(value):
            return qr_file(BufferedInputFile(qr_png(value),filename="page.png"),link)
        def label(value):
            return "Страница подключения · Файл\n" + value
        with self.assertRaises(TelegramForbiddenError):
            await self.bot.send_document(42,file(doc+b"!"))
        with self.assertRaises(TelegramForbiddenError):
            await self.bot.send_photo(42,photo(link+"!"))
        with self.assertRaises(TelegramForbiddenError):
            await self.bot.send_message(42,label(link+"!"))
        self.assertFalse(self.calls)
        await self.bot.send_document(42,file(doc))
        await self.bot.send_message(42,label(link))
        await self.bot.send_photo(42,photo(link))
        with self.assertRaises(TelegramForbiddenError):
            await self.bot.send_document(42,file(doc))
        self.assertEqual(self.calls,["sendDocument","sendMessage","sendPhoto"])
        db = (root/outbound.ROOT/"outbound.sqlite").read_bytes()
        for value in (doc,link.encode(),SECRET.encode()):
            self.assertNotIn(value,db)

    async def test_background_release_targets_exact_recipient_message_and_buttons_once(self):
        sys.path.insert(0, str(ROOT / "overlay/bin"))
        self.addCleanup(sys.path.pop, 0)
        import az_bot_outbound as outbound
        import bot_updates
        from telegram_policy import update_delivery
        root = Path(self.path).parent
        base = root / "opt/antizapret-awg"
        base.mkdir(mode=0o700, parents=True)
        for name in ("bot.env", "install-state.env"):
            (base / name).write_text("AWG_BOT_ADMINS=42,77\nAWG_BOT_TOKEN=" + SECRET + "\n")
            (base / name).chmod(0o600)

        async def rpc(bid, uid, op, args):
            return outbound.respond(root, json.dumps([bid, uid, op, args]).encode())

        self.policy.rpc = rpc
        self.addCleanup(frontend._update.reset, frontend._update.set(None))
        result = dict(tag="v9.8.7", token="fixture")
        outbound.issue(root, 42, "update", [("", update_delivery("release", result))])
        with patch.object(bot_updates, "exchange", return_value=result) as exchange:
            with self.assertRaises(TelegramForbiddenError):
                await bot_updates.deliver_remote(self.bot, [42, 77], 77, True)
            with self.assertRaises(TelegramForbiddenError):
                await self.bot.send_message(42, "🔔 Вышла стабильная версия AZ Hub v9.8.7 · main")
            self.assertFalse(self.calls)
            await bot_updates.deliver_remote(self.bot, [42, 77], 42, True)
            exchange.assert_called_with(42, "seen", "", "fixture")
            with self.assertRaises(TelegramForbiddenError):
                await bot_updates.deliver_remote(self.bot, [42, 77], 42, True)
        self.assertEqual(self.calls, ["sendMessage"])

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
