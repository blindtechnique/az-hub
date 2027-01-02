"""Real Telegram dispatcher and IPC with synthetic events. Nothing leaves the fixture."""
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from portal_dispatch import (BOT, app, az_bot_reader, bot_jobs, buttons, client_portal,
                             dispatch, json, registry_reader, User)
import test_client_portal
import client_support
from aiogram.types import ForceReply, ReplyKeyboardMarkup, ReplyKeyboardRemove


class SupportFlow(unittest.IsolatedAsyncioTestCase):
    async def test_real_private_conversation(self):
        portal = test_client_portal.ClientPortal()
        portal.setUp()
        self.addCleanup(portal.doCleanups)
        (portal.root/"run").mkdir(exist_ok=True)
        portal.toggle()
        handle = portal.bind(portal.a)
        root = portal.root
        bot, dp = app.bot, app.dp
        self.addAsyncCleanup(bot.session.close)
        bot._me = User(id=BOT, first_name="Offline", is_bot=True, username="fixture_bot")
        dp.fsm.storage.path = root / "dialogs.db"
        app.install_handlers()
        keyboards = {}
        changes = []
        sent, calls, prompts = [], [], {}
        lost, block = set(), set()
        number = 0

        # Both independent reads must see the same synthetic connection choices.
        import az_bot_clients
        original = az_bot_clients.personal

        def service(root, db, bot_id, who, op, *args, **kwargs):
            result = original(root, db, bot_id, who, op, *args, **kwargs)
            if op == "card" and who == 71:
                import az_guide
                result["guide"] = [az_guide.offer("vless", "az", "happ", kind="tls", slot=0),
                                   az_guide.offer("awg", "az", "amnezia", version="3.1", slot=1)]
                result["stamp"] = az_bot_clients.registry.fingerprint(result["stamp"], result["guide"])
            return result
        self.enterContext(patch.object(az_bot_clients, "personal", side_effect=service))

        def exchange(path, req, timeout):
            who, op = req["actor"], req["op"]
            if path == registry_reader.SOCKET:
                self.assertIn(who, app.ADMINS)
                return az_bot_reader.read_view(root, json.dumps(req).encode())
            self.assertTrue(path.endswith("/admin.sock"))
            calls.append((who, op))
            try:
                result = dispatch(root, **req)
                if op in lost:
                    lost.remove(op)
                    raise TimeoutError
                return result
            except PermissionError:
                raise ValueError from None

        from dispatch_policy import DispatchPolicy
        gate = DispatchPolicy(bot, root)

        async def mock_api(bot, method, **kwargs):
            await gate.send(bot, method)
            if method.__api_method__ == "answerCallbackQuery":
                return True
            self.assertIn(method.__api_method__, ("editMessageText", "sendMessage"))
            if isinstance(method.reply_markup, (ReplyKeyboardMarkup, ReplyKeyboardRemove)):
                self.assertEqual(method.__api_method__, "sendMessage")
                keyboards[method.chat_id] = method.reply_markup
                changes.append(method.chat_id)
                return True
            if isinstance(method.reply_markup, ForceReply):
                self.assertTrue(method.protect_content)
                prompts[method.chat_id] = dict(message_id=5000+len(sent), text=method.text,
                    date=int(time.time()), chat=dict(type="private", id=method.chat_id),
                    **{"from":dict(is_bot=True, id=BOT, first_name="Bot")})
                sent.append(method)
                return SimpleNamespace(message_id=prompts[method.chat_id]["message_id"])
            if method.reply_markup:
                for value in buttons(method).values():
                    self.assertLessEqual(len(value.encode()), 64)
                    if method.chat_id not in app.ADMINS:
                        self.assertTrue(value.startswith("mine:"))
            sent.append(method)
            if method.chat_id in block:
                block.remove(method.chat_id)
                raise TimeoutError
            return True

        async def feed(uid, text="", *, callback="", reply=None, kind="private", forwarded=False,
                       keyboard=True, source=BOT):
            nonlocal number
            number += 1
            sender = dict(id=uid, first_name="A", is_bot=False)
            message = {"message_id": number, "date": 1700000000, "from": sender,
                       "chat": {"id": uid, "type": kind}, "text": text}
            if reply:
                message["reply_to_message"] = reply
            if forwarded:
                message["forward_origin"] = dict(type="hidden_user", date=1700000000, sender_user_name="Anna")
            update = {"update_id": number}
            if callback:
                message["from"] = dict(id=source, is_bot=True, first_name="Bot")
                if keyboard:
                    message["reply_markup"] = dict(inline_keyboard=[[dict(text="button", callback_data=callback)]])
                update["callback_query"] = {"id": str(number), "from": sender, "message": message,
                                            "chat_instance": "fixture", "data": callback}
            else:
                update["message"] = message
            start = len(sent)
            await gate.feed(dp, bot, update)
            return next((m for m in reversed(sent[start:]) if m.chat_id == uid), None)

        async def click(uid, message, label):
            return await feed(uid, callback=buttons(message)[label])

        def last(uid):
            return next(m for m in reversed(sent) if m.chat_id == uid)

        self.enterContext(patch.object(registry_reader, "exchange", side_effect=exchange))
        self.enterContext(patch.object(bot.session, "make_request", side_effect=mock_api))
        self.enterContext(patch.object(bot_jobs, "watch_card"))
        # Model separate taps without sleeping or consuming the burst limit.
        self.enterContext(patch.object(client_portal, "time", SimpleNamespace(
            time=time.time, monotonic=lambda: float(number))))
        await client_portal.startup_commands(bot, 42)
        admin = await click(43, await feed(43, "/start"), "📨 Заявки")
        inbox = await click(43, admin, "💬 Обращения клиентов")
        self.assertIn("Нет открытых", inbox.text)
        self.assertEqual(buttons(inbox)["⬅️ Назад"], "rq:list:0")
        card = await feed(71, "/my")
        menu = await click(71, card, "💬 Поддержка")
        self.assertEqual(buttons(menu)["⬅️ Назад"], "mine:card:"+handle)
        launch = await click(71, card, "🚀 Подключиться")
        phone = await click(71, launch, "📱 Телефон или планшет")
        networks = await click(71, phone, "Android")
        result = await click(71, networks, "Мобильная сеть")
        trouble = await click(71, result, "🛠 Не работает")
        issue = await click(71, trouble, "Низкая скорость или обрывы")
        self.assertNotIn(handle, issue.text)
        self.assertFalse(prompts)
        await click(71, issue, "💬 Задать вопрос с этими данными")
        self.assertIn("Мобильная сеть · Happ", last(71).text)
        self.assertFalse(changes)
        parent = prompts[71]
        for other in (dict(kind="group"), dict(forwarded=True)):
            self.assertIsNone(await feed(71, "ignore", reply=parent, **other))
        self.assertIsNone(await feed(72, "ignore", reply=parent))
        self.assertIsNone(await feed(71, "not a reply"))
        self.assertNotIn((71, "tg-help-new"), calls)
        await feed(71, "x"*601, reply=parent)
        self.assertIn("Нужен текст", last(71).text)
        parent = prompts[71]
        for markup in (ReplyKeyboardMarkup, ReplyKeyboardRemove):
            await feed(71, "/keyboard", reply=parent)
            self.assertIsInstance(keyboards[71], markup)
        self.assertNotIn((71, "tg-help-new"), calls)
        question = await feed(71, "Secret <one> & <b>text</b>", reply=parent)
        self.assertEqual(changes, [71, 71])
        self.assertIn("Secret &lt;one&gt; &amp;", question.text)
        self.assertIn("Низкая скорость или обрывы · Android · Мобильная сеть · Happ", question.text)
        self.assertNotIn("Мобильная сеть", last(43).text)
        self.assertNotIn("Secret", last(43).text)
        self.assertFalse(any(m.chat_id in (44,42) for m in sent))
        await feed(71, "repeated", reply=parent)
        self.assertEqual(calls.count((71, "tg-help-new")), 1)
        notice = last(43)
        callback = buttons(notice)["Открыть обращение"]
        self.assertIsNone(await feed(72, callback=callback))
        for kw in (dict(kind="group"), dict(keyboard=False), dict(source=7000), dict(forwarded=True)):
            self.assertIsNone(await feed(43, callback=callback, **kw))
        preview = await feed(43, callback=callback)
        self.assertNotIn("Secret", preview.text)
        taken = await click(43, preview, "Взять в работу")
        self.assertIn("Secret", taken.text)
        self.assertTrue(taken.protect_content)
        ticket = callback.split(":")[-1]
        previous = portal.tg(43, "help-read", ticket)
        await click(43, taken, "✍️ Ответить")
        self.assertNotIn(43, keyboards)
        old = prompts[43]
        transferred = await click(43, taken, "Передать суперадмину")
        self.assertNotIn(43, keyboards)
        self.assertIn("передано", transferred.text)
        self.assertNotIn("Secret", transferred.text)
        deliveries = len(sent)
        with self.assertRaises((ValueError, PermissionError)):
            await client_portal._reply_to(bot, 43, "Secret", proof=("help-read", ticket, previous["stamp"]))
        self.assertEqual(deliveries, len(sent))
        await feed(43, "too late", reply=old)
        self.assertNotIn((43, "tg-help-reply"), calls)
        self.assertNotIn("Secret", (await feed(43, callback=callback)).text)
        self.assertNotIn("Secret", last(44).text)
        preview = await click(44, last(44), "Открыть обращение")
        taken = await click(44, preview, "Взять в работу")
        self.assertIn("Secret", taken.text)
        self.assertNotIn("Передать суперадмину", buttons(taken))
        await click(44, taken, "Передать владельцу")
        preview = await click(42, last(42), "Открыть обращение")
        taken = await click(42, preview, "Взять в работу")
        self.assertIn("Secret", taken.text)
        await click(42, taken, "✍️ Ответить")
        block.add(71)  # Telegram may time out after the notification left the bot.
        answered = await feed(42, "Response <one>", reply=prompts[42])
        self.assertNotIn("✍️ Ответить", buttons(answered))
        self.assertIn("Администратор ответил", last(71).text)
        self.assertNotIn("Response", last(71).text)
        await feed(42, "repeated", reply=prompts[42])
        await click(42, taken, "✍️ Ответить")
        self.assertEqual(calls.count((42, "tg-help-reply")), 1)
        self.assertEqual(sum("Администратор ответил" in m.text for m in sent), 1)
        opened = await click(71, last(71), "Открыть обращение")
        self.assertIn("Response &lt;one&gt;", opened.text)
        self.assertNotIn("Response", (await click(72, last(71), "🔄 Обновить")).text)
        await click(71, opened, "✍️ Продолжить")
        await feed(71, "Next", reply=prompts[71])
        await click(42, await click(42, last(42), "Открыть обращение"), "✍️ Ответить")
        lost.add("tg-help-reply")  # The worker committed but the IPC result was lost.
        await feed(42, "Stored once", reply=prompts[42])
        await feed(42, "Stored twice", reply=prompts[42])
        self.assertEqual(calls.count((42, "tg-help-reply")), 2)
        data = portal.tg(71, "help-view", ticket)
        self.assertEqual([x["body"] for x in data["messages"]], ["Response <one>", "Next", "Stored once"])
        value = await feed(42, callback=callback)
        older = await click(42, value, "← Раньше")
        self.assertIn("Secret", older.text)
        self.assertEqual(buttons(older)["Позже →"], callback)
        await click(42, value, "Закрыть обращение")
        closed = await click(71, last(71), "Открыть обращение")
        self.assertNotIn("✍️ Продолжить", buttons(closed))
        self.assertIn("Закрыто", closed.text)
        self.assertIn("✍️ Задать вопрос", buttons(await click(71, closed, "⬅️ Назад")))

        # Revalidate under the worker's ACL immediately before a private Telegram send.
        rendered = portal.tg(71, "help-view", ticket)
        portal.act("unlink", portal.a)
        deliveries = len(sent)
        with self.assertRaises((ValueError, PermissionError)):
            await client_portal._reply_to(bot, 71, "Secret", proof=("help-view", ticket, rendered["stamp"]))
        self.assertEqual(deliveries, len(sent))

        # An admin can be a client too. Never consume a late prompt or route their question to them.
        portal.bind(portal.b, 43)
        card = await feed(43, "/my")
        menu = await click(43, card, "💬 Поддержка")
        await click(43, menu, "✍️ Задать вопрос")
        cancelled = prompts[43]
        await feed(43, "/my", reply=cancelled)
        await feed(43, "cancelled", reply=cancelled)
        await click(43, menu, "✍️ Задать вопрос")
        mine = await feed(43, "👤 Мой доступ", reply=prompts[43])
        self.assertIn("boris", mine.text)
        await click(43, menu, "✍️ Задать вопрос")
        future = SimpleNamespace(monotonic=lambda: time.monotonic()+301)
        with patch.object(client_support, "time", future):
            expired = await feed(43, "expired", reply=prompts[43])
        self.assertIn("недоступно", expired.text)
        self.assertNotIn((43, "tg-help-new"), calls)
        await click(43, menu, "✍️ Задать вопрос")
        start = len(sent)
        own = await feed(43, "My own question", reply=prompts[43])
        self.assertIn("My own question", own.text)
        self.assertEqual(sorted(m.chat_id for m in sent[start:] if "Новое обращение" in m.text), [42,44])
        self.assertNotIn("My own question", (await click(43, last(42), "Открыть обращение")).text)
        self.assertIn("📨 Заявки", buttons(await feed(43, "/start")))
        taken = await click(44, await click(44, last(44), "Открыть обращение"), "Взять в работу")
        await click(44, taken, "✍️ Ответить")
        for markup in (ReplyKeyboardMarkup, ReplyKeyboardRemove):
            await feed(44, "/keyboard")
            self.assertIsInstance(keyboards[44], markup)
        await feed(44, "First staff answer", reply=prompts[44])
        self.assertEqual(changes, [71, 71, 44, 44])
        opened = await click(43, last(43), "Открыть обращение")
        await click(43, opened, "✍️ Продолжить")
        await feed(43, "Follow up", reply=prompts[43])
        more = await click(44, last(44), "Открыть обращение")
        await click(44, more, "Передать владельцу")
        assigned = await click(42, await click(42, last(42), "Открыть обращение"), "Взять в работу")
        self.assertIn("First staff answer", assigned.text)
        self.assertIn("<b>Администратор</b>", assigned.text)
        self.assertNotIn("<b>Вы</b>", assigned.text)
        self.assertIn("✍️ Ответить", buttons(assigned))


if __name__ == "__main__":
    unittest.main()
