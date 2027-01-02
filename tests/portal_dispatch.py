"""Use the production dispatcher, pinned aiogram and root worker, no Telegram calls."""
from html import unescape
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from aiogram.types import ReplyKeyboardMarkup, ReplyKeyboardRemove, User

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bot"), str(ROOT / "overlay/bin"), str(ROOT / "tests")]
from test_client_portal import BOT, dispatch, setup_server, vless_fixture
import az_bot_files
import az_bot_delivery
import test_hub_share
import az_bot_reader
import az_bot_limits
import az_bot_profiles
import az_bot_requests
import az_clients as hub
import az_mt_delivery
import az_console
import bot_admins
import bot_jobs
import client_portal
import client_downloads
import client_guide
import az_guide
import client_hwid
import test_client_hwid
import client_requests
import quick_keyboard
import registry_reader

os.environ.update(AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42,43,44", AZ_HUB_BOT_ISOLATED="1")
import awg_bot as app


def buttons(method):
    return {b.text: b.callback_data for row in method.reply_markup.inline_keyboard for b in row}


class PersonalMenu(unittest.IsolatedAsyncioTestCase):
    def test_notice_uses_the_matching_request_and_escapes_text(self):
        data = dict(name="A&B <client>", history=[
            dict(id="other", title="other", kind="term"),
            dict(id="ok", title="Квота · +5 ГБ", kind="budget")])
        text, rows = client_requests.admin_notice("ok", data, "not the card name")
        self.assertIn("A&amp;B &lt;client&gt;", text)
        self.assertIn("Квота · +5 ГБ", text)
        self.assertNotIn("other", text)
        self.assertEqual(rows[1][0][1], "rq:card:ok")
        data["history"] = [dict(id="new", title="Первый доступ", kind="new")]
        text, rows = client_requests.admin_notice("new", data, "X <b>\n Y")
        self.assertIn("X &lt;b&gt; Y", text)
        self.assertEqual(len(rows), 1)
        self.assertEqual(client_requests.admin_notice("lost", data, "name")[1],
                         [[("Открыть заявку", "rq:view:lost")]])

    def test_device_pages_and_individual_deadline(self):
        data = dict(handle="e" * 20, name="Personal", device_limit=11, devices=["<phone>"] * 8,
                    speed=dict(up=4, down=10), budget=dict(limit=1500, used=100, exhausted=False),
                    traffic=dict(up=20, down=300, today_up=1, today_down=35),
                    profiles=[dict(service="vless", label="VLESS", modes=["az", "vpn"],
                                   expires=2000000000, limit_bytes=8000, exhausted=False)],
                    disabled=["vpn"], page=False, until=0, paused=False)
        summary, _ = client_portal._card(data, "card", 0)
        for expected in ("частично", "8 из 11", "Осталось", "Сроки указаны у протоколов"):
            self.assertIn(expected, summary)
        usage, _ = client_portal._card(data, "usage", 0)
        self.assertIn("Сегодня", usage)
        self.assertIn("осталось", usage)
        protocols, _ = client_portal._card(data, "profiles", 0)
        self.assertIn("✅ VLESS · AntiZapret", protocols)
        self.assertIn("Полный VPN · режим выключен", protocols)
        devices = dict(name=data["name"], items={str(i):dict(label=s) for i,s in enumerate(data["devices"])})
        _, rows = client_hwid.listing(devices, data["handle"], 0)
        self.assertEqual([r[0][0] for r in rows[:-2]], ["📱 <phone>"] * 7)
        self.assertEqual(rows[-2][0][1], "mine:devices:" + data["handle"] + ":1")
        _, rows = client_hwid.listing(devices, data["handle"], 1)
        self.assertEqual([r[0][0] for r in rows[:-2]], ["📱 <phone>"])
        self.assertEqual(rows[-2][0][1], "mine:devices:" + data["handle"] + ":0")
        with self.assertRaises(ValueError):
            client_hwid.listing(devices, data["handle"], 2)

    def test_personal_actions_follow_state(self):
        data = dict(handle="e"*20, guide=[{}], page=True, devices=[], device_limit=1)
        def buttons_for(hold=""):
            return dict(r for row in client_portal._home_buttons(data, hold) for r in row)
        self.assertIn("🚀 Подключиться", buttons_for())
        for hold, kind in (("общий срок истёк", "term"), ("квота исчерпана", "budget"), ("ручная пауза", "access")):
            data["paused"] = kind == "access"
            data["requests"] = []
            actions = buttons_for(hold)
            self.assertNotIn("🚀 Подключиться", actions)
            self.assertTrue(next(iter(actions.values())).endswith(":" + kind))
            data["requests"] = [kind]
            self.assertIn("⏳ Посмотреть заявку", buttons_for(hold))
        data.update(devices=["phone"], paused=False, requests=[])
        self.assertIn("📱 Управление устройствами", buttons_for())
        data.update(devices=[], guide=[], page=False, mtproxy="b"*20)
        self.assertEqual(next(iter(buttons_for())), "✈️ Прокси для Telegram")
        self.assertNotIn("🚀 Подключиться", buttons_for())
        data.update(page=True, page_proxy=True, mtproxy="")
        self.assertIn("mine:proxy:" + data["handle"], buttons_for().values())
        self.assertNotIn("🔗 Страница подключения", buttons_for())

    def test_assistant_choices_are_scoped_revocable_and_do_not_mix_modes(self):
        key = "e"*20
        prefix = "mine:g:" + key
        data = dict(name="A&B", guide=[
            az_guide.offer("awg", "az", "amnezia", version="3.1", slot=0),
            az_guide.offer("vless", "az", "happ", slot=1),
            az_guide.offer("vless", "vpn", "v2rayng", file="1"*20)],
            profiles=[], stamp="first", handle=key, budget={})

        def screen(action, uid=81):
            text, rows = client_guide.screen(data, uid, client_guide.ACTION.fullmatch(action))
            keys = {label: cb for row in rows for label, cb in row}
            self.assertTrue(all(len(cb.encode()) <= 64 for cb in keys.values()))
            return text, keys

        modes = screen(prefix + ":0")[1]
        self.assertIn("Весь интернет", modes)
        direct, actions = screen(modes["Весь интернет"])
        self.assertIn("v2rayNG", direct)
        self.assertNotIn("Wi-Fi", direct)
        self.assertEqual(actions["⬅️ Назад"], prefix + ":0")
        problem = screen(actions["🛠 Не работает"])[1]
        self.assertNotIn("Wi-Fi", screen(problem["Не открывается приложение"])[0])
        self.assertNotIn("Весь интернет", screen(prefix + ":1")[1])
        self.assertEqual(screen(prefix + ":0:vpn:w")[1]["📥 Скачать файл настройки"], f"mine:file:{key}:"+"1"*20)
        self.assertRaises(ValueError, screen, prefix + ":1:vpn:w")
        wifi, buttons = screen(prefix + ":0:az:w")
        self.assertIn("AmneziaVPN", wifi)
        mobile = prefix + ":0:az:m"
        self.assertIn("Happ", screen(mobile)[0])
        alternative, keys = screen(buttons["Другой способ"])
        self.assertIn("Happ", alternative)
        self.assertNotIn("VPN ·", alternative)
        save = keys["Получилось · запомнить"]
        self.assertIn("Забыть выбор", screen(save)[1])
        self.assertIn("Ранее получилось", screen(prefix + ":0:az:w")[0])
        problem = screen(keys["🛠 Не работает"])[1]
        issue, choices = screen(problem["Не открывается приложение"])
        self.assertIn("Wi-Fi · Happ · VLESS · AntiZapret", issue)
        self.assertNotIn("https:", issue)
        self.assertNotIn(key, issue)
        self.assertIn("💬 Задать вопрос с этими данными", choices)
        self.assertIn("AmneziaVPN", screen(choices["Другой способ"])[0])
        self.assertNotIn("Ранее получилось", screen(mobile)[0])
        self.assertNotIn("Ранее получилось", screen(prefix + ":0:az:w", 82)[0])
        self.assertNotIn("Ранее получилось", screen(prefix + ":1:az:w")[0])
        self.assertIn("AmneziaVPN", screen(screen(save)[1]["Забыть выбор"])[0])
        screen(save)
        data["stamp"] = "changed"
        self.assertRaises(ValueError, screen, save)
        self.assertIn("Ранее получилось", screen(prefix + ":0:az:w")[0])
        data["guide"].pop(1)
        self.assertNotIn("Ранее получилось", screen(prefix + ":0:az:w")[0])
        data["guide"].append(az_guide.offer("vless", "az", "happ", slot=1))
        data["budget"] = dict(exhausted=True)
        txt, denied = screen(mobile)
        self.assertIn("квота исчерпана", txt)
        self.assertIn("💬 Поддержка", denied)
        self.assertNotIn("🔗 Страница подключения", denied)
        data["budget"]["slowed"] = True
        self.assertIn("Happ", screen(mobile)[0])
        data["guide"] = []
        data["mtproxy"] = "c"*20
        self.assertIn("✈️ Прокси для Telegram", screen(prefix)[1])
        data["until"] = 1
        self.assertNotIn("✈️ Прокси для Telegram", screen(prefix)[1])

    async def test_real_private_routes_and_delivery_guards(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        env, cards = setup_server(root)
        original = env.read_bytes()
        bot, dp = app.bot, app.dp
        self.addAsyncCleanup(bot.session.close)
        bot._me = User(id=BOT, first_name="Offline", is_bot=True, username="fixture_bot")
        dp.fsm.storage.path = root / "dialogs.db"
        app.install_handlers()
        sequence = 0
        sent = []
        commands = []
        keyboards = {}
        calls = []
        revoked = False
        lose_ack = False

        def exchange(path, req, timeout):
            nonlocal revoked, lose_ack
            uid, op = req["actor"], req["op"]
            calls.append((uid, op))
            if path == registry_reader.SOCKET:
                self.assertIn(uid, app.ADMINS)
                return az_bot_reader.read_view(root, json.dumps(req).encode())
            if path == registry_reader.DELIVERY_SOCKET:
                self.assertIn(uid, app.ADMINS)
                return az_bot_delivery.respond(root, json.dumps(req).encode())
            if op == "my-hwid":
                self.assertEqual(path, registry_reader.PROFILES_SOCKET)
                try:
                    return az_bot_profiles.change(root, json.dumps(req).encode())
                except PermissionError:
                    raise ValueError("unavailable") from None
            if op == "rq-apply":
                self.assertIn(uid, app.ADMINS)
                handler = {registry_reader.LIMITS_SOCKET: az_bot_limits,
                           registry_reader.PROFILES_SOCKET: az_bot_profiles}[path]
                reply = handler.change(root, json.dumps(req).encode())
                if lose_ack and req["confirm"]:
                    lose_ack = False
                    raise TimeoutError
                return reply
            self.assertTrue(path.endswith("/admin.sock"))
            if uid not in app.ADMINS:
                self.assertIn(op, ("tg-claim", "tg-mine", "tg-card", "tg-page", "tg-files", "tg-file",
                                   "tg-devices", "tg-hwid-cancel", "tg-mt",
                                   "tg-rq-menu", "tg-rq-submit", "tg-rq-cancel", "tg-rq-result"))
            if revoked and op == "tg-card":
                revoked = False
                rev = dispatch(root, 43, "tg-status", [BOT, cards["anna"], ""])["revision"]
                dispatch(root, 43, "tg-unlink", [BOT, cards["anna"], rev])
            try:
                return dispatch(root, **req)
            except PermissionError:
                raise ValueError("unavailable") from None

        from dispatch_policy import DispatchPolicy
        gate = DispatchPolicy(bot, root)

        async def mock_api(bot, method, **kwargs):
            await gate.send(bot, method)
            if method.__api_method__ == "setMyCommands":
                commands.append([cmd.command for cmd in method.commands])
                return True
            if method.__api_method__ == "getChat":
                return SimpleNamespace(username="same_name")
            if method.__api_method__ == "answerCallbackQuery":
                return True
            self.assertIn(method.__api_method__, ("editMessageText", "editMessageReplyMarkup",
                                                  "sendMessage", "sendDocument", "sendPhoto"))
            if isinstance(method.reply_markup, (ReplyKeyboardMarkup, ReplyKeyboardRemove)):
                self.assertEqual(method.__api_method__, "sendMessage")
                self.assertTrue(method.protect_content and method.disable_notification)
                keyboards[method.chat_id] = method.reply_markup
                return True
            if method.reply_markup:
                for value in buttons(method).values():
                    self.assertLessEqual(len(value.encode()), 64)
                    if method.chat_id not in app.ADMINS:
                        self.assertTrue(value.startswith("mine:"))
            sent.append(method)
            return True

        async def feed(uid, text="/start", *, callback=None, chat=None, kind="private", forwarded=False,
                       keyboard=True, bot_id=BOT):
            nonlocal sequence
            sequence += 1
            sender = dict(id=uid, first_name="Fixture", username="same_name", is_bot=False)
            message = {"message_id": sequence, "date": 1700000000, "from": sender,
                       "chat": {"id": chat or uid, "type": kind}, "text": text}
            if forwarded:
                message["forward_origin"] = dict(type="hidden_user", date=1700000000, sender_user_name="Anna")
            update = {"update_id": sequence}
            if callback:
                message["from"] = dict(id=bot_id, is_bot=True, first_name="Fixture")
                if keyboard:
                    message["reply_markup"] = dict(inline_keyboard=[[dict(text="button", callback_data=callback)]])
                update["callback_query"] = {"id": str(sequence), "from": sender, "message": message,
                                            "chat_instance": "fixture", "data": callback}
            else:
                update["message"] = message
            start = len(sent)
            await gate.feed(dp, bot, update)
            return next((m for m in reversed(sent[start:]) if m.chat_id == uid), None)

        self.enterContext(patch.object(registry_reader, "exchange", side_effect=exchange))
        self.enterContext(patch.object(bot.session, "make_request", side_effect=mock_api))
        self.enterContext(patch.object(bot_jobs, "watch_card"))
        self.assertIsNone(await feed(71))
        self.assertNotIn(71, keyboards)
        for uid in (42, 43, 44):
            home = await feed(uid)
            self.assertNotIn(uid, keyboards)
            edited = await feed(uid, callback=buttons(home)[quick_keyboard.SHOW])
            self.assertEqual(buttons(edited)[quick_keyboard.HIDE], quick_keyboard.ADMIN_HIDE)
            self.assertEqual([[k.text for k in row] for row in keyboards[uid].keyboard],
                             [["👥 Клиенты"], ["🏠 Главное меню"]])
            self.assertIn("👥 Клиенты", buttons(home))
            self.assertNotIn("📨 Заявки", buttons(home))
            self.assertEqual([b.text for b in home.reply_markup.inline_keyboard[0]], ["👥 Клиенты"])
            service = await feed(uid, callback=buttons(home)["🖥 Обслуживание"])
            self.assertEqual("🔄 Обновления" in buttons(service), uid != 43)
            self.assertEqual("♻️ Восстановить из копии" in buttons(service), uid != 43)
            components = await feed(uid, callback=buttons(home)["🧩 Компоненты"])
            self.assertEqual("👤 Клиентское меню" in buttons(components), uid == 42)
        self.assertIsNone(await feed(43, callback="admins:portal"))
        self.assertIsNone(await feed(44, callback="admins:portal"))
        superadmin = await feed(44, callback="admins:list")
        self.assertNotIn("👤 Клиентское меню", buttons(superadmin))
        owner = await feed(42, callback="admins:list")
        self.assertNotIn("👤 Клиентское меню", buttons(owner))
        components = await feed(42, callback="component:list")
        settings = await feed(42, callback=buttons(components)["👤 Клиентское меню"])
        self.assertEqual(buttons(settings)["⬅️ Назад"], "component:list")
        card = await feed(43, callback="hub:card:" + cards["anna"])
        issue = await feed(43, callback=buttons(card)["🔗 Выдать доступ"])
        self.assertNotIn("💬 Личный кабинет Telegram", buttons(issue))
        self.assertEqual([cmd.command for cmd in await client_portal.startup_commands(bot, 42)], ["start", "keyboard"])
        enabled = await feed(42, callback=buttons(settings)["Включить"])
        self.assertIn("Выключить", buttons(enabled))
        self.assertEqual(commands[-1], ["start", "my", "keyboard"])
        for uid in (42, 43, 44):
            home = await feed(uid)
            self.assertEqual(buttons(home)["📨 Заявки"], "rq:list:0")
            self.assertEqual([[b.text for b in row] for row in home.reply_markup.inline_keyboard[:2]],
                             [["👥 Клиенты"], ["📨 Заявки"]])
            queue = await feed(uid, callback=buttons(home)["📨 Заявки"])
            self.assertEqual(buttons(queue)["⬅️ Назад"], "menu:main")
            self.assertIn("📨 Заявки", buttons(await feed(uid, callback=buttons(queue)["⬅️ Назад"])))
        self.assertIn("👤 Клиентское меню", buttons(await feed(42, callback=buttons(enabled)["⬅️ Назад"])))
        self.assertEqual([cmd.command for cmd in await client_portal.startup_commands(bot, 42)], ["start", "my", "keyboard"])
        off = await feed(42, callback=buttons(enabled)["Выключить"])
        self.assertEqual(commands[-1], ["start", "keyboard"])
        self.assertNotIn("📨 Заявки", buttons(await feed(43)))
        calls_before = calls.count((43, "tg-rq-list"))
        stale = await feed(43, callback="rq:list:0")
        self.assertIn("выключено", stale.text)
        self.assertEqual(calls.count((43, "tg-rq-list")), calls_before)
        await feed(42, callback=buttons(off)["Включить"])
        card = await feed(43, callback="hub:card:" + cards["anna"])
        issue = await feed(43, callback=buttons(card)["🔗 Выдать доступ"])
        manage = await feed(43, callback=buttons(issue)["💬 Личный кабинет Telegram"])
        invite = await feed(43, callback=buttons(manage)["Создать приглашение"])
        start = "/start " + re.search(r"start=(tg_[\w-]{32})", invite.text)[1]
        previous = len(calls)
        self.assertIsNone(await feed(71, start, kind="group"))
        self.assertIsNone(await feed(71, start, chat=72))
        self.assertIsNone(await feed(71, start, forwarded=True))
        self.assertIsNone(await feed(71, callback="hub:card:" + cards["boris"]))
        self.assertIsNone(await feed(71, callback="admins:list"))
        self.assertIsNone(await feed(71, callback="mine:list:0", keyboard=False))
        self.assertIsNone(await feed(71, callback="mine:list:0", bot_id=1234))
        self.assertEqual(previous, len(calls))
        claimed = await feed(71, start)
        self.assertNotIn("anna", claimed.text)
        self.assertIn("71", claimed.text)
        notice = next(m for m in reversed(sent) if m.chat_id == 43)
        self.assertNotIn("anna", (await feed(72, start)).text)
        self.assertIn("🔄 Проверить статус", buttons(claimed))
        waiting = await feed(71, callback=buttons(claimed)["🔄 Проверить статус"])
        self.assertNotIn("anna", waiting.text)
        self.assertIn("ещё не подтвердил", waiting.text)
        check = await feed(43, callback=buttons(notice)["Проверить привязку"])
        self.assertIn("<code>71</code>", check.text)
        linked = await feed(43, callback=buttons(check)["Привязать без выдачи"])
        menu = await feed(71)
        self.assertNotIn(71, keyboards)
        await feed(71, callback=buttons(menu)[quick_keyboard.SHOW])
        self.assertEqual([[k.text for k in row] for row in keyboards[71].keyboard],
                         [["👤 Мой доступ", "💬 Поддержка"]])
        self.assertTrue(menu.protect_content)
        self.assertIn(quick_keyboard.SHOW, buttons(menu))
        self.assertNotIn("anna", buttons(menu))
        open_card = buttons(menu)["🔄 Обновить"]
        mine = menu
        self.assertIn("anna", mine.text)
        self.assertNotIn("boris", mine.text)
        self.assertNotIn("🔗 Страница подключения", buttons(mine))
        for button in ("📊 Расход", "📱 Устройства", "⚙️ Подробнее"):
            sub = await feed(71, callback=buttons(mine)[button])
            self.assertEqual(buttons(sub)["⬅️ Назад"], open_card)
        profiles = await feed(71, callback=buttons(sub)["🔌 Протоколы"])
        self.assertEqual(buttons(profiles)["⬅️ Назад"], buttons(mine)["⚙️ Подробнее"])
        self.assertNotIn("anna", (await feed(72, callback=open_card)).text)
        self.assertNotIn("anna", (await feed(43, "/my")).text)
        self.assertIn("👥 Клиенты", buttons(await feed(43)))
        with self.assertRaises(bot_admins.Revoked):
            await bot.send_message(71, "privileged output")
        with self.assertRaises(bot_admins.Revoked):
            await client_portal._reply_to(bot, 71, "missing proof")
        self.assertIsNone(bot_admins.request_actor())
        # Revoke after the menu was rendered, before Telegram receives it.
        handle = open_card.split(":")[-1]
        view = dispatch(root, 71, "tg-card", [BOT, handle, ""])
        revoked = True
        with self.assertRaises((ValueError, PermissionError)):
            await client_portal._reply_to(bot, 71, "should never leave", proof=("card", handle, view["stamp"]))
        self.assertFalse(any("should never leave" in getattr(method, "text", "") for method in sent))
        self.assertNotIn("anna", (await feed(71, callback=open_card)).text)
        self.assertIn("Отвязать аккаунт Telegram", buttons(linked))
        self.assertEqual(app.ADMINS, {42, 43, 44})
        self.assertEqual(env.read_bytes(), original)

        # A regular administrator processes a bound user's request. The client cannot
        # use the inbox, and a repeated callback cannot call the writer again.
        async def click(uid, message, label):
            return await feed(uid, callback=buttons(message)[label])

        key = cards["boris"]
        rule = hub.request(root, "access", key, "30")
        hub.request(root, "access", key, "30", rule["confirm"])
        invite = await click(43, await feed(43, callback="hub:tg:" + key), "Создать приглашение")
        await feed(77, "/start " + re.search(r"start=(tg_[\w-]{32})", invite.text)[1])
        await click(43, await feed(43, callback="hub:tg:" + key), "Привязать без выдачи")
        card = await feed(77)
        inbox = await click(77, card, "📝 Мои заявки")
        choices = await click(77, inbox, "Продлить срок")
        preview = await click(77, choices, "Продлить на 30 дней")
        self.assertEqual(buttons(preview)["⬅️ Назад"], buttons(inbox)["Продлить срок"])
        pending = await click(77, preview, "Отправить заявку")
        self.assertIn("Ожидает решения", pending.text)
        self.assertIn("⏳ Посмотреть заявку", buttons(await feed(77, "/my")))
        for admin in (42, 43, 44):
            notice = next(m for m in reversed(sent) if m.chat_id == admin)
            self.assertIn("boris", notice.text)
            self.assertIn("Продлить на 30 дней", notice.text)
            self.assertIn("👤 Карточка клиента", buttons(notice))
            self.assertNotIn(key, str(buttons(notice)))
        self.assertIsNone(await click(77, notice, "👤 Карточка клиента"))
        opened = await click(43, notice, "👤 Карточка клиента")
        self.assertIn("boris", opened.text)
        self.assertEqual(buttons(opened)["📨 К заявке"], buttons(notice)["Открыть заявку"])
        self.assertIn("Проверить изменение", buttons(await click(43, opened, "📨 К заявке")))
        self.assertIsNone(await feed(77, callback="rq:list:0"))
        clients = await feed(43, callback="clients:menu")
        self.assertNotIn("📨 Заявки", buttons(clients))
        queue = await click(43, await feed(43), "📨 Заявки")
        item = await click(43, queue, next(k for k in buttons(queue) if "77" in k))
        plan = await click(43, item, "Проверить изменение")
        done = await click(43, plan, "✅ Подтвердить")
        self.assertIn("Выполнена", done.text)
        self.assertIn("Выполнена", next(m for m in reversed(sent) if m.chat_id == 77).text)
        writes = calls.count((43, "rq-apply"))
        self.assertEqual(writes, 2)
        repeated = await click(43, plan, "✅ Подтвердить")
        self.assertIn("Выполнена", repeated.text)
        self.assertIn("Проверить заявку", buttons(repeated))
        self.assertEqual(writes, calls.count((43, "rq-apply")))
        self.assertIn("Выполнена", (await click(77, pending, "🔄 Обновить")).text)

        # Simulate the response getting lost between the worker commit and the
        # bot. The status link must work even when the item has left the inbox.
        handle = buttons(card)["🔄 Обновить"].split(":")[-1]
        rev = dispatch(root, 77, "tg-rq-menu", [BOT, handle, ""])["revision"]
        rid = dispatch(root, 77, "tg-rq-submit", [BOT, handle, "d7." + rev])["id"]
        item = await feed(43, callback="rq:view:" + rid)
        plan = await click(43, item, "Проверить изменение")
        lose_ack = True
        lost = await click(43, plan, "✅ Подтвердить")
        self.assertIn("Проверить заявку", buttons(lost))
        recovered = await click(43, lost, "Проверить заявку")
        self.assertIn("Выполнена", recovered.text)
        self.assertNotIn("Проверить изменение", buttons(recovered))
        self.assertEqual(calls.count((43, "rq-apply")), writes + 2)

        # First access is a separate owner opt-in. The administrator chooses
        # the service and duration, and the worker binds the new receipt.
        config = root / "etc/az-hub/page.json"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(json.dumps(dict(enabled=True, base="https://example.org/az")))
        settings = await feed(42, callback="admins:portal")
        self.assertIn("Первый доступ без приглашения · выключен", settings.text)
        self.assertEqual((await feed(78)).text, client_portal.EMPTY)
        self.assertIsNone(await click(43, settings, "⬜ Первый доступ"))
        enabled = await click(42, settings, "⬜ Первый доступ")
        self.assertIn("✅ Первый доступ", buttons(enabled))
        self.assertIn("Первый доступ без приглашения · включён", enabled.text)
        with patch.object(az_console, "protocols", return_value={"vless": "VLESS"}):
            intake = await click(78, await feed(78), "📝 Заявка на доступ")
            new = await click(78, intake, "Запросить доступ")
            await click(78, new, "Отправить заявку")
            notice = next(m for m in reversed(sent) if m.chat_id == 44)
            self.assertIn("Первый доступ", notice.text)
            self.assertIn("Fixture", notice.text)
            self.assertNotIn("👤 Карточка клиента", buttons(notice))
            item = await click(44, notice, "Открыть заявку")
            terms = await click(44, item, "VLESS")
            review = await click(44, terms, "7 дней")
            self.assertIn("Временная карточка", review.text)
            self.assertEqual(buttons(review)["⬅️ Назад"], buttons(item)["VLESS"])

            def issue(root, name, *_):
                user, renderer = vless_fixture(root, name)
                self.enterContext(patch.object(az_bot_files, "renderer", return_value=renderer))
                return hub.fingerprint("vless", [user["az"], user["vpn"]])

            with patch.object(az_bot_profiles, "issue", side_effect=issue) as issued:
                offer = await click(44, review, "✅ Подтвердить")
                issued.assert_called_once()
            self.assertEqual([cb for cb in buttons(offer).values() if cb.startswith("give:")],
                             [buttons(offer)["Доступ по карточке"]])
            self.assertIsNone(await click(78, offer, "Доступ по карточке"))
            confirm = await click(44, offer, "Доступ по карточке")
            self.assertIn("Подтвердить выдачу", buttons(confirm), confirm.text)
            self.assertNotIn("https://", confirm.text)
            self.assertIn("<code>78</code>", confirm.text)
            self.assertIsNone(await click(78, confirm, "Подтвердить выдачу"))
            allowed = await click(44, confirm, "Подтвердить выдачу")
            self.assertIn("Закрыть выдачу в /my", buttons(allowed), allowed.text)
            self.assertIn("Выполнена", next(m for m in reversed(sent) if m.chat_id == 78).text)
            mine = await feed(78, "/my")
            self.assertIn("client-", mine.text)
            connect = await click(78, mine, "🚀 Подключиться")
            self.assertNotIn("🔗 Страница подключения", buttons(connect))
            self.assertIn("📥 Скачать файлы настройки", buttons(await click(78, connect, "⚙️ Все способы подключения")))
            page = await click(44, allowed, "🔗 Страница подключения")
            self.assertEqual(buttons(page)["⬅️ Назад"], buttons(allowed)["Закрыть выдачу в /my"].split(":ask-unfollow:")[0])
            # The old dual-mode feed has a usable AZ entry. Only that entry may
            # be offered for the new AZ-only card, even before projection.
            origin = buttons(allowed)["🔗 Страница подключения"]
            card_key = origin.split(":")[2]
            limited = await click(44, page, "Создать страницу")
            self.assertEqual(buttons(limited)["⬅️ Назад"], origin)
            self.assertIn("Подтвердить в течение 2 минут", buttons(limited))
            self.assertIn("AntiZapret", limited.text)
            self.assertNotIn("Полный VPN", limited.text)
            self.assertFalse(hub.request(root, "show", card_key)["shared"])

            # A VPN-only feed has no overlap with this card. Keep the refusal
            # and the return path, then let the worker publish the actual grant.
            import manage
            directory = root / "etc/antizapret-vless"
            stale = json.loads((directory / "state.json").read_bytes())
            user, = stale["users"].values()
            user["hub_access"] = dict(until=0, paused=False, disabled_modes=["az"])
            feed_bytes = manage.build(stale, [stale["fake"]], None, verify=False)[manage.FEED]
            page = await click(44, limited, "⬅️ Назад")
            (directory / "feed.json").write_bytes(feed_bytes)
            self.assertNotIn("Создать страницу", buttons(await feed(44, callback=origin)))
            blocked = await click(44, page, "Создать страницу")
            self.assertEqual(buttons(blocked)["⬅️ Назад"], origin)
            self.assertNotIn("Подтвердить в течение 2 минут", buttons(blocked))
            self.assertFalse(hub.request(root, "show", card_key)["shared"])
            test_hub_share.publish_vless_access(root)
            refreshed = await click(44, blocked, "⬅️ Назад")
            preview = await click(44, refreshed, "Создать страницу")
            self.assertEqual(buttons(preview)["⬅️ Назад"], origin)
            self.assertIn("AntiZapret", preview.text)
            self.assertNotIn("Полный VPN", preview.text)
            with patch.object(app.client_sharing.Sharing, "deliver"):
                await click(44, preview, "Подтвердить в течение 2 минут")
            mine = await click(78, mine, "🔄 Обновить")
            self.assertIn("🔗 Страница подключения", buttons(await click(78, mine, "🚀 Подключиться")))
        for uid in (79, 80):
            intake = await click(uid, await feed(uid), "📝 Заявка на доступ")
            new = await click(uid, intake, "Запросить доступ")
            pending = await click(uid, new, "Отправить заявку")
            notice = next(m for m in reversed(sent) if m.chat_id == 43)
            item = await click(43, notice, "Открыть заявку")
            ask = await click(43, item, "Отклонить")
            if uid == 79:
                cancelled = await click(uid, pending, "Отменить · Первый доступ")
                self.assertIn("Отменена", cancelled.text)
                self.assertNotIn("Запросить доступ", buttons(cancelled))
            answer = await click(43, ask, "Отклонить")
            if uid == 79:
                self.assertIn("Клиент отменил заявку", answer.text)
                self.assertIn("Отменена", (await click(43, answer, "Проверить заявку")).text)
                stale = await click(43, ask, "Отклонить")
                self.assertIn("Клиент отменил заявку", stale.text)
            last = next(m for m in reversed(sent) if m.chat_id == uid)
            self.assertIn("Отменена" if uid == 79 else "Отклонена", last.text)

        # Two applicants opened the menu while there was still one free place.
        with patch.object(az_bot_requests, "PUBLIC_OPEN", 1):
            first = await click(82, await feed(82), "📝 Заявка на доступ")
            second = await click(83, await feed(83), "📝 Заявка на доступ")
            plan = await click(83, second, "Запросить доступ")
            pending = await click(82, await click(82, first, "Запросить доступ"), "Отправить заявку")
            before = len(sent)
            for denied in (await click(83, plan, "Отправить заявку"), await click(83, second, "Запросить доступ")):
                self.assertIn("Очередь на первый доступ заполнена", denied.text)
                self.assertNotIn("Запросить доступ", buttons(denied))
                self.assertIn("🔄 Обновить", buttons(denied))
                self.assertEqual(buttons(denied)["⬅️ Назад"], "mine:list:0")
            self.assertFalse(any(m.chat_id in app.ADMINS for m in sent[before:]))
            with patch.object(az_bot_requests, "PUBLIC_PER_USER_DAY", 1):
                cancelled = await click(82, pending, "Отменить · Первый доступ")
                self.assertIn("лимит заявок", cancelled.text)
                self.assertIn("UTC", cancelled.text)
                self.assertNotIn("Запросить доступ", buttons(cancelled))
            free = await click(83, denied, "🔄 Обновить")
            self.assertIn("Запросить доступ", buttons(free))
        self.assertEqual(app.ADMINS, {42, 43, 44})
        self.assertEqual(env.read_bytes(), original)

        # A legacy, menu-only proxy remains usable until revoked. Revoke it
        # while the QR is being created, before the middleware's final read.
        from vless_delivery import qr_png
        label = "✈️ Прокси для Telegram"
        link = "https://t.me/proxy?server=example.org&port=4443&secret=" + "a" * 32
        clock = SimpleNamespace(monotonic=lambda: time.monotonic() + 4, time=time.time)
        with patch.object(client_portal, "time", clock), \
                patch.object(az_mt_delivery, "shared", return_value="b" * 16) as share, \
                patch.object(az_mt_delivery, "deliver", return_value=dict(link=link)):
            mine = await feed(77, "/my")
            button = buttons(mine)[label]
            self.assertNotIn(link, str(mine))
            self.assertNotIn("🔗 Страница подключения", buttons(mine))
            self.assertIsNone(await feed(77, callback=button, kind="group"))
            self.assertIsNone(await feed(77, callback=button, forwarded=True))
            self.assertEqual((await feed(72, callback=button)).text, client_portal.UNAVAILABLE)
            photo = await click(77, mine, label)
            self.assertEqual(photo.chat_id, 77)
            self.assertTrue(photo.protect_content)
            self.assertIn("boris", photo.caption)
            self.assertIn(link, unescape(photo.caption))
            self.assertEqual(photo.photo.data, qr_png(link))
            self.assertFalse(client_downloads.matches_proxy(photo, dict(name="other", link=link)))
            self.assertFalse(client_downloads.matches_proxy(photo, dict(name="boris", link=link[:-1]+"f")))
            with self.assertRaises(bot_admins.Revoked):
                await bot(photo)
            share.side_effect = ("b" * 16, "")
            self.assertEqual((await click(77, mine, label)).text, client_portal.UNAVAILABLE)
            self.assertEqual(sum(m.__api_method__ == "sendPhoto" for m in sent), 1)

        # A fresh host, with an existing valid connection page and a dual-role user.
        fixture = test_hub_share.Grants()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        root = fixture.root
        gate = DispatchPolicy(bot, root)
        fresh = root / "opt/antizapret-awg/bot.env"
        fresh.parent.mkdir(parents=True, exist_ok=True)
        fresh.write_bytes(original)
        fresh.chmod(0o600)
        token = fixture.issue("card")
        admin = await feed(42, callback="admins:portal")
        await feed(42, callback=buttons(admin)["Включить"])
        manage = await feed(42, callback="hub:tg:" + fixture.id)
        invite = await feed(42, callback=buttons(manage)["Создать приглашение"])
        await feed(43, "/start " + re.search(r"start=(tg_[\w-]{32})", invite.text)[1])
        check = await feed(42, callback="hub:tg:" + fixture.id)
        preview = await click(42, check, "Доступ по карточке")
        self.assertIn("WireGuard", preview.text)
        self.assertNotIn(token, preview.text)
        self.assertNotIn("Привязать и выдать доступ", buttons(await feed(43, callback="hub:tg:" + fixture.id)))
        allowed = await click(42, preview, "Привязать и выдать доступ")
        self.assertIn("Закрыть выдачу в /my", buttons(allowed))
        self.assertNotIn("📥 Файлы в /my", buttons(allowed))
        menu = await feed(43, "/my")
        self.assertIn("alex", menu.text)
        self.assertIn(quick_keyboard.HIDE, buttons(menu))
        home = await feed(43)
        self.assertIn("👥 Клиенты", buttons(home))
        self.assertIn("📨 Заявки", buttons(home))
        service = await click(43, home, "🖥 Обслуживание")
        self.assertNotIn("🔄 Обновления", buttons(service))
        self.assertNotIn("♻️ Восстановить из копии", buttons(service))
        self.assertNotIn("👤 Клиентское меню", buttons(await click(43, home, "🧩 Компоненты")))
        mine = menu
        self.assertIn("📝 Мои заявки", buttons(mine))
        self.assertNotIn("📨 Заявки", buttons(mine))
        self.assertTrue(all(cb.startswith("mine:") for cb in buttons(mine).values()))
        self.assertNotIn("📥 Скачать файлы настройки", buttons(mine))
        guide_button = buttons(mine)["🚀 Подключиться"]
        self.assertEqual((await feed(72, callback=guide_button)).text, client_portal.UNAVAILABLE)
        clock = SimpleNamespace(monotonic=lambda: time.monotonic() + 4, time=time.time)
        self.enterContext(patch.object(client_portal, "time", clock))
        connect = await feed(43, callback=guide_button)
        get_page = buttons(connect)["🔗 Страница подключения"]
        platforms = await click(43, connect, "📱 Телефон или планшет")
        recommendation = await click(43, platforms, "Android")
        self.assertNotIn("Wi-Fi", buttons(recommendation))
        self.assertIn("WireGuard", recommendation.text)
        self.assertNotIn(token, str(recommendation))
        directed = buttons(recommendation)["🔗 Открыть на странице"]
        handoff = await feed(43, callback=directed)
        self.assertIn(token + "#azhub=Android.az.n.", handoff.text)
        self.assertTrue(handoff.protect_content and handoff.link_preview_options.is_disabled)
        self.assertNotIn(token, (await feed(72, callback=directed)).text)
        clock.monotonic = lambda: time.monotonic() + 8
        self.assertEqual(buttons(await click(43, recommendation, "⬅️ Назад")), buttons(platforms))
        stale = buttons(recommendation)["Получилось · запомнить"]
        link = await feed(43, callback=get_page)
        self.assertTrue(link.protect_content and link.link_preview_options.is_disabled)
        self.assertIn("https://example.org/az/" + token, link.text)
        self.assertNotIn(token, (await feed(72, callback=get_page)).text)
        close = await click(42, allowed, "Закрыть выдачу в /my")
        hidden = await click(42, close, "Подтвердить закрытие")
        refused = await feed(43, callback=stale)
        self.assertNotIn("🔗 Страница подключения", buttons(refused))
        self.assertNotIn("📥 Скачать файл настройки", buttons(refused))
        self.assertNotIn(token, (await feed(43, callback=get_page)).text)
        self.assertNotIn(token, (await feed(43, callback=directed)).text)
        clock.monotonic = lambda: time.monotonic() + 12
        mine = await click(43, mine, "🔄 Обновить")
        self.assertNotIn("🔗 Страница подключения", buttons(mine))
        self.assertNotIn("🚀 Подключиться", buttons(mine))
        # A stale invitation approval cannot re-enable delivery.
        self.assertNotIn("Закрыть выдачу в /my", buttons(await click(42, preview, "Привязать и выдать доступ")))
        draft = await click(42, hidden, "Доступ по карточке")
        self.assertIn("WireGuard", draft.text)
        self.assertNotIn(token, draft.text)
        saved = await click(42, draft, "Подтвердить выдачу")
        self.assertIn("Закрыть выдачу в /my", buttons(saved))
        self.assertNotIn("Закрыть выдачу в /my", buttons(await click(42, draft, "Подтвердить выдачу")))
        mine = await click(43, mine, "🔄 Обновить")
        connect = await click(43, mine, "🚀 Подключиться")
        self.assertIn("🔗 Страница подключения", buttons(connect))
        ways = await click(43, connect, "⚙️ Все способы подключения")
        files = await click(43, ways, "📥 Скачать файлы настройки")
        self.assertEqual(buttons(files)["⬅️ Назад"], buttons(connect)["⚙️ Все способы подключения"])
        download = next(cb for cb in buttons(files).values() if cb.startswith("mine:file:"))
        self.assertEqual((await feed(72, callback=download)).text, client_portal.UNAVAILABLE)
        document = await feed(43, callback=download)
        self.assertEqual(document.document.data, fixture.raw.encode())
        self.assertTrue(document.document.filename.endswith("alex.conf"))
        self.assertNotIn(token, document.caption)
        clear = await click(42, saved, "Закрыть выдачу в /my")
        await click(42, clear, "Подтвердить закрытие")
        self.assertEqual((await feed(43, callback=download)).text, client_portal.UNAVAILABLE)
        self.assertNotIn("🚀 Подключиться", buttons(await click(43, mine, "🔄 Обновить")))
        current = await feed(42, callback="hub:tg:" + fixture.id)
        confirm = await feed(42, callback=buttons(current)["Отвязать аккаунт Telegram"])
        await feed(42, callback=buttons(confirm)["Подтвердить отвязку"])
        self.assertNotIn("alex", (await feed(43, "/my")).text)
        self.assertIn("👥 Клиенты", buttons(await feed(43)))
        self.assertEqual(fixture.call("link")["url"], "https://example.org/az/" + token)

        # A non-admin asks to attach VLESS. Files follow the card after explicit
        # confirmation. The restricted legacy page stays separate until sync.
        token = fixture.issue()
        bound = await feed(42, callback="hub:tg:" + fixture.id)
        invite = await click(42, bound, "Создать приглашение")
        await feed(81, "/start " + re.search(r"start=(tg_[\w-]{32})", invite.text)[1])
        await click(42, await feed(42, callback="hub:tg:" + fixture.id), "Привязать без выдачи")
        with patch.object(az_console, "protocols", return_value={"vless": "VLESS"}):
            mine = await feed(81, "/my")
            choices = await click(81, mine, "📝 Мои заявки")
            proposal = await click(81, choices, "Запросить другой способ подключения")
            await click(81, proposal, "Отправить заявку")
            notice = next(m for m in reversed(sent) if m.chat_id == 43)
            item = await click(43, notice, "Открыть заявку")
            review = await click(43, item, "Проверить изменение")
            with patch.object(az_bot_profiles, "issue", side_effect=issue) as issued:
                offer = await click(43, review, "✅ Подтвердить")
                issued.assert_called_once()
            self.assertNotIn("📥 Скачать конфиги", buttons(offer))
            self.assertIsNone(await click(81, offer, "Доступ по карточке"))
            draft = await click(43, offer, "Доступ по карточке")
            self.assertIn("VLESS · AntiZapret", draft.text)
            self.assertIn("WireGuard", draft.text)
            self.assertIn("синхронизац", draft.text)
            self.assertNotIn("🚀 Подключиться", buttons(await click(81, mine, "🔄 Обновить")))
            result = await click(43, draft, "Подтвердить выдачу")
            self.assertIn("синхронизируйте", result.text)
            mine = await click(81, mine, "🔄 Обновить")
            self.assertNotIn("🔗 Страница подключения", buttons(mine))
            # New visit after the administrator has confirmed the grant.
            clock.monotonic = lambda: time.monotonic() + 16
            connect = await click(81, mine, "🚀 Подключиться")
            self.assertNotIn("🔗 Страница подключения", buttons(connect))
            ways = await click(81, connect, "⚙️ Все способы подключения")
            self.assertNotIn("🔗 Выбрать приложение и протокол", buttons(ways))
            files = await click(81, ways, "📥 Скачать файлы настройки")
            download = next(cb for title, cb in buttons(files).items() if "VLESS · AntiZapret" in title)
            doc = await feed(81, callback=download)
            self.assertEqual(doc.chat_id, 81)
            self.assertTrue(doc.document.filename.endswith("alex.json"))
            self.assertIsInstance(json.loads(doc.document.data), dict)
            self.assertNotIn("VPN", doc.caption)
            self.assertEqual(fixture.call("link")["url"], "https://example.org/az/" + token)

            # Revoke while the file is in memory. The actual outbound middleware
            # must fail closed even if the request and its first proof were valid.
            clock.monotonic = lambda: time.monotonic() + 12
            original_read = client_portal._read
            async def revoke_after_read(bot, uid, op, *args):
                result = await original_read(bot, uid, op, *args)
                if op == "file":
                    rev = dispatch(root, 42, "tg-status", [BOT, fixture.id, ""])["revision"]
                    dispatch(root, 42, "tg-unfollow", [BOT, fixture.id, rev])
                return result
            count = sum(m.__api_method__ == "sendDocument" for m in sent)
            with patch.object(client_portal, "_read", side_effect=revoke_after_read):
                self.assertEqual((await feed(81, callback=download)).text, client_portal.UNAVAILABLE)
            self.assertEqual(sum(m.__api_method__ == "sendDocument" for m in sent), count)
            self.assertEqual(app.ADMINS, {42, 43, 44})

        # A device is selectable only inside its current binding. The administrative callback
        # namespace stays inaccessible even to a user who has the personal reset button.
        clock.monotonic = lambda: time.monotonic() + 20
        phone = test_client_hwid.add_device(root, fixture.id, "Phone <1>")
        devices = await click(81, mine, "📱 Устройства")
        detail = await click(81, devices, "📱 Phone <1>")
        self.assertIn("Phone &lt;1&gt;", detail.text)
        self.assertNotIn("Сбросить привязку устройства", buttons(detail))
        self.assertNotIn(phone, str(buttons(detail)))
        self.assertEqual((await click(72, devices, "📱 Phone <1>")).text, client_portal.UNAVAILABLE)
        admin = await feed(43, callback="hub:tg:" + fixture.id)
        consent = await click(43, admin, "⬜ Сброс HWID · запрещён")
        self.assertIsNone(await click(81, consent, "Разрешить сброс HWID"))
        await click(43, consent, "Разрешить сброс HWID")
        detail = await click(81, devices, "📱 Phone <1>")
        check = await click(81, detail, "Сбросить привязку устройства")
        self.assertIn("24 часа", check.text)
        with patch.object(hub, "device_command", side_effect=test_client_hwid.command) as writes:
            cancelled = await click(81, check, "Отмена")
            check = await click(81, cancelled, "Сбросить привязку устройства")
            self.assertEqual((await click(72, check, "Подтвердить сброс")).text, client_portal.UNAVAILABLE)
            writes.assert_not_called()
            applied = await click(81, check, "Подтвердить сброс")
            self.assertIn("Привязка HWID сброшена", applied.text)
            self.assertIn("Следующий сброс", applied.text)
            self.assertNotIn("Сбросить привязку устройства", buttons(applied))
            await click(81, check, "Подтвердить сброс")
            writes.assert_called_once()
            clock.monotonic = lambda: time.monotonic() + 24
            loss = await click(81, applied, "Сообщить о потере устройства")
            self.assertIn("все ключи", loss.text)
            await click(81, loss, "Отправить заявку")
            notice = next(m for m in reversed(sent) if m.chat_id == 43)
            self.assertIn("Phone &lt;1&gt;", notice.text)
            item = await click(43, notice, "Открыть заявку")
            preview = await click(43, item, "Проверить отзыв")
            self.assertIn("Phone &lt;1&gt;", preview.text)
            self.assertIn("Будут отозваны · VLESS", preview.text)
            writes.assert_called_once()
            done = await click(43, preview, "Отозвать ключи устройства")
            self.assertEqual(buttons(done)["➕ Добавить устройство"], "hub:dadd:" + fixture.id)
            self.assertEqual(writes.call_count, 2)
            self.assertEqual(fixture.call("link")["url"], "https://example.org/az/" + token)


if __name__ == "__main__":
    unittest.main()
