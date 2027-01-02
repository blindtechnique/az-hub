"""Exercise real keyboards with synthetic client records and no Telegram access."""
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import aiogram_stub

ROOT = Path(os.environ.get("AWG_REPO_ROOT", Path(__file__).resolve().parents[1]))
BOT = Path(sys.argv.pop(1)).parent if len(sys.argv) > 1 and sys.argv[1].endswith(".py") else ROOT / "bot"
sys.path[:0] = [str(BOT), str(ROOT / "overlay/bin")]
aiogram_stub.install()
os.environ.update(AWG_BOT_TOKEN="123456:AAstub", AWG_BOT_ADMINS="42", AWG_SERVICES_ENV="/nonexistent/paging/services.env")
import awg_bot as bot
import legacy_clients


def buttons(markup):
    rows = markup.inline_keyboard
    for row in rows:
        for b in row:
            assert len(b.callback_data.encode()) <= 64
    return [b.callback_data for row in rows for b in row]


class Lists(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.enterContext(patch.dict(bot.client_list._positions, clear=True))
        chat = SimpleNamespace(type="private", id=42)
        self.cb = SimpleNamespace(message=SimpleNamespace(chat=chat, message_id=77), from_user=chat, answer=AsyncMock())
        self.state = AsyncMock()
        self.state.get_data.return_value = {}
        self.items = [("vpn31", "test" + str(i)) for i in range(87)]

    def test_paging(self):
        seen = []
        for i in range(9):
            text, markup = legacy_clients.page(self.items, i, bot.SVC_TITLE)
            data = buttons(markup)
            self.assertIn("из 87", text)
            self.assertEqual(data[-4:-1], [f"clients:list:{p%9}" for p in (i-1,i,i+1)])
            seen.extend(data[:-4])
            self.assertEqual(len(data[:-4]), 10 if i < 8 else 7)
        self.assertEqual(seen, [f"cli:{s}:{n}" for s,n in self.items])
        for total in (0,10,11):
            _, markup = legacy_clients.page(self.items[:total], 0, bot.SVC_TITLE)
            self.assertEqual("clients:list:1" in buttons(markup), total > 10)

    async def test_nodes_opt_in_private_menu_and_ticket(self):
        token = "b" * 24
        offered = dict(lines=["Первый & Второй"], buttons=[["Посмотреть VPS", token]])
        with (patch.object(bot, "private_admin", return_value=True) as private,
              patch.object(bot.registry_reader, "isolated", return_value=True),
              patch.object(bot.bot_admins, "request_actor", return_value=42) as actor,
              patch.object(bot.registry_reader, "nodes", AsyncMock(return_value=offered)) as request,
              patch.object(bot, "show", AsyncMock()) as show):
            route = bot._dispatch_callback
            with patch.object(Path, "is_socket", return_value=False):
                await route(self.cb, self.state, "menu:service")
                self.assertNotIn("nodes:list", buttons(show.await_args.args[2]))
            with patch.object(Path, "is_socket", return_value=True):
                request.return_value = {"allowed": True}
                await route(self.cb, self.state, "menu:service")
                self.assertIn("nodes:list", buttons(show.await_args.args[2]))
                request.assert_awaited_once_with(42, "access")
            request.return_value = offered
            await route(self.cb, self.state, "nodes:list")
            self.assertIn("Первый &amp; Второй", show.await_args.args[1])
            self.assertEqual(buttons(show.await_args.args[2]), ["nodes:" + token, "menu:service"])
            await route(self.cb, self.state, "nodes:" + token)
            request.assert_awaited_with(42, token, None)
            request.reset_mock()
            await route(self.cb, self.state, "nodes:commit:untrusted")
            actor.return_value = 43
            await route(self.cb, self.state, "nodes:" + token)
            actor.return_value = 42
            private.return_value = False
            await route(self.cb, self.state, "nodes:" + token)
            request.assert_not_awaited()

    async def test_move_only_live_owner_and_opaque_preview(self):
        key = "a" * 20
        card = dict(id=key, name="demo", profiles=[{"service": "vless"}], missing=[], connections={"rows": []})
        token = "b" * 24
        route = f"move:{key}"
        offered = dict(key=key, ticket=token, lines=["Квота · 1245 Б"], button="Перенести карточку")
        message = SimpleNamespace(chat=self.cb.message.chat, from_user=self.cb.from_user, text="/start move_vps",
                                  answer=AsyncMock())
        with (patch.object(bot, "private_admin", return_value=True),
              patch.object(bot, "is_admin", return_value=True),
              patch.object(bot, "reset_navigation", AsyncMock()),
              patch.object(bot, "main_menu", return_value=bot.kb([])),
              patch.object(bot, "menu_header", return_value="Главное меню"),
              patch.object(bot.bot_jobs, "current_visit", return_value=True),
              patch.object(bot, "menu_list", AsyncMock(return_value=dict(clients=[card], issues=[]))),
              patch.object(bot, "manager", return_value=True),
              patch.object(bot, "page_enabled", return_value=False),
              patch.object(bot, "mt_card_available", return_value=False),
              patch.object(bot, "hub_call", AsyncMock(return_value=card)),
              patch.object(bot.registry_reader, "isolated", return_value=True),
              patch.object(bot.bot_admins, "request_actor", return_value=42) as actor,
              patch.object(bot.registry_reader, "move", AsyncMock(return_value=offered)) as move,
              patch.object(bot, "show", AsyncMock()) as show):
            await bot.hub_menu(self.cb, self.state, "extra:" + key)
            self.assertNotIn("hub:" + route, buttons(show.await_args.args[2]))
            self.assertIn("admins:history:0:" + key, buttons(show.await_args.args[2]))
            with patch.object(bot.registry_reader, "MOVE_SOCKET", __file__):
                await bot.hub_menu(self.cb, self.state, "page:")
                self.assertFalse(any(b.startswith("hub:move:") for b in buttons(show.await_args.args[2])))
            for old in (route, "move:pending"):
                with self.assertRaises(ValueError):
                    await bot.hub_menu(self.cb, self.state, old)
            move.assert_not_awaited()
            await bot.cmd_start(message, self.state)
            move.assert_awaited_once_with(42, "pending", "")
            self.assertIn("1245", message.answer.await_args.args[0])
            callback = buttons(message.answer.await_args.kwargs["reply_markup"])[0]
            self.assertEqual(callback, "hub:" + route + ":" + token)
            self.assertTrue(bot.requires_manager(callback))
            actor.return_value = None
            await bot.hub_menu(self.cb, self.state, callback[4:])
            actor.return_value = 43
            self.cb.from_user.id = 43
            await bot.cmd_start(message, self.state)
            self.assertEqual(message.answer.await_args.args[0], "Главное меню")
            await bot.hub_menu(self.cb, self.state, "extra:" + key)
            self.assertNotIn("hub:" + route, buttons(show.await_args.args[2]))
            await bot.hub_menu(self.cb, self.state, callback[4:])
            self.assertEqual(move.await_count, 1)
            actor.return_value = 42
            self.cb.from_user.id = 42
            move.return_value = dict(message="Готово")
            await bot.hub_menu(self.cb, self.state, callback[4:])
            move.assert_awaited_with(42, key, token)
            self.assertEqual(buttons(show.await_args.args[2]), ["clients:list"])
            move.side_effect = OSError("private")
            await bot.cmd_start(message, self.state)
            self.assertIn("Нет доступного плана", message.answer.await_args.args[0])
            self.assertEqual(buttons(message.answer.await_args.kwargs["reply_markup"]), ["clients:list"])
            await bot.hub_menu(self.cb, self.state, callback[4:])
            self.assertIn("az-hub --move-vps", show.await_args.args[1])
            self.assertNotIn("private", show.await_args.args[1])
            with self.assertRaises(ValueError):
                await bot.hub_menu(self.cb, self.state, route + ":bad")

    async def test_contract_profile_paths_and_access(self):
        routes = bot.client_routes
        self.assertEqual(routes.registry_action("clients:list:2"), "page:2")
        self.assertEqual(routes.registry_action("clients:menu"), "page:")
        self.assertEqual(routes.registry_action("hub:stats:x"), "stats:x")
        self.assertTrue(routes.standalone_action("cldl:test", lambda: True))
        self.assertFalse(routes.standalone_action("cldl:test", lambda: False))
        self.assertTrue(routes.standalone_action("menu:main", self.fail))
        for button in ("vl:download:alice","hub:protocols:1","menu:main"):
            self.assertTrue(bot.late_navigation(button))
        for button in ("hub:apply:id","archive:apply:yes","cldel:alice"):
            self.assertFalse(bot.late_navigation(button))
        for button in ("archive:load:awg","component:add","azcfg:edit-system","upd:plan"):
            self.assertTrue(bot.requires_manager(button))
        for button in ("archive:save","component:list","azcfg:edit:hosts","vl:download:alice"):
            self.assertFalse(bot.requires_manager(button))
        key = "a"*20
        for route in (f"protocols:{key}:give", f"sharing:{key}:tg", f"apps:{key}:card:2", f"devices:{key}:3"):
            self.assertEqual(routes.recovery_actions(route)[0][0][1], "hub:" + route)
        for op in ("pnew", "psync", "preplace"):
            for suffix in ("", ":tg", ":give"):
                self.assertEqual(routes.recovery_parent(f"{op}:{key}:{'b'*20}{suffix}"), f"hub:sharing:{key}{suffix}")
            self.assertEqual(routes.recovery_parent(f"{op}:{key}:{'b'*20}:apply"), "menu:main")
        for route in ("apply", "link", "unshare", "issue", "client-delete", "pnew", "rsave"):
            rows = routes.recovery_actions(f"{route}:{key}:secret")
            self.assertTrue(all(cb in ("clients:list", "hub:card:" + key) for row in rows for _, cb in row))
        self.assertEqual(routes.recovery_actions(f"tg:{key}:id-bind:old")[0][0][1], "hub:tg:" + key)
        pending = ["nonce",0,"access","id","mode-vpn"]
        self.assertEqual(routes.after_save({}, pending), ("modes",""))
        self.assertEqual(routes.after_save({"wg_ref":"a"*64},pending), ("open","a"*20))
        self.assertEqual(routes.after_save({"device":"abc"},pending), ("phone","abc"))
        self.assertEqual(routes.after_save({"device":""},pending), ("devices",""))
        self.assertEqual(routes.after_save({}, ["nonce",0,"note"]), ("card",""))

        vl, info, show = AsyncMock(), AsyncMock(), AsyncMock()
        async def open_profile(op, *rows):
            await routes.profile(None, None, op, "x", "abc", dict(profiles=rows), isolated=True,
                name_re=bot.NAME_RE, label=lambda row: "Test", vl_menu=vl, profile_info=info, show=show)
        row = dict(name="test", service="vless", ref="abc123", device="xyz")
        await open_profile("dopen", row)
        vl.assert_awaited_once_with(None, None, "user:test", parent="x", device="xyz",
                                    profile_apps=False, from_give=False, can_remove=False)
        with self.assertRaises(ValueError):
            await open_profile("open", row, row)
        with self.assertRaises(ValueError):
            await open_profile("open", dict(row, name="bad/name"))
        await open_profile("dopen", dict(row, service="ovpn", certificate_record="R"))
        self.assertIn("hub:phone:x:xyz", buttons(show.await_args.args[-1]))
        await open_profile("info", dict(row, service="vanilla"))
        self.assertEqual(info.await_args.args[-1], "hub:open:x:abc")
        await open_profile("dfiles", dict(row, service="ovpn", certificate_record="V"))
        self.assertIn("hub:dopen:x:abc", buttons(show.await_args.args[-1]))
        await open_profile("open", dict(row, service="vanilla", router_mode="az"))
        self.assertIn("hub:files:x:abc", buttons(show.await_args.args[-1]))

    async def test_contract_callback_guard(self):
        with (patch.object(bot, "_dispatch_callback", AsyncMock()) as dispatch,
              patch.object(bot.registry_reader, "isolated", return_value=False),
              patch.object(bot, "manager", return_value=False),
              patch.object(bot, "show", AsyncMock()),
              patch.object(bot, "main_menu", return_value=None)):
            self.cb.data = "archive:restore"
            with patch.object(bot, "is_admin", return_value=True):
                await bot.on_cb(self.cb, self.state)
            self.cb.data = "clients:menu"
            with patch.object(bot, "is_admin", side_effect=[True, False]):
                await bot.on_cb(self.cb, self.state)
            expired = bot.TelegramBadRequest()
            expired.args = ("query is too old",)
            self.cb.answer.side_effect = expired
            with patch.object(bot, "is_admin", return_value=True):
                self.cb.data = "cldel:test"
                await bot.on_cb(self.cb, self.state)
                dispatch.assert_not_awaited()
                self.cb.data = "hub:stats:x"
                await bot.on_cb(self.cb, self.state)
                dispatch.assert_awaited_once_with(self.cb, self.state, "hub:stats:x")

    async def test_lost_edit_reply_never_replays_action(self):
        message = self.cb.message
        unchanged = bot.TelegramBadRequest()
        unchanged.args = ("message is not modified",)
        message.edit_text = AsyncMock(side_effect=[bot.TelegramNetworkError("lost"), unchanged])
        message.answer = AsyncMock()
        self.cb.data = "admins:apply:nonce"
        markup = bot.kb([bot.back()])
        async def change(c, state, data):
            return await bot.show(c, "Список обновлён.", markup, stamp=True)
        with (patch.object(bot, "_dispatch_callback", AsyncMock(side_effect=change)) as dispatch,
              patch.object(bot.registry_reader, "isolated", return_value=False),
              patch.object(bot.bot_jobs.asyncio, "sleep", AsyncMock())):
            self.assertIs(await bot.on_cb(self.cb, self.state), message)
            dispatch.assert_awaited_once()
        first, second = message.edit_text.await_args_list
        self.assertEqual(first, second)
        message.answer.assert_not_awaited()

    async def test_uncertain_edit_no_fallback_send(self):
        m = self.cb.message
        m.answer = AsyncMock()
        for error in (TimeoutError(), bot.TelegramNetworkError("lost"), bot.TelegramBadRequest()):
            m.edit_text = AsyncMock(side_effect=[TimeoutError(), error])
            with (patch.object(bot.bot_jobs.asyncio, "sleep", AsyncMock()),
                  self.assertLogs("bot_jobs", "WARNING")):
                self.assertIsNone(await bot.show(self.cb, "Result", None))
            self.assertEqual(m.edit_text.await_count, 2)
            m.answer.assert_not_awaited()
        m.edit_text = AsyncMock(side_effect=bot.TelegramBadRequest())
        await bot.show(self.cb, "Result", None)
        m.answer.assert_awaited_once()

    async def test_stale_edit_after_navigation_or_revocation(self):
        m = self.cb.message
        m.answer = AsyncMock()
        async def navigate(_):
            async with bot.bot_jobs.navigation(42):
                pass
        for switch in (True, False):
            m.edit_text = AsyncMock(side_effect=TimeoutError())
            async with bot.bot_jobs.navigation(42):
                with (patch.object(bot.bot_jobs.asyncio, "sleep", AsyncMock(side_effect=navigate if switch else None)),
                      patch.object(bot, "is_admin", return_value=switch)):
                    self.assertIsNone(await bot.show(self.cb, "Result", None))
            m.edit_text.assert_awaited_once()
            m.answer.assert_not_awaited()

    async def test_failed_fallback_is_private_and_never_replays_callback(self):
        message = self.cb.message
        self.cb.data = "admins:apply:nonce"
        markup = bot.kb([bot.back()])

        async def change(c, state, data):
            return await bot.show(c, "private result", markup)

        for error in (bot.TelegramNetworkError("private token"), RuntimeError("private token")):
            message.edit_text = AsyncMock(side_effect=bot.TelegramBadRequest())
            message.answer = AsyncMock(side_effect=error)
            with (patch.object(bot, "_dispatch_callback", side_effect=change) as dispatch,
                  patch.object(bot.registry_reader, "isolated", return_value=False),
                  self.assertLogs("awg_bot", "WARNING") as logs):
                self.assertIsNone(await bot.on_cb(self.cb, self.state))
            dispatch.assert_awaited_once()
            message.edit_text.assert_awaited_once()
            message.answer.assert_awaited_once_with("private result", parse_mode="HTML",
                                                    reply_markup=markup, disable_web_page_preview=True)
            line, = logs.output
            self.assertNotIn("private", line)
            self.assertNotIn("42", line)

    async def test_stale_bad_request_does_not_replace_new_screen(self):
        async def switch_screen(*args, **kwargs):
            async with bot.bot_jobs.navigation(42):
                raise bot.TelegramBadRequest()

        message = self.cb.message
        message.edit_text = AsyncMock(side_effect=switch_screen)
        message.answer = AsyncMock()
        async with bot.bot_jobs.navigation(42):
            self.assertIsNone(await bot.show(self.cb, "old", None))
        message.answer.assert_not_awaited()

    async def test_lost_ack_read_only_and_duplicate_update(self):
        self.cb.answer.side_effect = bot.TelegramNetworkError("timeout")
        with (patch.object(bot, "_dispatch_callback", AsyncMock()) as dispatch,
              patch.object(bot.registry_reader, "isolated", return_value=False),
              patch.object(bot, "show", AsyncMock()),
              patch.object(bot, "main_menu", return_value=None)):
            for action in ("admins:apply:nonce", "archive:apply:test", "hub:apply:id", "backup:run"):
                self.cb.data = action
                await bot.on_cb(self.cb, self.state)
            dispatch.assert_not_awaited()
            self.cb.data = "clients:menu"
            await bot.on_cb(self.cb, self.state)
            dispatch.assert_awaited_once()
        dp = MagicMock()
        bot.bot_admins.install_guards(dp, MagicMock(), bot.is_admin)
        receive = dp.callback_query.middleware.call_args.args[0]
        data = {"event_update": SimpleNamespace(update_id=103)}
        action = AsyncMock()
        await bot.asyncio.gather(*(receive(action, self.cb, data) for _ in range(2)))
        action.assert_awaited_once()
        data["event_update"].update_id += 1
        await receive(action, self.cb, data)
        self.assertEqual(action.await_count, 2)

    async def test_contract_archive_navigation(self):
        with (patch.object(bot.bot_jobs, "activity") as activity,
              patch.object(bot.archives, "archive_menu", AsyncMock()) as menu,
              patch.object(bot.registry_reader, "features", return_value={"resumable": [42]}) as features):
            for isolated in (False, True):
                with patch.object(bot.registry_reader, "isolated", return_value=isolated):
                    features.reset_mock()
                    await bot._dispatch_callback(self.cb, self.state, "archive:both")
                    self.assertEqual(features.call_count, int(isolated))
                    features.reset_mock()
                    expected = dict(state=self.state, key_state=bot.Flow.archive_password) if isolated else {}
                    menu.assert_awaited_with(self.cb, "archive:both", **expected)
                    await bot._dispatch_callback(self.cb, self.state, "archive:save")
                    self.assertEqual(features.call_count, int(isolated))
                    menu.assert_awaited_with(self.cb, "archive:save", **({"resumable": True} if isolated else {}))
            self.assertEqual(activity.call_count, 2)
            self.assertEqual(self.state.clear.await_count, 4)

    async def test_card_returns_to_its_own_list_even_after_refresh_and_removal(self):
        from client_card import card_actions

        clients = [dict(id=str(n), name=f"user{n}", description="", names=[], public=False,
                        missing=[], profiles=[]) for n in range(41)]

        async def card(key, **kwargs):
            return key, card_actions(clients[int(key)], page_available=False)

        async def click(action, message=77, uid=42):
            self.cb.message.message_id = message
            self.cb.message.chat.id = uid
            self.cb.data = action
            await bot.on_cb(self.cb, self.state)
            markup = show.await_args.args[2]
            buttons(markup)
            return {b.text: b.callback_data for row in markup.inline_keyboard for b in row}

        with (patch.object(bot, "is_admin", return_value=True),
              patch.object(bot, "has_registry", return_value=True),
              patch.object(bot, "page_enabled", return_value=False),
              patch.object(bot.registry_reader, "enabled", return_value=True),
              patch.object(bot.registry_reader, "card", side_effect=card),
              patch.object(bot, "menu_list", return_value=dict(clients=clients, issues=[])),
              patch.object(bot, "show", AsyncMock(return_value=None)) as show):
            page = await click("clients:menu")
            for _ in range(4):
                page = await click(page["➡️"])
            opened = await click(page["user40"])
            opened = await click(opened["🔄 Обновить"])
            # A second open message in this chat has a different filter.
            chat = self.cb.from_user
            msg = SimpleNamespace(chat=chat, from_user=chat, text="user3",
                                  answer=AsyncMock(return_value=SimpleNamespace(chat=chat, message_id=78)))
            await bot.hub_input(msg, self.state)
            msg.answer.assert_awaited_once()
            filtered = await click("hub:page:1", message=78)
            self.assertIn("2/2", filtered)
            other = await click(filtered["user39"], message=78)
            await click("hub:page:1", uid=43)
            page = await click(opened["⬅️ К списку"])
            self.assertIn("5/5", page)
            filtered = await click(other["⬅️ К списку"], message=78)
            self.assertIn("2/2", filtered)
            self.assertNotIn("user40", filtered)
            prompt = await click(page["🔍 Найти"])
            page = await click(prompt["⬅️ Назад"])
            opened = await click(page["user40"])
            clients.pop()
            page = await click(opened["⬅️ К списку"])
            self.assertIn("4/4", page)
            self.assertIn("user39", page)
            self.assertIn("1/4", await click("clients:menu"))
            # Filter before pagination, including search results in a new message.
            for i, item in enumerate(clients):
                item.update(online=True if i < 13 else None if i == 13 else False)
            page = await click(page["☐ Только онлайн"])
            self.assertIn("☑ Только онлайн", page)
            await click(page["🔍 Найти"])
            msg.text = "user"
            await bot.hub_input(msg, self.state)
            page = await click("hub:page:1", message=78)
            self.assertIn("2/2", page)
            self.assertNotIn("user13", str(page))
            opened = await click(page["🟢 user12"], message=78)
            page = await click(opened["⬅️ К списку"], message=78)
            self.assertIn("2/2", page)
            self.assertIn("Сбросить поиск", page)
            for item in clients[10:13]:
                item.update(online=False)
            page = await click(page["Сбросить поиск"], message=78)
            self.assertNotIn("➡️", page)
            self.assertIn("☑ Только онлайн", page)
            self.assertIn("1/4", await click(page["☑ Только онлайн"], message=78))

    async def test_old_buttons_and_wrapping(self):
        with (patch.object(bot, "is_admin", return_value=True),
              patch.object(bot, "standalone_vless", return_value=False),
              patch.object(bot, "hub_script", return_value=Path("/nonexistent/az_clients.py")),
              patch.object(bot, "legacy_client_list", return_value=self.items),
              patch.object(bot, "show", AsyncMock()) as show):
            for action, first in (("clients:list",0),("clients:list:-2",0),("clients:list:x",0),
                                  ("legacy:list:2",20),("clients:list:999",80)):
                self.cb.data = action
                await bot.on_cb(self.cb, self.state)
                data = buttons(show.await_args.args[2])
                self.assertEqual(data[0], f"cli:vpn31:test{first}")
                self.assertEqual(data[-1], "clients:menu")
            self.cb.data = data[0]
            await bot.on_cb(self.cb, self.state)
            self.assertEqual(buttons(show.await_args.args[2]), [
                "clinfo:vpn31:test80","cldl:vpn31:test80","cldel:vpn31:test80","clients:list"])
            self.cb.data = "clients:list"
            await bot.on_cb(self.cb, self.state)
            self.assertEqual(buttons(show.await_args.args[2])[0], "cli:vpn31:test80")

    async def test_mobile_button_preserves_navigation_and_delivery(self):
        for version, svc in (("2.0", "vpn"), ("3.1", "antizapret3"), ("3.1", "vpn31"),
                             ("3.0", "vpn3"), (None, "vanilla"), (None, "ovpn")):
            row = dict(name="demo", ref="a"*20, service=svc, version=version, label="VPN", certificate_record="V")
            with patch.object(bot.bot_jobs, "shared_read", AsyncMock(return_value={"profiles":[row]})), \
                    patch.object(bot, "show", AsyncMock()) as show:
                await bot.hub_menu(self.cb, self.state, "open:card:"+row["ref"])
                keys = buttons(show.await_args.args[2])
                self.assertEqual(keys[-1], "hub:protocols:card")
                self.assertNotIn(f"clmob:{svc}:demo", keys)
                if version in ("2.0", "3.1"):
                    self.assertIn("hub:files:card:"+row["ref"], keys)
                    await bot.hub_menu(self.cb, self.state, "files:card:"+row["ref"])
                    keys = buttons(show.await_args.args[2])
                    self.assertEqual(keys[-1], "hub:open:card:"+row["ref"])
                self.assertIn(f"cldl:{svc}:demo", keys)
                self.assertEqual(f"clmob:{svc}:demo" in keys, version in ("2.0", "3.1"))
        with (patch.object(bot, "is_admin", return_value=True),
              patch.object(bot, "standalone_vless", return_value=False),
              patch.object(bot, "send_profile", AsyncMock()) as send,
              patch.object(legacy_clients.vless_delivery, "finish_delivery", AsyncMock()) as finish):
            self.cb.data = "clmob:vpn31:demo"
            await bot.on_cb(self.cb, self.state)
            send.assert_awaited_once_with(42, "vpn31", "demo", mobile=True)
            finish.assert_awaited_once()

    async def test_keenetic_openvpn_delivery_and_back(self):
        row = dict(name="demo", ref="a"*20, service="ovpn", label="OpenVPN", certificate_record="V")
        with (patch.object(bot.bot_jobs, "shared_read", AsyncMock(return_value={"profiles":[row]})),
              patch.object(bot.registry_reader, "isolated", return_value=True),
              patch.object(bot, "show", AsyncMock()) as show):
            await bot.hub_menu(self.cb, self.state, "open:card:"+row["ref"])
            keys = buttons(show.await_args.args[2])
            self.assertNotIn("clkn:ovpn:demo", keys)
            self.assertIn("hub:files:card:"+row["ref"], keys)
            self.assertEqual(keys[-1], "hub:protocols:card")
            await bot.hub_menu(self.cb, self.state, "files:card:"+row["ref"])
            keys = buttons(show.await_args.args[2])
            self.assertEqual(keys, ["cldl:ovpn:demo", "clkn:ovpn:demo", "clrt:mikrotik:ovpn:demo",
                                    "clrt:openwrt:ovpn:demo", "clrt:tplink:ovpn:demo", "hub:open:card:"+row["ref"]])
            row["device"] = "phone"
            await bot.hub_menu(self.cb, self.state, "dopen:card:"+row["ref"])
            self.assertIn("hub:dfiles:card:"+row["ref"], buttons(show.await_args.args[2]))
            await bot.hub_menu(self.cb, self.state, "dfiles:card:"+row["ref"])
            self.assertEqual(buttons(show.await_args.args[2])[-1], "hub:dopen:card:"+row["ref"])
        with (patch.object(bot, "is_admin", return_value=True),
              patch.object(bot, "standalone_vless", return_value=False),
              patch.object(bot, "send_profile", AsyncMock()) as send,
              patch.object(legacy_clients.vless_delivery, "finish_delivery", AsyncMock()) as finish):
            self.cb.data = "clkn:ovpn:demo"
            await bot.on_cb(self.cb, self.state)
            send.assert_awaited_once_with(42, "ovpn", "demo", keenetic=True)
            finish.assert_awaited_once()
            for vendor in ("mikrotik", "openwrt", "tplink"):
                send.reset_mock()
                self.cb.data = f"clrt:{vendor}:ovpn:demo"
                await bot.on_cb(self.cb, self.state)
                send.assert_awaited_once_with(42, "ovpn", "demo", router=vendor)

    async def test_router_buttons_keep_wg_mode(self):
        for svc, mode, action, flag in (("vanilla","vpn","clkv","vpn"), ("vanilla","az","clkn",True),
                                         ("antizapret31","","clkn",True)):
            row = dict(name="demo", ref="a"*20, service=svc, label="VPN", router_mode=mode, version="3.1")
            with (patch.object(bot.bot_jobs, "shared_read", AsyncMock(return_value={"profiles":[row]})),
                  patch.object(bot.registry_reader, "isolated", return_value=True),
                  patch.object(bot, "show", AsyncMock()) as show):
                await bot.hub_menu(self.cb, self.state, "open:card:"+row["ref"])
                keys = buttons(show.await_args.args[2])
                self.cb.data = f"{action}:{svc}:demo"
                self.assertNotIn(self.cb.data, keys)
                self.assertEqual(keys[-1], "hub:protocols:card")
                self.assertIn("hub:files:card:"+row["ref"], keys)
                await bot.hub_menu(self.cb, self.state, "files:card:"+row["ref"])
                keys = buttons(show.await_args.args[2])
                self.assertIn(self.cb.data, keys)
                self.assertEqual(keys[-1], "hub:open:card:"+row["ref"])
            with (patch.object(bot, "is_admin", return_value=True),
                  patch.object(bot, "standalone_vless", return_value=False),
                  patch.object(bot, "send_profile", AsyncMock()) as send,
                  patch.object(legacy_clients.vless_delivery, "finish_delivery", AsyncMock()) as finish):
                await bot.on_cb(self.cb, self.state)
                send.assert_awaited_once_with(42, svc, "demo", keenetic=flag)
                finish.assert_awaited_once()
                prefix = "clrv" if mode == "vpn" else "clrt"
                for vendor in ("mikrotik", "openwrt", "tplink"):
                    self.cb.data = f"{prefix}:{vendor}:{svc}:demo"
                    if svc != "vanilla" and vendor != "openwrt":
                        self.assertNotIn(self.cb.data, keys)
                        continue
                    self.assertIn(self.cb.data, keys)
                    send.reset_mock()
                    await bot.on_cb(self.cb, self.state)
                    expected = vendor + ("-vpn" if mode == "vpn" else "")
                    send.assert_awaited_once_with(42, svc, "demo", router=expected)

    async def test_old_page_number_reaches_registry(self):
        with (patch.object(bot,"is_admin",return_value=True),
              patch.object(bot,"hub_script",return_value=Path(__file__)),
              patch.object(bot,"registry_screen",AsyncMock()) as screen,
              patch.object(bot,"legacy_client_list") as legacy):
            self.cb.data = "legacy:list:3"
            await bot.on_cb(self.cb, self.state)
            screen.assert_awaited_once_with(self.cb, self.state, "page:3")
            legacy.assert_not_called()

    async def test_detach_uses_full_identity_and_warns(self):
        row = dict(name="A&B", label="OpenVPN", ref="f"*64)
        other = dict(name="A&B", label="VLESS", ref="d"*64)
        card = dict(profiles=[row, other], missing=0)
        call = AsyncMock(side_effect=[card, card,
            dict(profiles=[row], description="<private>", visible=False, pause_detached=True,
                 revoke_shared=True, confirm="signed")])
        with patch.object(bot, "hub_call", call), patch.object(bot, "show", AsyncMock()) as show:
            await bot.hub_menu(self.cb, self.state, "split:abc")
            data = buttons(show.await_args.args[2])
            self.assertEqual(data, ["hub:detach:abc:" + r["ref"][:20] for r in card["profiles"]] + ["hub:card:abc"])
            await bot.hub_menu(self.cb, self.state, data[0].removeprefix("hub:"))
            call.assert_awaited_with("detach", "abc", row["ref"])
            text, markup = show.await_args.args[1:]
            for item in ("A&amp;B","&lt;private&gt;","на паузу","будут отключены"):
                self.assertIn(item, text)
            self.assertTrue(buttons(markup)[0].startswith("hub:apply:"))
            self.assertEqual(buttons(markup)[-1], "hub:card:abc")
            self.assertEqual(self.state.update_data.await_args.kwargs["hub_pending"][2:],
                             ("detach", "abc", row["ref"], "signed"))

    async def test_split_and_stale_detach_require_two_main_profiles_and_no_missing_keys(self):
        row = dict(name="alex", label="OpenVPN", ref="f"*64)
        other = dict(name="alex", label="VLESS", ref="d"*64)
        for profiles, missing in (([row], 0), ([row, dict(other, device="a"*12)], 0), ([row, other], 1)):
            for action in ("split:abc", "detach:abc:" + row["ref"][:20]):
                with self.subTest(action=action, profiles=profiles, missing=missing):
                    call = AsyncMock(return_value=dict(profiles=profiles, missing=missing))
                    with patch.object(bot, "hub_call", call), self.assertRaises(ValueError):
                        await bot.hub_menu(self.cb, self.state, action)
                    call.assert_awaited_once_with("show", "abc")
                    self.state.update_data.assert_not_awaited()

    async def test_ambiguous_detach_has_no_confirmation(self):
        call = AsyncMock(return_value={"missing":0, "profiles":[{"ref":"a"*64},{"ref":"a"*63+"b"}]})
        with patch.object(bot,"hub_call",call):
            with self.assertRaisesRegex(ValueError,"изменился"):
                await bot.hub_menu(self.cb, self.state, "detach:abc:"+"a"*20)
        call.assert_awaited_once_with("show","abc")
        self.state.update_data.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
