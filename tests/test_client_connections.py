"""Telegram card + actual local registry/IPC projections. No network or running services."""
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("bot", "overlay/bin")]
import aiogram_stub

aiogram_stub.install()
os.environ.update(AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42,43")
import awg_bot as bot
import az_bot_limits
import az_bot_reader
import az_clients
import client_portal

BACK = "⬅️ Назад"
APPLY = "Подтвердить в течение 2 минут"


class Connections(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.conf = self.root / "etc/amnezia/amneziawg/vpn-awg.conf"
        self.conf.parent.mkdir(parents=True)
        self.conf.write_text("[Peer]\n# alex\nPublicKey = TEST-PEER\n")
        self.vless = self.root / "etc/antizapret-vless/state.json"
        self.vless.parent.mkdir()
        self.vless.write_text(json.dumps(dict(users=dict(
            alex=dict(az="TEST-AZ", vpn="TEST-VPN", token="TEST-LINK", expires=0)))))
        a, b = az_clients.request(self.root, "list")["clients"]
        self.key = a["id"]
        self.apply("merge", b["id"])
        self.card = "hub:card:" + self.key
        self.matrix = "hub:matrix:" + self.key
        self.show = AsyncMock()
        self.data, self.state, self.calls = {}, AsyncMock(), []
        self.state.get_data.side_effect = self.data.copy
        self.state.clear.side_effect = self.data.clear
        self.state.update_data.side_effect = lambda **kw: self.data.update(kw)
        self.features = dict(mtproxyl_managed=True, role_owner=42, delegates=[44], hub=True, page=True)
        self.enterContext(patch.dict(os.environ, AZ_HUB_BOT_ISOLATED="1"))
        self.enterContext(patch.multiple(bot, ADMINS={42, 43, 44}, OWNER=42, show=self.show))
        self.enterContext(patch.object(bot.registry_reader, "features", return_value=self.features))
        self.enterContext(patch.object(bot.registry_reader, "snapshot", side_effect=self.read))
        self.enterContext(patch.object(bot.registry_reader, "change_limits", side_effect=self.write))
        self.enterContext(patch.object(bot.bot_jobs, "watch_card"))
        self.actor = self.enterContext(patch.object(bot.bot_admins, "request_actor", return_value=43))
        self.enterContext(patch.object(client_portal, "menu_enabled", return_value=True))

    def apply(self, op, arg):
        plan = az_clients.request(self.root, op, self.key, arg)
        return az_clients.request(self.root, op, self.key, arg, plan["confirm"])

    def read(self, op, key=""):
        if op == "list":
            return az_bot_reader.view(self.root, op, key)
        self.assertEqual((op, key), ("show", self.key))
        return az_bot_reader.card_view(az_clients.request(self.root, op, key))

    def write(self, actor, op, key, arg, confirm):
        self.calls.append((actor, op, key, arg, confirm))
        self.assertEqual((actor, op, key), (43, "access", self.key))
        result = az_clients.request(self.root, op, key, arg, confirm)
        return result if confirm else dict(az_bot_limits.preview(op, result), confirm=result["confirm"])

    async def click(self, callback, uid=43, *, private=True, message_id=100):
        self.actor.return_value = uid
        message = SimpleNamespace(chat=SimpleNamespace(id=uid, type="private" if private else "group"),
                                  message_id=message_id)
        event = SimpleNamespace(message=message, from_user=SimpleNamespace(id=uid), answer=AsyncMock(), data=callback)
        self.show.reset_mock()
        await bot.on_cb(event, self.state)
        if not self.show.await_count:
            return {}
        _, self.text, markup = self.show.await_args.args
        buttons = {b.text: b.callback_data for row in markup.inline_keyboard for b in row}
        self.assertTrue(all(0 < len(value.encode()) <= 64 for value in buttons.values()))
        self.assertNotIn("TEST-", self.text + str(buttons) + repr(self.data))
        return buttons

    async def test_compact_card_refresh_keeps_private_note_and_latest_location(self):
        card = self.read("show", self.key)
        card.update(description="Семья <личное> & заметка", public=False)
        ref = card["profiles"][0]["ref"]
        card["traffic"] = {ref: dict(up=0, down=1024, total=1024, online=True,
                                   recent=[dict(ip="192.0.2.9", seen=40, location="ISP · Город", live=True)])}
        with patch.object(bot.registry_reader, "snapshot", AsyncMock(return_value=card)):
            rows = await self.click(self.card)
            self.assertEqual(len(rows), 9)
            self.assertNotIn("📝 Описание", rows)
            self.assertIn("1 КБ", self.text)
            card["traffic"][ref].update(down=4096, total=4096)
            updated, _ = await bot.bot_jobs.watch_card.call_args.args[2]()
            self.assertIn("4 КБ", updated)
            for view in (self.text, updated):
                for label in ("Семья &lt;личное&gt; &amp; заметка", "Только для администратора",
                              "Последний IP", "192.0.2.9", "ISP · Город"):
                    self.assertIn(label, view)
            actions = await self.click(rows["⚙️ Управление клиентом"])
            self.assertIn("📝 Описание", actions)
            self.assertNotIn("📋 История изменений", actions)
        self.assertFalse(self.calls)

    async def test_visibility_uses_narrow_summary_and_portal_without_changing_grants(self):
        card = dict(self.read("show", self.key), shared=True, description="TEST-private", public=False)
        page = dict(shared=True, card_ready=True, card_page=True, needs_sync=True,
                    summary=["alex · VLESS · AntiZapret · Happ"], selection_revision="a"*20,
                    options={"TEST-token": "Полный VPN"}, url="TEST-address")
        def read(op, key, arg=""):
            self.assertEqual(key, self.key)
            self.assertEqual(arg, "preview" if op == "options" else "")
            return {"show": card, "options": page}[op]
        with (patch.object(bot, "hub_call", AsyncMock(side_effect=read)),
              patch.object(client_portal, "_admin", AsyncMock(return_value=dict(
                  enabled=True, visible=["Скачивание файлов · нет"]))) as portal):
            give = await self.click("hub:give:" + self.key)
            preview = give["👁 Что увидит клиент"]
            buttons = await self.click(preview)
            self.assertIn("VLESS · AntiZapret · Happ", self.text)
            self.assertIn("Скачивание файлов · нет", self.text)
            self.assertNotIn("Полный VPN", self.text)
            self.assertIn("Сравнить с карточкой", buttons)
            self.assertEqual(buttons[BACK], "hub:give:" + self.key)
            self.assertEqual(portal.await_args.args[2:], ("status", self.key, "preview"))
            for uid, private in ((71, True), (43, False)):
                self.assertFalse(await self.click(preview, uid=uid, private=private))
            portal.assert_awaited_once()
        self.assertFalse(self.calls)

    async def test_grouped_home_keeps_maintenance_restricted_and_traffic_available(self):
        for uid, elevated in [(43, False), (42, True)]:
            service = await self.click("menu:service", uid)
            self.assertEqual("upd:menu" in service.values(), elevated)
            self.assertEqual("archive:restore" in service.values(), elevated)
            self.assertEqual("admins:history:0" in service.values(), elevated)
            prefs = await self.click("menu:settings", uid)
            self.assertEqual("admins:list" in prefs.values(), elevated)
            self.assertIn("notify:menu", prefs.values())
            with patch.object(bot, "stats", return_value="Топ-5 по трафику") as stats:
                reports = await self.click("menu:reports", uid)
                self.assertIn("Топ-5", self.text)
                self.assertEqual("schedule:report" in reports.values(), elevated)
                stats.assert_called_once_with("traffic")

    async def test_direct_id_preview_cancel_confirm_and_replay(self):
        import test_client_portal as lab
        root = self.root / "portal"
        _, keys = lab.setup_server(root)
        key = keys["anna"]
        status = "hub:tg:" + key
        def exchange(uid, op, value, token=""):
            return lab.dispatch(root, uid, op, value, token)
        rev = exchange(42, "tg-settings", [lab.BOT, "", ""])["revision"]
        exchange(42, "tg-enable", [lab.BOT, "", rev])
        self.enterContext(patch.object(bot.bot_admins, "exchange", side_effect=exchange))
        self.enterContext(patch.object(bot, "bot", SimpleNamespace(id=lab.BOT)))
        self.enterContext(patch.object(bot.bot_admins.AdminMenu, "label", AsyncMock(return_value="@anna")))
        async def preview():
            buttons = await self.click(status)
            self.assertIn("Создать приглашение", buttons)
            await self.click(buttons["Привязать по ID"])
            m = SimpleNamespace(chat=SimpleNamespace(id=43, type="private"), from_user=SimpleNamespace(id=43),
                                text="123456789", answer=AsyncMock(), message_id=122)
            await bot.hub_input(m, self.state)
            text = m.answer.await_args.args[0]
            self.assertIn("@anna", text)
            self.assertIn("123456789", text)
            self.assertIn("anna", text)
            code = m.answer.await_args.kwargs["reply_markup"].inline_keyboard[0][0].callback_data
            self.assertNotIn("123456789", code)
            self.assertLessEqual(len(code.encode()), 64)
            return code
        old = await preview()
        await self.click(status)
        await self.click(old)
        self.assertNotIn("uid", exchange(43, "tg-status", [lab.BOT, key, ""]))
        code = await preview()
        self.assertIn("Отвязать аккаунт Telegram", await self.click(code))
        await self.click(code)
        self.assertEqual(exchange(43, "tg-status", [lab.BOT, key, ""])["uid"], 123456789)

    async def test_personal_awg_choice_keeps_file_page_and_original_file(self):
        import client_downloads
        h, original, quic = "1" * 20, "2" * 20, "3" * 20
        files = {f"{i:020x}": "WG" for i in range(client_portal.BATCH)}
        files[original] = "AWG 2.0 · AntiZapret"
        data = dict(name="anna", files=files, stamp="opaque", presets={original: {quic: "Имитация QUIC"}})
        reply = self.enterContext(patch.object(client_portal, "_reply_to", AsyncMock()))
        self.enterContext(patch.object(client_portal, "_read", AsyncMock(return_value=data)))
        async def open_menu(action):
            await client_downloads.client(None, 71, action, 1)
            self.assertEqual(reply.await_args.kwargs["proof"], ("files", h, "opaque"))
            buttons = {label: target for row in reply.await_args.args[3] for label, target in row}
            self.assertTrue(all(len(target.encode()) <= 64 for target in buttons.values()))
            return buttons
        previous = f"mine:files:{h}:1"
        pick = (await open_menu(previous))[files[original]]
        variants = await open_menu(pick)
        self.assertEqual(variants[BACK], previous)
        self.assertEqual(variants["Выданный вариант"], f"mine:file:{h}:{original}")
        self.assertEqual(variants["Имитация QUIC"], f"mine:file:{h}:{quic}")
        data["presets"].clear()
        with self.assertRaises(ValueError):
            await open_menu(pick)
        self.assertEqual((await open_menu(previous))[files[original]], variants["Выданный вариант"])

    async def test_owner_approval_offer_never_changes_policy(self):
        import az_approval
        import test_client_portal as lab
        root = self.root / "portal"
        lab.setup_server(root)
        nonce = az_approval.configure(root, "base:on")
        def exchange(uid, op, value, token=""):
            result = lab.dispatch(root, uid, op, value, token)
            self.assertNotIn(nonce, str(result))
            return result
        self.enterContext(patch.object(bot.bot_admins, "exchange", side_effect=exchange))
        self.enterContext(patch.object(bot, "bot", SimpleNamespace(id=lab.BOT, set_my_commands=AsyncMock())))
        self.enterContext(patch.object(client_portal, "_enabled", False))
        for uid in (43, 44):
            self.assertFalse(await self.click("admins:portal", uid))
        menu = await self.click("admins:portal", 42)
        self.assertIn("roles:on", self.text)
        self.assertIn("restore:on", self.text)
        self.assertIn("Выключить", await self.click(menu["Включить"], 42))
        self.assertIn("SSH", self.text)
        self.assertNotIn(nonce, self.text)
        self.assertEqual(az_approval.policy(root), nonce)
        with self.assertRaises((ValueError, PermissionError)):
            exchange(42, "tg-approval", [lab.BOT, "", "on"])
        self.assertEqual(az_approval.policy(root), nonce)
        (root / az_approval.POLICY).write_text("bad-approval-secret")
        settings = exchange(42, "tg-settings", [lab.BOT, "", ""])
        self.assertIsNone(settings["approval_missing"])
        self.assertNotIn("bad-approval-secret", str(settings))
        self.assertIn("--approval status", client_portal.approval_hint(settings))

    async def test_history_manager_only_private_card_navigation(self):
        import az_audit
        import test_client_portal as lab
        lab.setup_server(self.root)
        with az_audit.console(self.root, "access", self.key, "mode-vpn-off"):
            pass
        def exchange(uid, op, value, token=""):
            return lab.dispatch(self.root, uid, op, value, token)
        self.enterContext(patch.object(bot.bot_admins, "exchange", side_effect=exchange))
        section = "hub:extra:" + self.key
        for uid in (42, 44):
            buttons = await self.click(section, uid)
            action = buttons["📋 История изменений"]
            detail = await self.click(action, uid)
            self.assertIn("mode-vpn-off", self.text)
            self.assertEqual(detail[BACK], section)
            self.assertIn("📥 Экспорт за период", detail)
        self.assertNotIn("📋 История изменений", await self.click(section, 43))
        self.assertFalse(await self.click(action, 43))
        self.assertFalse(await self.click(action, 42, private=False))

    async def test_roles_live_card_extra_and_issue(self):
        self.assertFalse(await self.click(self.matrix, 45))
        self.assertFalse(await self.click(self.matrix, private=False))
        for uid in (42, 44, 43):
            buttons = await self.click(self.card, uid)
            self.assertNotIn("✈️ Прокси Telegram", buttons)
            connections = await self.click(buttons["🔌 Подключения"], uid)
            self.assertEqual("✈️ Прокси Telegram" in connections, uid != 43)
            self.assertNotIn("🔐 Режимы доступа", buttons)
            self.assertEqual(buttons["🔌 Подключения"], self.matrix)
            self.assertNotIn("📁 Профили и ключи", buttons)
            bot.bot_jobs.watch_card.assert_called()
        more = await self.click(buttons["⚙️ Управление клиентом"])
        self.assertTrue({"📝 Описание", "Объединить", "Отделить профиль"} <= more.keys())
        self.assertEqual(more[BACK], self.card)
        self.assertEqual(more["📁 Профили и ключи"], "hub:protocols:" + self.key)
        apps = await self.click(next(v for t, v in connections.items() if "Приложения" in t))
        self.assertEqual(apps[BACK], self.matrix)
        self.assertTrue(any(v.startswith("hub:app:") for v in apps.values()))
        give = buttons["🔗 Выдать доступ"]
        methods = await self.click(give)
        self.assertNotIn("✈️ MTProxyL", methods)
        self.assertEqual(methods[BACK], self.card)
        self.assertTrue({"🔗 Создать страницу подключения", "📥 Скачать конфиги себе", "👁 Что увидит клиент"} <= methods.keys())
        self.assertNotIn("💬 Telegram", buttons)
        self.assertEqual(methods["💬 Личный кабинет Telegram"], "hub:tg:" + self.key + ":give")
        self.assertNotIn("✈️ MTProxyL", await self.click(give, 42))
        self.assertEqual((await self.click(methods["📥 Скачать конфиги себе"]))[BACK], give)
        with patch.object(bot.registry_reader, "deliver", return_value=dict(
                retain_grants=True, client="alex", shared=False, summary=[], options={"a": "alex"})) as delivery:
            self.assertEqual((await self.click(methods["🔗 Создать страницу подключения"]))[BACK], give)
            delivery.assert_called_once_with(43, "options", self.key, "", "")
        self.assertFalse(self.calls)

    async def test_description_view_edit_and_page_checkbox(self):
        import az_bot_delivery
        acl = self.root / "opt/antizapret-awg/bot.env"
        acl.parent.mkdir(parents=True, exist_ok=True)
        acl.write_text("AWG_BOT_ADMINS=42,43\n")
        acl.chmod(0o600)
        before = self.conf.read_bytes(), self.vless.read_bytes()

        def exchange(path, req, timeout):
            self.assertEqual(path, bot.registry_reader.DELIVERY_SOCKET)
            return az_bot_delivery.respond(self.root, json.dumps(req).encode())

        async def enter(value):
            actor = SimpleNamespace(id=43, type="private")
            msg = SimpleNamespace(chat=actor, from_user=actor, text=value, answer=AsyncMock())
            await bot.hub_input(msg, self.state)
            args = msg.answer.await_args
            return {b.text: b.callback_data for row in args.kwargs["reply_markup"].inline_keyboard for b in row}

        self.enterContext(patch.object(bot.registry_reader, "exchange", side_effect=exchange))
        extra = (await self.click(self.card))["⚙️ Управление клиентом"]
        more = await self.click(extra)
        self.assertFalse(any("на странице" in label for label in more))
        note = more["📝 Описание"]
        self.assertFalse(await self.click(note, private=False))
        self.assertFalse(await self.click(note, uid=45))
        panel = await self.click(note)
        self.assertEqual(set(panel), {"➕ Добавить описание", BACK})
        self.assertEqual(panel[BACK], extra)
        self.assertNotIn("hub_edit", self.data)
        self.assertEqual((await self.click(panel["➕ Добавить описание"]))[BACK], note)
        self.assertEqual((await enter("я" * 401))[BACK], note)
        self.assertNotIn("hub_pending", self.data)
        self.assertEqual(self.data.get("hub_edit"), self.key)
        preview = await enter("<alex> & телефон\nвторая строка")
        panel = await self.click(preview[APPLY])
        self.assertIn("&lt;alex&gt; &amp; телефон\nвторая строка", self.text)
        self.assertIn("только администраторам", self.text)
        self.assertNotIn("hub_edit", self.data)
        off, on = ("☐ Показывать описание на странице", "☑ Показывать описание на странице")
        preview = await self.click(panel[off])
        self.assertIn("все, у кого есть ссылка", self.text)
        self.assertEqual(preview[BACK], note)
        panel = await self.click(preview[BACK])
        await self.click(preview[APPLY])
        self.assertFalse(self.read("show", self.key)["public"])
        panel = await self.click((await self.click(panel[off]))[APPLY])
        self.assertIn("Видно на странице", self.text)
        self.assertTrue(self.read("show", self.key)["public"])
        panel = await self.click((await self.click(panel[on]))[APPLY])
        self.assertIn("&lt;alex&gt;", self.text)
        self.assertFalse(self.read("show", self.key)["public"])
        panel = await self.click((await self.click(panel[off]))[APPLY])
        await self.click(panel["✏️ Изменить описание"])
        self.assertIn("подтвердить заново", self.text)
        panel = await self.click((await enter("другая заметка"))[APPLY])
        self.assertIn(off, panel)
        self.assertIn("другая заметка", self.text)
        await self.click(panel["✏️ Изменить описание"])
        panel = await self.click((await enter("-"))[APPLY])
        self.assertEqual(set(panel), {"➕ Добавить описание", BACK})
        self.assertFalse(self.read("show", self.key)["description"])
        self.assertEqual((self.conf.read_bytes(), self.vless.read_bytes()), before)

    def test_description_visibility_requires_a_page_but_hiding_stays_available(self):
        from client_card import description_panel
        card = dict(id="a"*48, name="alice", description="private", profiles=[dict(service="vpn")],
                    missing=0, public=False)
        def actions():
            return [cb for row in description_panel(card)[1] for _, cb in row]
        self.assertEqual(actions(), ["hub:edit:" + card["id"] + ":text", "hub:card:" + card["id"]])
        card["shared"] = True
        self.assertIn("hub:publish:" + card["id"], actions())
        card["missing"] = 1
        self.assertNotIn("hub:publish:" + card["id"], actions())
        card["public"] = True
        self.assertIn("hub:hide:" + card["id"], actions())

    async def test_file_navigation_keeps_give_or_profiles_and_single_app_editor(self):
        user = dict(expires=0, page_policy=(["happ"], False), file_transports=["tcp"])
        def vl_read(op, *args):
            self.assertIn(op, ("list", "settings"))
            return {"alex": user} if op == "list" else {}
        self.enterContext(patch.object(bot, "vl_call", side_effect=vl_read))
        self.enterContext(patch.object(bot, "stats", return_value=""))
        self.enterContext(patch.object(bot, "vl_addresses", AsyncMock(return_value="")))
        card = await self.click(self.card)
        give = card["🔗 Выдать доступ"]
        downloads = (await self.click(give))["📥 Скачать конфиги себе"]
        extra = card["⚙️ Управление клиентом"]
        manage = await self.click(extra)
        for path, parent in ((downloads, give), (manage["📁 Профили и ключи"], extra)):
            profiles = await self.click(path)
            self.assertNotIn("➕ Добавить протокол", profiles)
            for label in ("AWG", "VLESS"):
                opened = next(value for text, value in profiles.items() if label in text or
                              label == "AWG" and "AmneziaWG" in text)
                buttons = await self.click(opened)
                self.assertEqual(buttons[BACK], path)
                self.assertNotIn("Выбор приложений для клиента", buttons)
                self.assertNotIn("Приложения и JSON", buttons)
                if path == downloads:
                    self.assertFalse(any(v.startswith(("cldel:", "vl:delete:", "vl:rotate:", "vl:tls:",
                                                       "vl:renew:", "vl:quota:", "vl:reset-quota:"))
                                         for v in buttons.values()))
                elif label == "VLESS":
                    self.assertIn("vl:renew:alex", buttons.values())
                    for op in ("renew", "quota"):
                        prompt = await self.click(f"vl:{op}:alex")
                        self.assertEqual(self.data, {"client": "alex", "operation": op})
                        self.assertEqual(prompt[BACK], opened)
                        buttons = await self.click(prompt[BACK])
                files = await self.click(buttons["📥 Скачать конфиг"])
                if label == "VLESS":
                    sub = await self.click("vl:files:alex")
                    files = await self.click(sub[BACK])
                profile = await self.click(files[BACK])
                self.assertEqual(profile[BACK], path)
                self.assertEqual(profile, buttons)
                self.assertNotIn("Приложения и JSON", profile)
                self.assertEqual((await self.click(profile[BACK]))[BACK], parent)
        # A legacy callback from a different message must not inherit the previous route.
        await self.click(next(v for t, v in (await self.click(downloads)).items() if "VLESS" in t))
        self.assertEqual((await self.click("vl:user:alex", message_id=101))[BACK], self.card)
        self.assertIn(BACK, await self.click("vl:policy:alex"))
        self.assertFalse(self.calls)

    async def test_disabled_awg15_is_text_only_in_bot_and_cli_and_restores_unchanged(self):
        import az_console as ui
        import az_console_delivery as delivery
        wireguard = self.root / "etc/wireguard"
        wireguard.mkdir()
        for mode in ("antizapret", "vpn"):
            (wireguard / (mode + ".conf")).write_text("# Client = alex\n[Peer]\nPublicKey = " + mode + "\n")
        for other in az_clients.request(self.root, "list")["clients"]:
            if other["id"] != self.key:
                self.apply("merge", other["id"])
        key = "hub:apps:" + self.key + ":card"
        before = await self.click(key)
        old = next(cb for label, cb in before.items() if "1.5 · VPN" in label)
        profile = next(r for r in az_clients.request(self.root, "show", self.key)["profiles"] if r["source"] == "wg/vpn")
        store = self.root / az_clients.STORE
        groups = az_clients.load(store)
        policy = dict(apps=["amnezia"], conf=False)
        groups[self.key]["wg_delivery"] = {profile["ref"]: policy}
        az_clients.save(store, groups)
        def toggle(value):
            revision = self.read("show", self.key)["connections"]["revision"]
            self.apply("access", f"matrix:{revision}:wg.vpn.{value},vless.vpn.{value}")
        toggle("off")
        for callback in (key, old, "hub:wg:" + self.key + ":" + profile["ref"][:20]):
            buttons = await self.click(callback)
            self.assertIn("1.5 · VPN", self.text)
            self.assertNotIn(old, buttons.values())
            self.assertTrue(any("1.5 · AntiZapret" in label for label in buttons))
            self.assertIn("VLESS · только AntiZapret", buttons)
        with patch.object(ui, "choose", return_value=0) as menu:
            delivery.applications(self.root, az_clients.request(self.root, "show", self.key))
            _, options, hint, _ = menu.call_args.args
            self.assertIn("1.5 · Полный VPN", hint)
            self.assertFalse(any("1.5 · Полный VPN" in label for label in options))
            self.assertIn("VLESS · только AntiZapret", options)
        toggle("on")
        self.assertIn(old, (await self.click(key)).values())
        self.assertEqual(az_clients.load(store)[self.key]["wg_delivery"][profile["ref"]], policy)

    async def test_vless_and_awg_application_settings_return_to_original_card(self):
        card = self.read("show", self.key)
        card["shared"] = True
        apps_key = "hub:apps:" + self.key + ":card"
        def delivery(actor, op, key, arg, confirm):
            self.assertEqual((actor, key, confirm), (43, self.key, ""))
            if op == "options":
                return dict(enable_incy=True, incy_independent=True, selection_revision="a" * 20)
            self.assertEqual(op, "wg-policy")
            return dict(apps=["awg"], conf=True, supported=["awg"], published=["awg"])

        with patch.object(bot.registry_reader, "snapshot", return_value=card), \
                patch.object(bot.registry_reader, "deliver", side_effect=delivery), \
                patch.object(bot, "vl_call", return_value={"alex": dict(page_policy=(["happ"], False))}):
            apps = await self.click(apps_key)
            self.assertIn("Добавить AWG в подписку INCY", apps)
            for name in ("VLESS", "AWG 2.0"):
                edit = await self.click(next(v for k, v in apps.items() if name in k))
                self.assertEqual(edit[BACK], apps_key)
                toggle = next(v for k, v in edit.items() if "Скачивание" in k)
                self.assertEqual((await self.click(toggle))[BACK], apps_key)
                self.assertEqual((await self.click(apps_key))[BACK], self.matrix)
        self.assertFalse(self.calls)

    async def test_cancel_profile_deletion_returns_to_origin_and_consumes_ticket(self):
        self.enterContext(patch.object(bot, "vl_call", return_value={"alex": dict(expires=0)}))
        self.enterContext(patch.object(bot, "stats", return_value=""))
        self.enterContext(patch.object(bot, "vl_addresses", AsyncMock(return_value="")))
        worker = self.enterContext(patch.object(bot.registry_reader, "change_profile", return_value={"confirm": "plan"}))
        path = "hub:protocols:" + self.key
        profiles = await self.click(path)
        for opened in [value for value in profiles.values() if value.startswith("hub:open:")]:
            buttons = await self.click(opened)
            preview = await self.click(next(v for t, v in buttons.items() if "Удалить" in t))
            token = preview["Удалить в течение 2 минут"]
            restored = await self.click(preview[BACK])
            self.assertIn("📥 Скачать конфиг", restored)
            self.assertEqual(restored[BACK], path)
            self.assertNotIn("profile_delete", self.data)
            await self.click(token)
        self.assertEqual(worker.call_count, 2)
        self.assertTrue(all(call.args[-1] == "" for call in worker.call_args_list))

    async def test_preview_cancel_apply_once_and_preserve_credentials(self):
        before = (self.conf.read_bytes(), self.vless.read_bytes())
        revision = self.read("show", self.key)["connections"]["revision"]
        buttons = await self.click(self.matrix)
        buttons = await self.click(buttons["✅ VLESS · AZ"])
        buttons = await self.click(buttons["✅ AWG 2.0 · VPN"])
        self.assertFalse(self.calls)
        plan = await self.click(buttons["Проверить изменения · 2"])
        self.assertIn("Отключить VLESS · AntiZapret", self.text)
        self.assertIn("Отключить AWG 2.0 · Полный VPN", self.text)
        self.assertEqual(self.calls[0][3:], (f"matrix:{revision}:awg2.vpn.off,vless.az.off", ""))
        draft = await self.click(plan[BACK])
        self.assertIn("⏸ VLESS · AZ", draft)
        self.assertNotIn("hub_pending", self.data)
        self.assertIn("✅ VLESS · AZ", await self.click(draft["Отменить изменения"]))
        await self.click(plan[APPLY])
        self.assertIn("устарело", self.text)
        self.assertEqual(self.read("show", self.key)["connections"]["revision"], revision)
        buttons = await self.click(self.matrix)
        buttons = await self.click(buttons["✅ VLESS · AZ"])
        plan = await self.click(buttons["Проверить изменения · 1"])
        saved = await self.click(plan[APPLY])
        self.assertEqual(saved[BACK], self.card)
        self.assertIn("⏸ VLESS · AZ", saved)
        self.assertIn("✅ VLESS · VPN", saved)
        self.assertIn("✅ AWG 2.0 · VPN", saved)
        await self.click(plan[APPLY])
        self.assertIn("устарело", self.text)
        self.assertEqual(sum(bool(c[-1]) for c in self.calls), 1)
        self.assertEqual((self.conf.read_bytes(), self.vless.read_bytes()), before)
        await self.click(self.card)
        self.assertIn("Проверьте фактический доступ", self.text)
        self.assertIn("AntiZapret · выключен", self.text)
        with patch.object(az_clients.access_module(), "status", return_value={}):
            await self.click(self.card)
            self.assertIn("Доступ открыт частично", self.text)
        await self.click("hub:protocols:" + self.key)
        self.assertIn("AntiZapret выключен", self.text)

    async def test_previous_global_grant_can_be_overridden_for_one_cell(self):
        self.apply("access", "mode-vpn-off")
        buttons = await self.click(f"hub:modes:{self.key}:mode-vpn-on")
        self.assertFalse(self.calls)
        self.assertNotIn(APPLY, buttons)
        buttons = await self.click(buttons["⏸ VLESS · VPN"])
        plan = await self.click(buttons["Проверить изменения · 1"])
        saved = await self.click(plan[APPLY])
        self.assertIn("⏸ AWG 2.0 · VPN", saved)
        self.assertIn("✅ VLESS · VPN", saved)
        card = self.read("show", self.key)
        self.assertEqual(card["access"]["disabled_modes"], ["vpn"])
        self.assertEqual({p["service"]: p["disabled_modes"] for p in card["profiles"]},
                         {"vless": [], "vpn": ["vpn"]})
        await self.click(self.card)
        self.assertIn("Полный VPN · VLESS", self.text)
        self.assertNotIn("Выключено · Полный VPN", self.text)

    async def test_column_excludes_missing_profiles_and_controls_do_not_overlap(self):
        buttons = await self.click(self.matrix)
        old = buttons["✅ VLESS · AZ"]
        buttons = await self.click(buttons["Откл. все · VPN"])
        self.assertEqual(self.data["matrix"]["changed"], ["awg2.vpn", "vless.vpn"])
        await self.click(old)
        self.assertIn("устарел", self.text)
        self.assertEqual(self.data["matrix"]["changed"], ["awg2.vpn", "vless.vpn"])
        buttons = await self.click(buttons["➕ AWG 2.0 · AZ"])
        self.assertIn("Сначала примените", self.text)
        buttons = await self.click(buttons["Вкл. все · VPN"])
        self.assertEqual(self.data["matrix"]["changed"], [])
        self.assertNotIn(APPLY, buttons)
        with patch.object(bot, "installed_profiles", return_value={"antizapret": "AWG 2.0 · AntiZapret"}), \
                patch.object(bot.registry_reader, "change_profile") as create:
            wizard = await self.click(buttons["➕ AWG 2.0 · AZ"])
            self.assertIn("По сроку карточки", wizard)
            self.assertNotIn("Стандартный", wizard)
            self.assertEqual(wizard[BACK], self.matrix)
            matrix = await self.click(wizard[BACK])
            choose = await self.click(matrix["➕ Добавить протокол"])
            self.assertEqual(choose[BACK], self.matrix)
            self.assertIn("AWG 2.0 · AntiZapret", choose)
            create.assert_not_called()
        self.assertFalse(self.calls)

    async def test_attachment_from_matrix_discloses_only_synchronized_page(self):
        path = self.root / az_clients.STORE
        groups = az_clients.load(path)
        with patch.object(bot, "installed_profiles", return_value={"antizapret": "AWG 2.0 · AntiZapret"}), \
                patch.object(bot.registry_reader, "change_profile", return_value={"confirm":"t"*64}):
            for follows in (True, False):
                groups[self.key]["share"] = dict(token="TEST-PAGE", follows_card=follows)
                az_clients.save(path, groups)
                menu = await self.click(self.matrix)
                menu = await self.click(menu["➕ AWG 2.0 · AZ"])
                self.assertNotIn("Стандартный", menu)
                menu = await self.click(menu["По сроку карточки"])
                self.assertIn("✅ Добавить", menu)
                self.assertEqual("Новый профиль получат все" in self.text, follows)

    async def test_split_only_offers_main_profiles(self):
        card = self.read("show", self.key)
        first, device = card["profiles"]
        device["device"] = "b"*12
        card["devices"][device["device"]] = dict(label="Телефон", profile_count=1, pending=False)
        with patch.object(bot.registry_reader, "snapshot", return_value=card):
            buttons = await self.click(self.card)
            self.assertIn("⚙️ Управление клиентом", buttons, self.text)
            extra = await self.click(buttons["⚙️ Управление клиентом"])
            self.assertNotIn("Отделить профиль", extra)
            card["profiles"].append(dict(first, name="second", ref="c"*20))
            extra = await self.click("hub:extra:" + self.key)
            split = await self.click(extra["Отделить профиль"])
            targets = [v for v in split.values() if v.startswith("hub:detach:")]
            self.assertEqual(len(targets), 2)
            self.assertFalse(any(v.endswith(device["ref"][:20]) for v in targets))
            await self.click("hub:detach:" + self.key + ":" + device["ref"][:20])
            self.assertIn("Профиль изменился", self.text)
            self.assertNotIn("hub_pending", self.data)

    async def test_stale_revision_expired_draft_and_private_menu(self):
        buttons = await self.click(self.matrix)
        changed = await self.click(buttons["✅ VLESS · AZ"])
        self.apply("access", "pause")
        await self.click(changed["Проверить изменения · 1"])
        self.assertIn("устарел", self.text)
        buttons = await self.click(self.matrix)
        self.assertIn("ручная пауза", self.text)
        self.assertFalse(any(label.startswith("➕") for label in buttons))
        self.data["matrix"]["until"] = 0
        await self.click(buttons["✅ VLESS · VPN"])
        self.assertIn("устарел", self.text)
        await self.click("hub:access:" + self.key + ":matrix:" + "f" * 24 + ":vless.vpn.off")
        self.assertNotIn("hub_pending", self.data)
        self.assertFalse(self.calls)

    async def test_cross_actor_replay_and_simultaneous_confirmation(self):
        buttons = await self.click(self.matrix)
        change = buttons["✅ VLESS · AZ"]
        await self.click(change, 42)
        self.assertIn("устарел", self.text)
        buttons = await self.click(change)
        plan = await self.click(buttons["Проверить изменения · 1"])
        await self.click(plan[APPLY], 42)
        self.assertIn("устарело", self.text)
        self.assertFalse(any(c[-1] for c in self.calls))
        await self.double_click(plan[APPLY])
        self.assertEqual(sum(bool(c[-1]) for c in self.calls), 1)

    async def double_click(self, action):
        # Both callbacks already read the same initial FSM snapshot.
        gate = asyncio.Barrier(2)
        reads = 0
        async def snapshot():
            nonlocal reads
            data = self.data.copy()
            reads += 1
            if reads <= 2:
                await asyncio.wait_for(gate.wait(), 2)
            return data
        self.state.get_data.side_effect = snapshot
        await asyncio.gather(self.click(action), self.click(action))

    async def test_card_approvals_use_same_actor_freshness_and_one_use_checks(self):
        from client_confirm import confirmation
        with (patch.object(bot, "hub_call", AsyncMock(return_value={"id": self.key})) as worker,
              patch.object(bot, "show_client_card", AsyncMock())):
            for op, arg in (("speed", "10"), ("budget", "100"), ("device-limit", "1"),
                            ("merge", "b"*20), ("wg-policy", "ref:awg:off")):
                with self.subTest(op=op):
                    worker.reset_mock()
                    self.actor.return_value = 43
                    old = await confirmation(self.state, op, self.key, arg, "first")
                    apply = await confirmation(self.state, op, self.key, arg, "second")
                    await self.click(old)
                    await self.click(apply, 42)
                    await self.click(apply, 45)
                    worker.assert_not_awaited()
                    await self.double_click(apply)
                    await self.click(apply)
                    worker.assert_awaited_once_with(op, self.key, arg, "second")
            with patch("client_confirm.TTL", -1):
                expired = await confirmation(self.state, "budget", self.key, "100", "old")
            await self.click(expired)
            self.assertIn("устарело", self.text)
            self.assertEqual(worker.await_count, 1)

    async def test_device_navigation_preserves_page_and_offers_only_possible_repairs(self):
        card = self.read("show", self.key)
        devices = {f"{i:012x}": dict(label=f"Phone {i}", profile_count=0) for i in range(13)}
        card.update(devices=devices)
        phone = devices[f"{12:012x}"]
        with patch.object(bot.registry_reader, "snapshot", return_value=card):
            path = "hub:devices:" + self.key + ":1"
            target = (await self.click(path))["Phone 12"]
            current = await self.click(target)
            self.assertEqual(current[BACK], path)
            self.assertEqual((await self.click(current["Переименовать"]))[BACK], target)
            phone["pending"] = True
            self.assertEqual(set(await self.click(target)), {BACK, "Проверить выпуск"})
            phone.update(pending=False, profile_count=1)
            self.assertEqual(set(await self.click(target)), {BACK, "Отвязать отсутствующие записи", "Переименовать"})
            phone.update(profile_count=0)
            card["access"] = dict(paused=True, until=0)
            self.assertNotIn("➕ Добавить протокол устройству", await self.click(target))
        self.assertFalse(self.calls)

    def test_existing_profile_names_remain_readable_when_no_longer_valid_for_creation(self):
        import az_console_common
        from client_card import can_add_profile
        self.assertTrue(bot.NAME_RE.fullmatch("-legacy"))
        for name, valid in (("-legacy", False), ("old-client", True), ("_office", True), ("x"*33, False)):
            card = {"names": [name]}
            self.assertEqual(bool(bot.creation_flow().name_re.fullmatch(name)), valid)
            self.assertEqual(can_add_profile(card, ""), valid)
            self.assertEqual(az_console_common.can_add_profile(card), valid)

    async def test_device_only_card_offers_cleanup_instead_of_dead_ends(self):
        card = self.read("show", self.key)
        card.update(profiles=[], names=[], missing=1, devices={"abc": {"label": "Телефон"}})
        card["connections"]["rows"] = []
        with patch.object(bot.registry_reader, "snapshot", return_value=card):
            buttons = await self.click(self.card)
            self.assertFalse({"🔐 Режимы доступа", "🔌 Подключения", "📁 Профили и файлы",
                              "📱 Приложения", "🔗 Выдать доступ"} & buttons.keys())
            self.assertIn("📱 Устройства · 1", buttons)
            self.assertIn("Отвязать отсутствующие профили", await self.click(buttons["⚙️ Управление клиентом"]))
            self.assertEqual((await self.click(self.matrix))[BACK], self.card)
            self.assertIn("Нет подключений", self.text)
        self.assertFalse(self.calls)

    async def test_old_reader_retains_global_mode_editor_and_confirm_destination(self):
        card = self.read("show", self.key)
        del card["connections"]
        with patch.object(bot.registry_reader, "snapshot", return_value=card):
            buttons = await self.click(self.card)
            self.assertNotIn("🔌 Подключения", buttons)
            self.assertIn("🔌 Протоколы", buttons)
            modes = await self.click(buttons["🔐 Режимы доступа"])
            plan = await self.click(modes["Отключить полный VPN"])
            self.assertEqual(plan[BACK], "hub:modes:" + self.key)
            saved = await self.click(plan[APPLY])
            self.assertIn("Режимы доступа", self.text)
            self.assertEqual(saved[BACK], self.card)
            self.assertEqual(self.calls[-1][3], "mode-vpn-off")

    def test_my_distinguishes_proxy_only_access_from_a_paused_card(self):
        data = dict(name="alex", budget={}, handle="1" * 20, disabled=[], until=0, paused=False,
                    speed=dict(down=0, up=0), devices=[], device_limit=0, traffic={}, page=True, mtproxy="a" * 20,
                    profiles=[dict(label="VLESS", service="vless", modes=["az", "vpn"],
                                   disabled_modes=["az", "vpn"])])
        text, rows = client_portal._card(data, "card", 0)
        self.assertIn("Доступен только прокси для Telegram", text)
        self.assertNotIn("приостановлен", text)
        actions = {action.split(":")[1] for row in rows for _, action in row if action.startswith("mine:")}
        self.assertTrue({"mt", "page"} <= actions)
        self.assertTrue({"files", "connect"}.isdisjoint(actions))
        _, current = client_portal._card(dict(data, page_proxy=True, guide=[]), "card", 0)
        self.assertEqual(rows, current)
        _, narrow = client_portal._card(dict(data, page_proxy=False, guide=[]), "card", 0)
        self.assertIn("🚀 Подключиться", dict(btn for row in narrow for btn in row))
        self.assertIn("Доступ приостановлен", client_portal._card(dict(data, mtproxy=""), "card", 0)[0])

    def test_my_shows_profile_grants_instead_of_the_previous_global_rule(self):
        profile = dict(label="VLESS", service="vless", modes=["az", "vpn"], disabled_modes=["az"])
        text, rows = client_portal._card(dict(name="alex", budget={}, handle="1" * 20,
            disabled=["vpn"], profiles=[profile]), "profiles", 0)
        self.assertIn("⏸ VLESS · AntiZapret", text)
        self.assertIn("✅ VLESS · Полный VPN", text)
        self.assertFalse(any(action.startswith("hub:") for row in rows for _, action in row))


if __name__ == "__main__":
    unittest.main()
