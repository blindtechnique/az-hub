import json
import asyncio
import io
import os
import sqlite3
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
from az_clients import compare, inspect, summary
import az_clients as hub
import awg_stats as stats
import az_geo
import aiogram_stub
aiogram_stub.install()
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bot"))
os.environ.update(AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42")
import awg_bot as bot


class Inventory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def put(self, name, content):
        path = self.root / "etc" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def snapshot(self):
        return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.rglob("*") if p.is_file()}

    def call(self, *args):
        return hub.request(self.root, *args)

    def apply(self, op, key, arg=""):
        plan = self.call(op, key, arg)
        return self.call(op, key, arg, plan["confirm"])

    def pair(self):
        self.put("wireguard/antizapret.conf", "# Client = alex\n[Peer]\nPublicKey = key1\n")
        self.put("antizapret-vless/state.json", json.dumps(dict(users=dict(
            alex=dict(az="a", vpn="b", expires=0, quota=dict(limit=1234))))))
        return self.call("list")["clients"]

    def test_confirm_merge_publish_detach_and_reissue(self):
        a, b = self.pair()
        before = self.snapshot()
        plan = self.call("merge", a["id"], b["id"])
        self.assertEqual(before, self.snapshot())
        self.apply("describe", b["id"], "private")
        with self.assertRaises(ValueError):
            self.call("merge", a["id"], b["id"], plan["confirm"])
        self.apply("merge", a["id"], b["id"])
        item, = self.call("list")["clients"]
        self.assertEqual(item["description"], "private")
        self.assertFalse(item["public"])
        key = item["id"]
        old = self.call("publish", key)
        self.apply("publish", key)
        item = self.call("show", key)
        vl = next(r for r in item["profiles"] if r["source"] == "vless")
        self.assertEqual(item["public"], [vl["ref"]])
        self.apply("hide", key)
        with self.assertRaises(ValueError):
            self.call("publish", key, "", old["confirm"])
        self.apply("publish", key)
        self.apply("describe", key, "new private text")
        self.assertFalse(self.call("show", key)["public"])
        self.apply("detach", key, vl["ref"])
        self.assertEqual(len(self.call("list")["clients"]), 2)
        self.assertEqual((self.root / hub.STORE).stat().st_mode & 0o777, 0o600)
        self.assertTrue(before.items() <= self.snapshot().items())
        self.put("wireguard/antizapret.conf", "# Client = alex\n[Peer]\nPublicKey = new\n")
        self.assertFalse(any(c["description"] for c in self.call("list")["clients"]))

    def test_shared_address_choice_requires_separate_confirmation(self):
        async def exercise():
            state, data = AsyncMock(), {}
            state.update_data.side_effect = lambda **kw: data.update(kw)
            state.get_data.side_effect = lambda: dict(data)
            state.clear.side_effect = data.clear
            c = SimpleNamespace(message=AsyncMock())
            opts = dict(shared=True, options={"a":"alex · WireGuard"})
            plan = dict(confirm="rotate", keep_confirm="keep", replacing=True, labels=["WireGuard"], description="")
            result = dict(url="https://example.org/connect/test", name="alex")
            for mode, op, digest in (("new","share","rotate"), ("keep","share-keep","keep")):
                with patch.object(bot, "hub_call", AsyncMock(side_effect=[opts,opts,opts,plan,result])) as call, \
                     patch.object(bot, "show", AsyncMock()) as show, \
                     patch.object(bot.vless_delivery,"send_link",AsyncMock()) as send, \
                     patch.object(bot,"main_menu",return_value=None), patch.object(bot,"menu_header",return_value="menu"):
                    for action in ("choose:id", "toggle:id:a", "issue:id"):
                        await bot.hub_menu(c,state,action)
                    nonce = data["share_address"][0]
                    self.assertNotIn("hub_pending",data)
                    with self.assertRaises(ValueError):
                        await bot.hub_menu(c,state,"address:stale:keep")
                    await bot.hub_menu(c,state,f"address:{nonce}:{mode}")
                    if mode == "keep":
                        self.assertIn("Все, у кого есть прежняя ссылка",show.await_args.args[1])
                    self.assertEqual(data["hub_pending"][2:],(op,"id","a",digest))
                    send.assert_not_awaited()
                    with self.assertRaises(ValueError):
                        await bot.hub_menu(c,state,f"address:{nonce}:{mode}")
                    await bot.hub_menu(c,state,"apply:"+data["hub_pending"][0])
                    call.assert_awaited_with(op,"id","a",digest)
                    send.assert_awaited_once()
        asyncio.run(exercise())

    def test_page_scope_choices_are_per_profile_and_skip_redundant_controls(self):
        opts = dict(shared=True, current=["alex · VLESS · Полный VPN"], visible=[],
                    options={"a":"alex · AZ","b":"alex · VPN","c":"alex · AWG","d":"second · AZ"},
                    vless_groups=[["a","b"]], awg_options=["c"], awg_allowed={"c":["amnezia"]})
        async def exercise():
            with (patch.object(bot, "hub_script", return_value=Path(__file__)),
                  patch.object(bot, "hub_call", AsyncMock(return_value=opts)) as call,
                  patch.object(bot, "show", AsyncMock()) as show):
                buttons, data, click, _ = self.navigation(show)
                text = await click("hub:sharing:id")
                self.assertNotIn("Полный VPN", text)
                self.assertNotIn("Отправить ссылку и QR", buttons)
                self.assertIn("Отозвать общую ссылку", buttons)
                await click(buttons["Выбрать протоколы для страницы"])
                for key in ("a", "c", "d", "b"):
                    await click("hub:toggle:id:" + key)
                self.assertEqual(data["share_selection"][1], ["c", "d", "b"])
                self.assertFalse(any(v.startswith("hub:awgapps:") for v in buttons.values()))
                del opts["options"]["b"]
                text = await click(buttons["Проверить выбор · 3"])
                self.assertIn("Профили изменились", text)
                self.assertTrue(all(entry.args[0] == "options" for entry in call.await_args_list))
        asyncio.run(exercise())

    def test_published_selection_does_not_override_another_administrator(self):
        opts = dict(shared=True, current=[], visible=[], options={"a":"x", "b":"x", "c":"z"},
                    selected=["a", "missing"], vless_groups=[["a","b"]], selection_revision="r1")
        self.assertEqual(bot.client_sharing.page_selection(opts, ["a", "b", "c"]), ["a", "c"])

        async def exercise():
            with (patch.object(bot, "hub_script", return_value=Path(__file__)),
                  patch.object(bot, "hub_call", AsyncMock(return_value=opts)) as call,
                  patch.object(bot, "show", AsyncMock()) as show):
                buttons, data, click, _ = self.navigation(show)
                await click("hub:choose:id")
                self.assertEqual(data["share_selection"][1], ["a"])
                opts.update(selection_revision="r2", selected=["c"])
                self.assertIn("Профили изменились", await click(buttons["Проверить выбор · 1"]))
                self.assertTrue(all(entry.args[0] == "options" for entry in call.await_args_list))
        asyncio.run(exercise())

    def test_shared_page_selection_and_delivery(self):
        async def exercise():
            state = AsyncMock()
            data = {}
            async def store(**kw):
                data.update(kw)
            state.update_data.side_effect = store
            state.get_data.side_effect = lambda: dict(data)
            state.clear.side_effect = data.clear
            c = SimpleNamespace(message=AsyncMock())
            opts = dict(shared=False,options={"a":"alex · AmneziaWG 3.1","b":"alex · VPN"},awg_options=["a"])
            plan = dict(confirm="digest",labels=["WireGuard"],description="",replacing=False)
            result = {"url":"https://example.org/page", "name":"alex"}
            with patch.object(bot,"hub_call",AsyncMock(side_effect=[opts,opts,opts,opts,plan,result,result])) as call, \
                 patch.object(bot,"show",AsyncMock()), patch.object(bot.vless_delivery,"send_link",AsyncMock()) as link, \
                 patch.object(bot,"main_menu",return_value=None), patch.object(bot,"menu_header",return_value="menu"):
                await bot.hub_menu(c,state,"sharing:id")
                self.assertEqual(data["share_selection"][1],[])
                await bot.hub_menu(c,state,"toggle:id:a")
                await bot.hub_menu(c,state,"awgapps:id:amnezia")
                await bot.hub_menu(c,state,"issue:id")
                call.assert_awaited_with("share","id","a:amnezia")
                link.assert_not_called()
                await bot.hub_menu(c,state,"apply:"+data["hub_pending"][0])
                call.assert_awaited_with("share","id","a:amnezia","digest")
                link.assert_awaited_once_with(c.message,"page","Страница подключения · alex",result["url"])
                c.message.delete.assert_awaited_once()
                c.message.answer.assert_awaited_once()
                self.assertNotIn("hub_pending",data)
                await bot.hub_menu(c,state,"link:id")
                link.assert_awaited_with(c.message,"page","Страница подключения · alex",result["url"])
                self.assertEqual(c.message.delete.await_count,2)
                self.assertEqual(c.message.answer.await_count,2)
        asyncio.run(exercise())

    def test_wg_profile_delivery_flow(self):
        import test_hub_share
        fixture = test_hub_share.Grants()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        token = fixture.issue()
        card, = fixture.cards()
        key, ref = card["id"], card["profiles"][0]["ref"][:20]
        download = fixture.page(token)["bundles"][0]["file"]
        async def exercise():
            state, data = AsyncMock(), {}
            state.get_data.side_effect = lambda: dict(data)
            state.clear.side_effect = data.clear
            state.update_data.side_effect = lambda **kw:data.update(kw)
            async def call(*args):
                return hub.request(fixture.root,*args)
            cb = SimpleNamespace(message=AsyncMock())
            with patch.object(bot,"hub_call",call),patch.object(bot,"show",AsyncMock()) as show:
                async def click(action):
                    await bot.hub_menu(cb,state,action)
                    return {b.text:b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row}
                buttons = await click(f"open:{key}:{ref}")
                admin_button = buttons["📥 Скачать конфиг"]
                self.assertNotIn("Выбор приложений для клиента", buttons)
                # The editor moved to Applications. Already sent buttons still work.
                settings = f"wg:{key}:{ref}"
                buttons = await click(settings)
                self.assertIn("✅ WireGuard",buttons)
                buttons = await click(buttons["✅ Скачивание .conf и QR"].removeprefix("hub:"))
                buttons = await click(buttons["Сохранить"].removeprefix("hub:"))
                self.assertTrue(fixture.get(download))
                buttons = await click(buttons["Подтвердить"].removeprefix("hub:"))
                self.assertEqual(buttons["📥 Скачать конфиг"],admin_button)
                self.assertIsNone(fixture.get(download))
                sent = []
                async def document(chat, path, **kwargs):
                    self.assertFalse(kwargs["protect_content"])
                    sent.append(Path(path).read_bytes())
                with (patch.object(bot,"is_admin",return_value=True), patch.object(bot,"hub_script",return_value=Path(__file__)),
                      patch.object(bot.bot,"send_document",document), patch.object(bot.profile_files,"FSInputFile",Path),
                      patch.object(bot.profile_files.ProfileDelivery,"_deliver_vanilla_wg",AsyncMock()) as awg):
                    await bot.send_vanilla_wg_files(42,"alex")
                    self.assertEqual(sent,[fixture.wg.read_bytes()])
                    awg.assert_awaited_once_with(42,"alex")
                await click(settings)
                self.assertIn("▫️ Скачивание .conf и QR",
                              [b.text for row in show.await_args.args[2].inline_keyboard for b in row])
        asyncio.run(exercise())

    def test_page_incy_shortcut_and_profile_settings_navigation(self):
        import test_incy
        lab = test_incy.Incy()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        lab.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://example.org/connect")))
        lab.put("etc/antizapret-vless/active.json", json.dumps({"boot":test_incy.feed.boot_id()}))
        lab.user.update(page_apps=["happ"], page_json=False)
        lab.build()
        key = lab.lab.id
        url = lab.lab.issue(lab.awg+","+lab.az+":amnezia")
        ref = next(r["ref"] for r in lab.call("show")["profiles"] if r.get("wg_delivery"))
        lab.apply("wg-policy",ref+":amnezia:on")
        before = (lab.root / hub.STORE).read_bytes()

        async def exercise():
            with (patch.object(bot, "hub_script", return_value=Path(__file__)),
                  patch.object(bot, "hub_call", AsyncMock(side_effect=lambda *a: hub.request(lab.root, *a))),
                  patch.object(bot, "show", AsyncMock()) as show,
                  patch.object(bot, "vl_call", AsyncMock(return_value={
                      "alex":dict(page_policy=(["happ"],False), native_apps=True, hwid=False)}))):
                buttons, data, click, _ = self.navigation(show)
                await click("hub:sharing:"+key+":give")
                self.assertNotIn("📱 Приложения", buttons)
                self.assertNotIn("Добавить AWG в подписку INCY", buttons)
                self.assertNotIn("Изменить подключения", buttons)
                apps = "hub:apps:"+key+":card"
                await click(apps)
                shortcut = buttons["Добавить AWG в подписку INCY"]
                self.assertLessEqual(len(shortcut.encode()),64)
                await click(next(v for k,v in buttons.items() if "VLESS" in k))
                self.assertEqual(buttons["⬅️ Назад"], apps)
                await click(buttons["▫️ Скачивание JSON"])
                self.assertEqual(buttons["⬅️ Назад"], apps)
                await click(buttons["⬅️ Назад"])
                text = await click(shortcut)
                self.assertIn("Добавить AWG в подписку INCY?", text)
                self.assertEqual(buttons["⬅️ Назад"], apps)
                self.assertIn(".conf", text)
                self.assertIn("в /my не изменятся", text)
                self.assertNotIn("Полный VPN", text)
                cancelled = buttons["Подтвердить в течение 2 минут"]
                await click(buttons["⬅️ Назад"])
                await click(cancelled)
                self.assertEqual((lab.root / hub.STORE).read_bytes(), before)
                await click(shortcut)
                apply = buttons["Подтвердить в течение 2 минут"]
                text = await click(apply)
                self.assertIn("📱", text)
                self.assertIn("Приложения", text)
                self.assertIn("VLESS и AWG", text)
                self.assertNotIn("Добавить AWG в подписку INCY", buttons)
                self.assertNotIn("Отправить ссылку и QR", buttons)
                self.assertEqual(buttons["⬅️ Назад"], "hub:matrix:" + key)
                await click(next(v for v in buttons.values() if v.startswith("hub:app:" + key + ":" + ref[:20])))
                self.assertIn("✅ INCY", buttons)
                self.assertEqual(buttons["⬅️ Назад"], apps)
                self.assertTrue(lab.call("link")["url"].endswith(url))
                policy = lab.call("wg-policy", ref)
                self.assertEqual(policy["apps"], ["amnezia", "incy"])
                self.assertEqual(policy["published"], ["amnezia", "incy"])
                self.assertTrue(policy["conf"])
                original = (lab.root / hub.STORE).read_bytes()
                await click(apply)
                await click(shortcut)
                self.assertEqual((lab.root / hub.STORE).read_bytes(), original)
        asyncio.run(exercise())

    def test_page_menu_merged_card_missing_peer_and_capped_awg_link(self):
        import test_hub_share
        fixture = test_hub_share.Grants()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://example.org/connect")))
        vpn = fixture.put("etc/wireguard/vpn.conf", fixture.server.read_text())
        fixture.put("root/antizapret/client/wireguard/vpn/vpn-alex.conf", fixture.raw)
        fixture.put("etc/amnezia/amneziawg/obfuscation3.env", "AWG_RandomTrailers=on\n")
        fixture.put("etc/amnezia/amneziawg/antizapret-awg3.conf", "[Peer]\n# alex\nPublicKey = " + fixture.pub + "\n")
        raw = fixture.raw.replace("[Peer]", "S3 = 15\nS4 = 20\nRandomTrailers = true\n[Peer]\n"
                                  "Endpoint = vpn.example:444\nPublicKey = " + fixture.pub)
        conf = fixture.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf", raw)
        for card in fixture.cards():
            if card["id"] != fixture.id:
                fixture.apply("merge", card["id"])
        key = fixture.id
        token = fixture.issue()
        vpn.unlink()
        card, = fixture.cards()
        self.assertEqual((card["missing"], len(card["profiles"])), (1, 2))
        ref = next(r["ref"] for r in card["profiles"] if r["service"] == "antizapret3")

        def resolve(value):
            return test_hub_share.share.resolve(fixture.root, value, standalone=True)

        def bundles():
            return json.loads(resolve(token)[1])["bundles"]

        original = next(row for row in bundles() if row.get("amnezia"))
        wg_file = next(row["file"] for row in bundles() if not row.get("amnezia"))

        async def exercise():
            cb = SimpleNamespace(message=AsyncMock())
            state, data = AsyncMock(), {}
            state.get_data.side_effect = data.copy
            state.clear.side_effect = data.clear
            state.update_data.side_effect = lambda **kw: data.update(kw)
            # Start on a worker that still exposes the legacy narrow page editor.
            legacy = True
            def worker(*args):
                result = hub.request(fixture.root, *args)
                if legacy and args[0] == "options":
                    result.pop("card_page", None)
                return result
            with (patch.object(bot, "hub_call", AsyncMock(side_effect=worker)),
                  patch.object(bot, "show", AsyncMock()) as display):
                async def click(action):
                    await bot.hub_menu(cb, state, action.removeprefix("hub:"))
                    rows = display.await_args.args[2].inline_keyboard
                    return {b.text: b.callback_data for row in rows for b in row}

                buttons = await click("sharing:" + key)
                self.assertIn("Что видит клиент", display.await_args.args[1])
                buttons = await click(buttons["📱 Приложения"])
                self.assertEqual(buttons["⬅️ Назад"], "hub:sharing:" + key)
                buttons = await click(next(v for v in buttons.values() if v.endswith(ref[:20])))
                self.assertEqual(buttons["⬅️ Назад"], "hub:apps:" + key)
                buttons = await click(buttons["⬅️ Назад"])
                buttons = await click(buttons["⬅️ Назад"])
                buttons = await click(buttons["Изменить подключения"])
                self.assertEqual(buttons["⬅️ Назад"], "hub:sharing:" + key)
                self.assertEqual(sum(v.startswith("hub:toggle:") for v in buttons.values()), 2)
                self.assertFalse(any("Полный VPN" in label for label in buttons))
                self.assertEqual(sum(label.startswith("☑ ") for label in buttons), 2)
                self.assertIn("INCY", display.await_args.args[1])
                self.assertTrue(fixture.call("link")["url"].endswith(token))
                buttons = await click(next(v for label, v in buttons.items() if "WireGuard" in label))
                self.assertFalse(any(action.startswith("hub:awgapps:") for action in buttons.values()))
                buttons = await click(buttons["Проверить выбор · 1"])
                self.assertIn("🔗 Сохранить прежнюю ссылку", buttons)
                buttons = await click(buttons["🔄 Создать новую ссылку"])
                stale = buttons["Подтвердить в течение 2 минут"]
                self.assertIn("Прежняя общая страница", display.await_args.args[1])
                profile = f"hub:open:{key}:{ref[:20]}"
                buttons = await click(profile)
                admin_button = buttons["📥 Скачать конфиг"]
                self.assertNotIn("Выбор приложений для клиента", buttons)
                apps = "hub:apps:" + key + ":card"
                buttons = await click(apps)
                buttons = await click(next(v for v in buttons.values() if v.startswith(f"hub:app:{key}:{ref[:20]}")))
                self.assertEqual(buttons["⬅️ Назад"], apps)
                self.assertIn("✅ INCY", buttons)
                buttons = await click(buttons["✅ AmneziaWG"])
                buttons = await click(buttons["✅ Скачивание .conf и QR"])
                self.assertIn("✅ INCY", buttons)
                buttons = await click(buttons["✅ INCY"])
                buttons = await click(buttons["Сохранить"])
                current = buttons["Подтвердить"]
                with self.assertRaisesRegex(ValueError, "устарело"):
                    await click(stale)
                self.assertIsNotNone(resolve(original["file"]))
                buttons = await click(current)
                self.assertEqual(buttons["⬅️ Назад"], "hub:matrix:" + key)
                buttons = await click(profile)
                self.assertEqual(buttons["📥 Скачать конфиг"], admin_button)
                with self.assertRaisesRegex(ValueError, "устарело"):
                    await click(current)
                self.assertTrue(fixture.call("link")["url"].endswith(token))
                updated = next(row for row in bundles() if row.get("amnezia"))
                self.assertEqual(updated["amnezia"], original["amnezia"])
                self.assertFalse(updated["qr"])
                self.assertNotIn("file", updated)
                self.assertIsNone(resolve(original["file"]))
                self.assertIsNotNone(resolve(wg_file))
                self.assertEqual(conf.read_text(), raw)
                buttons = await click("choose:" + key)
                buttons = await click(next(v for label, v in buttons.items() if "WireGuard" in label))
                # Only one representation remains. Show it in the final preview.
                self.assertIn("AWG не входит в подписку", display.await_args.args[1])
                self.assertFalse(any(action.startswith("hub:awgapps:") for action in buttons.values()))
                buttons = await click(buttons["Проверить выбор · 1"])
                buttons = await click(buttons["🔗 Сохранить прежнюю ссылку"])
                self.assertIn("AmneziaVPN", display.await_args.args[1])
                self.assertTrue(data["hub_pending"][4].endswith(":retain"))
                self.assertIn("Все, у кого есть прежняя ссылка", display.await_args.args[1])
                with patch.object(bot.vless_delivery, "send_link", AsyncMock()) as send, \
                     patch.object(bot.vless_delivery, "finish_delivery", AsyncMock()):
                    await click(buttons["Подтвердить в течение 2 минут"])
                    self.assertTrue(send.await_args.args[-1].endswith(token))
                self.assertIsNone(resolve(wg_file))
                kept, = bundles()
                self.assertFalse(kept["qr"])
                self.assertNotIn("file", kept)
                self.assertIn("", kept["amnezia"])
                for download in kept["amnezia"].values():
                    self.assertTrue(resolve(download)[1].startswith(b"vpn://"))
                legacy = False
                start = "hub:sharing:" + key + ":give"
                buttons = await click(start)
                self.assertNotIn("Изменить подключения", buttons)
                self.assertNotIn("📱 Приложения", buttons)
                self.assertIn("Применить настройки клиента", buttons)
                buttons = await click(buttons["Применить настройки клиента"])
                self.assertEqual(buttons["⬅️ Назад"], start)
                self.assertIn("WireGuard", display.await_args.args[1])
                self.assertIn("AmneziaVPN", display.await_args.args[1])
                self.assertEqual(bundles(), [kept])
                buttons = await click(buttons["Подтвердить в течение 2 минут"])
                self.assertEqual(buttons["⬅️ Назад"], "hub:give:" + key)
                self.assertNotIn("Применить настройки клиента", buttons)
                self.assertTrue(fixture.call("link")["url"].endswith(token))
                self.assertTrue(fixture.call("options")["follows_card"])
                self.assertEqual(len(bundles()), 2)
                self.assertFalse(next(b for b in bundles() if b.get("amnezia"))["qr"])
                self.assertIsNone(resolve(original["file"]))
                buttons = await click(apps)
                buttons = await click(next(v for v in buttons.values() if v.startswith(f"hub:app:{key}:{ref[:20]}")))
                buttons = await click(buttons["▫️ INCY"])
                buttons = await click(buttons["Сохранить"])
                self.assertIn("AmneziaVPN → AmneziaVPN, INCY", display.await_args.args[1])
                self.assertFalse(fixture.call("options")["shared_incy_awg"])
                await click(buttons["Подтвердить"])
                self.assertTrue(fixture.call("options")["shared_incy_awg"])
                self.assertTrue(fixture.call("link")["url"].endswith(token))
                self.assertEqual(next(b for b in bundles() if b.get("amnezia")), kept)
                self.assertIsNone(resolve(original["file"]))
                self.assertEqual(conf.read_text(), raw)
        asyncio.run(exercise())

    def test_page_router_permissions_preserve_regular_wg_and_ovpn_downloads(self):
        from test_hub_share import Grants
        lab = Grants()
        lab.setUp()
        self.addCleanup(lab.doCleanups)
        _, ovpn = lab.openvpn_files()
        ovpn.write_text(ovpn.read_text() + "dev tun\nremote vpn.example 1194 udp\n")
        lab.put("root/antizapret/client/openvpn/antizapret-udp/antizapret-alex-udp.ovpn", ovpn.read_text())
        other = next(c["id"] for c in lab.cards() if c["id"] != lab.id)
        lab.apply("merge", other)
        token = lab.issue("card")
        before = lab.page(token)["bundles"]
        downloads = {item["file"]: lab.get(item["file"]) for item in before}
        self.assertEqual({pair[1] for pair in downloads.values()}, {lab.wg.read_bytes(), ovpn.read_bytes()})
        router = next(b["keenetic"] for b in before if b["format"] == "ovpn")
        self.assertIsNotNone(lab.get(router))

        async def exercise():
            with (patch.object(bot, "hub_script", return_value=Path(__file__)),
                  patch.object(bot, "hub_call", AsyncMock(side_effect=lambda *a: hub.request(lab.root, *a))),
                  patch.object(bot, "show", AsyncMock()) as show):
                buttons, _, click, _ = self.navigation(show)
                await click("hub:apps:" + lab.id + ":card")
                await click(buttons["Роутер"])
                await click(buttons["✅ Файлы для роутеров"])
                text = await click(buttons["Сохранить"])
                self.assertIn("все, у кого есть ссылка", text)
                self.assertIsNotNone(lab.get(router))
                await click(buttons["Подтвердить"])
                self.assertIn("Роутер", buttons)
                self.assertEqual(buttons["⬅️ Назад"], "hub:matrix:" + lab.id)
                self.assertIsNone(lab.get(router))
                self.assertTrue(lab.call("link")["url"].endswith(token))
                after = lab.page(token)["bundles"]
                self.assertFalse(any("routers" in b or "keenetic" in b for b in after))
                self.assertEqual({item["file"]: lab.get(item["file"]) for item in after}, downloads)
        asyncio.run(exercise())

    def test_page_menu_cleanup_after_delivery(self):
        async def exercise():
            msg = AsyncMock()
            result = dict(name="alex",url="https://example.org/page")
            msg.delete.side_effect = bot.TelegramBadRequest(method=None,message="too old")
            with patch.object(bot.vless_delivery,"send_link",AsyncMock()) as send, patch.object(bot,"vl_home",AsyncMock()) as home:
                await bot.sharing_panel().deliver(msg,"id",result)
                msg.edit_reply_markup.assert_awaited_once_with(reply_markup=None)
                home.assert_awaited_once_with(msg)
                msg.reset_mock()
                home.reset_mock()
                send.side_effect = RuntimeError("delivery failed")
                with self.assertRaises(RuntimeError):
                    await bot.sharing_panel().deliver(msg,"id",result)
                msg.delete.assert_not_awaited()
                home.assert_not_awaited()
        asyncio.run(exercise())

    def test_card_traffic_matches_credentials(self):
        a, b = self.pair()
        self.apply("merge", a["id"], b["id"])
        item = self.call("show", a["id"])
        vl = next(r for r in item["profiles"] if r["source"] == "vless")
        with sqlite3.connect(self.root / hub.STORE.parent / "stats.db") as db:
            db.executescript(stats.SCHEMA)
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('key1',10,20),('stale',500,500)")
            db.execute("INSERT INTO vless_daily VALUES(?, 'az','20260101',11,22,0)", (vl["traffic_id"],))
        item = self.call("show", a["id"])
        self.assertEqual(sum(r["total"] for r in item["traffic"].values()), 63)

    def test_hub_navigation(self):
        with patch.multiple(bot, SERVICES_ENV=str(self.put("services.env","LAYER2=1\nLAYER3=1\n")),
                            VLESS=sys.executable, hub_script=lambda: Path(hub.__file__),
                            primary_version=lambda:"3.1", page_enabled=lambda legacy=True:True,
                            standalone_vless=lambda:False, kb=lambda rows:rows):
            menu = bot.main_menu()
            self.assertEqual([[label for label, _ in row] for row in menu], [
                ["👥 Клиенты"], ["🩺 Диагностика", "📊 Отчёты"], ["🧩 Компоненты", "⚙️ Настройки"],
                ["🖥 Обслуживание"], ["⌨️ Показать клавиатуру"]])
            self.assertEqual(menu[-1], [("⌨️ Показать клавиатуру", "menu:keyboard")])
            with patch.object(bot, "manager", return_value=False):
                limited = bot.main_menu(43)
            self.assertEqual(limited[-1], menu[-1])
            self.assertEqual([action for row in limited for _, action in row], [
                "clients:menu", "doctor:run", "menu:reports", "component:list",
                "menu:settings", "menu:service", "menu:keyboard"])
            with patch.object(bot,"show",AsyncMock()) as show, patch.object(bot.bot_components, "kb", lambda rows: rows):
                owner = SimpleNamespace(id=42, type="private")
                cb = SimpleNamespace(message=SimpleNamespace(chat=owner), from_user=owner, answer=AsyncMock())
                for key, expected in (("component:2","reconf:preset:2"), ("component:3","reconf3:preset"),
                                      ("component:page","style:menu"), ("component:list","component:page")):
                    cb.data = key
                    asyncio.run(bot.on_cb(cb, AsyncMock()))
                    self.assertIn(expected,str(show.await_args.args[2]))
                    if key == "component:page":
                        self.assertIn("«Выдать доступ»", show.await_args.args[1])
                        self.assertNotIn("clients:menu", str(show.await_args.args[2]))
                    self.assertEqual(show.await_args.args[2][-1], bot.back("menu:main" if key=="component:list" else "component:list"))
            self.put("services.env","LAYER2=0\nLAYER3=1\n")
            self.assertNotIn("component:2",str(bot.component_inventory().buttons()))

    def test_first_profile_type_name_protocol_term(self):
        async def exercise():
            state, data = AsyncMock(), {}
            state.update_data.side_effect = lambda **kw:data.update(kw)
            state.get_data.side_effect = lambda:dict(data)
            state.clear.side_effect = data.clear
            message = AsyncMock()
            message.text = "first"
            c = SimpleNamespace(message=message, from_user=SimpleNamespace(id=bot.OWNER))
            term = []
            async def call(op,*args):
                if op=="list":
                    return dict(clients=([dict(id="abc",name="first",names=["first"],missing=0,
                        profiles=[dict(name="first",service="vless")])] if create.await_count else []))
                self.assertEqual(op,"access")
                term.append(args[1])
                return dict(confirm="yes")
            with patch.object(bot,"hub_call",side_effect=call), patch.object(bot,"show",AsyncMock()) as show, \
                 patch.object(bot,"private_admin",return_value=True), patch.object(bot,"installed_profiles",return_value={"vless":"VLESS"}), \
                 patch.object(bot,"attach_create",AsyncMock()) as create, patch.object(bot,"deliver_new_vless",AsyncMock()) as deliver:
                await bot.hub_menu(c,state,"new")
                self.assertIn("доступ",show.await_args.args[1])
                await bot.hub_menu(c,state,"begin:temporary")
                await bot.hub_input(message,state)
                for field,value in (("service","vless"),("term","1h"),("confirmed",True)):
                    token = next(k for k,v in data["creation"]["actions"].items() if v.get(field)==value)
                    await bot.hub_menu(c,state,"create:"+token)
                create.assert_awaited_once_with("first","vless","default","0")
                self.assertEqual(term,["temporary:1h"]*2)
                deliver.assert_awaited_once()
                await bot.hub_menu(c,state,"begin:permanent")
                await bot.hub_input(message,state)
                self.assertIn("уже есть",message.answer.await_args.args[0])
                create.assert_awaited_once()
        asyncio.run(exercise())

    def test_creation_back_and_stale_buttons_never_issue_credentials(self):
        async def exercise():
            state, data = AsyncMock(), {}
            state.update_data.side_effect = lambda **kw: data.update(kw)
            state.get_data.side_effect = lambda: dict(data)
            state.clear.side_effect = data.clear
            message = AsyncMock()
            message.text = "demo"
            event = SimpleNamespace(message=message)
            with patch.object(bot, "private_admin", return_value=True), \
                    patch.object(bot, "hub_call", AsyncMock(return_value={"clients": []})), \
                    patch.object(bot, "installed_profiles", return_value={"ovpn": "OpenVPN"}), \
                    patch.object(bot, "attach_create", AsyncMock()) as create, \
                    patch.object(bot, "show", AsyncMock()) as show:
                def buttons(markup):
                    return {b.text: b.callback_data for row in markup.inline_keyboard for b in row}

                async def click(action):
                    self.assertTrue(action.startswith("hub:"))
                    await bot.hub_menu(event, state, action[4:])
                    return buttons(show.await_args.args[2])

                start = await click("hub:new")
                self.assertEqual(start["⬅️ Назад"], "clients:menu")
                name = await click(start["♾ Постоянный"])
                self.assertEqual(name["⬅️ Назад"], "hub:new")
                await bot.hub_input(message, state)
                choose = buttons(message.answer.await_args.kwargs["reply_markup"])
                cert = await click(choose["OpenVPN"])
                confirm = await click(cert["10 лет"])
                stale = confirm["✅ Создать"]
                name = await click(confirm["⬅️ Назад"])
                self.assertEqual(await click(name["⬅️ Назад"]), start)
                with self.assertRaisesRegex(ValueError, "устарел"):
                    await click(stale)
                create.assert_not_awaited()
        asyncio.run(exercise())

    def test_slow_awg_read_leaves_menu_responsive(self):
        import threading
        async def exercise():
            started = asyncio.Event()
            release = threading.Event()
            loop = asyncio.get_running_loop()
            def slow(*args, **kwargs):
                loop.call_soon_threadsafe(started.set)
                if not release.wait(5):
                    raise AssertionError("slow command blocked the event loop")
                return 0,"ok",""
            def cb(owner, action):
                return SimpleNamespace(message=SimpleNamespace(chat=SimpleNamespace(id=owner)),
                                       data=action, answer=AsyncMock())
            with patch.object(bot,"run",slow), patch.object(bot,"show",AsyncMock()) as show, \
                 patch.object(bot.archives,"drop_restore"), patch.object(bot,"is_admin",return_value=True), \
                 patch.object(bot,"menu_header",return_value="menu"), patch.object(bot,"main_menu"):
                task = asyncio.create_task(bot.on_cb(cb(42,"obf:show"), AsyncMock()))
                try:
                    await asyncio.wait_for(started.wait(), 3)
                    await bot.on_cb(cb(43,"menu:main"), AsyncMock())
                    self.assertEqual(show.await_args.args[1],"menu")
                    self.assertFalse(task.done())
                finally:
                    release.set()
                    await task
        asyncio.run(exercise())

    def navigation(self, show):
        data, state = {}, AsyncMock()
        state.get_data.side_effect = lambda: dict(data)
        state.update_data.side_effect = lambda **kw: data.update(kw)
        state.clear.side_effect = data.clear
        sender = SimpleNamespace(id=42)
        message = SimpleNamespace(chat=SimpleNamespace(id=42, type="private"), from_user=sender,
                                  message_id=100, answer=AsyncMock())
        callback = SimpleNamespace(message=message, from_user=sender, answer=AsyncMock())
        buttons = {}

        def screen(text, markup):
            buttons.clear()
            buttons.update((b.text, b.callback_data) for row in markup.inline_keyboard for b in row)
            return text

        async def click(action):
            callback.data = action
            show.reset_mock()
            await bot.on_cb(callback, state)
            _, text, markup = show.await_args.args
            return screen(text, markup)

        async def enter(value):
            message.text = value
            message.answer.return_value = SimpleNamespace(chat=message.chat, message_id=message.message_id + 2)
            await bot.hub_input(message, state)
            message.message_id = message.answer.return_value.message_id
            reply = message.answer.await_args
            return screen(reply.args[0], reply.kwargs["reply_markup"])
        return buttons, data, click, enter

    def test_search_navigation_and_return_after_client_changes(self):
        names = [f"office{i:02}" for i in range(13)] + ["guest"]
        self.put("wireguard/antizapret.conf", "".join(
            f"# Client = {n}\n[Peer]\nPublicKey = key-{n}\n" for n in names))
        dest = self.root / hub.STORE.parent
        dest.mkdir(parents=True)
        with sqlite3.connect(dest / "stats.db") as db:
            db.executescript(stats.SCHEMA)
        key = next(x["id"] for x in self.call("list")["clients"] if x["name"] == "office12")

        async def exercise(show):
            buttons, data, click, enter = self.navigation(show)
            await click("clients:menu")
            await click(buttons["🔍 Найти"])
            self.assertIn("Результаты поиска", await enter(" OfFiCe "))
            self.assertNotIn("guest", buttons)
            await click(buttons["➡️"])
            self.assertEqual(buttons["office12"], "hub:card:" + key)
            await click(buttons["office12"])
            self.assertNotIn("🔐 Режимы доступа", buttons)
            await click(buttons["🔌 Подключения"])
            await click(buttons["✅ WG / 1.5 · AZ"])
            await click(buttons["Проверить изменения · 1"])
            await click(buttons["⬅️ Назад"])
            self.assertNotIn("connection_rules", self.call("show", key))
            await click(buttons["Проверить изменения · 1"])
            await click(buttons["Подтвердить в течение 2 минут"])
            self.assertEqual(self.call("show", key)["connection_rules"], {"wg": {"az": False}})
            await click(buttons["⏸ WG / 1.5 · AZ"])
            await click(buttons["Проверить изменения · 1"])
            await click(buttons["Подтвердить в течение 2 минут"])
            await click(buttons["⬅️ Назад"])
            for label, custom, value in (("📅 Срок ·", "Другой срок или дата", "31.12.2090"),
                                         ("📦 Трафик ·", "Свой объём", "12,5")):
                await click(buttons["📅 Срок и лимиты"])
                await click(next(v for t, v in buttons.items() if t.startswith(label)))
                await click(buttons[custom])
                await click(buttons["⬅️ Назад"])
                await click(buttons[custom])
                await enter(value)
                await click(buttons["⬅️ Назад"])
                self.assertIn(custom, buttons)
                field = "access" if label == "📅 Срок ·" else "budget"
                self.assertNotIn(field, self.call("show", key))
                self.assertIn("office12", await click(buttons["⬅️ Назад"]))
                self.assertNotIn("hub_pending", data)
                await click(next(v for t, v in buttons.items() if t.startswith(label)))
                await click(buttons[custom])
                await enter(value)
                self.assertIn("office12", await click(buttons["Подтвердить в течение 2 минут"]))
                self.assertEqual(buttons["📅 Срок и лимиты"].split(":")[-1], key)
                self.assertIn("Результаты поиска", await click(buttons["⬅️ К списку"]))
                self.assertIn("2/2", buttons)
                await click(buttons["office12"])
            card = self.call("show", key)
            self.assertEqual(card["budget"]["limit"], 25 * 1024**3 // 2)
            self.assertEqual(time.gmtime(card["access"]["until"]).tm_year, 2091)
            await click(buttons["📅 Срок и лимиты"])
            await click(next(v for t, v in buttons.items() if t.startswith("📦 Трафик ·")))
            await click(buttons["100 ГБ"])
            nonce, _, *args = data["hub_pending"]
            data["hub_pending"] = (nonce, time.monotonic() - 1, *args)
            self.assertIn("устарело", await click(buttons["Подтвердить в течение 2 минут"]))
            self.assertEqual(self.call("show", key)["budget"], card["budget"])
            await click("hub:card:" + key)
            await click(buttons["📅 Срок и лимиты"])
            await click(next(v for t, v in buttons.items() if t.startswith("📦 Трафик ·")))
            await click(buttons["Пополнить"])
            await enter("1,5")
            confirm = buttons["Подтвердить в течение 2 минут"]
            await click(confirm)
            self.assertIn("устарело", await click(confirm))
            self.assertEqual(self.call("show", key)["budget"]["limit"], 14 * 1024**3)
            await click("hub:card:" + key)
            await click(buttons["📅 Срок и лимиты"])
            await click(next(v for t, v in buttons.items() if t.startswith("📦 Трафик ·")))
            await click(buttons["Период"])
            await click(buttons["⬅️ Назад"])
            await click(buttons["Период"])
            await click(buttons["По понедельникам"])
            await click(buttons["Подтвердить в течение 2 минут"])
            await click(buttons["📅 Срок и лимиты"])
            await click(next(v for t, v in buttons.items() if t.startswith("📦 Трафик ·")))
            await click(buttons["После исчерпания"])
            await click(buttons["Своя скорость"])
            await enter("3")
            text = await click(buttons["Подтвердить в течение 2 минут"])
            self.assertIn("3 Мбит/с", text)
            policy = self.call("show",key)["budget"]
            self.assertEqual((policy["period"],policy["throttle"]), ("week",3))
            await click("hub:card:" + key)
            await click(buttons["⬅️ К списку"])
            self.assertIn("2/2", buttons)
            self.assertNotIn("guest", buttons)
            await click(buttons["Сбросить поиск"])
            self.assertIn("1/2", buttons)
            self.assertIn("guest", buttons)

        with patch.object(bot, "hub_script", return_value=Path(__file__)), \
                patch.object(bot, "hub_call", AsyncMock(side_effect=self.call)), \
                patch.object(bot, "show", AsyncMock()) as show:
            asyncio.run(exercise(show))

    def test_common_terms_from_bot(self):
        a,b = self.pair()
        key = a["id"]
        self.apply("merge",key,b["id"])
        async def exercise():
            state = AsyncMock()
            data = {}
            async def store(**kw):
                data.update(kw)
            state.update_data.side_effect = store
            state.get_data.side_effect = lambda: dict(data)
            state.clear.side_effect = data.clear
            c = SimpleNamespace(message=AsyncMock())
            message = SimpleNamespace(text="31.12.2090",answer=AsyncMock())
            with patch.object(bot,"hub_call",AsyncMock(side_effect=self.call)), \
                 patch.object(bot,"show",AsyncMock()), patch.object(bot,"private_admin",return_value=True), \
                 patch.object(bot,"hub_card",AsyncMock(return_value=("card",None))):
                await bot.hub_menu(c,state,"access:"+key)
                await bot.hub_menu(c,state,"access:"+key+":custom")
                await bot.hub_input(message,state)
                self.assertNotIn("access",self.call("show",key))
                await bot.hub_menu(c,state,"apply:"+data["hub_pending"][0])
                self.assertEqual(time.gmtime(self.call("show",key)["access"]["until"]).tm_year,2091)
                for action in ("pause","30","resume","unlimited"):
                    await bot.hub_menu(c,state,"access:"+key+":"+action)
                    await bot.hub_menu(c,state,"apply:"+data["hub_pending"][0])
                    self.assertEqual(hub.closed(self.call("show",key)), action in ("pause","30"))
        asyncio.run(exercise())

    def test_card_reads_presence_concurrently_in_profile_order(self):
        card = self.pair()[0]
        rows = [dict(card["profiles"][0], ref=str(i)) for i in range(7)]
        card = dict(card, profiles=rows)
        active = peak = 0

        async def presence(row, info):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(.001 * (3 - int(row["ref"]) % 3))
            active -= 1
            return row["ref"]

        with patch.object(bot, "card_presence", presence), patch.object(bot, "render_card", return_value=("card", [])) as render:
            asyncio.run(bot.hub_card(card))
        self.assertEqual(peak, 3)
        self.assertEqual(render.call_args.args[1], [row["ref"] for row in rows])

    def test_unresponsive_presence_keeps_history_and_ready_results(self):
        card = self.pair()[0]
        rows = [dict(card["profiles"][0], ref=str(i)) for i in range(2)]
        recent = [{"ip": "192.0.2.1", "seen": 123}]
        card = dict(card, profiles=rows, traffic={"0": {"recent": recent}})
        cancelled = []

        async def presence(row, info):
            if row["ref"] == "1":
                return True, []
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.append(row["ref"])

        with patch.object(bot, "CARD_PRESENCE_TIMEOUT", .04), patch.object(bot, "card_presence", presence), \
                patch.object(bot, "render_card", return_value=("card", [])) as render:
            asyncio.run(bot.hub_card(card))
        self.assertEqual(cancelled, ["0"])
        self.assertEqual(render.call_args.args[1], [(None, recent), (True, [])])

    def test_speed_inherits_by_credential_and_never_by_reused_name(self):
        for mode in ("antizapret", "vpn"):
            self.put("wireguard/" + mode + ".conf", "# Client = one\n[Peer]\nPublicKey = " + mode + "\n")
        a, b = self.call("list")["clients"]
        key, other = a["id"], b["id"]
        self.apply("describe", key, "owner")
        self.apply("describe", other, "second")
        path = self.root / hub.STORE
        entries = hub.load(path)
        entries[key]["speed"] = dict(down=8, up=4)
        entries[other]["speed"] = dict(down=3, up=2)
        hub.save(path, entries)
        with self.assertRaisesRegex(ValueError, "одинаковые лимиты"):
            self.call("merge", key, other)
        del entries[other]["speed"]
        hub.save(path, entries)
        self.assertEqual(self.call("merge", other, key)["speed_policy"], entries[key]["speed"])
        self.apply("merge", other, key)
        self.assertEqual(hub.load(path)[other]["speed"], entries[key]["speed"])
        ref = a["profiles"][0]["ref"]
        self.apply("detach", other, ref)
        self.assertEqual(len(hub.load(path)), 2)
        self.assertTrue(all(g["speed"] == entries[key]["speed"] for g in hub.load(path).values()))
        self.put("wireguard/vpn.conf", "# Client = one\n[Peer]\nPublicKey = replacement\n")
        new = next(c for c in self.call("list")["clients"] if c["profiles"][0]["source"]=="wg/vpn")
        self.assertNotIn(new["id"], hub.load(path))
        with self.assertRaises(ValueError):
            self.call("speed-sync")

    def test_speed_validation_live_keys_and_filter_ownership(self):
        import az_speed as speed
        import az_queues as queues
        for bad in (True, 5, dict(down=0, up=5), dict(down=True, up=5), dict(down=10, up=10001)):
            with self.assertRaises(ValueError):
                speed.policy(bad)
        self.put("wireguard/vpn.conf", "# Client = one\n[Peer]\nPublicKey = A\nAllowedIPs = 10.1.1.1/32\n")
        interfaces = {}
        card, = hub.cards(hub.inspect(self.root, interfaces=interfaces), {}).values()
        with patch.object(queues, "index", return_value=7), patch.object(speed, "run") as call:
            call.return_value = "A\t10.1.1.1/32"
            self.assertEqual(queues.selectors(card, interfaces, {}), [["vpn", 7, 4, "10.1.1.1"]])
            for bad in ("A\t10.1.1.2/32", "B\t10.1.1.1/32", "A\t10.1.1.1/32\nB\t10.1.1.0/24"):
                call.return_value = bad
                with self.assertRaises(ValueError):
                    queues.selectors(card, interfaces, {})
        rule = dict(kind="flower", protocol="ip", chain=0, pref=23001, options=dict(
            handle=1, keys=dict(src_ip="10.1.1.1"), actions=[dict(kind="mirred", mirred_action="redirect",
            direction="egress", to_dev="ifb1", cookie="ours")]))
        entry = dict(pref=23001, proto="ip", to="ifb1", field="src_ip", addr="10.1.1.1", cookie="ours")
        self.assertTrue(queues.matches(rule, entry))
        for change in (dict(cookie="foreign"), dict(to="ifb2"), dict(addr="10.1.1.2"), dict(pref=23002)):
            self.assertFalse(queues.matches(rule, dict(entry, **change)))

    def test_speed_releases_only_verified_filters_on_renamed_calls_link(self):
        import az_queues as queues
        import az_speed as speed

        marker = self.root / "clsact/7"
        marker.parent.mkdir()
        state = self.root / "state"
        for dev, (alias, _) in list(queues.WG_STANDBY.items()):
            for name, ix in ((dev, 21), (alias, 7)):
                (self.root / name).mkdir()
                (self.root / name / "ifindex").write_text(str(ix))
            marker.write_text(dev)
            targets = [[dev, 7, 4, "10.1.1.1"]]
            item = dict(dev=dev, ix=7, dir="ingress", pref=22001, proto="ip", to="ifb1",
                        field="src_ip", addr="10.1.1.1", cookie="ours")
            act = dict(kind="mirred", mirred_action="redirect", direction="egress", to_dev="ifb1", cookie="ours")
            rule = dict(kind="flower", protocol="ip", pref=22001,
                        options=dict(handle=1, keys=dict(src_ip="10.1.1.1"), actions=[act]))
            with (patch.object(queues, "NET", self.root), patch.object(speed, "DIRECTORY", self.root),
                  patch.dict(queues.WG_STANDBY, {dev: (alias, state)}),
                  patch.object(queues, "filters", return_value=[rule]) as filters,
                  patch.object(speed, "run", return_value='[{"kind":"clsact"}]') as run):
                for ix, active in ((21, True), (7, False)):
                    state.write_text(json.dumps(dict(index=ix, switch=active)))
                    with self.assertRaises(ValueError):
                        queues.remove_rules("card", [item], targets)
                state.write_text(json.dumps(dict(index=7, switch=True)))
                with self.assertRaises(ValueError):
                    queues.remove_rules("card", [dict(item, cookie="foreign")], targets)
                run.assert_not_called()
                self.assertEqual(marker.read_text(), dev)
                filters.side_effect = [[rule], [], []]
                queues.remove_rules("card", [item], targets)
                self.assertEqual([a[:5] for a, _ in run.call_args_list if "del" in a], [
                    ("tc", "filter", "del", "dev", alias), ("tc", "qdisc", "del", "dev", alias)])
                self.assertFalse(marker.exists())

    def test_partial_speed_only_selects_verified_peers(self):
        import az_queues as queues
        import az_speed as speed
        for mode, addr in [("vpn", "10.1.1.1"), ("antizapret", "10.2.2.2")]:
            self.put("wireguard/" + mode + ".conf",
                     f"# Client = guest\n[Peer]\nPublicKey = {mode}\nAllowedIPs = {addr}/32\n")
        interfaces = {}
        records = hub.inspect(self.root, interfaces=interfaces)["records"]
        group = dict(refs=[r["ref"] for r in records])
        card = dict(id="a"*20, profiles=records)
        active = next(r for r in records if r["source"] == "wg/vpn")
        expected = [["vpn", 15, 4, "10.1.1.1"]]

        def peers(tool, show, dev, query):
            return "vpn 10.1.1.1/32" if dev == "vpn" else "new 10.2.2.2/32"

        with patch.object(queues, "index", return_value=15), patch.object(speed, "run", side_effect=peers):
            for source in [card, dict(card, profiles=[active], missing=1)]:
                binding, found, partial = queues.live_subset(source, group, interfaces, {})
                self.assertEqual(found, expected)
                self.assertTrue(partial)
                self.assertEqual(speed.identity(binding), speed.identity(card))
                with self.assertRaises(ValueError):
                    queues.selectors(source, interfaces, {})
            archived = hub.fingerprint("awg3/antizapret", "retired")
            mixed = dict(refs=[active["ref"], archived], expired_awg={archived: 1})
            binding, found, partial = queues.live_subset(dict(card, profiles=[active]), mixed, interfaces, {})
            self.assertEqual(found, expected)
            self.assertFalse(partial)
            self.assertEqual({row["ref"] for row in binding["profiles"]}, set(mixed["refs"]))
            live = dict(card, profiles=[active], revision="now")
            self.assertEqual(speed.identity(speed.queue_card(live, mixed)), speed.identity(binding))
            self.assertIs(speed.queue_card(live, dict(mixed, refs=mixed["refs"] + ["e"*64])), live)
            with (patch.object(speed, "binding", return_value=None),
                  patch.object(queues, "provision") as provision, patch("az_access.ensure_timer")):
                args = ({live["id"]: mixed}, interfaces, self.fail)
                plan = speed.change(Path("/"), live, "11/4", "", *args)
                self.assertEqual(plan["profiles"], [active["ref"]])
                speed.change(Path("/"), live, "11/4", plan["confirm"], args[0], interfaces, lambda: None)
                owner, routed, rates = provision.call_args.args
                self.assertEqual(speed.identity(owner), speed.identity(binding))
                self.assertEqual(routed, expected)
                self.assertEqual(rates, (11, 4))
            self.assertEqual(live["profiles"], [active])
            with self.assertRaises(ValueError):
                queues.live_subset(card, dict(refs=[active["ref"], "f"*64]), interfaces, {})
            with self.assertRaises(ValueError):
                queues.live_subset(dict(card, profiles=[], missing=2), group, interfaces, {})

    def test_speed_returning_interface_conflict_preserves_healthy_rules(self):
        import az_queues as queues
        import az_speed as speed
        card = dict(id="c"*20, profiles=[dict(ref="f"*64)])
        kept = ["vpn", 8, 4, "10.1.1.1"]
        added = ["antizapret", 9, 4, "10.2.2.2"]
        initial = dict(profiles=speed.identity(card), selectors=[kept],
                       rules=[dict(dev="vpn", ix=8, addr=kept[-1])])
        with (patch.object(speed, "DIRECTORY", self.root), patch.object(speed, "binding", return_value=True),
              patch.object(speed, "rates"), patch.object(queues, "remove_rules") as cleanup,
              patch.object(queues, "add_rules", side_effect=ValueError("conflict"))):
            path = queues.file(card["id"])
            queues.store(path, initial)
            with self.assertRaises(ValueError):
                queues.update_addresses(card, [kept, added])
            cleanup.assert_called_with(card["id"], [], [added])
            self.assertEqual(json.loads(path.read_bytes()), initial)

    def test_speed_failed_registry_save_restores_kernel(self):
        import az_speed as speed
        key = self.pair()[0]["id"]
        values = [8, 4]
        def write(_, old, new):
            self.assertEqual(tuple(values), old)
            values[:] = new
        with (patch.object(speed, "binding", return_value=("down","up")),
              patch.object(speed, "rates", side_effect=lambda _: tuple(values)),
              patch.object(speed, "apply", side_effect=write),
              patch.object(hub, "save", side_effect=OSError)):
            with self.assertRaises(OSError):
                self.apply("speed",key,"20/5")
        self.assertEqual(values,[8,4])

    def test_speed_transition_both_directions_and_rollback(self):
        import az_speed as speed
        for bad in ("", "1.5", "-1", "3/0", "0/2", "10001", "10/2\n", "10;true", "1/2/3"):
            with self.assertRaises(ValueError):
                speed.parse(bad)
        self.assertEqual(speed.parse("20"), (20, 20))
        self.assertEqual(speed.parse("20/5"), (20, 5))
        self.assertEqual(speed.parse("0"), (0, 0))
        seq = list(speed.schedule((0, 10), (8, 2), (520, 20)))
        self.assertEqual(seq[-1], (8, 2))
        self.assertTrue(all(x >= y for a, b in zip(seq, seq[1:]) for x, y in zip(a, b)))
        self.assertLessEqual(seq[0][1], 10)
        self.assertEqual(list(speed.schedule((0, 0), (8, 4), (0, 0))), [(8, 4)])
        self.assertEqual(list(speed.schedule((8, 4), (0, 0), (8, 4))), [(0, 0)])
        actual = dict(down=10, up=8)

        def fail_second(links, before, after):
            actual[links[0]] = after[0]
            if len(links) == 2:
                raise ValueError("failed second direction")
        with patch.object(speed, "current", side_effect=actual.get), patch.object(
                speed, "write_rates", side_effect=fail_second):
            with self.assertRaisesRegex(ValueError, "восстановлена"):
                speed.apply(("down", "up"), (10, 8), (20, 12))
        self.assertEqual(actual, dict(down=10, up=8))

    def test_low_memory_skips_provision_and_batch_failure_is_local(self):
        import az_queues as queues
        import az_speed as speed
        with patch.object(Path,"read_text",return_value="MemAvailable: 100000 kB\nCmaFree: 50000 kB\n"), \
                patch.object(speed,"run") as run:
            with self.assertRaisesRegex(ValueError,"памяти"):
                queues.provision({},[],(2,2))
            run.assert_not_called()
        def verify(link):
            if link == "broken":
                raise ValueError("queue unavailable")
            return (0,0)
        with patch.object(speed,"rates",side_effect=verify), patch.object(speed,"apply") as apply:
            self.assertEqual(speed.reconcile({"a":("ok",(2,2)), "b":("broken",(1,1))}),{"b"})
            apply.assert_called_once_with("ok",(0,0),(2,2))

    def test_speed_menu_explains_unavailable_and_rechecks(self):
        import az_console as console
        key = self.pair()[0]["id"]
        card = dict(self.call("show", key), speed_unavailable="OpenVPN <offline>")
        self.assertEqual(console.policy(self.root, card, "speed"), card["speed_unavailable"])

        async def exercise():
            with (patch.object(bot, "hub_script", return_value=Path(__file__)),
                  patch.object(bot, "hub_call", AsyncMock(return_value=card)),
                  patch.object(bot, "card_presence", AsyncMock(return_value=(False, []))),
                  patch.object(bot, "show", AsyncMock()) as show):
                buttons, _, click, _ = self.navigation(show)
                await click("hub:card:" + key)
                await click(buttons["📅 Срок и лимиты"])
                text = await click(next(v for t, v in buttons.items() if t.startswith("🚦 Скорость")))
                self.assertIn("OpenVPN &lt;offline&gt;", text)
                self.assertNotIn("нужны все протоколы", text)
                self.assertNotIn("Своя скорость", buttons)
                self.assertEqual(buttons["⬅️ Назад"], "hub:limits:" + key)
                await click("hub:budget:" + key + ":action")
                self.assertIn("Закрыть доступ", buttons)
                self.assertNotIn("Своя скорость", buttons)
                await click("hub:speed:" + key)
                card.pop("speed_unavailable")
                card.update(speed=dict(down=0, up=0))
                await click(buttons["🔄 Проверить снова"])
                self.assertIn("Своя скорость", buttons)
                self.assertEqual(buttons["⬅️ Назад"], "hub:limits:" + key)
        asyncio.run(exercise())

    def test_speed_confirmation_console_and_bot(self):
        import az_speed as speed
        import az_console as console
        key = self.pair()[0]["id"]
        self.assertNotIn("speed", self.call("show", key))
        with self.assertRaisesRegex(ValueError, "не подготовлен"):
            self.call("speed", key, "10")
        actual = [0, 0]

        def apply(links, old, target):
            self.assertEqual(old, tuple(actual))
            actual[:] = target

        async def exercise():
            async def call(op, *args):
                result = self.call(op, *args)
                if op == "show":
                    result.update(speed.status(self.root, result))
                return result
            with (patch.object(bot, "hub_script", return_value=Path(__file__)),
                  patch.object(bot, "hub_call", AsyncMock(side_effect=call)),
                  patch.object(bot, "card_presence", AsyncMock(return_value=(False, []))),
                  patch.object(bot, "show", AsyncMock()) as show):
                buttons, data, click, enter = self.navigation(show)
                await click("hub:card:" + key)
                await click(buttons["📅 Срок и лимиты"])
                await click(next(v for t, v in buttons.items() if t.startswith("🚦 Скорость")))
                self.assertEqual(buttons["⬅️ Назад"], "hub:limits:" + key)
                await click(buttons["Своя скорость"])
                await enter("20/5")
                self.assertEqual(actual, [0, 0])
                self.assertEqual(buttons["⬅️ Назад"], "hub:speed:" + key)
                text = await click(buttons["Подтвердить в течение 2 минут"])
                self.assertIn("↓ 20  ↑ 5 Мбит/с", text)
                await click(buttons["📅 Срок и лимиты"])
                await click(next(v for t, v in buttons.items() if t.startswith("🚦 Скорость")))
                await click(buttons["Без ограничений"])
                await click(buttons["Подтвердить в течение 2 минут"])
                self.assertEqual(actual, [0, 0])

        with (patch.object(speed, "binding", return_value=("down", "up")),
              patch.object(speed, "rates", side_effect=lambda _: tuple(actual)),
              patch.object(speed, "apply", side_effect=apply)):
            plan = self.call("speed", key, "10")
            actual[:] = [5, 5]
            with self.assertRaisesRegex(ValueError, "изменились"):
                self.call("speed", key, "10", plan["confirm"])
            self.apply("speed", key, "0")
            asyncio.run(exercise())
            card = dict(self.call("show", key), speed=dict(down=0, up=0))
            with (patch.object(console, "choose", return_value=4),
                  patch.object(console, "confirm", return_value=True),
                  patch("builtins.input", return_value="25/7")):
                console.policy(self.root, card, "speed")
            self.assertEqual(actual, [25, 7])

    def test_traffic_distinguishes_unrecorded_profiles_and_zero_bytes(self):
        from client_card import card_traffic
        rows = [dict(ref="wg", protocol="WG"), dict(ref="o", protocol="OpenVPN"),
                dict(ref="a", protocol="VLESS"), dict(ref="b", protocol="VLESS")]
        zero = dict(up=0, down=0, total=0, today_up=0, today_down=0)
        data = {"wg": zero, "a": zero, "b": zero, "o": {"recent": []}}
        compact = "\n".join(card_traffic(rows, data, compact=True))
        self.assertIn("↓ 0 Б", compact)
        self.assertEqual(len(compact.strip().splitlines()), 3)
        del data["b"]
        self.assertEqual(compact, "\n".join(card_traffic(rows, data, compact=True)))
        detail = "\n".join(card_traffic(rows, data))
        self.assertIn("VLESS    0 Б", detail)
        self.assertNotIn("OpenVPN", detail)
        for text in (compact, detail):
            self.assertNotIn("статистики", text)
            self.assertNotIn("Учтено", text)
        self.assertEqual(card_traffic(rows, {}), [])
        data["a"] = dict(up=1, down=2, total=3)
        without_today = "\n".join(card_traffic(rows, data, compact=True))
        self.assertIn("↓ 2 Б", without_today)
        self.assertNotIn("Сегодня", without_today)

    def test_compact_card_protocols_and_stats_navigation(self):
        from client_card import card_actions
        key = self.pair()[0]["id"]
        end = int(time.time()) + 86400
        profiles = [
            dict(name="alex", service=service, label=label + " · " + mode, ref=str(i)*32)
            for i, (service, label, mode) in enumerate(
                (s, l, m) for s, l in (("vanilla","WG"), ("antizapret","AWG 2.0"), ("antizapret3","AWG 3.1"))
                for m in ("AntiZapret","VPN"))]
        profiles.extend([dict(name="alex",service="ovpn",label="OpenVPN",ref="6"*32,expires="361211000000Z", certificate_record="V"),
                         dict(name="alex",service="vless",label="VLESS",ref="7"*32,expires=end),
                         dict(name="azd1",service="vless",label="VLESS",ref="8"*32,expires=end,device="d")])
        card = dict(self.call("show",key), profiles=profiles, names=["alex"], name="alex", mode_access=True,
                    devices={"d": {"label":"Phone", "refs":["8"*32]}}, access={"until": end, "disabled_modes":["vpn"]},
                    delete_at=end+259200)
        card.pop("connections", None)  # Legacy reader without a per-protocol projection.
        current = card_actions(card, page_available=True)
        future = card_actions(card, page_available=True, speed_action="speed:demo")
        self.assertEqual(len(current),len(future))
        self.assertFalse(any(label == "🚦 Скорость" for row in current for label, _ in row))
        self.assertIn([("📦 Квота","hub:budget:"+key), ("🚦 Скорость","speed:demo")],future)

        async def exercise():
            with (patch.object(bot,"hub_script",return_value=Path(__file__)),
                  patch.object(bot,"hub_call",AsyncMock(return_value=card)),
                  patch.object(bot,"card_presence",AsyncMock(return_value=(False,[]))),
                  patch.object(bot,"show",AsyncMock()) as show):
                buttons, _, click, _ = self.navigation(show)
                text = await click("hub:card:" + key)
                self.assertIn("Удаление без продления",text)
                self.assertIn("Полный VPN",text)
                self.assertNotIn("Без ограничения срока",text)
                self.assertNotIn("➕ Добавить протокол",buttons)
                self.assertFalse(any(x.startswith("hub:open:") for x in buttons.values()))
                self.assertLessEqual(len(show.await_args.args[2].inline_keyboard), 9)
                detail = await click(buttons["🔌 Протоколы"])
                self.assertNotIn("Без ограничения срока",detail)
                self.assertEqual(sum(v.startswith("hub:open:") for v in buttons.values()),9)
                self.assertIn("⚪ Phone · VLESS",buttons)
                self.assertIn("⏸ AmneziaWG 3.1 · Полный VPN",buttons)
                self.assertEqual(list(buttons)[-2:],["➕ Добавить протокол","⬅️ Назад"])
                with (patch.object(bot.profile_status, "ovpn_status", AsyncMock(return_value="live")),
                      patch.object(bot, "stats", return_value="history")):
                    for label in ("⚪ OpenVPN", "⏸ AmneziaWG 3.1 · Полный VPN"):
                        profile = buttons[label]
                        await click(profile)
                        await click(buttons["ℹ️ Информация"])
                        await click(buttons["🔄 Обновить"])
                        self.assertEqual(buttons["⬅️ Назад"], profile)
                        await click(buttons["⬅️ Назад"])
                        self.assertEqual(buttons["⬅️ Назад"], "hub:protocols:" + key)
                        await click(buttons["⬅️ Назад"])
                with (patch.object(bot, "vl_call", AsyncMock(return_value={"azd1": 0})),
                      patch.object(bot, "stats", return_value="history")):
                    await click(buttons["⚪ Phone · VLESS"])
                    self.assertEqual(buttons["⬅️ Назад"], "hub:protocols:" + key)
                    await click("hub:phone:" + key + ":d")
                    await click(buttons["VLESS"])
                    self.assertEqual(buttons["⬅️ Назад"], "hub:phone:" + key + ":d")
                    await click(buttons["⬅️ Назад"])
                    self.assertIn("Включить привязку", buttons)
                await click("hub:protocols:" + key)
                await click(buttons["⚪ OpenVPN"])
                self.assertEqual(buttons["⬅️ Назад"],"hub:protocols:"+key)
                await click(buttons["⬅️ Назад"])
                self.assertEqual(await click(buttons["⬅️ Назад"]),text)
                stats = await click(buttons["📊 Статистика"])
                self.assertNotIn("Последние IP", stats)
                self.assertNotIn("Нет данных", stats)
                self.assertEqual(await click(buttons["⬅️ Назад"]),text)
        asyncio.run(exercise())

    def test_unified_card(self):
        a,b = self.pair()
        self.apply("merge",a["id"],b["id"])
        card = self.call("show",a["id"])
        uid = next(r["traffic_id"] for r in card["profiles"] if r["service"]=="vless")
        now = int(time.time())
        day = time.strftime("%Y-%m-%d",time.gmtime(now))
        with sqlite3.connect(self.root/hub.STORE.parent/"stats.db") as db:
            db.executescript(stats.SCHEMA)
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life,last_handshake,endpoint) VALUES('key1',10,20,?,'8.8.8.8:10')",(now,))
            db.execute("INSERT INTO daily VALUES('key1',?,2,3)",(day,))
            db.execute("INSERT INTO connections(pubkey,ts,ip) VALUES('key1',?,'9.9.9.9')",(now-7200,))
            db.execute("INSERT INTO geoip VALUES('9.9.9.9','<City>','','A&B',?)",(now,))
            db.execute("INSERT INTO vless_daily VALUES(?,'az',?,4,5,0)",(uid,day))
            db.execute("INSERT INTO vless_daily VALUES(?,'vpn','2000-01-01',6,7,0)",(uid,))
        with patch.object(az_geo,"local",side_effect=lambda ip: dict(city="<City>",isp="A&B") if ip=="9.9.9.9" else {}), patch.object(bot,"vl_call",AsyncMock(return_value=dict(online=True,addresses=[
                dict(ip="8.8.8.8",provider="ISP",city="Москва")]))):
            live = self.call("show",a["id"])
            text,menu = asyncio.run(bot.hub_card(live))
            stats_text,_ = asyncio.run(bot.hub_card(live,view="stats"))
            protocols,submenu = asyncio.run(bot.hub_card(live,view="protocols"))
        for value in ("Доступ открыт","Лимит 1,2 КБ · VLESS","Всего    ↓ 32 Б    ↑ 20 Б",
                      "Сегодня    ↓ 8 Б    ↑ 6 Б","ISP · Москва · сейчас"):
            self.assertIn(value,text)
        for value in ("VLESS    22 Б", "A&amp;B · &lt;City&gt; · 2 ч назад"):
            self.assertIn(value,stats_text)
            self.assertNotIn(value,text)
        self.assertIn("VLESS",protocols)
        self.assertIn("Общий трафик · без лимита",text)
        first = [row[0].callback_data for row in submenu.inline_keyboard]
        self.assertTrue(any(action.startswith("hub:open:") for action in first))
        self.assertNotIn("hub:new:" + a["id"], first)
        self.assertIn("hub:limits:"+a["id"],[b.callback_data for row in menu.inline_keyboard for b in row])
        state = AsyncMock()
        plan = dict(limit=1024**3,used=1024**3,exhausted=True,confirm="code")
        with patch.object(bot,"hub_call",AsyncMock(return_value=plan)) as call:
            prompt,_ = asyncio.run(bot.client_limits.plan("budget",a["id"],"1",state,bot.hub_call))
        call.assert_awaited_once_with("budget",a["id"],"1")
        self.assertIn("Лимит исчерпан",prompt)
        self.assertEqual(state.update_data.await_args.kwargs["hub_pending"][2:],("budget",a["id"],"1","code"))
        self.assertEqual(text.count("8.8.8.8"),1)
        self.assertEqual(sum(b.callback_data.startswith("hub:open:") for row in submenu.inline_keyboard for b in row),2)
        self.assertFalse(any(b.callback_data.startswith("hub:open:") for row in menu.inline_keyboard for b in row))
        self.assertEqual(card["revision"],self.call("show",a["id"])["revision"])
        self.put("antizapret-vless/state.json",json.dumps(dict(users=dict(
            alex=dict(az="a",vpn="b",expires=1,quota=dict(limit=1234,up=1234))))))
        expired = self.call("show",a["id"])
        with patch.object(bot,"vl_call",AsyncMock(side_effect=RuntimeError)):
            text,_ = asyncio.run(bot.hub_card(expired))
            protocols,_ = asyncio.run(bot.hub_card(expired,view="protocols"))
        self.assertIn("Доступ открыт частично",text)
        self.assertIn("срок истёк",protocols)
        self.assertIn("До 01.01.1970",protocols)
        self.assertIn("Разные сроки",text)
        vl = next(r for r in expired["profiles"] if r["service"]=="vless")
        vl["expires"] = 0
        self.assertEqual(bot.card_access(vl,now)[0],"лимит исчерпан")

    def test_return_after_forget(self):
        cards = self.pair()
        a, b = sorted(cards, key=lambda c: c["profiles"][0]["service"])
        self.apply("merge", a["id"], b["id"])
        path = self.root / "etc/wireguard/antizapret.conf"
        old = path.read_text()
        path.unlink()
        self.apply("forget", a["id"])
        path.write_text(old)
        self.assertEqual(len(self.call("list")["clients"]), 2)

    def test_last_ip_poll_offline_reissue_and_limits(self):
        import subprocess
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vless"))
        import online
        now = int(time.time())
        uid = "a"*64
        path = str(self.root / "stats.db")
        with patch.object(stats, "DB_PATH", path), patch.dict(os.environ, AWG_STATS_DB=path, AZ_GEO_LOOKUP="0"), patch.object(online, "STATS", Path(stats.__file__)):
            stats.init_db()
            with stats.db() as db:
                db.execute("INSERT INTO vless_clients VALUES(?,?,1,?)", (uid,"alex",now))
                db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)", (uid,"az","2026-01-01",22,33,now))
                db.execute("INSERT INTO geoip VALUES('8.8.8.8','<City>','','A&B',?)",(now,))
            proc = subprocess.CompletedProcess([],0,json.dumps({uid:"8.8.8.8"}))
            with patch.object(stats.subprocess, "run", return_value=proc) as run:
                stats.poll_addresses()
                self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"alex":uid})
            offline = online.client(lambda _: {}, "alex", uid)
            self.assertFalse(offline["online"])
            self.assertEqual(offline["addresses"], [])
            self.assertEqual(offline["last_seen"]["provider"], "")
            with patch.object(online,"locations",return_value={"8.8.8.8": dict(isp="A&B",city="<City>")}):
                offline = online.client(lambda _: {}, "alex", uid)
            with patch.object(bot, "vl_call", AsyncMock(return_value=offline)):
                text = asyncio.run(bot.vl_addresses("alex"))
                for value in ("Офлайн", "8.8.8.8", "A&amp;B", "&lt;City&gt;", "UTC"):
                    self.assertIn(value, text)
            self.assertNotIn("last_seen", online.client(lambda _: {}, "alex", "b"*64))
            self.assertEqual(stats.remember({uid:"1.1.1.1"},now+2)["ip"], "1.1.1.1")
            self.assertEqual(stats.remember({uid:"8.8.8.8"},now-1)["ip"], "1.1.1.1")
            with stats.db() as db:
                for i in range(5):
                    db.execute("INSERT INTO samples(ts) VALUES(?)",(now+i,))
                    db.execute("INSERT INTO connections(pubkey,ts) VALUES('k',?)",(now+i,))
                    db.execute("INSERT INTO geoip(ip,ts) VALUES(?,?)",(str(i),now+i))
                db.execute("INSERT INTO totals(pubkey,rx_life) VALUES('k',999)")
            with patch.multiple(stats, MAX_GEO=2, MAX_LAST=1, MAX_SAMPLES=2, MAX_CONNECTIONS=2):
                stats.prune()
            with stats.db() as db:
                for table, count in (("samples",2),("connections",2),("geoip",2),("vless_last",1)):
                    self.assertEqual(db.execute("SELECT count(*) FROM "+table).fetchone()[0],count)
                self.assertEqual(db.execute("SELECT rx_life FROM totals").fetchone()[0],999)
                self.assertEqual(db.execute("SELECT up+down FROM vless_daily").fetchone()[0],55)
            with stats.db() as db:
                db.execute("CREATE TABLE payload AS SELECT zeroblob(1200000) AS padding")
            with patch.dict(os.environ, AZ_STATS_TARGET_MIB="1"):
                stats.prune()
            with stats.db() as db:
                self.assertEqual(db.execute("SELECT count(*) FROM samples").fetchone()[0],0)
                self.assertEqual(db.execute("SELECT ts FROM connections").fetchall(),[(now+4,)])
                self.assertEqual(db.execute("SELECT rx_life FROM totals").fetchone()[0],999)
                self.assertEqual(db.execute("SELECT up+down FROM vless_daily").fetchone()[0],55)
            self.assertIsNone(stats.remember({uid:""},now+91*86400))

    def test_geo_shared_cache_and_opt_out(self):
        with patch.object(stats, "DB_PATH", str(self.root / "stats.db")), patch.dict(os.environ, AZ_GEO_LOOKUP="1"):
            stats.init_db()
            with patch.object(az_geo,"CONFIG",self.root), patch.object(az_geo,"DATA",self.root), patch.object(az_geo,"get", return_value=io.BytesIO(b'{"ip":"8.8.8.8","city":"City","org":"AS123 Network"}')) as lookup:
                self.assertEqual(az_geo.mode(),"local")
                self.assertEqual(stats.geoip("8.8.8.8")["city"], "")
                lookup.assert_not_called()
                az_geo.select("https")
                self.assertEqual(stats.geoip("8.8.8.8")["isp"], "Network")
                self.assertEqual(stats.geoip("8.8.8.8")["city"], "City")
                stats.geoip("172.29.10.1")
                os.environ["AZ_GEO_LOOKUP"] = "0"
                self.assertEqual(stats.geoip("8.8.8.8")["city"], "")
                self.assertEqual(stats.geoip("1.1.1.1")["city"], "")
                lookup.assert_called_once()

    def geo_source(self):
        import gzip
        from unittest.mock import MagicMock
        self.enterContext(patch.dict(os.environ, AZ_GEO_LOOKUP="1"))
        self.enterContext(patch.object(az_geo, "CONFIG", self.root))
        self.enterContext(patch.object(az_geo, "DATA", self.root/"db"))
        clock = self.enterContext(patch.object(az_geo, "time", wraps=time))
        clock.gmtime.side_effect = lambda *args: time.gmtime(*args or (1736899200,))
        def fetch(url, timeout):
            self.assertRegex(url, r"^https://download\.db-ip\.com/free/dbip-(city|asn)-lite-\d{4}-\d{2}\.mmdb\.gz$")
            return io.BytesIO(gzip.compress(url.encode()))
        def reader(path):
            ctx = MagicMock()
            db = ctx.__enter__.return_value
            kind = Path(path).stem.split("-")[1]
            raw = Path(path).read_text()
            db.metadata.return_value.database_type = ("DBIP-City-Lite" if kind=="City" else
                                                       "DBIP-ASN-Lite (compat=GeoLite2-ASN)")
            db.metadata.return_value.build_epoch = 1735689600 if "2025-01" in raw else 1733011200
            db.get.return_value = (dict(country={}, city={"names":{"ru":"Город"}}) if kind=="City" else
                                   dict(autonomous_system_number=1, autonomous_system_organization="Оператор"))
            return ctx
        mm = SimpleNamespace(open_database=reader)
        self.enterContext(patch.object(az_geo, "reader", return_value=mm))
        return self.enterContext(patch.object(az_geo, "get", side_effect=fetch)), mm

    def test_geo_bad_second_download_preserves_pair(self):
        import gzip
        source, _ = self.geo_source()
        az_geo.update()
        previous = az_geo.generation()
        checked = az_geo.stamp("checked")
        files = self.snapshot()
        fetch = source.side_effect
        for broken in (b"not gzip", gzip.compress(b"partial")[:-3], gzip.compress(b"2024-12")):
            def bad(url, timeout, *, broken=broken):
                return io.BytesIO(broken) if "asn-" in url else fetch(url, timeout)
            source.side_effect = bad
            with patch.object(az_geo, "already_installed", return_value=False), \
                    self.assertRaises((ValueError, EOFError, OSError)):
                az_geo.update()
            self.assertEqual(az_geo.generation(), previous)
            self.assertEqual(az_geo.stamp("checked"), checked)
            self.assertEqual(list(az_geo.DATA.glob("db-*")), [previous])
            for n in az_geo.FILES:
                self.assertEqual((previous/n).read_bytes(), files[previous/n][0])
            self.assertEqual(az_geo.lookup("8.8.8.8")["city"], "Город")

    def test_geo_monthly_pair_skips_download_and_repairs_corruption(self):
        source, _ = self.geo_source()
        az_geo.update()
        self.assertIn("DB-IP Lite · 2025-01", az_geo.status())
        self.assertEqual(az_geo.lookup("1.1.1.1")["isp"], "Оператор")
        previous = az_geo.generation()
        az_geo.update()
        self.assertEqual(source.call_count, 2)
        (previous/az_geo.FILES[0]).write_bytes(b"corrupted")
        az_geo.update()
        self.assertNotEqual(previous, az_geo.generation())
        self.assertEqual(source.call_count, 4)

    def test_geo_first_month_404_only_retries_complete_previous_release(self):
        source, _ = self.geo_source()
        fetch = source.side_effect
        def not_yet(url, timeout):
            if "asn-lite-2025-01" in url:
                raise az_geo.urllib.error.HTTPError(url, 404, "pending", {}, None)
            return fetch(url, timeout)
        source.side_effect = not_yet
        az_geo.update()
        old = az_geo.generation()
        self.assertEqual(az_geo.installed_month(old), "2024-12")
        self.assertTrue(all(b"2024-12" in (old/name).read_bytes() for name in az_geo.FILES))
        with self.assertRaises(az_geo.urllib.error.HTTPError):
            az_geo.update()
        self.assertEqual(old, az_geo.generation())
        source.side_effect = fetch
        az_geo.update()
        self.assertEqual(az_geo.installed_month(az_geo.generation()), "2025-01")

    def test_geo_rejects_bad_type_empty_lookup_or_oversized_content(self):
        _, mm = self.geo_source()
        original = mm.open_database
        for problem in ("type", "empty", "limit"):
            def invalid(path, *, problem=problem):
                ctx = original(path)
                db = ctx.__enter__.return_value
                if problem == "type":
                    db.metadata.return_value.database_type = "GeoLite2-City"
                elif problem == "empty":
                    db.get.return_value = None
                return ctx
            with patch.object(mm, "open_database", side_effect=invalid), \
                    patch.object(az_geo, "MAX_BYTES", 1 if problem=="limit" else 512), \
                    self.assertRaises(ValueError):
                az_geo.update()
            self.assertFalse((az_geo.DATA/"current").exists())

    def test_geo_change_of_mode_and_disk_full_before_commit(self):
        self.geo_source()
        az_geo.update()
        old = az_geo.generation()
        write = az_geo.write
        for error in ("space", "disabled"):
            def intercept(path, value, *, error=error):
                if error == "space" and path.name=="current":
                    raise OSError("no space")
                if error == "disabled" and path.name=="release":
                    write(az_geo.CONFIG/"geo-mode", "off")
                write(path, value)
            with patch.object(az_geo, "already_installed", return_value=False), \
                    patch.object(az_geo, "write", side_effect=intercept), self.assertRaises((OSError,ValueError)):
                az_geo.update()
            self.assertEqual(az_geo.generation(), old)
            self.assertEqual(list(az_geo.DATA.glob("db-*")), [old])

    def test_geo_concurrent_reader_reopens_the_whole_pair(self):
        old, new = self.root/"old", self.root/"new"
        with patch.object(az_geo,"generation",side_effect=[old,new]), \
                patch.object(az_geo,"read_pair",side_effect=[FileNotFoundError(), {"isp":"updated"}]) as read:
            self.assertEqual(az_geo.local("8.8.8.8"), {"isp":"updated"})
            self.assertEqual([a.args[0] for a in read.call_args_list], [old,new])

    def test_geo_dbip_identifies_updater_only_to_publisher(self):
        with patch.object(az_geo.urllib.request, "build_opener") as build:
            for kind in ("city", "asn"):
                url = az_geo.DBIP + f"dbip-{kind}-lite-2026-12.mmdb.gz"
                az_geo.get(url, 30)
                call = build.return_value.open.call_args
                req = call.args[0]
                self.assertEqual(req.full_url, url)
                self.assertEqual(call.kwargs["timeout"], 30)
                self.assertIn("AZ-Hub", req.get_header("User-agent"))
                self.assertIn("github.com/blindtechnique/az-hub", req.get_header("User-agent"))
            az_geo.get("https://ipinfo.io/8.8.8.8/json", 4)
            self.assertFalse(build.return_value.open.call_args.args[0].has_header("User-agent"))

    def test_geo_cross_origin_redirect_and_http_are_forbidden(self):
        req = az_geo.urllib.request.Request(az_geo.DBIP+"dbip-city-lite-2025-01.mmdb.gz")
        for url in ("http://download.db-ip.com/free/x", "https://example.org/x",
                    "https://download.db-ip.com.example.org/free/x"):
            with self.assertRaises(ValueError):
                az_geo.SecureRedirect().redirect_request(req, None, 302, "", {}, url)

    def test_geo_calendar_manual_check_and_failure(self):
        import calendar
        import fcntl
        day = 86400
        start = calendar.timegm((2028, 1, 31, 12, 0, 0))
        data = self.root/"data"
        data.mkdir()
        def mark(name, stamp):
            (data/name).touch()
            os.utime(data/name, (stamp, stamp))
        def period(value):
            with patch.object(sys, "argv", ["az_geo.py", "auto-"+value]), patch("builtins.print"):
                az_geo.main()
        with (patch.dict(os.environ, AZ_GEO_LOOKUP="1"), patch.object(az_geo,"CONFIG",self.root),
              patch.object(az_geo,"DATA",data), patch.object(az_geo,"local",return_value={}),
              patch.object(az_geo.time,"time",return_value=start+1) as now,
              patch.object(az_geo.subprocess, "run") as run):
            (data/"current").write_text("db-fixture")
            mark("current", start-day)
            mark("checked", start)
            self.assertEqual(az_geo.next_check(), start+7*day)
            self.assertIn("30.01.2028", az_geo.status())
            self.assertIn("31.01.2028", az_geo.status())
            self.assertIn("07.02.2028", az_geo.status())
            period("monthly")
            self.assertEqual(az_geo.next_check(), start+29*day)
            period("daily")
            self.assertFalse(az_geo.schedule())
            now.return_value = start+day
            self.assertTrue(az_geo.schedule())
            period("off")
            self.assertIsNone(az_geo.next_check())
            self.assertFalse(az_geo.schedule())
            self.assertTrue(az_geo.schedule(force=True))
            self.assertEqual(run.call_count, 2)
            period("weekly")
            mark("attempt",start+day)
            self.assertEqual(az_geo.next_check(),start+2*day)
            with (data/"attempt").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                self.assertIsNone(az_geo.pending_alert())
                self.assertFalse(az_geo.schedule(force=True))
            self.assertIsNotNone(az_geo.pending_alert())
            self.assertIn("не удалась",az_geo.status())
            az_geo.select("off")
            self.assertFalse(az_geo.schedule(force=True))
            self.assertIsNone(az_geo.pending_alert())
            with self.assertRaises(ValueError):
                period("daily")
            self.assertEqual(az_geo.period(),"weekly")

    def test_geo_notification_owner_only_once_per_failure(self):
        import bot_schedule
        messenger = AsyncMock()
        async def exercise():
            with (patch.dict(os.environ, AZ_GEO_LOOKUP="1"), patch.object(az_geo, "CONFIG", self.root),
                  patch.object(az_geo, "DATA", self.root), patch.object(bot.bot_updates, "UPDATE_ROOT", self.root)):
                (self.root/"attempt").touch()
                (self.root/"bot.env").write_text("AWG_BOT_ADMINS=43,42")
                await bot_schedule.geo_notice(messenger, {42,43}, 42)
                messenger.send_message.assert_not_awaited()
                (self.root/"bot.env").write_text("AWG_BOT_ADMINS=42,43")
                messenger.send_message.side_effect = OSError()
                with self.assertRaises(OSError):
                    await bot_schedule.geo_notice(messenger, {42,43}, 42)
                messenger.send_message.reset_mock(side_effect=True)
                for _ in range(2):
                    await bot_schedule.geo_notice(messenger, {42,43}, 42)
                messenger.send_message.assert_awaited_once()
                self.assertEqual(messenger.send_message.await_args.args[0],42)
                (self.root/"checked").touch()
                self.assertIsNone(az_geo.pending_alert())
                value = az_geo.stamp("checked")+10
                os.utime(self.root/"attempt",(value,value))
                await bot_schedule.geo_notice(messenger, {42,43}, 42)
                self.assertEqual(messenger.send_message.await_count,2)
        asyncio.run(exercise())

    def test_geo_menu_period_actions_and_owner_guard(self):
        async def exercise():
            user = SimpleNamespace(id=42, type="private")
            event = SimpleNamespace(message=SimpleNamespace(chat=user), from_user=user)
            with (patch.object(bot,"OWNER",42), patch.object(bot,"is_admin",return_value=True),
                  patch.object(bot,"show",AsyncMock()) as show, patch.object(bot,"run",return_value=(0,"Локальная база","")) as run):
                async def click(action):
                    await bot.geo_menu(event, action)
                    return [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]
                buttons = await click("status")
                self.assertIn("geo:refresh", buttons)
                self.assertIn("geo:period", buttons)
                options = await click("period")
                self.assertEqual(options[-1], "geo:status")
                for name in az_geo.PERIODS:
                    self.assertIn("geo:auto-"+name, options)
                    self.assertEqual((await click("auto-"+name))[-1], "info:server")
                    self.assertEqual(run.call_args.args[0][-1], "auto-"+name)
                run.reset_mock()
                user.id = 43
                await click("auto-off")
                run.assert_not_called()
        asyncio.run(exercise())

    def test_geo_owner_and_confirmation(self):
        event = SimpleNamespace(message=SimpleNamespace(chat=SimpleNamespace(id=42,type="private")),
                                from_user=SimpleNamespace(id=42))
        with patch.object(bot,"OWNER",42), patch.object(bot,"is_admin",return_value=True), patch.object(bot,"show",AsyncMock()), patch.object(bot,"run",return_value=(0,"ok","")) as run:
            asyncio.run(bot.geo_menu(event,"external"))
            self.assertIn("ipinfo.io",bot.show.await_args.args[1])
            run.assert_not_called()
            asyncio.run(bot.geo_menu(event,"https"))
            self.assertEqual(run.call_args.args[0][-1],"https")
            event.message.chat.id = event.from_user.id = 43
            asyncio.run(bot.geo_menu(event,"off"))
            run.assert_called_once()

    def test_bot_search_and_confirmation(self):
        a, b = self.pair()
        self.apply("describe", a["id"], "<private>")
        data = self.call("list")
        _, markup = bot.hub_list(data, query="PRIVATE")
        buttons = [x.callback_data for row in markup.inline_keyboard for x in row]
        names = [x.text for row in markup.inline_keyboard for x in row if x.callback_data.startswith("hub:card:")]
        self.assertRegex(names[0], r"^alex · [12]$")
        self.assertIn("hub:card:" + a["id"], buttons)
        self.assertNotIn("hub:card:" + b["id"], buttons)
        state = AsyncMock()
        with patch.object(bot, "hub_call", AsyncMock(side_effect=self.call)), patch.object(bot, "show", AsyncMock()), patch.object(bot, "vl_call", AsyncMock(return_value=dict(online=False, addresses=[]))):
            text, markup = asyncio.run(bot.hub_plan(state, "merge", a["id"], b["id"]))
            self.assertIn("&lt;private&gt;", text)
            self.assertEqual(len(self.call("list")["clients"]), 2)
            state.get_data.return_value = state.update_data.await_args.kwargs
            with self.assertRaises(ValueError):
                asyncio.run(bot.hub_menu(None, state, "apply:old"))
            action = markup.inline_keyboard[0][0].callback_data.removeprefix("hub:")
            asyncio.run(bot.hub_menu(None, state, action))
            self.assertEqual(len(self.call("list")["clients"]), 1)

    def test_registry_owns_old_lists_and_never_retries_a_write(self):
        chat = SimpleNamespace(type="private", id=42)
        cb = SimpleNamespace(message=SimpleNamespace(chat=chat), from_user=chat, answer=AsyncMock())
        state = AsyncMock()
        state.get_data.return_value = {}

        async def click(action):
            cb.data = action
            await bot.on_cb(cb, state)
            return [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]

        async def scenario():
            for old in ("vl:menu", "vl:page:2", "legacy:list:0", "clients:list:0", "clients:menu"):
                buttons = await click(old)
                self.assertIn("hub:new", buttons)
                self.assertIn("hub:search", buttons)
                self.assertFalse(any(x.startswith(("vl:", "legacy:")) for x in buttons))
            self.assertIn("hub:begin:permanent", await click("vl:add"))
            legacy.assert_not_called()
            listing.side_effect = OSError("down")
            self.assertEqual(await click("vl:menu"), ["clients:menu", "menu:main"])
            for op in ("sharing", "link"):
                buttons = await click("hub:" + op + ":" + "a"*20)
                self.assertIn("hub:card:" + "a"*20, buttons)
                self.assertEqual("hub:" + op + ":" + "a"*20 in buttons, op == "sharing")
                self.assertNotIn("vl:menu", buttons)
            self.assertEqual(registry.await_count, 2)
            with patch.object(bot, "hub_script", return_value=self.root / "absent"):
                self.assertIn("vl:add", await click("vl:menu"))
                legacy.assert_awaited_once()

        with (patch.object(bot, "hub_script", return_value=Path(hub.__file__)),
              patch.object(bot, "is_admin", return_value=True),
              patch.object(bot, "show", AsyncMock()) as show,
              patch.object(bot, "browse_list", AsyncMock(return_value=dict(clients=[], issues=[]))) as listing,
              patch.object(bot, "hub_call", AsyncMock(side_effect=OSError("down"))) as registry,
              patch.object(bot, "vl_call", AsyncMock(return_value={})) as legacy):
            asyncio.run(scenario())

    def test_creation_offers_new_profile_and_delete_rechecks_key(self):
        a, b = self.pair()
        vl = next(c for c in (a,b) if c["profiles"][0]["service"] == "vless")
        script = Path(hub.__file__)
        chat = SimpleNamespace(type="private", id=42)
        cb = SimpleNamespace(message=SimpleNamespace(chat=chat), from_user=chat,
                             data="cldel:vanilla:alex", answer=AsyncMock())
        state = AsyncMock()
        state.get_data.return_value = {}
        with (patch.object(bot, "hub_script", return_value=script),
              patch.object(bot, "hub_call", AsyncMock(side_effect=self.call)),
              patch.object(bot, "is_admin", return_value=True),
              patch.object(bot, "standalone_vless", return_value=False),
              patch.object(bot, "show", AsyncMock()) as show,
              patch.object(bot, "run_client_sh") as delete):
            menu = asyncio.run(bot.after_creation("alex", "vless"))
            self.assertEqual(menu.inline_keyboard[0][0].callback_data,"hub:pick:"+vl["id"]+":0")
            self.assertEqual(len(self.call("list")["clients"]),2)
            asyncio.run(bot.on_cb(cb,state))
            delete.assert_not_called()
            self.assertIn("оба режима",show.await_args.args[1])
            state.get_data.return_value = state.update_data.await_args.kwargs
            cb.data = state.get_data.return_value["profile_delete"][0]
            self.put("wireguard/antizapret.conf", "# Client = alex\n[Peer]\nPublicKey = changed\n")
            asyncio.run(bot.on_cb(cb,state))
            delete.assert_not_called()
            self.assertIn("изменился",show.await_args.args[1])

    def test_create_menu_checks_installed_tools(self):
        with (patch.object(bot,"has_awg_layer",return_value=True),
              patch.object(bot,"has_wireguard",return_value=True),
              patch.object(bot,"has_openvpn",return_value=True),
              patch.object(bot.os,"access",side_effect=lambda path,mode: path==bot.VLESS)):
            menu = [b.callback_data for row in bot.clients_menu(installed_only=True).inline_keyboard for b in row]
            self.assertIn("vl:add",menu)
            for absent in ("awg:menu","vanilla:add","ovpn:menu","temp:menu"):
                self.assertNotIn(absent,menu)


    def test_device_buttons_issue_hwid_revoke_and_return(self):
        # The registry and confirmations run normally. Protocol commands use a disposable state file.
        original = self.pair()
        owner = next(c for c in original if c["profiles"][0]["source"].startswith("wg/"))
        key = owner["id"]
        path = self.root / "etc/antizapret-vless/state.json"
        previous = json.loads(path.read_bytes())
        calls = []

        def protocol(root, cmd, expected):
            action, name = cmd[1:3]
            self.assertTrue(name.startswith("azd"))
            state = json.loads(path.read_bytes())
            users = state["users"]
            pair = ["fixture-az", "fixture-vpn"]
            ref = hub.fingerprint("vless", pair)
            if action == "add":
                self.assertEqual(cmd[3:], ["--days", "1"])
                self.assertNotIn(name, users)
                users[name] = dict(az=pair[0], vpn=pair[1], expires=0)
            else:
                self.assertEqual(expected, ref)
                if action == "device-binding":
                    if cmd[3] == "off":
                        users[name].pop("device_binding")
                    else:
                        users[name]["device_binding"] = {"nonce": ("1" if cmd[3] == "bind" else "2") * 64}
                elif action == "delete":
                    del users[name]
                else:
                    self.fail(cmd)
            path.write_text(json.dumps(state))
            calls.append(tuple(cmd))
            return ref if action == "add" else None

        async def exercise(show):
            buttons, data, click, enter = self.navigation(show)
            await click("hub:card:" + key)
            await click(buttons["📅 Срок и лимиты"])
            await click(next(v for t, v in buttons.items() if "Лимит устройств" in t))
            await enter("1")
            await click(buttons["Подтвердить"])
            await click(buttons["📱 Устройства · 0"])
            await click(buttons["➕ Добавить устройство"])
            await enter("Телефон")
            self.assertFalse(self.call("show", key)["devices"])
            self.assertIn("Телефон", await click(buttons["Подтвердить"]))
            await click(buttons["Переименовать"])
            await enter("Личный")
            await click(buttons["Подтвердить"])
            await click(buttons["⬅️ Назад"])
            self.assertNotIn("➕ Добавить устройство", buttons)
            await click(buttons["Личный"])
            await click(buttons["➕ Добавить протокол устройству"])
            with patch.object(hub.access_module(), "router_certificate"):
                text = await click(buttons["OpenVPN UDP · роутер"])
            self.assertIn("Отдельный ключ OpenVPN UDP", text)
            self.assertTrue(data["hub_pending"][4].endswith(" ovpn 3650 default"))
            self.assertIn("Личный", await click(buttons["⬅️ Назад"]))
            self.assertNotIn("hub_pending", data)
            await click(buttons["➕ Добавить протокол устройству"])
            await click(buttons["VLESS"])
            await click(buttons["1 день"])
            self.assertFalse(calls)
            await click(buttons["Подтвердить"])
            self.assertEqual(calls[-1][1], "add")
            await click(buttons["Включить привязку"])
            text = await click(buttons["Подтвердить"])
            self.assertIn("ожидается первый запрос", text)
            did, = self.call("show", key)["devices"]
            marker = self.root / "var/lib/az-hub-hwid" / ("1" * 64)
            marker.parent.mkdir(parents=True)
            marker.touch()
            self.assertIn("Привязка устройства (HWID) · включена", await click("hub:phone:" + key + ":" + did))
            await click(buttons["Сбросить привязку"])
            self.assertIn("ожидается первый запрос", await click(buttons["Подтвердить"]))
            await click(buttons["Отключить привязку"])
            self.assertIn("Привязка устройства (HWID) · выключена", await click(buttons["Подтвердить"]))
            await click(buttons["Отозвать"])
            stale = buttons["Подтвердить"]
            await click(buttons["⬅️ Назад"])
            self.assertIn("устарело", await click(stale))
            self.assertIn(did, self.call("show", key)["devices"])
            await click("hub:devices:" + key)
            await click(buttons["Личный"])
            await click(buttons["Отозвать"])
            await click(buttons["Подтвердить"])
            self.assertNotIn("Личный", buttons)
            self.assertIn("➕ Добавить устройство", buttons)
            self.assertEqual(buttons["⬅️ Назад"], "hub:card:" + key)
            await click(buttons["⬅️ Назад"])
            self.assertEqual(buttons["📱 Устройства · 0"], "hub:devices:" + key)
            self.assertNotIn("hub_pending", data)
            self.assertEqual([cmd[3] for cmd in calls if cmd[1] == "device-binding"], ["bind", "reset", "off"])
            self.assertEqual(calls[-1], ("az-vless", "delete", "azd" + did))
            self.assertEqual(json.loads(path.read_bytes()), previous)
            # Adding the first VLESS device records the AZ-only VLESS rule.
            # The displayed WG profile now has an explicit, empty disabled list.
            self.assertEqual(self.call("show", key)["profiles"],
                             [dict(row, disabled_modes=[]) for row in owner["profiles"]])

        with patch.object(bot, "hub_script", return_value=Path(__file__)), \
                patch.object(bot, "hub_call", AsyncMock(side_effect=self.call)), \
                patch.object(bot, "installed_profiles", return_value={"vless": "VLESS", "ovpn": "OpenVPN"}), \
                patch.object(bot, "vl_call", AsyncMock(return_value={"online": False})), \
                patch.object(hub, "device_command", side_effect=protocol), patch.object(bot, "show", AsyncMock()) as show:
            asyncio.run(exercise(show))

    def test_device_limit_and_legacy(self):
        key = self.pair()[0]["id"]
        self.apply("device-limit",key,"1")
        stale = self.call("device-add",key,"Other")["confirm"]
        did = self.apply("device-add",key,"Phone")["device"]
        with self.assertRaises(ValueError):
            self.call("device-add",key,"Other",stale)
        with self.assertRaises(ValueError):
            self.apply("device-add",key,"Laptop")
        self.apply("describe",key,"admin note")
        self.apply("device-rename",key,did+" Personal phone")
        card = self.call("show",key)
        self.assertEqual(card["devices"][did]["label"],"Personal phone")
        self.assertEqual(card["name"],"alex")
        self.assertEqual(card["device_limit"],1)
        self.apply("device-limit",key,"0")
        self.apply("device-add",key,"Laptop")
        with self.assertRaises(ValueError):
            self.apply("device-limit",key,"1")
        self.apply("device-revoke",key,did)
        self.assertEqual(len(self.call("show",key)["profiles"]),1)

    def test_device_partial_issue_recovery_and_reused_name(self):
        key = self.pair()[0]["id"]
        did = self.apply("device-add",key,"Phone")["device"]
        path = self.root / "etc/antizapret-vless/state.json"
        def issue(root,cmd,expected):
            self.assertEqual(cmd,["az-vless","add","azd"+did,"--days","7"])
            data = json.loads(path.read_bytes())
            data["users"]["azd"+did] = dict(az="new",vpn="other",expires=0)
            path.write_text(json.dumps(data))
            raise ValueError("interrupted")
        with patch.object(hub,"device_command",side_effect=issue), self.assertRaises(ValueError):
            self.apply("device-issue",key,did+" vless 7 default")
        with self.assertRaises(ValueError):
            self.apply("device-revoke",key,did)
        self.apply("device-recover",key,did)
        card = self.call("show",key)
        self.assertEqual(card["names"],["alex"])
        self.assertEqual(len(card["profiles"]),2)
        ref, = card["devices"][did]["refs"]
        with self.assertRaises(ValueError):
            self.apply("detach",key,ref)
        token = self.call("device-revoke",key,did)["confirm"]
        data = json.loads(path.read_bytes())
        data["users"]["azd"+did]["az"] = "replacement"
        path.write_text(json.dumps(data))
        with patch.object(hub,"device_command") as command:
            with self.assertRaises(ValueError):
                self.call("device-revoke",key,did,token)
            self.apply("device-clean",key,did)
            self.apply("device-revoke",key,did)
            command.assert_not_called()
        self.assertEqual(json.loads(path.read_bytes()),data)

    def test_device_bot_flow(self):
        key = self.pair()[0]["id"]
        did = self.apply("device-add",key,"Phone <1>")["device"]
        def issue(root,cmd,expected):
            path = self.root / "etc/antizapret-vless/state.json"
            data = json.loads(path.read_bytes())
            data["users"][cmd[2]] = dict(az="x",vpn="y",expires=0)
            path.write_text(json.dumps(data))
            return hub.fingerprint("vless",["x","y"])
        async def exercise():
            data = {}
            state = AsyncMock()
            state.clear.side_effect = data.clear
            state.get_data.side_effect = lambda: dict(data)
            state.update_data.side_effect = lambda **kw:data.update(kw)
            with (patch.object(bot,"installed_profiles",return_value=dict(vless="VLESS",vanilla="WG")),
                  patch.object(bot,"hub_call",AsyncMock(side_effect=self.call)),
                  patch.object(hub,"device_command",side_effect=issue) as add,
                  patch.object(bot,"card_presence",AsyncMock(return_value=(False,[dict(ip="192.0.2.1",seen=100)]))),
                  patch.object(bot,"show",AsyncMock()) as show):
                await bot.hub_menu(None,state,"devices:"+key)
                for label in ("Phone <1>","➕ Добавить протокол устройству","VLESS","7 дней","Подтвердить"):
                    buttons = [x for row in show.await_args.args[2].inline_keyboard for x in row]
                    self.assertFalse(any(x.text=="WG" for x in buttons))
                    self.assertTrue(all(len(x.callback_data.encode()) <= 64 for x in buttons))
                    button, = [x for x in buttons if x.text==label]
                    await bot.hub_menu(None,state,button.callback_data[4:])
                self.assertEqual(add.call_count,1)
                self.assertIn("Phone &lt;1&gt;",show.await_args.args[1])
                self.assertIn("192.0.2.1",show.await_args.args[1])
                self.assertIn("Офлайн",show.await_args.args[1])
        asyncio.run(exercise())

    def test_named_attach_flow(self):
        self.pair()
        self.put("antizapret-vless/state.json",json.dumps(dict(users={})))
        key = self.call("list")["clients"][0]["id"]
        async def exercise():
            data = {}
            state = AsyncMock()
            state.clear.side_effect = data.clear
            state.get_data.side_effect = lambda: dict(data)
            state.update_data.side_effect = lambda **kw:data.update(kw)
            async def create(name,svc,preset,duration):
                self.assertEqual((name,svc,duration),("alex","vless","7"))
                self.pair()
            with (patch.object(bot,"installed_profiles",return_value=dict(vless="VLESS",vanilla="WG")),
                  patch.object(bot,"hub_call",AsyncMock(side_effect=self.call)),
                  patch.object(bot,"attach_create",AsyncMock(side_effect=create)) as add,
                  patch.object(bot,"hub_card",AsyncMock(return_value=("alex",None))),
                  patch.object(bot,"show",AsyncMock()) as show):
                await bot.hub_menu(None,state,"new:"+key)
                for label in ("VLESS","7 дней","✅ Добавить"):
                    buttons = [x for row in show.await_args.args[2].inline_keyboard for x in row]
                    self.assertFalse(any(x.text=="WG" for x in buttons))
                    button, = [x for x in buttons if x.text==label]
                    self.assertLessEqual(len(button.callback_data.encode()),64)
                    await bot.hub_menu(None,state,button.callback_data[4:])
                await bot.hub_menu(None,state,button.callback_data[4:])
                self.assertEqual(add.await_count,1)
        asyncio.run(exercise())
        card, = self.call("list")["clients"]
        self.assertEqual((card["id"],len(card["profiles"])),(key,2))

    def test_matching_name_highlight_and_stock_pair(self):
        a,b = self.pair()
        _,markup = bot.hub_list(self.call("list"),parent=a["id"])
        self.assertEqual(markup.inline_keyboard[0][0].style,"success")
        self.put("wireguard/antizapret.conf","")
        key = self.call("list")["clients"][0]["id"]
        arg = json.dumps(["alex","vanilla"])
        plan = self.call("attach",key,arg)
        self.pair()
        with self.assertRaises(ValueError):
            self.call("attach",key,arg,plan["confirm"])
        self.put("wireguard/vpn.conf","# Client = alex\n[Peer]\nPublicKey = key2\n")
        self.call("attach",key,arg,plan["confirm"])
        card, = self.call("list")["clients"]
        self.assertEqual(len(card["profiles"]),3)

    def test_bot_pages_and_callback_size(self):
        self.put("antizapret-vless/state.json", json.dumps(dict(users={
            "x"*28 + str(i): dict(az=str(i), vpn="b", expires=0) for i in range(32)})))
        data = self.call("list")
        for parent in ("", data["clients"][0]["id"]):
            text, markup = bot.hub_list(data, page=1, parent=parent)
            buttons = [x.callback_data for row in markup.inline_keyboard for x in row]
            self.assertTrue(all(len(x.encode()) <= 64 for x in buttons))
            self.assertTrue(any(x.endswith(":2") for x in buttons))

    def test_stock_and_layers(self):
        self.put("wireguard/antizapret.conf", "# Client = alex\n# PrivateKey = SECRET\n[Peer]\nPublicKey = SECRET1\n")
        self.put("openvpn/easyrsa3/pki/ca.crt", "CA")
        self.put("openvpn/easyrsa3/pki/index.txt",
                 "V\t301231235959Z\t\t01\tunknown\t/CN=antizapret-server\n"
                 "R\t301231235959Z\t250101010101Z\t02\tunknown\t/CN=alex\n")
        before = self.snapshot()
        stock = inspect(self.root)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(len(stock["same_name"]["alex"]), 2)
        awg = "amnezia/amneziawg/"
        self.put(awg + "services.env", "AZ3_IFACE='my-az'\nLAYER3=0\n")
        self.put(awg + "obfuscation3.env", "AWG_RandomTrailers='on'\n")
        self.put(awg + "my-az.conf", "[Peer]\n# alex\nPublicKey = SECRET2\nPresharedKey = SECRET\n")
        self.put(awg + "vpn-awg.conf", "[Peer]\n# Alex\nPublicKey = SECRET3\n")
        self.put(awg + "az-awg31.conf", "[Peer]\n# alex\nPublicKey = SECRET4\n")
        self.put("antizapret-vless/state.json", json.dumps(dict(users=dict(
            alex=dict(az="SECRET5", vpn="SECRET6", token="SECRET", expires=1)))))
        before = self.snapshot()
        merged = inspect(self.root)
        self.assertEqual(merged, inspect(self.root))
        self.assertEqual(before, self.snapshot())
        self.assertFalse(merged["issues"])
        self.assertNotIn("SECRET", json.dumps(merged))
        self.assertEqual(len(merged["records"]), 6)
        self.assertEqual(list(merged["same_name"]), ["alex"])
        self.assertEqual(len(set(merged["same_name"]["alex"])), 5)
        self.assertTrue(set(stock["same_name"]["alex"]) <= set(merged["same_name"]["alex"]))
        self.assertEqual(next(r for r in merged["records"] if r["source"] == "awg3/antizapret")["version"], "3.1")
        self.assertNotIn("alex", json.dumps(summary(merged)))
        self.assertEqual(compare(stock, merged)["added"], 4)
        self.assertFalse(any(compare(merged, inspect(self.root)).values()))

    def test_deadlines_and_reissued_keys(self):
        path = self.put("amnezia/amneziawg/vpn-awg.conf", "[Peer]\n# a\nPublicKey = FIRST\n")
        ledger = self.root / "opt/antizapret-awg/expiry.tsv"
        ledger.parent.mkdir(parents=True)
        ledger.write_text("a\tvpn\t1000\n")
        old = inspect(self.root)
        self.assertEqual(old["records"][0]["expires"], 1000)
        ledger.write_text("a\tvpn\t2000\n")
        self.assertEqual(compare(old, inspect(self.root))["changed"], 1)
        path.write_text("[Peer]\n# a\nPublicKey = SECOND\n")
        diff = compare(old, inspect(self.root))
        self.assertEqual((diff["missing"], diff["added"], diff["changed"]), (1, 1, 0))

    def test_partial_data(self):
        self.put("wireguard/vpn.conf", "[Peer]\nPublicKey = SECRET\n")
        self.put("antizapret-vless/state.json", "{SECRET")
        self.put("amnezia/amneziawg/services.env", "LAYER2=1\nAZ_IFACE=../../bad\n")
        data = inspect(self.root)
        self.assertEqual(len(data["records"]), 1)
        self.assertIsNone(data["records"][0]["name"])
        self.assertCountEqual(data["issues"], ["unnamed:wg/vpn", "invalid:vless",
                                               "invalid-interface:awg2/antizapret", "missing:awg2/vpn"])
        self.assertNotIn("SECRET", json.dumps(data))


if __name__ == "__main__":
    unittest.main()
