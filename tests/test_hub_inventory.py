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
                settings = buttons["Выбор приложений для клиента"].removeprefix("hub:")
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
            with (patch.object(bot, "hub_call", AsyncMock(side_effect=lambda *a: hub.request(fixture.root, *a))),
                  patch.object(bot, "show", AsyncMock()) as display):
                async def click(action):
                    await bot.hub_menu(cb, state, action.removeprefix("hub:"))
                    rows = display.await_args.args[2].inline_keyboard
                    return {b.text: b.callback_data for row in rows for b in row}

                buttons = await click("sharing:" + key)
                buttons = await click(buttons["Выбрать заново"])
                self.assertEqual(sum(v.startswith("hub:toggle:") for v in buttons.values()), 2)
                self.assertFalse(any("Полный VPN" in label for label in buttons))
                buttons = await click(next(v for label, v in buttons.items() if "AWG 3.1" in label))
                buttons = await click(buttons["Проверить выбор · 1"])
                self.assertIn("🔗 Сохранить прежнюю ссылку", buttons)
                buttons = await click(buttons["🔄 Создать новую ссылку"])
                stale = buttons["Подтвердить в течение 2 минут"]
                self.assertIn("Прежняя общая страница", display.await_args.args[1])
                profile = f"hub:open:{key}:{ref[:20]}"
                buttons = await click(profile)
                admin_button = buttons["📥 Скачать конфиг"]
                buttons = await click(buttons["Выбор приложений для клиента"])
                self.assertEqual(buttons["⬅️ Назад"], profile)
                buttons = await click(buttons["✅ AmneziaWG"])
                buttons = await click(buttons["✅ Скачивание .conf и QR"])
                buttons = await click(buttons["Сохранить"])
                current = buttons["Подтвердить"]
                with self.assertRaisesRegex(ValueError, "устарело"):
                    await click(stale)
                self.assertIsNotNone(resolve(original["file"]))
                buttons = await click(current)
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
                buttons = await click(next(v for label, v in buttons.items() if "AWG 3.1" in label))
                self.assertIn("AmneziaVPN", buttons)
                self.assertNotIn("AmneziaWG", buttons)
                buttons = await click(buttons["Проверить выбор · 1"])
                buttons = await click(buttons["🔗 Сохранить прежнюю ссылку"])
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
                self.assertEqual(conf.read_text(), raw)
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
                ["👥 Клиенты"], ["ℹ️ Информация","🩺 Диагностика"], ["🧩 Компоненты"], ["🔄 Обновление"],
                ["💾 Бэкап","♻️ Восстановить"]])
            with patch.object(bot,"show",AsyncMock()) as show, patch.object(bot.bot_components, "kb", lambda rows: rows):
                owner = SimpleNamespace(id=42, type="private")
                cb = SimpleNamespace(message=SimpleNamespace(chat=owner), from_user=owner, answer=AsyncMock())
                for key, expected in (("component:2","reconf:preset:2"), ("component:3","reconf3:preset"),
                                      ("component:page","style:menu"), ("component:list","component:page")):
                    cb.data = key
                    asyncio.run(bot.on_cb(cb, AsyncMock()))
                    self.assertIn(expected,str(show.await_args.args[2]))
                    if key == "component:page":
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
            c = SimpleNamespace(message=message)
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
        message = SimpleNamespace(chat=SimpleNamespace(id=42, type="private"), from_user=sender, answer=AsyncMock())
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
            await bot.hub_input(message, state)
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
            await click(buttons["🔐 Режимы доступа"])
            await click(buttons["Отключить полный VPN"])
            await click(buttons["⬅️ Назад"])
            self.assertNotIn("access",self.call("show",key))
            await click(buttons["Отключить полный VPN"])
            await click(buttons["Подтвердить в течение 2 минут"])
            self.assertEqual(self.call("show",key)["access"]["disabled_modes"],["vpn"])
            await click(buttons["Включить полный VPN"])
            await click(buttons["Подтвердить в течение 2 минут"])
            await click(buttons["⬅️ Назад"])
            for label, custom, value in (("📅 Доступ и срок", "Другой срок или дата", "31.12.2090"),
                                         ("📦 Квота", "Свой объём", "12,5")):
                await click(buttons[label])
                await click(buttons[custom])
                await click(buttons["⬅️ Назад"])
                await click(buttons[custom])
                await enter(value)
                await click(buttons["⬅️ Назад"])
                self.assertIn(custom, buttons)
                field = "access" if label == "📅 Доступ и срок" else "budget"
                self.assertNotIn(field, self.call("show", key))
                self.assertIn("office12", await click(buttons["⬅️ Назад"]))
                self.assertNotIn("hub_pending", data)
                await click(buttons[label])
                await click(buttons[custom])
                await enter(value)
                self.assertIn("office12", await click(buttons["Подтвердить в течение 2 минут"]))
                self.assertEqual(buttons[label].split(":")[-1], key)
                self.assertEqual(buttons["⬅️ К списку"], "clients:menu")
            card = self.call("show", key)
            self.assertEqual(card["budget"]["limit"], 25 * 1024**3 // 2)
            self.assertEqual(time.gmtime(card["access"]["until"]).tm_year, 2091)
            await click(buttons["📦 Квота"])
            await click(buttons["100 ГБ"])
            nonce, _, *args = data["hub_pending"]
            data["hub_pending"] = (nonce, time.monotonic() - 1, *args)
            self.assertIn("устарело", await click(buttons["Подтвердить в течение 2 минут"]))
            self.assertEqual(self.call("show", key)["budget"], card["budget"])
            await click("hub:card:" + key)
            await click(buttons["📦 Квота"])
            await click(buttons["Пополнить"])
            await enter("1,5")
            confirm = buttons["Подтвердить в течение 2 минут"]
            await click(confirm)
            self.assertIn("устарело", await click(confirm))
            self.assertEqual(self.call("show", key)["budget"]["limit"], 14 * 1024**3)
            await click("hub:card:" + key)
            await click(buttons["⬅️ К списку"])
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

    def test_compact_card_protocols_and_stats_navigation(self):
        from client_card import card_actions
        key = self.pair()[0]["id"]
        end = int(time.time()) + 86400
        profiles = [
            dict(name="alex", service=service, label=label + " · " + mode, ref=str(i)*32)
            for i, (service, label, mode) in enumerate(
                (s, l, m) for s, l in (("vanilla","WG"), ("antizapret","AWG 2.0"), ("antizapret3","AWG 3.1"))
                for m in ("AntiZapret","VPN"))]
        profiles.extend([dict(name="alex",service="ovpn",label="OpenVPN",ref="6"*32,expires="361211000000Z"),
                         dict(name="alex",service="vless",label="VLESS",ref="7"*32,expires=end),
                         dict(name="azd1",service="vless",label="VLESS",ref="8"*32,expires=end,device="d")])
        card = dict(self.call("show",key), profiles=profiles, names=["alex"], name="alex", mode_access=True,
                    devices={"d": {"label":"Phone"}}, access={"until": end, "disabled_modes":["vpn"]},
                    delete_at=end+259200)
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
                await click(buttons["⚪ OpenVPN"])
                self.assertEqual(buttons["⬅️ Назад"],"hub:protocols:"+key)
                await click(buttons["⬅️ Назад"])
                self.assertEqual(await click(buttons["⬅️ Назад"]),text)
                self.assertIn("Последние IP",await click(buttons["📊 Статистика"]))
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
        self.assertEqual(first.index("hub:new:" + a["id"]),
                         1 + max(i for i, action in enumerate(first) if action.startswith("hub:open:")))
        self.assertIn("hub:budget:"+a["id"],[b.callback_data for row in menu.inline_keyboard for b in row])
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

    def test_geo_bad_second_download_preserves_pair(self):
        import hashlib
        from unittest.mock import MagicMock
        assets = [dict(name=n, size=len(n), digest="sha256:"+hashlib.sha256(n.encode()).hexdigest(),
                       browser_download_url="https://github.com/P3TERX/GeoLite.mmdb/releases/download/example/"+n)
                  for n in az_geo.FILES]
        def fetch(url, timeout):
            if url == az_geo.RELEASE:
                return io.BytesIO(json.dumps(dict(assets=assets)).encode())
            return io.BytesIO(url.split("/")[-1].encode())
        def reader(path):
            ctx = MagicMock()
            ctx.__enter__.return_value.metadata.return_value.database_type = Path(path).stem
            return ctx
        with patch.dict(os.environ,AZ_GEO_LOOKUP="1"), patch.object(az_geo,"CONFIG",self.root), \
                patch.object(az_geo,"DATA",self.root/"db"), patch.object(az_geo,"get",side_effect=fetch), \
                patch.object(az_geo,"reader",return_value=SimpleNamespace(open_database=reader)):
            az_geo.update()
            previous = az_geo.generation()
            assets[1]["digest"] = "sha256:" + "0"*64
            with self.assertRaisesRegex(ValueError,"SHA256"):
                az_geo.update()
            self.assertEqual(az_geo.generation(),previous)
            for name in az_geo.FILES:
                self.assertEqual((previous/name).read_text(),name)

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
            await click(buttons["📱 Устройства · 0"])
            await click(buttons["Лимит устройств"])
            await enter("1")
            await click(buttons["Подтвердить"])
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
            await click(buttons["➕ Добавить протокол"])
            await click(buttons["VLESS"])
            await click(buttons["1 день"])
            self.assertFalse(calls)
            await click(buttons["Подтвердить"])
            self.assertEqual(calls[-1][1], "add")
            await click(buttons["Включить HWID"])
            text = await click(buttons["Подтвердить"])
            self.assertIn("ожидается первый запрос", text)
            did, = self.call("show", key)["devices"]
            marker = self.root / "var/lib/az-hub-hwid" / ("1" * 64)
            marker.parent.mkdir(parents=True)
            marker.touch()
            self.assertIn("HWID · привязан", await click("hub:phone:" + key + ":" + did))
            await click(buttons["Сбросить HWID"])
            self.assertIn("ожидается первый запрос", await click(buttons["Подтвердить"]))
            await click(buttons["Отключить"])
            self.assertIn("HWID · выключен", await click(buttons["Подтвердить"]))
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
            self.assertEqual(self.call("show", key)["profiles"], owner["profiles"])

        with patch.object(bot, "hub_script", return_value=Path(__file__)), \
                patch.object(bot, "hub_call", AsyncMock(side_effect=self.call)), \
                patch.object(bot, "installed_profiles", return_value={"vless": "VLESS"}), \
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
                for label in ("Phone <1>","➕ Добавить протокол","VLESS","7 дней","Подтвердить"):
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
