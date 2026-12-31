"""Follow actual admin buttons and CLI choices to an isolated registry. No live helpers."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

BIN = Path(__file__).resolve().parents[1] / "overlay/bin"
sys.path.insert(0, str(BIN))
import az_access
import az_bot_profiles
import az_bot_reader
import az_clients as hub
import az_console as ui
import az_console_card
import az_registry_delete as deletion
from test_vless import bot


class Deletion(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "run").mkdir()
        self.path = self.root / hub.STORE
        self.path.parent.mkdir(parents=True)
        self.env = self.path.parent / "bot.env"
        self.env.write_text("AWG_BOT_ADMINS=42,43\n")
        self.env.chmod(0o600)
        self.vless = self.root / "etc/antizapret-vless/state.json"
        self.vless.parent.mkdir(parents=True)
        self.vless.write_text(json.dumps(dict(users={
            "alex": dict(az="example-1", vpn="example-2", expires=0),
            "other": dict(az="example-3", vpn="example-4", expires=0),
        })))
        self.awg = self.root / "etc/amnezia/amneziawg/az-awg31.conf"
        self.awg.parent.mkdir(parents=True)
        self.did = "f"*12
        self.awg.write_text("[Peer]\n# azd" + self.did + "\nPublicKey = fixture-key\n")
        self.stock = [self.root / "etc/wireguard" / (mode + ".conf") for mode in ("antizapret", "vpn")]
        self.stock[0].parent.mkdir()
        for file in self.stock:
            file.write_text("# Client = alex\n[Peer]\nPublicKey = stock-key\n")
        self.index = self.root / "etc/openvpn/easyrsa3/pki/index.txt"
        self.index.parent.mkdir(parents=True)
        self.index.with_name("ca.crt").write_text("issuer")
        self.index.write_text("V\t301231000000Z\t\tF1\tunknown\t/CN=alex\n")
        data = hub.inspect(self.root)
        self.assertFalse(data["issues"])
        refs = {r["source"]: r["ref"] for r in data["records"] if r["name"] != "other"}
        self.assertEqual(len(refs), 5)
        self.key = refs["vless"][:20]
        other = next(r["ref"] for r in data["records"] if r["name"] == "other")
        self.other = other[:20]
        self.alias = "not-a-real-grant"
        hub.save(self.path, {
            self.key: dict(refs=list(refs.values()), description="private-note", public=[],
                           devices={self.did: dict(label="Телефон <A>", refs=[refs["awg31/antizapret"]])},
                           share=dict(token=self.alias), telegram_anchor="private-anchor"),
            self.other: dict(refs=[other], public=[], description="preserve",
                             share=dict(token="other-page"), telegram_anchor="other-anchor"),
        })
        self.neighbor = hub.load(self.path)[self.other]
        self.calls = []
        self.enterContext(patch.object(az_access, "remove_one", side_effect=self.remove))

    def remove(self, root, svc, name, row):
        self.assertEqual(root, self.root)
        self.assertIn(row["ref"], hub.load(self.path)[self.key]["refs"])
        self.assertNotEqual(name, "other")
        self.calls.append((svc, name))
        if svc == "vanilla":
            for file in self.stock:
                file.write_text("")
        elif svc == "ovpn":
            self.index.write_text(self.index.read_text().replace("V\t", "R\t"))
        elif svc == "antizapret31":
            self.awg.write_text("")
        elif svc == "vless":
            data = json.loads(self.vless.read_text())
            del data["users"][name]
            self.vless.write_text(json.dumps(data))
        else:
            self.fail(svc)

    def verify(self):
        self.assertCountEqual(self.calls, [("vanilla", "alex"), ("ovpn", "alex"),
                                            ("antizapret31", "azd"+self.did), ("vless", "alex")])
        self.assertEqual([x["id"] for x in hub.request(self.root, "list")["clients"]], [self.other])
        groups = hub.load(self.path)
        self.assertEqual(groups[self.other], self.neighbor)
        self.assertTrue(groups[self.key]["retired"])
        self.assertEqual(len(groups[self.key]["refs"]), 1)
        self.assertEqual(json.loads(self.vless.read_text())["users"]["other"]["az"], "example-3")
        self.assertNotIn(self.alias, self.path.read_text())
        self.assertNotIn("private-anchor", self.path.read_text())
        self.assertEqual(self.env.read_text(), "AWG_BOT_ADMINS=42,43\n")

    def request(self, token=""):
        return hub.request(self.root, "client-delete", self.key, confirm=token)

    def check_preview(self, text):
        for label in ("alex", "WireGuard", "OpenVPN", "VLESS", "AWG 3.1", "Телефон", "/my",
                      "Страница подключения", "Подписки", "нельзя"):
            self.assertIn(label, text)
        for private in (self.alias, "fixture-key", "example-1", "private-anchor", "private-note", "other"):
            self.assertNotIn(private, text)
        self.assertFalse(self.calls)

    def test_cli_selected_profile_keeps_sibling_grants_and_neighbor(self):
        groups = hub.load(self.path)
        original = groups[self.key]
        original["share"].update(follows_card=True, items=[dict(ref=ref, file="file"+str(i))
                                                        for i, ref in enumerate(original["refs"])])
        original["public"] = list(original["refs"])
        hub.save(self.path, groups)
        before = self.path.read_bytes()
        card = hub.request(self.root, "show", self.key)
        victim = next(p["ref"] for p in card["profiles"] if p["service"] == "vless")
        steps = iter(["alex", "Управление клиентом", "Профили и ключи", "VLESS", "Удалить профиль", None,
                      "VLESS", "Удалить профиль", "Подтвердить", None, None, None, None])
        def choose(title, options, hint="", *args, **kw):
            pick = next(steps)
            if title == "Удалить профиль":
                self.assertIn("оба режима и подписки", hint)
                self.assertIn("Останутся", hint)
                self.assertNotIn(self.alias, hint)
                self.assertEqual(kw["default"], 0)
                self.assertEqual(self.path.read_bytes(), before)
            if self.calls and title.startswith("Профили и ключи"):
                self.assertIn("Профиль удалён", hint)
                self.assertNotIn("VLESS", " ".join(options))
            return next(i for i, x in enumerate(options, 1) if pick in x) if pick else 0
        with patch.object(ui, "choose", side_effect=choose), patch.object(ui, "protocols", return_value={"vless"}):
            ui.clients(self.root)
        self.assertEqual(self.calls, [("vless", "alex")])
        saved = hub.load(self.path)
        self.assertEqual(saved[self.other], self.neighbor)
        remaining = saved[self.key]
        self.assertNotIn(victim, remaining["refs"])
        self.assertEqual(remaining["public"], remaining["refs"])
        self.assertEqual(remaining["share"]["items"], [i for i in original["share"]["items"] if i["ref"] != victim])
        self.assertEqual(remaining["share"]["token"], self.alias)
        for field in ("client_id", "devices", "telegram_anchor", "description"):
            self.assertEqual(remaining[field], original[field])

    def test_cli_profile_pair_and_last_profile_explicit_warning(self):
        import az_console_card as cards
        def choose(title, options, hint="", *args, **kw):
            self.assertEqual(kw["default"], 0)
            if title == "Удаление клиента":
                self.assertIn("последний профиль", hint)
                return 0
            self.assertIn("WireGuard / AWG 1.5 · оба режима", hint)
            return 1
        with patch.object(ui, "protocols", return_value={"vanilla", "vless"}), patch.object(ui, "choose", side_effect=choose):
            card = hub.request(self.root, "show", self.key)
            wg = next(p for p in card["profiles"] if p["service"] == "vanilla")
            self.assertFalse(cards.delete_profile(self.root, card, wg)[0])
            self.assertEqual(self.calls, [("vanilla", "alex")])
            self.assertEqual(len(hub.request(self.root, "show", self.key)["profiles"]), 3)
            neighbor = hub.request(self.root, "show", self.other)
            self.assertEqual(cards.delete_profile(self.root, neighbor, neighbor["profiles"][0]), (False, ""))
        self.assertEqual(hub.load(self.path)[self.other], self.neighbor)

    def test_last_profile_opened_after_matrix_returns_to_list(self):
        for path in (self.awg, self.index, *self.stock):
            path.write_text("")
        groups = hub.load(self.path)
        victim = next(r["ref"] for r in hub.inspect(self.root)["records"] if r["name"] == "alex")
        groups[self.key]["refs"] = [victim]
        groups[self.key].pop("devices")
        hub.save(self.path, groups)
        steps = iter(["alex", "Подключения", "back", "Управление клиентом", "Профили и ключи", "VLESS", "Удалить профиль",
                      "Подтвердить", None])
        def choose(title, options, hint="", *args, **kw):
            pick = next(steps)
            if pick == "back":
                self.assertIn("Подключения", title)
                self.assertNotIn("Профили и ключи", options)
                return 0
            if not pick:
                self.assertIn("Клиенты", title)
                self.assertIn("Клиент удалён · alex", hint)
                return 0
            return next(i for i, x in enumerate(options, 1) if pick in x)
        with patch.object(ui, "choose", side_effect=choose), patch.object(ui, "protocols", return_value={"vless"}):
            ui.clients(self.root)
        self.assertEqual(self.calls, [("vless", "alex")])
        self.assertEqual(hub.load(self.path), {self.other: self.neighbor})

    def test_cli_no_remove_in_statistics_file_delivery_or_device_details(self):
        import az_console_card as cards
        card = hub.request(self.root, "show", self.key)
        device = next(row for row in card["profiles"] if row.get("device"))
        choices = iter([1, 0, 0, 1, 0, 0, 0])
        screens = []
        def choose(title, options, *args, **kw):
            self.assertNotIn("Удалить профиль", options)
            if "Все конфиги" in options:
                screens.append(title)
            return next(choices)
        with patch.object(ui, "choose", side_effect=choose):
            cards.profiles(self.root, self.key, files_only=True)
            cards.profiles(self.root, self.key, stats=True)
            cards.profile_info(self.root, card, device, {}, manage=True)
        self.assertEqual(len(screens), 3)
        self.assertFalse(self.calls)

    def test_cli_profile_rechecks_ownership_after_preview(self):
        import az_console_card as cards
        card = hub.request(self.root, "show", self.key)
        vl = next(p for p in card["profiles"] if p["service"] == "vless")
        def move(*_):
            groups = hub.load(self.path)
            groups[self.key]["refs"].remove(vl["ref"])
            groups[self.other]["refs"].append(vl["ref"])
            hub.save(self.path, groups)
            return True
        with patch.object(ui, "protocols", return_value={"vless"}), patch.object(ui, "approve", side_effect=move):
            with self.assertRaisesRegex(ValueError, "изменилась"):
                cards.delete_profile(self.root, card, vl)
        self.assertFalse(self.calls)

    def test_console_real_choices_cancel_then_confirm(self):
        before = self.path.read_bytes()
        choices = iter(["alex", "Управление клиентом", "Удалить клиента", None, "Удалить клиента", "Подтвердить", None])
        def select(title, options, hint="", *args, **kwargs):
            if title == "Удаление клиента":
                self.check_preview(hint)
                self.assertEqual(self.path.read_bytes(), before)
                self.assertEqual(kwargs.get("default"), 0)
            if self.calls:
                self.assertIn("Клиент удалён", hint)
            label = next(choices)
            if label is None:
                return 0
            return next(i for i, option in enumerate(options, 1) if option.startswith(label))
        with patch.object(ui, "choose", side_effect=select):
            ui.clients(self.root)
        self.verify()

    def proxy(self, external=False):
        from test_mt_users import Users
        mt = Users()
        self.addCleanup(mt.doCleanups)
        mt.setUp()
        shutil.copytree(self.root, mt.root, dirs_exist_ok=True)
        self.stock = [mt.root / f.relative_to(self.root) for f in self.stock]
        for field in ("path", "env", "vless", "awg", "index"):
            setattr(self, field, mt.root / getattr(self, field).relative_to(self.root))
        self.root, mt.key, mt.other = mt.root, self.key, self.other
        if external:
            mt.apply("bind", mt.cli()["choices"][0]["id"])
        else:
            mt.apply("create")
        return mt

    def bot_menu(self, uid=43):
        reader = bot.registry_reader
        actor = SimpleNamespace(type="private", id=uid)
        cb = SimpleNamespace(message=SimpleNamespace(chat=actor, message_id=7), from_user=actor, answer=AsyncMock())
        state, data = AsyncMock(), {}
        state.get_data.side_effect = lambda: dict(data)
        state.update_data.side_effect = lambda **kw: data.update(kw)
        state.clear.side_effect = data.clear
        def exchange(socket, payload, *args):
            raw = json.dumps(payload).encode()
            if socket == reader.SOCKET:
                return az_bot_reader.read_view(self.root, raw)
            if socket == reader.COMPONENT_SOCKET:
                import az_bot_components
                return az_bot_components.reply(self.root, raw)
            self.assertEqual(socket, reader.PROFILES_SOCKET)
            return az_bot_profiles.respond(self.root, raw)
        self.enterContext(patch.dict(os.environ, AZ_HUB_BOT_ISOLATED="1"))
        self.enterContext(patch.object(reader, "exchange", side_effect=exchange))
        self.enterContext(reader.reading_as(actor.id))
        self.enterContext(patch.object(bot.bot_admins, "request_actor", return_value=actor.id))
        self.enterContext(patch.object(bot, "is_admin", side_effect=lambda uid: uid == actor.id))
        self.enterContext(patch.object(bot, "manager", side_effect=lambda uid: uid == 42))
        show = self.enterContext(patch.object(bot, "show", new=AsyncMock(return_value=None)))
        async def click(action):
            cb.data = action
            show.reset_mock()
            await bot.on_cb(cb, state)
            self.assertTrue(show.await_count, action)
            return show.await_args.args[1]
        def button(label):
            _, text, markup = show.await_args.args
            links = {b.text: b.callback_data for row in markup.inline_keyboard for b in row}
            self.assertTrue(any(label in title for title in links), (text, list(links)))
            return next(v for title, v in links.items() if label in title)
        return click, button, show

    async def test_bot_list_card_extra_preview_cancel_confirm_and_replay(self):
        click, button, show = self.bot_menu()
        await click("clients:menu")
        await click(button("alex"))
        await click(button("Управление клиентом"))
        text = await click(button("Удалить клиента"))
        self.check_preview(text)
        self.assertIn("&lt;A&gt;", text)
        stale = button("Удалить в течение")
        await click(button("Назад"))
        self.assertFalse(self.calls)
        self.assertIn("hub:edit:", button("Описание"))
        await click(button("Удалить клиента"))
        confirm = button("Удалить в течение")
        self.assertIn("устарело", await click(stale))
        self.assertIn("Клиент удалён", await click(confirm))
        await click(button("К списку клиентов"))
        self.assertEqual(button("other"), "hub:card:" + self.other)
        self.assertNotIn("alex", [b.text for row in show.await_args.args[2].inline_keyboard for b in row])
        self.assertIn("устарело", await click(confirm))
        self.verify()

    async def test_bot_proxy_choice_bound_to_account_and_preview(self):
        mt = self.proxy()
        click, button, _ = self.bot_menu(42)
        start = "hub:client-delete:" + self.key
        before = mt.files()
        self.assertIn("MTProxyL", await click(start))
        old = button("Удалить вместе")
        self.assertLessEqual(len(old.encode()), 64)
        preview = await click(button("Сохранить прокси"))
        self.assertIn("отвязан", preview)
        self.check_preview(preview)
        cancel = button("Удалить в течение")
        await click(button("Назад"))
        self.assertEqual(mt.files(), before)
        await click(start)
        delete = button("Удалить вместе")
        self.assertIn("устарело", await click(old))
        preview = await click(delete)
        self.check_preview(preview)
        self.assertIn("ссылка перестанет работать", preview)
        confirm = button("Удалить в течение")
        self.assertIn("устарело", await click(cancel))
        self.assertIn("Пользователь MTProxyL удалён", await click(confirm))
        self.assertIn("устарело", await click(confirm))
        self.assertEqual(mt.files()[:2], mt.baseline[:2])
        self.verify()

    async def test_bot_external_proxy_only_unbind_even_with_forged_choice(self):
        mt = self.proxy(external=True)
        click, button, show = self.bot_menu(42)
        self.assertIn("вне AZ Hub", await click("hub:client-delete:" + self.key))
        self.assertNotIn("Удалить вместе", str(show.await_args.args[2]))
        keep = button("Сохранить прокси")
        self.assertIn("устарело", await click(keep.replace(".unbind", ".delete")))
        self.assertIn("отвязан", await click(keep))
        self.assertIn("Прокси сохранён", await click(button("Удалить в течение")))
        self.assertEqual(mt.files()[:2], mt.baseline[:2])
        self.verify()

    async def test_bot_proxy_ordinary_admin_blocked_before_changes(self):
        mt = self.proxy()
        before = mt.files()
        click, _, _ = self.bot_menu()
        self.assertIn("суперадминистратор", await click("hub:client-delete:" + self.key))
        self.assertEqual(mt.files(), before)
        self.assertFalse(self.calls)

    async def test_bot_proxy_rebound_before_confirmation_keeps_both_accounts(self):
        mt = self.proxy()
        click, button, _ = self.bot_menu(42)
        await click("hub:client-delete:" + self.key)
        await click(button("Удалить вместе"))
        ticket = button("Удалить в течение")
        mt.apply("unbind", mt.cli()["binding"])
        mt.apply("bind", next(row["id"] for row in mt.cli()["choices"] if "private_client" in str(row)))
        before = mt.files()
        self.assertNotIn("Клиент удалён", await click(ticket))
        self.assertEqual(mt.files(), before)
        self.assertFalse(self.calls)

    def test_cli_last_profile_routes_to_card_choice_without_bypassing_direct_guard(self):
        mt = self.proxy()
        mt.key = self.other
        mt.apply("create")
        before = mt.files()
        card = hub.request(self.root, "show", self.other)
        with patch.object(ui, "protocols", return_value={"vless"}), patch.object(ui, "choose", return_value=0) as choose:
            with self.assertRaisesRegex(ValueError, "Привязан MTProxyL"):
                deletion.profile_plan(self.root, "other", "vless")
            self.assertEqual(az_console_card.delete_profile(self.root, card, card["profiles"][0]), (False, ""))
            self.assertEqual(choose.call_args.args[1], ["Сохранить прокси", "Удалить вместе с MTProxyL"])
        self.assertEqual(mt.files(), before)
        self.assertFalse(self.calls)

    def test_cli_interrupted_after_proxy_step_never_deletes_the_proxy_twice(self):
        mt = self.proxy()
        card = hub.request(self.root, "show", self.key)
        with patch.object(ui, "choose", return_value=2), patch.object(ui, "approve", return_value=True), \
                patch.object(az_access, "remove_one", side_effect=OSError):
            with self.assertRaisesRegex(ValueError, "MTProxyL уже обработан"):
                az_console_card.delete_client(self.root, card)
        self.assertEqual(mt.files()[:2], mt.baseline[:2])
        again = self.request()
        self.assertNotIn("proxy", again)
        self.request(again["confirm"])
        self.verify()

    def test_cli_proxy_choices_cancel_new_connection_then_keep(self):
        mt = self.proxy()
        before = mt.files()
        card = hub.request(self.root, "show", self.key)
        def approve(title, lines):
            self.assertIn("ссылка перестанет работать", "\n".join(lines))
            mt.active["alex"] = 1
            return True
        with patch.object(ui, "choose", return_value=2) as choose, patch.object(ui, "approve", return_value=False) as ok:
            self.assertFalse(az_console_card.delete_client(self.root, card))
            self.assertEqual(choose.call_args.args[1], ["Сохранить прокси", "Удалить вместе с MTProxyL"])
            ok.side_effect = approve
            with self.assertRaises(ValueError):
                az_console_card.delete_client(self.root, card)
        self.assertEqual(mt.files(), before)
        self.assertFalse(self.calls)
        with patch.object(ui, "choose", return_value=1) as choose, patch.object(ui, "approve", return_value=True):
            self.assertTrue(az_console_card.delete_client(self.root, card))
            self.assertEqual(choose.call_args.args[1], ["Сохранить прокси"])
            self.assertIn("активные соединения", choose.call_args.args[2])
        self.assertEqual(mt.files()[:2], before[:2])
        self.verify()

    def test_cli_external_proxy_detach_only(self):
        mt = self.proxy(external=True)
        card = hub.request(self.root, "show", self.key)
        with patch.object(ui, "choose", return_value=1) as choose, patch.object(ui, "approve", return_value=True):
            self.assertTrue(az_console_card.delete_client(self.root, card))
            self.assertEqual(choose.call_args.args[1], ["Сохранить прокси"])
            self.assertIn("вне AZ Hub", choose.call_args.args[2])
        self.assertEqual(mt.files()[:2], mt.baseline[:2])
        self.verify()

    def test_cli_owned_proxy_delete(self):
        mt = self.proxy()
        card = hub.request(self.root, "show", self.key)
        with patch.object(ui, "choose", return_value=2), patch.object(ui, "approve", return_value=True):
            self.assertTrue(az_console_card.delete_client(self.root, card))
        self.assertEqual(mt.files()[:2], mt.baseline[:2])
        self.verify()

    def test_cli_preview_no_side_effect_and_stale_or_changed_credential(self):
        before = self.path.read_bytes()
        result = subprocess.run([sys.executable, "-IB", str(BIN/"az_clients.py"), "--root", str(self.root),
                                 "client-delete", self.key], check=True, text=True, capture_output=True)
        preview = json.loads(result.stdout)
        self.check_preview(preview["text"])
        token = preview["confirm"]
        with patch.object(deletion.time, "time", return_value=int(token.split(".")[0])+121):
            with self.assertRaisesRegex(ValueError, "устарело"):
                self.request(token)
        with self.assertRaises(ValueError):
            hub.request(self.root, "client-delete", self.other, confirm=token)
        groups = hub.load(self.path)
        groups[self.key]["share"]["token"] = "new-page"
        hub.save(self.path, groups)
        with self.assertRaisesRegex(ValueError, "изменилась"):
            self.request(token)
        self.path.write_bytes(before)
        self.awg.write_text(self.awg.read_text().replace("fixture-key", "new-key"))
        with self.assertRaisesRegex(ValueError, "сверить"):
            self.request(token)
        self.assertFalse(self.calls)
        self.assertEqual(self.path.read_bytes(), before)

    def test_mixed_ownership_stock_pair_and_proxy_fail_before_any_write(self):
        import az_mt_store as mt
        token = self.request()["confirm"]
        original = self.path.read_bytes()
        groups = hub.load(self.path)
        groups[self.other]["refs"].append(groups[self.key]["refs"].pop(0))
        hub.save(self.path, groups)
        with self.assertRaises(ValueError):
            self.request()
        self.path.write_bytes(original)
        (self.root / mt.BINDINGS).parent.mkdir(parents=True, exist_ok=True)
        store = self.root / mt.BINDINGS
        store.write_text(json.dumps(dict(proxy=dict(client=groups[self.key]["client_id"], owned=False,
                                                    identity="d"*64, id="a"*16))))
        store.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "Привязан MTProxyL"):
            self.request(token)
        self.assertFalse(self.calls)
        self.assertEqual(self.path.read_bytes(), original)

    def test_last_key_gone_before_final_save_still_has_resume_in_both_menus(self):
        from client_card import card_actions
        groups = hub.load(self.path)
        original = groups[self.key]
        del groups[self.other]  # A single imported VLESS profile has no explicit registry group.
        hub.save(self.path, groups)
        plan = hub.request(self.root, "client-delete", self.other)
        def revoke(root, svc, name, row):
            self.assertEqual((svc, name), ("vless", "other"))
            state = json.loads(self.vless.read_text())
            del state["users"][name]
            self.vless.write_text(json.dumps(state))
        with patch.object(az_access, "remove_one", side_effect=revoke) as action, \
                patch.object(deletion, "save_unlinked", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(ValueError, "не завершено"):
                hub.request(self.root, "client-delete", self.other, confirm=plan["confirm"])
            action.assert_called_once()
        card = az_bot_reader.view(self.root, "show", self.other)
        self.assertFalse(card["profiles"])
        self.assertIn(("🗑 Продолжить удаление", "hub:client-delete:"+self.other),
                      card_actions(card, page_available=True)[0])
        choices = iter(["Продолжить удаление", "Подтвердить"])
        def select(title, options, *args, **kwargs):
            return options.index(next(choices))+1
        with patch.object(ui, "choose", side_effect=select):
            self.assertIn("Клиент удалён", ui.card_menu(self.root, self.other))
        self.assertFalse(self.calls)
        self.assertEqual(hub.load(self.path), {self.key: original})

    def test_success_without_revocation_stops_before_next_profile(self):
        token = self.request()["confirm"]
        with patch.object(az_access, "remove_one", return_value=None) as noop:
            with self.assertRaisesRegex(ValueError, "не завершено"):
                self.request(token)
            noop.assert_called_once()
        with self.assertRaisesRegex(ValueError, "Продолжить удаление"):
            hub.request(self.root, "describe", self.key, "new")
        self.request(self.request()["confirm"])
        self.verify()

    def test_failure_after_one_step_requires_fresh_manual_review(self):
        token = self.request()["confirm"]
        def fail(*args):
            if self.calls:
                raise ValueError("protocol failed")
            self.remove(*args)
        with patch.object(az_access, "remove_one", side_effect=fail):
            with self.assertRaisesRegex(ValueError, "не завершено"):
                self.request(token)
        group = hub.load(self.path)[self.key]
        self.assertTrue(hub.closed(group))
        self.assertNotIn("share", group)
        self.assertNotIn("telegram_anchor", group)
        self.assertEqual(az_access.prune(self.root)["removed"], 0)
        with self.assertRaises(ValueError):
            self.request(token)
        preview = self.request()
        self.assertIn("Продолжить удаление", preview["text"])
        self.request(preview["confirm"])
        self.verify()

    def test_binding_cleanup_frees_intake_for_deleted_card_only(self):
        import az_bot_clients as portal
        with portal.database(self.root) as db:
            db.execute("INSERT INTO intake VALUES (1,'test')")
            for uid, key, handle in ((71, self.key, "private-anchor"), (72, self.other, "other-anchor")):
                db.execute("INSERT INTO bindings VALUES (1,?,?,?,'','rev')", (key, uid, handle))
                db.execute("INSERT INTO client_files VALUES (?, 'file')", (handle,))
                db.execute("INSERT INTO hwid_grants VALUES (?, 'client')", (handle,))
        self.request(self.request()["confirm"])
        with portal.database(self.root) as db:
            for table in ("bindings", "client_files", "hwid_grants"):
                self.assertEqual([r[0] for r in db.execute("SELECT handle FROM " + table)], ["other-anchor"])
            self.assertTrue(portal.personal(self.root, db, 1, 71, "mine", "", "epoch")["intake"])
            with self.assertRaises(PermissionError):
                portal.personal(self.root, db, 1, 71, "card", "private-anchor", "epoch")
        self.verify()

    def test_merge_warns_and_rechecks_both_bindings_before_releasing_them(self):
        import az_bot_clients as portal
        def merge(confirm=""):
            return hub.request(self.root, "merge", self.key, self.other, confirm)
        plan = merge()
        self.assertTrue(plan["relink_telegram"])
        self.assertNotIn("private-anchor", str(plan))
        groups = hub.load(self.path)
        groups[self.other]["telegram_anchor"] = "new-grant"
        hub.save(self.path, groups)
        with self.assertRaisesRegex(ValueError, "План изменился"):
            merge(plan["confirm"])
        with portal.database(self.root) as db:
            for uid, key, handle in ((71, self.key, "private-anchor"), (72, self.other, "new-grant")):
                db.execute("INSERT INTO bindings VALUES (1,?,?,?,'','rev')", (key, uid, handle))
        plan = merge()
        with patch.object(deletion, "save", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                merge(plan["confirm"])
        with portal.database(self.root) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM bindings").fetchone()[0], 2)
        self.assertTrue(merge(plan["confirm"])["saved"])
        with portal.database(self.root) as db:
            self.assertFalse(db.execute("SELECT * FROM bindings").fetchall())

    def test_last_profile_deletion_also_checks_unmanaged_proxy_grant(self):
        import az_mt_store as mt
        store = self.root / mt.BINDINGS
        store.parent.mkdir(parents=True, exist_ok=True)
        store.write_text(json.dumps(dict(proxy=dict(client=self.neighbor["client_id"], owned=False,
                                                    identity="d"*64, id="a"*16))))
        store.chmod(0o600)
        with patch.object(ui, "protocols", return_value={"vless"}):
            with self.assertRaisesRegex(ValueError, "Привязан MTProxyL"):
                az_bot_profiles.check(self.root, "profile-delete", "", "other", "vless")
        self.assertFalse(self.calls)

    def test_profile_delete_cannot_cross_stock_pair_owners(self):
        groups = hub.load(self.path)
        groups[self.other]["refs"].append(groups[self.key]["refs"].pop(0))
        hub.save(self.path, groups)
        before = self.path.read_bytes()
        with patch.object(ui, "protocols", return_value={"vanilla": "WG"}):
            with self.assertRaisesRegex(ValueError, "в разных карточках"):
                az_bot_profiles.check(self.root, "profile-delete", "", "alex", "vanilla")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.calls)

    def test_actor_revoked_and_untrusted_arguments_cannot_delete(self):
        def action(arg="", confirm=""):
            return az_bot_profiles.change(self.root, json.dumps(dict(
                actor=43, op="client-delete", key=self.key, arg=arg, confirm=confirm)).encode())
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            action("all")
        token = action()["confirm"]
        self.env.write_text("AWG_BOT_ADMINS=42\n")
        with self.assertRaises(PermissionError):
            action(confirm=token)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.calls)

    def test_two_admins_only_one_can_delete(self):
        def remove(actor):
            def op(ticket):
                return az_bot_profiles.change(self.root, json.dumps(dict(
                    actor=actor, op="client-delete", key=self.key, arg="", confirm=ticket)).encode())
            return op
        with self.assertRaises(PermissionError):
            remove(999)("")
        a, b = remove(42), remove(43)
        first, second = a("")["confirm"], b("")["confirm"]
        with self.assertRaises(ValueError):
            a(second)
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [pool.submit(a, first), pool.submit(b, second)]
        self.assertEqual(sum(f.exception() is None for f in jobs), 1)
        with self.assertRaises((ValueError, OSError)):
            b(second)
        self.verify()


if __name__ == "__main__":
    unittest.main()
