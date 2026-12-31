"""Only disposable roots, offline protocol receipts and local Telegram keyboards."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import test_client_requests as lab
import az_bot_decisions as decisions
import az_bot_profiles as worker
import az_clients as hub
import az_console as console
import az_template_issue as issuance
import az_template_menu as menu
import az_templates as t
import aiogram_stub


class State:
    def __init__(self):
        self.data = {}

    async def clear(self):
        self.data.clear()

    async def set_state(self, state):
        self.state = state

    async def update_data(self, **items):
        self.data.update(items)


class Templates(unittest.TestCase):
    def setUp(self):
        self.lab = lab.Requests()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        self.root, self.path = self.lab.root, self.lab.path
        self.original = hub.load(self.path)
        self.lab.services.update(antizapret31="AmneziaWG 3.1 · AntiZapret", vpn31="AmneziaWG 3.1 · VPN")
        self.vless = self.root / "etc/antizapret-vless/state.json"
        self.vless.parent.mkdir(exist_ok=True)
        self.old = {"az": "original", "vpn": "original2", "expires": 0, "token": "old-link", "page_json": True}
        self.vless.write_text(json.dumps({"users": {"former": self.old}}))
        with closing(sqlite3.connect(self.path.parent / "stats.db")) as db:
            db.execute("CREATE TABLE vless_daily(identity TEXT, up INT, down INT)")
        self.issued = []
        self.enterContext(patch.object(issuance, "issue", side_effect=self.issue))
        self.enterContext(patch.object(worker, "audit"))

    def issue(self, root, name, svc, duration, preset, *, mobile, policy, mode):
        self.issued.append((name, svc, mobile, policy))
        if svc == "vanilla":
            for mode in ("antizapret", "vpn"):
                with (root / "etc/wireguard" / (mode + ".conf")).open("a") as out:
                    out.write(f"# Client = {name}\n[Peer]\nPublicKey = {mode}_{name}\n")
            return None
        if svc == "ovpn":
            self.assertEqual(duration, "3650")
            pki = root / "etc/openvpn/easyrsa3/pki"
            pki.mkdir(parents=True, exist_ok=True)
            (pki / "ca.crt").write_text("local-test-ca")
            (pki / "index.txt").write_text(f"V\t361231235959Z\t\t1234\tunknown\t/CN={name}\n")
            return None
        if svc == "vless":
            rows = json.loads(self.vless.read_bytes())
            user = rows["users"][name] = dict(az=name + "-az", vpn=name + "-vpn", expires=0)
            if mode != "both":
                user["hub_access"] = dict(paused=False, until=0, disabled_modes=["vpn" if mode == "az" else "az"])
            self.vless.write_text(json.dumps(rows))
            return hub.fingerprint(svc, [user["az"], user["vpn"]])
        mode = "antizapret" if svc.startswith("anti") else "vpn"
        suffix = "31" if svc.endswith("31") else "3"
        iface = ("az" if mode == "antizapret" else "vpn") + "-awg31"
        if suffix == "3":
            iface = mode + "-awg3"
        target = root / "etc/amnezia/amneziawg" / (iface + ".conf")
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a") as out:
            out.write(f"[Peer]\n# {name}\nPublicKey = {svc}_{name}\n")
        return hub.fingerprint("awg" + suffix + "/" + mode, svc + "_" + name)

    def call(self, op, arg, confirm="", actor=42):
        raw = json.dumps(dict(actor=actor, op=op, key="", arg=arg, confirm=confirm)).encode()
        self.assertLessEqual(len(raw), worker.MAX_REQUEST)
        return worker.change(self.root, raw)

    def apply(self, op, arg, actor=42):
        plan = self.call(op, arg, actor=actor)
        self.assertNotIn("old-link", json.dumps(plan))
        return self.call(op, arg, plan["confirm"], actor)

    def screen(self, action, draft=None, value=None, actor=42, request=False):
        body = t.packed(dict(action=action, draft=draft or {}, value=value, request=request))
        return self.call("template-view", body, actor=actor)

    def pick(self, key):
        return self.screen("pick." + key)["draft"]

    def new(self, name, draft):
        return self.apply(**self.screen("name", draft, name), actor=43)

    def intact(self):
        self.assertEqual(self.old, json.loads(self.vless.read_bytes())["users"]["former"])
        groups = hub.load(self.path)
        for key in self.original:
            self.assertEqual(self.original[key], groups[key])
        self.assertEqual(self.lab.original, self.lab.portal.env.read_bytes())

    def test_template_argv_and_no_change_to_ordinary_add(self):
        # Executables are mocked, including the stock client.sh.
        with (patch.object(issuance.subprocess, "run") as stock,
              patch.object(hub, "device_command", return_value="receipt") as helper):
            root = Path("/")
            worker.issue(root, "first", "antizapret31", "", "default", mobile=True)
            helper.assert_called_with(root, ["awg-client", "add", "first", "antizapret31", "--mobile"])
            worker.issue(root, "first", "vless", "0", "default", policy="happ:off:amnezia=on")
            helper.assert_called_with(root, ["az-vless", "add", "first", "--days", "0", "--initial-page-policy",
                                             "happ:off:amnezia=on"])
            worker.issue(root, "old", "antizapret", "1h", "testa")
            helper.assert_called_with(root, ["awg-client", "add", "old", "antizapret", "--ttl", "1h",
                                             "--client-preset", "testa"])
            worker.issue(root, "old", "ovpn", "3650", "default")
            self.assertEqual(stock.call_args.args[0], ["/root/antizapret/client.sh", "1", "old", "3650"])
            with self.assertRaises(ValueError):
                worker.issue(self.root, "old", "vless", "0", "default")

    def test_router_and_wg_pair_scope_and_speed(self):
        self.lab.services["ovpn"] = "OpenVPN"
        draft = self.pick("router")
        draft = self.screen("mode.wg.vpn", draft)["draft"]
        draft = self.screen("speed", draft, "20/5")["draft"]
        with self.assertRaisesRegex(t.Error, "префикса"):
            self.new("vpn-shadow", draft)
        speed = hub.speed_module()
        with (patch.object(speed, "binding", return_value=["test"]) as binding,
              patch.object(speed, "rates", return_value=(0, 0)),
              patch.object(speed, "apply") as apply):
            result = self.new("office", draft)
            apply.assert_called_once_with(["test"], (0, 0), (20, 5))
            self.assertEqual(len(binding.call_args.args[1]["profiles"]), 4)
        group = hub.load(self.path)[result["id"]]
        self.assertEqual(group["speed"], dict(down=20, up=5))
        self.assertEqual(group["connections"], dict(wg=dict(az=False), openvpn=dict(vpn=False), awg31=dict(vpn=False)))
        self.assertEqual(group["router_policy"], dict(files=True, devices=[]))
        self.assertEqual(list(group["wg_delivery"].values()), [dict(apps=["awg"], incy=False, conf=True)])
        self.intact()

    def test_catalog_paging_and_untrusted_state(self):
        first = self.pick("basic")
        for n in range(5):
            self.apply(**self.screen("title", first, "Новый " + str(n)))
        self.assertIn("list1", [link for _, link in self.screen("list")["rows"]])
        self.assertIn("list0", [link for _, link in self.screen("list1")["rows"]])
        path = t.file(self.root)
        os.chmod(path, 0o644)
        with self.assertRaises(t.Error):
            t.saved(self.root)
        path.unlink()
        path.symlink_to(self.path)
        with self.assertRaises(OSError):
            t.saved(self.root)
        self.intact()

    def test_mobile_limits_only_the_new_peer_and_never_issues_files(self):
        view = self.screen("pick.mobile")
        self.assertIn("1280", view["text"])
        draft = view["draft"]
        self.assertEqual(draft["spec"]["days"], 0)
        self.assertEqual(self.screen("use", draft)["prompt"], "name")
        result = self.new("mobile1", draft)
        self.assertEqual(set(result), {"saved", "id", "proxy"})
        self.assertEqual(self.issued, [("mobile1", "vless", False, "happ:off:amnezia=off"),
                                       ("mobile1", "antizapret31", True, "")])
        group = hub.load(self.path)[result["id"]]
        self.assertEqual(group["connections"], {"vless": {"vpn": False}, "awg31": {"vpn": False}})
        self.assertEqual(group["router_policy"], {"files": False, "devices": []})
        self.assertEqual(list(group["wg_delivery"].values()), [dict(apps=["amnezia"], incy=True, conf=False)])
        for hidden in ("speed", "access", "temporary", "share", "telegram_anchor", "budget", "devices"):
            self.assertNotIn(hidden, group)
        self.assertEqual(len(group["refs"]), 2)
        self.intact()

    def test_saved_copy_edit_and_delete_leave_existing_grants_alone(self):
        draft = self.pick("basic")
        for action in ("mode.vless.vpn", "app.awg.conf", "app.awg.incy", "router"):
            draft = self.screen(action, draft)["draft"]
        arg = self.screen("title", draft, "Мой телефон")
        saved = self.apply(**arg, actor=44)
        self.assertEqual(t.file(self.root).stat().st_mode & 0o777, 0o600)
        self.assertNotIn("refs", t.file(self.root).read_text())
        self.assertNotIn("token", t.file(self.root).read_text())
        custom = self.pick(saved["id"])
        first = self.new("alice", custom)
        group = hub.load(self.path)[first["id"]]
        self.assertEqual(group["budget"]["limit"], 100 * 1024**3)
        self.assertAlmostEqual(group["access"]["until"], time.time() + 30*86400, delta=20)
        self.assertNotIn("temporary", group)
        self.assertNotIn("vless", group["connections"])
        self.assertTrue(group["router_policy"]["files"])
        self.assertEqual(list(group["wg_delivery"].values()), [dict(apps=["awg", "amnezia"], incy=False, conf=True)])
        old = self.screen("name", custom, "outdated")
        ticket = self.call(**old, actor=43)["confirm"]
        changed = self.screen("days", custom, "3")["draft"]
        self.apply(**self.screen("replace", changed))
        with self.assertRaisesRegex(t.Error, "изменился"):
            self.call(**old, actor=43, confirm=ticket)
        latest = self.pick(saved["id"])
        second = self.new("bob", latest)
        fresh = hub.load(self.path)[second["id"]]
        self.assertAlmostEqual(fresh["access"]["until"], time.time() + 3*86400, delta=20)
        self.assertNotEqual(fresh["client_id"], group["client_id"])
        self.assertFalse(set(fresh["refs"]) & set(group["refs"]))
        self.apply(**self.screen("delete", latest))
        self.assertFalse(t.saved(self.root))
        self.assertEqual(group, hub.load(self.path)[first["id"]])
        self.intact()

    def test_duplicate_names_permissions_and_owner_revocation(self):
        view = self.screen("pick.basic", actor=43)
        self.assertNotIn("title", dict((v, k) for k, v in view["rows"]))
        arg = self.screen("title", view["draft"], "Офис")
        with self.assertRaises(PermissionError):
            self.call(**arg, actor=43)
        with self.assertRaises(PermissionError):
            self.screen("list", actor=71)
        self.apply(**arg)
        with self.assertRaisesRegex(t.Error, "уже есть"):
            self.call(**self.screen("title", view["draft"], "оФиС"))
        with self.assertRaisesRegex(t.Error, "уже есть"):
            self.call(**self.screen("title", view["draft"], "мобильный"))
        edit = self.screen("title", view["draft"], "Другая сеть")
        token = self.call(**edit, actor=44)["confirm"]
        (self.path.parent / ".bot-superadmins.json").unlink()
        with self.assertRaises(PermissionError):
            self.call(**edit, actor=44, confirm=token)
        self.assertEqual(len(t.saved(self.root)), 1)
        self.assertEqual(self.issued, [])

    def test_bot_navigation_saved_template_and_request_confirm(self):
        aiogram_stub.install()
        import client_creation
        import request_review
        import registry_reader
        self.lab.portal.toggle("intake-on")
        rid = self.lab.submit("new", 72, "-")
        actor = SimpleNamespace(id=42)
        bot = SimpleNamespace(id=lab.fixture.BOT)
        event = SimpleNamespace(from_user=actor, bot=bot, answer=AsyncMock())
        state = State()
        show = AsyncMock()
        async def call(op, key="", arg="", confirm=""):
            return registry_reader.change_profile(actor.id, op, key, arg, confirm)
        def exchange(path, req, timeout):
            self.assertEqual(path, registry_reader.PROFILES_SOCKET)
            return worker.respond(self.root, json.dumps(req).encode())
        from client_card import NEW_NAME_RE
        flow = client_creation.CreationFlow(call, show, None, None, None, None, "input", NEW_NAME_RE,
                                            {}, isolated=True)
        def button(label, incoming=False):
            markup = (event.answer.await_args.kwargs["reply_markup"] if incoming else show.await_args.args[2])
            entries = {b.text: b.callback_data for row in markup.inline_keyboard for b in row}
            self.assertTrue(all(len(item.encode()) <= 64 for item in entries.values()))
            return next(action for text, action in entries.items() if label in text)
        async def click(raw):
            _, op, key, arg = (raw.split(":", 3) + ["", ""])[:4]
            data = state.data.copy()
            await state.clear()
            await flow.menu(event, state, op, key, arg, data)
        async def typed(value):
            event.text = value
            await flow.typed_value(event, state, state.data["new_client"])
        async def exercise():
            await click("hub:new")
            await typed("phone")
            await click(button("Мобильный", True))
            await click(button("Приложения"))
            await click(button("Назад"))
            await click(button("Сохранить как"))
            await typed("Для поездок")
            await click(button("Сохранить", True))
            self.assertIn("Для поездок", show.await_args.args[1])
            await click(button("Создать клиента"))
            btn = button("Создать")
            await click(btn)
            self.assertIn("hub:card:", button("Карточка"))
            with self.assertRaises(ValueError):
                await click(btn)
            item = self.lab.call(42, "item", rid)
            rows = request_review.detail(item, 42, 3)[1]
            start = next(link for row in rows for text, link in row if "По шаблону" in text)
            await click(start)
            self.assertEqual(button("Назад"), "rq:view:" + rid + "@3")
            await click(button("Для поездок"))
            await click(button("Проверить выдачу"))
            self.assertIn("1280", show.await_args.args[1])
            self.assertIn("72", show.await_args.args[1])
            await click(button("Назад"))
            await click(button("Проверить выдачу"))
            text, rows = await request_review.navigate(event, state, button("Подтвердить"),
                                                       SimpleNamespace(bot=bot), state.data["client_decision"])
            self.assertIn("выполнена", text)
            self.assertTrue(any("give:card:" in link for row in rows for _, link in row))
        with (patch.object(registry_reader, "exchange", side_effect=exchange),
              patch.object(request_review.bot_admins, "request_actor", return_value=42),
              patch.object(request_review, "notify_client", new_callable=AsyncMock) as notified):
            asyncio.run(exercise())
            notified.assert_awaited_once()
        self.assertEqual(len(self.issued), 4)
        self.intact()

    def test_strict_format_and_unavailable_services(self):
        for key, value in (("uid", 55), ("refs", []), ("share", {}), ("quota", "1e9"), ("days", True),
                           ("speed", "-1"), ("vless", ["json"]), ("vless", ["amnezia", "json"]),
                           ("awg", ["other"]), ("modes", {}), ("router", 1), ("mobile", "1")):
            with self.subTest(key=key):
                draft = self.pick("basic")
                draft["spec"][key] = value
                with self.assertRaises(ValueError):
                    self.call("template-new", t.packed(dict(name="alice", draft=draft)))
        with self.assertRaises(ValueError):
            self.call("template-save", '{"draft":{},"draft":{}}')
        for bad in ("../alice", "anna", "FORMER", "azd000000000001"):
            with self.assertRaises(ValueError):
                self.new(bad, self.pick("mobile"))
        del self.lab.services["antizapret31"]
        view = self.screen("pick.mobile")
        self.assertIn("Нет на сервере", view["text"])
        self.assertNotIn("use", {v for _, v in view["rows"]})
        with self.assertRaisesRegex(t.Error, "Нет подключений"):
            self.new("bob", view["draft"])
        self.lab.services["antizapret3"] = "AmneziaWG 3.0"
        with self.assertRaises(t.Error):
            self.new("bob", view["draft"])
        self.lab.services["antizapret3"] = "AmneziaWG 3.1"
        self.new("bob", view["draft"])
        self.assertEqual(self.issued[-1][1], "antizapret3")
        self.intact()

    def test_two_admins_same_name_only_issue_once(self):
        body = self.screen("name", self.pick("mobile"), "race")
        plans = [(actor, self.call(**body, actor=actor)["confirm"]) for actor in (42, 43)]
        def create(item):
            try:
                return self.call(**body, actor=item[0], confirm=item[1])["id"]
            except t.Error as exc:
                self.assertEqual(str(exc), issuance.OCCUPIED)
                return None
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(create, plans))
        self.assertEqual(len([s for s in results if s]), 1)
        self.assertEqual(len(self.issued), 2)
        self.intact()

    def test_declined_console_plan_never_issues_or_overwrites(self):
        def choose(title, rows, hint="", **kwargs):
            if title == "Шаблоны подключений":
                return rows.index("Мобильный") + 1 if not t.saved(self.root) else 0
            if title == "Мобильный":
                return rows.index("Сохранить как…") + 1
            return 0
        with (patch.object(console, "choose", side_effect=choose),
              patch.object(console, "confirm", return_value=True),
              patch("builtins.input", return_value="Для работы")):
            self.assertIsNone(menu.console(self.root))
        catalog = t.file(self.root).read_bytes()
        with (patch.object(console, "choose", side_effect=[2, 1, 0, 0]),
              patch.object(console, "confirm", return_value=False) as confirm,
              patch("builtins.input", return_value="skipped")):
            self.assertIsNone(menu.console(self.root))
            confirm.assert_called_once()
        self.assertEqual(t.file(self.root).read_bytes(), catalog)
        self.assertFalse(self.issued)
        self.intact()

    def test_partial_failure_rolls_back_only_verified_new_refs(self):
        def remove(root, svc, name, row):
            data = json.loads(self.vless.read_bytes())
            self.assertEqual((svc, name), ("vless", "bob"))
            del data["users"][name]
            self.vless.write_text(json.dumps(data))
        def fail(root, name, svc, *args, **kwargs):
            if svc == "antizapret31":
                raise OSError("Uncertain issue")
            return self.issue(root, name, svc, *args, **kwargs)
        with (patch.object(issuance, "issue", side_effect=fail),
              patch.object(hub.access_module(), "remove_one", side_effect=remove) as revoke):
            with self.assertRaisesRegex(t.Error, "не подтверждено"):
                self.new("bob", self.pick("mobile"))
            revoke.assert_called_once()
            self.assertNotIn("bob", json.loads(self.vless.read_bytes())["users"])
            with patch.object(issuance, "issue", return_value="0" * 64), self.assertRaises(t.Error):
                self.new("unknown", self.pick("mobile"))
            revoke.assert_called_once()
        self.assertEqual(hub.load(self.path), self.original)
        self.intact()

    def test_busy_speed_rolls_back_both_receipts_without_reissuing(self):
        draft = self.screen("speed", self.pick("basic"), "12/6")["draft"]
        with (patch.object(issuance, "prepare_speed", side_effect=BlockingIOError) as ready,
              patch.object(issuance, "commit") as commit,
              patch.object(hub.access_module(), "remove_one") as revoke):
            with self.assertRaisesRegex(t.Error, "VLESS"):
                self.new("mobile12", draft)
        ready.assert_called_once()
        self.assertEqual(ready.call_args.args[2], [hub.fingerprint("vless", ["mobile12-az", "mobile12-vpn"])])
        commit.assert_not_called()
        self.assertEqual([x[1] for x in self.issued], ["vless", "antizapret31"])
        self.assertEqual([c.args[1] for c in revoke.call_args_list], ["antizapret31", "vless"])
        self.assertEqual(hub.load(self.path), self.original)
        self.intact()

    def test_speed_wait_rechecks_new_identity_and_authority(self):
        ref = "a" * 64
        rows = [dict(source="vless", name="mobile12", ref=ref)]

        def wait(expected, *, retry_busy):
            self.assertEqual(expected, [ref])
            rows[0]["ref"] = "b" * 64
            retry_busy()

        with (patch.object(hub, "inspect", return_value=dict(issues=[], records=rows)),
              patch.object(hub, "load", return_value={}),
              patch("az_vless_speed.prepare", side_effect=wait) as prepare):
            with self.assertRaises(t.Error):
                issuance.prepare_speed(Path("/"), "mobile12", [ref], lambda: None)
            rows[0]["ref"] = ref
            prepare.side_effect = lambda expected, retry_busy: retry_busy()
            with self.assertRaises(PermissionError):
                issuance.prepare_speed(Path("/"), "mobile12", [ref], Mock(side_effect=[None, PermissionError()]))

    def test_request_exact_binding_and_no_duplicate_issue(self):
        self.lab.portal.toggle("intake-on")
        rid = self.lab.submit("new", 72, "-")
        draft = self.pick("mobile")
        selection = "t" + t.packed(draft)
        kwargs = dict(worker=worker, selection=selection)
        with self.assertRaises(PermissionError):
            self.lab.change(rid, actor=72, **kwargs)
        another = self.lab.change(rid, actor=44, **kwargs)
        self.assertIn("1280", another["plan"]["text"])
        self.assertNotIn("old-link", json.dumps(another))
        result = self.lab.apply(rid, **kwargs)
        with self.assertRaises(PermissionError):
            self.lab.change(rid, another["confirm"], actor=44, **kwargs)
        self.assertEqual(len(self.issued), 2)
        self.assertEqual(result["notify"], 72)
        key = result["card"]
        self.assertEqual(len(hub.load(self.path)[key]["refs"]), 2)
        cards = self.lab.portal.tg(72, "mine")["cards"]
        self.assertEqual(len(cards), 1)
        self.assertEqual(cards[0]["name"], "client-" + rid[:10])
        self.assertNotEqual(hub.load(self.path)[key]["telegram_anchor"], self.lab.handle)
        self.intact()

    def test_changed_receipt_does_not_bind_or_retry(self):
        self.lab.portal.toggle("intake-on")
        rid = self.lab.submit("new", 72, "-")
        kwargs = dict(worker=worker, selection="t" + t.packed(self.pick("mobile")))
        original = issuance.create
        def altered(root, arg, digest, authorize):
            result = original(root, arg, digest, authorize)
            if digest:
                result["receipt"][0] = "0" * 64
            return result
        plan = self.lab.change(rid, **kwargs)
        with patch.object(issuance, "create", side_effect=altered), self.assertRaises(PermissionError):
            self.lab.change(rid, plan["confirm"], **kwargs)
        self.assertEqual(self.lab.call(43, "item", rid)["state"], "review")
        self.assertEqual(self.lab.portal.tg(72, "mine")["cards"], [])
        with self.assertRaises(PermissionError):
            self.lab.change(rid, **kwargs)
        self.assertEqual(len(self.issued), 2)
        self.intact()

    def test_cancelled_and_stale_request_cannot_issue(self):
        self.lab.portal.toggle("intake-on")
        rid = self.lab.submit("new", 72, "-")
        kwargs = dict(worker=worker, selection="t" + t.packed(self.pick("basic")))
        plan = self.lab.change(rid, **kwargs)
        del self.lab.services["antizapret31"]
        with self.assertRaises(ValueError):
            self.lab.change(rid, plan["confirm"], **kwargs)
        self.assertEqual(self.lab.call(43, "item", rid)["state"], "pending")
        self.lab.services["antizapret31"] = "AmneziaWG 3.1"
        plan = self.lab.change(rid, **kwargs)
        self.lab.close(rid)
        with self.assertRaises(PermissionError):
            self.lab.change(rid, plan["confirm"], **kwargs)
        self.assertEqual(self.issued, [])
        self.intact()

    def test_cli_only_offers_current_first_access_requests(self):
        self.lab.portal.toggle("intake-on")
        rid = self.lab.submit("new", 72, "-")
        pending = decisions.pending(self.root)
        self.assertEqual([entry["id"] for entry in pending], [rid])
        self.lab.portal.toggle("intake-off")
        self.assertEqual(decisions.pending(self.root), [])
        self.lab.portal.toggle("intake-on")
        self.assertEqual(decisions.pending(self.root), [])
        self.assertEqual(self.lab.call(43, "item", rid)["state"], "pending")
        with self.assertRaises(PermissionError):
            decisions.console(self.root, pending[0], self.pick("mobile"),
                              lambda *_: self.fail("stale request reached confirmation"))
        self.assertEqual(self.issued, [])
        self.intact()

    def test_console_creation_and_first_access_use_same_templates(self):
        def choose(title, rows, hint="", **kwargs):
            if title == "Шаблоны подключений":
                return rows.index("Временный") + 1
            return rows.index("Создать клиента") + 1
        with (patch.object(console, "choose", side_effect=choose),
              patch.object(console, "confirm", return_value=True),
              patch("builtins.input", return_value="trial")):
            trial = console.create(self.root)
        group = hub.load(self.path)[trial]
        self.assertTrue(group["temporary"])
        self.assertEqual(group["budget"]["limit"], 5 * 1024**3)
        self.lab.portal.toggle("intake-on")
        rid = self.lab.submit("new", 72, "-")
        self.assertEqual(decisions.pending(self.root)[0]["id"], rid)
        with (patch.object(console, "bot_installed", return_value=True),
              patch.object(console, "choose", side_effect=[1, 2, 1]),
              patch.object(console, "confirm", return_value=True) as confirm):
            key = console.first_access(self.root)
        self.assertIn("72", confirm.call_args.args[0])
        self.assertIn("1280", confirm.call_args.args[1])
        public = self.lab.call(72, "result", rid)
        self.assertNotIn("card", public)
        self.assertEqual(public["state"], "done")
        self.assertEqual(self.lab.call(43, "item", rid)["card"], key)
        self.assertFalse(decisions.pending(self.root))
        self.intact()

    def test_template_view_uses_short_drafts_and_safe_permissions(self):
        data = self.pick("mobile")
        for step in ("modes", "mode.awg31.vpn", "limits", "mobile", "apps", "proxy", "router", "app.vless.amnezia"):
            data = self.screen(step, data)["draft"]
        data = self.screen("days", data, "7")["draft"]
        data = self.screen("temporary", data)["draft"]
        data = self.screen("speed", data, "20/5")["draft"]
        data = self.screen("quota", data, "1,5")["draft"]
        spec = data["spec"]
        self.assertEqual((spec["days"], spec["quota"], spec["speed"]), (7, "1,5", "20/5"))
        self.assertEqual(spec["modes"]["awg31"], "both")
        self.assertIn("20/5", t.describe(spec))
        self.assertIn("MTProxyL", t.describe(spec))
        self.assertTrue(spec["temporary"] and spec["router"])
        self.assertFalse(spec["mobile"])
        self.assertFalse(t.file(self.root).exists())
        self.assertEqual(Path(self.path).parent, t.file(self.root).parent)


if __name__ == "__main__":
    unittest.main()
