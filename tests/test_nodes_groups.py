"""Real paired request dispatcher and encrypted files in independent, temporary roots."""
from copy import deepcopy
from contextlib import contextmanager
import json
import time
import unittest
from unittest.mock import patch

import test_nodes as base
import az_move as agent
import az_nodes as nodes
import az_nodes_console as console
import az_nodes_groups as groups
import az_nodes_menu as menu
import az_nodes_monitor as monitor
import az_recovery as vault
import az_recovery_control as recovery
import az_reserve as reserve
import az_share_files as files
import az_templates as templates
import recovery_witness as witness


class Groups(unittest.TestCase):
    def setUp(self):
        n = self.n = base.Nodes()
        self.addCleanup(n.doCleanups)
        n.setUp()
        monitor.prepare(n.a)
        monitor.prepare(n.b)
        nodes.write_private(n.root / nodes.ENABLED, dict(server=n.source))
        vault.setup(n.b, n.source, witness.generate(n.a / "isolated"), "192.0.2.90")
        self.before = agent.capture(n.a, n.client)
        self.row = next(r for r in nodes.inventory(n.a)["cards"] if r["client"] == n.client)

    def set_policy(self, dial="192.0.2.90"):
        n = self.n
        groups.configure(n.root, n.data, n.scope, n.source, n.dest, True, dial)
        n.data = nodes.load(n.root)
        n.scope = nodes.scope(n.root, n.data, 0)
        self.assertEqual(groups.default(n.data, n.source), n.dest)

    def protect(self, dial=""):
        n = self.n
        return groups.protect(n.root, n.data, n.scope, n.source, n.dest, n.client, n.key, dial=dial)

    def test_missing_openvpn_gate_leads_to_review_then_back_to_protection(self):
        n = self.n
        paths = [n.b / agent.ovpn.SERVER / folder / "alice" for folder in agent.ovpn.CCDS]
        for path in paths:
            path.unlink()
        panel = menu.Panel(n.root, 42)
        def click(view, title):
            return panel.render(base.button(view, title))
        view = click(click(panel.render(), "Резервирование"), "Reserve")
        view = click(click(view, "Защитить клиентов"), self.row["label"])
        view = click(view, "Включить защиту")
        self.assertIn("сертификату OpenVPN", str(view))
        plan = click(view, "Подготовить OpenVPN")
        self.assertTrue(all(not path.exists() for path in paths))
        view = click(plan, "Подтвердить")
        self.assertTrue(all(b"disable" in path.read_bytes() for path in paths))
        view = click(view, "К защите карточки")
        view = click(view, "Синхронизировать" if "Синхронизировать" in str(view) else "Включить защиту")
        self.assertIn("Копия сохранена", str(view))
        self.assertEqual(agent.capture(n.a, n.client), self.before)

    def test_stale_poll_cannot_republish_old_counters_after_move(self):
        n = self.n
        panel = menu.Panel(n.root, 0)
        previous = monitor.revision(n.root)
        observed = menu.scan(n.root, n.data, panel.scope)
        monitor.cache_overview(n.root, n.data, observed, generation=previous)
        self.assertTrue(monitor.overview(n.root, n.data, panel.scope))
        decision = n.ready()
        panel.commit(decision, "move", 0)
        monitor.cache_overview(n.root, n.data, observed, generation=previous)
        self.assertFalse(monitor.overview(n.root, n.data, panel.scope))
        panel.render()
        live = monitor.overview(n.root, n.data, panel.scope)
        self.assertEqual(live["servers"][n.dest]["count"], len(observed[n.dest]["cards"]) + 1)
        self.assertEqual(live["servers"][n.source]["count"], len(observed[n.source]["cards"]) - 1)
        self.assertEqual(agent.capture(n.b, n.client), self.before)
        panel.commit(n.plan(back=True), "return", 0)
        self.assertFalse(monitor.overview(n.root, n.data, panel.scope))
        panel.render()
        returned = monitor.overview(n.root, n.data, panel.scope)
        for server in (n.source, n.dest):
            self.assertEqual(returned["servers"][server]["count"], len(observed[server]["cards"]))
        n.card.only(n.a, n.b)

    def test_confirm_copy_and_release_preserves_card_and_stops_before_removal(self):
        n = self.n
        panel = menu.Panel(n.root, 42)
        def click(view, title):
            return panel.render(base.button(view, title))
        view = click(click(panel.render(), "Резервирование"), "Reserve")
        view = click(click(view, "Проверить готовность"), "Настроить")
        view = click(view, "☐ Резерв для новых")
        view = click(view, "☐ Второй адрес")
        view = click(view, "Продолжить")
        self.assertFalse(groups.default(nodes.load(n.root), n.source))
        self.assertNotIn(n.card.page, str(view))
        view = click(view, "Подтвердить")
        n.data, n.scope = panel.data, panel.scope
        self.assertEqual(groups.default(n.data, n.source), n.dest)
        self.assertEqual(agent.capture(n.a, n.client), self.before)
        self.assertFalse(recovery.jobs(n.root))
        view = click(click(click(view, "К резервированию"), "Reserve"), "Защитить клиентов")
        view = click(view, self.row["label"])
        self.assertFalse(recovery.jobs(n.root))
        view = click(view, "Включить защиту")
        self.assertIn("Копия сохранена", str(view))
        self.assertIn("Второй адрес добавлен", str(view))
        sealed = vault.load(n.b, vault.trust(n.b), n.client)
        self.assertEqual(sealed["phase"], "sealed")
        self.assertNotIn(n.card.page.encode(), vault.slot(n.b, n.client).read_bytes())
        payload = agent.capture(n.a, n.client)
        self.assertEqual(payload, sealed["payload"])
        preference = payload["group"].pop("reserve_dial")
        self.assertTrue(preference["ids"] and preference["refs"])
        self.assertEqual(payload, self.before)
        self.assertNotIn(n.key, agent.hub.load(n.b / agent.hub.STORE))
        with patch.dict("sys.modules", {"feed": None}):
            page = json.loads(agent.az_share.resolve(n.a, n.card.page)[1])
            self.assertEqual(page["incy"], n.card.incy)
            self.assertTrue(page["incyVless"])
        subscription = n.card.subscription(n.a, 1215)
        self.assertIn("192.0.2.90", str(subscription))
        self.assertEqual(subscription[-1], n.card.profiles[-1])
        self.assertNotIn(self.before["vless"]["users"]["card"]["vpn"], str(subscription))
        self.assertEqual(agent.az_share.resolve(n.a, n.card.file), n.card.conf)
        self.assertRaises(ValueError, groups.configure, n.root, n.data, n.scope, n.source, n.dest, False, "", unlink=True)
        self.assertRaises(ValueError, groups.removal, n.root, n.data, n.scope, n.dest)
        view = click(click(view, "К группе"), "Защитить клиентов")
        view = click(click(view, self.row["label"]), "Отключить резервирование")
        self.assertTrue(vault.slot(n.b, n.client).exists())
        view = click(view, "Подтвердить отключение")
        self.assertIn("отключено", str(view))
        self.assertFalse(vault.slot(n.b, n.client).exists())
        self.assertFalse(recovery.jobs(n.root))
        self.assertEqual(agent.capture(n.a, n.client), self.before)
        view = click(click(view, "К группе"), "Снять назначение")
        click(view, "Подтвердить")
        home = panel.render()
        view = click(click(home, "🟢 Reserve"), "Удалить из управления")
        self.assertIn(n.dest, nodes.load(n.root)["nodes"])
        token = base.button(view, "Подтвердить удаление")
        self.assertIn("удалён из управления", str(panel.render(token)))
        self.assertRaises(KeyError, panel.render, token)
        self.assertNotIn(n.dest, nodes.load(n.root)["nodes"])
        n.card.only(n.a, n.b)

    def test_group_settings_do_not_republish_existing_cards_until_confirmation(self):
        n = self.n
        self.set_policy()
        self.assertTrue(self.protect("192.0.2.90"))
        self.set_policy("")
        self.assertIn("192.0.2.90", str(n.card.subscription(n.a, 1215)))
        panel = menu.Panel(n.root, 0)
        view = panel.render()
        for label in ("Резервирование", "Reserve", "Защитить клиентов", self.row["label"]):
            view = panel.render(base.button(view, label))
        self.assertIn("исчезнет", str(view))
        view = panel.render(base.button(view, "Синхронизировать"))
        self.assertIn("Копия сохранена", str(view))
        self.assertEqual(vault.load(n.b, vault.trust(n.b), n.client)["payload"], self.before)
        n.card.only(n.a, n.b)

    def test_creation_inherits_default_with_opt_out_and_first_real_encrypted_snapshot(self):
        self.create_mixed(gate=True)

    def test_creation_without_openvpn_gate_does_not_repeat_issue(self):
        self.create_mixed(gate=False)

    def create_mixed(self, *, gate):
        n = self.n
        if not gate:
            for folder in agent.ovpn.CCDS:
                (n.b / agent.ovpn.SERVER / folder / "alice").unlink()
        n.data["nodes"][n.dest]["key"] = "joined-" + "7" * 32
        nodes.save(n.root, n.data)
        n.scope = nodes.scope(n.root, n.data, 0)
        self.set_policy("")
        panel = menu.Panel(n.root, 42)
        issuances = []

        def rpc(server, action, **args):
            if action == "templates":
                return {"items": {"mobile": templates.BUILTINS["mobile"]}}
            if action == "connections":
                return {"options": {"vless": "VLESS", "antizapret31": "AmneziaWG 3.1 · AntiZapret"}}
            self.assertEqual((action, server), ("issue", n.source))
            if not args["confirm"]:
                return dict(confirm="1"*64)
            # The template adapter hands back the stable identity of the actual
            # mixed card. Both agents and the entire copy path run unmodified.
            issuances.append(args["name"])
            return dict(client=n.client, key=n.key)

        with patch.object(panel.flow, "rpc", rpc):
            prompt = panel.render(base.button(panel.render(), "Создать клиента"))
            view = panel.render(prompt["input"], "mobile42")
            self.assertIn("Резерв · Reserve", str(view))
            manual = panel.render(base.button(view, "Изменить резерв"))
            opt_out = panel.render(base.button(manual, "Без резерва"))
            self.assertNotIn("Резерв · Reserve", str(opt_out))
            manual = panel.render(base.button(opt_out, "Изменить резерв"))
            view = panel.render(base.button(manual, "Reserve"))
            preview = panel.render(base.button(view, "Мобильный"))
            self.assertIn("зашифрованная копия", str(preview))
            self.assertFalse(issuances or recovery.jobs(n.root))
            token = base.button(preview, "Создать")
            done = panel.render(token)
            if not gate:
                self.assertIn("создан на", str(done))
                self.assertIn("сертификату OpenVPN", str(done))
                for label in ("Подготовить OpenVPN", "Подтвердить", "К защите карточки"):
                    done = panel.render(base.button(done, label))
                retry = "Синхронизировать" if "Синхронизировать" in str(done) else "Включить защиту"
                done = panel.render(base.button(done, retry))
            self.assertIn("Копия сохранена и проверена", str(done))
            self.assertRaises(KeyError, panel.render, token)
        self.assertEqual(issuances, ["mobile42"])
        self.assertEqual(vault.load(n.b, vault.trust(n.b), n.client)["payload"], self.before)
        n.card.only(n.a, n.b)

    def test_local_node_entrance_unchanged_existing_links_and_undo(self):
        n = self.n
        panel = menu.Panel(n.root, 42)
        def click(view, title):
            return panel.render(base.button(view, title))
        view = click(click(panel.render(), "🟢 Primary"), "Компоненты")
        view = click(click(view, "Ретранслятор и антисканер"), "Добавить готовый nginx-stream")
        plan = panel.render(view["input"], "192.0.2.33")
        self.assertIn("--ports", str(plan))
        self.assertEqual(n.card.subscription(n.a, 1215), n.card.profiles)
        view = click(plan, "Подтвердить")
        self.assertIn("сохранены", str(view))
        self.assertEqual(json.loads(agent.az_share.resolve(n.a, n.card.page)[1])["incy"], n.card.incy)
        self.assertEqual(agent.az_share.resolve(n.a, n.card.file), n.card.conf)
        profiles = n.card.subscription(n.a, 1215)
        self.assertIn("192.0.2.33", str(profiles))
        self.assertIn("Через ретранслятор", str(profiles))
        self.assertEqual(profiles[:len(n.card.profiles)-1], n.card.profiles[:-1])
        self.assertEqual(profiles[-1], n.card.profiles[-1])
        self.assertNotIn(self.before["vless"]["users"]["card"]["vpn"], str(profiles))
        view = click(click(view, "Назад"), "Вернуть предыдущие настройки")
        click(view, "Подтвердить")
        self.assertEqual(agent.capture(n.a, n.client), self.before)
        self.assertEqual(n.card.subscription(n.a, 1215), n.card.profiles)

    def test_protected_switch_and_return_never_revoke_the_assignment(self):
        n = self.n
        self.set_policy("")
        self.protect()
        plan = n.ready()
        self.assertIn("AUTH_FAILED", " ".join(reserve.lines(n.data, plan)))
        self.assertEqual(n.commit(plan, "move"), "completed")
        n.card.only(n.b, n.a)
        self.assertEqual(vault.load(n.b, vault.trust(n.b), n.client)["phase"], "blocked")
        recovery.refresh(n.root, n.client)
        self.assertTrue(recovery.jobs(n.root)[n.client]["switched"])
        self.assertEqual(n.commit(n.plan(back=True), "return"), "completed")
        recovery.refresh(n.root, n.client)
        self.assertTrue(recovery.fresh(recovery.jobs(n.root)[n.client], time.time()))
        n.card.only(n.a, n.b)

    def test_quota_writer_before_pair_does_not_repeat_a_started_operation(self):
        attempts = []
        @contextmanager
        def lock(root):
            attempts.append(root)
            if len(attempts) == 1:
                raise BlockingIOError
            yield
        with patch.object(agent, "locked", lock), patch.object(agent.time, "sleep"):
            with self.assertRaisesRegex(BlockingIOError, "during operation"):
                with agent.paired_lock(self.n.a):
                    raise BlockingIOError("during operation")
        self.assertEqual(attempts, [self.n.a, self.n.a])
        with agent.locked(self.n.a), patch.object(agent.time, "monotonic", side_effect=[10, 12]):
            with self.assertRaises(BlockingIOError), agent.paired_lock(self.n.a):
                self.fail("permanently held lock")

    def test_changed_usage_and_lost_write_reply_reconcile_without_activation(self):
        n = self.n
        self.set_policy("")
        def fail(server, op, after):
            if server == n.dest and op == "dr-save" and after:
                raise ConnectionError
        n.interrupt = fail
        self.assertRaises(ConnectionError, self.protect)
        self.assertTrue(recovery.jobs(n.root)[n.client]["failed"])
        generation = vault.load(n.b, vault.trust(n.b), n.client)["generation"]
        n.interrupt = None
        recovery.refresh(n.root, n.client)
        self.assertIn("восстановлена", str(recovery.notes(n.root, n.dest)))
        saved = recovery.jobs(n.root)[n.client]
        self.assertEqual(saved["generation"], generation)
        self.assertTrue(recovery.fresh(saved, time.time()))
        n.calls.clear()
        self.assertEqual(recovery.inspect_pair(n.root, n.data, n.scope, n.source, n.dest, [saved]), [True])
        recovery.refresh(n.root, n.client)
        self.assertNotIn((n.dest, "dr-save"), n.calls)
        registry = agent.hub.load(n.a / agent.hub.STORE)
        registry[n.key]["description"] = "только новое описание"
        agent.hub.save(n.a / agent.hub.STORE, registry)
        self.assertEqual(recovery.inspect_pair(n.root, n.data, n.scope, n.source, n.dest, [saved]), [False])
        self.assertNotIn((n.dest, "dr-save"), n.calls)
        recovery.refresh(n.root, n.client)
        sealed = vault.load(n.b, vault.trust(n.b), n.client)
        self.assertEqual(sealed["payload"]["group"]["description"], "только новое описание")
        self.assertNotEqual(sealed["generation"], generation)
        self.assertNotIn((n.dest, "dr-promote"), n.calls)
        registry[n.key]["description"] = self.before["group"]["description"]
        agent.hub.save(n.a / agent.hub.STORE, registry)
        n.card.only(n.a, n.b)

    def test_repair_absent_copy_but_never_overwrite_tampering_or_revocation(self):
        n = self.n
        self.set_policy("")
        self.protect()
        path = vault.slot(n.b, n.client)
        old = recovery.jobs(n.root)[n.client]
        path.unlink()
        recovery.refresh(n.root, n.client)
        new = recovery.jobs(n.root)[n.client]
        self.assertNotEqual(new["generation"], old["generation"])
        self.assertTrue(new["recovered"])
        self.assertEqual(vault.load(n.b, vault.trust(n.b), n.client)["payload"], self.before)
        raw = path.read_bytes()
        corrupt = raw[:-1] + bytes([raw[-1] ^ 1])
        path.write_bytes(corrupt)
        self.assertRaises(agent.Conflict, recovery.refresh, n.root, n.client)
        self.assertEqual(path.read_bytes(), corrupt)
        self.assertTrue(recovery.jobs(n.root)[n.client]["failed"])
        path.write_bytes(raw)
        vault.retire(n.b, n.client, new["generation"], deleted=True)
        recovery.refresh(n.root, n.client)
        self.assertEqual(recovery.jobs(n.root)[n.client]["phase"], "revoked")
        self.assertRaises(ValueError, self.protect)
        self.assertNotIn("payload", vault.load(n.b, vault.trust(n.b), n.client))
        n.card.only(n.a, n.b)

    def test_acl_epoch_no_silent_downgrade_and_cached_overview(self):
        n = self.n
        panel = menu.Panel(n.root, 42)
        old = panel.render()
        view = menu.Panel(n.root, 43)
        self.assertNotIn("Резервирование", str(view.render()))
        self.assertRaises(PermissionError, groups.removal, n.root, n.data, view.scope, n.dest)
        self.set_policy()
        self.assertRaises(PermissionError, panel.render, base.button(old, "Резервирование"))
        fresh = menu.Panel(n.root, 0)
        observed = menu.scan(n.root, n.data, fresh.scope)
        monitor.cache_overview(n.root, n.data, observed)
        text = (n.root / monitor.OVERVIEW).read_text()
        for value in (self.row["label"], n.client, n.key, n.card.page):
            self.assertNotIn(value, text)
        n.calls.clear()
        home = fresh.render()
        self.assertFalse(n.calls)
        self.assertNotIn("Reserve", str(menu.Panel(n.root, 43).render()))
        primary = fresh.render(base.button(home, "🟢 Primary"))
        fresh.render(base.button(primary, "Клиенты"))
        self.assertNotIn((n.dest, "inventory"), n.calls)
        self.assertIn((n.source, "inventory"), n.calls)
        fresh.observed[n.dest] = None
        self.assertIn("недоступен", str(fresh.flow.standby("test", n.source, "")))
        self.assertEqual(agent.capture(n.a, n.client), self.before)

    def test_cli_removal_checks_remote_phase_and_keeps_external_keys(self):
        n = self.n
        data = deepcopy(n.data)
        data["nodes"][n.dest]["primary"] = ""
        nodes.save(n.root, data)
        scope = nodes.scope(n.root, data, 0)
        preview = groups.removal(n.root, data, scope, n.dest)
        with patch.object(nodes, "read_node", side_effect=ConnectionError):
            self.assertRaises(groups.RemovalBlocked, groups.removal, n.root, data, nodes.scope(n.root, data, 42), n.dest)
            self.assertRaises(ValueError, groups.remove, n.root, data, scope, n.dest, preview)
            self.assertIn("Нет связи", str(groups.removal(n.root, data, scope, n.dest)))
        with patch.object(nodes, "read_node", return_value={"phase": "incoming"}):
            self.assertRaises(ValueError, groups.remove, n.root, data, scope, n.dest, preview)
        with patch.object(console, "choose_server", return_value=n.dest), \
                patch.object(console.ui, "choose", return_value=5), patch.object(console.ui, "approve", return_value=True):
            console.settings(n.root, data)
        self.assertNotIn(n.dest, nodes.load(n.root)["nodes"])
        n.card.only(n.a, n.b)

    def test_wrong_trust_no_inheritance_and_no_mixed_addresses(self):
        n = self.n
        data = json.loads((n.b / vault.TRUST).read_bytes())
        data["source"] = agent.az_identity.new_id()
        nodes.write_private(n.b / vault.TRUST, data)
        self.assertRaises(ValueError, self.set_policy)
        self.assertFalse(groups.default(nodes.load(n.root), n.source))
        self.assertEqual(groups.dial_address("az.example=192.0.2.1,app.example=192.0.2.2"), "")
        self.assertEqual(groups.dial_address("10.0.0.1"), "")
        self.assertEqual(groups.dial_address("az.example=192.0.2.1,app.example=192.0.2.1"), "192.0.2.1")

    def test_stock_openvpn_download_in_isolated_page_without_controller(self):
        raw = (b"client\nnobind\nremote feed.lab.test 50443 udp4\nremote feed.lab.test 443 tcp4\n"
               b"server-poll-timeout 10\nremote-cert-tls server\nremote-cert-ku a0\n"
               b"<ca>\ncert\n</ca>\n")
        group = dict(client_id="a", reserve_dial=dict(client="a", ip="192.0.2.91", refs=["ref"]))
        expected = raw.replace(b"server-poll-timeout",
                               b"remote 192.0.2.91 50443 udp4\nremote 192.0.2.91 443 tcp4\nserver-poll-timeout")
        with patch.dict("sys.modules", {"az_nodes_groups": None}):
            self.assertEqual(files.with_reserve(raw, group, "ref"), expected)
            self.assertEqual(files.with_reserve(expected, group, "ref"), expected)
            for bad in (b"remote\n", b"remote bad 0 udp\n", b"remote-random-hostname\n"):
                self.assertEqual(files.with_reserve(raw + bad, group, "ref"), raw + bad)

    def test_reserve_bounds_stock_waits_only_on_an_authorized_client_copy(self):
        group = dict(client_id="a", reserve_dial=dict(client="a", ip="192.0.2.91", refs=["ref"]))
        primary = b"remote az.example 50443 udp4\r\nremote az.example 443 tcp4\r\n"
        reserve = primary.replace(b"az.example", b"192.0.2.91")
        raw = (b"client\r\ndev tun\r\nnobind\r\n" + primary +
               b"server-poll-timeout 10\r\nremote-cert-tls server\r\nresolv-retry infinite\r\n"
               b"<key>\r\nserver-poll-timeout 10\r\nresolv-retry infinite\r\n</key>\r\n")
        expected = raw.replace(primary, primary + reserve).replace(
            b"server-poll-timeout 10", b"server-poll-timeout 2", 1).replace(
            b"resolv-retry infinite", b"resolv-retry 3", 1)
        self.assertEqual(files.with_reserve(raw, group, "ref"), expected)
        self.assertEqual(files.with_reserve(expected, group, "ref"), expected)
        self.assertEqual(files.with_reserve(raw, {}, "ref"), raw)
        self.assertEqual(files.with_reserve(raw, group, "other"), raw)
        self.assertEqual(files.with_reserve(raw, dict(group, client_id="b"), "ref"), raw)
        literal = raw.replace(b"az.example", b"192.0.2.90")
        self.assertEqual(files.with_reserve(literal, group, "ref"),
                         expected.replace(b"az.example", b"192.0.2.90").replace(b"retry 3", b"retry infinite"))
        same = raw.replace(b"az.example", b"192.0.2.91")
        self.assertEqual(files.with_reserve(same, group, "ref"), same)

    def test_reserve_does_not_override_custom_timeouts_or_existing_failover(self):
        group = dict(client_id="a", reserve_dial=dict(client="a", ip="192.0.2.91", refs=["ref"]))
        primary = b"remote az.example 50443 udp4\n"
        extra = b"remote 192.0.2.91 50443 udp4\n"
        raw = (b"client\ndev tun\nnobind\nremote-cert-tls server\n" + primary +
               b"server-poll-timeout 10\nresolv-retry infinite\n")
        for custom in (raw.replace(b"10", b"8"), raw.replace(b"infinite", b"7"),
                       raw + b"server-poll-timeout 10\n", raw + b"--connect-timeout 5\n",
                       raw + b"connect-retry 2 4\n", raw + b"remote-random\n",
                       b"remote other.example 50443 udp4\n" + raw):
            with self.subTest(custom=custom):
                self.assertEqual(files.with_reserve(custom, group, "ref"), custom.replace(primary, primary + extra))

    def test_openvpn_download_keeps_ports_transport_inline_keys_and_order(self):
        raw = (b"proto udp\r\nremote az.example 1111 udp\r\nremote az.example 2222 tcp-client\r\n"
               b"<key>\r\nremote private 444\r\n</key>\r\n")
        policy = dict(ip="192.0.2.90", refs=["ref"], client="a")
        group = dict(client_id="a", reserve_dial=policy)
        expected = raw.replace(b"<key>", b"remote 192.0.2.90 1111 udp\r\nremote 192.0.2.90 2222 tcp-client\r\n<key>")
        self.assertEqual(files.with_reserve(raw, group, "ref"), expected)
        self.assertEqual(files.with_reserve(expected, group, "ref"), expected)
        self.assertEqual(files.with_reserve(raw, group, "foreign"), raw)
        self.assertEqual(files.with_reserve(raw, dict(group, client_id="b"), "ref"), raw)
        policy["ip"] = "192.0.2.9\nscript-security 2"
        self.assertEqual(files.with_reserve(raw, group, "ref"), raw)


if __name__ == "__main__":
    unittest.main()
