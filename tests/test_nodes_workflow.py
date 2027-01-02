"""Offline controller, two independent VPN roots and the actual menu / SSH protocol."""
import asyncio
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import test_nodes as pair
import test_connection_templates as fixture
import az_approval
import az_base_update as base
import az_bot_clients as clients
import az_bot_reader as reader
import az_bot_runtime as runtime
import az_controller_install as installer
import az_identity
import az_nodes as nodes
import az_nodes_admin as admin
import az_nodes_console as console
import az_nodes_join as join
import az_nodes_menu as menu
import az_nodes_monitor as monitor
import az_nodes_portal as portal
import az_reserve as reserve
import az_templates as templates

ROOT = Path(__file__).resolve().parents[1]
button = pair.button


def controller(root):
    (root / "etc/systemd/system").mkdir(parents=True, exist_ok=True)
    python = runtime.directory(root / reader.CODE) / "bin/python"
    def prepare(dest):
        (dest / "bot-envs").mkdir(mode=0o700, exist_ok=True)
        return python
    with (patch.object(runtime, "prepare", side_effect=prepare),
          patch.object(runtime, "account"), patch.object(runtime, "verify_frontend"),
          patch("parallel31.run", return_value=SimpleNamespace(returncode=1)),
          patch("az_bot_envs.collect")):
        installer.install(root, "alpha", "123456:offline", "42,43")


class InstallAndJoin(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.a, self.b = self.home / "controller", self.home / "vpn"
        controller(self.a)
        self.server = az_identity.server_id(self.b)
        self.broker = menu.Broker()

    def screen(self, token="", **kwargs):
        return self.broker.request(self.a, json.dumps(dict(actor=42, token=token, **kwargs)).encode())

    def test_controller_only_and_boot(self):
        self.assertTrue(reader.features(self.a)["controller"])
        self.assertIn("AZ_HUB_CONTROLLER_ONLY=1", (self.a / "var/lib/az-hub/state/bot.env").read_text())
        self.assertTrue((self.a / "usr/local/bin/az-hub").is_file())
        self.assertFalse((self.a / "etc/amnezia").exists())
        self.assertFalse((self.a / "etc/systemd/system/awg-stats.timer").exists())
        self.assertFalse((self.a / "etc/systemd/system/awg-expire.timer").exists())
        self.assertTrue((self.a / "etc/systemd/system/az-hub-nodes.service").exists())
        self.assertTrue(portal.enabled(self.a, 42, 123456))
        self.assertTrue((self.a / nodes.ENABLED).exists())
        with patch.object(nodes, "read_node", side_effect=AssertionError), patch.object(monitor, "probe") as probe:
            view = self.screen()
            monitor.sample(self.a)
            probe.assert_not_called()
        self.assertEqual([x[0] for x in view["buttons"]], ["Добавить сервер"])
        self.assertNotIn("Этот VPS", str(view))
        self.assertRaises(PermissionError, nodes.scope, self.a, nodes.load(self.a), 43)
        self.assertRaises(ValueError, installer.install, self.a, "alpha", "987654:new", "42")
        self.assertRaises(ValueError, installer.check, self.b)
        # Import using *only* what this role ships, without the checkout.
        code = ("import sys; sys.path[:0]=[sys.argv[1], sys.argv[1]+'/bot']; "
                "import az_nodes_console,az_nodes_workflow,az_nodes_portal,az_nodes_gateway,az_bot_components")
        subprocess.run([sys.executable, "-IB", "-c", code, str(self.a / reader.CODE)], check=True)

    def invitation(self):
        first = self.screen()
        prompt = self.screen(button(first, "Добавить сервер"))
        offer = self.screen(prompt["input"], text="Берлин")
        self.assertNotIn("offline", str(offer))
        self.assertNotIn("BEGIN", str(offer))
        command = next(s for s in offer["lines"] if s.startswith("az-hub --join "))
        return join.ticket(command.split()[-1])

    def prepare(self):
        record = self.invitation()
        directory = self.b / "etc/ssh"
        directory.mkdir(parents=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f",
                        str(directory / "ssh_host_ed25519_key")], check=True)
        keys = self.b / "root/.ssh/authorized_keys"
        keys.parent.mkdir(mode=0o700, parents=True)
        keys.write_text("# existing administrative entry")
        cmd = join.join(self.b, record, "192.0.2.1", "192.0.2.2", 2222)
        self.assertTrue(keys.read_text().startswith('# existing administrative entry\nrestrict,from="192.0.2.1",command='))
        self.assertEqual(keys.read_text().count("--managed-v1"), 1)
        self.assertFalse((self.b / portal.RECEIVER).exists())
        self.assertRaises(ValueError, join.join, self.b, record, "192.0.2.1", "192.0.2.2", 2222)
        self.assertFalse((self.b / reader.CODE / "bot.env").exists())
        return record, cmd.split()[-1]

    def channel(self, record, peer):
        args = nodes.move.Peer.command_original(peer)
        self.assertIn("StrictHostKeyChecking=yes", args)
        self.assertEqual(peer.known.read_text().split()[:2], ["[192.0.2.2]:2222", "ssh-ed25519"])
        code = ("import sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
                "import az_move;az_move.serve_stream(Path(sys.argv[2]),paired=True,managed=sys.argv[3])")
        return [sys.executable, "-IBu", "-c", code, str(ROOT / "overlay/bin"), str(self.b), record["tag"]]

    def test_managed_ingress_commits_only_on_selected_vpn(self):
        import az_entrypoints as entry
        record, response = self.prepare()
        folder = self.b / "etc/wireguard"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "antizapret.conf").write_text("[Interface]\nListenPort = 51520\n")
        with (patch.object(nodes.move.Peer, "command_original", nodes.move.Peer.command, create=True),
              patch.object(nodes.move.Peer, "command", lambda peer: self.channel(record, peer))):
            join.accept(self.a, response, lambda *_: True)
            view = self.screen()
            for label in ("🟢 Берлин", "Компоненты", "Ретранслятор и антисканер", "Добавить готовый nginx-stream"):
                view = self.screen(button(view, label))
            plan = self.screen(view["input"], text="192.0.2.33 2001:db8::17")
            self.assertIn("udp:51520", str(plan))
            self.assertIsNone(entry.relay(self.b))
            applied = self.screen(button(plan, "Подтвердить"))
            self.assertIn("сохранены", str(applied))
            self.assertEqual(entry.relay(self.b)["host"], "192.0.2.33")
            self.assertIsNone(entry.relay(self.a))
            view = self.screen(button(applied, "Назад"))
            self.assertNotIn("--ports", str(view))
            details = self.screen(button(view, "Порты nginx-stream"))
            self.assertIn("udp:51520", str(details))
            self.assertNotIn("Подтвердить", str(details))
            view = self.screen(button(details, "Назад"))
            for label in ("Включить отчёт антисканера", "Подтвердить", "Назад", "Отчёт антисканера"):
                view = self.screen(button(view, label))
            self.assertIn("наблюдение", str(view))
            self.assertIn("недоступен", str(view))
            self.assertFalse((self.a / entry.PATH).exists())

    def test_wire_join_approval_only_once_and_no_secrets(self):
        record, response = self.prepare()
        self.assertTrue(record["shared"])
        join.accept(self.a, response, lambda *_: False)
        self.assertNotIn(self.server, nodes.load(self.a)["nodes"])
        with patch.object(nodes.move.Peer, "command_original", nodes.move.Peer.command, create=True), \
                patch.object(nodes.move.Peer, "command", lambda peer: self.channel(record, peer)):
            join.accept(self.a, response, lambda *_: True)
            self.assertRaises((ValueError, FileNotFoundError), join.accept, self.a, response, lambda *_: True)
            data = nodes.load(self.a)
            self.assertTrue(data["nodes"][self.server]["portal"])
            self.assertEqual(portal.hello(self.b)["controller"], data["local"])
            view = self.screen()
            self.assertIn("🟢 Берлин", str(view))
            self.assertNotIn("192.0.", str(view))
            node = self.screen(button(view, "🟢 Берлин"))
            for title in admin.SECTIONS.values():
                detail = self.screen(button(node, title))
                self.assertIn("Берлин · " + title, detail["lines"])
                if title == "Обновления":
                    self.assertIn("AZ-Hub", str(detail))
                self.assertNotIn(record["tag"], str(detail))
                self.assertNotIn(self.server, str(detail))
                node = self.screen(button(detail, "Назад"))
            self.assertEqual(monitor.probe(self.a, data, self.server)["server"], self.server)
        join.detach(self.b, lambda *_: False)
        self.assertTrue(join.agent(self.b, record["tag"])["active"])
        def detach(title, options, *args, **kwargs):
            if not (self.b / join.AGENT).exists():
                return 0
            self.assertNotIn("Добавить сервер", options)
            return options.index("Отключить управление") + 1
        with (patch.object(console.ui, "choose", side_effect=detach),
              patch.object(console.ui, "approve", return_value=True),
              patch("builtins.input", return_value=""), patch("builtins.print")):
            console.main(self.b, "menu")
        self.assertFalse((self.b / portal.RECEIVER).exists())
        self.assertRaises(FileNotFoundError, join.agent, self.b, record["tag"])
        self.assertEqual((self.b / "root/.ssh/authorized_keys").read_text(), "# existing administrative entry\n")

    def test_owner_forgets_joined_server_revoking_only_its_dedicated_key(self):
        record, response = self.prepare()
        with patch.object(nodes.move.Peer, "command_original", nodes.move.Peer.command, create=True), \
                patch.object(nodes.move.Peer, "command", lambda peer: self.channel(record, peer)):
            self.assertTrue(join.accept(self.a, response, lambda *_: True))
            key = join.folder(self.a, record["tag"]) / "identity"
            old = (self.b / "root/.ssh/authorized_keys").read_bytes()
            home = self.screen()
            node = self.screen(button(home, "🟢 Берлин"))
            view = self.screen(button(node, "Удалить из управления"))
            self.assertIn("общего /my", str(view))
            self.assertNotIn(record["tag"], str(view))
            node = self.screen(button(view, "Отмена"))
            self.assertEqual((self.b / "root/.ssh/authorized_keys").read_bytes(), old)
            self.assertTrue(key.exists())
            view = self.screen(button(node, "Удалить из управления"))
            done = self.screen(button(view, "Подтвердить удаление"))
            self.assertIn("удалён из управления", str(done))
        self.assertNotIn(self.server, nodes.load(self.a)["nodes"])
        self.assertFalse(key.exists())
        self.assertFalse((self.b / join.AGENT).exists())
        self.assertFalse((self.b / portal.RECEIVER).exists())
        self.assertEqual((self.b / "root/.ssh/authorized_keys").read_bytes(), b"# existing administrative entry\n")

    def test_disconnect_leaves_edited_ssh_file_alone(self):
        record, _ = self.prepare()
        path = self.b / "root/.ssh/authorized_keys"
        edited = path.read_text().replace("az-hub-joined-", "other-")
        path.write_text(edited)
        with patch("builtins.print"):
            join.detach(self.b, lambda *_: True)
        self.assertEqual(path.read_text(), edited)
        self.assertFalse((self.b / join.AGENT).exists())

    def test_cli_wizard_uses_same_confirmation(self):
        with (patch("builtins.input", return_value="Берлин"), patch("builtins.print") as out):
            console.browse(self.a, invite=True)
        result = out.call_args.args[0]
        command = next(s for s in result.splitlines() if s.startswith("az-hub --join "))
        self.assertTrue(join.ticket(command.split()[-1])["shared"])
        self.assertNotIn("PRIVATE", result)
        self.assertNotIn(self.server, nodes.load(self.a)["nodes"])

    def test_expired_ticket_never_authorizes(self):
        record, response = self.prepare()
        with patch.object(join.time, "time", return_value=record["expires"] + 1):
            self.assertRaises(ValueError, join.agent, self.b, record["tag"])
            self.assertRaises(ValueError, join.accept, self.a, response, lambda *_: True)
        self.assertFalse((self.b / portal.RECEIVER).exists())
        self.assertNotIn(self.server, nodes.load(self.a)["nodes"])

    def test_controller_reinstall_never_reopens_a_disabled_portal(self):
        clients.pause_after_rollback(self.a)
        controller(self.a)
        with self.assertRaises((ValueError, PermissionError)):
            portal.enabled(self.a, 42, 123456)
        self.assertFalse(self.invitation()["shared"])


class Creation(unittest.TestCase):
    def setUp(self):
        lab = self.lab = fixture.Templates()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        self.root = lab.root
        self.data = nodes.load(self.root)
        self.primary = self.data["local"]
        self.data["nodes"][self.primary]["name"] = "Дом"
        nodes.save(self.root, self.data)
        self.broker = menu.Broker()

    def request(self, token="", actor=42, **extra):
        return self.broker.request(self.root, json.dumps(dict(actor=actor, token=token, **extra)).encode())

    def plan(self, name="phone"):
        home = self.request()
        prompt = self.request(button(home, "Создать клиента"))
        self.assertRaises(PermissionError, self.request, prompt["input"], actor=43, text=name)
        self.assertRaises(PermissionError, self.request, prompt["input"], host="other")
        choices = self.request(prompt["input"], text=name)
        self.assertNotIn("основной сервер", str(choices))
        self.assertNotIn("Без резерва", str(choices))
        self.assertFalse(self.lab.issued)
        view = self.request(button(choices, "Мобильный"))
        self.assertNotIn("old-link", str(view))
        self.assertIn("Основной сервер · Дом", str(view))
        self.assertIn("без квоты", str(view))
        self.assertFalse(self.lab.issued)
        return button(view, "Создать")

    def test_create_once_and_back(self):
        token = self.plan()
        done = self.request(token)
        self.assertIn("создан на Дом", str(done))
        self.assertEqual(len(self.lab.issued), 2)
        self.assertRaises((KeyError, PermissionError), self.request, token)
        view = self.request(button(done, "Открыть клиента"))
        self.assertIn("VLESS", str(view))
        back = self.request(button(view, "Назад"))
        self.assertIn("phone", str(back))
        self.lab.intact()

    def test_cli_create_requires_explicit_confirmation(self):
        expected = iter(("Создать клиента", "Мобильный", "Создать", "Открыть клиента", "Назад", None))
        def select(title, options, summary, **kwargs):
            wanted = next(expected)
            if wanted == "Создать":
                self.assertEqual(kwargs["default"], 0)
                self.assertIn("Основной сервер · Дом", summary)
                self.assertFalse(self.lab.issued)
            if wanted is None:
                self.assertIn("climobile", str(options))
                return 0
            return options.index(wanted) + 1
        with (patch.object(console.ui, "choose", side_effect=select),
              patch("builtins.input", return_value="climobile"), patch("builtins.print")):
            console.browse(self.root)
        self.assertEqual(len(self.lab.issued), 2)
        self.lab.intact()

    def test_acl_and_template_change_block_old_plan(self):
        token = self.plan()
        with patch.dict(templates.BUILTINS["mobile"], days=4):
            self.assertIn("не подтверждено", str(self.request(token)))
        self.assertFalse(self.lab.issued)
        token = self.plan()
        az_approval.configure(self.root, "components:on")
        self.assertRaises(PermissionError, self.request, token)
        self.assertFalse(self.lab.issued)
        self.lab.intact()

    def test_controller_routes_creation_to_one_peer_and_never_activates_standby(self):
        manager = Path(self.enterContext(tempfile.TemporaryDirectory()))
        controller(manager)
        other = Path(self.enterContext(tempfile.TemporaryDirectory()))
        target = az_identity.server_id(other)
        data = nodes.load(manager)
        for key, name, suffix in ((self.primary, "Первый", "1"), (target, "Второй", "2")):
            data["nodes"][key] = dict(nodes.entry(name), host="192.0.2." + suffix, port=22, key="joined-" + suffix * 32)
        nodes.save(manager, data)
        roots = {self.primary: self.root, target: other}

        @contextmanager
        def pipe(argv, *args):
            server = argv[0]
            def call(op, **kwargs):
                if op == "manage":
                    return admin.respond(roots[server], kwargs["body"])
                return nodes.agent.paired_request(roots[server], op, **kwargs)
            yield call

        self.enterContext(patch.object(nodes.move.Peer, "command", lambda peer: [peer.server]))
        self.enterContext(patch.object(nodes.move.pipe, "connection", pipe))
        p = menu.Panel(manager, 42)
        home = p.render()
        self.assertIn("из 2", str(home))
        self.assertNotIn("Этот VPS", str(home))
        totals = p.render(button(home, "Общая статистика"))
        self.assertIn("Второй · карточек 0", str(totals))
        home = p.render(button(totals, "Назад"))
        standby = p.render(button(home, "Резервирование"))
        self.assertIn("Резерв пока не назначен", str(standby))
        home = p.render(button(standby, "Назад"))
        view = p.render(button(home, "Создать клиента"))
        pick = p.render(view["input"], "phone")
        self.assertIn("Второй", str(pick))
        # A change in the trusted pair must also invalidate the old server picker.
        data["nodes"][target]["primary"] = self.primary
        nodes.save(manager, data)
        self.assertRaises(PermissionError, p.render, button(pick, "Первый"))
        fresh = menu.Panel(manager, 42)
        pairs = fresh.render(button(fresh.render(), "Резервирование"))
        self.assertIn("Первый → Второй", str(pairs))
        self.assertIn("Резерв для Первый", str(fresh.render(button(pairs, "Второй"))))

        def planned(actor, name):
            panel = menu.Panel(manager, actor)
            new = panel.render(button(panel.render(), "Создать клиента"))
            pair_choice = panel.render(new["input"], name)
            self.assertIn("Без резерва", str(pair_choice))
            choice = panel.render(button(pair_choice, "Второй"))
            preview = panel.render(button(choice, "Мобильный"))
            self.assertIn("Основной сервер · Первый", str(preview))
            self.assertIn("Резерв · Второй", str(preview))
            return panel, button(preview, "Создать")

        p, token = planned(42, "firstphone")
        self.assertFalse(self.lab.issued)
        decision = SimpleNamespace(actions=("stage",), plan=dict(source=self.primary, destination=target))
        with patch.object(reserve, "preview", return_value=decision), patch.object(reserve, "commit", return_value="staged") as stage:
            done = p.render(token)
            self.assertIn("Резерв проверен", str(done))
            self.assertEqual(stage.call_args.args[-1], "stage")
        self.assertEqual(len(self.lab.issued), 2)
        self.assertRaises(KeyError, p.render, token)
        p, token = planned(0, "secondphone")
        with patch.object(reserve, "preview", side_effect=ConnectionError), patch.object(reserve, "commit") as stage:
            done = p.render(token)
            self.assertIn("Повторять создание не нужно", str(done))
            stage.assert_not_called()
        self.assertEqual(len(self.lab.issued), 4)
        self.assertFalse(nodes.inventory(other)["cards"])
        self.assertFalse((manager / "var/lib/az-hub/state/client-registry.json").exists())
        self.lab.intact()

    def test_missing_inventory_is_not_an_empty_server(self):
        with patch.object(nodes, "read_node", side_effect=ConnectionError):
            view = self.request()
        self.assertIn("Нет данных о карточках", str(view))
        for absent in ("Карточек · 0", "Трафик · 0", "Создать клиента"):
            self.assertNotIn(absent, str(view))

    def test_backup_plan_stays_on_vpn_roles_and_replay(self):
        for path in (self.root / base.CLIENT, self.root / reader.CODE / "components.pyz"):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        (self.root / "run").mkdir(exist_ok=True)

        def start():
            node = self.request(button(self.request(), "🟢 Дом"))
            details = self.request(button(node, "Резервные копии"))
            preview = self.request(button(details, "Создать копию на VPS"))
            self.assertIn("зашифрованные", str(preview))
            return button(preview, "Подтвердить")

        def archive():
            item = self.root / "var/backups/az-hub/set-local/restore.txt"
            item.parent.mkdir(parents=True)
            item.write_text("not-for-telegram")

        with patch.object(admin, "write_backup") as writer:
            token = start()
            archive()
            self.assertIn("не подтверждён", str(self.request(token)))
            token = start()
            writer.assert_not_called()
            result = self.request(token)
            self.assertIn("Оба архива созданы", str(result))
            self.assertNotIn("not-for-telegram", str(result))
            self.assertRaises(KeyError, self.request, token)
            writer.assert_called_once()
            az_approval.configure(self.root, "restore:on")
            self.assertRaises(az_approval.ApprovalRequired, admin.maintenance, self.root,
                              dict(value="", confirm=""), 42, "backup")

    def test_adopt_hides_warp_and_install_requires_current_plan(self):
        folder = self.root / base.AZ
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        (self.root / "run").mkdir(exist_ok=True)
        (folder / "client.sh").write_bytes(b"fixture")
        setup = folder / "setup"
        setup.write_bytes(b"VPN_DNS=2\nRECONNECT_WARP=n\n")
        base.register(self.root, "adopt")

        def options():
            node = self.request(button(self.request(), "🟢 Дом"))
            return self.request(button(node, "Настройки"))

        self.assertNotIn("WARP", str(options()))
        self.assertRaises(ValueError, admin.maintenance, self.root, dict(value="y", confirm=""), 42, "warp")
        base.register(self.root, "install")
        with patch("az_warp.idle"):
            preview = self.request(button(options(), "Включить переподключение"))
            self.assertEqual(setup.read_bytes(), b"VPN_DNS=2\nRECONNECT_WARP=n\n")
            setup.write_bytes(setup.read_bytes() + b"# change\n")
            self.assertIn("не подтверждён", str(self.request(button(preview, "Подтвердить"))))
            self.assertIn(b"RECONNECT_WARP=n", setup.read_bytes())
            preview = self.request(button(options(), "Включить переподключение"))
            self.request(button(preview, "Подтвердить"))
            self.assertEqual(setup.read_bytes(), b"VPN_DNS=2\nRECONNECT_WARP=y\n# change\n")
        node = self.request(button(self.request(), "🟢 Дом"))
        screen = self.request(button(node, "Обновления"))
        with patch.object(base, "launch") as launch:
            view = self.request(button(screen, "План обновления AntiZapret"))
            self.assertIn("Только просмотр", str(view))
            self.assertEqual([x[0] for x in view["buttons"]], ["Назад"])
            launch.assert_not_called()

    def test_doctor_preview_and_viewer_permissions(self):
        import az_diagnosis_repair as doctor
        panel = menu.Panel(self.root, 42)
        with (patch.object(doctor, "services", return_value=dict(text="Остановлена", options=[dict(fix="page")])),
              patch.object(doctor, "preview", return_value=dict(text="Запустить сокет", digest="f"*64)),
              patch.object(doctor, "apply", return_value=dict(text="Сокет слушает")) as apply):
            server = panel.render(button(panel.render(), "🟢 Дом"))
            screen = panel.render(button(server, "Диагностика"))
            confirm = panel.render(button(screen, "Проверить · Страница"))
            apply.assert_not_called()
            token = button(confirm, "Подтвердить")
            self.assertIn("Сокет слушает", str(panel.render(token)))
            self.assertRaises(KeyError, panel.render, token)
            apply.assert_called_once()
        self.data["nodes"][self.primary]["viewers"] = [43]
        nodes.save(self.root, self.data)
        scope = nodes.scope(self.root, self.data, 43)
        self.assertRaises(PermissionError, admin.request, self.root, self.data, scope, self.primary, "templates")
        self.assertRaises(ValueError, admin.respond, self.root,
                          dict(actor=42, server=az_identity.new_id(), action="components", params={}))
        self.assertNotIn("Добавить сервер", str(self.request(actor=43)))

    def test_telegram_input_and_single_host_menu(self):
        import aiogram_stub
        aiogram_stub.install()
        with patch.dict(os.environ, AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42,43"):
            import awg_bot
        import bot_info
        import registry_reader
        state = fixture.State()
        uid = 42

        async def submit(actor, token, text=None):
            return self.request(token, actor, **(dict(text=text) if text is not None else {}))

        def buttons(markup):
            return [b.callback_data for row in markup.inline_keyboard for b in row]

        with (patch.object(registry_reader, "isolated", return_value=True),
              patch.object(registry_reader, "features", return_value={}),
              patch.object(registry_reader, "nodes", side_effect=submit),
              patch.object(awg_bot, "manager", return_value=True),
              patch.object(bot_info.bot_admins, "request_actor", return_value=uid)):
            self.assertNotIn("nodes:list", buttons(awg_bot.main_menu(uid)))
            with patch.object(registry_reader, "features", return_value=dict(controller=True)):
                self.assertIn("nodes:list", buttons(awg_bot.main_menu(uid)))
                self.assertNotIn("clients:menu", buttons(awg_bot.main_menu(uid)))
                _, first = asyncio.run(bot_info.node_screen(uid, "", state, "name"))
                self.assertIn("menu:main", buttons(first))
                refresh = button(self.request(), "Обновить сводку")
                _, markup = asyncio.run(bot_info.node_screen(uid, refresh, state, "name"))
                self.assertIn("menu:main", buttons(markup))
            refresh = button(self.request(), "Обновить сводку")
            _, markup = asyncio.run(bot_info.node_screen(uid, refresh, state, "name"))
            self.assertIn("menu:service", buttons(markup))
            home = self.request()
            asyncio.run(bot_info.node_screen(uid, button(home, "Создать клиента"), state, "name"))
            message = SimpleNamespace(from_user=SimpleNamespace(id=uid), text="phone", answer=AsyncMock())
            state.get_data = AsyncMock(return_value=dict(state.data))
            asyncio.run(bot_info.node_name(message, state, "name"))
            self.assertIn("Шаблон", message.answer.await_args.args[0])
            self.assertFalse(self.lab.issued)


if __name__ == "__main__":
    unittest.main()
