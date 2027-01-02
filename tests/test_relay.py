"""Relay enrolment, ownership and replay protection without a live SSH or systemd."""
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / d) for d in ("overlay/bin", "bot", "vless")]
import az_entrypoints as entry
import az_nodes as nodes
import az_nodes_join as join
import az_nodes_menu as menu
import az_nodes_monitor as monitor
import az_relay as relay
import az_relay_agent as agent
import az_relay_stream as stream


class Relay(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.a, self.b = (Path(tmp.name) / n for n in ("vpn", "relay"))
        for path in ("etc/systemd/system", "etc/ssh", "usr/local/bin", "opt", "var/lib", "root/.ssh"):
            (self.b / path).mkdir(parents=True)
        self.nginx = self.b / "etc/nginx"
        self.nginx.mkdir()
        (self.nginx / "nginx.conf").write_bytes(b"stream { include my-ports/*.conf; }\n")
        self.before = b"ssh-ed25519 foreign example\n"
        self.authorized = self.b / "root/.ssh/authorized_keys"
        self.authorized.write_bytes(self.before)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f",
                        str(self.b / "etc/ssh/ssh_host_ed25519_key")], check=True)
        self.client = self.a / "etc/wireguard/antizapret.conf"
        self.client.parent.mkdir(parents=True)
        self.client.write_bytes(b"[Interface]\nListenPort = 51520\n")
        origin = self.a / "etc/antizapret-vless"
        origin.mkdir()
        (origin / "state.json").write_text('{"port":18443}')
        monitor.prepare(self.a)
        self.panel = menu.Panel(self.a, 0)
        self.enterContext(patch.object(nodes.move.pipe, "connection", self.pipe))
        self.enterContext(patch.object(stream, "reload_checked"))
        self.code = ROOT / "overlay/bin"
        agent.install(self.b, self.code)

    @contextmanager
    def pipe(self, command, factory):
        self.assertIn("StrictHostKeyChecking=yes", command)
        self.assertEqual(command[-1], "az-hub-relay-v1")

        def send(op, *, body):
            self.assertEqual(op, "relay")
            return agent.respond(self.b, self.ticket["tag"], body)
        yield send

    def go(self, view, label):
        found = [k for text, k in view["buttons"] if label in text]
        self.assertEqual(len(found), 1, (label, view))
        return self.panel.render(found[0])

    def pair(self):
        initial = nodes.load(self.a)
        v = self.go(self.go(self.panel.render(), "Ретрансляторы"), "Добавить ретранслятор")
        v = self.go(v, "Этот VPS")
        v = self.panel.render(v["input"], "Рига")
        invitation = next(line for line in v["lines"] if line.startswith("az-hub --join ")).split()[-1]
        self.assertRaises(ValueError, join.ticket, invitation)
        self.ticket = agent.ticket(invitation)
        response = agent.join(self.b, self.ticket, "192.0.2.1", "192.0.2.2", 22, "192.0.2.3").split()[-1]
        self.assertIn(b"az-hub-relay/az_relay_agent.py", self.authorized.read_bytes())
        self.assertNotIn(b"az_move.py", self.authorized.read_bytes())
        self.assertFalse(join.accept(self.a, response, lambda *_: False))
        self.assertTrue(join.accept(self.a, response, lambda *_: True))
        self.assertEqual(nodes.load(self.a), initial)
        self.assertRaises(FileNotFoundError, join.accept, self.a, response, lambda *_: True)
        self.server = agent.server_id(self.b)
        self.assertNotIn(self.server, self.panel.scope.visible)

    def home(self):
        return self.go(self.go(self.panel.render(), "Ретрансляторы"), "Рига")

    def test_management_selective_delivery_undo_detach(self):
        self.pair()
        initial = (self.b / stream.CONF).read_bytes()
        v = self.go(self.go(self.go(self.home(), "Что передавать"), "VLESS"), "Проверить настройки")
        self.assertEqual(initial, (self.b / stream.CONF).read_bytes())
        old = v["buttons"][0][1]
        v = self.go(v, "Подтвердить")
        self.assertRaises(KeyError, self.panel.render, old)
        self.assertIsNone(entry.relay(self.a))
        self.assertEqual(stream.read(self.b, self.server)["ports"], {"vless": [18443]})
        v = self.go(self.go(self.go(v, "Выдача клиентам"), "Добавить в выдачу"), "Подтвердить")
        self.assertIn("сохранены", str(v))
        via = entry.relay(self.a)
        self.assertTrue(via["managed"])
        self.assertEqual(via["ports"], dict(vless=[18443], tcp=[], udp=[], wg=[]))
        self.assertIn("выдаётся", str(self.go(self.home(), "Выключить все")))
        self.go(self.go(self.go(self.home(), "Выдача клиентам"), "Убрать из выдачи"), "Подтвердить")
        self.assertIsNone(entry.relay(self.a))
        self.go(self.go(self.home(), "Вернуть предыдущие"), "Подтвердить")
        self.assertEqual(stream.read(self.b, self.server)["ports"], {})
        self.go(self.go(self.home(), "Отвязать"), "Подтвердить")
        self.assertFalse(relay.catalog(self.a))
        self.assertEqual(self.before, self.authorized.read_bytes())
        self.assertEqual((self.nginx / "nginx.conf").read_bytes(), b"stream { include my-ports/*.conf; }\n")
        self.assertEqual(self.client.read_bytes(), b"[Interface]\nListenPort = 51520\n")

    def test_change_between_preview_and_apply_and_manual_edit(self):
        self.pair()
        path = self.b / stream.CONF
        initial = path.read_bytes()
        plan = self.go(self.go(self.go(self.home(), "Что передавать"), "WireGuard"), "Проверить настройки")
        self.client.write_text("[Interface]\nListenPort = 51600\n")
        self.assertIn("изменились", str(self.go(plan, "Подтвердить")))
        self.assertEqual(path.read_bytes(), initial)
        plan = self.go(self.go(self.go(self.home(), "Что передавать"), "WireGuard"), "Проверить настройки")
        path.write_bytes(initial + b"# manual\n")
        self.assertIn("вручную", str(self.go(plan, "Подтвердить")))
        self.assertEqual(path.read_bytes(), initial + b"# manual\n")
        self.assertRaises(ValueError, agent.install, self.b, self.code)

    def test_failure_after_reload_and_foreign_service(self):
        self.pair()
        path = self.b / stream.CONF
        initial = path.read_bytes()
        state = stream.read(self.b, self.server)
        change = dict(state, target="192.0.2.3", ports={"mt":[443], "mt_to":14443})
        raw = stream.config(change)
        self.assertIn(b"listen 0.0.0.0:443;", raw)
        self.assertIn(b"proxy_pass 192.0.2.3:14443;", raw)
        self.assertNotIn(b":8444;", raw)
        with patch.object(stream, "reload_checked", side_effect=[OSError(), None]) as reloader:
            with self.assertRaisesRegex(stream.Refused, "restored"):
                stream.commit(self.b, state, change)
            self.assertEqual(reloader.call_count, 2)
        self.assertEqual(path.read_bytes(), initial)
        (self.b / stream.SERVICE).write_bytes(b"foreign")
        self.assertRaises(stream.Refused, stream.commit, self.b, state, change)
        self.assertEqual(path.read_bytes(), initial)

    def test_port_collision_and_role_boundaries(self):
        ours, busy = stream.occupied("tcp LISTEN 0 1 *:443 *:* cgroup:/system.slice/nginx.service\n"
                                     "udp UNCONN 0 0 *:443 *:* cgroup:/system.slice/az-hub-relay.service")
        self.assertEqual(busy, {("tcp", 443)})
        self.assertEqual(ours, {("udp", 443)})
        self.assertRaises(stream.Refused, stream.sockets, {"mt":[443], "vless":[443]})
        self.assertRaises(ValueError, stream.sockets, {"mt":[True]})
        self.assertRaises(ValueError, stream.sockets, {"mt_to":4443})
        self.assertRaises(ValueError, stream.ip, "127.0.0.1")
        self.assertRaises(ValueError, stream.ip, "192.0.2.3; include *")
        self.pair()
        record = json.loads((self.b / agent.PAIR).read_text())
        self.assertRaises(stream.Refused, stream.preflight, self.b, {"ports":{"tcp":[22]}}, record)
        self.assertRaises(ValueError, agent.respond, self.b, self.ticket["tag"], {"op":"manage"})
        self.assertRaises(ValueError, agent.respond, self.b, self.ticket["tag"],
                          {"identity":{}, "request":{"op":"apply"}})
        self.assertRaises(ValueError, relay.verify_inventory, dict(ports={"mt":[14443]}, mt="absent", published=None))


if __name__ == "__main__":
    unittest.main()
