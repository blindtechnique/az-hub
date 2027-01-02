"""Local-only review of the ingress controls. No host configuration or network access."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("vless", "bot", "overlay/bin")]
import az_entrypoints as entry
import az_ingress as ui
import az_scan_watch as watch
import az_share_files as files


class Policy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / entry.PATH
        self.original = {
            "etc/openvpn/server/antizapret-udp.conf": "proto udp4\nport 51443\ndev tun\n",
            "etc/openvpn/server/vpn-tcp.conf": "proto tcp4-server\nport 5443\n",
            "etc/amnezia/amneziawg/az-awg31.conf": "[Interface]\nListenPort = 51520\n[Peer]\n",
            "etc/antizapret-vless/state.json": json.dumps(dict(port=8443, tls_port=444, shared_443="only")),
        }
        for file, text in self.original.items():
            dest = self.root / file
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text)
        self.host = "192.0.2.33"
        self.value = self.host + " 198.51.100.55"

    def change(self, mode, value=""):
        plan = ui.run(self.root, mode, value, "")
        result = ui.run(self.root, mode, value, plan["confirm"], lambda: None)
        self.assertIn("сохранены", str(result))
        return plan["lines"]

    def test_confirm_recompute_no_service_writes_and_undo(self):
        plan = ui.run(self.root, "relay", self.value, "")
        self.assertFalse(self.path.exists())
        self.assertIn("--ports 'tcp:443,tcp:5443,tcp:8443,udp:51443,udp:51520'", str(plan))
        for text in ("DCO", "PROXY", "Selfmask"):
            self.assertIn(text, str(plan))
        path = self.root / "etc/openvpn/server/antizapret-udp.conf"
        before = path.read_bytes()
        path.write_bytes(before.replace(b"51443", b"51111"))
        self.assertRaises(ui.Refused, ui.run, self.root, "relay", self.value, plan["confirm"], lambda: None)
        path.write_bytes(before)
        def refused():
            raise PermissionError
        self.assertRaises(PermissionError, ui.run, self.root, "relay", self.value, plan["confirm"], refused)
        self.assertFalse(self.path.exists())
        self.change("relay", self.value)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(entry.relay(self.root)["target"], "198.51.100.55")
        self.change("remove")
        self.assertIsNone(entry.relay(self.root))
        self.assertRaises(ui.Refused, ui.run, self.root, "relay", self.value, plan["confirm"], lambda: None)
        self.change("undo")
        self.assertEqual(entry.relay(self.root)["host"], self.host)
        for file, text in self.original.items():
            self.assertEqual((self.root / file).read_text(), text)

    def test_local_interface_names_and_private_nat_exception(self):
        folder = self.root / "etc/amnezia/amneziawg"
        (folder / "services.env").write_text('AZ31_IFACE="mobile31"\nVPN_IFACE=../untrusted\n')
        (folder / "mobile31.conf").write_text("[Interface]\nListenPort = 52002\n")
        self.assertEqual(ui.inventory(self.root, False)[0]["wg"], [52002])
        self.change("watch")
        self.change("exclude", "10.1.1.10")
        self.assertEqual(entry.read(self.root)["current"]["exclude"], "10.1.1.10")
        self.assertRaises(ui.Refused, ui.run, self.root, "relay", "10.1.1.10", "")

    def test_listener_family_scope_and_unavailable_inventory(self):
        rows = """tcp LISTEN 0 128 127.0.0.1:443 0.0.0.0:*
udp UNCONN 0 0 0.0.0.0:51443 0.0.0.0:*
tcp LISTEN 0 128 *:8443 *:* v6only:0
tcp LISTEN 0 128 [::]:443 [::]:* v6only:1
tcp LISTEN 0 128 [::1]:8080 [::]:*
udp ESTAB 0 0 192.0.2.7:5432 192.0.2.8:443
udp UNCONN 0 0 192.0.2.7%ens4:51520 0.0.0.0:*
tcp LISTEN 0 128 [fe80::12%eth0]:4040 [::]:*
"""
        self.assertEqual(ui.socket_ports(rows, False), {("udp",51443),("udp",51520),("tcp",8443)})
        self.assertEqual(ui.socket_ports(rows, True), {("tcp",443),("tcp",8443)})
        with patch.object(ui.subprocess, "check_output", side_effect=subprocess.TimeoutExpired("ss", 3)):
            self.assertRaisesRegex(ui.Refused, "проверить порты", ui.listeners, False)

    def test_only_active_ports_and_recheck_before_confirmation(self):
        config = ui.config
        ports = {("udp",51443),("tcp",5443),("udp",51520),("tcp",8443)}
        units = {"openvpn-server@antizapret-udp.service"}
        inventory = ui.inventory
        def local(root, ipv6):
            return inventory(Path("/"), ipv6)
        with (patch.object(ui, "config", lambda root, name: config(self.root, name)),
              patch.object(ui, "listeners", return_value=(ports,units)),
              patch.object(ui, "inventory", local)):
            plan = ui.run(self.root, "relay", self.value, "")
            self.assertIn("--ports 'tcp:8443,udp:51443,udp:51520'", str(plan))
            self.assertIn("OpenVPN TCP 5443", str(plan))  # Other daemon owns the port.
            self.assertIn("VLESS TCP 443", str(plan))
            ports.remove(("udp",51443))
            self.assertRaises(ui.Refused, ui.run, self.root, "relay", self.value, plan["confirm"], lambda: None)
            self.assertFalse(self.path.exists())
            self.change("relay", self.value)
            self.change("via")
            saved = self.path.read_bytes()
            ports.add(("udp",51443))
            self.assertIn("refresh", dict(ui.show(self.root)["choices"]))
            self.assertEqual(self.path.read_bytes(), saved)
            self.change("refresh")
            result = entry.relay(self.root)
            self.assertEqual(result["ports"]["udp"], [51443])
            self.assertTrue(result["wireguard"])
            self.assertNotIn("refresh", dict(ui.show(self.root)["choices"]))
            self.assertNotIn("--ports", str(ui.show(self.root)))
            before = self.path.read_bytes()
            detail = ui.managed(self.root, 0, dict(mode="ports", value="", confirm=""))
            self.assertIn("udp:51443", str(detail))
            self.assertNotIn("confirm", detail)
            self.assertRaises(ui.Refused, ui.run, self.root, "ports", "", "a"*64)
            self.assertEqual(self.path.read_bytes(), before)
            with patch.object(ui, "listeners", side_effect=ui.Refused("Нет данных")):
                self.assertIn("remove", dict(ui.show(self.root)["choices"]))
                self.assertRaises(ui.Refused, ui.run, self.root, "refresh", "", "")
                self.change("direct")
                self.change("remove")
                self.assertRaises(ui.Refused, ui.run, self.root, "ports", "", "")

    def test_stock_relay_precedes_aliases_and_independent_standby(self):
        self.change("relay", self.value)
        primary = b"remote az.example 51443 udp4\r\n"
        alias = b"remote az.example 443 udp4\r\n"
        tcp = b"remote az.example 5443 tcp4\r\n"
        original = (b"client\r\ndev tun\r\nnobind\r\n" + primary + alias + tcp +
                    b"server-poll-timeout 10\r\nremote-cert-tls server\r\nresolv-retry infinite\r\n"
                    b"<key>\r\nremote private 123 udp4\r\nserver-poll-timeout 10\r\n</key>\r\n")
        group = dict(client_id="a", reserve_dial=dict(client="a", ip="192.0.2.91", refs=["ref"]))
        def render(data, ref="other"):
            return files.with_reserve(data, group, ref, root=self.root)
        via = primary.replace(b"az.example", self.host.encode())
        last = tcp.replace(b"az.example", self.host.encode())
        expected = original.replace(primary, primary+via, 1).replace(tcp, tcp+last, 1)
        expected = expected.replace(b"timeout 10", b"timeout 2", 1).replace(b"retry infinite", b"retry 3", 1)
        self.assertEqual(render(original), expected)
        standby = (primary+alias+tcp).replace(b"az.example",b"192.0.2.91")
        both = expected.replace(last, last+standby, 1)
        self.assertEqual(render(original, "ref"), both)
        self.assertEqual(render(both, "ref"), both)
        for custom in (original.replace(b"10",b"7"), original+b"connect-retry 4\r\n",
                       original.replace(alias, alias.replace(b"az.example", b"other.example"))):
            self.assertEqual(render(custom),custom.replace(tcp,tcp+via+last))
        unmatched = original.replace(b"51443",b"51442").replace(b"5443",b"4444")
        self.assertEqual(render(unmatched), unmatched)
        self.change("remove")
        self.assertEqual(render(original),original)

    def test_only_confirmed_ports_in_copies_direct_first(self):
        raw = (b"client\r\nremote primary.example 51443 udp4\r\nremote primary.example 5443 tcp4\r\n"
               b"remote primary.example 5000 udp4\r\n<key>\r\nremote u 111 udp4\r\nopaque\r\n</key>\r\n")
        wg = b"[Peer]\r\nEndpoint = direct.example:51520\r\nAllowedIPs = 192.0.2.0/24\r\n"
        def run(data):
            return files.with_reserve(data, {}, "ref", root=self.root)
        self.assertEqual(run(raw), raw)
        self.change("relay", self.value)
        rendered = run(raw)
        self.assertEqual(rendered, raw.replace(b"<key>", b"remote 192.0.2.33 51443 udp4\r\nremote 192.0.2.33 5443 tcp4\r\n<key>"))
        self.assertEqual(run(rendered), rendered)
        self.assertIn(b"remote 192.0.2.33 51443\n", run(b"proto udp4\nremote host 51443\n"))
        for prefix in (b"remote-random\n", b"socks-proxy x\n", b"<connection>\n"):
            self.assertEqual(run(prefix + raw), prefix + raw)
        self.assertEqual(entry.wireguard(self.root, wg), wg)
        self.change("via")
        self.assertEqual(entry.wireguard(self.root, wg), wg.replace(b"direct.example", self.host.encode()))
        for item in (wg + wg, wg.replace(b"51520", b"51820")):
            self.assertEqual(entry.wireguard(self.root, item), item)
        self.change("direct")
        self.assertEqual(entry.wireguard(self.root, wg), wg)
        self.path.chmod(0o644)
        self.assertEqual(run(raw), raw)

    def test_ipv6_destination_conflicts_and_untrusted_state(self):
        for value in ("localhost", "127.0.0.1", "10.0.0.1", self.host + " " + self.host,
                      self.host + " ::1", self.host + " --ports", self.host + ":443", "224.1.1.1"):
            self.assertRaises(ui.Refused, ui.run, self.root, "relay", value, "")
        lines = self.change("relay", self.host + " 2001:db8::17")
        self.assertIn("--target 2001:db8::17", str(lines))
        self.assertNotIn("udp:51443", str(lines))
        self.assertIn("OpenVPN пропущен", str(lines))
        (self.root / "etc/openvpn/server/antizapret-udp.conf").write_text("proto udp4\nport 51520\n")
        self.assertRaisesRegex(ui.Refused, "Конфликт", ui.run, self.root, "relay", self.value, "")
        self.path.rename(self.path.with_suffix(".saved"))
        self.path.symlink_to(self.path.with_suffix(".saved"))
        self.assertIsNone(entry.relay(self.root))
        self.assertRaises(ValueError, ui.run, self.root, "watch", "", "")

    def test_console_real_actions_and_cancellation(self):
        import az_console as console
        with (patch.object(console, "choose", side_effect=[2,2,0,0]),
              patch.object(console, "approve", side_effect=[False, True]) as confirm):
            ui.console(self.root)
        self.assertEqual(confirm.call_count, 2)
        self.assertGreater(entry.read(self.root)["current"]["since"], 0)

    def test_controller_rejects_misleading_action_label(self):
        import az_nodes_admin as admin
        self.assertRaises(ValueError, admin.verify, "ingress", dict(lines=[], choices=[["remove","Отчёт антисканера"]]))
        admin.verify("ingress", ui.show(self.root))

    def test_watch_does_not_change_relay_or_reenable_older_samples(self):
        self.change("relay", self.value)
        original = entry.relay(self.root)
        self.change("watch")
        self.change("exclude", "2001:db8::1")
        self.assertIn("2001:db8::1", str(ui.show(self.root)))
        self.change("clear")
        self.change("stop")
        self.assertEqual(entry.relay(self.root), original)
        self.assertIn("выключен", str(ui.show(self.root, report=True)))
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])


class Observations(unittest.TestCase):
    def line(self, port, src="198.51.100.1"):
        return f"[UFW BLOCK] IN=eth0 OUT= MAC=secret SRC={src} DST=192.0.2.9 PROTO=TCP DPT={port} "

    def test_only_distinct_destination_ports_on_same_host(self):
        burst = [self.line(i) for i in range(1,13)]
        noise = [s.replace("OUT=", "OUT=eth1") for s in burst] + [s.replace("BLOCK", "ACCEPT") for s in burst]
        self.assertEqual(watch.summary(noise, set())["records"], 0)
        self.assertEqual(watch.summary(burst[:-1]*30, set())["sources"], 0)
        self.assertEqual(watch.summary(burst, set())["sources"], 1)
        self.assertEqual(watch.summary(burst + [burst[0]]*watch.LIMIT, set())["sources"], 0)
        self.assertEqual(watch.summary(burst[:-1] + [burst[-1].replace(".2.9 ", ".2.10 ")], set())["sources"], 0)

    def test_owner_aggregate_exclusions_incomplete_and_missing_log(self):
        policy = dict(since=0, relay=dict(host="192.0.2.4"), exclude="198.51.100.7")
        with patch.object(watch.subprocess, "run") as run:
            watch.report(Path("/"), policy)
            run.assert_not_called()
            policy["since"] = 1
            run.return_value.stdout = b""
            self.assertIn("Нет записей", str(watch.report(Path("/"), policy)))
            records = [self.line(i, host) for i in range(1,13) for host in ("198.51.100.1", "192.0.2.4", "198.51.100.7")]
            run.return_value.stdout = ("\n"*watch.LIMIT + "\n".join(records)).encode()
            text = str(watch.report(Path("/"), policy))
            for expected in ("Неполные", "Подозрительных источников · 1", "по исключениям · 24"):
                self.assertIn(expected, text)
            for hidden in ("198.51.", "192.0.", "secret", "MAC="):
                self.assertNotIn(hidden, text)
            run.side_effect = OSError("private")
            self.assertIn("недоступен", str(watch.report(Path("/"), policy)))


if __name__ == "__main__":
    unittest.main()
