"""Host checks use fixtures. No host configuration or network access required."""
import os
import contextlib
import io
import tempfile
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import host_guard as g
import base_network as base


class WarpPorts(unittest.TestCase):
    def test_only_verified_stock_interfaces(self):
        with tempfile.TemporaryDirectory() as d, patch.object(g, "WG", Path(d)), patch.object(g, "AZ_SETUP", Path(d)/"setup"):
            conf = Path(d) / "warp-antizapret.conf"
            conf.write_text("[Interface]\n# ListenPort = 99\n")
            (Path(d)/"warp-vpn.conf").write_text(" ListenPort = 22 # fixed\n")
            with patch.object(g, "run", return_value="warp-antizapret 11\nwarp-vpn 22\nother 33"):
                self.assertEqual(g.warp_state()[0], {"warp-antizapret": 11, "warp-vpn": 22})
            with patch.object(g, "run", return_value="warp-antizapret 11\nother 11"):
                self.assertEqual(g.warp_state()[0], {})

    def test_upstream_reconfigure_disable_remove_and_unexpected_loss(self):
        for name, (key, off) in g.WARP_SWITCHES.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d, \
                    patch.object(g, "WG", Path(d)), patch.object(g, "AZ_SETUP", Path(d)/"setup"), \
                    patch.object(g, "run") as run, patch.object(g, "listeners") as sockets, \
                    patch.object(g, "services", return_value=[]), patch.object(g, "dns_answers", return_value=True):
                conf = Path(d)/(name+".conf")
                g.AZ_SETUP.write_text(key + ("=y\n" if key=="DNS_WARP" else "=2\n"))
                def listen(actual, configured):
                    conf.write_text(f"ListenPort = {configured}\n")
                    run.return_value = f"{name} {actual}"
                    sockets.return_value = {f"udp [::]:{actual}": "?", "tcp *:22": "sshd"}
                listen(101, 101)
                old = g.snapshot()
                listen(102, 102)
                g.verify(old, 1)
                listen(103, 102)
                with self.assertRaises(ValueError):
                    g.verify(old, 1)
                run.return_value = ""
                sockets.return_value = {"tcp *:22": "sshd"}
                with self.assertRaises(ValueError):
                    g.verify(old, 1)
                g.AZ_SETUP.write_text(f'{key}="{off}" # disabled\n')
                g.verify(old, 1)
                conf.unlink()
                g.AZ_SETUP.write_text("OTHER_SETTING=1\n")
                g.verify(old, 1)
                sockets.return_value = {}
                with self.assertRaisesRegex(ValueError, "sshd|22"):
                    g.verify(old, 1)

    def test_port_change_requires_matching_device_and_both_families(self):
        def state(port):
            return dict(units=[], dynamic_warp={"warp-vpn": port}, ports={
                f"udp 0.0.0.0:{port}": "?", f"udp [::]:{port}": "?",
                "udp 0.0.0.0:51820": "?", "tcp *:443": "nginx"})
        old = state(12345)
        with patch.object(g, "snapshot", return_value=state(23456)):
            g.verify(old, attempts=1)
            with self.assertRaises(ValueError):
                g.verify(dict(units=[], ports=old["ports"]), attempts=1)
        for key in state(23456)["ports"]:
            now = state(23456)
            del now["ports"][key]
            with patch.object(g, "snapshot", return_value=now), self.assertRaises(ValueError):
                g.verify(old, attempts=1)
        for now in (dict(state(12345), dynamic_warp={}), state(23456)):
            now["ports"]["udp [::]:23456"] = "other"
            with patch.object(g, "snapshot", return_value=now), self.assertRaises(ValueError):
                g.verify(old, attempts=1)


class BaseNetwork(unittest.TestCase):
    v4 = "auto lo\niface lo inet loopback\n\nauto ens3\niface ens3 inet static\n address 192.0.2.2\n netmask 255.255.255.255\n gateway 172.16.0.1\n"
    v6 = ("iface ens3 inet6 static\n address 2001:db8::2\n netmask 64\n"
          " post-up ip -6 route replace default via 2001:db8::1 dev ens3 onlink 2>/dev/null || "
          "ip -6 route replace default via 2001:db8::1 dev ens3 2>/dev/null || true\n"
          " pre-down ip -6 route del default via 2001:db8::1 dev ens3 2>/dev/null || true\n")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "interfaces"
        self.path.write_text(self.v4 + self.v6)
        self.path.chmod(0o640)
        self.out = io.StringIO()
        for ctx in (patch.object(g, "INTERFACES", self.path), patch.object(base, "BACKUPS", self.root),
                    patch.dict(os.environ, SSH_CONNECTION="192.0.2.3 50000 192.0.2.2 22"),
                    patch.object(g, "run", side_effect=self.run_cmd), patch.object(g, "inventory"),
                    contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(self.out)):
            ctx.__enter__()
            self.addCleanup(ctx.__exit__, None, None, None)

    def run_cmd(self, *args):
        if args[:4] == ("ip", "-j", "-4", "route"):
            return '[{"dev":"ens3"}]'
        if args[:4] == ("ip", "-j", "-4", "addr"):
            return '[{"addr_info":[{"local":"192.0.2.2"}]}]'
        self.assertEqual(args[0], "ifquery")
        path = Path(args[-2])
        return "address: 192.0.2.2\ngateway: 172.16.0.1\n" + (
            "address: 2001:db8::2\n" if "\niface ens3 inet6" in path.read_text() else "")

    def test_confirmed_backup_ipv4_and_repeat(self):
        with patch.object(sys.stdin, "isatty", return_value=True):
            base.preview()
        self.assertEqual(self.path.read_text(), self.v4 + self.v6)
        base.apply(self.out.getvalue().strip())
        backup, = self.root.glob("az-network-*/interfaces")
        self.assertEqual(backup.read_text(), self.v4 + self.v6)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
        self.assertTrue(self.path.read_text().startswith(self.v4))
        self.assertEqual(list(g.inet6_stanzas(self.path)), [])
        base.apply("unchanged")
        self.assertEqual(list(self.root.glob("az-network-*")), [backup.parent])

    def test_no_terminal_ipv6_ssh_or_changed_plan(self):
        with patch.object(sys.stdin, "isatty", return_value=False), self.assertRaises(ValueError):
            base.preview()
        with patch.dict(os.environ, SSH_CONNECTION="::1 50000 2001:db8::2 22"), self.assertRaises(ValueError):
            base.inspect()
        approved = base.fingerprint(base.inspect())
        self.path.write_text(self.v4 + self.v6 + "# changed\n")
        for token in (approved, "unchanged"):
            with self.assertRaises(ValueError):
                base.apply(token)
        self.assertEqual(list(self.root.glob("az-network-*")), [])

    def test_reject_ambiguous_layout(self):
        for extra in ("auto other\n", " post-up custom-script\n", "source more/*\n",
                      "iface eth1 inet static\n", "# generated by cloud-init\n"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                base.candidate((self.v4 + self.v6 + extra).encode())

    def test_failed_live_parse_restores_original(self):
        approved = base.fingerprint(base.inspect())
        with patch.object(base, "query", side_effect=["address: 192.0.2.2\naddress: 2001:db8::2\n",
                                                      "address: 192.0.2.2\n", ValueError("parse")]):
            with self.assertRaisesRegex(ValueError, "parse"):
                base.apply(approved)
        self.assertEqual(self.path.read_text(), self.v4 + self.v6)


class StockChanges(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for key, path in (("ETC", self.root), ("WG", self.root), ("STOCK_SETUP", self.root / "setup")):
            ctx = patch.object(g, key, path)
            ctx.start()
            self.addCleanup(ctx.stop)
        self.plan = g.ETC / "services.env"
        self.plan.write_text("MODE=parallel\nAZ_DNS=172.29.8.1\nAZ_SUBNET=172.29.9\nVPN3_SUBNET=172.28.10\n")
        g.STOCK_SETUP.write_text("ALTERNATIVE_CLIENT_IP=y\nALTERNATIVE_FAKE_IP=n\nTOKEN=hidden\n")
        self.az = g.WG / "antizapret.conf"
        self.vpn = g.WG / "vpn.conf"
        self.az.write_text("Address = 172.29.8.1/24\n")
        self.vpn.write_text("Address = 172.28.8.1/24\n")

    def test_existing_plan_detects_move_and_missing_config(self):
        original = self.plan.read_bytes()
        self.assertEqual(g.check_awg_base()["BASE_AZ_IP"], "172.29.8.1")
        self.vpn.write_text("Address = 10.28.8.1/24\n")
        with self.assertRaisesRegex(ValueError, "CLIENT IP"):
            g.check_awg_base()
        self.az.write_text("Address = 10.29.8.1/24\n")
        with self.assertRaisesRegex(ValueError, "172.29.8.1"):
            g.check_awg_base()
        self.az.unlink()
        with self.assertRaisesRegex(ValueError, "antizapret.conf"):
            g.check_awg_base()
        self.assertEqual(self.plan.read_bytes(), original)

    def test_new_plan_keeps_exact_network_choices_without_secrets(self):
        values = g.check_awg_base()
        self.assertEqual(values, {"BASE_AZ_IP": "172.29.8.1", "BASE_VPN_IP": "172.28.8.1",
                                  "BASE_ALTERNATIVE_CLIENT_IP": "y", "BASE_ALTERNATIVE_FAKE_IP": "n"})
        with self.plan.open("a") as out:
            for k, v in values.items():
                print(k, v, sep="=", file=out)
        self.assertEqual(g.check_awg_base(), values)
        self.vpn.write_text("Address = 172.28.7.1/24\n")
        with self.assertRaisesRegex(ValueError, "172.28.8.1"):
            g.check_awg_base()
        self.vpn.write_text("Address = 172.28.8.1/24\n")
        for field in ("ALTERNATIVE_FAKE_IP", "ALTERNATIVE_CLIENT_IP"):
            old = g.STOCK_SETUP.read_text()
            g.STOCK_SETUP.write_text(old.replace(field + "=", field + "=x"))
            with self.assertRaisesRegex(ValueError, field):
                g.check_awg_base()
            g.STOCK_SETUP.write_text(old)

    def test_read_only_preflight(self):
        with patch.dict(os.environ, SSH_CONNECTION="2001:db8::2 3355 2001:db8::1 22"):
            with self.assertRaisesRegex(ValueError, "IPv4"):
                g.check_base_access()
        with patch.dict(os.environ, SSH_CONNECTION="192.0.2.3 50000 192.0.2.2 22"):
            with patch.object(g, "run", return_value="[]"):
                with self.assertRaisesRegex(ValueError, "маршрут"):
                    g.check_base_access()
            with patch.object(g, "run", return_value='[{"dev":"ens3"}]'):
                g.check_base_access()


class Guard(unittest.TestCase):
    def test_base_refuses_dual_stack_before_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "interfaces")
            ipv4 = "auto ens3\niface ens3 inet static\n address 192.0.2.2/32\n gateway 192.0.2.1\n"
            original = ipv4 + "iface ens3 inet6 static\n address 2001:db8::2/64\n"
            path.write_text(original)
            with patch.object(g, "INTERFACES", path), patch.object(g, "services") as services:
                with self.assertRaisesRegex(ValueError, "iface ens3 inet6"):
                    g.inventory(base=True)
                services.assert_not_called()
                self.assertEqual(path.read_text(), original)
                with contextlib.redirect_stdout(io.StringIO()) as out, patch.object(g, "listeners", return_value={}):
                    g.inventory()
                self.assertIn("потеря SSH", out.getvalue())
                path.write_text(ipv4 + "# iface ens3 inet6 static\n")
                g.check_base_network(True)

    def test_nested_ifupdown_includes_and_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp, "interfaces")
            root.write_text("source conf/*.cfg\n")
            parts = Path(tmp, "conf")
            parts.mkdir()
            (parts / "main.cfg").write_text("source-directory enabled\n")
            enabled = parts / "enabled"
            enabled.mkdir()
            (enabled / "backup.bak").write_text("iface ignored inet6 static\n")
            (enabled / "wan").write_text("source ../../interfaces\n  iface eth0 inet6 dhcp\n")
            self.assertEqual(list(g.inet6_stanzas(root)), [f"{enabled}/wan (iface eth0 inet6)"])

    def test_inventory_does_not_expose_command_lines(self):
        row = 'tcp LISTEN 0 128 [::]:443 [::]:* users:(("x-ui",pid=123,fd=4))'
        with patch.object(g, "run", side_effect=[row]):
            self.assertEqual(g.listeners(), {"tcp [::]:443": "x-ui"})

    def test_base_refuses_shared_host(self):
        with patch.object(g, "INTERFACES", Path("/nonexistent/az-test")), patch.object(g, "MARKERS", {}), patch.object(g, "services", return_value=["ssh.socket"]), \
             patch.object(g, "run", return_value="[::]:2222 (Stream)"), patch.object(g, "listeners") as ports, contextlib.redirect_stdout(io.StringIO()):
            ports.return_value = {"tcp *:2222": "systemd", "udp 127.0.0.53:53": "systemd-resolve"}
            g.inventory(base=True)
            ports.return_value["udp 0.0.0.0:34413"] = "systemd-timesyn"
            g.inventory(base=True)
            for endpoint, owner in (("udp *:34414", "unknown"), ("tcp *:34414", "systemd-timesyn"),
                                    ("udp *:53", "systemd-timesyn"), ("udp *:34414", "other,systemd-timesyn")):
                with self.subTest(endpoint=endpoint, owner=owner), patch.dict(ports.return_value, {endpoint: owner}):
                    with self.assertRaises(ValueError):
                        g.inventory(base=True)
            ports.return_value["tcp *:443"] = "?"
            with self.assertRaises(ValueError):
                g.inventory(base=True)
            g.inventory()

    def test_wait_for_knot_reload_but_fail_if_dns_does_not_return(self):
        old = dict(units=["kresd@1.service"], ports={"udp 127.1.1.1:53": "kresd"}, dns=["127.1.1.1"])
        empty = dict(units=[], ports={}, dns=[])
        with patch.object(g.time, "sleep"), patch.object(g, "snapshot", side_effect=[empty] * 8 + [old]):
            g.verify(old)
        with patch.object(g.time, "sleep"), patch.object(g, "snapshot", return_value=empty) as snap:
            with self.assertRaisesRegex(ValueError, "DNS"):
                g.verify(old)
            self.assertEqual(snap.call_count, 20)
            snap.reset_mock()
            with self.assertRaisesRegex(ValueError, "ssh"):
                g.verify(dict(old, units=["ssh.service"]))
            self.assertEqual(snap.call_count, 5)

    def test_dropins(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(g, "UNITS", Path(tmp)):
            rel = "awg-quick@.service.d/override.conf"
            path = Path(tmp, rel)
            path.parent.mkdir()
            path.write_bytes((Path(g.__file__).resolve().parents[1] / "systemd" / rel).read_bytes())
            g.check_dropins()
            path.write_text("custom")
            with self.assertRaises(ValueError):
                g.check_dropins()
            path.unlink()
            path.symlink_to("missing")
            with self.assertRaises(ValueError):
                g.check_dropins()

    def test_adjacent_services(self):
        old = dict(units=["ssh.socket", "x-ui.service"], ports={"tcp *:443": "nginx"}, dns=["127.1.1.1"])
        for field, value in (("units", []), ("ports", {}), ("ports", {"tcp *:443": "other"}), ("dns", [])):
            with self.subTest(field=field), patch.object(g, "snapshot", return_value={**old, field: value}):
                with self.assertRaises(ValueError):
                    g.verify(old, attempts=1)
        with patch.object(g, "snapshot", side_effect=[dict(units=[], ports={}), old]), patch.object(g.time, "sleep"):
            g.verify(old, attempts=2)

    def test_nat(self):
        def rule(proto, ports):
            match = dict(left=dict(payload=dict(protocol=proto, field="dport")), op="==", right=ports)
            return dict(expr=[dict(match=match), dict(redirect=dict(port=40000))])
        self.assertTrue(g.nat_conflict(rule("udp", {"range": [30000, 30005]}), 30001))
        self.assertFalse(g.nat_conflict(rule("tcp", 30001), 30001))
        self.assertFalse(g.nat_conflict(rule("udp", {"set": [53, 443]}), 30001))
        self.assertTrue(g.nat_conflict({"expr": [{"dnat": {"port": 42}}]}, 30001))
        with self.assertRaises(ValueError):
            g.nat_conflict(rule("udp", {"unknown": True}), 30001)
        line = "-A DOCKER -p udp --dport 31000:32000 -j DNAT --to-destination 172.17.0.2:53"
        self.assertTrue(g.legacy_conflict(line, 31500))
        self.assertFalse(g.legacy_conflict(line, 53))


if __name__ == "__main__":
    unittest.main()
