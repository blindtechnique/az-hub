"""Host checks use fixtures. No host configuration or network access required."""
import contextlib
import io
import tempfile
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import host_guard as g


class Guard(unittest.TestCase):
    def test_inventory_does_not_expose_command_lines(self):
        row = 'tcp LISTEN 0 128 [::]:443 [::]:* users:(("x-ui",pid=123,fd=4))'
        with patch.object(g, "run", side_effect=[row]):
            self.assertEqual(g.listeners(), {"tcp [::]:443": "x-ui"})

    def test_base_refuses_shared_host(self):
        with patch.object(g, "MARKERS", {}), patch.object(g, "services", return_value=["ssh.socket"]), \
             patch.object(g, "run", return_value="[::]:2222 (Stream)"), patch.object(g, "listeners") as ports, contextlib.redirect_stdout(io.StringIO()):
            ports.return_value = {"tcp *:2222": "systemd", "udp 127.0.0.53:53": "systemd-resolve"}
            g.inventory(base=True)
            ports.return_value["tcp *:443"] = "?"
            with self.assertRaises(ValueError):
                g.inventory(base=True)
            g.inventory()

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

    def test_uninstall_preserves_other_overrides(self):
        repo = Path(g.__file__).resolve().parents[2]
        script = (repo / "install.sh").read_text()
        start = script.index("remove_managed_dropins() {")
        function = script[start:script.index("\n}", start)+2]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            template = "awg-quick@.service.d/override.conf"
            data = (repo / "overlay/systemd" / template).read_bytes()
            for name in ("", "antizapret-awg", "vpn-awg"):
                path = root / template.replace("@", "@"+name)
                path.parent.mkdir()
                path.write_bytes(data)
            custom = root / template
            custom.write_text("custom")
            other = path.with_name("local.conf")
            other.write_text("keep")
            function = function.replace("/etc/systemd/system/", tmp+"/")
            subprocess.run(["bash", "-ec", function+"\nremove_managed_dropins"],
                           env={"REPO_DIR": str(repo)}, check=True)
            self.assertEqual(custom.read_text(), "custom")
            self.assertEqual(other.read_text(), "keep")
            self.assertFalse(path.exists())
            self.assertFalse((root / template.replace("@", "@antizapret-awg")).exists())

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
