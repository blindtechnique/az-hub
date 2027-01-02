"""Standalone AWG safety boundaries. No package installation, network or systemd."""
import ipaddress
import json
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "vless"), str(ROOT / "overlay/bin")]
import awg_only as only
import az_awg_only_client as client


class SeparateAWG(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_isolated_payload_and_typed_profiles(self):
        for choice, count in (("2", 2), ("3.1", 2), ("both", 4)):
            with self.subTest(choice=choice):
                files = only.payload(choice)
                self.assertIn(only.CLI, files)
                for path in files:
                    self.assertTrue(path == only.CLI or path.parent == only.CODE or
                                    path.name in ("az-awg-only2@.service", "az-awg-only3@.service"))
                    self.assertFalse(any(s in path.name for s in ("bot", "stats", "expire", "registry")))
                self.assertEqual(only.template("2") in files, choice != "3.1")
                self.assertEqual(only.template("3.1") in files, choice != "2")
                rows = [dict(only.identity(s, i, p), port=30000 + n)
                        for n, (s, i, p, _) in enumerate(only.GROUPS[choice])]
                with patch.object(client, "DATA", self.root):
                    view = client.profiles(dict(schema=1, services=rows, removed=False))
                self.assertEqual(len(view), count)
                self.assertEqual({row["version"] for row in view}, set(only.versions(choice)))

    def test_allocate_both_together_and_preserve_base_dns(self):
        az = ipaddress.ip_interface("10.29.8.1/24")
        vpn = ipaddress.ip_interface("10.28.8.1/24")
        args = SimpleNamespace(action="both", host="service.example", ports="31001,31002,31003,31004")
        with (patch.object(only.layer, "stock_settings", return_value=(az, vpn, "192.0.2.1,192.0.2.2")),
              patch.object(only.aw, "run", return_value=SimpleNamespace(stdout="[]")),
              patch.object(only.aw, "occupied_ports", return_value=set()),
              patch.object(only.aw, "VLESS_RESERVATION", self.root/"absent"),
              patch.object(only.host_guard, "check_awg_base", return_value={})):
            record = only.new_record(args)
            self.assertEqual(len({s["net"] for s in record["services"]}), 4)
            self.assertEqual([s["dns"] for s in record["services"]], ["10.29.8.1", "192.0.2.1,192.0.2.2"]*2)
            args.ports = "31001,31002,31001,31004"
            with self.assertRaises(ValueError):
                only.new_record(args)

    def test_installer_does_not_run_on_plan_or_conflicting_arguments(self):
        with (patch.object(only.os, "geteuid", return_value=0), patch.object(only.os, "umask"),
              patch.object(only, "preflight", return_value=({"services": []}, {})),
              patch.object(only, "apply") as apply, patch("builtins.print")):
            only.main(["2.0", "--plan"])
            only.main(["remove", "--plan"])
            with self.assertRaises(SystemExit), patch("sys.stderr"):
                only.main(["update", "--host", "another.example"])
            apply.assert_not_called()
        result = subprocess.run(["bash", ROOT/"install.sh", "--update", "--awg-only", "2"],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)

    def test_cold_install_fetches_only_selected_dependencies(self):
        for version, expected in (("2", "2"), ("3.1", "only31"), ("both", "2")):
            with self.subTest(version=version):
                files = {}

                def engine(stack, path, *, private_build):
                    self.assertTrue(private_build)
                    (path / "amneziawg-go").write_bytes(b"fixture")

                def available(name):
                    return "/usr/bin/" + name if install.called else None

                with (patch.object(only.shutil, "which", side_effect=available),
                      patch.object(only.subprocess, "run") as install,
                      patch.object(only.aw, "run") as load,
                      patch.object(only.aw, "stage_engine", side_effect=engine) as build):
                    only.dependencies(version, files)
                install.assert_called_once_with(["bash", only.layer.DEPS, "--component-deps", expected], check=True)
                if version == "3.1":
                    load.assert_not_called()
                else:
                    load.assert_called_once_with("modprobe", "amneziawg")
                if version == "2":
                    build.assert_not_called()
                    self.assertFalse(files)
                else:
                    build.assert_called_once()
                    self.assertEqual(files[only.CODE / "amneziawg-go"], (b"fixture", 0o700))

    def test_leftover_access_rules_are_not_erased(self):
        with patch.object(only.aw, "run", return_value=SimpleNamespace(stdout="table inet az_hub_access\n")) as run:
            with self.assertRaisesRegex(ValueError, "правила"):
                only.check_access_rules()
            run.assert_called_once_with("nft", "list", "tables")

    def test_server_fingerprint_keeps_peer_edits_and_rejects_hooks(self):
        path = self.root / "antizapret-awg.conf"
        path.write_text("[Interface]\nListenPort = 12345\n")
        with patch.object(only, "ETC", self.root), patch.object(only, "private"):
            original = only.digest(path)
            with path.open("a") as out:
                out.write("\n[Peer]\n# test\nPublicKey = sample\nAllowedIPs = 10.1.1.2/32\n")
            self.assertEqual(only.digest(path), original)
            with path.open("a") as out:
                out.write("PostUp = custom\n")
            with self.assertRaises(ValueError):
                only.digest(path)

    def test_panel_dispatch_rejects_uninstalled_version_and_stale_device(self):
        secret = "PRIVATE-CONTENT"
        directory = self.root/"clients"/"vpn3"
        directory.mkdir(parents=True)
        (directory/"vpn3-phone-am.conf").write_text(secret)
        manifest = self.root/"manifest.json"
        row = dict(only.identity("vpn3", "vpn-awg3", "VPN3"), port=43210)
        manifest.write_text(json.dumps(dict(schema=1, removed=False, services=[row])))
        with (patch.multiple(client, DATA=self.root, MANIFEST=manifest, LOCK=self.root/"lock"),
              patch.object(client.os, "geteuid", return_value=0), patch.object(client.subprocess, "run") as call,
              patch("builtins.print") as out):
            client.main(["status", "--json"])
            view = out.call_args.args[0]
            self.assertNotIn(secret, view)
            self.assertEqual(json.loads(view)["profiles"][0]["clients"], ["phone"])
            for args in (["add", "phone", "vpn"], ["del", "../phone", "vpn3"],
                         ["del", "phone", "vpn3", "--device-key", "new"]):
                with self.assertRaises(ValueError):
                    client.main(args)
            call.assert_not_called()
            client.main(["del", "phone", "vpn3", "--device-key", "b"*64])
            self.assertEqual(call.call_args.args[0][1:], ["--device-key", "b"*64, "del", "phone", "vpn3"])


if __name__ == "__main__":
    unittest.main()
