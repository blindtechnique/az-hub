"""Compatibility of the installed registry with decisions issued before the split."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "overlay/bin"
sys.path.insert(0, str(BIN))
import az_clients as hub
import az_paths


# Recorded from the unsplit CLI for the two synthetic credentials below.
# Changing the reference, field order or revision format invalidates pending buttons.
WG = "a1f45f063efd1b6a8f64"
VLESS = "cd8c478525387599fca1"
MERGE = "5b88ecc76e12bf4007326bc4"
ADD_DEVICE = "57a897480a8d57b806fabc7e"


class RegistryCompatibility(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.wg = self.root / "etc/wireguard/antizapret.conf"
        self.state = self.root / "etc/antizapret-vless/state.json"
        self.wg.parent.mkdir(parents=True)
        self.state.parent.mkdir(parents=True)
        self.wg.write_text("# Client = alice\n[Peer]\nPublicKey = fixture\n")
        self.state.write_text(json.dumps({"users": {"alice": dict(az="a", vpn="b", expires=0)}}))
        self.configs = {p: p.read_bytes() for p in (self.wg, self.state)}

    def cli(self, *args, data=None, entry=BIN/"az_clients.py", status=0):
        proc = subprocess.run(
            [sys.executable, "-IB", entry, "--root", self.root, *args],
            cwd=self.root, text=True, capture_output=True, input=json.dumps(data) if data else None,
            timeout=15,
        )
        self.assertEqual(proc.returncode, status, proc.stderr or proc.stdout)
        return json.loads(proc.stdout)

    def test_role_revoked_before_publish_and_missing_metrics(self):
        import az_metrics
        from unittest.mock import Mock
        check = Mock(side_effect=[None, PermissionError("revoked")])
        with self.assertRaisesRegex(PermissionError, "revoked"):
            hub.request(self.root, "merge", WG, VLESS, MERGE, authorize=check)
        self.assertEqual(check.call_count, 2)
        self.assertFalse((self.root / hub.STORE).exists())
        with patch.object(az_metrics, "_path", side_effect=OSError):
            self.assertEqual(hub.request(self.root, "show", WG)["name"], "alice")
        self.assertFalse((self.root / hub.STORE).exists())
        self.assertEqual(self.configs, {p: p.read_bytes() for p in self.configs})

    def test_old_bot_plan_confirmed_by_cli_once(self):
        self.assertEqual(self.cli("list"), hub.request(self.root, "list"))
        self.assertEqual(self.cli("request", data={"op": "merge", "key": WG, "arg": VLESS})["confirm"], MERGE)
        self.assertFalse((self.root / hub.STORE).exists())
        self.assertEqual(self.cli("merge", WG, VLESS, "--confirm", MERGE), {"saved": True, "id": WG})
        saved = self.root / hub.STORE
        first = saved.read_bytes()
        self.assertEqual(json.loads(first)["version"], 1)
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.assertIn("error", self.cli("merge", WG, VLESS, "--confirm", MERGE, status=1))
        self.assertEqual(first, saved.read_bytes())
        card = self.cli("show", WG)
        self.assertEqual(card, hub.request(self.root, "show", WG))
        self.assertEqual(card["client_id"], "3875c46c-3256-5e26-88a7-eb53678bb2f6")
        self.assertEqual([p["source"] for p in card["profiles"]], ["wg/antizapret", "vless"])
        self.assertEqual(self.configs, {p: p.read_bytes() for p in self.configs})

    def test_old_device_plan_still_bound_to_original_credential(self):
        self.assertEqual(self.cli("device-add", WG, "Samsung")["confirm"], ADD_DEVICE)
        self.wg.write_text(self.wg.read_text().replace("fixture", "reissued"))
        with self.assertRaises(ValueError):
            hub.request(self.root, "device-add", WG, "Samsung", ADD_DEVICE)
        self.assertFalse((self.root / hub.STORE).exists())
        self.wg.write_bytes(self.configs[self.wg])
        receipt = hub.request(self.root, "device-add", WG, "Samsung", ADD_DEVICE)
        device = self.cli("show", WG)["devices"][receipt["device"]]
        self.assertEqual(device["label"], "Samsung")
        self.assertEqual(device["refs"], [])
        self.assertEqual(self.configs, {p: p.read_bytes() for p in self.configs})

    def test_device_and_direct_attachment_use_same_speed_preflight(self):
        created = hub.request(self.root, "device-add", WG, "Samsung", ADD_DEVICE)
        path = self.root / hub.STORE
        before = path.read_bytes()
        with patch.object(hub, "check_profile_speed", side_effect=ValueError("speed unavailable")) as check:
            with self.assertRaisesRegex(ValueError, "speed unavailable"):
                hub.request(self.root, "attach", WG, json.dumps(["alice", "ovpn"]))
            with self.assertRaisesRegex(ValueError, "speed unavailable"):
                hub.request(self.root, "device-issue", WG, created["device"] + " ovpn 3650 default")
            self.assertEqual([call.args[1] for call in check.call_args_list], ["ovpn", "ovpn"])
        self.assertEqual(before, path.read_bytes())

    def test_first_state_migration_upgrades_only_installed_commands(self):
        code = self.root / "old-layer"
        code.mkdir()
        (code / "az_clients.py").write_text("raise RuntimeError('old API')")
        sources = az_paths._state_consumers(BIN, code)
        names = [p.name for p in sources]
        self.assertNotIn("awg_stats.py", names)
        self.assertTrue(set(az_paths.STATS_MODULES).isdisjoint(names))
        for p in sources:
            shutil.copyfile(p, code / p.name)
        self.assertEqual(self.cli("list", entry=code/"az_clients.py"), hub.request(self.root, "list"))
        self.assertEqual(self.cli("show", WG, entry=code/"az_clients.py"), hub.request(self.root, "show", WG))
        self.assertNotIn("az_awg_import.py", names)
        (code / "az_schedule.py").touch()
        (code / "awg_stats.py").touch()
        names = [p.name for p in az_paths._state_consumers(BIN, code)]
        self.assertLess(names.index("az_awg_import.py"), names.index("az_schedule.py"))
        for deps, entry in [(az_paths.REGISTRY_MODULES, "az_clients.py"), (az_paths.STATS_MODULES, "awg_stats.py")]:
            self.assertTrue(set(deps) <= set(names[:names.index(entry)]))

    def test_legacy_awg_install_includes_every_split_helper(self):
        script = (ROOT / "patches/antizapret-awg-integration.sh").read_text()
        for name in (*az_paths.REGISTRY_MODULES, *az_paths.STATS_MODULES, *az_paths.DOCTOR_MODULES,
                     *az_paths.CALL_MODULES, *az_paths.MOVE_MODULES, "az_awg_import.py"):
            self.assertIn(f'"$OVERLAY/bin/{name}"', script)
            self.assertTrue((BIN/name).is_file())


if __name__ == "__main__":
    unittest.main()
