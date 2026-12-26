"""Only temporary guest roots. No host systemd or changes to network state."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_restore_guard as guard


class Interrupted(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "root").mkdir()

    def awg(self):
        g = guard.Guard(self.root, "awg")
        g.etc.mkdir(parents=True)
        vault = g.dest / ".before-restore-test"
        vault.mkdir(mode=0o700, parents=True)
        conf = g.etc / "vpn-awg3.conf"
        conf.write_bytes(b"old")
        conf.chmod(0o640)
        exports = g.dest / "clients"
        exports.mkdir()
        (exports / "client.conf").write_bytes(b"original")
        guard.clone(conf, vault / "0")
        guard.clone(exports, vault / "1")
        expiry = g.dest / "expiry.tsv"
        g.arm_awg(vault, [(vault / "0", conf), (vault / "1", exports), (None, expiry)], b"note")
        guard.write(g.marker, b"note")
        conf.write_bytes(b"new")
        exports.rename(g.dest / "old")
        expiry.write_bytes(b"changed")
        return g, vault, conf

    def test_second_cut_during_undo(self):
        g, _, conf = self.awg()
        restore = guard.restore

        def interrupt(src, dst, expected):
            restore(src, dst, expected)
            if dst == g.dest / "clients":
                raise OSError("cut")

        with patch.object(guard, "restore", interrupt), self.assertRaises(OSError):
            g.recover()
        self.assertTrue(g.pending.exists() and g.marker.exists())
        guard.Guard(self.root, "awg").recover()
        self.assertEqual(conf.read_bytes(), b"old")
        self.assertEqual(conf.stat().st_mode & 0o777, 0o640)
        self.assertEqual((g.dest / "clients/client.conf").read_bytes(), b"original")
        self.assertFalse((g.dest / "expiry.tsv").exists())
        self.assertFalse(g.pending.exists() or g.marker.exists() or g.link.is_symlink() or g.unit.exists())

    def test_isolated_boot_uses_migrated_vault_without_application_imports(self):
        code = self.root / "opt/antizapret-awg"
        code.mkdir(parents=True)
        marker = code / ".state-v1"
        marker.write_bytes(b"1\n")
        marker.chmod(0o600)
        (self.root / "var/lib/az-hub/state").mkdir(mode=0o700, parents=True)
        g, _, conf = self.awg()
        self.assertEqual(g.dest, self.root / "var/lib/az-hub/state")
        self.assertIn("ReadOnlyPaths=-/opt/antizapret-awg", g.unit.read_text())
        subprocess.run([sys.executable, "-IB", "-c",
                        "import pathlib, runpy, sys; cls=runpy.run_path(sys.argv[1])['Guard']; "
                        "cls(pathlib.Path(sys.argv[2]), 'awg').recover()",
                        str(g.state / "recover.py"), str(self.root)], check=True)
        self.assertEqual(conf.read_bytes(), b"old")
        self.assertEqual((g.dest / "clients/client.conf").read_bytes(), b"original")
        self.assertFalse((g.dest / "expiry.tsv").exists())
        self.assertEqual(list(code.iterdir()), [marker])
        self.assertFalse(g.pending.exists() or g.marker.exists())

    def test_damaged_vault_keeps_interlock(self):
        g, vault, conf = self.awg()
        (vault / "0").write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            g.recover()
        self.assertTrue(g.marker.exists() and g.pending.exists())
        self.assertEqual(conf.read_bytes(), b"new")
        self.assertTrue((g.dest / "expiry.tsv").exists())

    def test_committed_does_not_revert(self):
        g, _, conf = self.awg()
        g.marker.unlink()
        g.recover()
        self.assertEqual(conf.read_bytes(), b"new")

    def test_unknown_marker_and_destination(self):
        g, _, _ = self.awg()
        g.marker.write_bytes(b"unrelated")
        with self.assertRaises(ValueError):
            g.recover()
        g.marker.write_bytes(b"note")
        data = json.loads(g.pending.read_bytes())
        data["rows"][0][0] = "root/other"
        g.pending.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            g.recover()
        self.assertFalse((self.root / "root/other").exists())

    def test_do_not_replace_foreign_service(self):
        g = guard.Guard(self.root, "stock")
        g.unit.parent.mkdir(parents=True)
        g.unit.write_bytes(b"foreign")
        with self.assertRaises(ValueError):
            g.prepare()
        self.assertEqual(g.unit.read_bytes(), b"foreign")

    def stock(self):
        g = guard.Guard(self.root, "stock")
        for name in ("ca.crt", "private/ca.key", "issued/antizapret-server.crt",
                     "private/antizapret-server.key", "index.txt", "revoked/old.crt"):
            f = g.pki / "pki" / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(name.encode())
        src = self.root / "native.tar.gz"
        with tarfile.open(src, "w:gz") as t:
            t.add(g.pki, arcname="easyrsa3")
        g.arm_stock(hashlib.sha256(src.read_bytes()).hexdigest(), src)
        return g

    def test_missing_and_partial_key_even_after_staging_disappears(self):
        g = self.stock()
        before = guard.fingerprint(g.pki)
        (g.pki / "pki/private/ca.key").write_bytes(b"torn")
        (g.pki / "pki/revoked/old.crt").unlink()
        g.recover()
        self.assertEqual(guard.fingerprint(g.pki), before)
        self.assertFalse((g.state / "original").exists())

    def test_cleanup_only_matches_origin(self):
        g = self.stock()
        home = self.root / "root"
        guard.clone(g.pki, home / "easyrsa3")
        (home / "easyrsa3/foreign").write_bytes(b"keep")
        (home / "wireguard").symlink_to(g.pki)
        g.recover()
        self.assertFalse((home / "easyrsa3").exists())
        folder, = home.glob(".az-interrupted-*")
        self.assertEqual((folder / "easyrsa3/foreign").read_bytes(), b"keep")
        self.assertFalse((folder / "easyrsa3/pki").exists())
        self.assertTrue((folder / "wireguard").is_symlink())
        self.assertTrue((g.pki / "pki/private/ca.key").exists())

    def test_successful_stock_reboot_preserves_new_crl(self):
        g = self.stock()
        (g.pki / "pki/crl.pem").write_bytes(b"refreshed")
        g.verify_stock()
        g.recover()
        self.assertEqual((g.pki / "pki/crl.pem").read_bytes(), b"refreshed")


if __name__ == "__main__":
    unittest.main()
