"""Only AZ Hub data moves. Both interruption directions and installer rollback are local."""
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "overlay/bin"), str(ROOT / "bot")]
import az_paths as layout
import awg_rollback as rollback
import hub_update


class StateLayout(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        self.base = base = root / layout.PROGRAM.relative_to("/")
        self.new = root / layout.REL
        self.stock = root / "root/antizapret/client/stock.conf"
        self.stock.parent.mkdir(parents=True)
        self.stock.write_bytes(b"untouched")
        base.mkdir(mode=0o700, parents=True)
        self.items = ("bot.env", ".backup-signing-key", ".release-alerts-32.json",
                      ".before-restore-abc/expiry.tsv", "clients/antizapret3/peer.conf",
                      "clients/vpn3/peer.conf", "client-registry.json", "client-registry.lock")
        for item in self.items:
            path = base / item
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(item.encode())
            path.chmod(0o600)
        (base / "local-note").write_text("private")
        with sqlite3.connect(base / "stats.db") as db:
            db.execute("create table totals(bytes integer)")
            db.execute("insert into totals values(123456)")
        db.close()

    def check_files(self, expected):
        self.assertEqual(layout.data(self.base), expected)
        self.assertEqual(layout.code(expected), self.base)
        self.assertEqual(hub_update.state_dir(self.base), expected)
        self.assertEqual((self.base / "local-note").read_text(), "private")
        self.assertEqual(self.stock.read_bytes(), b"untouched")
        for item in self.items:
            path = expected / item
            self.assertEqual(path.read_bytes(), item.encode())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            other = self.new if expected == self.base else self.base
            self.assertFalse(os.path.lexists(other / item))
        self.assertFalse((self.base / layout.TRANSFER).exists())

    def test_roundtrip(self):
        for destination in (self.new, self.base):
            change = layout.activate if destination == self.new else layout.revert
            for _ in range(2):
                self.assertEqual(change(self.base), destination)
                self.check_files(destination)
            self.assertEqual(self.new.stat().st_mode & 0o777, 0o700)
        with sqlite3.connect(self.base / "stats.db") as db:
            self.assertEqual(db.execute("select bytes from totals").fetchone(), (123456,))
        db.close()

    def interrupt(self):
        move = layout._move

        def stop(src, dst):
            move(src, dst)
            if src.name == "clients":
                raise InterruptedError

        with patch.object(layout, "_move", stop), self.assertRaises(InterruptedError):
            layout.activate(self.base)
        self.assertTrue((self.base / layout.TRANSFER).is_file())

    def test_interruption_can_resume_or_reverse(self):
        self.interrupt()
        layout.revert(self.base)
        self.check_files(self.base)
        self.interrupt()
        layout.activate(self.base)
        self.check_files(self.new)

    def test_refuse_ambiguous_copy_and_untrusted_tree(self):
        fake = self.base / "clients/foreign"
        for link in (os.symlink, os.link):
            link(self.stock, fake)
            with self.assertRaises(ValueError):
                layout.activate(self.base)
            fake.unlink()
            self.check_files(self.base)
        conflict = self.new / "bot.env"
        conflict.write_bytes(b"other")
        with self.assertRaises(ValueError):
            layout.activate(self.base)
        self.assertEqual(conflict.read_bytes(), b"other")
        self.assertEqual((self.base / conflict.name).read_bytes(), b"bot.env")

    def test_fail_closed_on_lost_or_substituted_state(self):
        layout.activate(self.base)
        self.new.rename(self.new.with_name("absent"))
        with self.assertRaises(ValueError):
            layout.data(self.base)
        self.new.symlink_to(self.stock.parent, target_is_directory=True)
        with self.assertRaises(ValueError):
            layout.revert(self.base)
        self.assertEqual(self.stock.read_bytes(), b"untouched")

    def test_existing_geo_parent_keeps_its_mode_and_data(self):
        geo = self.new.parent / "geo"
        geo.mkdir(mode=0o700, parents=True)
        database = geo / "city.mmdb"
        database.write_bytes(b"existing")
        self.new.parent.chmod(0o775)
        with self.assertRaises(ValueError):
            layout.activate(self.base)
        self.new.parent.chmod(0o755)
        lock = self.new.parent / ".state.lock"
        lock.symlink_to(self.stock)
        with self.assertRaises(ValueError):
            layout.activate(self.base)
        lock.unlink()
        self.check_files(self.base)
        layout.activate(self.base)
        self.check_files(self.new)
        self.assertEqual(self.new.parent.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.new.stat().st_mode & 0o777, 0o700)
        self.assertEqual(database.read_bytes(), b"existing")

    def test_failed_upgrade_restores_previous_location(self):
        with self.assertRaisesRegex(RuntimeError, "failed"):
            with layout.upgrade(self.base) as state:
                self.check_files(state)
                raise RuntimeError("failed")
        self.check_files(self.base)

    def test_rollback_manifest_and_version_guard(self):
        for obj, attr, directory in ((rollback, "SYSTEM", "etc/systemd/system"),
                                     (rollback, "LOCAL", "usr/local/bin"),
                                     (rollback.archive, "AZ", "root/antizapret")):
            m = patch.object(obj, attr, self.root / directory)
            m.start()
            self.addCleanup(m.stop)
        for dest in (self.base, self.new):
            stage = self.root / dest.name
            saved = stage / rollback.archive.STATE
            saved.mkdir(parents=True)
            rollback.capture(saved, self.base)
            layout.activate(self.base)
            paths = [p for p, _, _ in rollback.load(stage, self.base)]
            self.assertIn(dest / "bot.env", paths)
            self.assertIn(self.base / layout.MARKER, paths)
            manifest = saved / "rollback/files.json"
            entries = json.loads(manifest.read_text())
            entries[0]["path"] = str(self.stock)
            manifest.write_text(json.dumps(entries))
            with self.assertRaises(ValueError):
                rollback.load(stage, self.base)
        self.assertTrue(hub_update.switch_blocker(self.base, "v1.5.1"))
        self.assertFalse(hub_update.switch_blocker(self.base, "v1.7.0"))

    def test_maintenance_jobs_keep_code_read_only(self):
        for kind in ("restore", "base", "home"):
            self.assertIn("--property=ReadOnlyPaths=-/opt/antizapret-awg", hub_update.job_properties(kind))
        self.assertNotIn("--property=ReadOnlyPaths=-/opt/antizapret-awg", hub_update.job_properties("update"))


if __name__ == "__main__":
    unittest.main()
