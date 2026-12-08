"""Disposable source and target trees. No service or network access on the host."""
import asyncio
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_backup as backup
import restore_cases
import test_hub_share
from test_vless import fixture, bot, m
import page_style

BUILD = m.build


class Cases(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.a = self.host("source")
        self.b = self.host("target")
        self.file = self.root / "archive.tar.gz"
        self.saves = self.start(patch.dict(os.environ, {}))
        os.environ.pop("BACKUP_PASS", None)
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def host(self, name):
        h = backup.Hub(self.root / name)
        for directory in (h.root / "run", h.dest, h.page.parent):
            directory.mkdir(parents=True)
        return h

    def cli(self, hub, *args):
        return backup.execute(hub, backup.parser().parse_args(list(map(str, args))))

    def migrate(self, *args):
        return self.cli(self.b, "restore", self.file, "--migrate", "--sha256", backup.digest(self.file), *args)

    def page(self, h):
        h.page.write_text('{"enabled":true,"base":"https://example.org"}')
        return self.start(patch.object(page_style, "CONFIG", h.style))

    def test_signed_encrypted_and_bundle(self):
        self.page(self.a)
        (self.a.dest / "bot.env").write_text("private")
        with self.assertRaises(ValueError):
            self.cli(self.a, "backup", self.file, "--include-bot")
        os.environ["BACKUP_PASS"] = "private password"
        encrypted = self.cli(self.a, "backup", self.file, "--encrypt", "--include-bot")
        self.assertEqual(encrypted.stat().st_mode & 0o777, 0o600)
        os.environ["BACKUP_PASS"] = "private password"
        self.cli(self.a, "restore", encrypted)
        os.environ["BACKUP_PASS"] = "private password"
        out = self.root / "recovered"
        self.cli(self.a, "restore", encrypted, "--extract-bot", out)
        self.assertEqual(out.read_text(), "private")
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        os.environ["BACKUP_PASS"] = "wrong"
        with self.assertRaises(SystemExit):
            self.cli(self.a, "restore", encrypted)
        self.cli(self.a, "backup", self.file)
        with self.assertRaises(ValueError):
            self.cli(self.b, "restore", self.file)
        with self.assertRaises(ValueError):
            self.cli(self.b, "restore", self.file, "--migrate", "--sha256", "0"*64)
        with self.assertRaises(ValueError):
            backup.awg.unpack(self.file, self.root / "legacy")
        bundle = self.root / "components.pyz"
        subprocess.run([sys.executable, ROOT / "overlay/bin/component_bundle.py", bundle], check=True)
        # CLI help is also available to unprivileged CI workers.
        subprocess.run([sys.executable, "-IB", bundle, "hub-backup", "--help"], check=True)

    def test_wal_history_and_style(self):
        self.page(self.a)
        self.a.style.write_text('{"heading":"Source","accent":"#aa2200"}')
        db = sqlite3.connect(self.a.db)
        self.addCleanup(db.close)
        db.executescript("PRAGMA journal_mode=WAL; CREATE TABLE totals(n); INSERT INTO totals VALUES(5);")
        self.cli(self.a, "backup", self.file)
        db.execute("UPDATE totals SET n=9")
        db.commit()
        self.a.style.write_text('{"heading":"Other"}')
        self.cli(self.a, "restore", self.file, "--apply")
        self.assertEqual(page_style.read()["heading"], "Source")
        self.assertEqual(db.execute("SELECT n FROM totals").fetchone(), (9,))
        self.page(self.b)
        self.migrate("--plan")
        self.assertFalse(self.b.db.exists() or self.b.style.exists())
        with self.assertRaises(ValueError):
            self.migrate("--apply")
        self.migrate("--apply", "--accept-clients")
        with sqlite3.connect(self.b.db) as restored:
            self.assertEqual(restored.execute("SELECT n FROM totals").fetchone(), (5,))
        with self.assertRaises(ValueError):
            self.migrate("--apply", "--accept-clients")

    def vless(self, h, state):
        h.v.parent.mkdir(exist_ok=True)
        h.v.write_bytes(m.encode(state))
        binary = shutil.which("xray")
        self.start(patch.multiple(m, STATE=h.v, ETC=h.v.parent, XR=binary,
                                  build=lambda c, nets, xr: BUILD(c, nets, xr, verify=bool(binary)),
                                  record_traffic=lambda c: None,
                                  apply=lambda c: h.v.write_bytes(m.encode(c))))
        self.start(patch.object(m.net, "discover", return_value=["198.18.0.0/15"]))

    def test_vless_rollback_preserves_revocation_and_migration_rotates(self):
        c = fixture()
        self.vless(self.a, c)
        self.cli(self.a, "backup", self.file)
        empty = dict(c, users={})
        self.a.v.write_bytes(m.encode(empty))
        self.cli(self.a, "restore", self.file, "--apply")
        self.assertEqual(m.read()["users"], {})
        self.vless(self.b, empty)
        self.migrate("--apply", "--accept-clients")
        got = m.read()["users"]["alice"]
        original = c["users"]["alice"]
        self.assertEqual(got["az"], original["az"])
        self.assertNotEqual(got["token"], original["token"])
        with self.assertRaises(ValueError):
            self.migrate("--apply", "--accept-clients")
        self.b.v.write_bytes(m.encode(empty))
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertEqual(m.read()["users"], c["users"])

    def test_grants_and_private_recovery(self):
        g = test_hub_share.Grants()
        g.setUp()
        self.addCleanup(g.doCleanups)
        h = backup.Hub(g.root)
        (g.root / "run").mkdir(exist_ok=True)
        self.vless(h, dict(fixture(), base="https://example.org/az", users={}))
        token = g.issue()
        groups = backup.registry.load(h.reg)
        card = next(iter(groups.values()))
        card.update(description="private", public=card["refs"])
        backup.registry.save(h.reg, groups)
        self.cli(h, "backup", self.file)
        h.reg.unlink()
        self.cli(h, "restore", self.file, "--recover-cards", "--apply")
        closed = next(iter(backup.registry.load(h.reg).values()))
        self.assertEqual((closed["description"], closed["public"]), ("private", []))
        self.assertIsNone(g.get(token))
        h.reg.unlink()
        self.b = h
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertTrue(g.get(token))
        h.reg.unlink()
        g.wg.write_text("changed")
        with self.assertRaises(ValueError):
            self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertFalse(h.reg.exists())

    def awg(self):
        f = restore_cases.Restore()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.start(patch.dict(os.environ, f.env))
        self.a.etc = f.e
        self.a.dest = f.d
        self.a.reg = f.d / "client-registry.json"
        self.a.db = f.d / "stats.db"
        return f

    def test_awg_restore_scope_and_failure(self):
        f = self.awg()
        foreign = f.e / "foreign.conf"
        foreign.write_text("outside")
        self.cli(self.a, "backup", self.file)
        foreign.write_text("new")
        f.log.write_text("")
        self.cli(self.a, "restore", self.file, "--plan")
        self.assertNotIn("restart", f.log.read_text())
        self.cli(self.a, "restore", self.file, "--apply")
        self.assertNotIn("restart", f.log.read_text())
        self.assertEqual(foreign.read_text(), "new")
        self.assertNotIn("openvpn", f.log.read_text())
        f.call(restore_cases.CLI, "del", "old", f.svc)
        with self.assertRaises(ValueError):
            self.cli(self.a, "restore", self.file, "--apply")
        self.assertFalse(f.profile.exists())
        self.b = self.a
        verify = backup.awg.verify_live
        with patch.object(backup.awg, "verify_live", side_effect=[ValueError("injected"), None, None]):
            with self.assertRaisesRegex(ValueError, "injected"):
                self.migrate("--apply", "--accept-clients")
        self.assertFalse(f.profile.exists())
        self.assertFalse(f.marker.exists())
        verify(f.e, f.iface, 41111)
        self.migrate("--apply", "--accept-clients")
        self.assertTrue(f.profile.exists())
        self.assertNotIn("openvpn", f.log.read_text())

    def test_combined_failure_reverts_style_vless_stats_and_awg(self):
        f = self.awg()
        self.page(self.a)
        self.a.style.write_text('{"heading":"Source"}')
        c = fixture()
        self.vless(self.a, c)
        ref = backup.registry.inspect(self.a.root)["records"][0]["ref"]
        backup.registry.save(self.a.reg, {ref[:20]: dict(refs=[ref], description="private", public=[])})
        with sqlite3.connect(self.a.db) as db:
            db.executescript("CREATE TABLE totals(n); INSERT INTO totals VALUES(77);")
        self.cli(self.a, "backup", self.file)
        f.call(restore_cases.CLI, "del", "old", f.svc)
        self.a.db.unlink()
        self.a.reg.unlink()
        self.a.style.write_text('{"heading":"Target"}')
        self.a.v.write_bytes(m.encode(dict(c, users={})))
        self.b = self.a
        with patch.object(backup.Hub, "publish_cards", side_effect=ValueError("injected")):
            # Simulate the final registry write failing after all transports and SQLite.
            with self.assertRaisesRegex(ValueError, "injected"):
                self.migrate("--apply", "--accept-clients")
        self.assertEqual(page_style.read()["heading"], "Target")
        self.assertFalse(self.a.db.exists() or f.profile.exists() or f.marker.exists())
        self.assertFalse(m.read()["users"])
        self.assertTrue(list(self.a.store.glob("*.tar.gz")))
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertTrue(f.profile.exists())
        self.assertEqual(m.read()["users"], c["users"])
        self.assertEqual(page_style.read()["heading"], "Source")
        self.assertEqual(backup.registry.load(self.a.reg)[ref[:20]]["description"], "private")
        with sqlite3.connect(self.a.db) as db:
            self.assertEqual(db.execute("SELECT n FROM totals").fetchone(), (77,))

    def test_vless_can_reserve_and_concurrent_edit_is_preserved(self):
        import fcntl
        c = fixture()
        self.vless(self.a, c)
        self.cli(self.a, "backup", self.file)
        self.vless(self.b, dict(c, users={}))
        def apply(state):
            with (self.b.root / "run/antizapret-awg.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if state["users"]:
                    (self.b.dest / "expiry.tsv").write_text("concurrent")
                self.b.v.write_bytes(m.encode(state))
        with patch.object(m, "apply", apply), self.assertRaisesRegex(ValueError, "изменились AWG"):
            self.migrate("--apply", "--accept-clients")
        self.assertFalse(m.read()["users"])
        self.assertEqual((self.b.dest / "expiry.tsv").read_text(), "concurrent")

    def test_migration_resets_only_moved_interface_cursors(self):
        f = self.awg()
        peer = backup.awg.field(f.conf.read_text(), "PublicKey")
        with sqlite3.connect(self.a.db) as db:
            db.execute("CREATE TABLE totals(pubkey TEXT,rx_life,last_rx,last_tx)")
            db.executemany("INSERT INTO totals VALUES(?,100,30,40)", [(peer,), ("stock",)])
        self.cli(self.a, "backup", self.file)
        f.call(restore_cases.CLI, "del", "old", f.svc)
        self.a.db.unlink()
        self.b = self.a
        self.migrate("--apply", "--accept-clients")
        with sqlite3.connect(self.a.db) as db:
            self.assertEqual(db.execute("SELECT * FROM totals").fetchall(),
                             [(peer, 100, 0, 0), ("stock", 100, 30, 40)])

    def test_tamper_and_busy_lock(self):
        self.page(self.a)
        self.cli(self.a, "backup", self.file)
        stage = self.root / "staging"
        backup.awg.unpack(self.file, stage, self.a.key, project=backup.PROJECT, roots=backup.ROOTS)
        (stage / "hub/page.json").write_text("{}")
        (stage / "INDEX.json").write_bytes(backup.awg.index(stage, backup.PROJECT))
        forged = backup.awg.publish(stage, self.root / "forged.tar.gz", False)
        with self.assertRaises(ValueError):
            self.cli(self.a, "restore", forged, "--apply")
        with self.a.locked(), self.assertRaises(BlockingIOError):
            self.cli(self.a, "restore", self.file, "--apply")

    def test_bot_owner(self):
        event = SimpleNamespace(message=SimpleNamespace(chat=SimpleNamespace(id=42, type="private")),
                                from_user=SimpleNamespace(id=42))
        with patch.multiple(bot, show=AsyncMock(), run=unittest.mock.Mock(return_value=(1,"","private")),
                            component_bundle=lambda: Path(__file__), kb=lambda rows:rows, OWNER=99):
            asyncio.run(bot.archive_menu(event, "archive:create"))
            bot.run.assert_not_called()
            bot.OWNER = 42
            asyncio.run(bot.archive_menu(event, "archive:create"))
            bot.run.assert_called_once()
            self.assertNotIn("private", bot.show.await_args.args[1])


if __name__ == "__main__":
    unittest.main()
