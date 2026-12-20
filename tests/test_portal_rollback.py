"""Reinstall /my over a retained registry and both local portal databases."""
from base64 import b64decode
from contextlib import closing
import sqlite3
import time
from unittest.mock import patch
import unittest

import test_client_portal as fixture
import test_client_requests
import test_client_hwid
import az_bot_clients as portal
import az_bot_limits as limits
import az_bot_requests as inbox
import az_bot_runtime as runtime
import az_clients as hub
import bot_upgrade


class PortalRollback(unittest.TestCase):
    def stage(self, root, *, previously_supported):
        """Build isolated frontend trees, without starting systemd or fetching dependencies."""
        dest, units = root / hub.STORE.parent, root / "etc/systemd/system"
        units.mkdir(parents=True, exist_ok=True)
        (dest / "bot-envs").mkdir(mode=0o700, exist_ok=True)
        edits = bot_upgrade.bot_files(fixture.ROOT, dest)
        older = [(dest / "bot/awg_bot.py", b"# Old release without /my", 0o755)]
        source = runtime.frontend(dest, edits if previously_supported else older)
        # A previous alpha checkout can remain in /opt after a downgrade.
        # It must never be executed or mistaken for the active frontend.
        (dest / "bot").mkdir(exist_ok=True)
        (dest / "bot/client_portal.py").write_text("raise RuntimeError('stale code')")
        template = (fixture.ROOT / "bot/awg-bot.service").read_text()
        py = runtime.directory(dest)
        service = template.replace("/opt/antizapret-awg", str(dest))
        unit = units / "awg-bot.service"
        unit.write_text(service.replace("@SOURCE@", source).replace("@RUNTIME@", py.name))
        with patch.object(runtime, "account"):
            staged = bot_upgrade.isolated_files(dest, units, edits, py / "bin/python")
        body = next(data for path, data, _ in staged if path == unit)
        self.assertTrue(bot_upgrade.previous_portal(dest, body.decode()))

    def test_return_preserves_roles_and_grants_but_requires_owner_opt_in(self):
        p = fixture.ClientPortal()
        self.addCleanup(p.doCleanups)
        share, key, handle = p.file_fixture()
        p.toggle("intake-on")
        grant = p.tg(43, "grants", key)
        p.tg(43, "grant", key, grant["revision"] + ":" + next(iter(grant["options"])))
        file, = p.tg(71, "files", handle)["files"]
        existing = p.tg(71, "file", handle, file)
        policy = p.tg(42, "settings")
        config = p.env.read_bytes()
        registry = (p.root / hub.STORE).read_bytes()
        self.stage(p.root, previously_supported=True)
        self.assertEqual(p.tg(42, "settings"), policy)
        self.assertEqual(p.tg(71, "file", handle, file), existing)
        self.stage(p.root, previously_supported=False)
        self.assertEqual(p.env.read_bytes(), config)
        self.assertEqual((p.root / hub.STORE).read_bytes(), registry)
        settings = p.tg(42, "settings")
        self.assertFalse(settings["enabled"] or settings["intake"])
        self.assertEqual(p.tg(71, "mine")["cards"], [])
        with self.assertRaises(PermissionError):
            p.tg(71, "file", handle, file)
        with self.assertRaises(PermissionError):
            p.tg(43, "enable", rev=settings["revision"])
        portal.console_settings(p.root, "enable", settings["revision"])
        self.assertFalse(p.tg(42, "settings")["intake"])
        self.assertNotEqual(p.tg(71, "file", handle, file)["stamp"], existing["stamp"])
        self.assertEqual(b64decode(p.tg(71, "file", handle, file)["content"]), share.raw.encode())
        with self.assertRaises(PermissionError):
            p.tg(72, "file", handle, file)
        self.assertFalse((p.root / "var/lib/az-hub-requests/requests.db").exists())

    def test_retire_pending_but_never_retry_or_erase_uncertain_operations(self):
        service = test_client_requests.Requests()
        self.addCleanup(service.doCleanups)
        service.setUp()
        p = service.portal
        p.toggle("intake-on")
        invite = p.act("invite", p.b)["invitation"]
        declined = service.submit("pvless")
        service.close(declined)
        service.set_rule("access", "30")
        service.set_rule("access", "pause")
        resume = service.submit("resume")
        plan = service.change(resume)["confirm"]
        first = service.submit("new", 73, "-")
        review = service.submit("d7")
        with inbox.queue(p.root) as db:
            db.execute("UPDATE requests SET state='review' WHERE id=?", (review,))
        with portal.database(p.root) as db:
            db.execute("INSERT INTO hwid_plans VALUES (?,?,?,strftime('%s','now')+120)",
                       (service.handle, "a" * 20, "plan"))
        with patch.object(portal, "pause_after_rollback", wraps=portal.pause_after_rollback) as pause:
            self.stage(p.root, previously_supported=True)
            pause.assert_not_called()
            self.assertTrue(service.call(43, "item", resume)["valid"])
            self.stage(p.root, previously_supported=False)
            pause.assert_called_once_with(p.root)
        with portal.database(p.root) as db:
            self.assertFalse(db.execute("SELECT 1 FROM hwid_plans").fetchone())
        with inbox.queue(p.root) as db:
            self.assertEqual(dict(db.execute("SELECT id,state FROM requests")),
                             {first: "expired", resume: "expired", declined: "declined", review: "review"})
        p.toggle()
        p.toggle("intake-on")
        with self.assertRaises(PermissionError):
            p.tg(72, "claim", invite)
        with self.assertRaises(PermissionError):
            service.change(resume, plan)
        self.assertTrue(hub.load(p.path)[p.a]["access"]["paused"])
        self.assertEqual(service.call(71, "menu", service.handle)["history"], [])
        self.assertIn("resume", service.call(71, "menu", service.handle)["options"])
        self.assertEqual(p.tg(71, "mine")["cards"], [dict(name="anna", handle=service.handle)])

    def test_running_operation_blocks_only_its_category_until_reconciled(self):
        service = test_client_requests.Requests()
        self.addCleanup(service.doCleanups)
        service.setUp()
        service.set_rule("access", "30")
        request = service.submit("d7")
        with inbox.queue(service.root) as db:
            db.execute("UPDATE requests SET state='running' WHERE id=?", (request,))
        self.stage(service.root, previously_supported=False)
        service.portal.toggle()
        now = time.time()
        for offset, state in ((0, "running"), (1250, "review")):
            with patch.object(inbox.time, "time", return_value=now + offset):
                self.assertEqual(service.call(43, "item", request)["state"], state)
                menu = service.call(71, "menu", service.handle)
                self.assertEqual(menu["history"], [])
                self.assertIn("pvless", menu["options"])
                self.assertNotIn("d7", menu["options"])
                self.assertNotIn("d30", menu["options"])
                with self.assertRaises(PermissionError):
                    service.call(71, "submit", service.handle, "d7." + menu["revision"])
        service.close(request, "skip")
        self.assertNotEqual(service.submit("d7"), request)

    def test_pre_hwid_queue_can_reopen_two_losses_but_cannot_apply_them(self):
        service = test_client_hwid.SelfService()
        self.addCleanup(service.doCleanups)
        service.setUp()
        old_index = """CREATE UNIQUE INDEX IF NOT EXISTS pending_kind ON requests(bot,uid,handle,kind)
                       WHERE state IN ('pending','running','review')"""
        with inbox.queue(service.root) as db:
            db.execute("DROP INDEX pending_kind")
            db.execute(old_index)
        first = service.loss()
        second = service.loss(service.extra)
        # Execute the old schema statement directly, before any new migration runs.
        with closing(sqlite3.connect(service.root / "var/lib/az-hub-requests/requests.db")) as db:
            db.execute(old_index)
            self.assertEqual(dict(db.execute("SELECT id,state FROM requests")),
                             {first: "pending", second: "pending"})
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("UPDATE requests SET code=(SELECT code FROM requests WHERE id=?) WHERE id=?",
                           (first, second))
        # The former menu knows no loss codes. Policy and kind must match
        # before either writer can even offer a confirmation.
        before = service.portal.path.read_bytes()
        with patch.object(inbox.az_bot_hwid, "tags", return_value={}):
            for rid in (first, second):
                self.assertFalse(service.tg(43, "rq-item", rid)["valid"])
                with self.assertRaises(PermissionError):
                    service.decide(rid)
                with self.assertRaises(PermissionError):
                    service.decide(rid, worker=limits)
        service.run_cmd.assert_not_called()
        self.assertEqual(service.portal.path.read_bytes(), before)
        self.assertTrue(service.tg(43, "rq-item", first)["valid"])
        self.assertTrue(service.tg(43, "rq-item", second)["valid"])

    def test_loss_in_progress_keeps_only_that_device_locked_after_return(self):
        service = test_client_hwid.SelfService()
        self.addCleanup(service.doCleanups)
        service.setUp()
        service.enable()
        rid = service.loss()
        with inbox.queue(service.root) as db:
            db.execute("UPDATE requests SET state='running' WHERE id=?", (rid,))
        self.stage(service.root, previously_supported=False)
        service.portal.toggle()
        now = time.time()
        for offset, state in ((0, "running"), (1250, "review")):
            with patch.object(inbox.time, "time", return_value=now + offset):
                self.assertEqual(service.tg(43, "rq-item", rid)["state"], state)
                items = service.items()["items"]
                self.assertTrue(items[service.tag]["lost"])
                self.assertFalse(items[service.tag]["pending_loss"] or items[service.tag]["reset"])
                self.assertTrue(items[service.extra]["reset"])
                with self.assertRaises(PermissionError):
                    service.reset()
        revision = service.tg(43, "rq-item", rid)["revision"]
        service.tg(43, "rq-skip", rid, revision)
        self.assertTrue(service.items()["items"][service.tag]["reset"])
        service.run_cmd.assert_not_called()


if __name__ == "__main__":
    unittest.main()
