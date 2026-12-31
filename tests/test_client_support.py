"""Exercise support through the actual admin IPC decoder and disposable portal."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import fcntl
import json
import sqlite3
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import test_client_portal as fixture
import az_bot_admin as worker
import az_bot_support as support
import az_clients as hub


class Support(unittest.TestCase):
    def setUp(self):
        p = self.portal = fixture.ClientPortal()
        self.addCleanup(p.doCleanups)
        p.setUp()
        self.root = p.root
        (p.root / "run").mkdir(exist_ok=True)
        p.toggle()
        self.handle = p.bind(p.a)
        self.env = p.env.read_text()

    def call(self, actor, op, key, arg=""):
        return self.portal.tg(actor, "help-"+op, key, arg)

    def new(self, actor=71, handle=None, text="Private message <one>"):
        handle = handle or self.handle
        return self.call(actor, "new", handle, self.call(actor, "mine", handle)["revision"]+"."+text)

    def edit(self, actor, op, ticket, text=""):
        view = "view" if op in ("post", "end") else "read"
        rev = self.call(actor, view, ticket)["revision"]
        return self.call(actor, op, ticket, rev+("."+text if text else ""))

    def deny(self, *args):
        with self.assertRaises(PermissionError):
            self.call(*args)

    def admins(self, ids):
        self.portal.env.write_text(self.env.replace("42,43,44", ids))

    def test_isolation_and_handoff(self):
        other = self.portal.bind(self.portal.b, 72)
        before = self.portal.path.read_bytes()
        initial = self.new()
        self.assertEqual(initial["notify"], [43])
        ticket = initial["id"]
        self.assertNotIn("Private", str(self.call(43, "list", "0")))
        self.assertNotIn("messages", self.call(43, "read", ticket))
        self.assertEqual(self.call(72, "mine", other)["items"], [])
        for uid in (42, 44, 71, 72, 81):
            self.deny(uid, "read", ticket)
            if uid != 71:
                self.deny(uid, "view", ticket)
                self.deny(uid, "mine", self.handle)
        self.deny(71, "list", "0")
        self.deny(72, "new", self.handle, self.call(71, "mine", self.handle)["stamp"][:16]+".stolen")
        self.edit(43, "take", ticket)
        info = self.call(43, "read", ticket)
        self.assertEqual(info["transfers"], ["super", "owner"])
        self.assertEqual(info["messages"][0]["body"], "Private message <one>")
        self.assertEqual(self.edit(43, "super", ticket)["notify"], [44])
        self.assertEqual(self.call(43, "list", "0")["items"], [])
        self.deny(43, "read", ticket)
        self.deny(43, "reply", ticket, info["revision"]+".stale")
        self.deny(42, "read", ticket)
        self.edit(44, "take", ticket)
        elevated = self.call(44, "read", ticket)
        self.assertEqual(elevated["transfers"], ["owner"])
        self.assertEqual(elevated["messages"], info["messages"])
        self.deny(44, "super", ticket, elevated["revision"])
        self.assertEqual(self.edit(44, "owner", ticket)["notify"], [42])
        self.deny(44, "read", ticket)
        self.edit(42, "take", ticket)
        self.assertEqual(self.call(42, "read", ticket)["transfers"], [])
        self.assertEqual(self.edit(42, "reply", ticket, "Confidential answer")["notify"], [71])
        result = self.call(71, "view", ticket)
        self.assertEqual(result["state"], "answered")
        self.assertEqual([r["body"] for r in result["messages"]], ["Private message <one>", "Confidential answer"])
        self.assertFalse({"uid", "assigned", "card", "admins", "notify"} & set(result))
        self.assertEqual(self.edit(71, "post", ticket, "more")["notify"], [42])
        self.edit(42, "reply", ticket, "second")
        self.assertTrue(self.call(71, "view", ticket)["more"])
        self.assertEqual(self.call(71, "view", ticket+".1")["messages"], info["messages"])
        self.assertEqual(self.edit(42, "close", ticket)["notify"], [71])
        self.assertEqual(self.call(71, "view", ticket)["state"], "closed")
        self.assertEqual(self.call(42, "list", "0")["items"], [])
        self.deny(71, "post", ticket, self.call(71, "view", ticket)["revision"]+".late")
        self.assertEqual(self.portal.path.read_bytes(), before)
        with closing(sqlite3.connect(self.root/"var/lib/az-hub-audit/actions.db")) as db:
            audit = list(db.execute("SELECT * FROM actions WHERE action LIKE 'help-%'"))
            self.assertTrue(audit)
            self.assertNotIn("Confidential", str(audit))
            self.assertNotIn("Private", str(audit))
        import az_audit
        history = az_audit.export(self.root, self.portal.a, "1")["csv"]
        self.assertIn("Ответ на обращение", history)
        for private in (ticket, "Confidential", "Private", "second", self.handle):
            self.assertNotIn(private, history)
        self.assertNotIn("Ответ на обращение", az_audit.export(self.root, self.portal.b, "1")["csv"])

    def race(self, *ops):
        barrier = threading.Barrier(len(ops))

        def perform(args):
            barrier.wait(timeout=5)
            try:
                return self.call(*args)
            except PermissionError:
                return None

        with ThreadPoolExecutor(max_workers=len(ops)) as pool:
            wins = [x for x in pool.map(perform, ops) if x]
        self.assertEqual(len(wins), 1)
        return wins[0]

    def test_concurrent_create_claim_and_answer(self):
        self.admins("42,43,44,45")
        rev = self.call(71, "mine", self.handle)["revision"]
        create = (71, "new", self.handle, rev+".one")
        opened = self.race(create, create)
        self.assertEqual(opened["notify"], [43, 45])
        ticket = opened["id"]
        a, b = [self.call(uid, "read", ticket)["revision"] for uid in (43, 45)]
        self.deny(43, "take", ticket, b)
        self.deny(43, "reply", ticket, a+".early")
        self.race((43, "take", ticket, a), (45, "take", ticket, b))
        winner, loser = (43,45) if self.call(43, "list", "0")["items"] else (45,43)
        self.deny(loser, "read", ticket)
        rev = self.call(winner, "read", ticket)["revision"]
        first = (winner, "reply", ticket, rev+".first")
        self.assertEqual(self.race(first, (winner, "reply", ticket, rev+".other"))["notify"], [71])
        self.deny(*first)
        with self.assertRaises(PermissionError):
            self.edit(winner, "reply", ticket, "fresh button, same turn")
        self.assertEqual(len(self.call(71, "view", ticket)["messages"]), 2)
        self.edit(71, "post", ticket, "follow up")
        self.deny(*first)
        rev = self.call(winner, "read", ticket)["revision"]
        self.race((winner, "reply", ticket, rev+".third"), (winner, "owner", ticket, rev))
        self.deny(winner, "reply", ticket, rev+".replay")
        self.edit(71, "end", ticket)
        self.deny(*create)
        self.assertNotEqual(self.new()["id"], ticket)

    def test_no_regular_admin_and_no_self_review(self):
        self.admins("42,44")
        new = self.new()
        self.assertEqual(new["notify"], [42, 44])
        self.edit(71, "end", new["id"])
        self.admins("42")
        self.assertEqual(self.new()["notify"], [42])
        self.admins("42,43,44")
        handle = self.portal.bind(self.portal.b, 43)
        own = self.new(43, handle)
        self.assertEqual(own["notify"], [42, 44])
        self.deny(43, "read", own["id"])
        self.assertEqual(self.call(43, "list", "0")["items"], [])
        self.assertEqual(self.call(43, "view", own["id"])["state"], "waiting")
        self.edit(42, "take", own["id"])
        self.assertEqual(self.edit(42, "reply", own["id"], "hello")["notify"], [43])
        self.portal.act("unlink", self.portal.b)
        self.admins("42")
        only = self.portal.bind(self.portal.b, 42, issuer=42)
        self.assertFalse(self.call(42, "mine", only)["available"])
        with self.assertRaises(PermissionError):
            self.new(42, only)
        self.admins("42,43,44")
        ticket = self.new(42, only)["id"]
        self.edit(43, "take", ticket)
        self.assertEqual(self.call(43, "read", ticket)["transfers"], ["super"])
        self.edit(43, "super", ticket)
        self.edit(44, "take", ticket)
        self.assertEqual(self.call(44, "read", ticket)["transfers"], [])
        self.deny(42, "read", ticket)
        self.assertEqual(self.edit(44, "reply", ticket, "answer")["notify"], [42])

    def test_disabled_foreign_bot_revoked_and_relinked(self):
        ticket = self.new()["id"]
        self.edit(43, "take", ticket)
        rev = self.call(43, "read", ticket)["revision"]
        with self.assertRaises(PermissionError):
            fixture.dispatch(self.root, 43, "tg-help-read", [fixture.BOT+1, ticket, ""])
        self.portal.act("unlink", self.portal.a)
        other = self.portal.bind(self.portal.a, 81)
        self.deny(43, "reply", ticket, rev+".late")
        for uid in (71,81):
            self.deny(uid, "view", ticket)
        self.assertEqual(self.call(81, "mine", other)["items"], [])
        self.assertEqual(self.call(43, "list", "0")["items"], [])
        with closing(sqlite3.connect(self.portal.db)) as db:
            self.assertEqual(list(db.execute("SELECT body FROM support_messages")), [])
        ticket = self.new(81, other)["id"]
        draft = self.call(43, "read", ticket)["revision"]
        self.portal.toggle("disable")
        self.deny(81, "mine", other)
        self.deny(43, "read", ticket)
        self.portal.toggle()
        self.deny(43, "take", ticket, draft)
        self.assertEqual(self.call(81, "view", ticket)["state"], "waiting")
        self.assertEqual(self.call(81, "mine", other)["items"][0]["id"], ticket)
        groups = hub.load(self.portal.path)
        groups[self.portal.a].pop("telegram_anchor")
        hub.save(self.portal.path, groups)
        self.deny(81, "view", ticket)
        self.assertEqual(self.call(43, "list", "0")["items"], [])

    def test_demote_revoke_and_late_authorization(self):
        ticket = self.new()["id"]
        self.edit(43, "take", ticket)
        rev = self.call(43, "read", ticket)["revision"]
        self.admins("42,44")
        self.deny(43, "reply", ticket, rev+".revoked")
        self.deny(43, "read", ticket)
        self.edit(44, "take", ticket)
        self.admins("42,43,44")
        self.deny(43, "reply", ticket, rev+".readded")
        rev = self.call(44, "read", ticket)["revision"]
        worker.store.write_json(self.portal.env.parent/".bot-superadmins.json", dict(owner=42, ids=[]))
        self.deny(44, "reply", ticket, rev+".demoted")
        self.deny(44, "read", ticket)
        self.edit(42, "take", ticket)
        entry = self.call(42, "read", ticket)
        role = worker.roster(self.root)
        with patch.object(worker, "roster", side_effect=[role,dict(role, generation="changed")]):
            self.deny(42, "reply", ticket, entry["revision"]+".rollback")
        self.assertEqual(self.call(42, "read", ticket), entry)
        self.assertEqual(len(self.call(71, "view", ticket)["messages"]), 1)
        with closing(sqlite3.connect(self.root/"var/lib/az-hub-audit/actions.db")) as db:
            row = db.execute("SELECT status FROM actions WHERE action='help-reply' ORDER BY id DESC").fetchone()
            self.assertEqual(row, ("denied",))

    def test_inbox_pages_card_identity_and_retention(self):
        first = self.new()["id"]
        second = self.new(72, self.portal.bind(self.portal.b, 72))["id"]
        with patch.object(support, "PAGE", 1):
            page = self.call(43, "list", "0")
            self.assertTrue(page["more"])
            self.assertEqual(page["items"][0]["id"], first)
            self.assertEqual(self.call(43, "list", "1")["items"][0]["id"], second)
        self.edit(71, "end", first)
        with patch.object(support.time, "time", return_value=time.time()+91*86400):
            self.assertFalse(self.call(71, "mine", self.handle)["items"])
            self.deny(71, "view", first)
            self.assertEqual(self.call(43, "list", "0")["items"][0]["id"], second)
        groups = hub.load(self.portal.path)
        groups[self.portal.b]["client_id"] = str(uuid4())
        hub.save(self.portal.path, groups)
        self.deny(72, "view", second)
        self.deny(43, "read", second)
        self.assertEqual(self.call(43, "list", "0")["items"], [])

    def test_reconciliation_waits_only_before_read(self):
        ticket = self.new()["id"]
        with self.portal.path.with_suffix(".lock").open("a") as busy:
            fcntl.flock(busy, fcntl.LOCK_EX)
            with patch.object(support.time, "sleep", side_effect=lambda _: fcntl.flock(busy, fcntl.LOCK_UN)) as wait:
                preview = self.call(43, "read", ticket)
                wait.assert_called_once()
            fcntl.flock(busy, fcntl.LOCK_EX)
            with patch.object(support.time, "sleep", side_effect=AssertionError):
                with self.assertRaises(BlockingIOError):
                    self.call(43, "take", ticket, preview["revision"])
        self.assertEqual(self.call(43, "read", ticket), preview)

    def test_payload_and_limits(self):
        rev = self.call(71, "mine", self.handle)["revision"]
        for invalid in ("", " ", "test\n", "/start", "a\x00b", "a"*601, "🙂"*301, "\ud800"):
            self.deny(71, "new", self.handle, rev+"."+invalid)
        for args in (("x", self.handle), ("read", "../"), ("list", "0", "injected"),
                     ("new", self.handle, "1234.answer"), ("take", "a"*20, rev+".body")):
            self.deny(71, *args)
        for bad in ([True, self.handle, ""], [], [fixture.BOT, {}, ""], None):
            with self.assertRaises(PermissionError):
                fixture.dispatch(self.root, 71, "tg-help-mine", bad)
        with self.assertRaises(ValueError):
            fixture.dispatch(self.root, 71, "tg-help-mine", [fixture.BOT, self.handle, ""], token="unexpected")
        for _ in range(3):
            ticket = self.new(text="🙂"*300)["id"]
            self.assertFalse(self.call(71, "mine", self.handle)["revision"])
            self.edit(71, "end", ticket)
        self.assertTrue(self.call(71, "mine", self.handle)["limited"])
        with self.assertRaises(PermissionError):
            self.new()
        with patch.object(support, "PAGE", 1):
            self.assertTrue(self.call(71, "mine", self.handle)["more"])
            self.assertEqual(len(self.call(71, "mine", self.handle+".1")["items"]), 1)
        self.assertEqual(self.portal.db.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("🙂", json.dumps(self.call(71, "mine", self.handle), ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
