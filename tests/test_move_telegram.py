"""Cross two isolated portal stores with one selected registry card."""
import base64
import copy
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_bot_clients as portal
import az_bot_requests
import az_bot_support
import az_clients as hub
import az_identity
import az_move_telegram as transfer
import test_client_portal as fixture


class TelegramMove(unittest.TestCase):
    def setUp(self):
        src = self.src = fixture.ClientPortal()
        dst = self.dst = fixture.ClientPortal()
        for case in (src, dst):
            self.addCleanup(case.doCleanups)
        lab, key, handle = src.file_fixture()
        self.key, self.handle, self.lab = key, handle, lab
        self.url = "https://example.org/az/" + lab.issue()
        src.act("allow", key)
        src.act("hwid-on", key)
        grant = src.tg(43, "grants", key)
        src.tg(43, "grant", key, grant["revision"] + ":" + next(iter(grant["options"])))
        self.fid, = src.tg(71, "files", handle)["files"]
        self.group = hub.load(src.root / hub.STORE)[key]
        self.client = self.group["client_id"]
        self.until = int(time.time()) + 3600
        with portal.database(src.root) as db:
            db.execute("INSERT INTO hwid_resets VALUES (?,?,?,1)", (self.client, self.until, az_identity.new_id()))

        dst.setUp()
        dst.toggle()
        self.other = dst.bind(dst.b, 72)
        dst.act("invite", dst.a)
        self.other_state = self.unrelated()
        # Prepare compatible profiles and the registry as the outer move does.
        for folder in ("root/antizapret/client", "etc/antizapret-vless"):
            shutil.copytree(src.root / folder, dst.root / folder)
        with (dst.root / lab.server.relative_to(src.root)).open("a") as out:
            out.write(lab.server.read_text())
        groups = hub.load(dst.path)
        groups[key] = self.group
        hub.save(dst.path, groups)
        self.payload = json.loads(json.dumps(self.current(src)))

    def current(self, case):
        return transfer.export(case.root, self.key, self.group)

    def unrelated(self):
        with portal.database(self.dst.root) as db:
            return [tuple(db.execute("SELECT * FROM bindings WHERE handle=?", (self.other,)).fetchone()),
                    tuple(db.execute("SELECT * FROM invites WHERE card=?", (self.dst.a,)).fetchone())]

    def test_only_elapsed_reset_may_disappear_during_recovery(self):
        expired = dict(self.payload, reset={})
        self.assertFalse(transfer.matches(expired, self.payload))
        with patch.object(transfer.time, "time", return_value=self.until + 1):
            transfer.replace(self.dst.root, self.key, self.group, {}, self.payload)
            self.assertEqual(self.current(self.dst), expired)
            self.assertTrue(transfer.matches(expired, self.payload))
            self.assertFalse(transfer.matches({}, self.payload))
            self.assertFalse(transfer.matches(dict(expired, binding=dict(expired["binding"], uid=99)), self.payload))

    def test_roundtrip_idempotent_and_preserves_live_grants(self):
        encoded = json.dumps(self.payload)
        for hidden in ("offline", self.url, self.other, self.lab.raw):
            self.assertNotIn(hidden, encoded)
        for a, b in ((self.src, self.dst), (self.dst, self.src)):
            transfer.verify(b.root, self.key, self.group, {}, self.payload)
            self.assertEqual(self.current(b), {})
            for _ in range(2):
                transfer.replace(a.root, self.key, self.group, self.payload, {})
                transfer.replace(b.root, self.key, self.group, {}, self.payload)
            self.assertEqual(self.current(a), {})
            self.assertEqual(self.current(b), self.payload)
            self.assertEqual(a.tg(71, "mine")["cards"], [])
            self.assertEqual(b.tg(71, "page", self.handle)["url"], self.url)
            data = b.tg(71, "file", self.handle, self.fid)
            self.assertEqual(base64.b64decode(data["content"]), self.lab.raw.encode())
            devices = b.tg(71, "devices", self.handle)
            self.assertTrue(devices["allowed"])
            self.assertEqual(devices["until"], self.until)
            with self.assertRaises(PermissionError):
                b.tg(72, "file", self.handle, self.fid)
            with self.assertRaises(PermissionError):
                a.tg(71, "page", self.handle)
            self.assertEqual(self.other_state, self.unrelated())

    def test_changed_bot_owner_or_portal_stops_before_writes(self):
        original = self.dst.env.read_text()
        for old, new in (("123456:", "654321:"), ("42,43", "43,42")):
            self.dst.env.write_text(original.replace(old, new))
            with self.assertRaises(ValueError):
                transfer.replace(self.dst.root, self.key, self.group, {}, self.payload)
            self.assertEqual(self.current(self.dst), {})
        self.dst.env.write_text(original)
        self.dst.toggle("disable")
        with self.assertRaises(ValueError):
            transfer.verify(self.dst.root, self.key, self.group, {}, self.payload)

    def test_follow_and_closed_grants_roundtrip_without_transplanting_permissions(self):
        self.src.act("follow", self.key)
        payload = self.current(self.src)
        self.assertFalse(payload["binding"]["files"])
        for change in (dict(uid=99), dict(files=[self.fid]), dict(page="follow:" + "a" * 64)):
            substituted = dict(payload, binding=dict(payload["binding"], **change))
            with self.assertRaises(ValueError):
                transfer.verify(self.dst.root, self.key, self.group, {}, substituted)
        transfer.replace(self.src.root, self.key, self.group, payload, {})
        transfer.replace(self.dst.root, self.key, self.group, {}, payload)
        card = self.dst.tg(71, "card", self.handle)
        self.assertTrue(card["downloads"])
        self.assertFalse(card["page"])  # Original URL was deliberately narrower than the card.
        self.assertTrue(self.dst.tg(71, "devices", self.handle)["allowed"])
        self.dst.act("unfollow", self.key)
        closed = self.current(self.dst)
        transfer.replace(self.dst.root, self.key, self.group, closed, {})
        transfer.replace(self.src.root, self.key, self.group, {}, closed)
        self.assertFalse(self.src.tg(71, "card", self.handle).get("downloads"))
        with self.assertRaises(PermissionError):
            self.src.tg(71, "files", self.handle)
        self.assertEqual(self.other_state, self.unrelated())

    def test_cannot_restore_revoked_permissions_or_overwrite_conflicting_card(self):
        self.src.act("deny", self.key)
        with self.assertRaises(ValueError):
            transfer.replace(self.src.root, self.key, self.group, self.payload, {})
        self.assertNotEqual(self.current(self.src), self.payload)
        for field in ("client_id", "telegram_anchor"):
            changed = dict(self.group, **{field: az_identity.new_id() if field == "client_id" else self.other})
            with self.assertRaises(ValueError):
                transfer.replace(self.dst.root, self.key, changed, {}, self.payload)
        self.dst.bind(self.key, 73)
        with self.assertRaises(ValueError):
            transfer.replace(self.dst.root, self.key, self.group, {}, self.payload)
        self.assertEqual(self.dst.tg(43, "status", self.key)["uid"], 73)
        self.assertEqual(self.other_state, self.unrelated())

    def test_page_scope_and_file_collision(self):
        changed = copy.deepcopy(self.group)
        changed["share"]["token"] = "0"*64
        with self.assertRaises(ValueError):
            transfer.verify(self.dst.root, self.key, changed, {}, self.payload)
        with portal.database(self.dst.root) as db:
            db.execute("INSERT INTO client_files VALUES (?,?)", (self.handle, "f"*20))
        with self.assertRaises(ValueError):
            transfer.replace(self.dst.root, self.key, self.group, {}, self.payload)

    def test_live_invite_hwid_plan_and_requests_block_move(self):
        self.dst.act("invite", self.key)
        with self.assertRaises(ValueError):
            transfer.verify(self.dst.root, self.key, self.group, {}, self.payload)
        with portal.database(self.src.root) as db:
            db.execute("INSERT INTO hwid_plans VALUES (?,?,?,?)", (self.handle, "a"*20, "d"*64, self.until))
        with self.assertRaises(ValueError):
            self.current(self.src)
        with portal.database(self.src.root) as db:
            db.execute("DELETE FROM hwid_plans WHERE handle=?", (self.handle,))
        for state in ("pending", "running", "review", "cancelled"):
            with az_bot_requests.queue(self.src.root) as queue:
                queue.execute("INSERT OR REPLACE INTO requests(id,card,handle,state) VALUES (?,?,?,?)",
                              ("a"*20, self.key, self.handle, state))
            if state == "cancelled":
                self.assertEqual(self.current(self.src), self.payload)
            else:
                with self.assertRaises(ValueError):
                    transfer.replace(self.src.root, self.key, self.group, self.payload, {})

    def test_open_conversation_stops_move_even_after_preview(self):
        # A question can arrive after export. Removing its binding would cascade
        # into support_messages while the portable grant still looks unchanged.
        with portal.database(self.src.root) as db:
            bot = self.payload["binding"]["bot"]
            now = int(time.time())
            az_bot_support.schema(db, bot, "epoch", now)
            db.execute("""INSERT INTO support_threads VALUES
                       (?, ?, 71, ?, ?, 'epoch', 'test', 'regular', NULL, 'waiting', ?, ?, 1)""",
                       ("a"*20, bot, self.handle, self.client, now, now))
            db.execute("INSERT INTO support_messages VALUES (?, 1, 0, 'test', ?)", ("a"*20, now))
        for state in ("waiting", "answered"):
            with self.subTest(state=state):
                with self.assertRaisesRegex(ValueError, "обращение"):
                    self.current(self.src)
                with self.assertRaisesRegex(ValueError, "обращение"):
                    transfer.replace(self.src.root, self.key, self.group, self.payload, {})
                with portal.database(self.src.root) as db:
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM support_messages").fetchone()[0], 1)
                    db.execute("UPDATE support_threads SET state=?",
                               ("answered" if state == "waiting" else "closed",))
        self.assertEqual(self.current(self.src), self.payload)
        transfer.replace(self.src.root, self.key, self.group, self.payload, {})
        self.assertEqual(self.current(self.src), {})

    def test_unlink_retains_only_remaining_cooldown(self):
        self.src.act("unlink", self.key)
        cooldown = self.current(self.src)
        self.assertTrue(cooldown["reset"])
        self.assertFalse(cooldown["binding"])
        transfer.replace(self.dst.root, self.key, self.group, {}, cooldown)
        self.assertEqual(self.current(self.dst), cooldown)
        self.assertEqual(self.dst.tg(71, "mine")["cards"], [])
        with patch.object(transfer.time, "time", return_value=self.until + 1):
            transfer.replace(self.dst.root, self.key, self.group, {}, cooldown)
            self.assertEqual(self.current(self.dst), {})

    def test_last_write_fails_rolls_back_all_grants(self):
        with portal.database(self.dst.root) as db:
            db.execute("""CREATE TRIGGER stop_move BEFORE INSERT ON hwid_resets
                          BEGIN SELECT RAISE(ABORT, 'fixture'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            transfer.replace(self.dst.root, self.key, self.group, {}, self.payload)
        self.assertEqual(self.current(self.dst), {})
        self.assertEqual(self.other_state, self.unrelated())


if __name__ == "__main__":
    unittest.main()
