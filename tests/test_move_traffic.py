"""VLESS history for one card on two local statistics databases."""
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import awg_stats as stats
import az_clients as hub
import az_move_traffic as move
import az_quota as quota


def path(root):
    return root / hub.STORE.parent / "stats.db"


class TransferHistory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.a, self.b = (Path(tmp.name) / n for n in ("A", "B"))
        self.users = {name: dict(az=name + "-key1", vpn=name + "-key2", expires=0)
                      for name in ("card", "device")}
        self.other = {"neighbor": dict(az="secret-key1", vpn="secret-key2", expires=0)}
        for root in (self.a, self.b):
            stats.init_db(path=path(root))
        state = self.a / "etc/antizapret-vless/state.json"
        state.parent.mkdir(parents=True)
        state.write_text(json.dumps(dict(users={**self.users, **self.other})))
        self.inventory = hub.inspect(self.a, with_peer_keys=True)
        rows = {r["name"]: r for r in self.inventory["records"]}
        self.identity = {k: row["traffic_id"] for k, row in rows.items()}
        self.ref = rows["card"]["ref"]
        refs = [rows[name]["ref"] for name in self.users]
        self.budget = dict(limit=1000000, used=0, marks={}, vless={})
        self.groups = dict(client=dict(refs=refs, budget=self.budget))
        self.raw = {"card@az": (100, 200), "card@vpn": (50, 5), "device@az": (6, 9)}
        self.poll(self.a, "a", self.raw)
        with closing(stats.db(path=path(self.a))) as db, db:
            db.execute("INSERT INTO vless_last VALUES(?,?,?,?)", (self.identity["card"], "1.1.1.1", 10, 11))
            db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)",
                       (self.identity["device"], "vpn", "2020-05-01", 2, 4, 1588377600))
            quota.add_offsets(db, [(self.ref, 14), (rows["neighbor"]["ref"], 12)])
        self.payload = json.loads(json.dumps(move.export(self.a, self.users)))

    def poll(self, root, generation, raw, present=True):
        names = list(self.other) + (list(self.users) if present else [])
        users = {name: dict(identity=self.identity[name], active=True) for name in names}
        traffic = {k: dict(uplink=up, downlink=down) for k, (up, down) in raw.items()}
        traffic["neighbor@az"] = dict(uplink=40, downlink=60)
        stats.ingest_vless(dict(invocation=generation * 32, users=users, traffic=traffic), staging=path(root))

    def rebase(self, root, generation, raw):
        counters = {f"user>>>{email}>>>traffic>>>{d}": n
                    for email, pair in raw.items() for d, n in zip(("uplink", "downlink"), pair)}
        move.rebase(root, self.users, (generation * 32, counters))

    def check_used(self, root, amount):
        quota.account(root, self.groups, self.inventory)
        self.assertEqual(self.budget["used"], amount)
        self.assertFalse(quota.account(root, self.groups, self.inventory))

    def test_return_preserves_days_offsets_and_local_counter_baselines(self):
        self.assertEqual(set(self.payload), {self.identity[n] for n in self.users})
        self.assertNotIn("key1", json.dumps(self.payload))
        self.check_used(self.a, 390)
        for _ in range(2):
            move.replace(self.a, self.users, self.payload, {})
            move.replace(self.b, self.users, {}, self.payload)
        self.assertEqual(move.export(self.b, self.users), self.payload)
        self.assertFalse(move.export(self.a, self.users))
        self.check_used(self.b, 390)
        # Delayed stats from an email no longer attached to the original host.
        self.poll(self.a, "a", {"card@az": (700, 800)}, present=False)
        self.assertFalse(move.export(self.a, self.users))
        self.rebase(self.b, "b", {})
        self.poll(self.b, "b", {"device@az": (12, 14)})
        self.check_used(self.b, 416)
        back = move.export(self.b, self.users)
        move.replace(self.b, self.users, back, {})
        move.replace(self.a, self.users, {}, back)
        returning = {**self.raw, "card@az": (700, 800)}
        self.rebase(self.a, "a", returning)
        for _ in range(2):
            self.poll(self.a, "a", returning)
            self.check_used(self.a, 416)
        self.poll(self.a, "a", {**returning, "card@vpn": (57, 8)})
        self.check_used(self.a, 426)
        self.poll(self.a, "c", {"card@az": (800, 900)})
        self.check_used(self.a, 2126)

    def test_reject_stale_snapshot_and_partial_overwrite(self):
        move.replace(self.b, self.users, {}, self.payload)
        self.poll(self.a, "a", {**self.raw, "device@az": (7, 9)})
        newer = move.export(self.a, self.users)
        with self.assertRaises(ValueError):
            move.replace(self.a, self.users, self.payload, {})
        with self.assertRaises(ValueError):
            move.replace(self.b, self.users, {}, newer)
        self.assertEqual(move.export(self.a, self.users), newer)
        self.assertEqual(move.export(self.b, self.users), self.payload)

    def test_scope_and_integrity_checked_before_writes(self):
        other = move.export(self.a, self.other)
        for invalid in [other, {self.identity["card"]: {"client": "card", "carry": -1}},
                        {self.identity["card"]: {"client": "neighbor"}},
                        {self.identity["card"]: {"client": "card", "daily": [["az", "2020-05-01", -1, 0, 0]]}}]:
            with self.assertRaises(ValueError):
                move.replace(self.a, self.users, self.payload, invalid)
        move.replace(self.a, self.users, self.payload, {})
        self.assertEqual(move.export(self.a, self.other), other)
        with closing(stats.db(path=path(self.a))) as db:
            self.assertEqual(db.execute("SELECT email FROM vless_cursor").fetchall(), [("neighbor@az",)])

    def test_archive_on_withdrawal_is_not_a_counter_change(self):
        self.poll(self.a, "a", self.raw, present=False)
        self.assertEqual(move.export(self.a, self.users), self.payload)
        move.replace(self.a, self.users, self.payload, {})
        self.assertEqual(move.export(self.a, self.users), {})

    def test_local_checkpoint_before_and_after_import(self):
        self.poll(self.b, "b", {})
        move.replace(self.b, self.users, {}, self.payload)
        self.rebase(self.b, "b", {})
        with patch.object(stats.time, "time", return_value=2000000000):
            self.poll(self.b, "b", {})
        move.replace(self.b, self.users, {}, self.payload)
        self.assertEqual(move.export(self.b, self.users), self.payload)
        with closing(stats.db(path=path(self.b))) as db:
            row = db.execute("SELECT active,seen FROM vless_clients WHERE name='card'").fetchone()
            self.assertEqual(row, (1, 2000000000))

    def test_write_failure_rolls_back_history_offsets_and_cursors(self):
        updated = deepcopy(self.payload)
        updated[self.identity["card"]]["carry"] += 1
        with patch.object(quota, "add_offsets", side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.OperationalError):
                move.replace(self.a, self.users, self.payload, updated)
        self.assertEqual(move.export(self.a, self.users), self.payload)

    def test_reused_name_never_overwrites_another_credential_pair(self):
        newer = dict(card={"az": "replaced", "vpn": "other"})
        self.assertEqual(move.export(self.a, newer), {})
        with self.assertRaises(ValueError):
            move.rebase(self.a, newer, ("a" * 32, {}))
        self.poll(self.a, "a", self.raw)
        self.check_used(self.a, 390)


if __name__ == "__main__":
    unittest.main()
