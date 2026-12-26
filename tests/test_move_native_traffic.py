"""Native half of a mixed-card move, using the real poller and quota engine."""
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import awg_stats as stats
import az_clients as hub
import az_move_native_traffic as move
import az_quota as quota


def path(root):
    return root / hub.STORE.parent / "stats.db"


def dump(key, rx, tx):
    return f"interface\n{key}\t(none)\t192.0.2.7:1234\t10.0.0.2/32\t50\t{rx}\t{tx}\t0\n"


class NativeHistory(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.a, self.b = (Path(tmp.name) / n for n in ("A", "B"))
        for root in (self.a, self.b):
            stats.init_db(path=path(root))
            for filename, text in {
                "wireguard/antizapret.conf": "# Client = user\n[Peer]\nPublicKey = wg-key\n",
                "amnezia/amneziawg/az-awg31.conf": "[Peer]\n# device\nPublicKey = awg-key\n",
                "openvpn/easyrsa3/pki/index.txt": "V\t301231235959Z\t\tAB\tunknown\t/CN=user\n",
                "openvpn/easyrsa3/pki/ca.crt": "issuer\n",
            }.items():
                file = root / "etc" / filename
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(text)
        self.inventory = hub.inspect(self.a, with_peer_keys=True)
        self.rows = self.inventory["records"]
        self.refs = {r["source"]: r["ref"] for r in self.rows}
        self.wg, self.ovpn = self.refs["wg/antizapret"], self.refs["openvpn"]
        self.owners = {"user": (self.ovpn, True, "AB"), "neighbor": ("f" * 64, True, "CD")}
        self.event = dict(dev="antizapret-udp", common_name="user", tls_serial_hex_0="AB",
                          trusted_ip="192.0.2.5", trusted_port=1234, time_unix=int(time.time()) - 90,
                          time_duration=60, bytes_received=130, bytes_sent=70)
        self.budget = dict(limit=1000000, used=0, marks={}, vless={})
        self.groups = dict(card=dict(refs=list(self.refs.values()), budget=self.budget))
        self.poll(self.a, 100, 20, 40, 17)
        with closing(stats.db(path=path(self.a))) as db, db:
            quota.add_offsets(db, [(self.wg, 10), ("f" * 64, 2)])
            self.assertEqual(stats.apply_ovpn_final(db, self.event, self.owners), 200)
            neighbor = dict(self.event, common_name="neighbor", tls_serial_hex_0="CD")
            self.assertEqual(stats.apply_ovpn_final(db, neighbor, self.owners), 200)
        self.payload = json.loads(json.dumps(move.export(self.a, self.rows)))

    def poll(self, root, up, down, aw_up, aw_down):
        interfaces = [("antizapret", "wg", "vanilla"), ("az-awg31", "awg", "awg31")]
        names = {"wg-key": ("user", "antizapret", "vanilla"), "awg-key": ("device", "az-awg31", "awg31")}
        dumps = {"antizapret": dump("wg-key", up, down), "az-awg31": dump("awg-key", aw_up, aw_down)}
        with patch.object(stats, "IFACES", interfaces), patch.object(stats, "load_names", return_value=names), \
                patch.object(stats, "parse_openvpn_status", return_value=[]), \
                patch.object(stats, "ovpn_owners", return_value=self.owners):
            stats.poll(dumps, fast=True, staging=path(root))

    def used(self, root, amount):
        quota.account(root, self.groups, self.inventory)
        self.assertEqual(self.budget["used"], amount)
        self.assertFalse(quota.account(root, self.groups, self.inventory))

    def transfer(self, src, dest):
        payload = move.export(src, self.rows)
        move.check(dest, payload)
        for _ in range(2):
            move.replace(src, payload, {})
            self.assertTrue(move.absent(src, payload))
            move.replace(dest, {}, payload)
            move.check(dest, payload, retry=True)
            self.assertEqual(move.export(dest, self.rows), payload)
        with self.assertRaises(ValueError):
            move.check(dest, payload)

    def test_roundtrip_rebases_wg_and_retains_openvpn_disconnect_watermarks(self):
        self.used(self.a, 387)
        self.assertNotIn("neighbor", json.dumps(self.payload))
        self.transfer(self.a, self.b)
        self.used(self.b, 387)
        with closing(stats.db(path=path(self.a))) as db:
            self.assertEqual(db.execute("SELECT pubkey FROM peers").fetchall(), [("ovpn:antizapret-udp:neighbor",)])
            self.assertEqual(db.execute("SELECT carry FROM quota_offsets").fetchall(), [(2,)])
            self.assertEqual(db.execute("SELECT count(*) FROM ovpn_sessions").fetchone(), (1,))
        with closing(stats.db(path=path(self.b))) as db, db:
            self.assertEqual(stats.apply_ovpn_final(db, self.event, self.owners), 0)
            self.assertEqual(stats.apply_ovpn_final(db, dict(self.event, bytes_sent=80), self.owners), 10)
        # One first sample is greater than the old cursor, the other smaller.
        self.poll(self.b, 150, 5, 50, 7)
        self.used(self.b, 609)
        self.transfer(self.b, self.a)
        self.used(self.a, 609)
        self.poll(self.a, 200, 21, 21, 2)
        with closing(stats.db(path=path(self.a))) as db, db:
            self.assertEqual(stats.apply_ovpn_final(db, self.event, self.owners), 0)
            self.assertEqual(db.execute("SELECT sum(rx+tx) FROM daily WHERE pubkey='wg-key'").fetchone(), (496,))
        self.used(self.a, 853)

    def test_restore_marker_wins_over_older_raw_session(self):
        token = stats.ovpn_cursor(self.ovpn, "ovpn:antizapret-udp:user", "192.0.2.5:1234",
                                  str(self.event["time_unix"]))
        with closing(stats.db(path=path(self.a))) as db, db:
            db.execute("INSERT INTO ovpn_sessions VALUES(?,?,?,?,?)", (token, 170, 90, "", int(time.time())))
            quota.add_offsets(db, [(self.ovpn, 60)])
        self.used(self.a, 447)
        self.transfer(self.a, self.b)
        with closing(stats.db(path=path(self.b))) as db, db:
            final = dict(self.event, bytes_received=171, bytes_sent=92)
            self.assertEqual(stats.apply_ovpn_final(db, final, self.owners), 3)
            self.assertEqual(stats.apply_ovpn_final(db, final, self.owners), 0)
        self.used(self.b, 450)

    def test_checkpoint_counts_only_pending_wg_bytes_once_and_refuses_live_openvpn(self):
        with patch.object(move, "LIVE", self.a), patch.object(stats, "parse_openvpn_status") as active, \
                patch.object(move.events, "pending") as pending, patch.object(stats, "dump_iface") as reading:
            active.return_value = [{"cn": "user"}]
            with self.assertRaises(ValueError):
                move.checkpoint(self.a, self.rows)
            active.return_value = [{"cn": "neighbor"}]
            pending.return_value = [(None, self.event)]
            with self.assertRaises(ValueError):
                move.checkpoint(self.a, self.rows)
            pending.return_value = []
            reading.side_effect = lambda iface, _: (dump("wg-key", 130, 25) if iface == "antizapret"
                                                   else dump("awg-key", 2, 4))
            move.checkpoint(self.a, self.rows)
            payload = move.export(self.a, self.rows)
            move.checkpoint(self.a, self.rows)
            self.assertEqual(payload, move.export(self.a, self.rows))
            self.used(self.a, 428)
            with self.assertRaises(ValueError):
                move.replace(self.a, self.payload, {})
            self.assertEqual(payload, move.export(self.a, self.rows))

    def test_foreign_history_and_cursor_cannot_be_overwritten(self):
        forged = deepcopy(self.payload)
        forged[self.ovpn]["sessions"][0][0] = json.dumps(["ovpn:antizapret-udp:neighbor", "1.1.1.1:42", "1"])
        with self.assertRaises(ValueError):
            move.replace(self.b, {}, forged)
        self.assertTrue(move.absent(self.b, self.payload))
        with closing(stats.db(path=path(self.b))) as db, db:
            db.execute("INSERT INTO ovpn_owner VALUES(?,?)", ("ovpn:antizapret-udp:user", "b" * 64))
        for retry in (True, False):
            with self.assertRaises(ValueError):
                move.check(self.b, self.payload, retry=retry)
        with self.assertRaises(ValueError):
            move.replace(self.b, {}, self.payload)
        self.assertEqual(move.export(self.a, self.rows), self.payload)


if __name__ == "__main__":
    unittest.main()
