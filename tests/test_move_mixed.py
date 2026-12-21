"""Exercise the paired controller against two complete offline card stores."""
from contextlib import closing
from copy import deepcopy
import json
from pathlib import Path
import shutil
import sys
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "overlay/bin"), str(ROOT / "vless")]
import awg_stats as stats
import az_bot_clients as portal
import az_clients as hub
import az_move as agent
import az_move_native_traffic as history
import az_share as share
import manage
import move_protocol
import test_move_card as cards
import test_move_ovpn as ovpn
import test_move_wg as wg


def database(root):
    return stats.db(path=root / hub.STORE.parent / "stats.db")


def rebuild_feed(root):
    # The offline VLESS adapter publishes state only. Use the same feed builder
    # as a live deployment, with no network or Xray subprocess.
    path = root / agent.vless.STATE
    cfg = json.loads(path.read_bytes())
    raw = manage.build(cfg, [cfg["fake"]], None, verify=False)[manage.FEED]
    path.with_name("feed.json").write_bytes(raw)


class MixedCard(unittest.TestCase):
    def setUp(self):
        self.card, tunnels, cert = cards.CardMove(), wg.MoveWG(), ovpn.MoveOpenVPN()
        for fixture in (self.card, tunnels, cert):
            self.addCleanup(fixture.doCleanups)
            fixture.setUp()
        self.a, self.b = self.card.a, self.card.b
        self.call, self.key = self.card.call, self.card.key
        for root, side in ((self.a, "a"), (self.b, "b")):
            for fixture in (tunnels, cert):
                shutil.copytree(getattr(fixture, side), root, dirs_exist_ok=True)
            rebuild_feed(root)
            bot = portal.az_paths.data(root / portal.CODE) / "bot.env"
            ovpn.write(bot, "AWG_BOT_ADMINS=42,43\nAWG_BOT_TOKEN=123456:offline\n")
            with portal.database(root) as db:
                db.execute("INSERT INTO portal VALUES(123456,1,?)", ("a" * 32,))

        self.awg, self.cert = tunnels.ref, cert.ref
        groups = hub.load(self.a / hub.STORE)
        group = groups[self.key]
        self.vless = group["refs"][0]
        group["refs"].extend([*tunnels.msg, cert.ref])
        group.update(speed=dict(down=20, up=7), device_limit=2, telegram_anchor="1" * 20,
                     wg_delivery={self.awg: dict(conf=True, apps=["awg"])})
        group["budget"]["throttle"] = 2
        inventory = hub.inspect(self.a, with_peer_keys=True)
        self.assertFalse(inventory["issues"])
        self.assertEqual(len(group["refs"]), 8)
        self.event = dict(dev="antizapret-udp", common_name="alice", tls_serial_hex_0=cert.rows[0]["serial"],
                          trusted_ip="192.0.2.4", trusted_port=1234, time_unix=int(time.time()) - 90,
                          time_duration=60, bytes_received=4, bytes_sent=20)
        self.owners = {"alice": (self.cert, True, self.event["tls_serial_hex_0"])}
        with closing(database(self.a)) as db, db:
            for n, peer in enumerate(tunnels.msg.values(), 1):
                db.execute("INSERT INTO totals(pubkey,rx_life,tx_life,last_rx,last_tx) VALUES(?,?,?,?,?)",
                           (peer["public"], n, 10, n, 10))
                db.execute("INSERT INTO daily VALUES(?,?,?,?)", (peer["public"], "2026-01-02", n, 10))
            self.assertEqual(stats.apply_ovpn_final(db, self.event, self.owners), 24)
            agent.az_quota.add_offsets(db, [(self.awg, 5)])
        agent.az_quota.account(self.a, groups, inventory)
        self.assertEqual(group["budget"]["used"], 1215)

        # Only VLESS and AWG 3.1 in the AntiZapret mode were shared. Neither
        # the other six profiles nor VPN mode may leak into the subscription.
        card = hub.cards(inventory, groups)[self.key]
        pages = share.settings(self.a)[2]
        choices = share.choices(self.a, card, pages, inventory["issues"])
        items = [item for item in choices.values()
                 if item["ref"] in (self.vless, self.awg) and item["mode"] == "az"]
        self.assertCountEqual([item["fmt"] for item in items], ["vless", "awg"])
        self.file = "b" * 64
        next(i for i in items if i["fmt"] == "awg").update(file=self.file, awg_apps="awg")
        self.page = "e" * 64
        group["share"] = dict(items=items, token=self.page, standalone=False)
        hub.save(self.a / hub.STORE, groups)
        with portal.database(self.a) as db:
            db.execute("INSERT INTO bindings VALUES(123456,?,71,?,?,?)",
                       (self.key, group["telegram_anchor"], portal.page_id(self.a, group), "2" * 24))
            db.execute("INSERT INTO hwid_grants VALUES(?,?)", (group["telegram_anchor"], self.card.client))
        self.incy = json.loads(share.resolve(self.a, self.page)[1])["incy"]
        self.profiles = self.subscription(self.a, 1215)
        self.conf = share.resolve(self.a, self.file)
        self.assertTrue(self.conf)
        self.card.original = agent.capture(self.a, self.card.client)
        self.assertEqual(self.card.original["telegram"]["binding"]["uid"], 71)
        self.assertEqual(self.card.original["native"]["wg"], tunnels.msg)
        self.assertEqual(self.card.original["native"]["ovpn"], cert.payload)

    def subscription(self, root, used):
        kind, data = share.resolve(root, self.incy)
        self.assertEqual(kind, "incy")
        value = json.loads(data)
        self.assertEqual(value["usage"], dict(limit=1000000, up=0, down=used))
        self.assertEqual(value["scope"], "az")
        self.assertGreaterEqual(len(value["profiles"]), 2)
        self.assertEqual(value["profiles"][-1]["type"], "amneziawg")
        self.assertEqual(len(value["profiles"][-1]["servers"]), 1)
        return value["profiles"]

    def only(self, active, empty):
        for root in (active, empty):
            rebuild_feed(root)
        self.card.only(active, empty)
        original = self.card.original
        self.assertTrue(history.absent(empty, original["native"]["traffic"]))
        self.assertFalse(agent.telegram.export(empty, self.key, original["group"]))
        self.assertFalse({r["ref"] for r in hub.inspect(empty)["records"]}.intersection(original["group"]["refs"]))
        for token in (self.file, self.page, self.incy):
            self.assertIsNone(share.resolve(empty, token))
        self.assertEqual(share.resolve(active, self.file), self.conf)
        self.assertEqual(json.loads(share.resolve(active, self.page)[1])["incy"], self.incy)
        self.assertEqual(self.subscription(active, original["group"]["budget"]["used"]), self.profiles)
        self.assertFalse(agent.az_quota.account(active, hub.load(active / hub.STORE), hub.inspect(active)))

    def test_reserve_only_the_named_certificate_on_a_blank_target(self):
        source = lambda op, **args: agent.request(self.a, op, **args)
        destination = lambda op, **args: agent.request(self.b, op, **args)
        paths = [self.b / agent.ovpn.SERVER / folder / "alice" for folder in agent.ovpn.CCDS]
        for path in paths:
            path.unlink()
        with self.assertRaises(ValueError):
            self.call()
        for _ in range(2):
            result = move_protocol.reserve_openvpn(source, destination, self.card.client)
            self.assertEqual(result["openvpn"], 1)
            self.assertNotIn("alice", json.dumps(result))
        self.assertTrue(all(b"disable" in path.read_bytes() for path in paths))
        self.assertFalse(agent.journal_path(self.a).exists())
        self.assertEqual(self.call()["wg_awg"], 5)
        self.only(self.a, self.b)

    def test_retire_confirmation_if_traffic_changes_after_prepare(self):
        tx = self.call()["confirm"]
        with self.assertRaises(ConnectionError):
            self.call(tx, crash="prepare")
        with closing(database(self.a)) as db, db:
            self.assertEqual(stats.apply_ovpn_final(db, dict(self.event, bytes_sent=50), self.owners), 30)
        with self.assertRaises(agent.Conflict):
            self.call(tx)
        self.assertEqual(agent.journal(self.a)["phase"], "cancelled")
        self.assertNotIn("message", agent.journal(self.a))
        self.card.original = agent.capture(self.a, self.card.client)
        self.only(self.a, self.b)
        new = self.call()
        self.assertEqual(new["used"], 1245)
        self.assertNotEqual(tx, new["confirm"])
        self.call(new["confirm"])
        self.only(self.b, self.a)

    def test_download_cannot_alias_another_page_or_subscription(self):
        for token in (self.file, self.incy):
            with self.subTest(token=token):
                group = {"share": {"token": token, "items": []}}
                self.assertFalse(agent.page_tokens(self.card.original["group"]).isdisjoint(
                    agent.page_tokens(group)))

    def test_existing_vless_cannot_shadow_incoming_download_or_incy(self):
        tx = self.call()["confirm"]
        path = self.b / agent.vless.STATE
        cfg = json.loads(path.read_bytes())
        saved = deepcopy(cfg)
        for token in (self.file, self.incy):
            with self.subTest(token=token):
                cfg["users"]["keeper"]["legacy_links"] = {"app-happ-az": token}
                path.write_bytes(manage.encode(cfg))
                rebuild_feed(self.b)
                feed = json.loads(path.with_name("feed.json").read_bytes())
                self.assertEqual(feed["groups"]["/" + token]["client"], "keeper")
                with self.assertRaisesRegex(ValueError, "ссылок страницы и VLESS"):
                    self.call(tx)
                self.assertFalse(agent.journal_path(self.a).exists())
        path.write_bytes(manage.encode(saved))
        rebuild_feed(self.b)
        self.assertEqual(self.call()["confirm"], tx)
        self.only(self.a, self.b)

    def test_incoming_vless_cannot_shadow_resident_shared_page(self):
        feed = json.loads((self.a / agent.vless.STATE).with_name("feed.json").read_bytes())
        path = next(url for url, row in feed["groups"].items() if row.get("client") == "card")
        groups = hub.load(self.b / hub.STORE)
        inv = hub.inspect(self.b)
        card = hub.cards(inv, groups)[self.card.other]
        choices = share.choices(self.b, card, share.settings(self.b)[2], inv["issues"])
        item = next(i for i in choices.values() if i["fmt"] == "vless" and i["mode"] == "az")
        grant = groups[self.card.other]["share"] = dict(token=path[1:], items=[item], standalone=False)
        hub.save(self.b / hub.STORE, groups)
        previous = share.resolve(self.b, path[1:])
        self.assertEqual(json.loads(previous[1])["client"], "keeper")
        with self.assertRaisesRegex(ValueError, "ссылок страницы и VLESS"):
            self.call()
        self.assertFalse(agent.journal_path(self.a).exists())
        self.assertEqual(share.resolve(self.b, path[1:]), previous)
        # The same token on a standalone /connect route is a distinct URL.
        grant["standalone"] = True
        hub.save(self.b / hub.STORE, groups)
        self.assertEqual(self.call()["status"], "plan")

    def test_incy_only_grant_and_file_veto_survive_roundtrip(self):
        groups = hub.load(self.a / hub.STORE)
        group = groups[self.key]
        rule = dict(apps=[], conf=False, incy=True)
        group["wg_delivery"][self.awg] = rule
        hub.save(self.a / hub.STORE, groups)
        self.card.original = agent.capture(self.a, self.card.client)
        self.conf = None
        for reverse, active, empty in ((False, self.b, self.a), (True, self.a, self.b)):
            self.call(self.call(reverse=reverse)["confirm"], reverse=reverse)
            self.only(active, empty)
            self.assertEqual(hub.load(active / hub.STORE)[self.key]["wg_delivery"][self.awg], rule)

    def test_roundtrip_preserves_page_subscription_hwid_and_new_usage(self):
        plan = self.call()
        self.assertEqual((plan["profiles"], plan["devices"], plan["used"]), (8, 1, 1215))
        self.assertNotIn(self.incy, json.dumps(plan))
        self.call(plan["confirm"])
        self.only(self.b, self.a)
        with closing(database(self.b)) as db, db:
            self.assertEqual(stats.apply_ovpn_final(db, self.event, self.owners), 0)
            self.assertEqual(stats.apply_ovpn_final(db, dict(self.event, bytes_sent=50), self.owners), 30)
        groups = hub.load(self.b / hub.STORE)
        self.assertTrue(agent.az_quota.account(self.b, groups, hub.inspect(self.b)))
        self.assertEqual(groups[self.key]["budget"]["used"], 1245)
        hub.save(self.b / hub.STORE, groups)
        self.card.original = agent.capture(self.b, self.card.client)
        tx = self.call(reverse=True)["confirm"]
        self.call(tx, reverse=True)
        self.assertEqual(self.call(tx, reverse=True)["status"], "already-completed")
        self.only(self.a, self.b)

    def test_recover_sqlite_commit_on_both_sides_without_double_charging(self):
        tx = self.call()["confirm"]
        replace = history.replace
        for side, phase in ((self.a, "outgoing"), (self.b, "incoming")):
            def lost_ack(root, expected, desired, crash_at=side):
                replace(root, expected, desired)
                if root == crash_at:
                    raise ConnectionError
            with patch.object(history, "replace", lost_ack), self.assertRaises(ConnectionError):
                self.call(tx)
            self.assertEqual(agent.journal(side)["phase"], phase)
        self.call(tx)
        self.only(self.b, self.a)

    def test_expiry_after_lost_receive_ack_allows_only_receipt_cleanup(self):
        tx = self.call()["confirm"]
        with self.assertRaises(ConnectionError):
            self.call(tx, crash="receive")
        self.assertEqual(agent.journal(self.a)["phase"], "withdrawn")
        self.assertEqual(agent.journal(self.b)["phase"], "received")
        deadline = self.card.original["native"]["wg"][self.awg]["expires"]
        self.assertGreater(deadline, 0)
        with patch.object(agent.wg.time, "time", return_value=deadline + 1), \
                patch.object(agent, "receive", side_effect=AssertionError("repeated admission")), \
                patch.object(agent, "withdraw", side_effect=AssertionError("repeated removal")):
            receipt = agent.request(self.b, "status")
            for bad in (dict(receipt, phase="incoming"), dict(receipt, tx="0" * 64),
                        dict(receipt, server=receipt["route"]["source"]),
                        dict(receipt, route=dict(receipt["route"], client="other"))):
                with self.subTest(receipt=bad), self.assertRaises(agent.Conflict):
                    agent.request(self.a, "finish", tx=tx, message=bad)
            # A matching receipt still cannot finalize if a source deny disappeared.
            guard = self.a / agent.ovpn.SERVER / "ccd/alice"
            original = agent.ovpn._file(guard)
            guard.unlink()
            with self.assertRaises(ValueError):
                self.call(tx)
            self.assertIn("message", agent.journal(self.a))
            ovpn.write(guard, original[1], original[0])
            self.assertEqual(self.call(tx)["status"], "completed")
            self.assertEqual(self.call(tx)["status"], "already-completed")
        self.assertEqual(agent.journal(self.a)["phase"], "sent")
        self.only(self.b, self.a)

    def test_expiry_before_receive_cannot_be_confirmed(self):
        tx = self.call()["confirm"]
        with self.assertRaises(ConnectionError):
            self.call(tx, crash="withdraw")
        deadline = self.card.original["native"]["wg"][self.awg]["expires"]
        with patch.object(agent.wg.time, "time", return_value=deadline + 1), self.assertRaises(ValueError):
            self.call(tx)
        self.assertEqual(agent.journal(self.a)["phase"], "withdrawn")
        self.assertIn("message", agent.journal(self.a))
        self.assertEqual(agent.journal(self.b)["phase"], "ready")

    def test_reject_foreign_ref_name_and_pending_destination_usage_before_removal(self):
        for change in ("ref", "name"):
            data = deepcopy(self.card.original)
            rows = data["native"]["traffic"]
            if change == "ref":
                rows["d" * 64] = rows.pop(self.cert)
            else:
                ref = next(iter(data["native"]["wg"]))
                rows[ref]["name"] = "card-old"
            with self.subTest(change=change), self.assertRaises(ValueError):
                agent.validate_target(self.b, data, retry=False)
        tx = self.call()["confirm"]
        pk = self.card.original["native"]["wg"][self.awg]["public"]
        with closing(database(self.b)) as db, db:
            db.execute("INSERT INTO totals(pubkey,rx_life) VALUES(?,1)", (pk,))
        with self.assertRaises(ValueError):
            self.call(tx)
        self.assertFalse(agent.journal_path(self.a).exists())
        self.assertEqual(agent.capture(self.a, self.card.client), self.card.original)


if __name__ == "__main__":
    unittest.main()
