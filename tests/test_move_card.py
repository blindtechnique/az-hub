"""Two local trees, real registries and SQLite, injected losses at RPC boundaries."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "overlay/bin")]
import awg_stats
import az_clients as hub
import az_move as agent
import az_mt_store as mt
from move_protocol import transfer
import test_move_vless as fixture


class CardMove(unittest.TestCase):
    def setUp(self):
        lab = fixture.MoveVless()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        self.a, self.b = lab.a, lab.b
        for root in (self.a, self.b):
            awg_stats.init_db(path=root / hub.STORE.parent / "stats.db")
            agent.az_identity.server_id(root)
        rows = {r["name"]: r for r in hub.inspect(self.a)["records"]}
        self.names = lab.names
        refs = [rows[n]["ref"] for n in self.names]
        self.key = refs[0][:20]
        self.other = rows["keeper"]["ref"][:20]
        for root in (self.a, self.b):
            hub.save(root / hub.STORE, {self.other: dict(refs=[rows["keeper"]["ref"]], description="keep", public=[])})
        group = agent.az_identity.issued(refs)
        self.client = group["client_id"]
        group.update(access=dict(until=2010000000, paused=False, disabled_modes=["vpn"]),
                     devices={"000000000001": dict(label="phone", refs=refs[1:])},
                     budget=dict(limit=1000000, used=0, marks={}, vless={}))
        groups = hub.load(self.a / hub.STORE)
        groups[self.key] = group
        self.keep = deepcopy(groups[self.other])
        awg_stats.ingest_vless(dict(invocation="a"*32,
            users={n: dict(identity=rows[n]["traffic_id"], active=True) for n in self.names},
            traffic={"card@az": dict(uplink=97, downlink=1024)}), staging=self.a / hub.STORE.parent / "stats.db")
        agent.az_quota.account(self.a, groups, hub.inspect(self.a))
        hub.save(self.a / hub.STORE, groups)
        self.original = agent.capture(self.a, self.client)
        self.assertEqual(self.original["group"]["budget"]["used"], 1121)

    def call(self, tx="", *, reverse=False, crash=""):
        def endpoint(root):
            def rpc(op, **opts):
                result = agent.request(root, op, **deepcopy(opts))
                if op == crash:
                    raise ConnectionError
                return result
            return rpc
        src, dst = (self.b, self.a) if reverse else (self.a, self.b)
        return transfer(endpoint(src), endpoint(dst), self.client, tx)

    def only(self, active, empty):
        self.assertEqual(agent.capture(active, self.client), self.original)
        self.assertFalse(agent.vless.export(empty, self.names))
        self.assertFalse(agent.traffic.export(empty, self.original["vless"]["users"]))
        self.assertNotIn(self.key, hub.load(empty / hub.STORE))
        for root in (self.a, self.b):
            self.assertEqual(hub.load(root / hub.STORE)[self.other], self.keep)
            if agent.journal_path(root).exists():
                self.assertNotIn("message", agent.journal(root))
                self.assertEqual(agent.journal_path(root).stat().st_mode & 0o777, 0o600)

    def test_roundtrip_preserves_individual_vless_permission(self):
        groups = hub.load(self.a / hub.STORE)
        group = groups[self.key]
        group["access"].pop("disabled_modes")
        group["connections"] = {"vless": {"vpn": False}}
        hub.save(self.a / hub.STORE, groups)
        self.original = agent.capture(self.a, self.client)
        self.assertEqual(self.original["group"]["connections"], group["connections"])
        self.call(self.call()["confirm"])
        self.only(self.b, self.a)
        self.call(self.call(reverse=True)["confirm"], reverse=True)
        self.only(self.a, self.b)

    def test_roundtrip_and_outdated_replay(self):
        preview = self.call()
        self.assertNotIn("users", json.dumps(preview))
        self.assertFalse(agent.journal_path(self.a).exists())
        self.only(self.a, self.b)
        tx = preview["confirm"]
        self.call(tx)
        self.only(self.b, self.a)
        self.assertEqual(self.call(tx)["status"], "already-completed")
        self.call(self.call(reverse=True)["confirm"], reverse=True)
        self.only(self.a, self.b)
        with self.assertRaises(ValueError):
            self.call(tx)
        self.only(self.a, self.b)

    def test_proxy_binding_is_local_to_each_node(self):
        def bind(root, client):
            path = root / mt.BINDINGS
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"alice": dict(client=client, identity="c"*64,
                                                      owned=False, id="a"*16)}))
            path.chmod(0o600)
        plan = self.call()
        for node in (self.a, self.b):
            bind(node, self.client)
            with self.assertRaisesRegex(agent.Conflict, "MTProxyL"):
                self.call(plan["confirm"])
            self.assertFalse(agent.journal_path(self.a).exists())
            bind(node, self.keep["client_id"])
            self.only(self.a, self.b)
        self.call(plan["confirm"])
        self.only(self.b, self.a)

    def test_move_waits_for_unfinished_proxy_change_on_either_node(self):
        plan = self.call()
        for node in (self.a, self.b):
            pending = node / mt.PENDING
            pending.parent.mkdir(parents=True, exist_ok=True)
            pending.write_bytes(b"partial")
            with self.assertRaisesRegex(agent.Conflict, "MTProxyL"):
                self.call(plan["confirm"])
            self.assertFalse(agent.journal_path(self.a).exists())
            self.assertEqual(pending.read_bytes(), b"partial")
            pending.unlink()
            self.only(self.a, self.b)

    def test_source_stage_disconnect(self):
        self.recover("prepare")

    def test_no_live_copy_after_withdrawal(self):
        self.recover("withdraw")

    def test_missing_ack_does_not_repeat_activation(self):
        self.recover("receive")

    def recover(self, crash):
        tx = self.call()["confirm"]
        with self.assertRaises(ConnectionError):
            self.call(tx, crash=crash)
        with self.assertRaises(ValueError):
            self.call("0"*64)
        self.assertEqual([bool(agent.vless.export(r, self.names)) for r in (self.a, self.b)],
                         [crash == "prepare", crash == "receive"])
        self.call(tx)
        self.only(self.b, self.a)

    def test_kill_between_history_and_profile(self):
        tx = self.call()["confirm"]
        real = agent.vless.replace
        def fail(root, names, expected, desired):
            if root == self.b:
                raise RuntimeError
            real(root, names, expected, desired)
        with patch.object(agent.vless, "replace", fail), self.assertRaises(RuntimeError):
            self.call(tx)
        self.assertEqual(agent.journal(self.b)["phase"], "incoming")
        self.call(tx)
        self.only(self.b, self.a)

    def test_reject_edited_plan_and_destination_conflict(self):
        tx = self.call()["confirm"]
        groups = hub.load(self.a / hub.STORE)
        groups[self.key]["access"]["paused"] = True
        hub.save(self.a / hub.STORE, groups)
        with self.assertRaises(ValueError):
            self.call(tx)
        groups[self.key]["access"]["paused"] = False
        hub.save(self.a / hub.STORE, groups)
        other = hub.load(self.b / hub.STORE)
        other[self.other]["client_id"] = self.client
        hub.save(self.b / hub.STORE, other)
        with self.assertRaises(ValueError):
            self.call()
        self.assertFalse(agent.journal_path(self.a).exists())
        self.assertFalse(hub.load(self.a / hub.STORE)[self.key]["access"]["paused"])

    def test_no_partial_card_or_wrong_target(self):
        groups = hub.load(self.a / hub.STORE)
        groups[self.key]["refs"].append("5" * 64)
        hub.save(self.a / hub.STORE, groups)
        with self.assertRaises(ValueError):
            self.call()
        self.assertFalse(agent.journal_path(self.a).exists())

    def test_destination_has_unrelated_cursor_before_withdrawal(self):
        plan = self.call()
        agent.traffic.rebase(self.b, {"card": {"az": "prior", "vpn": "account"}}, ("a"*32, {}))
        for tx in ("", plan["confirm"]):
            with self.assertRaisesRegex(ValueError, "Счётчик Xray"):
                self.call(tx)
        self.only(self.a, self.b)
        self.assertFalse(agent.journal_path(self.a).exists())

    def test_block_stale_projected_rights_before_withdrawal(self):
        groups = hub.load(self.a / hub.STORE)
        groups[self.key]["budget"]["limit"] = 1121
        hub.save(self.a / hub.STORE, groups)
        with self.assertRaisesRegex(agent.Conflict, "сверку прав"):
            self.call()
        self.assertFalse(agent.journal_path(self.a).exists())
        self.assertFalse(agent.vless.export(self.b, self.names))

    def test_same_server_id_fails_before_read(self):
        p = agent.az_identity.SERVER
        (self.b / p).write_bytes((self.a / p).read_bytes())
        with self.assertRaises(ValueError):
            self.call()
        self.only(self.a, self.b)


if __name__ == "__main__":
    unittest.main()
