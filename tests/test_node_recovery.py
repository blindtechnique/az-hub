"""Disaster copies of an eight-profile mixed card. No network or provider activity."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import test_nodes as base
import az_move as agent
import az_nodes as nodes
import az_nodes_menu as menu
import az_nodes_monitor as monitor
import az_recovery as vault
import az_recovery_address as address
import az_recovery_control as control
import az_recovery_doctor as doctor
import az_recovery_network as network
import recovery_witness as witness


class Disaster(unittest.TestCase):
    def setUp(self):
        n = self.n = base.Nodes()
        self.addCleanup(n.doCleanups)
        n.setUp()
        n.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        n.setup_catalog()
        self.root, self.client = n.root, n.client
        monitor.prepare(n.root)
        monitor.prepare(n.b)
        nodes.write_private(n.root / nodes.ENABLED, dict(server=n.data["local"]))
        self.secret = n.root / "isolated"
        pub = witness.generate(self.secret)
        vault.setup(n.b, n.source, pub, "192.0.2.90")
        self.cfg = vault.trust(n.b)
        self.assertEqual(n.commit(n.ready(), "protect"), "protected")
        self.original = agent.capture(n.a, n.client)

    def proof(self):
        row = vault.load(self.n.b, self.cfg, self.client)
        req = vault.challenge(self.cfg, row)
        head = witness.check_head(req, self.n.a)
        doc = witness.sign(self.secret, req, head)
        nodes.write_private(vault.proof_path(self.n.b, self.client), doc)
        return doc

    def preview(self):
        return control.preview(self.root, self.n.data, self.n.scope, self.client)

    def commit(self, plan):
        return control.commit(self.root, self.n.data, self.n.scope, plan)

    def test_loss_mixed_grants_and_counters(self):
        n = self.n
        blob = vault.slot(n.b, n.client)
        self.assertEqual(blob.stat().st_mode & 0o777, 0o600)
        for token in (n.card.page, n.card.file, n.card.incy, n.key):
            self.assertNotIn(token.encode(), blob.read_bytes())
        self.proof()
        n.tree.pop(n.source)
        with patch.object(address, "verify") as verify:
            plan = self.preview()
            self.assertEqual(plan["used"], 1215)
            self.commit(plan)
            self.assertGreaterEqual(verify.call_count, 2)
            with self.assertRaises((ValueError, PermissionError)):
                self.commit(plan)
        self.assertEqual(agent.capture(n.b, n.client), self.original)
        base.example.mixed.rebuild_feed(n.b)
        self.assertEqual(n.card.subscription(n.b, 1215), n.card.profiles)
        self.assertEqual(agent.az_share.resolve(n.b, n.card.file), n.card.conf)
        self.assertFalse(agent.az_quota.account(n.b, agent.hub.load(n.b / agent.hub.STORE), agent.hub.inspect(n.b)))
        self.assertTrue(nodes.quarantined(n.root, n.source))
        self.assertTrue(nodes.quarantined(n.b, n.source))
        self.assertNotIn("payload", vault.load(n.b, self.cfg, n.client))
        self.assertEqual(agent.journal(n.b)["phase"], "received")

    def test_no_proof_wrong_key_expiry_and_network_partition(self):
        n = self.n
        n.interrupt = lambda server, op, after: (_ for _ in ()).throw(ConnectionError()) if server == n.source else None
        control.tick(self.root, threading.Event())
        self.assertTrue(control.jobs(self.root)[n.client]["failed"])
        with self.assertRaises(agent.Conflict):
            self.preview()
        proof = self.proof()
        path = vault.proof_path(n.b, n.client)
        nodes.write_private(path, dict(proof, signature="A" * 88))
        with self.assertRaises(agent.Conflict):
            self.preview()
        nodes.write_private(path, proof)
        with patch.object(time, "time", return_value=proof["body"]["issued"] + 900), self.assertRaises(agent.Conflict):
            self.preview()
        with patch.object(address, "verify", side_effect=ValueError), self.assertRaises(ValueError):
            self.preview()
        self.assertFalse(nodes.quarantined(n.root, n.source))
        n.card.only(n.a, n.b)

    def test_changes_invalidated_and_delete_irreversible(self):
        n = self.n
        proof = self.proof()
        before = vault.load(n.b, self.cfg, n.client)
        groups = agent.hub.load(n.a / agent.hub.STORE)
        agent.telegram.replace(n.a, n.key, groups[n.key], self.original["telegram"], {})
        groups[n.key].pop("share")
        agent.hub.save(n.a / agent.hub.STORE, groups)
        with self.assertRaises(agent.Conflict):
            witness.check_head(vault.challenge(self.cfg, before), n.a)
        control.refresh(n.root, n.client)
        fresh = vault.load(n.b, self.cfg, n.client)
        self.assertNotIn("share", fresh["payload"]["group"])
        self.assertNotEqual(before["generation"], fresh["generation"])
        with self.assertRaises(agent.Conflict):
            vault.fenced(n.b, self.cfg, fresh)
        data = deepcopy(proof)
        data["body"].update(vault.challenge(self.cfg, fresh), latest=fresh["revision"])
        nodes.write_private(vault.proof_path(n.b, n.client), data)
        with self.assertRaises(agent.Conflict):
            self.preview()
        del groups[n.key]
        agent.hub.save(n.a / agent.hub.STORE, groups)
        control.refresh(n.root, n.client)
        row = vault.load(n.b, self.cfg, n.client)
        self.assertEqual(row["phase"], "revoked")
        self.assertNotIn("payload", row)
        with self.assertRaises(agent.Conflict):
            self.preview()

    def test_tamper_stale_config_and_scope(self):
        n = self.n
        path = vault.slot(n.b, n.client)
        self.proof()
        with patch.object(address, "verify"):
            plan = self.preview()
            changed = deepcopy(n.data)
            changed["nodes"][n.dest]["primary"] = ""
            nodes.save(n.root, changed)
            with self.assertRaises(PermissionError):
                self.commit(plan)
        raw = path.read_bytes()
        path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        with self.assertRaises(agent.Conflict):
            vault.load(n.b, self.cfg, n.client)
        n.card.only(n.a, n.b)

    def test_terminal_usage_and_revocation_replace_older_copy(self):
        n = self.n
        value = vault.load(n.b, self.cfg, n.client)
        req = vault.challenge(self.cfg, value)
        # 513 bytes and a Telegram revocation after the latest periodic copy.
        with base.example.closing(base.example.mixed.database(n.a)) as db, db:
            pk = self.original["native"]["traffic"][n.card.awg]["public"]
            db.execute("UPDATE totals SET rx_life=rx_life+513 WHERE pubkey=?", (pk,))
        groups = agent.hub.load(n.a / agent.hub.STORE)
        agent.telegram.replace(n.a, n.key, groups[n.key], self.original["telegram"], {})
        # Simulate the last committed sample preceding the quota worker.
        self.assertEqual(groups[n.key]["budget"]["used"], 1215)
        final = witness.terminal(req, n.a)
        proof = witness.sign(self.secret, req, agent.digest(final), final=final)
        nodes.write_private(vault.proof_path(n.b, n.client), proof)
        with self.assertRaises(FileNotFoundError):
            self.preview()
        witness.pack(vault.folder(n.b), final)
        with patch.object(address, "verify"):
            plan = self.preview()
            self.assertTrue(plan["corrected"])
            self.assertFalse(plan["telegram"])
            self.assertEqual(plan["used"], 1215 + 513)
            self.commit(plan)
        self.assertEqual(agent.capture(n.b, n.client), final["payload"])
        self.assertFalse(agent.az_quota.account(n.b, agent.hub.load(n.b / agent.hub.STORE), agent.hub.inspect(n.b)))
        for path in vault.correction_paths(vault.folder(n.b), value["generation"]):
            self.assertFalse(path.exists())

    def test_expired_before_second_click_and_non_owner(self):
        n = self.n
        self.proof()
        guest = nodes.Scope(42, False, (n.source, n.dest), n.scope.epoch)
        with self.assertRaises(PermissionError):
            control.preview(n.root, n.data, guest, n.client)
        with patch.object(address, "verify"):
            plan = self.preview()
            with patch.object(agent.hub, "closed", return_value=True), self.assertRaises(agent.Conflict):
                self.commit(plan)
        n.card.only(n.a, n.b)

    def test_recover_confirm_once_after_socket_loss(self):
        n = self.n
        self.proof()
        received = agent.receive

        def lost(*args, **kwargs):
            received(*args, **kwargs)
            raise ConnectionError

        with patch.object(address, "verify"):
            plan = self.preview()
            with patch.object(agent, "receive", lost), self.assertRaises(ConnectionError):
                self.commit(plan)
            self.assertTrue(self.preview()["receipt"])
            with patch.object(agent, "receive", side_effect=AssertionError):
                self.commit(self.preview())
            self.assertEqual(agent.capture(n.b, n.client), self.original)

    def test_owner_panel_and_one_time_approval(self):
        n = self.n
        self.proof()
        with patch.object(address, "verify"):
            panel = menu.Panel(n.root, 0)
            p = panel.render()
            p = panel.render(base.button(p, "🟢 Reserve"))
            p = panel.render(base.button(p, "Аварийные копии"))
            p = panel.render(base.button(p, "Проверить восстановление"))
            self.assertNotIn(n.card.page, json.dumps(p))
            confirm = base.button(p, "Подтвердить восстановление")
            p = panel.render(confirm)
            self.assertIn("Восстановление завершено", p["lines"][0])
            self.assertNotIn(confirm, panel.buttons)

    def test_recover_lost_first_save_without_reusing_a_retired_copy(self):
        n = self.n
        generation = control.jobs(n.root)[self.client]["generation"]
        nodes.write_private(n.root / control.JOBS, {})
        self.assertEqual(n.commit(n.plan(), "protect"), "protected")
        previous = control.jobs(n.root)[self.client]["generation"]
        self.assertNotEqual(generation, previous)
        vault.retire(n.b, n.client, previous, deleted=True)
        nodes.write_private(n.root / control.JOBS, {})
        with self.assertRaises(ValueError):
            n.commit(n.plan(), "protect")
        self.assertEqual(vault.load(n.b, self.cfg, n.client)["phase"], "revoked")

    def test_only_confirmed_return_can_rotate_source(self):
        n = self.n
        original = vault.slot(n.b, self.client)
        destination = agent.az_identity.new_id()
        sent = dict(phase="sent", tx="1" * 64, route=dict(source=n.dest, destination=destination, client=n.client))
        with patch.object(agent, "journal", return_value=sent):
            with self.assertRaises(agent.Conflict):
                vault.replacement(n.b)
            nodes.quarantine(n.b, n.source)
            with self.assertRaises(agent.Conflict):
                vault.replacement(n.b)
            row = vault.load(n.b, self.cfg, n.client)
            row.pop("payload")
            row.update(phase="active")
            vault.seal(n.b, self.cfg, row)
            plan = vault.replacement(n.b)
            sent["tx"] = "2" * 64
            with self.assertRaises(agent.Conflict):
                vault.rearm(n.b, plan["confirm"])
            self.assertEqual(self.cfg, vault.trust(n.b))
            second = deepcopy(row)
            second["route"]["client"] = agent.az_identity.new_id()
            second["phase"] = "blocked"
            vault.seal(n.b, self.cfg, second)
            with self.assertRaises(agent.Conflict):
                vault.replacement(n.b)
            second["phase"] = "revoked"
            vault.seal(n.b, self.cfg, second)
            approval = vault.replacement(n.b)["confirm"]
            vault.rearm(n.b, approval)
            with self.assertRaises(agent.Conflict):
                vault.rearm(n.b, approval)
        self.assertTrue(original.exists())
        self.assertFalse(vault.slot(n.b, self.client).exists())
        self.assertFalse(vault.available(n.b, n.source))
        self.assertTrue(vault.available(n.b, destination))
        for field in ("encryption", "public", "ip"):
            self.assertEqual(vault.trust(n.b)[field], self.cfg[field])

    def test_doctor_is_passive_and_checks_freshness_and_assignment(self):
        n = self.n
        now = int(time.time())
        state = dict(checked=now, success=now, failures=0, pending=False)
        samples = {s: state.copy() for s in n.data["nodes"]}
        with patch.object(nodes, "endpoints", side_effect=AssertionError), patch.object(monitor, "last", return_value=samples):
            text = doctor.report(n.root)["text"]
            self.assertIn("свежих копий 1 из 1", text)
            for secret in [n.key, n.client, self.cfg["encryption"], n.source, n.dest, n.card.page]:
                self.assertNotIn(secret, text)
            samples[n.dest]["pending"] = True
            self.assertIn("незавершённый", doctor.report(n.root)["text"])
            samples[n.dest].update(pending=False, checked=now-360)
            self.assertIn("нет свежей", doctor.report(n.root)["text"])
            samples[n.dest] = state.copy()
            row = control.jobs(n.root)[self.client]
            row["failed"] = True
            nodes.write_private(n.root / control.JOBS, {self.client: row})
            self.assertIn("свежих копий 0 из 1", doctor.report(n.root)["text"])
            nodes.quarantine(n.root, n.source)
            self.assertIn("изолирован", doctor.report(n.root)["text"])
        with tempfile.TemporaryDirectory() as bare:
            self.assertIn("не настроен", doctor.report(Path(bare))["text"])
            self.assertFalse(list(Path(bare).iterdir()))

    def test_local_doctor_rejects_missing_or_readable_by_others(self):
        n = self.n
        now = int(time.time())
        data = deepcopy(n.data)
        data["local"] = n.dest
        samples = {s: dict(checked=now, success=now, failures=0, pending=False) for s in data["nodes"]}
        def result():
            return doctor.group(n.b, data, n.dest, list(control.jobs(n.root).values()), samples, self.cfg, now)[1]
        self.assertTrue(result())
        path = vault.slot(n.b,n.client)
        path.chmod(0o644)
        self.assertFalse(result())
        path.unlink()
        self.assertFalse(result())
        self.assertFalse(path.exists())

    def test_address_preflight_refuses_mixed_answers(self):
        split = dict(vpn=["a.test", "192.0.2.90"], https=["b.test:443"])
        mapping = "a.test=192.0.2.90, b.test=192.0.2.91,192.0.2.90=192.0.2.90"
        self.assertEqual(address.targets(split, mapping)["b.test"], "192.0.2.91")
        with self.assertRaises(agent.Conflict):
            address.targets(split, "192.0.2.91")
        with self.assertRaises(agent.Conflict):
            address.targets(split, "a.test=192.0.2.90")
        origins = dict(vpn=["a.test"], https=[])
        local = b'[{"addr_info":[{"local":"192.0.2.90"}]}]'
        with patch.object(address.subprocess, "check_output",
                          side_effect=[local, "192.0.2.90 STREAM\n192.0.2.91 STREAM\n"]):
            with self.assertRaises(agent.Conflict):
                address.verify(origins, "192.0.2.90")
        with patch.object(address.subprocess, "check_output", return_value=b"[]"):
            with self.assertRaises(agent.Conflict):
                address.verify(origins, "192.0.2.90")


class Continuity(unittest.TestCase):
    def test_cache_scoped_to_peer_and_absolute_deadlines(self):
        def item(*values, seconds=17):
            return dict(elem=dict(val=dict(concat=values), expires=seconds))
        peer = "10.29.10.2"
        used = [item(peer, "10.30.0.5", "93.184.216.34"),
                item("10.29.10.3", "10.30.0.2", "93.184.216.34"),
                item(peer, "10.30.0.7", "127.0.0.1"),
                item(peer, "10.30.0.8", "192.168.3.2"),
                item(peer, "10.30.0.9", "8.8.8.8", seconds=0),
                item(peer, "10.30.0.6", "93.184.216.35")]
        cached = [[item(peer, "10.30.0.3", seconds=5), "93.184.216.36"],
                  [item(peer, "10.30.0.6"), "93.184.216.34"]]
        with patch.object(network, "elements", side_effect=[used, cached]):
            rows = network.observed({peer: "ref"}, 1000)
        self.assertEqual(rows, [["ref", "10.30.0.5", "93.184.216.34", 1017],
                                ["ref", "10.30.0.3", "93.184.216.36", 1005]])
        cfg = network.config("antizapret-awg3", 42131, "192.0.2.90")
        payload = dict(native=dict(wg=dict(ref=dict(source="awg3/antizapret", iface=cfg["iface"], ip=peer+"/32"))),
                       route_cache=dict(config=network.tag(cfg), rows=rows))
        with patch.object(network, "local", return_value=cfg), patch.object(network, "ensure"), patch.object(time, "time", return_value=1006):
            self.assertEqual(network.checked(agent.LIVE, payload), {(peer, "10.30.0.5"): ("93.184.216.34", 1017)})
            for forged in (["foreign","10.30.0.5","8.8.8.8",1100], ["ref","10.30.0.1","127.0.0.1",1100],
                           ["ref","10.30.0.1","8.8.8.8",2000], ["ref","1.1.1.1","8.8.8.8",1100]):
                payload["route_cache"]["rows"]=[forged]
                with self.assertRaises(agent.Conflict):
                    network.checked(agent.LIVE, payload)

    def test_foreign_table_and_malformed_listener_never_overwritten(self):
        cfg = network.config("antizapret-awg3",42131,"192.0.2.90")
        with self.assertRaises(agent.Conflict):
            network.config('antizapret-awg3";',42131,"192.0.2.90")
        with patch.object(network,"listeners",return_value={cfg["iface"]:42131}), patch.object(
                network,"nft",side_effect=[[{"table":dict(family="ip",name="azhub_recovery")}],[]]) as run:
            with self.assertRaises(agent.Conflict):
                network.ensure(cfg,apply=True)
            self.assertEqual(run.call_count,2)
            self.assertTrue(all(not call.kwargs for call in run.call_args_list))


if __name__ == "__main__":
    unittest.main()
