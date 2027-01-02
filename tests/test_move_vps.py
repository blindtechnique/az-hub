"""Exercise the installed workflow using two private trees. No network or SSH."""
from contextlib import closing, contextmanager
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import sys
import subprocess
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "overlay/bin"), str(ROOT / "bot")]
import test_move_mixed as mixed
import test_move_native_traffic as native
import az_move_session as session
import az_move_console as console
import az_move as agent
import az_move_protocol as protocol


class ReturnTests(unittest.TestCase):
    def setUp(self):
        fixture = mixed.MixedCard()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.data = fixture
        self.a, self.b = fixture.a, fixture.b
        self.key = fixture.key
        self.client = fixture.card.client
        self.tx = fixture.call()["confirm"]
        self.left = lambda op, **args: agent.request(self.a, op, **args)
        self.right = lambda op, **args: agent.request(self.b, op, **args)

    def back(self):
        return protocol.rollback(self.left, self.right, self.client, self.tx, lambda: None)

    def test_partial_source_and_lost_undo_reply(self):
        original = agent.native_traffic.replace
        def fail(root, old, new):
            original(root, old, new)
            if root == self.a and not new:
                raise ConnectionError
        with patch.object(agent.native_traffic, "replace", fail), self.assertRaises(ConnectionError):
            self.data.call(self.tx)
        self.assertEqual(agent.journal(self.a)["phase"], "outgoing")
        self.assertEqual(self.back()["status"], "rolled-back")
        self.data.only(self.a, self.b)
        with self.assertRaises(ValueError):
            self.data.call(self.tx)

    def test_partial_destination_reverts_only_after_fence(self):
        original = agent.vless.replace
        def fail(root, names, old, new):
            original(root, names, old, new)
            if root == self.b and new:
                raise ConnectionError
        with patch.object(agent.vless, "replace", fail), self.assertRaises(ConnectionError):
            self.data.call(self.tx)
        message = self.left("resume", tx=self.tx)
        with self.assertRaises(ValueError):
            self.left("restore", tx=self.tx, message=self.right("status"))
        def cut(op, **args):
            result = self.right(op, **args)
            if op == "abort":
                raise ConnectionError
            return result
        with self.assertRaises(ConnectionError):
            protocol.rollback(self.left, cut, self.client, self.tx, lambda: None)
        self.assertEqual(self.left("status")["phase"], "withdrawn")
        self.assertEqual(self.right("status")["phase"], "cancelled")
        with self.assertRaises(ValueError):
            self.right("receive", tx=self.tx, message=message)
        self.back()
        self.data.only(self.a, self.b)

    def test_after_admission_never_replay_old_copy(self):
        with self.assertRaises(ConnectionError):
            self.data.call(self.tx, crash="receive")
        self.assertEqual(protocol.pending(self.left, self.right, self.client)["status"], "finish")
        with self.assertRaises(ValueError):
            self.back()
        self.data.call(self.tx)
        self.data.only(self.b, self.a)

    def test_rollback_interrupted_after_partial_reactivation(self):
        with self.assertRaises(ConnectionError):
            self.data.call(self.tx, crash="withdraw")
        with patch.object(agent.vless, "replace", side_effect=ConnectionError), self.assertRaises(ConnectionError):
            self.back()
        self.assertEqual(self.left("status")["phase"], "restoring")
        with self.assertRaises(ValueError):
            self.data.call(self.tx)
        self.back()
        self.data.only(self.a, self.b)

    @contextmanager
    def paired(self, root, peer):
        with agent.locked(self.a), agent.locked(self.b):
            yield self.left, self.right

    def plan(self, key=None):
        return session.inspect_pair(self.left, self.right, key=self.key if key is None else key,
                                    client=self.client if key is None else "")

    def poll_awg(self, root, ts, extra=0):
        item = self.data.card.original["native"]["traffic"][self.data.awg]
        pk = item["public"]
        iface = "az-awg31"
        with closing(mixed.database(root)) as db:
            rx, tx = db.execute("SELECT last_rx,last_tx FROM totals WHERE pubkey=?", (pk,)).fetchone()
        stats = mixed.stats
        with (patch.object(stats, "IFACES", [(iface, "awg", "awg31")]),
              patch.object(stats, "time") as clock,
              patch.object(stats, "load_names", return_value={pk: (item["name"], iface, "awg31")}),
              patch.object(stats, "parse_openvpn_status", return_value=[]),
              patch.object(stats, "ovpn_owners", return_value=self.data.owners)):
            clock.time.return_value = ts
            stats.poll({iface: native.dump(pk, rx + extra, tx)}, fast=True, staging=native.path(root))

    def test_idle_samples_survive_owner_approval_and_return(self):
        self.poll_awg(self.a, 100)
        plan = self.plan()
        offer = console.Offer(self.a, None, plan, "move")
        req = dict(actor=42, key="pending", ticket="")
        preview = offer.request(self.a, json.dumps(req).encode())
        self.poll_awg(self.a, 110)
        self.assertEqual(self.plan(), plan)
        self.data.card.original = agent.capture(self.a, self.client)
        item = self.data.card.original["native"]["traffic"][self.data.awg]
        peer = item["peers"][item["public"]]
        self.assertEqual(peer["profile"][3:], [100, 110])
        self.assertEqual([row[0] for row in peer["samples"]], [100, 110])
        req.update(key=self.key, ticket=preview["ticket"])
        with patch.object(session, "pair", self.paired):
            self.assertEqual(offer.request(self.a, json.dumps(req).encode())["message"], session.OUTCOMES["completed"])
        self.data.only(self.b, self.a)
        self.assertNotEqual(self.left("status")["tx"], plan["confirm"])
        self.assertEqual(self.left("status")["tx"], self.right("status")["tx"])
        self.assertEqual(session.execute(self.left, self.right, plan, "move", lambda: None), "already-completed")
        reverse = self.plan("")
        self.poll_awg(self.b, 120)
        self.assertEqual(self.plan(""), reverse)
        self.data.card.original = agent.capture(self.b, self.client)
        self.assertEqual(session.execute(self.left, self.right, reverse, "back", lambda: None), "completed")
        self.data.only(self.a, self.b)

    def test_new_byte_rejects_plan_before_quota_update(self):
        self.poll_awg(self.a, 100)
        plan = self.plan()
        self.poll_awg(self.a, 110, extra=1)
        self.assertEqual(plan["used"], self.plan()["used"])
        with self.assertRaises(protocol.PlanChanged):
            session.execute(self.left, self.right, plan, "move", lambda: None)
        self.assertEqual([node("status")["phase"] for node in (self.left, self.right)], ["ready", "ready"])

    def test_new_usage_at_final_checkpoint_is_a_known_refusal(self):
        self.poll_awg(self.a, 100)
        plan = self.plan()
        with patch.object(agent.native_traffic, "checkpoint", side_effect=lambda root, rows: self.poll_awg(root, 110, 1)):
            with self.assertRaises(protocol.PlanChanged):
                session.execute(self.left, self.right, plan, "move", lambda: None)
        self.assertEqual(self.plan()["used"], plan["used"] + 1)
        self.assertEqual([node("status")["phase"] for node in (self.left, self.right)], ["ready", "ready"])

    def test_recovery_checks_even_idle_samples_in_frozen_snapshot(self):
        self.poll_awg(self.a, 100)
        plan = self.plan()
        self.poll_awg(self.a, 110)
        self.data.card.original = agent.capture(self.a, self.client)
        with self.assertRaises(ConnectionError):
            self.data.call(plan["confirm"], crash="withdraw")
        pending = self.plan("")
        message = self.left("resume", tx=pending["confirm"])
        self.assertEqual(protocol.digest(message), pending["confirm"])
        self.assertEqual(protocol.plan_digest(message), plan["confirm"])
        altered = deepcopy(message)
        item = altered["payload"]["native"]["traffic"][self.data.awg]
        peer = item["peers"][item["public"]]
        peer["samples"].pop()
        with self.assertRaises(agent.Conflict):
            self.right("receive", tx=pending["confirm"], message=altered)
        with self.assertRaises(ValueError):
            protocol.pending(self.left, self.right, self.client, approval="0" * 64)
        self.assertEqual(session.execute(self.left, self.right, pending, "undo", lambda: None), "rolled-back")
        self.data.only(self.a, self.b)

    def test_owner_offer_and_reverse_recount(self):
        plan = self.plan()
        self.assertIn("VLESS · 2", "\n".join(session.describe(plan)))
        self.assertFalse(agent.journal_path(self.a).exists())
        self.assertFalse(agent.journal_path(self.b).exists())
        self.assertEqual(console.owner(self.a)[0], 42)
        offer = console.Offer(self.a, None, plan, "move")
        req = dict(actor=42, key=self.key, ticket="")
        def ask(**updates):
            return offer.request(self.a, json.dumps(dict(req, **updates)).encode())
        for bad in (dict(actor=43), dict(key=self.data.card.other), dict(host="example.org"), dict(ticket="x")):
            with self.assertRaises(PermissionError):
                ask(**bad)
        expired = ask()
        shown = ask(key="pending")
        for value in (self.data.incy, self.data.file, self.data.page, self.tx, self.client, "offline"):
            self.assertNotIn(value, json.dumps(shown))
        with self.assertRaises(PermissionError):
            ask(ticket=expired["ticket"])
        with patch.object(session, "pair", self.paired):
            self.assertEqual(ask(ticket=shown["ticket"])["message"], session.OUTCOMES["completed"])
        with self.assertRaises(PermissionError):
            ask(ticket=shown["ticket"])
        self.data.only(self.b, self.a)
        stale = self.plan("")
        with closing(mixed.database(self.b)) as db, db:
            self.assertEqual(mixed.stats.apply_ovpn_final(db, self.data.event, self.data.owners), 0)
            self.assertEqual(mixed.stats.apply_ovpn_final(
                db, dict(self.data.event, bytes_sent=50), self.data.owners), 30)
        groups = agent.hub.load(self.b / agent.hub.STORE)
        self.assertTrue(agent.az_quota.account(self.b, groups, agent.hub.inspect(self.b)))
        agent.hub.save(self.b / agent.hub.STORE, groups)
        with self.assertRaises(ValueError):
            session.execute(self.left, self.right, stale, "back", lambda: None)
        self.data.card.original = agent.capture(self.b, self.client)
        plan = self.plan("")
        self.assertEqual((plan["status"], plan["used"]), ("back", 1245))
        with patch.object(session, "pair", self.paired):
            self.assertEqual(session.commit(self.a, None, plan, "back", lambda: None), "completed")
        self.data.only(self.a, self.b)

    def test_owner_rotation_and_deadline(self):
        plan = self.plan()
        req = json.dumps(dict(actor=42, key=self.key, ticket="")).encode()
        offer = console.Offer(self.a, None, plan, "move")
        offer.request(self.a, req)
        offer.deadline = 0
        with self.assertRaises(PermissionError):
            offer.request(self.a, req)
        offer = console.Offer(self.a, None, plan, "move")
        ticket = offer.request(self.a, req)["ticket"]
        env = mixed.portal.az_paths.data(self.a / mixed.portal.CODE) / "bot.env"
        env.write_text(env.read_text().replace("42,43", "43,42"))
        with self.assertRaises(PermissionError):
            offer.request(self.a, json.dumps(dict(actor=42, key=self.key, ticket=ticket)).encode())
        self.assertFalse(agent.journal_path(self.a).exists())

    def test_exact_refusal_triggers_compensation(self):
        self.poll_awg(self.a, 100)
        plan = self.plan()
        self.poll_awg(self.a, 110)
        self.data.card.original = agent.capture(self.a, self.client)
        original = agent.runtime
        def fail(root, p, *, receiving):
            if root == self.b and receiving:
                raise ValueError("private")
            original(root, p, receiving=receiving)
        with patch.object(agent, "runtime", fail), patch.object(session, "pair", self.paired):
            self.assertEqual(session.commit(self.a, None, plan, "move", lambda: None), "recovered")
        with session.az_audit.database(self.a) as db:
            self.assertEqual(tuple(db.execute("SELECT action,status FROM actions WHERE action='card-move'").fetchone()),
                             ("card-move", "error"))
        self.data.only(self.a, self.b)

    def test_unknown_receive_result_is_not_a_rollback(self):
        plan = self.plan()
        def lost(op, **opts):
            value = self.right(op, **opts)
            if op == "receive":
                raise session.pipe.Uncertain()
            return value
        with self.assertRaises(session.pipe.Uncertain):
            session.execute(self.left, lost, plan, "move", lambda: None)
        self.assertEqual(self.left("status")["phase"], "withdrawn")
        plan = self.plan("")
        self.assertEqual(session.actions(plan), ("finish",))
        self.assertEqual(session.execute(self.left, self.right, plan, "finish", lambda: None), "completed")
        self.data.only(self.b, self.a)

    def test_revoke_before_receive_and_resume_from_empty_list(self):
        def revoke():
            if self.left("status")["phase"] == "withdrawn":
                raise PermissionError
        with self.assertRaises(PermissionError):
            session.execute(self.left, self.right, self.plan(), "move", revoke)
        self.assertNotIn(self.key, agent.hub.load(self.b / agent.hub.STORE))
        self.assertNotIn(self.key, agent.hub.load(self.a / agent.hub.STORE))
        plan = self.plan("")
        self.assertEqual(session.actions(plan), ("resume", "undo"))
        with self.assertRaises(ValueError):
            self.plan(self.data.card.other)
        self.assertEqual(session.execute(self.left, self.right, plan, "undo", lambda: None), "rolled-back")
        self.data.only(self.a, self.b)

    def test_conflicting_rights_on_partial_destination_block_rollback(self):
        with patch.object(agent, "runtime", side_effect=[None, ConnectionError]), self.assertRaises(ConnectionError):
            self.data.call(self.tx)
        groups = agent.hub.load(self.b / agent.hub.STORE)
        groups[self.key]["access"]["paused"] = True
        agent.hub.save(self.b / agent.hub.STORE, groups)
        with self.assertRaises(ValueError):
            self.back()
        self.assertNotIn(self.key, agent.hub.load(self.a / agent.hub.STORE))
        self.assertEqual(agent.hub.load(self.b / agent.hub.STORE), groups)

    def test_reservation_is_separate_and_precedes_openvpn(self):
        paths = [self.b / agent.ovpn.SERVER / folder / "alice" for folder in agent.ovpn.CCDS]
        for path in paths:
            path.unlink()
        plan = self.plan()
        self.assertEqual(session.actions(plan), ("reserve",))
        self.assertFalse(any(path.exists() for path in paths))
        with self.assertRaises(PermissionError):
            session.execute(self.left, self.right, plan, "move", lambda: None)
        self.assertEqual(session.execute(self.left, self.right, plan, "reserve", lambda: None), "reserved")
        self.assertTrue(all(b"disable" in path.read_bytes() for path in paths))
        self.assertEqual(self.plan()["status"], "plan")
        self.data.only(self.a, self.b)

    def test_native_only_without_vless(self):
        groups = agent.hub.load(self.a / agent.hub.STORE)
        refs = list(self.data.card.original["native"]["traffic"])
        group = agent.az_identity.issued(refs)
        groups[self.key] = group
        agent.hub.save(self.a / agent.hub.STORE, groups)
        for root in (self.a, self.b):
            (root / agent.vless.STATE).unlink()
        self.client = group["client_id"]
        # The old test card owns a Telegram handle. No unrelated grant may follow.
        with mixed.portal.database(self.a) as db:
            db.execute("DELETE FROM bindings WHERE card=?", (self.key,))
        original = agent.capture(self.a, self.client)
        plan = self.plan()
        self.assertEqual((plan["vless"], plan["profiles"]), (0, 6))
        with patch.object(agent.wg, "replace", side_effect=ConnectionError), self.assertRaises(ConnectionError):
            session.execute(self.left, self.right, plan, "move", lambda: None)
        self.assertEqual(self.left("status")["phase"], "removing")
        self.assertEqual(session.execute(self.left, self.right, self.plan(""), "undo", lambda: None), "rolled-back")
        self.assertEqual(original, agent.capture(self.a, self.client))
        self.assertEqual(session.execute(self.left, self.right, self.plan(), "move", lambda: None), "completed")
        self.assertEqual(original, agent.capture(self.b, self.client))

    def test_console_confirmation_and_cancel(self):
        import az_console as ui
        with patch.object(console, "prompt", return_value=None), patch.object(session, "pair") as pair:
            self.assertFalse(console.menu(self.a, self.key))
            pair.assert_not_called()
        with patch.object(console, "prompt", return_value=object()), patch.object(session, "pair", self.paired), \
                patch.object(ui, "choose", return_value=1), patch.object(ui, "approve", side_effect=[False, True]), \
                patch("builtins.print"):
            self.assertFalse(console.menu(self.a, self.key))
            self.data.only(self.a, self.b)
            self.assertTrue(console.menu(self.a, self.key))
        self.data.only(self.b, self.a)

    def test_vless_writer_can_take_native_lock_and_pending_blocks_backup(self):
        import az_backup
        original = agent.vless.checkpoint
        calls = []
        def check(root):
            calls.append(root)
            subprocess.run(["flock", "-n", root / "run/antizapret-awg.lock", "true"], check=True, timeout=3)
            return original(root)
        with patch.object(agent.vless, "checkpoint", check), self.paired(self.a, None):
            with self.assertRaises(ConnectionError):
                self.data.call(self.tx, crash="withdraw")
        self.assertEqual(calls, [self.a, self.a])
        with self.assertRaisesRegex(ValueError, "перенос карточки"), az_backup.Hub(self.a).locked():
            self.fail("snapshot during move")
        self.back()
        with az_backup.Hub(self.a).locked():
            pass
        self.data.only(self.a, self.b)

    @contextmanager
    def local_pipe(self, root, peer):
        # Same bounded stream and remote dispatcher, with a second Python
        # process and an isolated root instead of an SSH/external connection.
        worker = ("import sys;from pathlib import Path;"
                  "p=Path(sys.argv[1]);sys.path[:0]=[str(p/x) for x in ('overlay/bin','vless','bot')];"
                  "import az_move;az_move.serve_stream(Path(sys.argv[2]),paired=True)")
        cmd = [sys.executable, "-IBu", "-c", worker, str(ROOT), str(self.b)]
        with session.connected(root, peer, cmd) as nodes:
            yield nodes

    def test_wire_controller_confirms_real_receipt_and_rejects_wrong_server(self):
        peer = self.right("status")["server"]
        with patch.object(session, "pair", self.local_pipe):
            with self.assertRaises(agent.Conflict):
                session.preview(self.a, agent.az_identity.new_id(), self.key)
            self.data.only(self.a, self.b)
            plan = session.preview(self.a, peer, self.key)
            self.assertEqual((plan["profiles"], plan["used"]), (8, 1215))
            self.assertEqual(session.commit(self.a, peer, plan, "move", lambda: None), "completed")
            self.data.only(self.b, self.a)
            self.assertEqual(session.commit(self.a, peer, plan, "move", lambda: None), "already-completed")
            reverse = session.preview(self.a, peer, "")
            self.assertEqual(session.commit(self.a, peer, reverse, "back", lambda: None), "completed")
            self.data.only(self.a, self.b)

    def test_cli_shortcut_recovery_and_invalid_handle(self):
        import az_schedule
        with patch("sys.stdout", new_callable=StringIO) as out, self.assertRaises(SystemExit) as done:
            az_schedule.main(["--help"], self.a)
        self.assertEqual(done.exception.code, 0)
        self.assertNotIn("--move-vps", out.getvalue())
        with patch.object(console, "menu") as menu:
            az_schedule.main(["--move-vps", self.key], self.a)
            menu.assert_called_once_with(self.a, self.key)
            az_schedule.main(["--move-vps"], self.a)
            menu.assert_called_with(self.a, "")
        with self.assertRaises(ValueError):
            console.menu(self.a, "bad/path")

    def test_regular_cli_has_no_move_even_with_receipt(self):
        import az_console as ui
        import az_console_card
        self.data.call(self.tx)
        card = self.data.card.original
        self.assertEqual(agent.journal(self.b)["phase"], "received")
        with patch.object(ui, "choose", return_value=0) as choose:
            ui.clients(self.b)
            self.assertNotIn("Перенос между VPS", choose.call_args.args[1])
            az_console_card.additional(self.b, agent.hub.request(self.b, "show", card["key"]))
            options = choose.call_args.args[1]
            self.assertNotIn("Перенести на другой VPS", options)
            self.assertIn("История изменений", options)
            self.assertIn("Удалить клиента", options)

    def test_transport_pin_and_concurrent_writer(self):
        remote = self.right("status")["server"]
        key, known = self.a / "identity", self.a / "known_hosts"
        for path in (key, known):
            path.touch(mode=0o600)
        peer = session.Peer("target.invalid", 22, remote, key, known)
        command = peer.command()
        self.assertIn("StrictHostKeyChecking=yes", command)
        self.assertIn("IdentityAgent=none", command)
        self.assertEqual(command[-1], session.COMMAND)
        for host in ("-oProxyCommand", "ssh x", "a;echo", "user@host"):
            with self.assertRaises(ValueError):
                session.Peer(host, 22, remote, key, known).command()
        key.chmod(0o644)
        with self.assertRaises(ValueError):
            peer.command()
        with agent.locked(self.a), self.assertRaises(BlockingIOError):
            with agent.locked(self.a):
                self.fail("double grant")


if __name__ == "__main__":
    unittest.main()
