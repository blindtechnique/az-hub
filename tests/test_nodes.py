"""Independent primary and standby trees. No live bot, SSH destination or public network."""
from contextlib import contextmanager
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_move_vps as example
import az_approval
import az_move as agent
import az_move_session as move
import az_nodes as nodes
import az_nodes_console as console
import az_nodes_menu as menu
import az_reserve as reserve


def button(panel, prefix):
    return next(token for text, token in panel["buttons"] if text.startswith(prefix))


class Nodes(unittest.TestCase):
    def setUp(self):
        fixture = example.ReturnTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.card = fixture.data
        self.a, self.b = fixture.a, fixture.b
        self.key, self.client = fixture.key, fixture.client
        self.source = agent.az_identity.server_id(self.a)
        self.dest = agent.az_identity.server_id(self.b)
        self.tree = {self.source: self.a, self.dest: self.b}
        self.root = self.a
        self.setup_catalog()
        self.interrupt = None
        self.calls = []
        self.enterContext(patch.object(nodes, "endpoints", self.connect))

    def setup_catalog(self):
        self.data = nodes.load(self.root)
        items = self.data["nodes"]
        for server, label in ((self.source, "Primary"), (self.dest, "Reserve")):
            if server not in items:
                peer = move.Peer(label, 22, server, Path("/root/.ssh/selected"), Path("/root/.ssh/known_hosts"))
                items[server] = nodes.entry(label, peer)
            items[server]["name"] = label
        items[self.dest]["primary"] = self.source
        items[self.source]["viewers"] = [43]
        nodes.save(self.root, self.data)
        self.scope = nodes.scope(self.root, self.data, 0)

    @contextmanager
    def connect(self, root, data, *servers, monitor=False):
        def call(server):
            def op(name, **args):
                self.calls.append((server, name))
                if self.interrupt:
                    self.interrupt(server, name, False)
                result = agent.paired_request(self.tree[server], name, **args)
                if self.interrupt:
                    self.interrupt(server, name, True)
                return result
            return op
        yield tuple(call(s) for s in servers)

    def plan(self, back=False, pending=False):
        start, end = (self.dest, self.source) if back else (self.source, self.dest)
        args = {} if pending else dict(key=self.key, client=self.client)
        return reserve.preview(self.root, self.data, self.scope, start, end, **args)

    def commit(self, decision, action):
        return reserve.commit(self.root, self.data, self.scope, decision, action)

    def ready(self):
        first = self.plan()
        self.assertEqual(first.actions, ("stage",))
        self.assertEqual(self.commit(first, "stage"), "staged")
        return self.plan()

    def test_inventory_and_totals(self):
        a,b = [nodes.observation(s, nodes.inventory(self.tree[s])) for s in self.tree]
        card = next(row for row in a["cards"] if row["client"] == self.client)
        self.assertTrue(card["movable"])
        self.assertEqual(card["profiles"], 8)
        # Five WG peers, OpenVPN and one VLESS user. The second VLESS user has no samples.
        # Quota offsets are not measured traffic.
        self.assertEqual(card["total"], 1121 + 65 + 24)
        self.assertFalse(card["complete"])
        self.assertEqual(set(card), {"client", "key", "label", "total", "movable", "profiles", "complete"})
        simple = dict(a, cards=[card])
        self.assertEqual(nodes.totals([simple])["total"], card["total"])
        self.assertTrue(nodes.totals([simple])["partial"])
        self.assertFalse(nodes.totals([dict(simple, cards=[dict(card, complete=True)])])["partial"])
        self.assertEqual(nodes.totals([simple, simple]), dict(count=1, total=None, partial=True, conflicts=1))
        self.assertEqual(nodes.totals([simple, None])["total"], card["total"])
        self.assertTrue(nodes.totals([simple, None])["partial"])
        self.assertIsNone(nodes.totals([None])["total"])
        with self.assertRaises(ValueError):
            nodes.observation(self.source, b)
        with self.assertRaises(ValueError):
            nodes.observation(self.source, dict(simple, cards=[dict(card, url="forbidden")]))
        with self.assertRaises(ValueError):
            nodes.observation(self.source, dict(simple, cards=[dict(card, total=-1)]))

    def test_third_controller_roundtrip_receipts_no_extra_keys(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(tmp)
        self.setup_catalog()
        decision = self.ready()
        stamp = reserve.receipt(self.b, self.client)
        self.assertEqual(set(stamp), {"checked", "revision", "route", "tx"})
        self.assertEqual(stamp["revision"], decision.plan["confirm"])
        self.assertEqual(reserve.receipt_path(self.b, self.client).stat().st_mode & 0o777, 0o600)
        self.card.only(self.a, self.b)
        self.assertEqual(self.commit(decision, "move"), "completed")
        self.card.only(self.b, self.a)
        self.assertFalse(reserve.receipt(self.b, self.client))
        with self.assertRaises(move.protocol.PlanChanged):
            self.plan(pending=True)
        back = self.plan(back=True)
        self.assertEqual(back.actions, ("return",))
        self.assertEqual(self.commit(back, "return"), "completed")
        self.card.only(self.a, self.b)
        self.assertFalse((self.root / agent.hub.STORE).exists())

    def test_reverse_direction_alone_is_not_a_return(self):
        self.data["nodes"][self.source]["primary"] = self.dest
        self.data["nodes"][self.dest]["primary"] = ""
        nodes.save(self.root, self.data)
        self.scope = nodes.scope(self.root, self.data, 0)
        decision = self.plan()
        self.assertEqual(decision.actions, ("stage",))
        self.assertRaises(PermissionError, self.commit, decision, "return")
        self.card.only(self.a, self.b)

    def test_no_blind_switch_or_reuse_of_revoked_plan(self):
        self.assertRaises(PermissionError, self.commit, self.plan(), "move")
        decision = self.ready()
        values = agent.hub.load(self.a / agent.hub.STORE)
        values[self.key]["description"] = "description-changed"
        agent.hub.save(self.a / agent.hub.STORE, values)
        self.assertRaises(move.protocol.PlanChanged, self.commit, decision, "move")
        self.assertNotIn((self.dest, "receive"), self.calls)
        new = self.plan()
        self.assertIn("данные менялись", " ".join(reserve.lines(self.data, new)))
        self.data["nodes"][self.dest]["primary"] = ""
        nodes.save(self.root, self.data)
        self.assertRaises(PermissionError, self.commit, new, "move")
        self.assertNotIn((self.source, "prepare"), self.calls)

    def test_loss_before_withdraw_does_not_promote_and_can_undo(self):
        decision = self.ready()
        def lose(server, name, after):
            if name == "withdraw" and not after:
                raise ConnectionError
        self.interrupt = lose
        with self.assertRaises(move.pipe.Uncertain):
            self.commit(decision, "move")
        self.assertNotIn((self.dest, "receive"), self.calls)
        self.interrupt = None
        pending = self.plan(pending=True)
        self.assertEqual(self.commit(pending, "undo"), "rolled-back")
        self.card.only(self.a, self.b)

    def test_proven_withdrawal_only_then_auto_complete(self):
        decision = self.ready()
        def lose(server, name, after):
            if name == "withdraw" and after:
                self.interrupt = None
                raise move.pipe.Uncertain()
        self.interrupt = lose
        self.assertEqual(self.commit(decision, "move"), "completed")
        self.assertEqual(self.calls.count((self.source, "withdraw")), 2)
        self.assertEqual(self.calls.count((self.dest, "receive")), 1)
        self.card.only(self.b, self.a)

    def test_source_disconnected_after_withdrawal_blocks_destination(self):
        decision = self.ready()
        offline = False
        def lose(server, name, after):
            nonlocal offline
            if name == "withdraw" and after:
                offline = True
            if server == self.source and offline:
                raise ConnectionError
        self.interrupt = lose
        self.assertRaises(ConnectionError, self.commit, decision, "move")
        self.assertNotIn((self.dest, "receive"), self.calls)
        self.interrupt = None
        self.assertEqual(self.commit(self.plan(pending=True), "resume"), "completed")
        self.card.only(self.b, self.a)

    def test_lost_destination_reply_finishes_without_second_activation(self):
        decision = self.ready()
        def lose(server, name, after):
            if name == "receive" and after:
                self.interrupt = None
                raise TimeoutError
        self.interrupt = lose
        self.assertEqual(self.commit(decision, "move"), "completed")
        self.assertEqual(self.calls.count((self.dest, "receive")), 1)
        self.card.only(self.b, self.a)

    def test_disconnected_peer_no_activation_or_assumed_zero(self):
        def fail(server, name, after):
            if server == self.source:
                raise ConnectionError("MUST_NOT_LEAK")
        self.interrupt = fail
        view = menu.Panel(self.root, 42).render()
        self.assertIn("Сводка неполная", str(view))
        self.assertNotIn("MUST_NOT_LEAK", str(view))
        self.assertRaises(ConnectionError, self.plan)
        self.assertNotIn((self.dest, "receive"), self.calls)
        self.card.only(self.a, self.b)

    def test_access_and_single_use_telegram(self):
        broker = menu.Broker()
        def act(actor, token):
            return broker.request(self.root, json.dumps(dict(actor=actor, token=token)).encode())
        def click(view, label):
            return act(42, button(view, label))
        self.assertRaises(PermissionError, act, 0, "")
        self.assertRaises(PermissionError, act, 77, "")
        self.assertRaises(PermissionError, broker.request, self.root, b'{"actor":42,"token":"","host":"localhost"}')
        view = act(43, "")
        self.assertIn("Primary", str(view))
        self.assertNotIn("Reserve", str(view))
        info = act(43, button(view, "🟢 Primary"))
        self.assertEqual(len(info["buttons"]), 1)
        self.assertNotIn("alice", str(info))
        self.assertRaises(PermissionError, reserve.preview, self.root, self.data, nodes.scope(self.root, self.data, 43),
                          self.source, self.dest, key=self.key, client=self.client)
        view = act(42, "")
        self.assertNotIn(self.key, str(view))
        view = click(view, "🟢 Primary")
        view = click(view, "Клиенты")
        view = click(view, view["buttons"][0][0])
        view = click(view, "Проверить · Reserve")
        view = click(view, "Подготовить резерв")
        one = button(view, "Подтвердить")
        self.assertRaises((KeyError, PermissionError), act, 43, one)
        done = act(42, one)
        self.assertIn("Резерв проверен", str(done))
        self.assertRaises((KeyError, PermissionError), act, 42, one)
        self.card.only(self.a, self.b)
        view = click(done, "Открыть новый план")
        view = click(view, "Переключить на резерв")
        self.assertNotIn("known_hosts", str(view))
        self.assertIn("только на принимающем", str(click(view, "Подтвердить")))
        self.card.only(self.b, self.a)

    def test_epoch_and_approval(self):
        panel = menu.Panel(self.root, 42)
        view = panel.render()
        az_approval.configure(self.root, "components:on")
        self.assertRaises(PermissionError, panel.render, button(view, "🟢 Primary"))
        self.assertRaises(az_approval.ApprovalRequired, reserve.preview, self.root, self.data,
                          nodes.scope(self.root, self.data, 42), self.source, self.dest, key=self.key, client=self.client)
        self.assertEqual(self.plan().actions, ("stage",))

    def test_catalogue_review_cli(self):
        version = deepcopy(self.data)
        nodes.save(self.root, self.data)
        self.assertRaises(ValueError, nodes.save, self.root, version)
        for kwargs in (dict(observe=True), dict(primary=self.dest), dict(name="Primary"), dict(key="../bad")):
            invalid = deepcopy(self.data)
            invalid["nodes"][self.dest].update(kwargs)
            self.assertRaises(ValueError, nodes.save, self.root, invalid)
        choices = iter(["Серверы и клиенты", "🟢 Primary", "Клиенты", "alice", "Проверить · Reserve",
                        "Подготовить резерв", "Подтвердить", "", ""])
        def select(title, labels, *args, **kwargs):
            target = next(choices)
            return next(i for i, label in enumerate(labels, 1) if label.startswith(target)) if target else 0
        with patch.object(console.ui, "choose", side_effect=select):
            console.main(self.root, "menu")
        self.assertTrue(reserve.receipt(self.b, self.client))
        self.card.only(self.a, self.b)

    def test_real_wire_read_only_and_management(self):
        def command(peer):
            worker = ("import sys;from pathlib import Path;"
                      "p=Path(sys.argv[1]);sys.path[:0]=[str(p/x) for x in ('overlay/bin','vless','bot')];"
                      "import az_move;az_move.serve_stream(Path(sys.argv[2]),paired=True,"
                      "observe=sys.argv[3].endswith('--observe-v1'))")
            return [sys.executable, "-IBu", "-c", worker, str(example.ROOT),
                    str(self.tree[peer.server]), move.COMMAND]
        with patch.object(nodes, "endpoints", real_endpoints), patch.object(move.Peer, "command", command):
            watch = deepcopy(self.data)
            watch["nodes"][self.dest].update(primary="", observe=True)
            self.assertEqual(nodes.read_node(self.root, watch, self.dest)["server"], self.dest)
            with self.assertRaises(PermissionError), nodes.endpoints(self.root, watch, self.dest):
                self.fail()
            with nodes.endpoints(self.root, watch, self.dest, monitor=True) as (call,):
                with self.assertRaises(move.pipe.Refused):
                    call("read", client=self.client)
            self.assertEqual(self.commit(self.ready(), "move"), "completed")
        self.card.only(self.b, self.a)


real_endpoints = nodes.endpoints

if __name__ == "__main__":
    unittest.main()
