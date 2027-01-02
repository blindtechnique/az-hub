"""Two independent client stores. The only wire peers here are local Python children."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
import os
import sys
import time
import unittest
from unittest.mock import patch

import test_nodes as pair
import test_client_portal as fixture
import test_client_hwid as hwid
import az_bot_clients as clients
import az_bot_outbound as outbound
import az_bot_profiles as profiles
import az_nodes as nodes
import az_nodes_gateway as gateway
import az_nodes_monitor as monitor
import az_nodes_portal as portal
import az_reserve as reserve

BOT = fixture.BOT
DENIED = (PermissionError, ValueError)


class Federation(unittest.TestCase):
    def setUp(self):
        pair.Nodes.setUp(self)
        self.link()

    setup_catalog = pair.Nodes.setup_catalog
    connect = pair.Nodes.connect
    commit = pair.Nodes.commit
    ready = pair.Nodes.ready
    plan = pair.Nodes.plan

    def link(self):
        portal.register(self.b, self.source, 42, BOT)
        self.data["nodes"][self.dest]["portal"] = True
        nodes.save(self.a, self.data)
        self.scope = nodes.scope(self.a, self.data, 0)
        self.control = gateway.Gateway(self.enterContext(ThreadPoolExecutor(4)))
        path = self.a / gateway.IPC
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        self.enterContext(patch.object(gateway, "exchange", self.exchange))
        self.enterContext(patch.object(portal, "rpc", self.rpc))

    def exchange(self, root, request):
        return self.control.request(root, json.dumps(request).encode())

    def rpc(self, root, data, server, owner, request):
        self.assertEqual(root, self.a)
        self.assertEqual(server, self.dest)
        check = portal.hello(self.b)
        self.assertEqual(check["controller"], self.source)
        nodes.require(check["identity"] == nodes.move.protocol.digest([owner, request["value"][0]])
                      and request.get("epoch", check["epoch"]) == check["epoch"])
        payload = {k: request[k] for k in ("uid", "action", "value", "extra")}
        return check["epoch"], portal.answer(self.b, dict(payload, hello=check))

    def read(self, op="mine", key="", arg="", uid=71):
        return fixture.dispatch(self.a, uid, "tg-" + op, [BOT, key, arg])

    def send(self, op, key="", arg="", uid=71):
        return outbound.respond(self.a, json.dumps([BOT, uid, op, [key, arg]]).encode())

    def test_roundtrip_rechecks_the_original_rights_and_url(self):
        old = self.read()["cards"][0]["handle"]
        url = self.read("page", old)["url"]
        self.assertEqual(self.commit(self.ready(), "move"), "completed")
        self.card.only(self.b, self.a)
        result = self.read()
        self.assertEqual(result, self.send("mine"))
        remote, = result["cards"]
        self.assertNotEqual(remote["handle"], old)
        self.assertNotIn(self.key, json.dumps(result))
        self.assertTrue(remote["name"].startswith("Reserve · "))
        alias = remote["handle"]
        self.assertRaises(DENIED, self.read, "page", old)
        card = self.read("card", alias)
        self.assertEqual(card["handle"], alias)
        self.assertTrue(card["guide"])
        def audit(stamp):
            return outbound.respond(self.a, json.dumps([BOT, 71, "guide", [alias, "guide-save", stamp]]).encode())
        self.assertRaises(PermissionError, audit, "0"*64)
        self.assertTrue(audit(card["stamp"])["ok"])
        self.assertEqual(self.read("page", alias)["url"], url)
        self.assertEqual(self.read("devices", alias), self.send("devices", alias))
        self.assertRaises(PermissionError, self.read, "files", alias)
        self.assertRaises(DENIED, self.read, "file", alias, "f"*20)
        self.assertRaises(DENIED, self.read, "help-mine", alias)
        self.assertRaises(DENIED, self.read, "page", alias, uid=72)
        self.assertFalse(self.read(uid=72)["cards"])
        self.assertEqual(self.commit(self.plan(back=True), "return"), "completed")
        self.card.only(self.a, self.b)
        self.assertRaises(DENIED, self.send, "page", alias)
        self.assertEqual(self.read("page", old)["url"], url)
        self.assertEqual(self.read()["cards"][0]["handle"], old)

    def test_stop_between_menu_and_send_and_remove_view(self):
        self.commit(self.ready(), "move")
        alias = self.read()["cards"][0]["handle"]
        self.assertEqual(self.read("page", alias), self.send("page", alias))
        with clients.database(self.b) as db:
            db.execute("UPDATE bindings SET uid=72 WHERE uid=71")
        self.assertRaises(DENIED, self.send, "page", alias)
        new = self.read(uid=72)["cards"][0]["handle"]
        self.assertNotEqual(alias, new)
        self.assertRaises(DENIED, self.send, "page", alias, uid=72)
        self.data["nodes"][self.dest]["portal"] = False
        nodes.save(self.a, self.data)
        self.assertRaises(DENIED, self.send, "page", new, uid=72)
        self.assertFalse(self.read(uid=72)["cards"])

    def test_identity_change_and_disabled_portal(self):
        self.commit(self.ready(), "move")
        alias = self.read()["cards"][0]["handle"]
        with clients.database(self.a) as db:
            db.execute("UPDATE portal SET enabled=0")
        self.assertFalse(self.read()["enabled"])
        self.assertRaises(DENIED, self.send, "page", alias)
        with clients.database(self.a) as db:
            db.execute("UPDATE portal SET enabled=1, epoch='new'")
        self.assertRaises(DENIED, self.send, "page", alias)
        new = self.read()["cards"][0]["handle"]
        self.assertNotEqual(alias, new)
        with clients.database(self.b) as db:
            db.execute("UPDATE portal SET enabled=0")
        self.assertRaises(DENIED, self.send, "page", new)
        self.assertTrue(self.read()["partial"])
        with clients.database(self.b) as db:
            db.execute("UPDATE portal SET enabled=1")
        env = clients.az_paths.data(self.b / clients.CODE) / "bot.env"
        env.write_text(env.read_text().replace("42,43", "43,42"))
        self.assertRaises(DENIED, portal.hello, self.b)
        self.assertFalse(self.read()["cards"])

    def test_tokenless_receiver_and_separate_wire_modes(self):
        (clients.az_paths.data(self.b / clients.CODE) / "bot.env").unlink()
        self.assertEqual(clients.configured_bot(self.b), (42, BOT))
        self.commit(self.ready(), "move")
        def command(peer):
            worker = ("import sys;from pathlib import Path;"
                      "p=Path(sys.argv[1]);sys.path[:0]=[str(p/x) for x in ('overlay/bin','vless','bot')];"
                      "import az_move;az_move.serve_stream(Path(sys.argv[2]),paired=True,"
                      "observe=sys.argv[3].endswith('--observe-v1'))")
            return [sys.executable, "-IBu", "-c", worker, str(pair.example.ROOT), str(self.b), nodes.move.COMMAND]

        with patch.object(nodes.move.Peer, "command", command), patch.object(portal, "rpc", real_rpc):
            alias = self.read()["cards"][0]["handle"]
            self.assertTrue(self.send("page", alias)["url"].startswith("https://"))
            observe = dict(self.data["nodes"][self.dest], observe=True, primary="", portal=False)
            with nodes.move.pipe.connection(portal.command(self.a, self.dest, observe)) as call:
                self.assertRaises(nodes.move.pipe.Refused, call, "portal-status")
            with nodes.move.pipe.connection(portal.command(self.a, self.dest, observe)) as call:
                self.assertEqual(call("health")["server"], self.dest)
            with nodes.move.pipe.connection(command(None)) as call:
                welcome = call("portal-status")
                for op in ("invite", "id-bind", "help-list", "withdraw", "approve"):
                    self.assertRaises(DENIED, portal.validate, 71, op, [BOT, "a"*20, ""], [])
                self.assertRaises(nodes.move.pipe.Refused, call, "portal",
                                  request=dict(hello=welcome, uid=72, action="page", value=[BOT, "1"*20, ""], extra=[]))
            self.assertNotIn("TOKEN", (self.b / portal.RECEIVER).read_text())
            self.assertRaises(DENIED, real_rpc, self.a, self.data, self.dest, 43, dict(action="probe", value=[BOT]))

    def test_partial_outage_does_not_replace_local_grants(self):
        local = self.read()["cards"][0]["handle"]
        original = self.read("page", local)
        with patch.object(portal, "rpc", side_effect=TimeoutError):
            data = self.read()
            self.assertTrue(data["partial"])
            self.assertEqual([x["handle"] for x in data["cards"]], [local])
            self.assertEqual(original, self.send("page", local))
            self.assertTrue(self.read(uid=75)["partial"])
        (self.a / gateway.IPC).unlink()
        self.assertEqual(original, self.read("page", local))
        self.card.only(self.a, self.b)

    def test_controller_rejects_mismatched_ids_and_old_agents(self):
        wrong = deepcopy(self.data)
        wrong["nodes"][self.dest]["observe"] = True
        self.assertRaises(ValueError, real_rpc, self.a, wrong, self.dest, 42,
                          dict(action="probe", value=[BOT]))
        initial = portal.hello(self.b)
        (self.b / portal.RECEIVER).unlink()
        self.assertRaises(ValueError, portal.register, self.b, self.source, 43, BOT)
        self.assertFalse((self.b / portal.RECEIVER).exists())
        portal.register(self.b, self.source, 42, BOT)
        self.assertRaises(ValueError, portal.answer, self.b, dict(hello=initial, uid=71,
                          action="mine", value=[BOT, "", ""], extra=[]))

    def test_persistent_last_success_stale_receipt_and_private_scope(self):
        decision = self.ready()
        monitor.prepare(self.a)
        monitor.prepare(self.b)
        nodes.write_private(self.a / nodes.ENABLED, dict(server=self.source))
        self.assertEqual(decision.proof, reserve.receipt(self.b, self.client))
        def probe(root, data, server):
            return monitor.health(self.tree[server])
        with patch.object(monitor, "probe", side_effect=probe):
            monitor.sample(self.a)
        state = monitor.last(self.a, self.data)
        self.assertEqual(state[self.dest]["count"], 1)
        self.assertNotIn(self.client, json.dumps(state))
        self.assertNotIn(self.key, json.dumps(state))
        now = int(time.time())
        with patch("time.time", return_value=now + monitor.LIFETIME + 5):
            self.assertEqual(self.plan().actions, ("stage",))
            self.assertRaises(PermissionError, self.commit, decision, "move")
            with patch.object(monitor, "probe", side_effect=probe):
                monitor.sample(self.a)
            self.assertIn("устарела", str(monitor.notes(self.a, self.data, self.scope)))
        with patch.object(monitor, "probe", side_effect=TimeoutError):
            monitor.sample(self.a)
            monitor.sample(self.a)
        updated = monitor.last(self.a, self.data)
        self.assertTrue(updated[self.dest]["success"])
        self.assertEqual(updated[self.dest]["failures"], 2)
        self.assertIn("Reserve · нет ответа", str(monitor.notes(self.a, self.data, self.scope)))
        limited = nodes.scope(self.a, self.data, 43)
        self.assertNotIn("Reserve", str(monitor.notes(self.a, self.data, limited)))
        with patch.object(monitor, "probe", side_effect=probe):
            monitor.sample(self.a)
        self.assertEqual(monitor.last(self.a, self.data)[self.dest]["failures"], 0)
        self.card.only(self.a, self.b)

    def test_catalogue_opt_in_and_safe_journal_migration(self):
        old = deepcopy(self.data)
        for item in old["nodes"].values():
            item.pop("portal")
        nodes.write_private(self.a / nodes.CATALOG, old)
        self.assertFalse(nodes.load(self.a)["nodes"][self.dest]["portal"])
        self.data["nodes"][self.dest].update(observe=True, primary="")
        self.assertRaises(ValueError, nodes.validate, self.data, self.source)
        journal = nodes.agent.journal_path(self.a)
        nodes.write_private(journal, dict(phase="sent", tx="9"*64, route={}))
        monitor.prepare(self.a)
        monitor.prepare(self.a)
        self.assertFalse((self.a / nodes.CATALOG).exists())
        self.assertEqual(nodes.catalog(self.a), self.a / nodes.CONTROL / nodes.CATALOG.name)
        self.assertEqual(nodes.load(self.a)["epoch"], old["epoch"])
        self.assertFalse(nodes.load(self.a)["nodes"][self.dest]["inherit"])
        self.assertFalse(journal.exists())
        self.assertEqual(nodes.agent.journal(self.a)["tx"], "9"*64)
        self.assertEqual(nodes.agent.journal_path(self.a).stat().st_mode & 0o777, 0o600)


real_rpc = portal.rpc


class TwoNodes(unittest.TestCase):
    link = Federation.link
    exchange = Federation.exchange
    rpc = Federation.rpc
    read = Federation.read
    send = Federation.send
    setup_catalog = pair.Nodes.setup_catalog

    def setUp(self):
        a, b = fixture.ClientPortal(), hwid.SelfService()
        for case in (a, b):
            self.addCleanup(case.doCleanups)
            case.setUp()
        a.toggle()
        self.local = a.bind(a.a)
        b.enable()
        self.hwid = b
        self.root = self.a = a.root
        self.b = b.root
        self.source, self.dest = [nodes.az_identity.server_id(root) for root in (self.a, self.b)]
        self.setup_catalog()
        self.link()

    def test_identical_names_hwid_and_ticket_replay(self):
        data = self.read()
        self.assertEqual(data, self.send("mine"))
        local, other = data["cards"]
        self.assertNotEqual(local["name"], other["name"])
        self.assertEqual(local["handle"], self.local)
        alias = other["handle"]
        self.assertEqual(self.read("card", self.local)["menu_index"], 0)
        self.assertEqual(self.send("card", alias)["menu_index"], 1)
        self.assertNotIn(self.hwid.handle, json.dumps(data))
        tag = self.hwid.tag
        def reset(ticket="", uid=71, device=tag):
            request = dict(actor=uid, op="my-hwid", key=alias, arg=f"{BOT}:{device}", confirm=ticket)
            return profiles.change(self.a, json.dumps(request).encode())
        self.assertRaises(DENIED, reset, device=self.hwid.foreign_tag)
        preview = reset()
        self.assertEqual(preview["stamp"], self.send("devices", alias)["stamp"])
        self.assertRaises(DENIED, reset, preview["confirm"], 72)
        self.assertTrue(reset(preview["confirm"])["saved"])
        self.assertRaises(DENIED, reset, preview["confirm"])
        self.assertEqual(self.hwid.run_cmd.call_count, 1)

    def test_tokenless_console_uses_explicit_local_authority(self):
        import az_console_card
        (clients.az_paths.data(self.b / clients.CODE) / "bot.env").unlink()
        self.assertTrue(az_console_card.telegram_enabled(self.b))
        def issue(op, arg=""):
            return clients.console_binding(self.b, op, self.hwid.key, arg)
        old = self.read()["cards"][1]["handle"]
        info = issue("status")
        self.assertEqual(info["uid"], 71)
        self.assertRaises(PermissionError, clients.respond, self.b, 42, "status", [BOT, self.hwid.key, ""])
        issue("unlink", info["revision"])
        self.assertRaises(DENIED, self.send, "card", old)
        plan = issue("id-plan", issue("status")["revision"] + ":73")
        issue("id-bind", plan["ticket"])
        self.assertFalse(issue("status")["allowed"])
        self.assertEqual(len(self.read()["cards"]), 1)
        alias = self.read(uid=73)["cards"][0]["handle"]
        self.assertFalse(self.send("card", alias, uid=73)["page"])
        self.assertRaises(DENIED, self.send, "devices", old, uid=73)

    @unittest.skipUnless(os.geteuid() == 0, "root-only controller IPC")
    def test_real_private_socket_routes_only_own_cards(self):
        path = self.a / gateway.IPC
        path.unlink()
        with patch.object(gateway, "exchange", real_exchange), gateway.bridge(self.a):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            nodes.write_private(self.a / nodes.ENABLED, dict(server=self.source))
            with patch.object(monitor.subprocess, "check_output", return_value=str(os.getpid())):
                monitor.verify(self.a)
            alias = self.read()["cards"][1]["handle"]
            self.assertEqual(self.read("devices", alias), self.send("devices", alias))
            self.assertRaises(DENIED, self.send, "devices", alias, uid=72)
        self.assertFalse(path.exists())


class Downloads(unittest.TestCase):
    link = Federation.link
    exchange = Federation.exchange
    rpc = Federation.rpc
    read = Federation.read
    send = Federation.send
    setup_catalog = pair.Nodes.setup_catalog

    def test_allowed_file_and_revoke_before_delivery(self):
        a, b = fixture.ClientPortal(), fixture.ClientPortal()
        for case in (a, b):
            self.addCleanup(case.doCleanups)
            case.setUp()
        a.toggle()
        files, key, handle = b.file_fixture()
        self.root = self.a = a.root
        self.b = b.root
        self.source, self.dest = [nodes.az_identity.server_id(root) for root in (self.a, self.b)]
        self.setup_catalog()
        self.link()
        info = b.tg(43, "grants", key)
        option, = info["options"]
        b.tg(43, "grant", key, info["revision"] + ":" + option)
        alias = self.read()["cards"][0]["handle"]
        self.assertNotEqual(alias, handle)
        self.assertFalse(self.send("card", alias)["page"])
        fid, = self.read("files", alias)["files"]
        data = self.read("file", alias, fid)
        self.assertEqual(self.send("file", alias, fid), data)
        self.assertEqual(fixture.b64decode(data["content"]), files.raw.encode())
        self.assertRaises(DENIED, self.send, "file", alias, fid, 72)
        self.assertRaises(DENIED, self.send, "page", alias)
        info = b.tg(43, "grants", key)
        b.tg(43, "grant", key, info["revision"])
        self.assertRaises(DENIED, self.send, "file", alias, fid)


real_exchange = gateway.exchange

if __name__ == "__main__":
    unittest.main()
