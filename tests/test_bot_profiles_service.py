"""Only synthetic keys under temporary roots. Never invoke installed VPN tools."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"overlay/bin"), str(ROOT/"bot")]
import az_bot_limits
import az_bot_profiles as worker
import az_clients as hub
import az_console


class Profiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root/hub.STORE
        self.path.parent.mkdir(parents=True)
        self.env = self.path.parent/"bot.env"
        self.env.write_text("AWG_BOT_ADMINS=42,43\nAWG_BOT_TOKEN=secret-test\n")
        self.env.chmod(0o600)
        conf = self.root/"etc/wireguard/antizapret.conf"
        conf.parent.mkdir(parents=True)
        conf.write_text("[Interface]\nPrivateKey = secret-test\n# Client = alex\n[Peer]\nPublicKey = public-test\n")
        self.state = self.root/"etc/antizapret-vless/state.json"
        self.state.parent.mkdir()
        self.state.write_text('{"users":{}}')
        self.key = hub.request(self.root, "list")["clients"][0]["id"]
        self.seen = []
        protocols = patch.object(az_console, "protocols", return_value={"vless":"VLESS", "vanilla":"WG"})
        protocols.start()
        self.addCleanup(protocols.stop)

    def raw(self, op, arg, confirm="", actor=43, key=None):
        if key is None:
            key = "" if op in ("profile-new", "profile-delete") else self.key
        return json.dumps(dict(op=op, actor=actor, key=key, arg=arg, confirm=confirm)).encode()

    def call(self, *args, **kwargs):
        return worker.change(self.root, self.raw(*args, **kwargs))

    def apply(self, op, arg):
        plan = self.call(op, arg)
        self.assertNotIn("secret-test", json.dumps(plan))
        return self.call(op, arg, plan["confirm"])

    def issue(self, root, name, svc, duration, preset):
        self.assertEqual(svc, "vless")
        self.seen.append(name)
        self.state.write_text(json.dumps({"users":{name:{"az":"secret-test","vpn":"personal","expires":0}}}))
        return hub.fingerprint("vless", ["secret-test","personal"])

    def pair(self):
        ref = self.issue(self.root, "bob", "vless", "0", "default")
        return ref[:20], ref

    def test_grouping_preserves_private_policies_and_redacts_preview(self):
        other, ref = self.pair()
        initial = hub.request(self.root, "show", self.key)["profiles"][0]["ref"]
        access = dict(until=2051222400, paused=False, disabled_modes=["vpn"])
        rule = dict(apps=["amnezia"], conf=False)
        hub.save(self.path, {
            self.key: dict(refs=[initial], public=[initial], description="first",
                           temporary=True, access=access, wg_delivery={initial:rule}),
            other: dict(refs=[ref], public=[ref], description="second", share=dict(token="secret-test"))})
        plan = self.call("merge", other)
        self.assertEqual(plan["delete_at"], access["until"]+3*86400)
        self.assertTrue(plan["revoke_shared"])
        self.assertEqual(plan["description"], "first\nsecond")
        self.assertFalse(plan["visible"])
        self.assertNotIn("secret-test", json.dumps(plan))
        for row in plan["profiles"]:
            self.assertLessEqual(row.keys(), {"name", "label", "certificate_record"})
        self.assertEqual(len(hub.load(self.path)), 2)
        self.assertEqual(self.call("merge", other, plan["confirm"]), dict(saved=True, id=self.key))
        group = hub.load(self.path)[self.key]
        self.assertNotIn("share", group)
        self.assertEqual(group["public"], [])
        self.assertEqual(group["access"], access)
        plan = self.call("detach", initial[:20])
        self.assertEqual({row["ref"] for row in plan["profiles"]}, {initial[:20], ref[:20]})
        self.assertNotIn(initial, json.dumps(plan))
        self.call("detach", initial[:20], plan["confirm"])
        groups = hub.load(self.path)
        self.assertEqual(groups[self.key]["refs"], [ref])
        detached, = [v for k,v in groups.items() if k != self.key]
        self.assertEqual(detached["wg_delivery"], {initial:rule})
        self.assertEqual(detached["description"], "")
        self.assertEqual(detached["access"], access)
        self.assertTrue(detached["temporary"])

    def test_grouping_stale_role_change_and_replay(self):
        other, ref = self.pair()
        token = self.call("merge", other)["confirm"]
        with self.assertRaises((OSError, ValueError)):
            self.call("merge", other, token, actor=42)
        with self.assertRaises(ValueError):
            self.call("detach", other, token)
        with self.assertRaises(PermissionError):
            self.call("merge", other, actor=45)
        self.env.write_text("AWG_BOT_ADMINS=42\n")
        with self.assertRaises(PermissionError):
            self.call("merge", other, token)
        self.env.write_text("AWG_BOT_ADMINS=42,43\n")
        with self.assertRaises(PermissionError):
            self.call("merge", other, token)
        token = self.call("merge", other)["confirm"]
        hub.save(self.path,{other:dict(refs=[ref], public=[], description="changed")})
        failed = worker.respond(self.root, self.raw("merge", other, token))
        self.assertEqual(failed["error"], "validation")
        self.assertIn("План изменился", failed["message"])
        self.assertEqual(hub.load(self.path)[other]["description"], "changed")
        token = self.call("merge", other, actor=42)["confirm"]
        self.call("merge", other, token, actor=42)
        with self.assertRaises((ValueError, OSError)):
            self.call("merge", other, token, actor=42)

    def test_grouping_short_ref_is_card_local_and_unambiguous(self):
        other, ref = self.pair()
        self.apply("merge", other)
        saved = self.path.read_bytes()
        for selected in ("b"*20, other):
            duplicate = dict(ref=ref, name="first")
            with patch.object(hub, "cards", return_value={self.key:dict(profiles=[
                    duplicate, dict(ref=other+"1"*44, name="second")])}):
                with self.assertRaisesRegex(ValueError, "Профиль изменился"):
                    self.call("detach", selected)
        self.assertEqual(self.path.read_bytes(), saved)

    def test_grouping_forget_missing_only(self):
        other, ref = self.pair()
        self.apply("merge", other)
        groups = hub.load(self.path)
        groups[self.key]["share"] = dict(token="secret-test")
        hub.save(self.path, groups)
        saved = self.state.read_bytes()
        self.state.write_text('{"users":{}}')
        preview = self.call("forget", "")
        self.assertTrue(preview["revoke_shared"])
        self.state.write_bytes(saved)
        with self.assertRaises(ValueError):
            self.call("forget", "", preview["confirm"])
        self.assertEqual(hub.load(self.path), groups)
        self.state.write_text('{"users":{}}')
        groups[self.key]["access"] = dict(until=0, paused=True)
        hub.save(self.path, groups)
        with self.assertRaisesRegex(ValueError, "общим ограничением"):
            self.call("forget", "")
        del groups[self.key]["access"]
        hub.save(self.path, groups)
        self.apply("forget", "")
        group = hub.load(self.path)[self.key]
        self.assertNotIn(ref, group["refs"])
        self.assertNotIn("share", group)
        self.state.write_bytes(saved)
        self.assertEqual(len(hub.request(self.root, "list")["clients"]), 2)

    def test_strict_schema(self):
        bad = [
            ("merge",self.key), ("merge","x"*20), ("detach","f"*64), ("detach","../"),
            ("forget","f"*20), ("merge",""), ("detach","f"*20+"\n"),
            ("access","pause"), ("profile-new",'["../a","vless","0","default",""]'),
            ("profile-new",'["bob","--help","0","default",""]'),
            ("profile-delete",'["bob","vless","--all"]'),
            ("profile-attach",'["alex","vless","0","default","1"]'),
            ("profile-new",'["alex","ovpn","1;id","default",""]'),
            ("device-issue","a"*12+" vless 30 --root"), ("device-revoke","0"*12+" all"),
            ("device-hwid","a"*12+" bind --reset"), ("device-limit","1\\n"),
            ("device-clean","../"), ("device-add","a\nb"), ("device-add","x"*49)]
        with patch.object(hub, "request") as call:
            for op, arg in bad:
                with self.assertRaises(ValueError, msg=op):
                    self.call(op,arg)
            raw = self.raw("device-add", "test")
            for msg in (raw[:-1]+b',"actor":43}', raw[:-1]+b',"path":"/"}',raw+b" "*2048):
                with self.assertRaises(ValueError):
                    worker.change(self.root, msg)
            call.assert_not_called()

    def test_expired_replaced_or_revoked(self):
        ticket = self.call("device-limit", "1")["confirm"]
        with self.assertRaises(ValueError):
            self.call("device-limit", "2", ticket)
        with self.assertRaises(PermissionError):
            self.call("device-limit", "1",ticket, actor=45)
        with patch.object(az_bot_limits.time, "monotonic", return_value=10**11):
            with self.assertRaises(PermissionError):
                self.call("device-limit", "1",ticket)
        token = self.call("device-add", "Phone")["confirm"]
        self.env.write_text("AWG_BOT_ADMINS=42\n")
        with self.assertRaises(PermissionError):
            self.call("device-add","Phone",token)
        self.assertFalse(self.path.exists())

    def test_ticket_not_accepted_by_limits(self):
        token = self.call("device-add", "Phone")["confirm"]
        with self.assertRaises(FileNotFoundError):
            az_bot_limits.change(self.root, self.raw("access", "pause", token))
        with self.assertRaises(ValueError):
            self.call("device-add","Phone",token, key="a"*20)
        self.assertFalse(self.path.exists())

    def test_devices_and_concurrent_replay(self):
        self.assertEqual(self.apply("device-limit","1")["device"], "")
        ticket = self.call("device-add", "Телефон")["confirm"]
        def confirm(_):
            try:
                return self.call("device-add","Телефон",ticket)["device"]
            except FileNotFoundError:
                return ""
        with ThreadPoolExecutor(max_workers=2) as pool:
            devices = list(filter(bool, pool.map(confirm, range(2))))
        did, = devices
        with self.assertRaises(ValueError):
            self.call("device-add", "Other")
        self.apply("device-rename", did+" Запасной телефон")
        self.assertEqual(hub.load(self.path)[self.key]["devices"][did]["label"], "Запасной телефон")
        self.assertEqual(self.apply("device-revoke",did)["device"], "")
        self.assertFalse(hub.load(self.path)[self.key]["devices"])

    def test_router_certificate_uses_one_device_and_revokes_exact_serial(self):
        access = hub.access_module()
        pki = self.root/"etc/openvpn/easyrsa3/pki"
        server = self.root/"etc/openvpn/server"
        server.mkdir(parents=True)
        (server/"antizapret-udp.conf").touch()
        for rel in ("private/ca.key", "issued/antizapret-server.crt", "private/antizapret-server.key", "serial"):
            (pki/rel).parent.mkdir(parents=True, exist_ok=True)
            (pki/rel).write_text("fixture")
        index = pki/"index.txt"
        original = "V\t20990101000000Z\t\t01\tunknown\t/CN=antizapret-server\n"
        index.write_text(original)
        self.apply("device-limit", "1")
        did = self.apply("device-add", "Keenetic")["device"]
        name = "azd"+did
        arg = did+" ovpn 3650 default"
        record = "V\t20990101000000Z\t\t02\tunknown\t/CN="+name+"\n"

        def stock(root, cn, expected, authorize):
            self.assertEqual(cn, name)
            if expected:
                self.assertEqual(access.router_certificate(root, cn)["ref"], expected)
                index.write_text(original+"R"+record[1:])
            else:
                access.router_certificate(root, cn, new=True)
                index.write_text(original+record)
                return access.router_certificate(root, cn)["ref"]

        with patch.object(az_console, "protocols", return_value={"ovpn":"OpenVPN"}), \
                patch.object(access, "router_command", side_effect=stock) as run:
            with self.assertRaises(ValueError):
                self.call("device-issue",arg)
            (pki/"ca.crt").write_text("fixture")
            conflict = pki/"private"/(name+".key")
            conflict.touch()
            with self.assertRaises(ValueError):
                self.call("device-issue",arg)
            conflict.unlink()
            with self.assertRaises(ValueError):
                self.call("device-issue",did+" ovpn 1 default")
            self.apply("device-issue",arg)
            with self.assertRaises(ValueError):
                self.call("device-issue",arg)
            with self.assertRaises(ValueError):
                self.call("device-add","Other")
            group = hub.load(self.path)[self.key]
            self.assertEqual(len(group["refs"]),2)
            ref, = group["devices"][did]["refs"]
            self.assertNotIn(ref,group["public"])
            self.apply("device-revoke",did)
            self.assertEqual(run.call_count,2)
            self.assertEqual(index.read_text(), original+"R"+record[1:])
            self.assertEqual([r["name"] for c in hub.request(self.root,"list")["clients"]
                              for r in c["profiles"]], ["alex"])
            self.assertFalse(hub.load(self.path)[self.key]["devices"])

    def test_device_recovery_and_cleanup(self):
        did = self.apply("device-add", "Телефон")["device"]

        def interrupted(root, cmd, expected):
            self.issue(root, "azd"+did, "vless", "0", "default")
            raise ValueError("interrupted")

        with patch.object(hub, "device_command", side_effect=interrupted), self.assertRaises(ValueError):
            self.apply("device-issue", did+" vless 0 default")
        self.assertEqual(hub.load(self.path)[self.key]["devices"][did]["pending"], "vless")
        self.apply("device-recover", did)
        groups = hub.load(self.path)
        ref, = groups[self.key]["devices"][did]["refs"]
        groups[self.key]["wg_delivery"] = {ref:dict(apps=["awg"],conf=True)}
        hub.save(self.path, groups)
        self.state.write_text('{"users":{}}')
        with self.assertRaises(ValueError):
            self.call("device-revoke",did)
        self.apply("device-clean",did)
        group = hub.load(self.path)[self.key]
        self.assertNotIn(ref, group["wg_delivery"])
        self.assertFalse(group["devices"][did]["refs"])
        self.assertTrue(group["refs"])

    def test_identity_change_and_hwid(self):
        did = self.apply("device-add","Tablet")["device"]
        with patch.object(hub,"device_command", side_effect=lambda root, cmd, expected:
                          self.issue(root, "azd"+did, "vless","0","default")):
            self.apply("device-issue",did+" vless 0 default")
        ticket = self.call("device-hwid",did+" bind")["confirm"]
        self.state.write_text(self.state.read_text().replace("personal","replacement"))
        with patch.object(hub, "device_command") as command, self.assertRaises(ValueError):
            self.call("device-hwid",did+" bind",ticket)
        command.assert_not_called()

    def test_new_and_first_delivery(self):
        arg = json.dumps(["bob","vless","0","default","1h"])
        with patch.object(worker,"issue",self.issue), patch.object(worker,"delivery",wraps=worker.delivery) as deliver:
            plan = self.call("profile-new",arg)
            self.assertEqual(set(plan), {"confirm"})
            self.assertFalse(self.seen)
            with self.assertRaises(ValueError):
                self.call("profile-new",arg.replace("1h","6h"),plan["confirm"])
            saved = self.call("profile-new",arg,plan["confirm"])
            ref = hub.fingerprint("vless", ["secret-test","personal"])
            self.assertEqual(saved["delivery"], {"refs":[ref[:20]]})
            self.assertNotIn("secret-test", json.dumps(saved))
            with self.assertRaises(FileNotFoundError):
                self.call("profile-new",arg,plan["confirm"])
            with self.assertRaises(ValueError):
                self.call("profile-new",arg)
            deliver.assert_called_once()
        created = hub.load(self.path)[saved["id"]]
        import az_audit
        history = az_audit.export(self.root, saved["id"], "1")["csv"]
        self.assertIn("Создание профиля", history)
        self.assertNotIn("secret-test", history)
        self.assertTrue(created["temporary"])
        self.assertEqual(created["connections"], {"vless": {"vpn": False}})
        self.assertFalse(created["router_policy"]["files"])
        self.assertEqual(UUID(created["client_id"]).version, 4)
        self.assertNotIn(created["client_id"], json.dumps(saved))
        self.assertEqual(self.seen,["bob"])
        db = sqlite3.connect(self.root/"var/lib/az-hub-schedules/tasks.db")
        try:
            rows = db.execute("SELECT * FROM notice_queue").fetchall()
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0][:2], (42,"created"))
            self.assertNotIn("secret-test", str(rows))
        finally:
            db.close()

    def test_attach_preserves_page_and_delete_verifies_key(self):
        original = hub.request(self.root,"show",self.key)
        before = original["profiles"][0]["ref"]
        grant = {"token":"secret-test","items":[{"ref":before}]}
        hub.save(self.path,{self.key:dict(refs=[before], public=[before],description="note",share=grant)})
        arg = json.dumps(["alex","vless","0","default",""])
        with patch.object(worker,"issue",self.issue), patch.object(worker,"delivery") as deliver:
            self.assertNotIn("delivery", self.apply("profile-attach",arg))
            deliver.assert_not_called()
        group = hub.load(self.path)[self.key]
        self.assertEqual(len(group["refs"]),2)
        self.assertEqual(group["client_id"], original["client_id"])
        self.assertEqual(group["share"],grant)
        self.assertEqual(group["connections"], {"vless": {"vpn": False}})
        target = json.dumps(["alex","vless"])
        ticket = self.call("profile-delete",target)["confirm"]
        self.state.write_text(self.state.read_text().replace("personal","replacement"))
        with patch.object(hub.access_module(),"remove_one") as remove:
            with self.assertRaises(ValueError):
                self.call("profile-delete",target,ticket)
            remove.assert_not_called()
        self.state.write_text(self.state.read_text().replace("replacement","personal"))
        with patch.object(hub.access_module(),"remove_one", side_effect=lambda *a:self.state.write_text('{"users":{}}')):
            self.apply("profile-delete",target)
        group = hub.load(self.path)[self.key]
        self.assertEqual(group["refs"],[before])
        self.assertEqual(group["client_id"], original["client_id"])
        self.assertEqual(group["share"],grant)
        self.assertEqual(group["description"],"note")

    def test_no_delivery_after_revocation(self):
        def revoked(*args):
            self.env.write_text("AWG_BOT_ADMINS=42\n")
            return {"happ":"secret-test"}
        with patch.object(worker,"issue",self.issue), patch.object(worker,"delivery",revoked):
            with self.assertRaises(PermissionError):
                self.apply("profile-new",json.dumps(["bob","vless","0","default","1"]))
        self.assertEqual(self.seen,["bob"])
        self.assertTrue(next(iter(hub.load(self.path).values()))["temporary"])

    def test_refuse_incomplete_stock_pair(self):
        with self.assertRaises(ValueError):
            self.call("profile-delete",json.dumps(["alex","vanilla"]))

    def test_missing_receipt_cannot_attach_or_send(self):
        def wrong(*args):
            self.issue(*args)
            return "b"*64
        with patch.object(worker,"issue",wrong), patch.object(worker,"delivery") as deliver:
            with self.assertRaises(ValueError):
                self.apply("profile-attach",json.dumps(["alex","vless","0","default",""]))
            deliver.assert_not_called()
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
