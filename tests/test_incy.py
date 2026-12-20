"""One live grant, not the union of all credentials on the same client card."""
import base64
import json
import socket
import sys
import threading
import time
import unittest
from unittest.mock import patch

import test_hub_share as lab
from test_amnezia_export import fetch
from test_vless import fixture
import az_clients as hub
import az_share as share
import feed
import manage as m


class Incy(unittest.TestCase):
    def setUp(self):
        self.lab = lab.Grants()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        self.root, self.put = self.lab.root, self.lab.put
        self.call, self.apply = self.lab.call, self.lab.apply
        self.put("etc/amnezia/amneziawg/obfuscation3.env", "AWG_RandomTrailers=on\n")
        self.put("etc/amnezia/amneziawg/antizapret-awg3.conf", "[Peer]\n# alex\nPublicKey = "+self.lab.pub+"\n")
        self.conf = self.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf",
                             self.lab.raw.replace("[Peer]", "RandomTrailers = on\n[Peer]"))
        self.lab.id = next(c["id"] for c in self.lab.cards() if c["id"] != self.lab.id)
        self.enterContext(patch("client_testa.new_initial", return_value=b"packet"))
        self.cfg = dict(fixture(), xhttp_port=24443, tls_port=8443)
        self.user = self.cfg["users"].pop("alice")
        self.cfg["users"]["alex"] = self.user
        arg = json.dumps(["alex","vless"])
        plan = self.call("attach",arg)
        self.build()
        self.call("attach",arg,plan["confirm"])
        opts = self.call("options")["options"]
        self.awg, = (k for k,v in opts.items() if "3.1" in v)
        self.both, = (k for k,v in opts.items() if "+" in v)
        self.az, = (k for k,v in opts.items() if v.endswith("VLESS · AntiZapret"))
        self.page = self.lab.issue(self.awg + "," + self.both)
        self.key = self.lab.page(self.page)["incy"]

    def build(self, extra=()):
        self.put("etc/antizapret-vless/state.json",json.dumps(self.cfg))
        raw = m.build(self.cfg, [self.cfg["fake"], *extra], None, verify=False)[m.FEED]
        self.file = self.put("etc/antizapret-vless/feed.json",raw.decode())
        return json.loads(raw)

    def profiles(self):
        name, raw = self.lab.get(self.key)
        self.assertEqual(name, "incy")
        self.assertNotIn(self.page.encode(),raw)
        return json.loads(raw)["profiles"]

    def test_exact_profiles_refresh_and_rotation(self):
        self.assertNotIn("PrivateKey", json.dumps(self.lab.page(self.page)))
        self.assertNotEqual(self.page,self.key)
        profiles = self.profiles()
        self.assertEqual(len(profiles),7)
        awg = profiles[-1]
        self.assertEqual(awg["type"], "amneziawg")
        self.assertEqual(base64.urlsafe_b64decode(awg["servers"][0]["config"]+"==="),self.conf.read_bytes())
        self.assertNotIn("203.0.113.1/32", str(profiles))
        data = self.build(["203.0.113.1/32"])
        group = next(g for g in data["groups"].values() if g["target"]=="happ" and g["scope"]=="both")
        self.assertEqual(self.profiles()[:-1], feed.render(data,group))
        self.assertEqual(str(self.profiles()).count("203.0.113.1/32"),3)
        selection = self.awg + "," + self.az
        self.call("share-keep",selection,self.call("share",selection)["keep_confirm"])
        self.assertEqual(len(self.profiles()),4)
        self.assertNotIn(self.user["vpn"],str(self.profiles()))
        self.lab.issue(self.awg)
        self.assertIsNone(self.lab.get(self.key))

    def test_modes_recheck_before_and_after_feed_rebuild(self):
        self.apply("access","mode-vpn-off")
        self.assertEqual(len(self.profiles()),1)
        m.project_access(self.cfg,self.root/hub.STORE)
        self.build()
        self.assertEqual(len(self.profiles()),4)
        self.assertNotIn(self.user["vpn"],str(self.profiles()))
        self.apply("access","mode-vpn-on")
        m.project_access(self.cfg,self.root/hub.STORE)
        self.build()
        self.assertEqual(len(self.profiles()),7)
        self.apply("access","pause")
        with self.assertRaises(ValueError):
            self.lab.get(self.key)
        self.apply("access","resume")
        self.assertEqual(len(self.profiles()),7)
        self.apply("unshare")
        self.assertIsNone(self.lab.get(self.key))

    def test_no_bypass_of_hwid_policy_identity_or_changed_conf(self):
        data = self.build()
        data["_bindings"] = {p:{"nonce":"a"*64} for p in data["groups"]}
        self.file.write_text(json.dumps(data))
        self.assertEqual(len(self.profiles()),1)
        self.assertFalse(self.lab.page(self.page)["incyVless"])
        data = self.build()
        for g in data["groups"].values():
            g["profiles"][0]["uid"]="wrong"
        self.file.write_text(json.dumps(data))
        self.assertEqual(len(self.profiles()),1)
        self.user["page_apps"]=["v2rayng"]
        self.build()
        self.assertEqual(len(self.profiles()),1)
        self.conf.write_text(self.lab.raw+"\n")
        self.assertIsNone(self.lab.get(self.key))
        self.assertNotIn("incy",self.lab.page(self.page))

    def test_standalone_readiness_cross_origin_and_file_policy(self):
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True,base="https://elsewhere.example/connect")))
        page = self.lab.issue(self.awg + "," + self.both)
        def resolve(token):
            return json.loads(share.resolve(self.root,token,standalone=True)[1])
        key = resolve(page)["incy"]
        self.assertIsNone(self.lab.get(key))
        self.assertEqual(share.resolve(self.root,key,standalone=True), ("retry", b""))
        self.put("etc/antizapret-vless/active.json",json.dumps({"boot":feed.boot_id()}))
        with patch.dict(sys.modules, {"feed": None}):
            self.assertTrue(resolve(page)["incyVless"])
        self.assertEqual(len(resolve(key)["profiles"]),7)
        vl, = [b for b in resolve(page)["bundles"] if "combined" in b]
        for k,v in vl["amneziaFiles"].items():
            self.assertRegex(k,"^[0-9a-f]{64}$")
            self.assertTrue(v.startswith("https://sub.example/az/"))
        ref, = (p["ref"] for p in self.call("show")["profiles"] if p["source"].startswith("awg"))
        self.apply("wg-policy",ref+":amnezia:off")
        self.assertEqual(len(resolve(key)["profiles"]),6)
        self.assertNotIn("incy",resolve(page))
        self.put("etc/antizapret-vless/pending.json","{}")
        self.assertEqual(share.resolve(self.root,key,standalone=True), ("retry", b""))

    def test_quota_and_expiry(self):
        path = self.root/hub.STORE
        groups = hub.load(path)
        g = groups[self.lab.id]
        g["budget"]=dict(limit=10240,used=824,marks={},vless={})
        g["access"]=dict(until=int(time.time())+600,paused=False)
        hub.save(path,groups)
        reply=json.loads(self.lab.get(self.key)[1])
        self.assertEqual(reply["usage"]["limit"],10240)
        self.assertEqual(reply["usage"]["down"],824)
        self.assertEqual(reply["expires"],g["access"]["until"])
        g["budget"]["used"]=10240
        hub.save(path,groups)
        with self.assertRaises(ValueError):
            self.lab.get(self.key)

    def test_http_and_head(self):
        original = share.resolve
        def respond(key,method):
            reader,writer = socket.socketpair()
            with reader, patch.object(sys,"path",list(sys.path)), patch.object(
                    share,"resolve",side_effect=lambda root,token,standalone: original(self.root,token,standalone)):
                worker=threading.Thread(target=feed.share_worker,args=(writer,))
                worker.start()
                headers,body=fetch({"_share_channel":reader},key,method)
                worker.join(5)
                self.assertFalse(worker.is_alive())
                return headers,body
        self.cfg["update_hours"] = 11
        self.build()
        headers,body=respond(self.key,"GET")
        self.assertIn(b"Profile-Update-Interval: 11",headers)
        self.assertIn(b"200 OK",headers)
        self.assertIn(b"application/json",headers)
        self.assertIn(b"private, no-store",headers)
        self.assertEqual(json.loads(body),self.profiles())
        head,empty=respond(self.key,"HEAD")
        self.assertEqual(empty,b"")
        self.assertIn(b"Content-Length: "+str(len(body)).encode(),head)
        self.assertIn(b"404",respond("f"*64,"GET")[0])
        self.put("etc/antizapret-vless/pending.json","{}")
        headers,body=respond(self.key,"GET")
        self.assertIn(b"503",headers)
        self.assertIn(b"Retry-After: 3",headers)
        self.assertEqual(body,b"")


if __name__ == "__main__":
    unittest.main()
