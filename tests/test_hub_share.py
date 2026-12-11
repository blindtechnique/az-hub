"""Disposable credentials only. Exercise the same registry used by the bot and CLI."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_clients as hub
import az_share as share


def ssl(*args, data=b""):
    return subprocess.run(["openssl", *map(str, args)], input=data, check=True, capture_output=True).stdout


class Grants(unittest.TestCase):
    def put(self, path, content):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf8")
        return p

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.put("etc/antizapret-vless/state.json",json.dumps(dict(base="https://example.org/az",users={})))
        self.put("etc/antizapret-vless/feed.json","{}")
        der = ssl("genpkey","-algorithm","X25519","-outform","DER")
        public = ssl("pkey","-inform","DER","-pubout","-outform","DER",data=der)
        self.pub = base64.b64encode(public[-32:]).decode()
        self.raw = ("[Interface]\nPrivateKey = "+base64.b64encode(der[-32:]).decode()+
                    "\n[Peer]\nAllowedIPs = 10.29.0.0/16\n")
        self.server = self.put("etc/wireguard/antizapret.conf","# Client = alex\n[Peer]\nPublicKey = "+self.pub+"\n")
        self.wg = self.put("root/antizapret/client/wireguard/antizapret/antizapret-alex-(host)-wg.conf",self.raw)
        self.id = self.cards()[0]["id"]

    def cards(self):
        return hub.request(self.root,"list")["clients"]

    def call(self,op,arg="",confirm=""):
        return hub.request(self.root,op,self.id,arg,confirm)

    def apply(self,op,arg=""):
        return self.call(op,arg,self.call(op,arg)["confirm"])

    def issue(self,keys=None):
        return self.apply("share",keys or ",".join(self.call("options")["options"]))["url"].split("/")[-1]

    def get(self,token):
        return share.resolve(self.root,token)

    def page(self,token):
        return json.loads(self.get(token)[1])

    def test_pause_keeps_original_page_and_download(self):
        token = self.issue()
        group = hub.load(self.root/hub.STORE)[self.id]
        download = next(iter(share.downloads(group["share"]["items"][0], False)))
        before = self.get(download)
        self.apply("access", "30")
        self.assertGreater(self.page(token)["bundles"][0]["expires"], 0)
        self.apply("access", "pause")
        for value in (token, download):
            with self.assertRaises(ValueError):
                self.get(value)
        self.apply("access", "resume")
        self.assertEqual(self.get(download), before)
        self.assertTrue(self.page(token)["bundles"])

    def test_attach_keeps_shared_scope_and_description(self):
        self.apply("describe","private")
        token = self.issue()
        before = self.page(token)
        arg = json.dumps(["alex","vanilla"])
        with self.assertRaises(ValueError):
            self.call("attach",arg)
        arg = json.dumps(["alex","vless"])
        plan = self.call("attach",arg)
        state = self.root / "etc/antizapret-vless/state.json"
        data = json.loads(state.read_bytes())
        data.setdefault("users",{})["alex"] = dict(az="a",vpn="b",expires=0)
        state.write_text(json.dumps(data))
        self.call("attach",arg,plan["confirm"])
        self.assertEqual(self.page(token),before)
        card, = self.cards()
        self.assertEqual(card["description"],"private")
        self.assertEqual(len(card["profiles"]),2)
        with self.assertRaises(ValueError):
            self.call("attach",arg,plan["confirm"])

    def test_selection_replacement_and_detach(self):
        self.put("root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf",self.raw)
        opts = self.call("options")["options"]
        self.assertEqual(len(opts),2)
        self.apply("describe","private")
        token = self.issue(next(k for k,v in opts.items() if "WireGuard" in v))
        page = self.page(token)
        self.assertNotIn("private",str(page))
        item, = page["bundles"]
        self.assertEqual(item["format"],"wg")
        file = item["file"]
        self.assertNotIn(token,str(self.cards()))
        self.assertEqual(self.get(file)[1],self.wg.read_bytes())
        self.assertTrue(self.call("link")["url"].endswith(token))
        self.apply("publish")
        self.assertEqual(self.page(token)["description"],"private")
        stale = self.call("unshare")["confirm"]
        newer = self.issue()
        self.assertIsNone(self.get(token))
        self.assertIsNone(self.get(file))
        with self.assertRaises(ValueError):
            self.call("unshare","",stale)
        self.assertEqual(len(self.page(newer)["bundles"]),2)
        self.put("etc/wireguard/vpn.conf",self.server.read_text())
        self.put("root/antizapret/client/wireguard/vpn/vpn-alex.conf",self.raw.replace("10.29.0.0/16","0.0.0.0/0"))
        self.assertEqual(len(self.page(newer)["bundles"]),2)
        self.apply("merge",next(c["id"] for c in self.cards() if c["id"]!=self.id))
        self.assertIsNone(self.get(newer))
        combined = self.issue()
        self.assertEqual(len(self.page(combined)["bundles"]),3)
        self.apply("detach",self.cards()[0]["profiles"][-1]["ref"])
        self.assertIsNone(self.get(combined))

    def test_changed_file_identity_and_revoke(self):
        original = self.wg.read_bytes()
        token = self.issue()
        file = self.page(token)["bundles"][0]["file"]
        self.wg.write_text(self.raw+"\n")
        self.assertIsNone(self.get(file))
        self.assertIsNone(self.get(token))
        self.wg.write_text(self.raw.replace("10.29.0.0/16","0.0.0.0/1,128.0.0.0/1"))
        self.assertFalse(self.call("options")["options"])
        self.wg.unlink()
        self.wg.symlink_to(self.put("other",self.raw))
        self.assertIsNone(self.get(file))
        self.wg.unlink()
        self.wg.write_bytes(original)
        old = self.server.read_bytes()
        self.server.write_text(self.server.read_text().replace(self.pub,"changed"))
        self.assertIsNone(self.get(file))
        self.server.write_bytes(old)
        self.apply("unshare")
        self.assertIsNone(self.get(file))
        self.assertIsNone(self.get(token))
        with self.assertRaises(ValueError):
            self.get("../etc/shadow")

    def test_revoke_missing_peer_before_restore(self):
        token = self.issue()
        saved = self.server.read_bytes()
        self.server.unlink()
        self.assertIsNone(self.get(token))
        self.apply("unshare")
        self.server.write_bytes(saved)
        self.assertIsNone(self.get(token))

    def test_awg_presets_and_expiry(self):
        self.put("etc/amnezia/amneziawg/obfuscation3.env","AWG_RandomTrailers=on\n")
        self.put("etc/amnezia/amneziawg/antizapret-awg3.conf","[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
        conf = self.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf",self.raw)
        self.id = next(c["id"] for c in self.cards() if c["id"]!=self.id)
        with patch("client_testa.new_initial",return_value=b"packet"):
            token = self.issue()
        item, = self.page(token)["bundles"]
        self.assertEqual(len(item["variants"]),3)
        # Simulate the old bot venv silently omitting QUIC. Keep every other grant.
        store = self.root / hub.STORE
        groups = hub.load(store)
        del groups[self.id]["share"]["items"][0]["variants"]["testa"]
        hub.save(store, groups)
        with patch("client_testa.new_initial",return_value=b"replacement"):
            self.assertEqual(hub.request(self.root,"repair-quic")["repaired"],1)
            saved = store.read_bytes()
            self.assertEqual(hub.request(self.root,"repair-quic")["repaired"],0)
            self.assertEqual(store.read_bytes(),saved)
        repaired, = self.page(token)["bundles"]
        self.assertEqual(repaired["file"],item["file"])
        for k in ("testb","testc"):
            self.assertEqual(repaired["variants"][k],item["variants"][k])
        item = repaired
        self.assertEqual(item["issued"], "default")
        for key, suffix in (("testa","quic"), ("testb","dns"), ("testc","random")):
            value = item["variants"][key]
            filename, raw = self.get(value)
            self.assertTrue(filename.endswith("-"+suffix+".conf"))
            self.assertIn(self.raw.splitlines()[1].encode(),raw)
            self.assertIn(b"AllowedIPs = 10.29.0.0/16",raw)
            self.assertEqual(self.get(value)[1],raw)
        self.assertEqual(conf.read_text(),self.raw)
        self.put("opt/antizapret-awg/expiry.tsv","alex\tantizapret3\t1\n")
        self.assertIsNone(self.get(token))
        self.assertIsNone(self.get(value))

    def test_amnezia_matches_each_selected_file(self):
        import importlib
        export = importlib.import_module("awg-export")
        self.put("etc/az-hub/page.json",json.dumps(dict(enabled=True,base="https://example.org/connect")))
        self.put("etc/amnezia/amneziawg/obfuscation3.env","AWG_RandomTrailers=on\n")
        self.put("etc/amnezia/amneziawg/antizapret-awg3.conf","[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
        text = self.raw.replace("[Peer]", "S3 = 15\nS4 = 20\nRandomTrailers = true\n[Peer]\nEndpoint = vpn.example:444\nPublicKey = "+self.pub)
        self.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf",text)
        self.id = next(c["id"] for c in self.cards() if c["id"]!=self.id)
        with patch("client_testa.new_initial",return_value=b"packet"):
            token = self.issue()
        def get(key):
            return share.resolve(self.root,key,standalone=True)
        page = get(token)[1]
        self.assertNotIn(b"vpn://",page)
        bundle, = json.loads(page)["bundles"]
        self.assertEqual(set(bundle["amnezia"]),{"","testa","testb","testc"})
        for preset,link in bundle["amnezia"].items():
            self.assertIsNone(self.get(link))
            uri = get(link)[1].decode()
            raw = get(bundle["variants"][preset] if preset else bundle["file"])[1]
            awg = export.decode_vpn_uri(uri)["containers"][0]["awg"]
            self.assertEqual(json.loads(awg["last_config"])["config"].encode(),raw)
        self.apply("unshare")
        self.assertIsNone(get(link))

    def test_openvpn_certificate_and_revocation(self):
        index = self.put("etc/openvpn/easyrsa3/pki/index.txt","V\t20990101000000Z\t\t01\tunknown\t/CN=alex\n")
        ca = index.with_name("ca.crt")
        cakey, key = self.root/"cakey", self.root/"key"
        req = ["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=alex"]
        ssl(*req[:-1],"/CN=Test CA","-x509","-keyout",cakey,"-out",ca,"-days","1")
        csr = ssl(*req,"-keyout",key)
        cert = ssl("x509","-req","-CA",ca,"-CAkey",cakey,"-set_serial","1","-days","1",data=csr)
        config = f"client\n<ca>\n{ca.read_text()}</ca>\n<cert>\n{cert.decode()}</cert>\n<key>\n{key.read_text()}</key>\n"
        path = self.put("root/antizapret/client/openvpn/antizapret/antizapret-alex.ovpn",config)
        self.id = next(c["id"] for c in self.cards() if c["id"]!=self.id)
        token = self.issue()
        file = self.page(token)["bundles"][0]["file"]
        self.assertEqual(self.get(file),("az-ovpn-alex.ovpn",path.read_bytes()))
        index.write_text(index.read_text().replace("V\t","R\t"))
        self.assertIsNone(self.get(token))
        self.assertIsNone(self.get(file))


if __name__ == "__main__":
    unittest.main()
