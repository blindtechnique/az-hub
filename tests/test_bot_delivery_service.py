"""Narrow delivery socket, using the actual CLI grant/resolution code on disposable keys."""
import asyncio
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import test_hub_share as fixture

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bot"))
import az_bot_delivery as worker
import aiogram_stub
aiogram_stub.install()
import registry_reader


class Delivery(unittest.TestCase):
    # Reuse the stock WG fixture, without inheriting the entire grant test suite.
    put = fixture.Grants.put
    cards = fixture.Grants.cards
    call = fixture.Grants.call
    apply = fixture.Grants.apply
    issue = fixture.Grants.issue
    get = fixture.Grants.get
    page = fixture.Grants.page

    def setUp(self):
        fixture.Grants.setUp(self)
        self.acl = self.put("opt/antizapret-awg/bot.env", "AWG_BOT_ADMINS=42,43\n")
        self.acl.chmod(0o600)
        self.short = self.call("show")["profiles"][0]["ref"][:20]

    def rpc(self, op, arg="", token="", actor=43, key=None):
        data = dict(op=op, actor=actor, key=self.id if key is None else key, arg=arg, confirm=token)
        result = worker.respond(self.root, json.dumps(data).encode())
        return result.get("payload", result)

    def test_actual_page_preview_is_label_only_and_cannot_issue_or_revive_a_link(self):
        token = self.issue()
        data = self.rpc("options", "preview")
        self.assertIn("WireGuard · AntiZapret", str(data["summary"]))
        self.assertIn("Скачивание файлов · .conf", data["summary"])
        self.assertIn("Полный VPN · нет", data["summary"])
        for secret in (self.pub, "PrivateKey", token, self.page(token)["bundles"][0]["file"], self.short):
            self.assertNotIn(secret, str(data))
        self.assertNotIn("options", data)
        self.assertEqual(self.call("link")["url"].split("/")[-1], token)
        with self.assertRaises(PermissionError):
            self.rpc("options", "preview", actor=999)
        with self.assertRaises(ValueError):
            self.rpc("options", "preview-extra")
        self.apply("unshare")
        self.assertFalse(self.rpc("options", "preview")["shared"])
        self.assertFalse(self.call("options")["shared"])

    def test_proxy_page_needs_manager_including_recheck_before_save(self):
        with patch.object(worker.az_share, "proxy_rights", return_value=(True, False, "live")):
            with self.assertRaises(PermissionError):
                self.rpc("share", "card")
            plan = self.rpc("share", "card", actor=42)
            with patch.object(worker, "manager", side_effect=([42], [42], PermissionError)):
                with self.assertRaises(PermissionError):
                    self.rpc("share", "card", plan["confirm"], actor=42)
            self.assertFalse(self.rpc("options")["shared"])
            ticket = self.rpc("share", "card", actor=42)["confirm"]
            url = self.rpc("share", "card", ticket, actor=42)["url"]
        with patch.object(worker.az_share, "proxy_rights", return_value=(True, True, "live")):
            with self.assertRaises(PermissionError):
                self.rpc("link")
            self.assertEqual(self.rpc("link", actor=42)["url"], url)
        with patch.object(worker.az_share, "proxy_rights", side_effect=ValueError):
            self.assertTrue(self.rpc("unshare", token=self.rpc("unshare")["confirm"])["saved"])

    def assert_router_export(self, card, label, expected):
        import az_console_files as console

        def choose(_, options, *args):
            self.assertEqual(options.count(label), 1)
            return options.index(label) + 1

        with patch.object(console.ui, "choose", side_effect=choose), patch.object(console, "output") as send:
            console.local_file(self.root, card, card["profiles"][0])
            send.assert_called_once()
            self.assertEqual(send.call_args.args[2:], expected)

    def test_keenetic_udp_copies_only_the_authorized_antizapret_profile(self):
        import az_console_files as console
        index = self.put("etc/openvpn/easyrsa3/pki/index.txt","V\t20990101000000Z\t\t01\tunknown\t/CN=alex\n")
        ca = index.with_name("ca.crt")
        cakey, key = self.root/"cakey", self.root/"key"
        req = ["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=alex"]
        fixture.ssl(*req[:-1],"/CN=Test CA","-x509","-keyout",cakey,"-out",ca,"-days","1")
        csr = fixture.ssl(*req,"-keyout",key)
        cert = fixture.ssl("x509","-req","-CA",ca,"-CAkey",cakey,"-set_serial","1","-days","1",data=csr)
        config = ("client\ndev tun\nremote example.test 50443 udp4\nremote example.test 504 udp4\n"
                  'setenv FRIENDLY_NAME "AntiZapret example.test UDP [alex]"\n'
                  f"<ca>\n{ca.read_text()}</ca>\n<cert>\n{cert.decode()}</cert>\n<key>\n{key.read_text()}</key>\n")
        mixed = config.replace(" UDP [", " [").replace("setenv", "remote example.test 504 tcp4\nsetenv")
        folder = "root/antizapret/client/openvpn/"
        source = self.put(folder+"antizapret/antizapret-alex-(example.test).ovpn", mixed)
        self.put(folder+"vpn/vpn-alex.ovpn", mixed.replace("example.test", "vpn.test"))
        self.id = next(c["id"] for c in self.cards() if c["profiles"][0]["service"] == "ovpn")
        token = self.issue()
        initial = self.page(token)["bundles"]
        self.assertTrue(all("keenetic" not in b for b in initial))
        udp = self.put(folder+"antizapret-udp/antizapret-alex-(example.test)-udp.ovpn",config)
        items = {b["mode"]:b for b in self.page(token)["bundles"]}
        self.assertNotIn("keenetic", items["vpn"])
        self.assertEqual(self.get(items["vpn"]["file"])[1],mixed.replace("example.test", "vpn.test").encode())
        link = items["az"]["keenetic"]
        expected = "pull-filter ignore block-outside-dns\nroute 1.1.1.1\nroute 8.8.8.8\n"+config
        self.assertEqual(self.get(link),("az-ovpn-alex-keenetic-udp.ovpn",expected.encode()))
        item, = self.rpc("files","ovpn:keenetic",key="alex")["files"]
        self.assertEqual(item,dict(mode="az",fmt="ovpn",keenetic=True,text=expected))
        self.assertEqual(len(self.rpc("files","ovpn",key="alex")["files"]),2)
        card = self.call("show")
        with patch.object(console.ui,"choose",return_value=2), patch.object(console,"output") as send:
            console.local_file(self.root,card,card["profiles"][0])
            self.assertEqual(send.call_args.args[2:], self.get(link))
        self.assertEqual(set(items["az"]["routers"]), {"mikrotik", "openwrt"})
        self.put("root/antizapret/setup", "ALTERNATIVE_CLIENT_IP=y\nALTERNATIVE_FAKE_IP=y\n")
        routes = ("route 0.0.0.0 128.0.0.0 net_gateway\nroute 128.0.0.0 128.0.0.0 net_gateway\n"
                  "route 172.29.0.1 255.255.255.255\nroute 172.29.16.1 255.255.255.255\n"
                  "route 198.18.0.0 255.254.0.0\nroute 198.51.100.0 255.255.255.0\n")
        table = self.put("root/antizapret/result/tp-link-openvpn-routes.txt", routes)
        self.put(folder+"vpn-udp/vpn-alex-udp.ovpn",config.replace("example.test", "vpn.test"))
        by_mode = {b["mode"]:b for b in self.page(token)["bundles"]}
        for vendor, title in worker.az_router.VENDORS.items():
            reply = self.rpc("files","ovpn:"+vendor,key="alex")["files"]
            self.assertCountEqual([row["mode"] for row in reply], ["az", "vpn"])
            for record in reply:
                mode = record["mode"]
                name, raw = self.get(by_mode[mode]["routers"][vendor])
                self.assertEqual(record["text"].encode(), raw)
                self.assertTrue(name.endswith(f"-{vendor}-udp.ovpn"))
                self.assertNotIn(b"tcp4", raw)
                self.assertEqual(raw.split(b"<ca>")[1],config.encode().split(b"<ca>")[1])
                self.assertEqual(b"net_gateway" in raw, vendor=="tplink" and mode=="az")
                if vendor == "mikrotik":
                    self.assertEqual(raw.count(b"remote "), 1)
                    self.assertTrue(raw.startswith(b"proto udp\nremote "))
                if vendor == "openwrt":
                    self.assertTrue(raw.startswith(b"pull-filter ignore block-outside-dns"))
                label = f"{title} · OpenVPN · {worker.az_share.MODES[mode]} UDP"
                self.assert_router_export(card, label, (name, raw))
        tp = by_mode["az"]["routers"]["tplink"]
        self.assertTrue(self.get(tp)[1].startswith(routes.encode()))
        for invalid in (routes+"up /bin/false\n",routes.replace("172.29.","10.29."),routes+"route 0.0.0.0 0.0.0.0\n"):
            table.write_text(invalid)
            self.assertIsNone(self.get(tp))
            self.assertIsNotNone(self.get(link))
        table.write_text(routes)
        self.assertEqual(source.read_text(),mixed)
        self.assertEqual(udp.read_text(),config)
        for wrong in (mixed, config.replace("50443", "443"), config.replace("udp4", "tcp4"),
                      config.replace("PRIVATE KEY", "ANOTHER KEY"), "route-nopull\n"+config):
            udp.write_text(wrong)
            self.assertIsNone(self.get(link))
            self.assertTrue(all(self.get(t) is None for t in by_mode["az"]["routers"].values()))
            self.assertEqual(next(b for b in self.page(token)["bundles"] if b["mode"]=="az"),
                             next(b for b in initial if b["mode"]=="az"))
            self.assertEqual(self.get(items["az"]["file"])[1],mixed.encode())
        with self.assertRaisesRegex(ValueError, "UDP"):
            self.rpc("files","ovpn:keenetic",key="alex")
        udp.write_text(config)
        groups = worker.hub.load(self.root / worker.hub.STORE)
        card = next(g for g in groups.values() if g.get("share",{}).get("token") == token)
        card["access"] = dict(until=0, paused=False, disabled_modes=["az"])
        self.assertIsNone(worker.az_share.resolve(self.root,link,groups=groups))
        self.assertIsNotNone(worker.az_share.resolve(self.root,items["vpn"]["file"],groups=groups))
        card["access"] = dict(until=0, paused=True)
        with self.assertRaises(ValueError):
            worker.az_share.resolve(self.root,link,groups=groups)
        with self.assertRaises(ValueError):
            self.rpc("files","vanilla:keenetic",key="alex")
        self.apply("unshare")
        self.assertIsNone(self.get(link))
        self.assertIsNone(self.get(items["az"]["file"]))

    def test_router_only_after_explicit_grant_and_never_full(self):
        token = self.issue()
        before = self.page(token)["bundles"]
        did = self.apply("device-add","Дом")["device"]
        name = "azd"+did
        index = self.put("etc/openvpn/easyrsa3/pki/index.txt",
                         "V\t20990101000000Z\t\t01\tunknown\t/CN="+name+"\n")
        ca = index.with_name("ca.crt")
        cakey, private = self.root/"cakey", self.root/"private"
        req = ["req","-new","-newkey","rsa:2048","-nodes","-subj"]
        fixture.ssl(*req,"/CN=Test CA","-x509","-keyout",cakey,"-out",ca,"-days","1")
        csr = fixture.ssl(*req,"/CN="+name,"-keyout",private)
        cert = fixture.ssl("x509","-req","-CA",ca,"-CAkey",cakey,"-set_serial","1","-days","1",data=csr)
        config = ("client\ndev tun\nremote example.test 50443 udp4\n"
                  f"<ca>\n{ca.read_text()}</ca>\n<cert>\n{cert.decode()}</cert>\n<key>\n{private.read_text()}</key>\n")
        for mode, suffix in (("antizapret",""), ("antizapret","-udp"), ("vpn","")):
            self.put(f"root/antizapret/client/openvpn/{mode}{suffix}/{mode}-{name}{suffix}.ovpn",config)
        ref, = [r["ref"] for c in self.cards() for r in c["profiles"] if r["name"] == name]
        path = self.root/worker.hub.STORE
        groups = worker.hub.load(path)
        group = groups[self.id]
        group["devices"][did]["refs"].append(ref)
        group["refs"].append(ref)
        worker.hub.save(path, groups)
        self.assertEqual(self.page(token)["bundles"], before)
        options = self.rpc("options")["options"]
        choice, = [k for k,label in options.items() if "Дом" in label]
        self.assertNotIn(name, options[choice])
        self.assertIn("AntiZapret", options[choice])
        self.apply("share-keep", ",".join(options))
        bundles = self.page(token)["bundles"]
        item, = [b for b in bundles if b["format"] == "keenetic"]
        self.assertNotIn("file", item)
        self.assertEqual(item["mode"],"az")
        self.assertEqual(len(bundles),len(before)+1)
        self.assertTrue(self.get(item["keenetic"])[1].endswith(config.encode()))
        self.assertEqual(set(item["routers"]), {"mikrotik", "openwrt"})
        for value in item["routers"].values():
            self.assertIn(b"remote ",self.get(value)[1])
        groups = worker.hub.load(path)
        groups[self.id]["access"] = dict(until=0, paused=False, disabled_modes=["az"])
        self.assertIsNone(worker.az_share.resolve(self.root,item["keenetic"],groups=groups))
        self.apply("share-keep", ",".join(k for k in options if k != choice))
        self.assertIsNone(self.get(item["keenetic"]))
        self.assertTrue(all(self.get(value) is None for value in item["routers"].values()))
        self.assertEqual(self.page(token)["bundles"], before)

    def router_fixture(self, version="wg", full=False):
        fields = "Address = 10.77.0.2/32\nDNS = 10.77.0.1, 10.77.0.1\nMTU = 1372\n"
        if version != "wg":
            fields += "Jc = 5\nJmin = 15\nJmax = 90\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\nI1 = <b 0xbeef>\n"
        if version in ("2.0", "3.1"):
            fields += "S3 = 0\nS4 = 5\n"
        if version == "3.1":
            fields += "RandomTrailers = on\nDisableCookies = on\n"
        routes = "0.0.0.0/0, ::/0" if full else "10.77.0.0/24, 10.77.0.1/32, 198.18.0.0/15"
        return self.raw.replace("[Peer]", fields+"\n[Peer]\nEndpoint = example.org:443\nPublicKey = "+self.pub
                                +"\nPresharedKey = "+self.pub).replace("10.29.0.0/16",routes)

    def test_keenetic_wg_and_stock_awg_permissions(self):
        wg, am = self.router_fixture(), self.router_fixture("1.5")
        self.wg.write_text(wg)
        stock = self.put("root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf", am)
        token = self.issue()
        grants = self.page(token)["bundles"]
        self.assertEqual({b["routerWG"] for b in grants}, {"wg","1.5"})
        files = self.rpc("files","vanilla:keenetic", key="alex")["files"]
        for bundle in grants:
            kind = bundle["routerWG"]
            expected = wg if kind=="wg" else am
            self.assertEqual(self.get(bundle["file"])[1],expected.encode())
            fn, config = self.get(bundle["keenetic"])
            self.assertTrue(fn.endswith("-keenetic.conf"))
            self.assertEqual(config,expected.replace("10.77.0.1, 10.77.0.1","10.77.0.1").encode())
            self.assertIn(config.decode(), [f["text"] for f in files])
        ref = self.call("show")["profiles"][0]["ref"]
        self.apply("wg-policy",ref+":wg:on")
        wg_item, = self.page(token)["bundles"]
        self.assertEqual(wg_item["routerWG"],"wg")
        self.apply("wg-policy",ref+"::off")
        self.assertTrue(all(self.get(b["keenetic"]) is None for b in grants))
        self.assertEqual(self.rpc("files","vanilla:keenetic",key="alex")["files"], files)
        self.assertEqual((self.wg.read_text(),stock.read_text()),(wg,am))

    def test_tplink_routes_match_server_dns_and_network(self):
        for client, first in (("n","10"), ("y","172")):
            for fake,prefix in (("n",first+".30"),("y","198.18")):
                setup = f"ALTERNATIVE_CLIENT_IP={client}\nALTERNATIVE_FAKE_IP={fake}\nCLIENT_IP=\nFAKE_IP=\n"
                self.put("root/antizapret/setup", setup)
                server = self.put("etc/openvpn/server/antizapret-udp.conf",
                                  f'server {first}.29.0.0 255.255.248.0\npush "dhcp-option DNS {first}.29.0.1"\n')
                routes = worker.az_router.tplink_routes(self.root,worker.az_share.read)
                self.assertEqual(routes[2:], [f"route {first}.29.0.0 255.255.0.0",
                                              f"route {prefix}.0.0 255.254.0.0"])
                server.write_text(server.read_text().replace(".29.0.1", ".29.0.2"))
                with self.assertRaises(ValueError):
                    worker.az_router.tplink_routes(self.root,worker.az_share.read)

    def test_router_services_read_only_required_route_files(self):
        repo = Path(__file__).resolve().parents[1]
        for service in ("vless/page_setup.py","vless/units.py","overlay/systemd/az-hub-delivery@.service"):
            text = (repo/service).read_text()
            self.assertIn("ProtectHome=tmpfs",text)
            self.assertIn("BindReadOnlyPaths=-/root/antizapret/setup -/root/antizapret/result/mikrotik-wireguard-routes.txt -/root/antizapret/result/tp-link-openvpn-routes.txt",text.splitlines())
            self.assertNotRegex(text,r"(?m)^BindReadOnlyPaths=.*?/root/antizapret/result/?(?: |$)")

    def test_router_mikrotik_table_bound_to_split_profile(self):
        import az_console_files as console
        self.wg.write_text(self.router_fixture())
        token = self.issue()
        text = '/ip route add dst-address=198.18.0.0/15 gateway=10.77.0.1 distance=1 comment="antizapret-wireguard"\n'
        table = self.put("root/antizapret/result/mikrotik-wireguard-routes.txt", text)
        bundle, = self.page(token)["bundles"]
        link = bundle["routers"]["mikrotik-routes"]
        expected = ("az-wg-alex-mikrotik-routes.txt", text.encode())
        self.assertEqual(self.get(link), expected)
        self.assertEqual(fixture.Grants.http_status(self,link,"GET"),200)
        wg, routes = self.rpc("files","vanilla:mikrotik",key="alex")["files"]
        self.assertEqual(routes,dict(fmt="routes",mode="az",text=text))
        from types import SimpleNamespace
        import profile_files
        docs = []
        async def send(chat, path, *, caption):
            docs.append((path.name,path.read_bytes()))
        delivery = SimpleNamespace(is_admin=lambda uid: uid == 43, bot=SimpleNamespace(send_document=send))
        with patch.object(profile_files,"FSInputFile",Path):
            asyncio.run(profile_files.ProfileDelivery.send_created_files(delivery,43,"vanilla","alex",[wg,routes]))
        self.assertEqual(docs[1],expected)
        card = self.call("show")
        def select(_, choices, *args):
            return next(i for i,v in enumerate(choices,1) if "маршруты .txt" in v)
        with patch.object(console.ui,"choose",side_effect=select), patch.object(console,"output") as send:
            console.local_file(self.root,card,card["profiles"][0])
            self.assertEqual(send.call_args.args[2:],expected)
        for bad in (text+"# extra\n",text.replace("198.18","198.20"),text.replace(".0.1 ", ".0.3 "),text*2):
            table.write_text(bad)
            self.assertIsNone(self.get(link))
            self.assertEqual(self.get(bundle["routers"]["mikrotik"])[1],wg["text"].encode())
        table.write_text(text)
        self.apply("wg-policy",card["profiles"][0]["ref"]+"::off")
        self.assertIsNone(self.get(link))
        self.assertEqual(fixture.Grants.http_status(self,link,"GET"),404)

    def test_vendor_wg_permissions_and_original_files(self):
        self.wg.write_text(self.router_fixture())
        am = self.put("root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf", self.router_fixture("1.5"))
        originals = self.wg.read_bytes(), am.read_bytes()
        token = self.issue()
        grants = {b["format"]:b for b in self.page(token)["bundles"]}
        self.assertEqual(set(grants["wg"]["routers"]), {"openwrt","mikrotik","tplink"})
        self.assertEqual(set(grants["am"]["routers"]), {"openwrt"})
        card = self.call("show")
        for vendor,title in worker.az_router.VENDORS.items():
            reply = self.rpc("files","vanilla:"+vendor,key="alex")["files"]
            self.assertCountEqual([row["fmt"] for row in reply], ["wg", "am"] if vendor == "openwrt" else ["wg"])
            for record in reply:
                fmt = record["fmt"]
                name, raw = self.get(grants[fmt]["routers"][vendor])
                self.assertEqual(raw,record["text"].encode())
                self.assertEqual(b"MTU =" in raw,vendor!="tplink")
                self.assertIn(b"PresharedKey =",raw)
                self.assertEqual(b"Jc =" in raw, fmt=="am")
                self.assertEqual(record["mode"], "az")
                proto = "WireGuard" if fmt == "wg" else "AmneziaWG 1.5"
                self.assert_router_export(card, f"{title} · {proto} · AntiZapret", (name, raw))
        self.assertEqual((self.wg.read_bytes(),am.read_bytes()),originals)
        forged = worker.hub.fingerprint("mikrotik", grants["am"]["file"])
        self.assertIsNone(self.get(forged))
        self.apply("wg-policy",card["profiles"][0]["ref"]+"::off")
        self.assertTrue(all(self.get(t) is None for b in grants.values() for t in b["routers"].values()))
        self.assertEqual(len(self.rpc("files","vanilla:openwrt",key="alex")["files"]),2)

    def test_router_layer_and_cli_preserve_server_config(self):
        import az_console_files as console
        for svc, iface, version in (("antizapret","antizapret-awg","2.0"), ("vpn31","vpn-awg31","3.1")):
            full = svc.startswith("vpn")
            raw = self.router_fixture(version, full)
            self.put(f"etc/amnezia/amneziawg/{iface}.conf", "[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
            path = self.put(f"opt/antizapret-awg/clients/{svc}/{svc}-alex-am.conf", raw)
            self.id = next(c["id"] for c in self.cards() if c["profiles"][0]["service"] == svc)
            result, = self.rpc("files",svc+":keenetic",key="alex")["files"]
            self.assertEqual(result["routerWG"],version)
            self.assertEqual(result["mode"],"vpn" if full else "az")
            self.assertNotIn("qr", result)
            token = self.issue()
            card = self.call("show")
            grant, = self.page(token)["bundles"]
            self.assertEqual(self.get(grant["keenetic"])[1],result["text"].encode())
            self.assertEqual(self.get(grant["file"])[1],raw.encode())
            self.assertEqual(set(grant["routers"]), {"openwrt"})
            wrt, = self.rpc("files",svc+":openwrt",key="alex")["files"]
            self.assertEqual((wrt["version"],wrt["mode"],wrt["text"]), (version,result["mode"],result["text"]))
            self.assertIn(version,wrt["firmware"])
            self.assertEqual(self.get(grant["routers"]["openwrt"])[1],wrt["text"].encode())
            def pick(_, options, *args):
                return next(i for i,v in enumerate(options,1) if "Netcraze" in v)
            with patch.object(console.ui,"choose",side_effect=pick), patch.object(console,"output") as send:
                console.local_file(self.root, card, card["profiles"][0])
                self.assertEqual(send.call_args.args[3],result["text"].encode())
            self.assertEqual(path.read_bytes(),raw.encode())
            path.write_text(raw + "# new\n")
            self.assertIsNone(self.get(grant["keenetic"]))

    def test_router_policy_disables_only_vendor_files_including_old_urls(self):
        self.wg.write_text(self.router_fixture())
        token = self.issue("card")
        grant, = self.page(token)["bundles"]
        self.assertTrue(self.call("show")["router_capable"])
        files = [grant["keenetic"], *grant["routers"].values()]
        self.assertTrue(all(self.get(f) for f in files))
        self.assertTrue(self.rpc("router-policy")["router_files"])
        plan = self.rpc("router-policy", "off")
        self.assertTrue(plan["follows_card"])
        self.assertTrue(self.rpc("router-policy", "off", plan["confirm"])["saved"])
        with self.assertRaises((FileNotFoundError, ValueError)):
            self.rpc("router-policy", "off", plan["confirm"])
        for url in files:
            self.assertIsNone(self.get(url))
        self.assertEqual(self.get(grant["file"])[1], self.wg.read_bytes())
        after, = self.page(token)["bundles"]
        self.assertFalse({"routers", "routerWG", "keenetic"} & after.keys())
        self.assertFalse(self.call("show")["router_files"])
        self.apply("router-policy", "on")
        self.assertEqual(self.page(token)["bundles"], [grant])

    def test_router_awg_device_explicit_grant_and_revoke(self):
        token = self.issue()
        before = self.page(token)["bundles"]
        did = self.apply("device-add","Дом")["device"]
        name = "azd"+did
        self.put("etc/amnezia/amneziawg/antizapret-awg.conf", "[Peer]\n# "+name+"\nPublicKey = "+self.pub+"\n")
        raw = self.router_fixture("2.0")
        conf = self.put(f"opt/antizapret-awg/clients/antizapret/antizapret-{name}-am.conf",raw)
        ref, = [r["ref"] for c in self.cards() for r in c["profiles"] if r["name"] == name]
        path = self.root/worker.hub.STORE
        groups = worker.hub.load(path)
        group = groups[self.id]
        group["devices"][did]["refs"].append(ref)
        group["refs"].append(ref)
        worker.hub.save(path, groups)
        self.assertEqual(self.page(token)["bundles"], before)
        options = self.rpc("options")["options"]
        choice, = [k for k,label in options.items() if "Дом" in label]
        self.apply("share-keep", ",".join(options))
        item, = [b for b in self.page(token)["bundles"] if b["format"]=="keenetic"]
        self.assertEqual(item["routerWG"],"2.0")
        self.assertNotIn("file", item)
        self.assertIn(b"10.77.0.1/32", self.get(item["keenetic"])[1])
        self.apply("share-keep", ",".join(k for k in options if k != choice))
        self.assertIsNone(self.get(item["keenetic"]))
        self.assertEqual(set(item["routers"]), {"openwrt"})
        self.assertIsNone(self.get(item["routers"]["openwrt"]))
        self.assertEqual(self.page(token)["bundles"],before)
        self.assertEqual(conf.read_text(),raw)
        self.apply("share-keep", "card")
        policy = self.rpc("router-policy")
        self.assertIn(choice, policy["router_options"])
        self.assertEqual(policy["router_selected"], [])
        self.assertEqual(self.page(token)["bundles"],before)
        with self.assertRaises(ValueError):
            self.call("router-policy", "on:"+"a"*20)
        self.apply("router-policy", "on:"+choice)
        one, = [b for b in self.page(token)["bundles"] if b["format"]=="keenetic"]
        self.assertTrue(self.get(one["keenetic"]))
        self.apply("router-policy", "off")
        self.assertIsNone(self.get(one["keenetic"]))
        self.apply("router-policy", "on")
        self.assertEqual(self.page(token)["bundles"],before)

    def test_router_admin_document_and_caption(self):
        from types import SimpleNamespace
        import profile_files
        docs = []
        async def send(chat, path, *, caption):
            docs.append((chat, path.name, path.read_bytes(), caption))
        delivery = SimpleNamespace(is_admin=lambda uid: uid == 43, bot=SimpleNamespace(send_document=send))
        self.wg.write_text(self.router_fixture())
        files = self.rpc("files", "vanilla:keenetic", key="alex")["files"]
        with patch.object(profile_files, "FSInputFile", Path):
            asyncio.run(profile_files.ProfileDelivery.send_created_files(delivery, 43, "vanilla", "alex", files))
        doc, = docs
        self.assertEqual(doc[:3], (43, "az-alex-keenetic-wg.conf", files[0]["text"].encode()))
        self.assertIn("alex", doc[3])
        self.assertIn("Keenetic / Netcraze", doc[3])
        self.assertNotIn("PrivateKey", doc[3])

        for vendor, title in worker.az_router.VENDORS.items():
            docs.clear()
            files = self.rpc("files", "vanilla:"+vendor, key="alex")["files"]
            with patch.object(profile_files, "FSInputFile", Path):
                asyncio.run(profile_files.ProfileDelivery.send_created_files(delivery, 43, "vanilla", "alex", files))
            doc, = docs
            self.assertEqual(doc[:3], (43, f"az-alex-{vendor}-wg.conf", files[0]["text"].encode()))
            self.assertIn(title,doc[3])
            self.assertNotIn("PrivateKey",doc[3])

    def test_router_generated_awg_parameters_round_trip(self):
        import importlib
        with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "overlay/obfuscation"), *sys.path]):
            import awg_obfuscate, awg3_obfuscate
        parse = importlib.import_module("awg-export").parse_conf
        for mod, version, settings in ((awg_obfuscate, "2.0", {}),
                                       (awg3_obfuscate, "3.1", dict(random_trailers="on", disable_cookies="on"))):
            with self.subTest(version=version):
                block = mod.to_interface_block(mod.generate(**settings))
                raw = self.router_fixture().replace("[Peer]", block+"\n[Peer]")
                result, out = worker.az_share.router_wg({"version":version}, "awg", "az", raw.encode())
                self.assertEqual(result,version)
                self.assertEqual(parse(raw)["peer"],parse(out.decode())["peer"])
                self.assertIn(block, out.decode())

    def test_router_invalid_input_preserves_original(self):
        for raw in (self.router_fixture().replace("10.77.0.1,", "10.78.0.1,"),
                    self.router_fixture()+"PostUp = something\n",self.router_fixture("2.0")):
            self.wg.write_text(raw)
            grant, = self.page(self.issue())["bundles"]
            self.assertNotIn("keenetic", grant)
            self.assertEqual(self.get(grant["file"])[1],raw.encode())

    def test_mobile_copy_export_and_original_grant(self):
        import az_console_files as console
        import az_bot_reader as reader
        import importlib
        exporter = importlib.import_module("awg-export")
        self.put("etc/amnezia/amneziawg/obfuscation3.env", "AWG_RandomTrailers=on\n")
        for svc, iface, version in (("antizapret", "antizapret-awg", "2.0"),
                                    ("antizapret3", "antizapret-awg3", "3.1"),
                                    ("antizapret31", "az-awg31", "3.1")):
            with self.subTest(svc=svc):
                self.put(f"etc/amnezia/amneziawg/{iface}.conf", "[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
                raw = self.raw.replace("[Peer]", "Address = 10.1.0.2/32\nDNS = 10.1.0.1\nMTU = 1380\n"
                                       "Jc = 4\n[Peer]\nEndpoint = example.org:443\nPersistentKeepalive = 15\nPublicKey = "+self.pub)
                conf = self.put(f"opt/antizapret-awg/clients/{svc}/{svc}-alex-am.conf", raw)
                self.id = next(c["id"] for c in self.cards() if c["profiles"][0]["service"] == svc)
                token = self.issue()
                grant = self.page(token)["bundles"][0]["file"]
                before = self.get(grant)
                card = self.call("show")
                self.assertEqual(reader.card_view(card)["profiles"][0]["version"], version)
                expected = raw.replace("MTU = 1380", "MTU = 1280")
                with patch.object(worker, "qr", return_value="cG5n") as qr:
                    item, = self.rpc("files", svc+":mobile", key="alex")["files"]
                    qr.assert_called_once_with(expected)
                self.assertTrue(item["mobile"])
                self.assertFalse(item["unchanged"])
                self.assertEqual(item["text"], expected)
                exporter.verify_uri(item["uri"], expected, "mobile")
                with patch.object(console.ui, "choose", return_value=1), patch.object(console, "output") as send:
                    console.local_file(self.root, card, card["profiles"][0], mobile=True)
                    self.assertTrue(send.call_args.args[2].endswith("-mobile.conf"))
                    self.assertEqual(send.call_args.args[3], expected.encode())
                self.assertEqual(self.rpc("files", svc, key="alex")["files"][0]["text"], raw)
                self.assertEqual(conf.read_text(), raw)
                self.assertEqual(self.get(grant), before)
                self.assertEqual(self.page(token)["bundles"][0]["file"], grant)
                conf.write_text(expected)
                same, = self.rpc("files", svc+":mobile", key="alex")["files"]
                self.assertTrue(same["unchanged"])
                self.assertEqual(same["text"], expected)

    def test_mobile_mtu_and_unsupported_services(self):
        raw = self.raw.replace("[Peer]", "[Peer]\nEndpoint = example.org:443\nPublicKey = "+self.pub).encode()
        copy = worker.az_share.mobile_copy
        self.assertEqual(copy(raw), raw.replace(b"[Interface]", b"[Interface]\nMTU = 1280"))
        self.assertEqual(copy(b"# preamble\n"+raw), b"# preamble\n"+copy(raw))
        for mtu in (b"1200", b"1280", b"1320", b"1380"):
            old = raw.replace(b"[Peer]", b"MTU = "+mtu+b"\n[Peer]").replace(b"\n", b"\r\n")
            self.assertEqual(copy(old), old.replace(b"MTU = "+mtu, b"MTU = "+str(min(1280, int(mtu))).encode()))
            self.assertEqual(copy(copy(old)), copy(old))
        for value in (b"MTU = 1380\nMTU = 1320", b"MTU = broken", b"MTU = 0", b"[Peer]"):
            with self.assertRaises(ValueError):
                copy(raw.replace(b"[Peer]", value+b"\n[Peer]"))
        for svc in ("vanilla:mobile", "ovpn:mobile", "vless:mobile", "vpn:mobile:mobile", "vpn:unknown"):
            with self.assertRaises(ValueError):
                self.rpc("files", svc, key="alex")
        self.put("etc/amnezia/amneziawg/obfuscation3.env", "AWG_RandomTrailers=off\n")
        self.put("etc/amnezia/amneziawg/antizapret-awg3.conf", "[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
        self.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf", raw.decode())
        with self.assertRaises(ValueError):
            self.rpc("files", "antizapret3:mobile", key="alex")

    def test_incy_update_has_one_actor_bound_confirmation_and_preserves_url(self):
        import test_incy
        lab = test_incy.Incy()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        self.root, self.id = lab.root, lab.lab.id
        self.put("opt/antizapret-awg/bot.env", "AWG_BOT_ADMINS=42,43\n").chmod(0o600)
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://example.org/connect")))
        self.put("etc/antizapret-vless/active.json", json.dumps({"boot":test_incy.feed.boot_id()}))
        lab.user.update(page_apps=["happ"], page_json=False)
        lab.build()
        key = self.issue(lab.awg+","+lab.az+":amnezia")
        ref = next(r["ref"] for r in self.call("show")["profiles"] if r.get("wg_delivery"))
        self.apply("wg-policy",ref+":amnezia:off")
        options = self.rpc("options")
        self.assertTrue(options["enable_incy"])
        self.assertTrue(options["incy_independent"])
        arg = ",".join(options["selected"])+":incy"
        plan = self.rpc("share",arg)
        self.assertTrue(plan["incy_independent"])
        self.assertNotIn(key, json.dumps([options,plan]))
        for op, token, actor in (("share-keep","keep_confirm",42), ("share","confirm",43)):
            with self.assertRaises(FileNotFoundError if actor == 42 else ValueError):
                self.rpc(op,arg,plan[token],actor)
            self.assertTrue(self.rpc("options")["enable_incy"])
            plan = self.rpc("share",arg)
        self.assertTrue(self.rpc("share-keep",arg,plan["keep_confirm"])["url"].endswith(key))
        with self.assertRaises(FileNotFoundError):
            self.rpc("share-keep",arg,plan["keep_confirm"])
        self.assertFalse(self.rpc("options")["enable_incy"])
        policy = self.rpc("wg-policy", ref[:20])
        self.assertEqual(set(policy["apps"]), {"amnezia", "incy"})
        self.assertFalse(policy["conf"])

        def landing():
            return json.loads(fixture.share.resolve(self.root, key, standalone=True)[1])

        before = landing()
        self.assertTrue(before["incyVless"])
        subscription = before["incy"]
        for bundle in before["bundles"]:
            self.assertFalse(bundle.get("file") or bundle.get("routers"))
        arg = ref[:20] + ":incy:off:v2"
        ticket = self.rpc("wg-policy", arg)["confirm"]
        self.assertEqual(landing(), before)
        self.rpc("wg-policy", arg, ticket)
        self.assertEqual(landing()["incy"], subscription)
        self.assertEqual(self.rpc("wg-policy", ref[:20])["apps"], ["incy"])
        arg = ref[:20] + ":amnezia:off:v2"
        self.rpc("wg-policy", arg, self.rpc("wg-policy", arg)["confirm"])
        self.assertNotIn("incy", landing())
        # A saved subscription still serves VLESS. Only the AWG grant was revoked.
        remaining = json.loads(fixture.share.resolve(self.root, subscription, standalone=True)[1])["profiles"]
        self.assertTrue(remaining)
        self.assertTrue(all("outbounds" in item and item.get("type") != "amneziawg" for item in remaining))

    def test_existing_link_and_mutually_exclusive_tickets(self):
        self.put("root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf", self.raw)
        opts = self.rpc("options")["options"]
        wg = next(k for k, label in opts.items() if "WireGuard" in label)
        old = self.issue(wg)
        original = self.page(old)["bundles"][0]["file"]
        self.assertTrue(self.rpc("link")["url"].endswith(old))
        retained = wg + ":retain"
        plan = self.rpc("share", retained)
        self.assertIn("summary", plan)
        self.assertTrue(self.rpc("share-keep", retained, plan["keep_confirm"])["url"].endswith(old))
        self.assertEqual(self.page(old)["bundles"][0]["file"], original)
        both = ",".join(opts)
        plan = self.rpc("share", both)
        self.assertNotEqual(plan["keep_confirm"], plan["confirm"])
        for op, arg, action in (("share-keep",both,"confirm"),("share",both,"keep_confirm"),
                                ("share-keep",wg,"keep_confirm")):
            with self.assertRaises(ValueError):
                self.rpc(op, arg, plan[action])
        self.assertEqual(len(self.page(old)["bundles"]), 1)
        self.assertTrue(self.rpc("share-keep", both, plan["keep_confirm"])["url"].endswith(old))
        self.assertEqual(len(self.page(old)["bundles"]), 2)
        with self.assertRaises(FileNotFoundError):
            self.rpc("share", both, plan["confirm"])
        self.assertIsNotNone(self.get(original))
        plan = self.rpc("share", wg)
        new = self.rpc("share", wg, plan["confirm"])["url"].split("/")[-1]
        self.assertIsNone(self.get(old))
        self.assertIsNone(self.get(original))
        self.assertEqual(len(self.page(new)["bundles"]), 1)
        self.rpc("unshare", token=self.rpc("unshare")["confirm"])
        self.assertIsNone(self.get(new))

    def test_admin_export_does_not_restore_restricted_file(self):
        old = self.issue()
        direct = self.page(old)["bundles"][0]["file"]
        self.assertTrue(self.rpc("wg-policy", self.short)["conf"])
        arg = self.short + "::off"
        saved = self.rpc("wg-policy", arg, self.rpc("wg-policy", arg)["confirm"])
        self.assertEqual(saved["wg_ref"], self.short)
        self.assertIsNone(self.get(direct))
        self.assertEqual(self.rpc("files", "vanilla", key="alex")["files"][0]["text"], self.raw)
        self.assertIsNone(self.get(direct))
        self.assertNotIn(self.raw, json.dumps(self.rpc("options")))

    def test_changed_credentials_and_revoked_admin(self):
        opts = next(iter(self.rpc("options")["options"]))
        ticket = self.rpc("share", opts)["confirm"]
        with self.assertRaises(FileNotFoundError):
            self.rpc("share", opts, ticket, actor=42)
        self.acl.write_text("AWG_BOT_ADMINS=42\n")
        with self.assertRaises(PermissionError):
            self.rpc("files", "vanilla", key="alex")
        self.acl.write_text("AWG_BOT_ADMINS=42,43\n")
        with self.assertRaises(PermissionError):
            self.rpc("share", opts, ticket)
        with patch.object(worker, "files", wraps=worker.files) as verified:
            def revoke(*args, **kwargs):
                self.acl.write_text("AWG_BOT_ADMINS=42\n")
                return dict(files=[{"text":"private"}])
            verified.side_effect = revoke
            with self.assertRaises(PermissionError):
                self.rpc("files", "vanilla", key="alex")
        self.acl.write_text("AWG_BOT_ADMINS=42,43\n")
        self.wg.write_text("bad key")
        with self.assertRaises(ValueError):
            self.rpc("files", "vanilla", key="alex")

    def test_description_stays_private_until_confirmed(self):
        old = self.issue()
        for op, value in (("describe", "private"), ("publish", ""), ("hide", "")):
            plan = self.rpc(op, value)
            self.assertNotIn("ref", plan["profiles"][0])
            self.rpc(op, value, plan["confirm"])
            self.assertEqual(self.page(old).get("description"), "private" if op=="publish" else None)

    def test_no_paths_commands_extra_flags_or_unbound_confirmations(self):
        for op, key, arg in (("export", "alex", '["--output","/tmp/x"]'),
                             ("subscriptions","alex",'["--page","both"]'),
                             ("files","../alex","vanilla"), ("files","alex","vless"),
                             ("export","--help","[]"), ("confirm","alex",""), ("rotate","alex","bad"),
                             ("prepare","alex","delete"), ("appearance","install","x"),
                             ("page-policy","alex","all:on"), ("share", self.id, "x"),
                             ("repair-quic",self.id,""), ("options",self.id,"anything")):
            with self.subTest(op=op), patch.object(worker.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    self.rpc(op, arg, key=key)
                run.assert_not_called()
        with self.assertRaises(ValueError):
            worker.decode(b'{"op":"export","op":"files","actor":42,"arg":"ovpn","key":"alex","confirm":""}')
        with self.assertRaises(ValueError):
            self.rpc("options", actor=True)

    def test_first_delivery_checks_creation_receipt_before_read(self):
        ref = "c"*64
        with patch.object(worker, "current", return_value=[dict(ref=ref)]), patch.object(worker, "vless") as cli:
            cli.return_value = {"happ":"url", "vpn":"extra"}
            with self.assertRaises(ValueError):
                self.rpc("first", "vless:"+"a"*20, key="alex")
            cli.assert_not_called()
            first = self.rpc("first", "vless:"+ref[:20], key="alex")
            self.assertEqual(set(first), {"happ","qr"})
            cli.assert_called_once_with("subscriptions", "alex", "--app", "happ", "--access", "az")

    def test_stale_replacement_and_expired_ticket(self):
        value = next(iter(self.rpc("options")["options"]))
        self.issue(value)
        stale = self.rpc("share", value)
        fresh = self.issue(value)
        with self.assertRaises(ValueError):
            self.rpc("share-keep", value, stale["keep_confirm"])
        plan = self.rpc("unshare")
        with patch("az_bot_limits.time.monotonic", return_value=10**11), self.assertRaises(PermissionError):
            self.rpc("unshare", token=plan["confirm"])
        self.assertTrue(self.rpc("link")["url"].endswith(fresh))

    def test_delivery_interrupted_between_parts_even_after_regrant(self):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        from bot_admins import Revoked

        def exchange(path, request, timeout):
            return worker.respond(self.root, json.dumps(request).encode())

        async def send():
            scope = registry_reader._delivery.set({})
            try:
                with patch.object(registry_reader, "exchange", exchange):
                    await asyncio.to_thread(registry_reader.deliver, 43, "files", "alex", "vanilla")
                    send_part = AsyncMock()
                    method = SimpleNamespace(chat_id=43, __api_method__="sendDocument")
                    await registry_reader.guard_delivery(send_part, None, method)
                    self.acl.write_text("AWG_BOT_ADMINS=42\n")
                    self.acl.write_text("AWG_BOT_ADMINS=42,43\n")
                    method.__api_method__ = "sendPhoto"
                    with self.assertRaises(Revoked):
                        await registry_reader.guard_delivery(send_part, None, method)
                    send_part.assert_awaited_once()
            finally:
                registry_reader._delivery.reset(scope)
        asyncio.run(send())

    def test_no_retry_or_local_export_if_service_is_down(self):
        with patch.object(registry_reader, "exchange", side_effect=OSError("secret")) as exchange, \
                patch.object(worker.subprocess, "run") as process:
            with self.assertRaises(ValueError) as error:
                registry_reader.deliver(43, "files", "alex", "vanilla")
            self.assertNotIn("secret", str(error.exception))
            exchange.assert_called_once()
            process.assert_not_called()

    def test_invalid_export_and_confirmation_payloads_fail_closed(self):
        for result in (None, [], "wrong-shape", True):
            with patch.object(worker, "vless", return_value=result) as cli:
                with self.assertRaises(ValueError):
                    worker.initial_vless("alex")
                cli.assert_called_once()
        for result in (None, {"ticket":"a"*32}, 22):
            with patch.object(worker, "vless", return_value=result) as cli:
                with self.assertRaises(ValueError):
                    worker.vless_change(self.root, 42, dict(op="rotate", key="alex", arg=""), "")
                self.assertEqual(cli.call_count, 1)
                self.assertEqual(cli.call_args.args[0], "prepare")

    def test_history_resolves_verified_profile_instead_of_username(self):
        import az_audit
        # The VLESS username here is exactly another, unrelated WG card's local key.
        user = dict(az="secret-one", vpn="secret-two", expires=0, token="secret-link")
        self.put("etc/antizapret-vless/state.json", json.dumps(dict(users={self.id: user})))
        other = next(r["id"] for r in self.cards() if r["id"] != self.id)
        with patch.object(worker, "vless", return_value="b" * 32):
            preview = self.rpc("renew", "7", key=self.id)
            self.rpc("renew", "7", preview["confirm"], key=self.id)
        self.assertEqual(az_audit.page(self.root, 0, self.id)["rows"], [])
        self.assertIn("Срок VLESS", az_audit.export(self.root, other, "7")["csv"])
        self.apply("merge", other)
        with patch.object(worker, "vless", return_value={"happ": "secret-happ"}):
            self.rpc("subscriptions", json.dumps(["--app","happ","--access","az"]), key=self.id)
        result = az_audit.export(self.root, self.id, "1")["csv"]
        self.assertIn("Выдача конфигурации", result)
        self.assertNotIn("secret", result)

    def test_vless_admin_file_and_subscription_are_separate(self):
        name = "test"
        with patch.object(worker, "current", return_value=[dict(ref="identity")]), \
                patch.object(worker, "vless") as cli:
            cli.return_value = {"happ":"test", "vpn":"unrequested", "private":"unused"}
            result = self.rpc("subscriptions", json.dumps(["--app","happ","--access","az"]), key=name)
            self.assertEqual(set(result), {"happ","_qr"})
            cli.return_value = {"outbounds":[]}
            for flag in worker.TRANSPORTS:
                args = [flag, "--file-app", "happ", "--mode", "vpn"]
                self.assertEqual(self.rpc("export", json.dumps(args), key=name), cli.return_value)
                cli.assert_called_with("export", name, *args)
            with patch.object(worker, "current", side_effect=[[dict(ref="a")],[dict(ref="b")]]):
                with self.assertRaises(ValueError):
                    self.rpc("export", "[]", key=name)

    def test_vless_native_apps_narrow_rpc(self):
        with patch.object(worker, "current", return_value=[dict(ref="identity")]), \
                patch.object(worker, "vless") as cli:
            for mode in ("az", "vpn", "both"):
                args = ["--app", "incy", "--access", mode]
                cli.return_value = {"incy": "https://example.test/one", "happ": "extra"}
                reply = self.rpc("subscriptions", json.dumps(args), key="alice")
                self.assertEqual(set(reply), {"incy", "_qr"})
                cli.assert_called_with("subscriptions", "alice", *args)
            for flag in worker.TRANSPORTS:
                for mode in ("az", "vpn"):
                    args = [flag, "--file-app", "amnezia", "--mode", mode]
                    cli.return_value = "vpn://one"
                    self.assertEqual(self.rpc("export", json.dumps(args), key="alice"), {"amnezia": "vpn://one"})
                    cli.assert_called_with("export", "alice", *args)
            for invalid in ("vless://wrong", "vpn://key\n", {"amnezia": "vpn://one"}, None):
                cli.return_value = invalid
                with self.assertRaises(ValueError):
                    self.rpc("export", json.dumps(args), key="alice")
            cli.reset_mock()
            for op, invalid_args in (("export", ["--tcp", "--file-app", "amnezia", "--mode", "both"]),
                                     ("export", ["--file-app", "amnezia", "--mode", "az"]),
                                     ("subscriptions", ["--app", "amnezia", "--access", "az"]),
                                     ("subscriptions", ["--app", "incy", "--access", "both", "--tcp"]),
                                     ("export", ["--tcp", "--file-app", "incy", "--mode", "az"])):
                with self.assertRaises(ValueError):
                    self.rpc(op, json.dumps(invalid_args), key="alice")
            with self.assertRaises(PermissionError):
                self.rpc("export", json.dumps(args), key="alice", actor=999)
            cli.assert_not_called()

    def test_vless_changes_validate_before_cli(self):
        bad = (("renew", "-1"), ("renew", "36501"), ("renew", "1\n"), ("renew", ""),
               ("quota", "2GB"), ("quota", "0.0001"), ("quota", "-1"), ("quota", str(2**33)),
               ("quota", "1,2.3"), ("reset-quota", "1"), ("transport", "vpn:edge:on"),
               ("transport", "all:chrome:off"), ("transport", "happ:custom:on"),
               ("transport", "singbox:default:on"), ("transport", "v2rayng:chrome:on:extra"),
               ("transport", "happ:edge:off\n"))
        with patch.object(worker,"vless") as cli:
            for op, arg in bad:
                with self.subTest(op=op, arg=arg), self.assertRaises(ValueError):
                    self.rpc(op, arg, key="alex")
            with self.assertRaises(PermissionError):
                self.rpc("quota", "1", key="alex", actor=999)
            cli.assert_not_called()

    def test_vless_changes_bound_to_exact_values_and_live_grant(self):
        with patch.object(worker, "vless", return_value="b"*32) as cli:
            ticket = self.rpc("quota", "0,5", key="alex")["confirm"]
            self.assertNotEqual(ticket, "b"*32)
            for op, key, arg in (("quota","alex","0"), ("quota","bob","0,5"),
                                 ("reset-quota","alex",""), ("renew","alex","1")):
                with self.assertRaises(ValueError):
                    self.rpc(op, arg, ticket, key=key)
            self.acl.write_text("AWG_BOT_ADMINS=42\n")
            with self.assertRaises(PermissionError):
                self.rpc("quota", "0,5", ticket, key="alex")
            self.acl.write_text("AWG_BOT_ADMINS=42,43\n")
            with self.assertRaises(PermissionError):
                self.rpc("quota", "0,5", ticket, key="alex")
            cli.assert_called_once_with("prepare", "quota", "alex", "43", "0,5")

    def test_vless_individual_changes_through_bridge(self):
        def exchange(path, request, timeout):
            self.assertEqual(path, registry_reader.DELIVERY_SOCKET)
            return worker.respond(self.root, json.dumps(request).encode())

        async def exercise():
            with patch.object(worker, "vless", return_value="b"*32) as cli, \
                    patch.object(registry_reader, "exchange", exchange):
                run = registry_reader.vless_delivery
                for op, value in (("renew","0"), ("renew","36500"), ("quota","0,5"), ("quota","1.125"),
                                  ("quota","0"), ("reset-quota",""), ("transport","happ:edge:off"),
                                  ("transport","vpn:ios:off"), ("transport","singbox:default"),
                                  ("transport","v2rayng:chrome:on")):
                    command = ("prepare", op, "alex", "43") + ((value,) if value else ())
                    nonce = await run(43, command)
                    cli.assert_called_with(*command)
                    self.assertLessEqual(len("vl:confirm:"+nonce),64)
                    with self.assertRaises(RuntimeError):
                        await run(42, ("confirm", nonce, "42"))
                    self.assertTrue((await run(43, ("confirm", nonce, "43")))["saved"])
                    cli.assert_called_with("confirm", "b"*32, "43")
                    with self.assertRaises(RuntimeError):
                        await run(43, ("confirm", nonce, "43"))
                nonce = await run(43, ("prepare", "renew", "alex", "43", "3"))
                registry_reader.cancel_vless(43)
                with self.assertRaises(RuntimeError):
                    await run(43, ("confirm", nonce, "43"))
        asyncio.run(exercise())

    def test_vless_policy_opaque_once_and_bound_to_actor(self):
        def exchange(path, request, timeout):
            self.assertEqual(path, registry_reader.DELIVERY_SOCKET)
            return worker.respond(self.root, json.dumps(request).encode())

        async def exercise():
            with patch.object(worker, "vless", return_value="b"*32) as cli, \
                    patch.object(registry_reader, "exchange", exchange):
                run = registry_reader.vless_delivery
                code = await run(43, ("prepare", "page-policy", "alex", "43", "happ:off"))
                self.assertNotEqual(code, "b"*32)
                with self.assertRaises(RuntimeError):
                    await run(42, ("confirm", code, "42"))
                with self.assertRaises(RuntimeError):
                    await run(43, ("confirm", "b"*32, "43"))
                await run(43, ("confirm", code, "43"))
                cli.assert_called_with("confirm", "b"*32, "43")
                with self.assertRaises(RuntimeError):
                    await run(43, ("confirm", code, "43"))
                self.assertEqual(cli.call_count, 2)
        asyncio.run(exercise())

    def test_safe_errors_only(self):
        message = "Введите цвет в формате #2563EB."
        with patch.object(worker, "respond", side_effect=ValueError(message)):
            self.assertEqual(worker.public_reply(self.root, b"{}"), {"error":"validation", "message":message})
        with patch.object(worker, "respond", side_effect=ValueError("private URL")):
            with self.assertRaises(ValueError):
                worker.public_reply(self.root, b"{}")

    def test_appearance_ticket_does_not_survive_regrant(self):
        roles = self.acl.with_name(".bot-superadmins.json")
        roles.write_text(json.dumps(dict(owner=42, ids=[43])))
        roles.chmod(0o600)
        with patch.object(worker.subprocess, "run") as run:
            run.return_value.stdout = b'{"revision":"original"}'
            token = self.rpc("appearance", key="heading", arg="Demo")["revision"]
            roles.unlink()
            replacement = roles.with_suffix(".new")
            replacement.write_text(json.dumps(dict(owner=42, ids=[43])))
            replacement.chmod(0o600)
            replacement.replace(roles)
            with self.assertRaises((ValueError, PermissionError)):
                self.rpc("appearance", key="heading", arg="Demo", token=token)
            self.assertEqual(run.call_count, 1)
            token = self.rpc("appearance", key="heading", arg="Demo")["revision"]
            run.return_value.stdout = b'{"ok":true}'
            self.assertTrue(self.rpc("appearance", key="heading", arg="Demo", token=token)["ok"])
            self.assertTrue(json.loads(run.call_args.kwargs["input"])["apply"])

    def test_appearance_is_manager_only(self):
        with patch.object(worker.subprocess, "run") as run:
            with self.assertRaises(PermissionError):
                self.rpc("appearance", key="")
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
