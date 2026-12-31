"""Application grants on newly issued profiles, not on discovery or migration."""
import json
import unittest
from unittest.mock import patch

import test_hub_share as share_lab
import test_bot_profiles_service as bot_lab
import az_clients as hub
import az_share as share
import az_bot_profiles as worker
import az_bot_files


class ProfileDefaults(unittest.TestCase):
    def setUp(self):
        lab = self.lab = share_lab.Grants()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        self.root = lab.root
        self.page = lab.put(share.PAGE, json.dumps(dict(enabled=True, base="https://example.org/connect")))
        self.enterContext(patch("client_testa.new_initial", return_value=b"packet"))

    def new_awg(self):
        lab = self.lab
        lab.put("etc/amnezia/amneziawg/obfuscation3.env", "AWG_RandomTrailers=on\n")
        lab.put("etc/amnezia/amneziawg/antizapret-awg3.conf", "[Peer]\n# alex\nPublicKey = "+lab.pub+"\n")
        text = lab.raw.replace("[Peer]", "S3 = 15\nS4 = 20\nRandomTrailers = true\n[Peer]\n"
                               "Endpoint = vpn.example:444\nPublicKey = "+lab.pub)
        path = lab.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf", text)
        return next(c for c in lab.cards() if c["id"] != lab.id), path

    def test_console_new_key_and_existing_link_cap(self):
        lab = self.lab
        card, path = self.new_awg()
        before = path.read_bytes()
        lab.id = card["id"]
        ref = card["profiles"][0]["ref"]
        # Mere discovery must not migrate an unregistered, possibly old, profile.
        self.assertEqual(lab.call("wg-policy", ref)["apps"], ["amnezia", "awg", "incy"])
        hub.register_issued(self.root, card)
        self.assertNotIn("share", hub.load(self.root / hub.STORE)[lab.id])
        policy = lab.call("wg-policy", ref)
        self.assertEqual(policy["apps"], ["amnezia", "incy"])
        self.assertFalse(lab.call("show")["router_files"])
        self.assertFalse(policy["conf"])
        def direct_files():
            return az_bot_files.catalog(self.root, hub.load(self.root / hub.STORE)[lab.id],
                                        lab.call("show"), [], "test")
        options, defaults, files = direct_files()
        self.assertTrue(defaults)
        self.assertFalse(options or files)
        token = lab.issue()
        def get(key):
            return share.resolve(self.root, key, standalone=True)[1]
        landing = get(token)
        bundle, = json.loads(landing)["bundles"]
        self.assertNotIn("file", bundle)
        self.assertFalse(bundle["qr"])
        self.assertTrue(get(bundle["amnezia"][""]).startswith(b"vpn://"))
        lab.apply("wg-policy", ref+":amnezia,awg:on")
        self.assertTrue(direct_files()[0])
        self.assertEqual(get(token), landing)
        self.assertEqual(path.read_bytes(), before)

    def test_console_add_to_existing_card_does_not_publish_or_rewrite(self):
        lab = self.lab
        wg = lab.call("show")["profiles"][0]["ref"]
        lab.apply("wg-policy", wg+":wg:on")
        token = lab.issue()
        previous = share.resolve(self.root, token, standalone=True)
        old = hub.load(self.root / hub.STORE)[lab.id]
        arg = json.dumps(["alex", "antizapret3"])
        plan = lab.call("attach", arg)
        card, _ = self.new_awg()
        ref = card["profiles"][0]["ref"]
        lab.call("attach", arg, plan["confirm"])
        group = hub.load(self.root / hub.STORE)[lab.id]
        self.assertEqual(old["share"], group["share"])
        self.assertEqual(share.resolve(self.root, token, standalone=True), previous)
        self.assertEqual(group["wg_delivery"][wg], old["wg_delivery"][wg])
        self.assertEqual(group["wg_delivery"][ref], dict(apps=["amnezia"], incy=True, conf=False))
        self.assertNotIn("router_policy", group)
        self.assertEqual(len(lab.call("options")["selected"]), 1)

    def test_legacy_page_can_still_serve_awg(self):
        self.page.unlink()
        card, _ = self.new_awg()
        self.lab.id = card["id"]
        hub.register_issued(self.root, card)
        bundle, = self.lab.page(self.lab.issue())["bundles"]
        self.assertNotIn("file", bundle)
        self.assertTrue(bundle["incyOnly"])

    def test_broken_page_config_does_not_orphan_new_key_or_grant_files(self):
        self.page.write_text("{")
        card, _ = self.new_awg()
        hub.register_issued(self.root, card)
        group = hub.load(self.root / hub.STORE)[card["id"]]
        self.assertEqual(group["wg_delivery"][group["refs"][0]], dict(apps=["amnezia"], incy=True, conf=False))

    def test_only_new_independent_awg_refs(self):
        existing = dict(apps=["awg"], conf=True)
        group = dict(wg_delivery={"prior": existing.copy()})
        rows = [dict(source=origin+"/vpn", ref=origin) for origin in ("awg2", "awg3", "awg31", "wg")]
        rows.extend([dict(source="awg2/antizapret", ref="prior"),
                     dict(source="awg3/antizapret", ref="device", device="d")])
        hub.set_initial_apps(self.root, group, rows)
        self.assertEqual(group["wg_delivery"].pop("prior"), existing)
        self.assertEqual(group["wg_delivery"].pop("awg3"), dict(apps=["amnezia"], conf=False))
        self.assertEqual(group["wg_delivery"], {k:dict(apps=["amnezia"], incy=True, conf=False)
                                                for k in ("awg2", "awg31")})

    def test_bot_new_and_attach(self):
        for op, name in (("profile-new", "bob"), ("profile-attach", "alex")):
            with self.subTest(op=op):
                bot = bot_lab.Profiles()
                self.addCleanup(bot.doCleanups)
                bot.setUp()
                (bot.root / share.PAGE).parent.mkdir(parents=True, exist_ok=True)
                (bot.root / share.PAGE).write_bytes(self.page.read_bytes())

                def issue(root, client, *args):
                    peer = root / "etc/amnezia/amneziawg/antizapret-awg.conf"
                    peer.parent.mkdir(parents=True)
                    peer.write_text(f"[Peer]\n# {client}\nPublicKey = new-peer\n")
                    return next(row["ref"] for row in hub.inspect(root)["records"]
                                if row["source"] == "awg2/antizapret")

                with patch("az_console.protocols", return_value={"antizapret": "AWG 2.0"}), \
                        patch.object(worker, "issue", issue):
                    result = bot.apply(op, json.dumps([name, "antizapret", "", "default", ""]))
                group = hub.load(bot.path)[result["id"]]
                self.assertEqual(group["wg_delivery"], {group["refs"][-1]:dict(apps=["amnezia"], incy=True, conf=False)})
                if op == "profile-new":
                    self.assertEqual(group["router_policy"], dict(files=False, devices=[]))
                self.assertNotIn("share", group)


if __name__ == "__main__":
    unittest.main()
