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
        # These fixtures exercise a pre-existing, explicitly dual-mode link.
        matrix = self.call("show")["connections"]
        self.assertFalse(next(r["vpn"] for r in matrix["rows"] if r["id"] == "vless"))
        self.apply("access", f"matrix:{matrix['revision']}:vless.vpn.on")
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

    def test_old_az_only_page_keeps_url_files_and_subscription_across_key_changes(self):
        self.page = self.lab.issue(self.awg + "," + self.az)
        original = self.lab.page(self.page)
        self.key = original["incy"]
        profiles = self.profiles()
        self.assertEqual(len(profiles), 4)
        self.assertNotIn(self.user["vpn"], str(profiles))
        old_grant = hub.load(self.root / hub.STORE)[self.lab.id]["share"]
        vl, = (b for b in original["bundles"] if "combined" in b)
        self.assertTrue(vl["files"])
        self.assertFalse(vl.get("amneziaFiles") or vl.get("amneziaKeys"))
        self.assertEqual(m.profile_delivery.legacy_key_users(self.cfg, feed=self.file), [])
        self.build()
        self.assertEqual(self.lab.page(self.page), original)
        self.assertTrue(self.call("options")["needs_sync"])
        self.call("share", "card")  # Opening the broader preview must not change the grant.
        self.assertEqual(self.lab.page(self.page), original)
        policy = "happ,v2rayng,singbox:on:amnezia="
        m.change_access(self.cfg, "alex", "page-policy", policy + "on", 0)
        data = self.build()
        expanded = self.lab.page(self.page)
        vl, = (b for b in expanded["bundles"] if "combined" in b)
        keys = vl.pop("amneziaFiles")
        # The guide may add just the newly permitted AntiZapret import.
        offer, = (o for o in expanded["guide"] if o not in original["guide"])
        self.assertEqual((offer["proto"], offer["app"], offer["kind"], offer["mode"], offer["scope"]),
                         ("vless", "amnezia", "tls", "az", "az"))
        self.assertIs(expanded["bundles"][offer["slot"]], vl)
        expanded["guide"].remove(offer)
        self.assertEqual(expanded, original)
        self.assertEqual(len(keys), 3)
        for key in keys.values():
            self.assertEqual(data["downloads"]["/" + key]["mode"], "az")
            self.assertIn(b"200 OK", fetch(data, key)[0])
        self.assertEqual(self.profiles(), profiles)
        m.change_access(self.cfg, "alex", "page-policy", policy + "off", 0)
        data = self.build()
        self.assertEqual(self.lab.page(self.page), original)
        self.assertEqual(self.profiles(), profiles)
        for key in keys.values():
            self.assertIn(b"404", fetch(data, key)[0])
        self.assertEqual(hub.load(self.root / hub.STORE)[self.lab.id]["share"], old_grant)

    def test_independent_amnezia_on_old_page_does_not_restore_happ_json_or_incy(self):
        self.user.update(page_apps=[], page_json=False, page_amnezia=True)
        self.build()
        self.assertEqual(len(self.profiles()), 1)
        self.assertEqual(self.profiles()[0]["type"], "amneziawg")
        self.assertTrue(any("VLESS" in s and "AmneziaVPN" in s for s in self.call("options")["summary"]))
        vl, = (b for b in self.lab.page(self.page)["bundles"] if "combined" in b)
        self.assertFalse(vl["choices"] or vl["combined"] or vl["files"])
        self.assertEqual({m for _, m, _ in vl["amneziaKeys"]}, {"az", "vpn"})
        self.assertIsNone(share.vless_mode(vl, "az", []))
        self.assertIsNone(share.vless_mode(vl, "both", ["vpn"]))
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://elsewhere.example/connect")))
        issued = self.lab.issue(self.az)
        page = json.loads(share.resolve(self.root, issued, standalone=True)[1])
        self.assertFalse(page.get("incy"))
        keys = page["bundles"][0]["amneziaKeys"]
        self.assertEqual(len(keys), 3)
        for kind, mode, url in keys:
            self.assertEqual(mode, "az")
            self.assertTrue(url.startswith(self.cfg["base"] + "/"))

    def test_card_sync_preserves_url_and_follows_matrix_and_app_rights(self):
        self.page = self.lab.issue(self.awg + "," + self.az)
        self.key = self.lab.page(self.page)["incy"]
        old = self.lab.page(self.page)
        old_profiles = self.profiles()
        self.assertEqual(len(old_profiles), 4)
        self.assertTrue(self.call("options")["needs_sync"])
        plan = self.call("share", "card")
        self.assertEqual(len(plan["summary"]), 2)
        self.assertTrue(any("полный VPN" in row for row in plan["summary"]))
        self.assertEqual(self.lab.page(self.page), old)
        self.assertEqual(self.profiles(), old_profiles)
        self.call("share-keep", "card", plan["keep_confirm"])
        with self.assertRaises(ValueError):
            self.call("share-keep", "card", plan["keep_confirm"])
        self.assertTrue(self.call("show")["follows_card"])
        self.assertFalse(self.call("options")["needs_sync"])
        self.assertEqual(len(self.profiles()), 7)
        self.assertEqual(self.lab.page(self.page)["incy"], self.key)
        for state, count in (("off", 4), ("on", 7)):
            revision = self.call("show")["connections"]["revision"]
            self.apply("access", f"matrix:{revision}:vless.vpn.{state}")
            m.project_access(self.cfg, self.root / hub.STORE)
            self.build()
            self.assertEqual(len(self.profiles()), count)
            self.assertFalse(self.call("options")["needs_sync"])
        ref = next(r["ref"] for r in self.call("show")["profiles"] if r.get("wg_delivery"))
        self.apply("wg-policy",ref + "::off")
        self.assertNotIn("incy", self.lab.page(self.page))
        self.apply("wg-policy",ref + ":awg,incy:on:v2")
        self.assertEqual(len(self.profiles()), 7)
        self.assertTrue(self.call("link")["url"].endswith(self.page))

    def test_card_preview_rejects_dual_page_without_the_permitted_subset(self):
        self.apply("access", "mode-vpn-off")
        before = (self.root / hub.STORE).read_bytes()
        data = json.loads(self.file.read_bytes())
        page, = (p for p in data["pages"].values() if p["_scope"] == "both")
        # A separate AZ page exists, but the dual URL cannot safely serve it.
        for field in ("choices", "combined"):
            page[field] = [r for r in page[field] if r[2] != "az"]
        if "amneziaKeys" in page:
            page["amneziaKeys"] = [r for r in page["amneziaKeys"] if r[1] != "az"]
        self.file.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "VLESS ещё применяет"):
            self.call("share", "card")
        self.assertEqual((self.root / hub.STORE).read_bytes(), before)

    def test_card_created_with_one_mode_keeps_disabled_mode_private(self):
        self.apply("access", "mode-vpn-off")
        before = (self.root / hub.STORE).read_bytes()
        plan = self.call("share", "card")
        self.assertEqual((self.root / hub.STORE).read_bytes(), before)
        self.assertTrue(any(label.startswith("alex · VLESS · AntiZapret · ") for label in plan["summary"]))
        self.assertNotIn("VPN", str(plan["summary"]))
        self.page = self.lab.issue("card")
        self.key = self.lab.page(self.page)["incy"]
        issued = self.assert_narrow_subscription("az")
        m.project_access(self.cfg, self.root / hub.STORE)
        self.build()
        self.assertEqual(self.profiles(), issued)
        self.assertNotIn(self.user["vpn"], str(self.profiles()))
        self.assertEqual(len(self.profiles()), 4)
        self.apply("access", "mode-vpn-on")
        m.project_access(self.cfg, self.root / hub.STORE)
        self.build()
        self.assertEqual(len(self.profiles()), 7)

    def test_confirmed_attach_extends_only_following_pages_in_cli_and_worker(self):
        import az_bot_profiles
        for through_worker in (True, False):
            with self.subTest(worker=through_worker):
                client = lab.Grants()
                self.addCleanup(client.doCleanups)
                client.setUp()
                token = client.issue("card")
                original, = client.page(token)["bundles"]
                arg = json.dumps(["alex","vless"])
                digest = client.call("attach",arg)["confirm"]
                client.put("etc/antizapret-vless/state.json",json.dumps(self.cfg))
                client.put("etc/antizapret-vless/feed.json",self.file.read_text())
                owner, = [c for c in client.cards() if c["id"] != client.id]
                self.assertEqual(client.page(token)["bundles"], [original])
                if through_worker:
                    az_bot_profiles.register(client.root, "profile-attach", client.id,
                                             ["alex", "vless", "0", "default", ""], digest,
                                             owner["profiles"][0]["ref"])
                else:
                    client.call("attach", arg, digest)
                # A fresh VLESS attachment must publish AZ only after the
                # VLESS worker projects the new policy into its feed.
                lab.publish_vless_access(client.root)
                bundles = client.page(token)["bundles"]
                self.assertNotIn(self.user["vpn"], str(bundles))
                self.assertIn(original, bundles)
                self.assertEqual(len(bundles), 2)
                self.assertTrue(any("combined" in row for row in bundles))
                self.assertFalse(client.call("options")["needs_sync"])

    def test_points_reuse_only_the_live_grant_once_per_mode(self):
        manual = self.profiles()
        self.user["subscription_points"] = dict(via=[dict(host="192.0.2.12", label="West")], auto=True)
        for transport in ("tcp", "tls", "xhttp"):
            self.cfg["primary"] = transport
            self.build()
            shown = self.profiles()
            self.assertEqual(len(shown), 15)
            self.assertEqual(shown[-1], manual[-1])
            autos = [p for p in shown if "observatory" in p]
            self.assertEqual(len(autos), 2)
            for mode, auto in zip(("az", "vpn"), autos):
                exits = [o for o in auto["outbounds"] if o["protocol"] == "vless"]
                self.assertEqual(len(exits), 2)
                self.assertEqual({o["settings"]["vnext"][0]["users"][0]["id"] for o in exits}, {self.user[mode]})
                self.assertEqual(exits[0]["settings"]["vnext"][0]["port"],
                                 m.p.inputs(self.cfg)[transport])
                self.assertEqual(auto["routing"]["balancers"][0]["fallbackTag"], exits[0]["tag"])
                self.assertFalse(any(r.get("outboundTag") == "proxy" for r in auto["routing"]["rules"]))
                if mode == "az":
                    self.assertEqual(auto["dns"], manual[0]["dns"])
                    self.assertEqual(auto["routing"]["rules"][0]["balancerTag"], "az-pick")
                else:
                    self.assertNotIn("direct", str(auto["routing"]))
            self.assertEqual(self.key, self.lab.page(self.page)["incy"])
        selected = self.awg + "," + self.az
        self.call("share-keep", selected, self.call("share", selected)["keep_confirm"])
        subset = self.profiles()
        self.assertEqual(len(subset), 8)
        self.assertNotIn(self.user["vpn"], str(subset))
        self.user.pop("subscription_points")
        self.put("etc/antizapret-vless/state.json",json.dumps(self.cfg))
        self.assertNotIn("192.0.2.12", str(self.profiles()))
        self.build()
        self.assertEqual(len(self.profiles()), 4)
        self.lab.issue(self.awg)
        self.assertIsNone(self.lab.get(self.key))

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

    def assert_narrow_subscription(self, mode):
        # The old feed still has both modes, but only the original single-mode
        # group matching the card may be served on the unchanged INCY URL.
        data = json.loads(self.file.read_bytes())
        group, = (g for g in data["groups"].values() if g["target"] == "happ" and g["scope"] == mode)
        page = self.lab.page(self.page)
        self.assertEqual(page["incy"], self.key)
        self.assertTrue(page["incyVless"])
        profiles = self.profiles()
        self.assertEqual(profiles[:-1], feed.render(data, group))
        self.assertEqual(len(profiles), 4)
        denied = "vpn" if mode == "az" else "az"
        self.assertNotIn(self.user[denied], str(profiles))
        self.assertTrue(all(self.user[mode] in str(p) for p in profiles[:-1]))
        self.assertEqual(profiles[-1]["type"], "amneziawg")
        return profiles

    def test_modes_recheck_before_and_after_feed_rebuild(self):
        self.apply("access","mode-vpn-off")
        early = self.assert_narrow_subscription("az")
        m.project_access(self.cfg,self.root/hub.STORE)
        self.build()
        self.assertEqual(self.profiles(), early)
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

    def test_matrix_does_not_leak_a_disabled_mode_via_a_dual_mode_page_or_subscription(self):
        path = self.root / hub.STORE
        groups = hub.load(path)
        group = groups[self.lab.id]
        grant = group["share"]
        original_profiles = self.profiles()
        original_page = self.lab.page(self.page)
        file, = [b["file"] for b in original_page["bundles"] if "file" in b]
        group["connections"] = {"vless": {"az": False}}
        hub.save(path, groups)
        early = self.assert_narrow_subscription("vpn")
        self.assertEqual(early[-1], original_profiles[-1])
        self.assertEqual(self.lab.get(file)[1], self.conf.read_bytes())
        m.project_access(self.cfg, path)
        self.build()
        self.assertEqual(self.profiles(), early)
        self.assertEqual(len(self.profiles()), 4)
        self.assertNotIn(self.user["az"], str(self.profiles()))
        self.assertIn(self.user["vpn"], str(self.profiles()))
        self.assertEqual(self.lab.page(self.page)["incy"], self.key)
        self.assertEqual(self.lab.get(file)[1], self.conf.read_bytes())
        group["connections"]["awg3"] = {"az": False}
        hub.save(path, groups)
        self.assertIsNone(self.lab.get(file))
        self.assertEqual(len(self.profiles()), 3)
        self.assertFalse(any("file" in b for b in self.lab.page(self.page)["bundles"]))
        del group["connections"]
        hub.save(path, groups)
        m.project_access(self.cfg, path)
        self.build()
        self.assertEqual(hub.load(path)[self.lab.id]["share"], grant)
        self.assertEqual(self.profiles(), original_profiles)
        self.assertEqual(self.lab.page(self.page), original_page)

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

    def test_incy_without_awg_downloads_and_explicit_revoke_survive_legacy_cli(self):
        ref = next(r["ref"] for r in self.call("show")["profiles"] if r.get("wg_delivery"))
        before = self.lab.page(self.page)
        item = next(b for b in before["bundles"] if b.get("format") == "awg")
        original = self.conf.read_bytes()
        self.assertIn("incy", self.call("wg-policy", ref)["published"])
        plan = self.call("wg-policy", ref + ":incy:off:v2")
        self.assertEqual(plan["after"], ["incy"])
        self.assertEqual(self.lab.page(self.page), before)
        self.call("wg-policy", ref + ":incy:off:v2", plan["confirm"])
        page = self.lab.page(self.page)
        stored = hub.load(self.root / hub.STORE)[self.lab.id]["wg_delivery"][ref]
        self.assertEqual(stored, dict(apps=[], conf=False, incy=True))
        # Older deployments ignore unknown policy fields and derive INCY from AWG files.
        legacy = {key: stored[key] for key in ("apps", "conf")}
        self.assertFalse(share.downloads(dict(fmt="awg", file=item["file"]), True, legacy))
        self.assertEqual(page["incy"], self.key)
        restricted = next(b for b in page["bundles"] if b.get("format") == "awg")
        self.assertTrue(restricted["incyOnly"])
        self.assertIs(restricted["qr"], False)
        for field in ("file", "amnezia", "variants", "keenetic", "routers", "issued"):
            self.assertFalse(restricted.get(field), field)
        for key in [item["file"], *item["variants"].values(),
                    hub.fingerprint("keenetic", item["file"]), hub.fingerprint("amnezia", item["file"])]:
            self.assertIsNone(self.lab.get(key))
        opts = self.call("options")
        self.assertIn(self.awg, opts["selected"])
        self.assertIn(self.awg, opts["incy_awg"])
        self.assertTrue(opts["shared_incy_awg"])
        self.assertTrue(any("AWG" in row and "INCY" in row for row in opts["summary"]))
        self.assertEqual(base64.urlsafe_b64decode(self.profiles()[-1]["servers"][0]["config"]+"==="), original)
        # A legacy edit cannot silently toggle the independent choice either way.
        self.apply("wg-policy", ref + ":awg:on")
        self.assertEqual(self.lab.page(self.page), before)
        self.apply("wg-policy", ref + ":awg:on:v2")
        self.assertEqual(self.call("wg-policy", ref)["apps"], ["awg"])
        self.apply("wg-policy", ref + ":awg:on")
        self.assertEqual(self.call("wg-policy", ref)["published"], ["awg"])
        self.assertNotIn("incy", self.lab.page(self.page))
        self.assertEqual(self.lab.get(item["file"])[1], original)
        self.assertFalse(any(p.get("type") == "amneziawg" for p in self.profiles()))
        self.assertTrue(self.call("link")["url"].endswith(self.page))
        self.assertEqual(self.conf.read_bytes(), original)

    def test_legacy_conf_off_and_old_issued_ceiling_do_not_grant_incy(self):
        ref = next(r["ref"] for r in self.call("show")["profiles"] if r.get("wg_delivery"))
        self.apply("wg-policy", ref + ":awg:off")
        before = (self.root / hub.STORE).read_bytes()
        legacy = hub.load(self.root / hub.STORE)[self.lab.id]["wg_delivery"][ref]
        self.assertEqual(legacy, dict(apps=["awg"], conf=False))
        self.assertNotIn("incy", self.call("wg-policy", ref)["apps"])
        self.assertNotIn("incy", self.lab.page(self.page))
        self.assertFalse(self.call("options")["shared_incy_awg"])
        self.assertEqual((self.root / hub.STORE).read_bytes(), before)
        self.apply("wg-policy", ref + ":awg:on")
        self.assertNotIn("incy", self.call("wg-policy", ref)["apps"])
        self.assertNotIn("incy", self.lab.page(self.page))
        groups = hub.load(self.root / hub.STORE)
        item = next(i for i in groups[self.lab.id]["share"]["items"] if i["fmt"] == "awg")
        item["issued_policy"] = legacy
        hub.save(self.root / hub.STORE, groups)
        self.apply("wg-policy", ref + ":awg,incy:on:v2")
        self.assertNotIn("incy", self.lab.page(self.page))
        self.assertFalse(self.call("wg-policy", ref)["published"])
        self.apply("share-keep", "card")
        self.assertEqual(self.lab.page(self.page)["incy"], self.key)
        self.assertIn("incy", self.call("wg-policy", ref)["published"])

    def test_recommended_apps_need_explicit_awg_expansion(self):
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True,base="https://elsewhere.example/connect")))
        self.put("etc/antizapret-vless/active.json",json.dumps({"boot":feed.boot_id()}))
        self.user.update(page_apps=["happ"], page_json=False)
        self.build()
        ref, = (r["ref"] for r in self.call("show")["profiles"] if r["source"].startswith("awg"))
        self.apply("wg-policy", ref+":amnezia:off")
        selection = self.awg + "," + self.az
        token = self.lab.issue(selection)
        def landing():
            return json.loads(share.resolve(self.root, token, standalone=True)[1])
        initial = landing()
        self.assertNotIn("incy", initial)
        awg, = (b for b in initial["bundles"] if "amnezia" in b)
        self.assertNotIn("file", awg)
        vl, = (b for b in initial["bundles"] if "combined" in b)
        self.assertEqual({(a, mode) for a, _, mode, *_ in vl["combined"]}, {("happ", "az")})
        self.assertFalse(vl.get("amneziaFiles") or vl.get("files"))
        options = self.call("options")
        self.assertTrue(options["enable_incy"])
        self.assertEqual(options["selected"], [self.awg, self.az])
        self.assertTrue(any("Happ" in line and "INCY" in line for line in options["summary"]))
        plan = self.call("share", selection+":incy")
        self.assertTrue(plan["incy_independent"])
        self.assertEqual(landing(), initial)
        self.call("share-keep", selection+":incy", plan["keep_confirm"])
        self.assertTrue(landing()["incyVless"])
        self.assertEqual(landing()["bundles"], initial["bundles"])
        rule = self.call("wg-policy", ref)
        self.assertEqual(rule["apps"], ["amnezia", "incy"])
        self.assertFalse(rule["conf"])
        self.assertEqual(rule["published"], ["amnezia", "incy"])
        feed_key = landing()["incy"]

        def subscription():
            return json.loads(share.resolve(self.root, feed_key, standalone=True)[1])

        narrow = subscription()
        self.assertEqual((narrow["scope"], len(narrow["profiles"])), ("az", 4))
        # Adding AWG to INCY is not consent to publish the card's full VPN.
        options = self.call("options")
        self.assertFalse(options["enable_incy"])
        self.assertTrue(options["needs_sync"])
        sync = self.call("share", "card")
        self.assertTrue(any("полный VPN" in row for row in sync["summary"]))
        self.assertEqual(subscription(), narrow)
        saved = self.call("share-keep", "card", sync["keep_confirm"])
        self.assertTrue(saved["url"].endswith("/" + token))
        self.assertEqual(landing()["incy"], feed_key)
        self.assertFalse(self.call("options")["needs_sync"])
        self.assertFalse(self.call("wg-policy", ref)["conf"])
        self.assertEqual(subscription()["scope"], "both")
        self.assertEqual(len(subscription()["profiles"]), 7)

    def test_standalone_readiness_cross_origin_and_file_policy(self):
        self.user["page_amnezia"] = True
        self.build()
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

    def test_reopen_editor_shows_only_issued_modes_and_does_not_grant_conf(self):
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://elsewhere.example/connect")))
        self.put("etc/antizapret-vless/active.json", json.dumps({"boot":feed.boot_id()}))
        self.user.update(page_apps=["happ"], page_json=False)
        self.build()
        selection = self.awg + "," + self.az
        page = self.lab.issue(selection + ":amnezia")
        original = (self.root / hub.STORE).read_bytes()
        opts = self.call("options")
        self.assertEqual(opts["selected"], [self.awg, self.az])
        self.assertNotIn(self.both, opts["selected"])
        self.assertIn(self.both, opts["options"])
        self.assertEqual(opts["awg_apps"], "amnezia")
        self.assertIn(self.az, opts["incy_vless"])
        self.assertNotIn(self.awg, opts["incy_awg"])
        self.assertTrue(opts["sync_apps"])
        self.assertTrue(opts["enable_incy"])
        self.assertIn("добавить AWG", opts["incy_hint"])
        self.assertTrue(any("Happ" in line and "INCY" in line for line in opts["summary"]))
        self.assertFalse(opts["shared_incy_awg"])
        self.assertNotIn("incy", json.loads(share.resolve(self.root, page, standalone=True)[1]))
        self.assertEqual(original, (self.root / hub.STORE).read_bytes())
        old_page = json.loads(share.resolve(self.root, page, standalone=True)[1])
        self.assertEqual(self.call("share", selection+":retain")["summary"], opts["summary"])
        self.apply("share-keep", selection+":retain")
        self.assertEqual(json.loads(share.resolve(self.root, page, standalone=True)[1]), old_page)
        self.apply("share-keep", selection+":both")
        self.assertFalse(self.call("options")["sync_apps"])
        self.assertTrue(self.call("options")["shared_incy_awg"])
        self.assertTrue(json.loads(share.resolve(self.root, page, standalone=True)[1])["incyVless"])
        self.conf.write_text(self.conf.read_text() + "\n")
        self.assertEqual(self.call("options")["selected"], [self.az])

    def test_old_amnezia_only_link_needs_both_profile_and_explicit_sync(self):
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://elsewhere.example/connect")))
        self.put("etc/antizapret-vless/active.json", json.dumps({"boot":feed.boot_id()}))
        self.user.update(page_apps=["happ"], page_json=False)
        self.build()
        selection = self.awg + "," + self.az
        token = self.lab.issue(selection + ":amnezia")
        ref = next(p["ref"] for p in self.call("show")["profiles"] if p.get("wg_delivery"))
        for value in ("amnezia:off", "amnezia:on", "amnezia,awg:off"):
            self.apply("wg-policy",ref+":"+value)
            opts = self.call("options")
            self.assertFalse(opts["sync_apps"])
            self.assertTrue(opts["enable_incy"])
            self.assertIn("добавить AWG", opts["incy_hint"])
            self.assertNotIn("incy", json.loads(share.resolve(self.root, token, standalone=True)[1]))
        self.apply("wg-policy",ref+":amnezia,awg,incy:on:v2")
        self.assertTrue(self.call("options")["sync_apps"])
        plan = self.call("share", selection+":both")
        self.assertIn("VLESS и AWG", plan["incy_hint"])
        self.assertNotIn("incy", json.loads(share.resolve(self.root, token, standalone=True)[1]))
        self.apply("wg-policy",ref+":amnezia:on:v2")
        with self.assertRaises(ValueError):
            self.call("share-keep", selection+":both", plan["keep_confirm"])
        self.assertTrue(self.call("link")["url"].endswith(token))
        def page():
            return json.loads(share.resolve(self.root, token, standalone=True)[1])
        before = page()
        original = (self.root / hub.STORE).read_bytes()
        for invalid in (self.awg, self.awg + "," + self.both, self.az, self.az + "," + self.awg):
            with self.assertRaises(ValueError):
                self.call("share", invalid+":incy")
        plan = self.call("share", selection+":incy")
        self.assertEqual(len(plan["enable_incy"]), 1)
        with self.assertRaises(ValueError):
            self.call("share", selection+":incy", plan["confirm"])
        self.assertEqual((self.root / hub.STORE).read_bytes(), original)
        self.call("share-keep", selection+":incy", plan["keep_confirm"])
        self.assertFalse(self.call("options")["enable_incy"])
        self.assertTrue(page()["incyVless"])
        self.assertEqual(page()["bundles"][0]["amnezia"], before["bundles"][0]["amnezia"])
        self.assertEqual(page()["bundles"][1], before["bundles"][1])
        with self.assertRaises(ValueError):
            self.call("share-keep", selection+":incy", plan["keep_confirm"])

    def test_incy_keeps_other_files_first_in_the_list_and_rechecks_vless(self):
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://elsewhere.example/connect")))
        self.put("etc/antizapret-vless/active.json", json.dumps({"boot":feed.boot_id()}))
        other, = [c["id"] for c in self.lab.cards() if c["id"] != self.lab.id]
        self.apply("merge", other)
        wg, = [k for k,v in self.call("options")["options"].items() if "WireGuard" in v]
        selection = ",".join((wg, self.awg, self.az))
        token = self.lab.issue(selection + ":amnezia")
        def page():
            return json.loads(share.resolve(self.root, token, standalone=True)[1])
        initial = page()
        plan = self.call("share", selection+":incy")
        self.user.update(page_apps=["v2rayng"])
        self.build()
        self.assertFalse(self.call("options")["enable_incy"])
        with self.assertRaises(ValueError):
            self.call("share-keep", selection+":incy", plan["keep_confirm"])
        self.user.update(page_apps=["happ"])
        self.build()
        self.apply("share-keep", selection+":incy")
        self.assertTrue(page()["incyVless"])
        self.assertEqual(page()["bundles"][0], initial["bundles"][0])
        self.assertEqual(page()["bundles"][1]["amnezia"], initial["bundles"][1]["amnezia"])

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

    def respond(self, key, method, standalone=False):
        original = share.resolve
        reader, writer = socket.socketpair()
        with reader, patch.object(sys, "path", list(sys.path)), patch.object(
                share, "resolve", side_effect=lambda root, token, standalone: original(self.root, token, standalone)):
            worker = threading.Thread(target=feed.share_worker, args=(writer, standalone))
            worker.start()
            headers, body = fetch({"_share_channel": reader}, key, method)
            worker.join(5)
            self.assertFalse(worker.is_alive())
            return headers, body

    def title(self, headers):
        raw, = (line.split(b": ", 1)[1] for line in headers.splitlines() if line.startswith(b"Profile-Title:"))
        return base64.b64decode(raw[7:], validate=True).decode() if raw.startswith(b"base64:") else raw.decode()

    def test_happ_and_incy_share_name_without_reissuing_urls(self):
        original = self.build()
        group = m.mobile_path(self.cfg, self.user, "app-happ-both")[1:]
        before = self.respond(self.key, "GET")
        self.assertEqual(self.title(before[0]), "sub.example · alex + VPN")
        self.cfg["title"] = "NL Ourservice"
        data = self.build()
        self.assertEqual(data["groups"].keys(), original["groups"].keys())
        self.assertEqual(self.lab.page(self.page)["incy"], self.key)
        headers, body = self.respond(self.key, "GET")
        self.assertEqual(body, before[1])
        self.assertEqual(self.title(headers), "NL Ourservice · alex+VPN")
        for method in ("HEAD", "GET"):
            self.assertEqual(self.title(self.respond(self.key, method)[0]), self.title(headers))
            self.assertEqual(self.title(fetch(data, group, method)[0]), self.title(headers))
        self.assertEqual(fetch(data, group, "GET")[1], fetch(original, group, "GET")[1])
        self.cfg["title"] = ""
        self.build()
        self.assertEqual(self.title(self.respond(self.key, "GET")[0]), self.title(before[0]))

    def test_scoped_clients_and_transports(self):
        self.cfg["users"]["other"] = m.p.new_user()
        self.cfg["title"] = "Сервер"
        data = self.build()
        for target, label in (("app-happ-az", "Сервер · alex"), ("app-happ-vpn", "Сервер · alex · VPN"),
                              ("happ-az", "Сервер · alex"), ("happ", "Сервер · alex + VPN"),
                              ("xhttp-happ-az", "Сервер · alex · XHTTP"),
                              ("tls-happ-az", "Сервер · alex · TLS"), ("app-v2rayng-az", "Сервер")):
            key = m.mobile_path(self.cfg, self.user, target)[1:]
            self.assertEqual(self.title(fetch(data, key, "HEAD")[0]), label)
        other = m.mobile_path(self.cfg, self.cfg["users"]["other"], "app-happ-az")[1:]
        self.assertEqual(self.title(fetch(data, other, "HEAD")[0]), "Сервер · other")
        selection = self.awg + "," + self.az
        self.call("share-keep", selection, self.call("share", selection)["keep_confirm"])
        self.assertEqual(self.title(self.respond(self.key, "HEAD")[0]), "Сервер · alex")

    def test_standalone_awg_title_follows_vless_setting_or_local_default(self):
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, title="Page", base="https://elsewhere.example/connect")))
        self.cfg["title"] = "NL Ourservice"
        self.build()
        page = self.lab.issue(self.awg)
        key = json.loads(share.resolve(self.root, page, standalone=True)[1])["incy"]
        def name():
            return self.title(self.respond(key, "HEAD", standalone=True)[0])
        self.assertEqual(name(), "NL Ourservice · alex")
        (self.root / "etc/antizapret-vless/state.json").unlink()
        self.file.unlink()
        self.assertEqual(name(), "Page · alex")

    def test_long_titles_keep_client_tail_and_never_exceed_25(self):
        for kind in ({}, {"xhttp": True}, {"tls": True}):
            for scope in ("az", "both", "vpn"):
                left, right = [m.p.titles({"title": "Сервер" * 4}, client="client" * 5 + n, **kind)[scope]
                               for n in ("1", "2")]
                self.assertNotEqual(left, right)
                self.assertLessEqual(len(left), 25)
                self.assertIn(" · ", left)
                self.assertTrue(left.startswith("С"))
        titles = m.p.titles({"title": "NL Ourservice"}, client="dimka")
        self.assertEqual(titles["az"], "NL Ourservice · dimka")
        self.assertEqual(titles["both"], "NL Ourservice · dimka+VPN")

    def test_http_and_head(self):
        respond = self.respond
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
