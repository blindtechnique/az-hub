"""Only the explicit VLESS subscription changes, never the source of authority."""
import contextlib
import hashlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_amnezia_export import fetch
from test_vless import fixture, m, feed
import subscription_points as points
from subscription_links import mobile_path


POLICY = dict(via=[dict(host="192.0.2.12", label="West")], auto=True)


class EntryPoints(unittest.TestCase):
    def setUp(self):
        self.c = dict(fixture(), xhttp_port=24443, tls_port=8443)
        self.u = self.c["users"]["alice"]
        self.u["quota"] = dict(up=120, down=80, raw=[20, 10, 100, 70], limit=300, run="b"*32)
        self.c["users"]["bob"] = m.p.new_user()
        self.routes = [self.c["fake"], "203.0.113.72/32"]

    def build(self):
        return json.loads(m.build(self.c, self.routes, None, verify=False)[m.FEED])

    def token(self, app):
        return mobile_path(self.c, self.u, app)[1:]

    def test_nginx_stream_preserves_direct_and_only_dials_approved_ports(self):
        data = self.build()
        token = self.token("app-happ-az")
        before = json.loads(fetch(data, token)[1])
        def endpoint(p):
            return p["outbounds"][0]["settings"]["vnext"][0]
        port = endpoint(before[0])["port"]
        data["_nginx_stream"] = dict(host="192.0.2.33", ports=dict(vless=[port]))
        result = json.loads(fetch(data, token)[1])
        self.assertEqual(result[:len(before)], before)
        additions = result[len(before):]
        self.assertTrue(additions)
        self.assertEqual(len(additions), sum(endpoint(p)["port"] == port for p in before))
        for direct, new in zip((p for p in before if endpoint(p)["port"] == port), additions):
            self.assertEqual(endpoint(new), dict(endpoint(direct), address="192.0.2.33"))
            for key in ("dns", "routing"):
                self.assertEqual(new[key], direct[key])
        self.assertNotIn(self.u["vpn"], str(result))
        data["_nginx_stream"]["ports"]["vless"] = []
        self.assertEqual(json.loads(fetch(data, token)[1]), before)

    def test_legacy_az_titles_ignore_the_number_of_relay_addresses(self):
        data = self.build()
        forwarded = dict(data, _nginx_stream=dict(host="192.0.2.33", ports=dict(
            vless=[self.c["port"], self.c["tls_port"], self.c["xhttp_port"]])))
        for app in ("happ-az", "tls-happ-az", "xhttp-happ-az"):
            token = self.token(app)
            before, raw = fetch(data, token)
            headers, body = fetch(forwarded, token)
            self.assertIn(next(h for h in before.splitlines() if h.startswith(b"Profile-Title:")), headers)
            self.assertEqual(len(json.loads(body)), 2 * len(json.loads(raw)))
            self.assertNotIn(self.u["vpn"], body.decode())

    def test_inactive_vps_adds_only_a_dial_target_to_the_same_narrow_url(self):
        data = self.build()
        token = self.token("app-happ-az")
        bob = mobile_path(self.c, self.c["users"]["bob"], "app-happ-az")[1:]
        before = json.loads(fetch(data, token)[1])
        other = fetch(data, bob)[1]
        group = dict(client_id="same", description="", public=[], reserve_dial=dict(
            client="same", ip="192.0.2.90", ids=[hashlib.sha256(self.u["az"].encode()).hexdigest()]))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "registry"
            path.write_text(json.dumps(dict(version=1, groups={"key": group})))
            feed.page_descriptions(data, path)
            result = json.loads(fetch(data, token)[1])
            self.assertEqual(result[:len(before)], before)
            self.assertEqual(len(result), len(before) * 2 + 1)
            self.assertEqual(result[-1]["dns"], before[0]["dns"])
            self.assertNotIn(self.u["vpn"], str(result))
            self.assertEqual(fetch(data, bob)[1], other)
            self.assertIn("192.0.2.90", str(result))
            self.assertEqual(feed.with_reserve({"target": "happ", "uid": self.u["az"],
                                               "subscription_points": POLICY}, data["_reserve_dials"])
                             ["subscription_points"], POLICY)
            path.unlink()
            feed.page_descriptions(data, path)
            self.assertEqual(json.loads(fetch(data, token)[1]), before)

    def cli(self, *args):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            m.main(m.parser().parse_args(["points", "alice", *args]))
        return buf.getvalue()

    def test_confirm_revision_and_reversible_policy_only(self):
        before = self.build()
        original = copy.deepcopy(self.c)
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
                m, read=lambda: self.c, ETC=Path(tmp)), patch.object(m, "apply") as apply:
            args = ["--via", "West=192.0.2.12", "--auto"]
            plan = self.cli(*args)
            self.assertNotIn(self.u["token"], plan)
            self.assertNotIn(self.u["az"], plan)
            digest = plan.split()[-1]
            self.assertEqual(self.c, original)
            self.u["hub_access"] = {"disabled_modes": ["vpn"]}
            with self.assertRaises(ValueError):
                self.cli(*args, "--confirm", digest)
            self.u.pop("hub_access")
            with self.assertRaises(ValueError):
                self.cli("--via", "Other=192.0.2.15", "--confirm", digest)
            apply.assert_not_called()
            self.u["quota"]["up"] += 1
            self.cli(*args, "--confirm", digest)
            apply.assert_called_once()
            self.c = apply.call_args.args[0]
            self.u = self.c["users"]["alice"]
            self.assertEqual(self.u["subscription_points"], POLICY)
            self.assertEqual(self.u["quota"]["up"], 121)
            self.assertEqual(m.p.server(original), m.p.server(self.c))
            self.assertEqual(set(before["groups"]), set(self.build()["groups"]))
            with self.assertRaises(ValueError):
                self.cli(*args, "--confirm", digest)
            self.cli("--clear", "--confirm", self.cli("--clear").split()[-1])
            self.c = apply.call_args.args[0]
            original["users"]["alice"]["quota"]["up"] += 1
            self.assertEqual(self.c, original)

    def test_no_arbitrary_destinations_or_labels(self):
        for value in ("bad", "x=https://bad.example/x", "x=127.0.0.1", "x=0.0.0.0", "x=10.4.0.2",
                      "x=::1", "x=localhost", "x=2130706433", "x=demo.local", "x=192.0.2.12:99",
                      "x=VPN.EXAMPLE", "x=sub.example", "direct=west.example", "Bad\nname=west.example"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                points.configure(self.c, m.parser().parse_args(["points", "alice", "--via", value]), None)
        for label, host in [("west", "192.0.2.13"), ("Other", "192.0.2.12")]:
            with self.assertRaises(ValueError):
                points.validate(dict(via=POLICY["via"] + [dict(label=label, host=host)], auto=False))

    def test_points_cannot_switch_on_an_application_or_turn_an_old_backup_into_consent(self):
        args = m.parser().parse_args(["points", "alice", "--via", "West=192.0.2.12", "--auto"])
        self.u["page_apps"] = ["singbox"]
        with self.assertRaises(ValueError):
            points.configure(self.c, args, None)
        self.u["page_apps"] = ["v2rayng"]
        args.auto = False
        with self.assertRaises(ValueError):
            points.configure(self.c, args, None)
        self.u["page_apps"] = ["happ"]
        restored = copy.deepcopy(self.c)
        old = restored["users"]["alice"]
        old["subscription_points"] = POLICY
        self.assertTrue(m.restores_client(self.c, restored, "alice", old))

    def test_happ_and_provider_managed_legacy_and_combined(self):
        before = self.build()
        self.u["subscription_points"] = dict(POLICY, auto=False)
        data = self.build()
        self.assertEqual(before["pages"], data["pages"])
        self.assertEqual(before["downloads"], data["downloads"])
        for name in ("app-happ-az", "happ-az", "tls-happ-az", "xhttp-happ-az", "app-happ-vpn", "app-happ-both"):
            key = self.token(name)
            old_headers, old = fetch(before, key)
            headers, raw = fetch(data, key)
            self.assertIn(b"200 OK", headers)
            self.assertIn(next(h for h in old_headers.splitlines() if h.startswith(b"Profile-Title:")), headers)
            self.assertIn(b"upload=120; download=80; total=300", headers)
            primary, result = json.loads(old), json.loads(raw)
            self.assertEqual(result[:len(primary)], primary)
            self.assertEqual(len(result), 2 * len(primary))
            for initial, other in zip(primary, result[len(primary):]):
                out = other["outbounds"][0]
                self.assertEqual(out["settings"]["vnext"][0]["address"], "192.0.2.12")
                self.assertEqual(out["settings"]["vnext"][0]["users"],
                                 initial["outbounds"][0]["settings"]["vnext"][0]["users"])
                self.assertEqual(other.get("routing"), initial.get("routing"))
                self.assertEqual(other.get("dns"), initial.get("dns"))
                self.assertNotIn("observatory", other)
                stream = out["streamSettings"]
                if stream["security"] == "tls":
                    self.assertEqual(stream["xhttpSettings"]["host"], "sub.example")
                    self.assertEqual(stream["tlsSettings"]["serverName"], "sub.example")
        for app in ("v2rayng", "app-v2rayng-az", "vpn"):
            self.assertEqual(fetch(before, self.token(app))[1], fetch(data, self.token(app))[1])
        self.assertEqual(fetch(before, self.u["token"])[1], fetch(data, self.u["token"])[1])
        bob = mobile_path(self.c, self.c["users"]["bob"], "app-happ-az")
        self.assertEqual(fetch(before, bob[1:])[1], fetch(data, bob[1:])[1])
        for path, grant in data["downloads"].items():
            if grant.get("group") == "/" + self.token("app-happ-az"):
                self.assertEqual(fetch(before, path[1:])[1], fetch(data, path[1:])[1])

    def test_vless_only_incy_uses_the_same_complete_group_as_happ(self):
        self.u["subscription_points"] = POLICY
        data = self.build()
        import subscription_links
        link = subscription_links.app_link(self.c, self.u, data, "incy")["incy"]
        self.assertEqual(link, self.c["base"] + "/" + self.token("app-happ-az"))
        raw = json.loads(fetch(data, self.token("app-happ-az"))[1])
        auto, = (v for v in raw if "observatory" in v)
        self.assertEqual(len(raw), 7)
        self.assertEqual(auto["dns"], raw[0]["dns"])
        self.assertNotIn(self.u["vpn"], str(raw))
        self.assertNotIn("observatory", str(fetch(data, self.token("happ-az"))[1]))
        self.u["device_binding"] = dict(nonce="a"*64)
        data = self.build()
        self.assertEqual(subscription_links.app_link(self.c, self.u, data, "incy"), {})
        self.assertIn(b"404", fetch(data, self.token("app-happ-az"))[0])

    def test_onexray_wire_format_refresh_and_no_credential_expansion(self):
        agent = "v2rayN/27.1.1 OneXray/27.1.1 (linux)"
        self.u["subscription_points"] = POLICY
        token = self.token("app-happ-az")
        for extra in ([], ["203.0.113.99/32"]):
            self.routes.extend(extra)
            data = self.build()
            original = json.loads(fetch(data, token)[1])
            headers, raw = fetch(data, token, agent=agent)
            self.assertIn(b"200 OK", headers)
            self.assertNotIn(self.u["vpn"].encode(), raw)
            self.assertNotIn(b"vnext", raw)
            self.assertEqual(len(json.loads(raw)), len(original))
            for other, old in zip(json.loads(raw), original):
                for left, right in zip(other["outbounds"], old["outbounds"]):
                    if right["protocol"] == "vless":
                        dest, = right["settings"]["vnext"]
                        self.assertEqual(left["settings"]["id"], self.u["az"])
                        self.assertEqual(left["settings"]["address"], dest["address"])
                        left["settings"] = right["settings"]
                self.assertEqual(old, other)
                self.assertEqual("203.0.113.99/32" in str(other["routing"]), bool(extra))
            self.assertEqual(json.loads(fetch(data, token, agent="v2rayN/27.1.1")[1]), original)
        self.u["hub_access"] = dict(disabled_modes=["az"])
        self.assertIn(b"404", fetch(self.build(), token, agent=agent)[0])
        self.u["hub_access"] = {}
        self.u["device_binding"] = dict(nonce="a"*64)
        self.assertIn(b"404", fetch(self.build(), token, agent=agent)[0])

    def test_sing_selector_pins_each_target_and_keeps_dns_and_fakeip_cache(self):
        for split in (True, False):
            self.u["transport"] = dict(singbox=["safari", split])
            self.u.pop("subscription_points", None)
            old = json.loads(fetch(self.build(), self.token("singbox"))[1])
            self.u["subscription_points"] = dict(via=POLICY["via"] + [dict(label="East",host="east.example")], auto=False)
            new = json.loads(fetch(self.build(), self.token("singbox"))[1])
            group = new["outbounds"][0]
            self.assertEqual(group["outbounds"], ["Основной", "West", "East"])
            self.assertEqual(group["default"], "Основной")
            self.assertEqual(new["dns"], old["dns"])
            self.assertEqual(new["experimental"], old["experimental"])
            self.assertEqual(group["tag"], new["route"]["final"])
            for index, (tag, host) in enumerate(zip(group["outbounds"], ["vpn.example","192.0.2.12","east.example"])):
                selected, = (v for v in new["outbounds"] if v["tag"] == tag)
                self.assertEqual(selected["uuid"], self.u["az"])
                if split:
                    inbound, = (i for i in new["inbounds"] if i.get("listen_port") == selected["server_port"])
                    route, = (r for r in new["route"]["rules"] if r.get("inbound") == [inbound["tag"]])
                    self.assertEqual(route["override_address"], host)
                else:
                    self.assertEqual(selected["server"], host)

    def test_first_sample_after_upgrade_and_two_entries_have_one_counter(self):
        self.u["subscription_points"] = POLICY
        initial = self.build()
        old = copy.deepcopy(self.u)
        # A new Xray invocation refreshes the cursor even with no new traffic.
        with patch.object(m, "quota_sample", return_value=("c"*32, {})) as sample:
            m.collect_quotas(self.c)
            self.assertEqual(self.u["quota"], dict(old["quota"], run="c"*32, raw=[0]*4))
            self.assertEqual(initial, self.build())
            sample.return_value = ("c"*32, {"user>>>alice@az>>>traffic>>>uplink": 13,
                                           "user>>>alice@az>>>traffic>>>downlink": 17})
            m.collect_quotas(self.c)
            m.collect_quotas(self.c)
            self.assertEqual(m.usage(self.u["quota"]), dict(up=133, down=97, limit=300))
            data = self.build()
            for app in ("app-happ-az", "happ-az", "singbox"):
                self.assertIn(b"upload=133; download=97; total=300", fetch(data, self.token(app))[0])
            sample.return_value = ("c"*32, {"user>>>alice@az>>>traffic>>>uplink": 13,
                                           "user>>>alice@az>>>traffic>>>downlink": 87})
            m.collect_quotas(self.c)
            for app in ("app-happ-az", "happ-az", "singbox"):
                self.assertIn(b"404", fetch(self.build(), self.token(app))[0])
            self.assertTrue(m.p.active(self.c["users"]["bob"]))

    def test_closed_modes_expiry_revocation_and_device_gate(self):
        self.u.update(subscription_points=POLICY, hub_access=dict(disabled_modes=["vpn"]))
        data = self.build()
        key = self.token("app-happ-both")
        self.assertNotIn(self.u["vpn"].encode(), fetch(data, key)[1])
        self.u["device_binding"] = dict(nonce="a"*64)
        data = self.build()
        self.assertIn("/"+key, data["_bindings"])
        self.assertNotIn("/"+self.token("singbox"), data)
        self.u.pop("device_binding")
        for change in (dict(expires=1), dict(quota=dict(self.u["quota"], up=220)),
                       dict(hub_access=dict(paused=True)), dict(page_apps=["v2rayng"])):
            saved = dict(self.u)
            self.u.update(change)
            self.assertIn(b"404", fetch(self.build(), key)[0])
            self.u.clear()
            self.u.update(saved)


if __name__ == "__main__":
    unittest.main()
