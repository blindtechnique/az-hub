"""VLESS app compatibility. Exercise the actual CLI, feed and opaque download grants offline."""
import base64
import contextlib
import copy
import io
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vless"))
import amnezia
import feed
import manage as m
from test_vless import fixture


def fetch(data, token, method="GET", *, agent=""):
    a, b = socket.socketpair()
    with a, b:
        extra = f"User-Agent: {agent}\r\n" if agent else ""
        b.sendall(f"{method} /{token} HTTP/1.0\r\n{extra}\r\n".encode())
        feed.Feed(a, ("127.0.0.1", 0), data)
        a.shutdown(socket.SHUT_WR)
        with b.makefile("rb") as response:
            return response.read().split(b"\r\n\r\n", 1)


class AppExport(unittest.TestCase):
    def setUp(self):
        self.c = dict(fixture(), xhttp_port=24443, tls_port=8443, az="172.24.99.0/24")
        self.user = self.c["users"]["alice"]
        self.nets = [self.c["fake"], "203.0.113.71/32"]
        self.enterContext(patch.object(m.net, "discover", return_value=self.nets))
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(m, ETC=tmp, FEED=tmp / "feed.json", read=lambda: self.c))

    def build(self):
        raw = m.build(self.c, self.nets, None, verify=False)[m.FEED]
        m.FEED.write_bytes(raw)
        return json.loads(raw)

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            m.main(m.parser().parse_args(args))
        return json.loads(out.getvalue())

    def check_key(self, uri, source, mode):
        self.assertRegex(uri, "^vpn://[A-Za-z0-9_-]+$")
        packed = base64.urlsafe_b64decode(uri[6:] + "===")
        raw = zlib.decompress(packed[4:])
        self.assertEqual(len(raw), struct.unpack(">I", packed[:4])[0])
        obj = json.loads(raw)
        self.assertEqual(obj["defaultContainer"], "amnezia-xray")
        container, = obj["containers"]
        self.assertEqual(container["container"], obj["defaultContainer"])
        self.assertIs(container["xray"]["isThirdPartyConfig"], True)
        expected = copy.deepcopy(source)
        host = source["outbounds"][0]["settings"]["vnext"][0]["address"]
        stream = source["outbounds"][0]["streamSettings"]
        if stream["security"] == "tls":
            self.assertEqual(obj["hostName"].lower(), host.lower())
            expected["outbounds"][0]["settings"]["vnext"][0]["address"] = obj["hostName"]
        else:
            self.assertEqual(obj["hostName"], host)
        if mode == "az":
            self.assertEqual((obj["dns1"], obj["dns2"]), ("172.24.99.1",) * 2)
            direct, = (o for o in expected["outbounds"] if o["tag"] == "direct")
            direct["settings"]["domainStrategy"] = "ForceIPv4"
        else:
            self.assertNotIn("dns1", obj)
            self.assertNotIn("dns2", obj)
        self.assertEqual(json.loads(container["xray"]["last_config"]), expected)
        self.assertIn(self.user[mode], str(expected))
        self.assertNotIn(self.user["vpn" if mode == "az" else "az"], str(obj))
        self.assertNotIn(self.c["private"], str(obj))

    def test_android_address_resolution_keeps_tls_name_and_routing(self):
        for host in ("az.example", "Az.EXAMPLE", "AZ.EXAMPLE"):
            for mode in ("az", "vpn"):
                with self.subTest(host=host, mode=mode):
                    source = m.admin_file(self.c, "alice", "happ", "tls", mode)
                    proxy = source["outbounds"][0]
                    proxy["settings"]["vnext"][0]["address"] = host
                    proxy["streamSettings"]["tlsSettings"]["serverName"] = host
                    uri = amnezia.export_uri(source, "test")
                    self.check_key(uri, source, mode)
                    key = json.loads(zlib.decompress(base64.urlsafe_b64decode(uri[6:]+"===")[4:]))
                    raw = key["containers"][0]["xray"]["last_config"]
                    # Android Xray.kt resolves the host and replaces it in the entire JSON.
                    for ip in ("192.0.2.1", "192.0.2.2"):
                        resolved = json.loads(raw.replace(key["hostName"], ip))
                        server = resolved["outbounds"][0]
                        self.assertEqual(server["settings"]["vnext"][0]["address"], ip)
                        self.assertEqual(server["streamSettings"], proxy["streamSettings"])
                        self.assertEqual(resolved.get("dns"), source.get("dns"))
                        self.assertEqual(resolved.get("routing"), source.get("routing"))

    def test_cli_export_preserves_original_json_and_routing(self):
        self.user["page_amnezia"] = True
        original = copy.deepcopy(self.c)
        self.assertTrue(self.cli("list", "--all")["alice"]["native_apps"])
        for transport, option in (("tcp", "--tcp"), ("xhttp", "--xhttp"), ("tls", "--xhttp-tls")):
            for mode in ("az", "vpn"):
                with self.subTest(transport=transport, mode=mode):
                    source = m.admin_file(self.c, "alice", "happ", transport, mode)
                    before = copy.deepcopy(source)
                    key = amnezia.export_uri(source, "Проверка")
                    self.assertEqual(source, before)
                    self.check_key(key, source, mode)
                    key = self.cli("export", "alice", option, "--mode", mode, "--file-app", "amnezia")
                    self.check_key(key, before, mode)
        self.assertEqual(original, self.c)

    def test_pre_key_release_keeps_68_downloads_until_explicit_opt_in(self):
        # 1.5.1 could have all three transports, Happ and JSON, but no key grant.
        original = self.build()
        self.assertEqual((sum(k.startswith("/") for k in original), len(original["groups"]),
                          len(original["pages"]), len(original["downloads"])), (19, 6, 3, 68))
        self.assertFalse(self.cli("list", "--all")["alice"]["page_amnezia"])
        self.assertFalse(any("amneziaFiles" in page or "amneziaKeys" in page
                             for page in original["pages"].values()))
        with self.assertRaises(ValueError):
            self.cli("export", "alice", "--file-app", "amnezia")
        # Neither the old CLI syntax nor disabling and re-enabling JSON is consent.
        all_apps = "happ,v2rayng,singbox:on"
        for policy in ("v2rayng:on", "happ:off", "happ:on", all_apps):
            m.change_access(self.c, "alice", "page-policy", policy, 0)
            self.assertFalse(any(g.get("amnezia") for g in self.build().get("downloads", {}).values()))
        self.assertEqual(original, self.build())

        m.change_access(self.c, "alice", "page-policy", all_apps + ":amnezia=on", 0)
        enabled = self.build()
        keys = set(enabled["downloads"]) - set(original["downloads"])
        self.assertEqual(len(keys), 18)
        for section in ("groups", "pages", "downloads"):
            for path, grant in original[section].items():
                if section == "pages":
                    self.assertEqual({k:v for k,v in enabled[section][path].items() if k != "amneziaFiles"}, grant)
                else:
                    self.assertEqual(enabled[section][path], grant)
        m.change_access(self.c, "alice", "page-policy", all_apps + ":amnezia=off", 0)
        revoked = self.build()
        self.assertEqual(revoked, original)
        for path in keys:
            self.assertIn(b"200 OK", fetch(enabled, path[1:])[0])
            for data in (original, revoked):
                for method in ("GET", "HEAD"):
                    self.assertIn(b"404", fetch(data, path[1:], method)[0])

    def test_page_keys_match_only_issued_happ_files(self):
        self.user["page_amnezia"] = True
        data = self.build()
        for page in data["pages"].values():
            mapping = page["amneziaFiles"]
            tokens = {tok for app, _, _, _, files in page["combined"] if app == "happ" for _, _, tok in files}
            self.assertEqual(tokens, set(mapping))
            for original, key in mapping.items():
                self.assertNotIn(key, tokens)
                grant = data["downloads"]["/" + key]
                self.assertTrue(grant["amnezia"])
                self.assertEqual(page, data["pages"][grant["page"]])
                self.assertEqual(grant["group"], data["downloads"]["/" + original]["group"])
                source = json.loads(fetch(data, original)[1])
                headers, body = fetch(data, key)
                self.assertIn(b"200 OK", headers)
                self.assertIn(b"no-store", headers)
                self.assertIn(b"no-referrer", headers)
                self.assertEqual(fetch(data, key, "HEAD")[1], b"")
                self.check_key(body.decode().strip(), source, grant["mode"])
        self.assertIn(b"404", fetch(data, key + "?mode=both")[0])
        self.user["token"] = "d" * 64
        self.assertIn(b"404", fetch(self.build(), key)[0])

    def test_independent_amnezia_keeps_keys_without_json_or_subscription(self):
        self.user["page_amnezia"] = True
        baseline = self.build()
        path = m.mobile_path(self.c, self.user, "page-az")
        legacy = baseline["pages"][path]["amneziaFiles"]
        m.change_access(self.c, "alice", "page-policy", ":off:amnezia=on", 0)
        data = self.build()
        self.assertTrue(self.cli("list", "--all")["alice"]["page_amnezia"])
        self.assertEqual(self.cli("page-policy", "alice"), dict(apps=[], json=False, amnezia=True))
        page = data["pages"][path]
        self.assertFalse(page["choices"] or page["combined"] or page["files"] or page.get("amneziaFiles"))
        self.assertEqual({t for _, _, t in page["amneziaKeys"]}, set(legacy.values()))
        self.assertEqual(m.app_link(self.c, self.user, data, "incy"), {})
        for token in legacy:
            self.assertIn(b"404", fetch(data, token)[0])
        for scope in ("az", "vpn", "both"):
            source = m.mobile_path(self.c, self.user, "app-happ-" + scope)
            self.assertNotIn(source, data.get("groups", {}))
            self.assertIn(b"404", fetch(data, source[1:])[0])
            specific = data["pages"][m.mobile_path(self.c, self.user, "page-" + scope)]
            self.assertNotIn(source, str(specific))
            self.assertEqual({mode for _, mode, _ in specific["amneziaKeys"]},
                             {"az", "vpn"} if scope == "both" else {scope})
            for kind, mode, token in specific["amneziaKeys"]:
                headers, uri = fetch(data, token)
                self.assertIn(b"200 OK", headers)
                self.check_key(uri.decode(), m.admin_file(self.c, "alice", "happ", kind, mode), mode)
        for rule in (dict(device_binding=dict(nonce="a"*64)), dict(hub_access=dict(disabled_modes=["az"])),
                     dict(hub_access=dict(paused=True)), dict(expires=1)):
            with self.subTest(rule=rule), patch.dict(self.user, rule):
                narrowed = self.build()
                for key in legacy.values():
                    self.assertIn(b"404", fetch(narrowed, key)[0])

    def test_explicit_amnezia_switch_does_not_change_other_permissions(self):
        path = m.mobile_path(self.c, self.user, "page-az")
        m.change_access(self.c, "alice", "page-policy", "happ:off:amnezia=on", 0)
        data = self.build()
        page = data["pages"][path]
        self.assertTrue(page["combined"] and page["amneziaKeys"])
        self.assertFalse(page["files"] or any(row[4] for row in page["combined"]))
        self.assertTrue(m.app_link(self.c, self.user, data, "incy"))
        m.change_access(self.c, "alice", "page-policy", "happ:on:amnezia=off", 0)
        data = self.build()
        updated = data["pages"][path]
        self.assertTrue(updated["files"])
        self.assertFalse(updated.get("amneziaKeys") or updated.get("amneziaFiles"))
        for _, _, key in page["amneziaKeys"]:
            self.assertIn(b"404", fetch(data, key)[0])
        self.assertEqual(updated["combined"][0][3], page["combined"][0][3])
        old = copy.deepcopy(self.user)
        for invalid in (":on:amnezia=on", ":off:amnezia=off", "happ:off:amnezia=yes", "happ:on:"):
            with self.assertRaises(ValueError):
                m.change_access(self.c, "alice", "page-policy", invalid, 0)
            self.assertEqual(self.user, old)

    def test_bound_profile_cannot_change_to_key_only_or_lose_happ(self):
        self.user.update(device_binding=dict(nonce="a"*64), page_apps=["happ"], page_json=False)
        before = copy.deepcopy(self.user)
        for arg in (":off:amnezia=on", "happ:off:amnezia=on", "v2rayng:off:amnezia=off"):
            with self.assertRaises(ValueError):
                m.change_access(self.c, "alice", "page-policy", arg, 0)
            self.assertEqual(before, self.user)
        del self.user["device_binding"]
        self.user.update(page_apps=[], page_amnezia=True)
        name = "azd" + "1"*12
        self.c["users"][name] = self.c["users"].pop("alice")
        with self.assertRaisesRegex(ValueError, "Happ"):
            self.cli("--device-key", m.device_ref(self.user), "device-binding", name, "bind")
        self.assertNotIn("device_binding", self.user)

    def test_restrictions_revoke_keys_and_preserve_other_grants(self):
        self.user["page_amnezia"] = True
        before = self.build()
        page = m.mobile_path(self.c, self.user, "page-az")
        key = next(iter(before["pages"][page]["amneziaFiles"].values()))
        for rule in (dict(page_amnezia=False), dict(device_binding=dict(nonce="a"*64)),
                     dict(hub_access=dict(disabled_modes=["az"])), dict(expires=1), dict(hub_access=dict(paused=True)),
                     dict(quota=dict(limit=3, up=1, down=2, raw=[0]*4, run="b"*32))):
            with self.subTest(rule=rule), patch.dict(self.user, rule):
                data = self.build()
                self.assertIn(b"404", fetch(data, key)[0])
                self.assertNotIn("amneziaFiles", data.get("pages", {}).get(page, {}))
                with self.assertRaises(ValueError):
                    self.cli("export", "alice", "--file-app", "amnezia")
                if rule.get("page_amnezia") is False:
                    self.assertEqual(data["groups"], before["groups"])
                    self.assertEqual(data["pages"][page]["choices"], before["pages"][page]["choices"])
        self.assertEqual(before, self.build())

    def test_incy_reuses_only_active_published_happ_grants(self):
        data = self.build()
        for scope in ("az", "vpn", "both"):
            expected = self.cli("subscriptions", "alice", "--access", scope, "--app", "happ")
            self.assertEqual(self.cli("subscriptions", "alice", "--access", scope, "--app", "incy"),
                             dict(incy=expected["happ"]))
        for rule in (dict(page_apps=["v2rayng"]), dict(device_binding=dict(nonce="c"*64)),
                     dict(hub_access=dict(disabled_modes=["vpn"]))):
            with patch.dict(self.user, rule):
                self.assertEqual(m.app_link(self.c, self.user, data, "incy", "both"), {})
                self.build()
                self.assertEqual(self.cli("subscriptions", "alice", "--app", "incy", "--access", "both"), {})
        data["groups"].clear()
        self.assertEqual(m.app_link(self.c, self.user, data, "incy"), {})

    def test_existing_links_refresh_server_routes_without_widening_access(self):
        self.user["page_amnezia"] = True
        data = self.build()
        page = m.mobile_path(self.c, self.user, "page-az")
        key = next(iter(data["pages"][page]["amneziaFiles"].values()))
        link = m.app_link(self.c, self.user, data, "incy")["incy"]
        token = link.rsplit("/", 1)[1]
        extra = "203.0.113.99/32"
        self.assertNotIn(extra.encode(), fetch(data, token)[1])
        self.nets.append(extra)
        updated = self.build()
        self.assertEqual(m.app_link(self.c, self.user, updated, "incy")["incy"], link)
        profiles = json.loads(fetch(updated, token)[1])
        self.assertEqual(len(profiles), 3)
        self.assertTrue(all(extra in str(profile["routing"]) for profile in profiles))
        self.assertNotIn(self.user["vpn"], str(profiles))
        key_body = fetch(updated, key)[1].decode().strip()
        original = next(t for t, k in updated["pages"][page]["amneziaFiles"].items() if k == key)
        source = json.loads(fetch(updated, original)[1])
        self.assertIn(extra, str(source["routing"]))
        self.check_key(key_body, source, "az")
        updated["groups"]["/" + token]["profiles"][0]["uid"] = self.user["vpn"]
        self.assertEqual(m.app_link(self.c, self.user, updated, "incy"), {})


if __name__ == "__main__":
    unittest.main()
