"""Synthetic mixed cards. Exercise actual registry, IPC views, CCDs and Xray projection."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "overlay/bin"), str(ROOT / "vless")]
import az_clients as hub
import az_access
import az_bot_reader
import az_connections
import access_policy


class Matrix(unittest.TestCase):
    def put(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / hub.STORE
        self.key = "1" * 20
        self.path.parent.mkdir(parents=True, exist_ok=True)
        for i, iface in enumerate(("antizapret", "vpn", "antizapret-awg", "vpn-awg3", "vpn-awg31")):
            folder, peer = ("wireguard", "# Client = one\n[Peer]") if i < 2 else ("amnezia/amneziawg", "[Peer]\n# one")
            self.put(f"etc/{folder}/{iface}.conf", f"{peer}\nPublicKey = fake{i}\nAllowedIPs = 10.77.2.{i+1}/32\n")
        self.put("etc/amnezia/amneziawg/obfuscation3.env", "AWG_RandomTrailers=on\n")
        for mode, folder in (("antizapret", "ccd"), ("vpn", "ccd2")):
            self.put(f"etc/openvpn/server/{folder}/DEFAULT", "push route\n")
            for proto in ("tcp", "udp"):
                unit = mode + "-" + proto
                self.put(f"etc/openvpn/server/{unit}.conf",
                         f"client-config-dir {folder}\nmanagement /run/openvpn-server/{unit}.sock unix\n")
        self.put("etc/openvpn/easyrsa3/pki/ca.crt", "test issuer")
        self.put("etc/openvpn/easyrsa3/pki/index.txt", "V\t360101000000Z\t\tFE\tunknown\t/CN=one\n")
        self.state = self.put("etc/antizapret-vless/state.json",
                              json.dumps(dict(users={"one": dict(az="first", vpn="second", expires=0)})))
        rows = hub.inspect(self.root)["records"]
        self.refs = {r["source"]: r["ref"] for r in rows}
        self.group = dict(refs=list(self.refs.values()), description="retained", public=[self.refs["vless"]],
                          devices={"d"*12: dict(label="phone", refs=[self.refs["awg31/vpn"]])},
                          share={"token": "private", "items": []})
        hub.save(self.path, {self.key: self.group})

    def show(self):
        return hub.request(self.root, "show", self.key)

    def arg(self, edits):
        return "matrix:" + self.show()["connections"]["revision"] + ":" + edits

    def apply(self, action):
        args = (self.root, "access", self.key, action)
        plan = hub.request(*args)
        hub.request(*args, plan["confirm"])

    def test_read_preview_confirm_and_reverse(self):
        before = self.path.read_bytes()
        files = {f: f.read_bytes() for f in (self.root / "etc").rglob("*") if f.is_file()}
        card = self.show()
        view = az_bot_reader.card_view(card)
        self.assertEqual(view["connections"], card["connections"])
        self.assertNotIn("private", json.dumps(view))
        rows = {r["id"]: r for r in view["connections"]["rows"]}
        self.assertEqual(set(rows), set(az_connections.PROTOCOLS))
        self.assertIsNone(rows["awg2"]["vpn"])
        self.assertNotEqual(rows["awg3"]["label"], rows["awg31"]["label"])
        self.assertIs(rows["wg"]["vpn"], True)
        args = (self.root, "access", self.key, self.arg("wg.vpn.off,vless.az.off"))
        plan = hub.request(*args)
        self.assertEqual(plan["changes"], ["Отключить WireGuard / AWG 1.5 · Полный VPN", "Отключить VLESS · AntiZapret"])
        self.assertEqual(self.path.read_bytes(), before)
        hub.request(*args, plan["confirm"])
        with self.assertRaises(ValueError):
            hub.request(*args, plan["confirm"])
        after = hub.load(self.path)[self.key]
        self.assertEqual(after.pop("connections"), {"wg": {"vpn": False}, "vless": {"az": False}})
        after.pop("generation")
        self.assertEqual(after, json.loads(before)["groups"][self.key])
        self.assertEqual(files, {f: f.read_bytes() for f in files})
        self.apply(self.arg("wg.vpn.on,vless.az.on"))
        after = hub.load(self.path)[self.key]
        after.pop("generation")
        self.assertEqual(after, json.loads(before)["groups"][self.key])

    def test_standalone_vless_first_edit_keeps_initial_mode(self):
        conf = json.loads(self.state.read_bytes())
        user = dict(az="third", vpn="fourth", expires=0,
                    hub_access=dict(until=0, paused=False, disabled_modes=["vpn"]))
        conf["users"]["guest"] = user
        self.state.write_text(json.dumps(conf))
        key = hub.fingerprint("vless", ["third", "fourth"])[:20]
        original = self.path.read_bytes()
        card = hub.request(self.root, "show", key)
        self.assertFalse(card["connections"]["rows"][0]["vpn"])
        self.assertEqual(self.path.read_bytes(), original)
        self.put("etc/antizapret-vless/server.json",
                 json.dumps(dict(inbounds=[dict(settings=dict(clients=[dict(id=k) for k in ("second", "third")]))])))
        self.apply(self.arg("vless.az.off"))
        access_policy.project_access(conf, self.path)
        self.state.write_text(json.dumps(conf))
        with patch.object(az_access, "firewall"), patch.object(az_access, "openvpn"):
            self.assertNotIn("waiting_since", az_access.sync(self.root, lambda *a, **k: ""))
        args = (self.root, "describe", key, "changed")
        hub.request(*args, hub.request(*args)["confirm"])
        access_policy.project_access(conf, self.path)
        self.assertEqual(user["hub_access"]["disabled_modes"], ["vpn"])
        self.assertEqual(hub.load(self.path)[key]["connections"], {"vless": {"vpn": False}})

    def test_vless_matrix_wakes_existing_oneshot_on_both_edges(self):
        conf = json.loads(self.state.read_bytes())
        live = self.put("etc/antizapret-vless/server.json", "{}")
        def publish(ids):
            access_policy.project_access(conf, self.path)
            self.state.write_text(json.dumps(conf))
            live.write_text(json.dumps(dict(inbounds=[dict(settings=dict(clients=[dict(id=i) for i in ids]))])))
        def tick():
            cycle = hub.quota_module().Cycle()
            report = az_access.sync(self.root, lambda *a, **k: "", cycle=cycle)
            self.assertFalse(report["errors"])
            return cycle, report
        publish(["first", "second"])
        with patch.object(az_access, "firewall"), patch.object(az_access, "openvpn"):
            for action, expected in (("off", ["first"]), ("on", ["first", "second"])):
                self.apply(self.arg("vless.vpn." + action))
                cycle, report = tick()
                self.assertIn("waiting_since", report)
                self.assertTrue(cycle.urgent)
                with patch.object(az_access, "run") as run:
                    az_access._early_checks(cycle)
                    run.assert_any_call("systemctl", "start", "--no-block", "az-vless-sync.service")
                pending = self.put("etc/antizapret-vless/pending.json", "{}")
                self.assertFalse(tick()[0].vless_hold)
                pending.unlink()
                publish(expected)
                cycle, report = tick()
                self.assertNotIn("waiting_since", report)
                self.assertFalse(cycle.vless_hold)
                self.assertFalse(cycle.urgent)

    def test_effective_rules_and_server_reconciliation(self):
        self.apply(self.arg("wg.vpn.off,awg31.vpn.off,vless.az.off,openvpn.az.off"))
        config = json.loads(self.state.read_bytes())
        access_policy.project_access(config, self.path)
        self.assertEqual(config["users"]["one"]["hub_access"], dict(until=0, paused=False, disabled_modes=["az"]))
        self.state.write_text(json.dumps(config))
        self.put("etc/antizapret-vless/server.json",
                 json.dumps(dict(inbounds=[dict(settings=dict(clients=[dict(id="second")]))])))
        with patch.object(az_access, "firewall") as firewall, patch.object(az_access, "disconnect") as kick:
            report = az_access.sync(self.root, lambda *a, **kw: "")
            self.assertFalse(report["errors"])
            self.assertNotIn("waiting_since", report)
            self.assertEqual({name for name, _, _ in firewall.call_args.args[0]}, {"vpn", "vpn-awg31"})
            self.assertEqual({c.args[0].name for c in kick.call_args_list}, {"antizapret-tcp.sock", "antizapret-udp.sock"})
        self.assertTrue(az_access.owned(self.root / "etc/openvpn/server/ccd/one"))
        self.assertFalse((self.root / "etc/openvpn/server/ccd2/one").exists())
        self.assertIn("access_checked", self.show())
        self.apply(self.arg("openvpn.az.on"))
        self.assertIn("access_warning", self.show())
        self.apply("pause")
        access_policy.project_access(config, self.path)
        self.assertTrue(config["users"]["one"]["hub_access"]["paused"])
        self.apply("resume")
        self.apply("+7")
        access_policy.project_access(config, self.path)
        rule = config["users"]["one"]["hub_access"]
        self.assertGreater(rule["until"], 0)
        self.assertEqual(rule["disabled_modes"], ["az"])

    def test_old_bulk_commands_and_quota_hold(self):
        self.apply("mode-vpn-off")
        self.apply(self.arg("vless.vpn.on,openvpn.az.off"))
        group = hub.load(self.path)[self.key]
        self.assertIsNone(hub.profile_access(group, "vless"))
        self.assertEqual(hub.disabled_modes(group, "wg/vpn"), ["vpn"])
        self.assertEqual(hub.disabled_modes(group, "openvpn"), ["az", "vpn"])
        self.assertTrue(hub.profile_access(dict(group, budget={"limit": 1, "used": 1}), "vless")["paused"])
        plan = hub.request(self.root, "access", self.key, "mode-vpn-off")
        self.assertIn("индивидуальные настройки", plan["warnings"][-1])
        self.apply("mode-vpn-off")
        self.assertEqual(hub.load(self.path)[self.key]["connections"], {"openvpn": {"az": False}})
        self.apply("mode-vpn-on")
        self.assertEqual(hub.disabled_modes(self.show(), "openvpn"), ["az"])
        self.assertNotIn("access", self.show())

    def test_invalid_missing_duplicate_noop_and_stale_fail_without_write(self):
        before = self.path.read_bytes()
        for value in ("wg.az.off,wg.az.on", "wg.az.on", "awg2.vpn.on", "awg2.vpn.off", "vless.az.off,",
                      "other.az.off", "", "wg.az.off,openvpn.unknown.off"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                hub.request(self.root, "access", self.key, self.arg(value))
        self.assertEqual(before, self.path.read_bytes())
        stale = self.arg("vless.vpn.off")
        self.apply("pause")
        with self.assertRaises(ValueError):
            hub.request(self.root, "access", self.key, stale)
        self.apply(self.arg("wg.az.off"))
        self.state.unlink()
        with self.assertRaises(ValueError):
            self.apply(self.arg("wg.az.on"))

    def test_revoked_certificate_does_not_create_grantable_cells(self):
        path = self.root / "etc/openvpn/easyrsa3/pki/index.txt"
        path.write_text("R" + path.read_text()[1:])
        self.assertNotIn("openvpn", {r["id"] for r in self.show()["connections"]["rows"]})
        with self.assertRaises(ValueError):
            self.apply(self.arg("openvpn.az.off"))

    def test_command_line_and_bot_never_overwrite_each_others_changes(self):
        def cli(op, *args):
            cmd = [sys.executable, "-IB", str(ROOT / "overlay/bin/az_clients.py"), "--root", str(self.root),
                   op, self.key, *args]
            return json.loads(subprocess.check_output(cmd))
        view = az_bot_reader.card_view(self.show())
        draft = "matrix:" + view["connections"]["revision"] + ":wg.vpn.off"
        pending = hub.request(self.root, "access", self.key, draft)
        change = "matrix:" + cli("show")["connections"]["revision"] + ":vless.vpn.off,openvpn.az.off"
        plan = cli("access", change)
        self.assertEqual(len(plan["changes"]), 2)
        cli("access", change, "--confirm", plan["confirm"])
        with self.assertRaises(ValueError):
            hub.request(self.root, "access", self.key, draft, pending["confirm"])
        self.assertEqual(az_bot_reader.card_view(self.show())["connections"], cli("show")["connections"])
        self.assertEqual(hub.load(self.path)[self.key]["connections"],
                         {"vless": {"vpn": False}, "openvpn": {"az": False}})

    def test_damaged_policy_never_grants_access(self):
        for value in (None, {}, {"vless": {"az": 1}}, {"vless": {"vpn": "no"}}, {"wg": {"both": True}},
                      {"custom": {"vpn": True}}, {"vless": []}):
            data = dict(version=1, groups={self.key: dict(self.group, connections=value)})
            self.path.write_text(json.dumps(data))
            with self.subTest(value=value), self.assertRaises(ValueError):
                hub.load(self.path)
            config = json.loads(self.state.read_bytes())
            user = config["users"]["one"]
            user["hub_access"] = {"paused": True, "until": 0}
            access_policy.project_access(config, self.path)
            self.assertTrue(user["hub_access"]["paused"])

    def test_detach_keeps_denial_and_merge_refuses_conflict(self):
        self.apply(self.arg("wg.vpn.off,vless.az.off"))
        args = self.root, "detach", self.key, self.refs["vless"]
        hub.request(*args, hub.request(*args)["confirm"])
        groups = hub.load(self.path)
        detached = next(g for g in groups.values() if self.refs["vless"] in g["refs"])
        self.assertEqual(hub.disabled_modes(detached, "vless"), ["az"])
        self.assertNotIn("wg", detached["connections"])
        self.assertNotIn("vless", groups[self.key]["connections"])
        self.assertEqual(hub.disabled_modes(groups[self.key], "wg"), ["vpn"])
        card = self.show()
        with self.assertRaises(ValueError):
            az_connections.merged(card, dict(profiles=[dict(source="wg/vpn", label="WireGuard")]))
        args = self.root, "merge", self.key, next(key for key in groups if key != self.key)
        hub.request(*args, hub.request(*args)["confirm"])
        self.assertEqual(hub.load(self.path)[self.key]["connections"],
                         {"wg": {"vpn": False}, "vless": {"az": False}})


if __name__ == "__main__":
    unittest.main()
