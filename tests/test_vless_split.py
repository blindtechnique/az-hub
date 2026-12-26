"""Offline contracts for the installed az-vless CLI used by the bot and restore."""
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vless"))
import manage as m
from test_vless import fixture


class VlessCommands(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(m, ETC=root, STATE=root/"state.json", FEED=root/"feed.json",
                                         SERVER=root/"server.json", CONFIRM=root/"tickets",
                                         XR=root/"xray", STATS=root/"stats.py"))
        self.config = dict(fixture(), xhttp_port=24444, tls_port=443)
        self.user = self.config["users"]["alice"]
        self.nets = [self.config["fake"]]
        self.enterContext(patch.object(m.net, "discover", return_value=self.nets))
        self.save()

    def save(self):
        for path, data in m.build(self.config, self.nets, m.XR, verify=False).items():
            m.write(path, data)

    def cli(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            m.main(m.parser().parse_args(args))
        return json.loads(out.getvalue()) if out.getvalue() else None

    def update(self):
        def publish(c, *args, **kwargs):
            for path, data in m.build(c, self.nets, m.XR, verify=False).items():
                m.write(path, data)
            (m.ETC/"pending.json").unlink(missing_ok=True)
        with (patch.object(m, "stage", return_value=m.ETC/"release"),
              patch.object(m.service_files, "order_legacy_recovery", return_value=False),
              patch.object(m, "project_access"), patch.object(m, "_apply", side_effect=publish)):
            self.cli("update", "--xray", "local", "--sha256", "test")
        return json.loads(m.FEED.read_bytes())

    def test_update_distinguishes_151_and_alpha_with_identical_happ_json_policy(self):
        self.user["legacy_links"] = {"page-az":"d"*64, "app-happ-az":"e"*64}
        bob = self.config["users"]["bob"] = m.p.new_user()
        bob.update(page_apps=["happ"], page_json=True)
        for disabled in ([], ["vpn"], ["az"]):
            with self.subTest(disabled=disabled):
                self.user["hub_access"] = dict(disabled_modes=disabled)
                self.save()
                before = json.loads(m.FEED.read_bytes())
                self.assertEqual(self.update(), before)
                self.assertFalse(self.cli("list", "--all")["alice"]["page_amnezia"])
                # Alpha published these keys before storing a separate switch.
                with patch.dict(self.user, page_amnezia=True):
                    previous = m.profile_delivery.render_feed(self.config, self.nets)
                m.write(m.FEED, m.encode(previous))
                self.assertEqual(self.update(), previous)
                self.assertEqual(self.update(), previous)
                view = self.cli("list", "--all")
                self.assertTrue(view["alice"]["page_amnezia"])
                self.assertFalse(view["bob"]["page_amnezia"])
                self.assertEqual(m.read()["users"]["bob"], bob)
                self.assertEqual(m.read()["users"]["alice"], dict(self.user, page_amnezia=True))

    def test_update_rejects_stale_incomplete_or_foreign_grants(self):
        with patch.dict(self.user, page_amnezia=True):
            issued = m.profile_delivery.render_feed(self.config, self.nets)
        path = m.mobile_path(self.config, self.user, "page-az")
        key = next(iter(issued["pages"][path]["amneziaFiles"].values()))
        group = issued["downloads"]["/" + key]["group"]
        for damage in ("foreign", "binding", "wrong-mode", "unlisted", "missing", "detached", "hidden", "corrupt"):
            with self.subTest(damage=damage):
                bad = copy.deepcopy(issued)
                if damage == "foreign":
                    bad["groups"][group]["profiles"][0]["uid"] = self.user["vpn"]
                elif damage == "binding":
                    bad["_bindings"] = {group: {}}
                elif damage == "wrong-mode":
                    bad["downloads"]["/" + key]["mode"] = "vpn"
                elif damage == "unlisted":
                    bad["pages"][path].pop("amneziaFiles")
                elif damage == "missing":
                    del bad["downloads"]["/" + key]
                elif damage == "detached":
                    bad["pages"][path]["combined"] = []
                elif damage == "hidden":
                    for page in bad["pages"].values():
                        page.pop("amneziaFiles", None)
                m.write(m.FEED, b"{" if damage == "corrupt" else m.encode(bad))
                before = [f.read_bytes() for f in (m.FEED, m.STATE, m.SERVER)]
                with self.assertRaises(ValueError):
                    self.update()
                self.assertEqual(before, [f.read_bytes() for f in (m.FEED, m.STATE, m.SERVER)])
                self.assertFalse((m.ETC/"pending.json").exists())
                self.assertFalse(self.cli("list", "--all")["alice"]["page_amnezia"])
        m.FEED.unlink()
        self.assertNotIn("/" + key, self.update()["downloads"])
        for rule in (dict(page_amnezia=False), dict(page_json=False), dict(page_apps=["v2rayng"]),
                     dict(device_binding=dict(nonce="a"*64)), dict(expires=1), dict(hub_access=dict(paused=True)),
                     dict(token="a"*64)):
            with self.subTest(rule=rule), patch.dict(self.user, rule):
                m.write(m.STATE, m.encode(self.config))
                m.write(m.FEED, m.encode(issued))
                self.assertFalse(any(g.get("amnezia") for g in self.update().get("downloads", {}).values()))
                self.assertFalse(self.cli("list", "--all")["alice"]["page_amnezia"])

    def test_staged_cli_runs_without_checkout(self):
        release = m.ETC / "release"
        release.mkdir()
        for name in m.FILES:
            shutil.copyfile(ROOT / "vless" / name, release / name)
        result = subprocess.run([sys.executable, "-EBs", release / "manage.py", "--help"],
                                cwd=release.parent, text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        for command in ("subscriptions", "device-binding", "prepare", "confirm", "stats"):
            self.assertIn(command, result.stdout)

    def test_existing_feed_preserves_grants_across_all_transports(self):
        self.user["legacy_links"] = {"app-happ-az": "b"*64}
        self.user["hub_access"] = {"disabled_modes": ["vpn"]}
        self.save()
        before = {path: path.read_bytes() for path in (m.STATE, m.FEED, m.SERVER)}
        for app in ("happ", "incy"):
            self.assertEqual(self.cli("subscriptions", "alice", "--app", app),
                             {app: self.config["base"] + "/" + "b"*64})
        # A previous two-mode Happ URL stays valid with just the allowed UUID.
        # INCY must not reissue it as a new two-mode grant.
        both = self.cli("subscriptions", "alice", "--app", "happ", "--access", "both")
        path = both["happ"].removeprefix(self.config["base"])
        group = json.loads(before[m.FEED])["groups"][path]
        self.assertEqual(group["scope"], "az")
        self.assertEqual({row["uid"] for row in group["profiles"]}, {self.user["az"]})
        self.assertEqual(self.cli("subscriptions", "alice", "--app", "incy", "--access", "both"), {})
        for transport in ("--tcp", "--xhttp", "--xhttp-tls"):
            data = self.cli("export", "alice", transport, "--file-app", "happ", "--mode", "az")
            self.assertIn(self.user["az"], str(data))
            self.assertNotIn(self.user["vpn"], str(data))
            with self.assertRaises(ValueError):
                self.cli("export", "alice", transport, "--file-app", "amnezia", "--mode", "vpn")
        self.assertEqual(before, {path: path.read_bytes() for path in before})

    def test_existing_page_requires_both_policy_and_published_scope(self):
        page = m.ETC/"page.json"
        self.user["legacy_links"] = {"page-az": "d"*64}
        self.save()
        args = ("subscriptions", "alice", "--page", "az")
        with patch.object(m.profile_delivery, "Path", return_value=page):
            expected = {"page": self.config["base"] + "/" + "d"*64}
            self.assertEqual(self.cli(*args), expected)
            page.write_text('{"enabled":false}')
            self.assertEqual(self.cli(*args), {})
            page.write_text('{"enabled":true}')
            self.assertEqual(self.cli(*args), expected)
            feed = json.loads(m.FEED.read_bytes())
            del feed["pages"]["/" + "d"*64]
            m.write(m.FEED, m.encode(feed))
            self.assertEqual(self.cli(*args), {})

    def test_no_subscription_base_still_allows_local_export(self):
        self.config.update(base="", tls_port=0)
        self.save()
        self.assertEqual(json.loads(m.FEED.read_bytes()), {})
        self.assertEqual(self.cli("subscriptions", "alice"), {})
        profile = self.cli("export", "alice", "--tcp")
        self.assertEqual(profile["subscription"], "")
        self.assertIn(self.user["az"], str(profile["az"]))
        self.assertNotIn(self.user["vpn"], str(profile["az"]))

    def test_confirmation_survives_meter_update_only(self):
        self.config["policy_revision"] = "a"*32
        self.user["quota"] = m.meter("alice", 1024, ("a"*32, {}))
        self.save()
        with patch.object(m, "apply") as apply:
            token = self.cli("prepare", "renew", "alice", "42", "7")
            self.user["quota"]["up"] = 128
            self.save()
            self.cli("confirm", token, "42")
            with self.assertRaises(FileNotFoundError):
                self.cli("confirm", token, "42")
            token = self.cli("prepare", "renew", "alice", "42", "7")
            self.user["quota"]["limit"] += 1
            self.save()
            with self.assertRaisesRegex(ValueError, "устарело"):
                self.cli("confirm", token, "42")
            apply.assert_called_once()
            updated = apply.call_args.args[0]["users"]["alice"]
            self.assertEqual(updated["quota"]["up"], 128)
            self.assertGreater(updated["expires"], 0)

    def test_stats_rejects_restart_and_never_forwards_secrets(self):
        up = "user>>>alice@az>>>traffic>>>uplink"
        down = "user>>>alice@vpn>>>traffic>>>downlink"
        raw = json.dumps({"stat": [{"name": up, "value": "23"}, {"name": down, "value": 4},
                                   {"name": "unrelated", "value": 1}]})
        with (patch.object(m.subprocess, "check_output") as query,
              patch.object(m.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"saved")) as writer):
            query.side_effect = ["a"*32, raw, "b"*32]
            with self.assertRaisesRegex(ValueError, "перезапустился"):
                m.record_traffic(self.config)
            writer.assert_not_called()
            query.side_effect = ["a"*32, raw, "a"*32]
            self.assertEqual(m.record_traffic(self.config, retiring=True),
                             ("a"*32, {up: 23, down: 4, "unrelated": 1}))
            writer.assert_called_once()
            self.assertEqual(writer.call_args.args[0], [sys.executable, "-I", m.STATS, "ingest-vless"])
            expected_id = hashlib.sha256(m.encode([self.user["az"], self.user["vpn"]])).hexdigest()
            self.assertEqual(json.loads(writer.call_args.kwargs["input"]), {
                "invocation": "a"*32, "users": {"alice": {"identity": expected_id, "active": False}},
                "traffic": {"alice@az": {"uplink": 23}, "alice@vpn": {"downlink": 4}}})

    def test_verification_rejects_duplicate_users(self):
        row = dict(email="alice@az", account={"id": self.user["az"]})
        with patch.object(m, "api", return_value=json.dumps({"users": [row, row]})):
            with self.assertRaisesRegex(ValueError, "Повтор"):
                m.verify_accounts()

    def test_speed_rejects_stale_device_before_network_changes(self):
        owner = m.ETC/"owner"
        owner.write_text("{}")
        with (patch.object(m.net, "OWNER", owner), patch.object(m.net, "speed_addresses") as addresses,
              patch.object(m, "api") as api, self.assertRaisesRegex(ValueError, "изменился")):
            m.speed_routes(self.config, json.loads(m.SERVER.read_bytes()), {}, ["stale"])
        api.assert_not_called()
        addresses.assert_not_called()


if __name__ == "__main__":
    unittest.main()
