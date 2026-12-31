"""One-card reads must retain the full registry's identities and conflict checks."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_bot_reader as reader
import az_clients as hub
import az_identity
import az_quota
import az_registry_store as store


class SelectiveCards(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / hub.STORE
        self.path.parent.mkdir(parents=True)
        self.conf = self.root / "etc/wireguard/antizapret.conf"
        self.conf.parent.mkdir(parents=True)
        self.conf.write_text("".join(f"# Client = {n}\n[Peer]\nPublicKey = fixture-{n}\n"
                                     for n in ("alice", "bob", "outside")))
        vless = self.root / "etc/antizapret-vless/state.json"
        vless.parent.mkdir()
        user = dict(az="a", vpn="b", expires=0, quota=dict(limit=20, up=9, down=11))
        vless.write_text(json.dumps({"users": {"alice": user}}))
        self.inventory = hub.inspect(self.root)
        self.assertEqual(self.inventory["issues"], [])
        self.wg, self.bob, self.outside, self.vless = [p["ref"] for p in self.inventory["records"]]
        self.key = self.wg[:20]
        self.did = "000000000001"
        self.groups = {
            self.key: dict(refs=[self.wg, self.vless], description="shared", public=[self.vless],
                           devices={self.did: dict(label="phone", refs=[self.vless])}, device_limit=2,
                           access=dict(until=2000000000, paused=False, disabled_modes=["vpn"]), temporary=True,
                           speed=dict(down=20, up=10),
                           budget=dict(limit=100, used=100, throttle=2, marks={}, vless={})),
            self.bob[:20]: dict(refs=[self.bob], description="other-note", public=[],
                                budget=dict(limit=300, used=17, marks={}, vless={})),
        }
        hub.save(self.path, self.groups)

    def compare_all(self):
        original = deepcopy((self.inventory, self.groups))
        full = hub.cards(self.inventory, self.groups)
        for key, card in full.items():
            with self.subTest(key=key):
                self.assertEqual(hub.cards(self.inventory, self.groups, only=key), {key: card})
        self.assertEqual(hub.cards(self.inventory, self.groups, only="f"*20), {})
        self.assertEqual((self.inventory, self.groups), original)
        return full

    def test_selecting_a_mixed_card_keeps_revision_and_policies(self):
        card = self.compare_all()[self.key]
        self.assertTrue(card["budget"]["slowed"])
        self.assertEqual(card["profiles"][1]["device"], self.did)
        self.assertEqual(card["delete_at"], 2000000000 + 3*86400)
        before = self.path.read_bytes()
        shown = hub.request(self.root, "show", self.key)
        card["profiles"][1]["exhausted"] = True
        card["profiles"][1]["app_scope"] = "az"
        self.assertEqual({k: shown[k] for k in card}, card)
        with self.assertRaises(ValueError):
            hub.request(self.root, "show", "f"*20)
        self.assertEqual(self.path.read_bytes(), before)

    def test_show_only_projects_the_selected_budget(self):
        with patch.object(az_quota, "public", wraps=az_quota.public) as project:
            card = hub.request(self.root, "show", self.key)
            self.assertEqual(card["budget"]["limit"], 100)
            self.assertEqual([c.args[0]["limit"] for c in project.call_args_list], [100])
            project.reset_mock()
            hub.request(self.root, "show", self.outside[:20])
            project.assert_not_called()

    def test_validate_all_policies_but_resolve_each_provider_once_per_read(self):
        self.groups[self.bob[:20]]["speed"] = dict(down=10, up=5)
        hub.save(self.path, self.groups)
        with patch.object(store, "quota_module", wraps=store.quota_module) as quota, \
                patch.object(store, "speed_module", wraps=store.speed_module) as speed:
            for count in (1, 2):
                self.assertEqual(hub.load(self.path), self.groups)
                self.assertEqual((quota.call_count, speed.call_count), (count, count))
            hub.load(self.path.parent / "missing.json")
            self.assertEqual((quota.call_count, speed.call_count), (2, 2))

    def test_module_path_is_reused_and_restored_for_lazy_imports(self):
        folder = str(Path(store.__file__).resolve().parent)
        with patch.object(sys, "path", [p for p in sys.path if p != folder]), \
                patch.object(store, "Path", side_effect=AssertionError("repeated path lookup")):
            self.assertIs(store.quota_module(), az_quota)
            self.assertEqual(sys.path.count(folder), 1)
            sys.path.remove(folder)
            self.assertEqual(store.speed_module().__name__, "az_speed")
            self.assertEqual(sys.path.count(folder), 1)
            with patch.dict(sys.modules, {"az_access": object()}):
                self.assertIs(store.access_module(), sys.modules["az_access"])
            self.assertEqual(store.access_module().__name__, "az_access")
            self.assertEqual(sys.path.count(folder), 1)

    def test_corruption_in_another_saved_group_blocks_selected_read(self):
        for field, value in (("speed", dict(down=0, up=1)), ("budget", {"limit": -1}),
                             ("public", [self.wg]), ("refs", [self.wg]),
                             ("devices", {self.did: dict(label="other", refs=[self.vless])}),
                             ("client_id", self.groups[self.key]["client_id"]),
                             ("access", dict(until=0, paused="yes"))):
            with self.subTest(field=field):
                bad = deepcopy(self.groups)
                bad[self.bob[:20]][field] = value
                raw = json.dumps(dict(version=1, groups=bad)).encode()
                self.path.write_bytes(raw)
                with self.assertRaises(ValueError):
                    hub.request(self.root, "show", self.key)
                self.assertEqual(self.path.read_bytes(), raw)

    def test_cli_and_json_request_match_after_policy_change(self):
        cmd = [sys.executable, "-IB", hub.__file__, "--root", self.root]
        for used in (100, 5):
            self.groups[self.key]["budget"]["used"] = used
            hub.save(self.path, self.groups)
            before = self.path.read_bytes()
            expected = hub.request(self.root, "show", self.key)
            self.assertEqual(expected["budget"]["used"], used)
            direct = subprocess.check_output([*cmd, "show", self.key], cwd=self.root, timeout=10)
            request = json.dumps(dict(op="show", key=self.key)).encode()
            via_stdin = subprocess.check_output([*cmd, "request"], input=request, cwd=self.root, timeout=10)
            self.assertEqual(json.loads(direct), expected)
            self.assertEqual(via_stdin, direct)
            self.assertEqual(self.path.read_bytes(), before)

    def test_acl_replaced_while_reading_selected_profile_blocks_response(self):
        acl = self.path.parent / "bot.env"
        acl.write_text("AWG_BOT_ADMINS=42\n")
        acl.chmod(0o600)
        request = json.dumps(dict(actor=42, op="show", key=self.key)).encode()

        def regrant(root, profiles):
            replacement = acl.with_suffix(".new")
            replacement.write_bytes(acl.read_bytes())
            replacement.chmod(0o600)
            replacement.replace(acl)
            return {}

        with patch.object(reader.az_bot_presence, "probe", side_effect=regrant) as probe:
            with self.assertRaises(PermissionError):
                reader.read_view(self.root, request)
            probe.assert_called_once()

    def test_reader_keeps_grant_and_redaction_checks(self):
        acl = self.path.parent / "bot.env"
        acl.write_text("AWG_BOT_ADMINS=42\n")
        acl.chmod(0o600)
        request = json.dumps(dict(actor=42, op="show", key=self.key)).encode()
        visible = reader.read_view(self.root, request)
        self.assertEqual(visible["access"]["disabled_modes"], ["vpn"])
        self.assertEqual([p["ref"] for p in visible["profiles"]], [self.key, self.vless[:20]])
        for private in (self.wg, self.vless, self.groups[self.key]["client_id"], "other-note"):
            self.assertNotIn(private, json.dumps(visible))
        acl.write_text("AWG_BOT_ADMINS=43\n")
        with self.assertRaises(PermissionError):
            reader.read_view(self.root, request)

    def test_reissued_credential_with_same_name_does_not_inherit_grants(self):
        first = hub.request(self.root, "show", self.key)
        self.conf.write_text(self.conf.read_text().replace("fixture-alice", "replacement"))
        self.inventory = hub.inspect(self.root)
        full = self.compare_all()
        card = hub.request(self.root, "show", self.key)
        self.assertEqual(card["client_id"], first["client_id"])
        self.assertEqual(card["revision"], full[self.key]["revision"])
        self.assertNotEqual(card["revision"], first["revision"])
        self.assertEqual(card["missing"], 1)
        self.assertEqual([p["ref"] for p in card["profiles"]], [self.vless])
        replaced = hub.request(self.root, "show", self.inventory["records"][0]["ref"][:20])
        self.assertNotEqual(replaced["client_id"], card["client_id"])
        self.assertEqual(replaced["public"], [])
        self.assertNotIn("budget", replaced)
        self.assertEqual(replaced["devices"], {})

    def test_device_remains_visible_after_its_last_profile_disappears(self):
        self.inventory["records"] = [p for p in self.inventory["records"] if p["ref"] == self.outside]
        self.groups[self.key]["owner_name"] = "alice"
        full = self.compare_all()
        self.assertEqual(full[self.key]["profiles"], [])
        self.assertEqual(full[self.key]["name"], "alice")
        self.assertEqual(full[self.key]["missing"], 2)
        self.assertNotIn(self.bob[:20], full)
        self.assertEqual(hub.cards(self.inventory, self.groups, only=self.bob[:20]), {})

    def test_returning_detached_profile_gets_a_separate_id(self):
        self.groups[self.key]["refs"] = [self.vless]
        full = self.compare_all()
        recovered, = [c for c in full.values() if any(p["ref"] == self.wg for p in c["profiles"])]
        self.assertNotEqual(recovered["id"], self.key)
        self.assertNotIn("access", recovered)
        self.assertEqual([p["ref"] for p in full[self.key]["profiles"]], [self.vless])

    def test_retired_certificates_stay_hidden(self):
        for status in ("R", "E"):
            with self.subTest(status=status):
                ref = hub.fingerprint("openvpn", status)
                self.inventory["records"].append(dict(name="gone", ref=ref, source="openvpn",
                                                       certificate_record=status))
                self.groups[ref[:20]] = dict(refs=[ref], description="", public=[], retired=True)
                self.assertNotIn(ref[:20], self.compare_all())
                self.assertEqual(hub.cards(self.inventory, self.groups, only=ref[:20]), {})

    def test_unrelated_short_key_collision_still_rejects_the_read(self):
        # Two distinct unmanaged credentials share a visible key, after the selected row.
        suffix = "0"*44 if self.outside[20:] != "0"*44 else "1"*44
        self.inventory["records"].append(dict(name="duplicate", source="wg/vpn",
                                               ref=self.outside[:20] + suffix))
        for key in (None, self.key, "f"*20):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "Конфликт"):
                hub.cards(self.inventory, self.groups, only=key)

    def test_automatic_id_clashing_with_unrelated_client_or_device_blocks_show(self):
        automatic = az_identity.client_id(self.outside[:20], {})
        for kind in ("client", "device"):
            with self.subTest(kind=kind):
                groups = deepcopy(self.groups)
                other = groups[self.bob[:20]]
                if kind == "client":
                    other["client_id"] = automatic
                else:
                    other["devices"] = {self.did: dict(label="other", refs=[], device_id=automatic)}
                hub.save(self.path, groups)
                for key in (None, self.key):
                    with self.assertRaisesRegex(ValueError, "Повтор постоянного"):
                        hub.cards(self.inventory, groups, only=key)
                with self.assertRaisesRegex(ValueError, "Повтор постоянного"):
                    hub.request(self.root, "show", self.key)


if __name__ == "__main__":
    unittest.main()
