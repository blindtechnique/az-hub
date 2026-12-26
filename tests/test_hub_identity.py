"""Compatibility of the original v1 registry with portable client and device IDs."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_clients as hub
import az_identity as ids
import az_schedule


class Identity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / hub.STORE
        self.path.parent.mkdir(parents=True)
        self.wg = self.root / "etc/wireguard/antizapret.conf"
        self.wg.parent.mkdir(parents=True)
        self.wg.write_text("# Client = alpha\n[Peer]\nPublicKey = fixture\n")
        self.ref = hub.fingerprint("wg/antizapret", "fixture")
        self.key = self.ref[:20]

    def write_old(self, groups):
        self.path.write_text(json.dumps(dict(version=1, groups=groups)))
        return self.path.read_bytes()

    def apply(self, op, key, arg):
        ticket = hub.request(self.root, op, key, arg)["confirm"]
        return hub.request(self.root, op, key, arg, ticket)

    def test_fixed_legacy_vectors_and_scoped_device(self):
        client = ids.client_id("a"*20, {})
        self.assertEqual(client, "f06c1f94-2ea0-5d72-b0a3-e5f515e77b94")
        did = ids.device_id(client, "b"*12, {})
        self.assertEqual(did, "f6cfafaf-3fb6-5c54-9007-71f12ac325fc")
        self.assertNotEqual(did, ids.device_id(ids.client_id("c"*20, {}), "b"*12, {}))

    def test_legacy_read_and_first_commit_preserve_grants_policy_and_plan(self):
        did = "c"*12
        group = dict(refs=[self.ref], description="note", public=[self.ref],
                     access=dict(until=2050000000, paused=False),
                     budget=dict(limit=5000, used=130, marks={self.ref: 200}, vless={}),
                     devices={did: dict(label="Phone", refs=[])}, generation="first",
                     share=dict(token="private-test", items=[]), telegram_anchor="private-handle")
        before = self.write_old({self.key:group})
        old = hub.request(self.root, "list")["clients"][0]
        plan = hub.request(self.root, "device-rename", self.key, did+" Same phone")
        self.assertEqual(before, self.path.read_bytes())
        self.assertFalse((self.root / ids.SERVER).exists())
        source = self.wg.read_bytes()
        hub.save(self.path, hub.load(self.path))
        record = json.loads(self.path.read_bytes())["groups"][self.key]
        self.assertEqual(record.pop("client_id"), old["client_id"])
        self.assertEqual(record["devices"][did].pop("device_id"), old["devices"][did]["device_id"])
        self.assertEqual(record, group)
        self.assertEqual(old, hub.request(self.root, "list")["clients"][0])
        hub.request(self.root, "device-rename", self.key, did+" Same phone", plan["confirm"])
        self.assertEqual(self.wg.read_bytes(), source)
        updated = hub.load(self.path)[self.key]
        for field in ("budget", "access", "public", "share", "telegram_anchor"):
            self.assertEqual(updated[field], group[field])
        self.assertEqual(updated["devices"][did]["device_id"], old["devices"][did]["device_id"])

    def test_implicit_rename_missing_profile_reused_name_and_return(self):
        first = hub.request(self.root, "show", self.key)
        self.assertFalse(self.path.exists())
        self.apply("describe", self.key, "seen")
        conf = self.wg.read_text()
        self.wg.write_text(conf.replace("alpha", "other"))
        self.assertEqual(hub.request(self.root, "show", self.key)["client_id"], first["client_id"])
        self.wg.write_text(conf.replace("fixture","replacement"))
        now = hub.identities(self.root)["clients"]
        self.assertEqual(now[self.key]["missing"], 1)
        replacement, = hub.request(self.root, "list")["clients"]
        self.assertNotEqual(replacement["client_id"], first["client_id"])
        self.assertEqual(replacement["description"], "")
        self.wg.write_text(conf)
        self.assertEqual(hub.request(self.root, "show", self.key)["client_id"], first["client_id"])

    def test_first_merge_of_legacy_device_then_detach_original_profile(self):
        other = self.wg.with_name("vpn.conf")
        other.write_text("# Client = alpha\n[Peer]\nPublicKey = second\n")
        ref = hub.fingerprint("wg/vpn", "second")
        key, did = ref[:20], "1"*12
        self.write_old({key: dict(refs=[ref], description="", public=[],
                                  devices={did:dict(label="Other", refs=[])})})
        original = hub.identities(self.root)["clients"]
        self.apply("merge", self.key, key)
        self.apply("detach", self.key, self.ref)
        result = hub.identities(self.root)["clients"]
        self.assertEqual(len(result), 2)
        self.assertEqual(result[self.key]["client_id"], original[self.key]["client_id"])
        self.assertEqual(result[self.key]["devices"], original[key]["devices"])
        separated, = set(result) - {self.key}
        self.assertNotIn(result[separated]["client_id"], [item["client_id"] for item in original.values()])
        self.assertFalse(result[separated]["devices"])

    def test_replacing_device_after_revoke_does_not_restore_old_identity(self):
        old = self.apply("device-add", self.key, "Phone")["device"]
        card = hub.identities(self.root)["clients"][self.key]
        self.apply("device-revoke", self.key, old)
        new = self.apply("device-add", self.key, "Phone")["device"]
        changed = hub.identities(self.root)["clients"][self.key]
        self.assertEqual(changed["client_id"], card["client_id"])
        self.assertNotIn(old, changed["devices"])
        self.assertNotEqual(changed["devices"][new], card["devices"][old])
        with self.assertRaises(ValueError):
            self.apply("device-rename", self.key, old+" old")

    def test_conflicts_or_malformed_ids_stop_before_publication(self):
        client = "0e422438-8d81-46a2-a88c-03bb39febc63"
        first = dict(refs=[self.ref], description="", public=[], client_id=client)
        before = self.write_old({self.key:first})
        for bad in (client, None, "not-an-id", "0"*36, client.upper()):
            group = dict(refs=["e"*64], description="", public=[], client_id=bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                hub.save(self.path, {self.key:first, "e"*20:group})
            self.assertEqual(self.path.read_bytes(), before)
        for bad in (client, "broken", ""):
            device = dict(label="Phone", refs=[], device_id=bad)
            before = self.write_old({self.key:dict(first, devices={"a"*12:device})})
            with self.assertRaises(ValueError):
                hub.identities(self.root)
            self.assertEqual(self.path.read_bytes(), before)
        duplicate = dict(label="Phone", refs=[], device_id=ids.new_id())
        self.write_old({self.key:dict(first, devices={"a"*12:duplicate, "b"*12:duplicate})})
        with self.assertRaises(ValueError):
            hub.load(self.path)

    def test_new_registration_has_random_id_and_cannot_replace_existing_one(self):
        old = hub.request(self.root, "list")["clients"][0]
        hub.register_issued(self.root, old)
        pinned = hub.load(self.path)[self.key]
        self.assertEqual(UUID(pinned["client_id"]).version, 4)
        with self.assertRaises(ValueError):
            hub.register_issued(self.root, old)
        self.assertEqual(hub.load(self.path)[self.key], pinned)
        self.path.unlink()
        self.wg.write_text(self.wg.read_text().replace("fixture", "changed"))
        with self.assertRaises(ValueError):
            hub.register_issued(self.root, old)
        self.assertFalse(self.path.exists())

    def test_cannot_shadow_implicit_client_with_an_imported_id(self):
        implicit = hub.request(self.root, "show", self.key)["client_id"]
        record = dict(refs=["e"*64], public=[], description="")
        for item in (dict(client_id=implicit),
                     dict(devices={"a"*12:dict(label="Other", refs=[], device_id=implicit)})):
            before = self.write_old({"e"*20:dict(record, **item)})
            with self.assertRaisesRegex(ValueError, "Повтор постоянного"):
                hub.identities(self.root)
            self.assertEqual(self.path.read_bytes(), before)
            self.assertFalse((self.root / ids.SERVER).exists())

    def test_host_local_concurrent_first_use_and_private_report(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            values = list(pool.map(ids.server_id, [self.root]*32))
        self.assertEqual(len(set(values)), 1)
        self.assertEqual(UUID(values[0]).version, 4)
        self.assertEqual((self.root / ids.SERVER).stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(values[0], ids.server_id(self.root/"another"))
        out = StringIO()
        with patch("socket.gethostname", return_value="elsewhere"), redirect_stdout(out):
            az_schedule.main(["--identities"], self.root)
        report = json.loads(out.getvalue())
        self.assertEqual(report["server_id"], values[0])
        self.assertEqual(set(report["clients"]), {self.key})
        self.assertEqual(set(report["clients"][self.key]), {"client_id","devices","missing"})
        for private in (self.ref, "fixture", "alpha"):
            self.assertNotIn(private, out.getvalue())
        self.assertFalse(self.path.exists())

    def test_damaged_or_redirected_server_id_is_never_replaced(self):
        file = self.root / ids.SERVER
        file.parent.mkdir(parents=True)
        file.write_text("invalid")
        with self.assertRaises(ValueError):
            ids.server_id(self.root)
        self.assertEqual(file.read_text(), "invalid")
        file.unlink()
        file.symlink_to(self.wg)
        with self.assertRaises(ValueError):
            ids.server_id(self.root)
        self.assertTrue(file.is_symlink())


if __name__ == "__main__":
    unittest.main()
