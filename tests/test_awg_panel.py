"""Real CLI output on synthetic files, public contract and a panel agent with no live node."""
import base64
import copy
from dataclasses import replace
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs/az-awg"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "overlay/bin"), str(ROOT / "vless")]
import az_awg_adapter as adapter
import az_awg_only_client as client
import az_awg_import as checker
import awg_only as install


def example(mode):
    return json.loads((DOCS / f"status-{mode}.json").read_bytes())


class Contract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        schema = json.loads((DOCS / "status-v1.schema.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        cls.validator = Draft202012Validator(schema)

    def test_examples_are_real_status_list_and_single_service_responses(self):
        for mode, groups in install.GROUPS.items():
            value = example(mode)
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                manifest = root / "manifest.json"
                rows = []
                for (svc, iface, prefix, _), row in zip(groups, value["profiles"], strict=True):
                    rows.append(dict(install.identity(svc, iface, prefix), port=row["port"]))
                    folder = root / "clients" / svc
                    folder.mkdir(parents=True)
                    for name in row["clients"]:
                        (folder / f"{svc}-{name}-am.conf").write_bytes(b"SECRET")
                manifest.write_text(json.dumps(dict(schema=1, removed=False, services=rows)))
                with patch.multiple(client, DATA=root, LOCK=root / "lock", MANIFEST=manifest), \
                     patch.object(client.os, "geteuid", return_value=0):
                    for verb in ("list", "status"):
                        for subset in ([], [rows[-1]["service"]]):
                            with patch("sys.stdout", new_callable=io.StringIO) as stdout:
                                self.assertEqual(client.main([verb, *subset, "--json"]), 0)
                            raw = stdout.getvalue()
                            self.assertNotIn("SECRET", raw)
                            self.validator.validate(json.loads(raw))
                            self.assertEqual(json.loads(raw), value if not subset else dict(schema=1, profiles=value["profiles"][-1:]))
                            self.assertEqual(len(adapter.parse_status(raw, *subset)), 1 if subset else len(groups))
                            if subset:
                                with self.assertRaises(adapter.Unavailable):
                                    adapter.parse_status(raw)

    def test_conflicts_and_future_versions_fail_closed(self):
        sample = example("both")
        for field, wrong in (("port", 65536), ("port", False), ("mode", "vpn"), ("version", 2),
                             ("service", "antizapret31"), ("clients", ["x", "x"]), ("iface", "../vpn"),
                             ("clients", ["name\n"]), ("clients", ["../../file"])):
            obj = copy.deepcopy(sample)
            obj["profiles"][0][field] = wrong
            self.assertFalse(self.validator.is_valid(obj))
            with self.assertRaises(adapter.Unavailable):
                adapter.parse_status(json.dumps(obj))
        for obj in (dict(sample, schema=2), dict(sample, schema=True), dict(sample, profiles=[]),
                    dict(sample, profiles=sample["profiles"][:3]), dict(sample, profiles=sample["profiles"][::2])):
            self.assertFalse(self.validator.is_valid(obj))
            with self.assertRaises(adapter.Unavailable):
                adapter.parse_status(json.dumps(obj))
        for field in ("port", "service", "iface"):
            obj = copy.deepcopy(sample)
            obj["profiles"][1][field] = obj["profiles"][0][field]
            with self.assertRaises(adapter.Unavailable):
                adapter.parse_status(json.dumps(obj))
        sample["profiles"][0]["future"] = 1
        raw = json.dumps(dict(sample, extra="ignored"))
        self.validator.validate(json.loads(raw))
        self.assertEqual(len(adapter.parse_status(raw)), 4)
        with self.assertRaises(adapter.Unavailable):
            adapter.parse_status('{"schema":2,' + raw[1:])

    def test_upgrade_allows_only_the_missing_helper(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            old, new = folder / "client", folder / "az_awg_import.py"
            old.write_bytes(b"old")
            manifest = {"files": {str(old): "verified"}}
            payload = {old: (), new: ()}
            with patch.object(install, "CODE", folder), patch.object(install, "fingerprints",
                                                                    side_effect=lambda paths: {str(p): "verified" for p in paths}):
                self.assertEqual(install.verified_payload("update", manifest, payload), payload)
                self.assertNotIn(new, install.verified_payload("remove", manifest, payload))
                new.symlink_to(folder / "absent")
                with self.assertRaises(ValueError):
                    install.verified_payload("update", manifest, payload)
                self.assertTrue(new.is_symlink())
                manifest["files"][str(old)] = "other"
                with self.assertRaises(ValueError):
                    install.verified_payload("remove", manifest, payload)


class Panel(unittest.TestCase):
    def setUp(self):
        self.rights = {"add", "export:conf", "del", "activate"}
        self.keys = []
        self.agent = adapter.Agent("one", lambda node, op, *_: op in self.rights, self.keys.append)
        self.node = example("3.1")
        self.ref = adapter.Binding("one", "antizapret3", "phone", "c"*64)

    def test_uncertain_add_never_retries_or_deletes_by_name(self):
        for raw in (b"confirmation lost", (b"AZ_DEVICE_REF=" + b"c"*64 + b"\n")*2,
                    adapter.Unavailable()):
            with patch.object(self.agent, "_run", side_effect=[json.dumps(self.node), raw]) as run:
                with self.assertRaises(adapter.Unavailable):
                    self.agent.create("vpn3", "phone")
                self.assertEqual([x.args[0] for x in run.call_args_list], ["status", "add"])
                self.assertFalse(self.keys)
        with patch.object(self.agent, "_run", side_effect=[
                json.dumps(self.node), b"AZ_DEVICE_REF=" + b"b"*64, b"{}"]):
            with self.assertRaises(adapter.Unavailable):
                self.agent.create("vpn3", "phone")
        self.assertEqual(len(self.keys), 1)
        self.assertNotIn("b"*64, repr(self.keys))

    def test_live_rights_after_export_and_revoke_by_reference_only(self):
        with patch.object(self.agent, "_run") as run:
            with self.assertRaises(PermissionError):
                self.agent.export(self.ref, "vpn")
            with self.assertRaises(adapter.Unavailable):
                self.agent.revoke(replace(self.ref, node="two"))
            run.assert_not_called()
        def execute(*args):
            if args[0] == "status":
                return json.dumps(self.node)
            if args[0] == "export":
                self.rights.clear()
                return b"secret"
            raise AssertionError
        with patch.object(self.agent, "_run", side_effect=execute), self.assertRaises(PermissionError):
            self.agent.export(self.ref, "conf")
        self.rights.add("del")
        after = copy.deepcopy(self.node)
        after["profiles"][0]["clients"].clear()
        with patch.object(self.agent, "_run", side_effect=[json.dumps(self.node), b"", json.dumps(after)]) as run:
            self.agent.revoke(self.ref)
            self.assertEqual(run.call_args_list[1].args, ("del", "phone", "antizapret3", "--device-key", "c"*64))

    def test_runner_errors_never_return_contents_or_stale_inventory(self):
        with patch.object(subprocess, "run", side_effect=[subprocess.TimeoutExpired(["dummy"], 2),
                                                        subprocess.CompletedProcess([], 1, b"secret")]) as run:
            self.rights.add("inventory")
            for _ in range(2):
                with self.assertRaises(adapter.Unavailable) as error:
                    self.agent.inventory()
                self.assertNotIn("secret", str(error.exception))
                self.assertEqual(run.call_args.args[0], [adapter.COMMAND, "status", "--json"])
                self.assertFalse(run.call_args.kwargs.get("shell"))


class Imports(unittest.TestCase):
    KEY = base64.b64encode(bytes(range(32))).decode()
    CONF = f"""[Interface]
PrivateKey = {KEY}
Address = 10.1.1.2/32
DNS = 10.1.1.1, 10.1.1.1
MTU = 1280
Jc = 3
Jmin = 15
Jmax = 90
S1 = 2
S2 = 4
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0xbeef>
[Peer]
PublicKey = {KEY}
Endpoint = [2001:db8::1]:39999
AllowedIPs = 0.0.0.0/0, ::/0
"""

    def test_versions_preserve_original_and_need_no_manifest(self):
        for version, fields in (("1.5", ""), ("2.0", "S3=0\nS4=0\n"),
                                ("3.0", "S3=0\nS4=0\nRekeyTimeout=3-5\n"),
                                ("3.1", "S3=0\nS4=0\nContentPaddingAddition=8-20\nRandomTrailers=on\n")):
            raw = self.CONF.replace("[Peer]", fields+"[Peer]").replace("\n","\r\n").encode("utf-8-sig")
            with tempfile.TemporaryDirectory() as work:
                path = Path(work)/"input file.conf"
                path.write_bytes(raw)
                with patch("sys.stdout", new_callable=io.StringIO) as out:
                    self.assertEqual(client.main(["check", str(path), "--json"]), 0)
                self.assertEqual(json.loads(out.getvalue()), dict(valid=True, version=version, routes=2))
                self.assertEqual(path.read_bytes(), raw)

    def test_bad_inputs_are_local_and_redacted(self):
        for before, bad in (("10.1.1.2/32","bad-secret"),("DNS = ", "PostUp = bad-secret\nDNS = "),
                            ("Jmax = 90", "Jmax = 4"), ("MTU = 1280","MTU = 1"), ("H2 = 2","H2=5-2"),
                            ("[Peer]", "[Peer]\n[Peer]"), ("39999","0"), ("0.0.0.0/0","bad-secret"),
                            (self.KEY, "bad-secret"), ("[Peer]", "S4 = 0\n[Peer]")):
            raw = self.CONF.replace(before, bad)
            with self.assertRaises(ValueError) as error:
                checker.check(raw.encode())
            self.assertNotIn("bad-secret", str(error.exception))
            self.assertNotIn(self.KEY, str(error.exception))
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)/"unknown.conf"
            path.symlink_to(Path(work)/"secret")
            for verb in (["bash", ROOT/"install.sh", "--check-awg"],
                         [sys.executable, "-IB", ROOT/"overlay/bin/az_schedule.py","--check-awg"]):
                proc = subprocess.run([*verb, path, "--json"], capture_output=True, timeout=5)
                self.assertEqual(proc.returncode, 1)
                self.assertFalse(json.loads(proc.stdout)["valid"])
                self.assertNotIn(b"secret", proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
