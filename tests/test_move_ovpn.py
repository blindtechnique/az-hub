"""Move a real test certificate, stock files and per-mode restrictions between offline trees."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_access
import az_clients as hub
import az_move_ovpn as move


def write(path: Path, text: str, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)


def setup(root: Path):
    pki = root / move.PKI
    for folder in ("certs_by_serial", "private", "issued", "reqs", "inline"):
        (pki / folder).mkdir(parents=True)
    write(pki / "test.cnf", """[ca]
default_ca = test
[test]
certificate = ca.crt
private_key = private/ca.key
new_certs_dir = certs_by_serial
database = index.txt
serial = serial
default_days = 7
default_crl_days = 7
default_md = sha256
policy = policy
[policy]
commonName = supplied
""")

    def ssl(*args):
        subprocess.run(["openssl", *args], cwd=pki, check=True, capture_output=True, timeout=5)

    req = ["req", "-new", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-subj"]
    ca = ["ca", "-batch", "-config", "test.cnf"]
    ssl(*req, "/CN=CA", "-x509", "-keyout", "private/ca.key", "-out", "ca.crt")
    write(pki / "index.txt", "V\t420101000000Z\t\tBB11\tunknown\t/CN=other\n")
    write(pki / "serial", "CC01\n")
    ssl(*ca, "-gencrl", "-out", "crl.pem")
    write(pki / "private/antizapret-server.key", "server-secret")
    write(pki / "issued/antizapret-server.crt", "test-server")
    write(pki / "private/other.key", "other-secret")
    base = root / move.SERVER
    for folder, mode in move.CCDS.items():
        (base / folder).mkdir(parents=True)
        (base / folder).chmod(0o755)
        for suffix in ("", "-udp", "-tcp"):
            (root / move.CLIENT / (mode + suffix)).mkdir(parents=True)
            if suffix:
                subnet = f"10.{29 if mode == 'antizapret' else 28}.{0 if suffix == '-udp' else 16}.0"
                write(base / (mode + suffix + ".conf"), f"""cd /etc/openvpn/server
server {subnet} 255.255.248.0
client-config-dir {folder}
ca ../easyrsa3/pki/ca.crt
cert ../easyrsa3/pki/issued/antizapret-server.crt
key ../easyrsa3/pki/private/antizapret-server.key
crl-verify ../easyrsa3/pki/crl.pem
""")
    write(base / "ccd/DEFAULT", '# original routes\n', 0o644)
    return ssl, req, ca


class MoveOpenVPN(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.a, self.b = (Path(tmp.name).resolve() / x for x in ("a", "b"))
        self.ssl, req, self.ca = setup(self.a)
        shutil.copytree(self.a, self.b)
        self.ssl(*req, "/CN=alice", "-keyout", "private/alice.key", "-out", "reqs/alice.req")
        self.ssl(*self.ca, "-in", "reqs/alice.req", "-out", "issued/alice.crt")
        pki = self.a / move.PKI
        cert = move.openssl((pki / "issued/alice.crt").read_bytes(), "x509").decode()
        key = (pki / "private/alice.key").read_text()
        ca = (pki / "ca.crt").read_text()
        text = f"<ca>\n{ca}</ca>\n<cert>\n{cert}</cert>\n<key>\n{key}</key>\n"
        write(pki / "inline/alice.inline", text)
        for mode in move.CCDS.values():
            for suffix in ("", "-udp", "-tcp"):
                path = self.a / move.CLIENT / (mode + suffix) / f"{mode}-alice-(test.example){suffix}.ovpn"
                write(path, "client\n# " + mode + suffix + "\n" + text, 0o644)
        self.rows = [r for r in hub.inspect(self.a)["records"] if r["name"] == "alice"]
        self.ref = self.rows[0]["ref"]
        write(self.a / move.SERVER / "ccd/alice", "ifconfig-push 10.29.2.5 255.255.248.0\n", 0o644)
        write(self.a / move.SERVER / "ccd2/alice", az_access.marker(self.ref).decode(), 0o644)
        self.payload = json.loads(json.dumps(move.export(self.a, self.rows)))
        move.reserve(self.b, self.rows)

    def test_only_retire_the_confirmed_inactive_lease_for_this_certificate(self):
        target, other, prior = "10.29.2.5", "10.29.2.6", "10.29.2.7"
        path = self.a / "lease.json"
        data = dict(owners={target: ["alice", 0xCC01], other: ["bob", 1], prior: ["alice", 2]}, changed=77)
        path.write_text(json.dumps(data))
        with patch.object(move.speed, "TUNNELS", ("udp",)), patch.object(move.speed, "state_file", return_value=path):
            for view in ({}, {"udp": (dict(data, changed=78), set())}, {"udp": (data, {("alice", target)})}):
                with self.assertRaises(move.Gate):
                    move.retire_leases(self.payload, view)
                self.assertEqual(json.loads(path.read_bytes()), data)
            snapshot = {"udp": (data, set())}
            move.retire_leases(self.payload, snapshot)
            move.retire_leases(self.payload, snapshot)
            del data["owners"][target]
            self.assertEqual(json.loads(path.read_bytes()), data)

    def test_roundtrip_keeps_serial_files_and_blocks_reuse(self):
        for secret in ("other-secret", "server-secret", "private/ca.key"):
            self.assertNotIn(secret, json.dumps(self.payload))
        for source, target in ((self.a, self.b), (self.b, self.a)):
            move.check(target, self.payload)
            for _ in range(2):
                move.replace(source, self.payload, {})
                move.replace(target, {}, self.payload)
            for folder in move.CCDS:
                directory = source / move.SERVER / folder
                az_access.ccd(directory, {})
                self.assertEqual(move._file(directory / "alice"), move._marker(self.ref))
            self.assertNotIn("alice", (source / move.INDEX).read_text())
            self.assertFalse(any((source / rel).exists() for rel in self.payload[self.ref]["files"]))
            self.assertEqual(move.export(target, self.rows), self.payload)
            self.assertEqual((target / move.INDEX).read_text().count("/CN=alice"), 1)
            for root in (source, target):
                self.assertEqual((root / move.PKI / "private/other.key").read_text(), "other-secret")
                self.assertIn("/CN=other\n", (root / move.INDEX).read_text())

    def test_refuse_collisions_mismatch_and_unreserved_target(self):
        guard = self.b / move.SERVER / "ccd/alice"
        guard.unlink()
        with self.assertRaises(ValueError):
            move.check(self.b, self.payload)
        move.reserve(self.b, self.rows)
        for rel, text in ((move.SERVER / "ccd/other", "ifconfig-push 10.29.2.5 255.255.248.0\n"),
                          (move.SERVER / "ccd2/alice", "disable\n"),
                          (move.PKI / "issued/antizapret-server.crt", "another cert"),
                          (move.PKI / "private/alice.key", "different"),
                          (move.INDEX, "R\t420101000000Z\t230101000000Z\tABCD\tunknown\t/CN=vpn-alice\n"),
                          (move.INDEX, "V\t420101000000Z\t\t00cc01\tunknown\t/CN=bob\n")):
            with self.subTest(path=rel):
                path = self.b / rel
                old = move._read(path)
                write(path, text)
                with self.assertRaises(ValueError):
                    move.replace(self.b, {}, self.payload)
                self.assertEqual(path.read_text(), text)
                move._write(path, move._file(path), old)
        move.check(self.b, self.payload)

    def test_denies_follow_exact_certificate_and_effective_policy(self):
        rule = {"disabled_modes": ["vpn"]}
        move.verify_access(self.payload, rule)
        for value in (None, [0o644, "disable\n"], [0o644, az_access.marker("a" * 64).decode()]):
            data = deepcopy(self.payload)
            data[self.ref]["ccd"]["ccd2"] = value
            with self.assertRaises(ValueError):
                move.verify_access(data, rule)

        # A foreign managed deny must never be treated as a custom restriction.
        with self.assertRaises(ValueError):
            move.check(self.b, data)
        with self.assertRaises(ValueError):
            move.verify_access(data, None)

        custom = deepcopy(self.payload)
        custom[self.ref]["ccd"]["ccd"] = [0o644, "disable\n"]
        move.verify_access(custom, rule)
        move.check(self.b, custom)
        both = deepcopy(self.payload)
        both[self.ref]["ccd"]["ccd"] = [0o644, az_access.marker(self.ref).decode()]
        for group in ({"access": {"paused": True}}, {"access": {"until": 1}},
                      {"budget": {"limit": 10, "used": 10}}):
            with self.assertRaises(ValueError):
                move.verify_access(self.payload, hub.effective(group))
            move.verify_access(both, hub.effective(group))
        write(self.a / move.SERVER / "ccd/alice", az_access.marker(self.ref).decode(), 0o644)
        move.replace(self.a, both, {})
        move.replace(self.b, {}, both)
        self.assertEqual(move.export(self.b, self.rows), both)

    def test_refuse_revoked_crl_even_if_index_is_stale(self):
        pki = self.a / move.PKI
        self.ssl(*self.ca, "-revoke", "issued/alice.crt")
        self.ssl(*self.ca, "-gencrl", "-out", "crl.pem")
        shutil.copyfile(pki / "crl.pem", self.b / move.PKI / "crl.pem")
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            move.check(self.b, self.payload)

    def test_require_complete_session_status_and_idle_profile(self):
        reply = ("HEADER\tCLIENT_LIST\tCommon Name\tVirtual Address\n"
                 "CLIENT_LIST\tother\t10.29.2.9\nEND\n")
        with patch.object(move.events, "pending", return_value=()), \
                patch.object(move.speed, "process", return_value=(12, False)), \
                patch("awg_stats.ovpn_status", return_value=reply) as status:
            move._idle(Path("/"), {"alice"}, {"10.29.2.5"})
            for value in (reply.replace("other", "alice"), reply.replace(".9", ".5"), reply[:-4]):
                status.return_value = value
                with self.assertRaises(ValueError):
                    move._idle(Path("/"), {"alice"}, {"10.29.2.5"})

    def test_disconnect_arriving_during_cutover_keeps_files_and_guards(self):
        idle = move._idle
        pending = [(Path("other.done"), {"common_name": "other"})]

        def late_disconnect(*, audit):
            self.assertTrue(audit)
            if all(move._file(self.a / move.SERVER / d / "alice") == move._marker(self.ref) for d in move.CCDS):
                return pending + [(Path("alice.done"), {"common_name": "alice"})]
            return pending

        with patch.object(move.speed, "process", return_value=(0, False)), \
                patch.object(move.events, "pending", side_effect=late_disconnect) as queue, \
                patch.object(move, "_idle", side_effect=lambda root, names, ips: idle(Path("/"), names, ips)):
            with self.assertRaisesRegex(ValueError, "учёта"):
                move.replace(self.a, self.payload, {})
            self.assertEqual(queue.call_count, 2)
            self.assertIn("/CN=alice\n", (self.a / move.INDEX).read_text())
            for path, value in self.payload[self.ref]["files"].items():
                self.assertEqual(move._file(self.a / path), value)
            for folder in move.CCDS:
                self.assertEqual(move._file(self.a / move.SERVER / folder / "alice"), move._marker(self.ref))
            queue.side_effect = None
            queue.return_value = pending
            move.replace(self.a, self.payload, {})
            move.check(self.a, self.payload)

    def test_refuse_untrusted_files_wrong_client_and_ccd_commands(self):
        for bad in ("outside", "client", "ccd", "link"):
            with self.subTest(bad=bad):
                data = deepcopy(self.payload)
                files = data[self.ref]["files"]
                if bad == "outside":
                    files["../other"] = [0o600, "x"]
                elif bad == "client":
                    next(v for k, v in files.items() if k.endswith(".ovpn"))[1] = "wrong"
                elif bad == "ccd":
                    data[self.ref]["ccd"]["ccd"] = [0o644, "config /etc/unknown"]
                else:
                    (self.b / move.PKI / "private/alice.key").symlink_to("other.key")
                with self.assertRaises(ValueError):
                    move.replace(self.b, {}, data)
                self.assertNotIn("alice", (self.b / move.INDEX).read_text())

    def test_interrupted_cutover_keeps_both_guards_and_is_retryable(self):
        original = move._write
        for root, before, after in ((self.a, self.payload, {}), (self.b, {}, self.payload)):
            def interrupted(path, old, new):
                original(path, old, new)
                if path.name == "alice.key":
                    raise OSError("fault during credential publication")

            with patch.object(move, "_write", side_effect=interrupted), self.assertRaises(OSError):
                move.replace(root, before, after)
            for folder in move.CCDS:
                self.assertEqual(move._file(root / move.SERVER / folder / "alice"), move._marker(self.ref))
            move.check(root, self.payload, retry=True)
            move.replace(root, before, after)
        self.assertEqual(move.export(self.b, self.rows), self.payload)


if __name__ == "__main__":
    unittest.main()
