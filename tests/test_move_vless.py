"""Two offline VLESS trees; no service, socket, SSH or administrative credentials."""
import base64
import copy
import fcntl
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "overlay/bin"), str(ROOT / "vless")]
import az_move_vless as move
import manage as m


def config():
    secret = bytes(range(32))
    public = subprocess.check_output(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                                     input=bytes.fromhex("302e020100300506032b656e04220420") + secret)[-32:]

    def key(data):
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    return dict(version=1, host="edge.example", sni="tls.example", port=24443, base="https://sub.example/az",
                fake="198.18.0.0/15", az="172.29.240.0/24", vpn="172.28.240.0/24",
                transit="192.168.240.0/30", private=key(secret), public=key(public), sid="a" * 16,
                subscription_key="8" * 64, users={"keeper": m.p.new_user()})


class MoveVless(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.a, self.b = (Path(tmp.name).resolve() / n for n in ("A", "B"))
        self.names = ["card", "azd000000000001"]
        self.nonce = "7" * 64
        self.digest = hashlib.sha256((self.nonce + "\0phone").encode()).hexdigest()
        self.peer = config()
        for root in (self.a, self.b):
            (root / move.STATE).parent.mkdir(parents=True)
            (root / "etc/wireguard").mkdir(parents=True)
            (root / "etc/wireguard/ips").write_text(self.peer["fake"])
        (self.b / move.STATE).write_bytes(m.encode(self.peer))
        data = copy.deepcopy(self.peer)
        data["users"]["card"] = dict(m.p.new_user(10), page_apps=["happ"], page_json=False,
                                     quota=dict(limit=10**7, up=97, down=1024, run="a" * 32, raw=[55, 80, 42, 944]),
                                     hub_access=dict(until=2010000000, paused=False, disabled_modes=["vpn"]))
        data["users"][self.names[1]] = dict(m.p.new_user(), device_binding={"nonce": self.nonce},
                                            hub_access=data["users"]["card"]["hub_access"])
        (self.a / move.STATE).write_bytes(m.encode(data))
        (self.a / move.HWID).mkdir(parents=True)
        (self.a / move.HWID / self.nonce).write_text(self.digest)
        self.payload = json.loads(json.dumps(move.export(self.a, self.names)))

    def test_roundtrip_keeps_credentials_links_and_binding_only_for_selected(self):
        def state(root):
            return json.loads((root / move.STATE).read_bytes())

        def profile(root):
            c = state(root)
            user = c["users"]["card"]
            urls = [m.mobile_path(c, user, key) for key in m.LINK_KEYS]
            profiles = [m.p.client(c, user, mode, [c["fake"]]) for mode in m.p.MODES]
            return urls, profiles

        original = profile(self.a)
        self.assertNotIn(self.peer["private"], json.dumps(self.payload))
        self.assertNotIn(self.peer["users"]["keeper"]["token"], json.dumps(self.payload))
        self.assertEqual(self.payload["bindings"], {self.nonce: self.digest})
        for src, dst in ((self.a, self.b), (self.b, self.a)):
            move.check(src, self.names, self.payload)
            move.check(dst, self.names, self.payload)
            self.assertEqual(move.export(dst, self.names), {})
            for _ in range(2):
                move.replace(src, self.names, self.payload, {})
                move.replace(dst, self.names, {}, self.payload)
            self.assertEqual(move.export(src, self.names), {})
            self.assertEqual(move.export(dst, self.names), self.payload)
            self.assertEqual(state(src)["users"], self.peer["users"])
            self.assertEqual(state(dst)["users"]["keeper"], self.peer["users"]["keeper"])
            self.assertEqual(profile(dst), original)
            self.assertFalse((src / move.HWID / self.nonce).exists())
            rule = state(dst)["users"][self.names[1]]["device_binding"]
            with patch.object(m.delivery, "BINDINGS", dst / move.HWID):
                self.assertTrue(m.delivery.bind_once(rule, self.digest, False))
                self.assertFalse(m.delivery.bind_once(rule, "f" * 64, True))

    def test_quota_rebases_at_existing_xray_cursor_once(self):
        users = copy.deepcopy(self.payload["users"])
        q = users["card"]["quota"]
        self.assertEqual(q["raw"], [0] * 4)
        src = {"user>>>card@az>>>traffic>>>uplink": 720, "user>>>card@vpn>>>traffic>>>downlink": 80}
        sample = ("b" * 32, src)
        move._rebase(m, users, sample)
        self.assertEqual(m.meter("card", q["limit"], sample, q), q)
        self.assertEqual((q["up"], q["down"]), (97, 1024))
        src["user>>>card@vpn>>>traffic>>>downlink"] += 67
        once = m.meter("card", q["limit"], sample, q)
        self.assertEqual(once["down"], 1091)
        self.assertEqual(m.meter("card", q["limit"], sample, once), once)

    def test_incompatible_context_and_collisions_are_read_only(self):
        for field, value in (("public", "x" * 43), ("base", "https://elsewhere.example/az"),
                             ("subscription_key", "b" * 64), ("sid", "b" * 16), ("port", 12345)):
            with self.subTest(field=field):
                self.deny_import(dict(self.peer, **{field: value}))
        primary = self.payload["users"]["card"]
        self.deny_import(dict(self.peer, users={"CARD": m.p.new_user()}))
        self.deny_import(dict(self.peer, users={"card": primary}))  # incomplete device set
        parent = self.peer["users"]["keeper"]
        for change in ({"az": primary["vpn"]}, {"device_binding": {"nonce": self.nonce}},
                       {"token": primary["token"]}, {"legacy_links": {"vpn": primary["token"]}}):
            self.deny_import(dict(self.peer, users={"keeper": dict(parent, **change)}))
        (self.b / "etc/wireguard/ips").write_text(self.peer["fake"] + "\n192.0.2.0/24")
        self.deny_import(self.peer)

    def deny_import(self, data):
        file = self.b / move.STATE
        before = m.encode(data)
        file.write_bytes(before)
        with self.assertRaises(ValueError):
            move.check(self.b, self.names, self.payload)
        with self.assertRaises(ValueError):
            move.replace(self.b, self.names, {}, self.payload)
        self.assertEqual(file.read_bytes(), before)
        self.assertFalse((self.b / move.HWID / self.nonce).exists())

    def test_changed_hwid_unrelated_binding_and_pending_restore_refused(self):
        path = self.a / move.HWID / self.nonce
        path.write_text("4" * 64)
        with self.assertRaises(ValueError):
            move.replace(self.a, self.names, self.payload, {})
        self.assertEqual(path.read_text(), "4" * 64)
        bad = copy.deepcopy(self.payload)
        bad["bindings"]["5" * 64] = self.digest
        with self.assertRaises(ValueError):
            move.replace(self.b, self.names, {}, bad)
        path.unlink()
        path.symlink_to(self.a / move.STATE)
        with self.assertRaises(ValueError):
            move.export(self.a, self.names)
        (self.b / move.STATE).with_name("pending.json").write_text("{}")
        with self.assertRaises(ValueError):
            move.check(self.b, self.names, self.payload)

    def test_sync_timer_releases_lock_before_deadline(self):
        with (self.a / "run/az-vless.lock").open("a") as owner:
            fcntl.flock(owner, fcntl.LOCK_EX)
            # Only the lock retry may release the owner. OpenSSL validation can
            # also sleep in subprocess.wait(), through the shared time module.
            with patch.object(m.speed, "time", wraps=m.speed.time) as clock:
                clock.sleep.side_effect = lambda _: fcntl.flock(owner, fcntl.LOCK_UN)
                self.assertEqual(move.export(self.a, self.names), self.payload)
            clock.sleep.assert_called_once_with(0.1)

    def test_retry_after_interrupted_install_and_hwid_replay(self):
        with patch.object(m, "write", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                move.replace(self.b, self.names, {}, self.payload)
        self.assertEqual(move.export(self.b, self.names), {})
        self.assertEqual((self.b / move.HWID / self.nonce).read_text(), self.digest)
        move.replace(self.b, self.names, {}, self.payload)
        self.assertEqual(move.export(self.b, self.names), self.payload)

    def test_first_claim_during_withdrawal_blocks_unbound_handoff(self):
        digest = self.a / move.HWID / self.nonce
        digest.unlink()
        pending = move.export(self.a, self.names)
        write = m.write

        def claim(*args):
            digest.write_text(self.digest)
            write(*args)

        with patch.object(m, "write", side_effect=claim), self.assertRaises(ValueError):
            move.replace(self.a, self.names, pending, {})
        self.assertEqual(digest.read_text(), self.digest)
        with self.assertRaises(ValueError):
            move.replace(self.a, self.names, pending, {})

    def test_cannot_restore_an_old_snapshot_over_newer_usage(self):
        stale = copy.deepcopy(self.payload)
        stale["users"]["card"]["quota"]["down"] -= 1
        with self.assertRaises(ValueError):
            move.replace(self.a, self.names, stale, {})
        with self.assertRaises(ValueError):
            move.replace(self.a, self.names, self.payload, stale)
        self.assertEqual(move.export(self.a, self.names), self.payload)


if __name__ == "__main__":
    unittest.main()
