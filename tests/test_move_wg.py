"""Single-card transfer fixtures. No VPN interfaces or system services are needed."""
import base64
from contextlib import closing
from copy import deepcopy
import fcntl
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_clients as hub
import az_move_wg as move


def key(i):
    return base64.b64encode(bytes([i]) * 32).decode()


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)


def rows(root):
    return [r for r in hub.inspect(root)["records"] if r["name"] == "card"]


class MoveWG(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.a, self.b = (Path(tmp.name).resolve() / n for n in ("A", "B"))
        self.server = move._public(key(1))
        self.configs = {}
        self.expiry = "card\tantizapret31\t4020000000\n"
        for root in (self.a, self.b):
            write(root / move.AWG / "obfuscation31.env", "AWG_RandomTrailers=on\n")
            write(root / hub.STORE.parent / "expiry.tsv",
                  "card-old\tantizapret31\t4030000000\n" + (self.expiry if root == self.a else ""))
        for i, (src, iface) in enumerate((("wg/antizapret", "antizapret"), ("wg/vpn", "vpn"),
                                          ("awg2/antizapret", "antizapret-awg"),
                                          ("awg3/vpn", "vpn-awg3"), ("awg31/antizapret", "az-awg31")), 1):
            stock = src.startswith("wg/")
            mode = src.partition("/")[2]
            svc = hub.service(dict(source=src))
            self.configs[src] = move._roster(Path("."), src, iface)
            header = f"[Interface]\nPrivateKey = {key(1)}\nAddress = 10.1.{i}.1/24\nListenPort = 50000\n"
            if stock:
                header += "\n"

            def block(name, octet, private, stock=stock, i=i):
                public = move._public(private)
                text = (f"# Client = {name}\n# PrivateKey = {private}\n[Peer]\n" if stock
                        else f"\n[Peer]\n# {name}\n")
                text += (f"PublicKey = {public}\nPresharedKey = {key(99)}\n"
                         f"AllowedIPs = 10.1.{i}.{octet}/32\n")
                return text + ("\n" if stock else "")

            left = block("card-old", 4, key(i + 10))
            selected = block("card", 2, key(i + 20))
            for root in (self.a, self.b):
                write(root / self.configs[src], header + left + (selected if root == self.a else ""))
            allowed = f"10.1.{i}.0/24" if mode == "antizapret" else "0.0.0.0/0"
            client = (f"[Interface]\nPrivateKey = {key(i + 20)}\nAddress = 10.1.{i}.2/32\n"
                      f"DNS = 10.1.{i}.1\n\n[Peer]\nPublicKey = {self.server}\n"
                      f"PresharedKey = {key(99)}\nAllowedIPs = {allowed}\nEndpoint = lab.test:50000\n")
            if stock:
                for tree, tail in (("wireguard", "-wg"), ("amneziawg", "-am")):
                    path = self.a / "root/antizapret/client" / tree / mode / f"{mode}-card-(lab.test){tail}.conf"
                    write(path, client)
            else:
                folder = self.a / hub.STORE.parent / "clients" / svc
                write(folder / f"{svc}-card-am.conf", client)
                write(folder / f"{svc}-card.vpn", "vpn://fixture")
                (folder / f"{svc}-card.vpn").chmod(0o600)
                (folder / f"{svc}-card-am.conf").chmod(0o640)
                write(folder / f"{svc}-card.conf.png", "conf QR")
                write(folder / f"{svc}-card.vpn.png", "vpn QR")
        self.msg = json.loads(json.dumps(move.export(self.a, rows(self.a))))
        self.ref = next(ref for ref, r in self.msg.items() if r["source"] == "awg31/antizapret")
        self.row = self.msg[self.ref]

    def test_roundtrip_exact_files_keys_deadlines_and_other_peers(self):
        self.assertEqual(len(self.msg), 5)
        self.assertNotIn(key(1), json.dumps(self.msg))
        original = {p: (self.a / p).read_bytes() for p in self.configs.values()}
        others = {p: (self.b / p).read_bytes() for p in original}
        for src, dst in ((self.a, self.b), (self.b, self.a)):
            move.check(dst, self.msg)
            for _ in range(2):
                move.replace(src, self.msg, {})
                move.replace(dst, {}, self.msg)
            self.assertEqual(rows(src), [])
            self.assertFalse(hub.inspect(src)["issues"])
            self.assertEqual(move.export(dst, rows(dst)), self.msg)
            self.assertEqual({p: (src / p).read_bytes() for p in original}, others)
            self.assertEqual({p: (dst / p).read_bytes() for p in original}, original)
            self.assertNotIn(self.expiry, (src / hub.STORE.parent / "expiry.tsv").read_text())
            self.assertIn(self.expiry, (dst / hub.STORE.parent / "expiry.tsv").read_text())
            with self.assertRaises(ValueError):
                move.check(dst, self.msg)

    def test_replay_after_partial_removal_and_partial_insertion(self):
        msg = {self.ref: self.row}
        with patch.object(move, "_edit", side_effect=OSError("interrupted")), self.assertRaises(OSError):
            move.replace(self.a, msg, {})
        self.assertFalse(hub.inspect(self.a)["issues"])
        move.replace(self.a, msg, {})
        with patch.object(move, "_deadline", side_effect=OSError("interrupted")), self.assertRaises(OSError):
            move.replace(self.b, {}, msg)
        move.check(self.b, msg, retry=True)
        move.replace(self.b, {}, msg)
        self.assertEqual(move.export(self.b, rows(self.b)), msg)

    def test_refuse_collisions_changed_interfaces_and_peer_injections_before_writing(self):
        conf = self.b / self.configs[self.row["source"]]
        before = conf.read_text()
        for old, new in (("card-old", "card"), (".4/32", ".2/32"), ("50000", "50001"),
                         (key(1), key(5)), (move._public(key(15)), self.row["public"])):
            conf.write_text(before.replace(old, new))
            with self.subTest(old=old[:6]), self.assertRaises(ValueError):
                move.replace(self.b, {}, self.msg)
            self.assertEqual(len(hub.inspect(self.b)["records"]), len(self.configs))
            conf.write_text(before)
        for field, value in (("peer", self.row["peer"] + "\nPostUp = false"),
                             ("context", "x"), ("name", "../../bad"),
                             ("modes", dict.fromkeys(self.row["files"], 0o777)),
                             ("files", {**self.row["files"], "../test": "Yg=="})):
            damaged = deepcopy(self.msg)
            damaged[self.ref][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                move.replace(self.b, {}, damaged)
            self.assertEqual(rows(self.b), [])
        write(self.b / move.AWG / "obfuscation31.env", "AWG_RandomTrailers=off\n")
        with self.assertRaises(ValueError):
            move.check(self.b, self.msg)

    def test_deadlines_and_uapi_settings_checked_before_withdrawal(self):
        changed = deepcopy(self.msg)
        changed[self.ref]["expires"] = 1
        with self.assertRaises(ValueError):
            move.check(self.b, changed)
        write(self.b / move.AWG / "az-awg31.v3", "random_trailers=on\n")
        with self.assertRaises(ValueError):
            move.check(self.b, self.msg)
        self.assertEqual(move.export(self.a, [dict(r, label="title") for r in rows(self.a)]), self.msg)

    def test_no_overwriting_changed_files_or_following_links(self):
        path = self.b / hub.STORE.parent / "clients/antizapret31/antizapret31-card-am.conf"
        write(path, "unrelated")
        with self.assertRaises(ValueError):
            move.replace(self.b, {}, self.msg)
        self.assertEqual(path.read_text(), "unrelated")
        path.unlink()
        path.symlink_to(self.a / path.relative_to(self.b))
        with self.assertRaises(ValueError):
            move.check(self.b, self.msg, retry=True)
        self.assertEqual(move.export(self.a, rows(self.a)), self.msg)

    def test_writers_interlock_and_client_private_key_check(self):
        for lock in ("antizapret-client.lock", "antizapret-awg.lock"):
            with (self.a / "run" / lock).open("a") as out:
                fcntl.flock(out, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    move.replace(self.a, self.msg, {})
        path = next((self.a / "root/antizapret/client/wireguard/antizapret").glob("*.conf"))
        path.write_text(path.read_text().replace(key(21), key(45)))
        with self.assertRaises(ValueError):
            move.export(self.a, rows(self.a))

    def totals(self, *entries):
        with closing(sqlite3.connect(self.a / hub.STORE.parent / "stats.db")) as db, db:
            db.execute("CREATE TABLE totals(pubkey TEXT PRIMARY KEY, last_rx INTEGER, last_tx INTEGER)")
            db.executemany("INSERT INTO totals VALUES(?,?,?)", entries)

    def test_runtime_keeps_peer_if_either_counter_changed_since_checkpoint(self):
        row = self.row
        server = dict(public=self.server, port=50000)
        self.totals((row["public"], 123, 456), (key(66), 9, 10))
        header = f"(hidden)\t{self.server}\t50000\toff\n"
        other = f"{key(66)}\t{key(99)}\t(none)\t10.1.5.4/32\t0\t9\t10\toff\n"
        peer = f"{row['public']}\t{key(99)}\t(none)\t{row['ip']}\t0\t"
        with patch.object(move, "LIVE", self.a), patch.object(move, "_wg") as command:
            for rx, tx in ((124, 456), (123, 457), (0, 0), (456, 123)):
                command.reset_mock()
                command.return_value = header + peer + f"{rx}\t{tx}\toff\n" + other
                with self.subTest(rx=rx, tx=tx), self.assertRaisesRegex(ValueError, "Трафик WG/AWG"):
                    move._runtime(row, server, wanted=False)
                command.assert_called_once_with("awg", "show", row["iface"], "dump")
            command.side_effect = [header + peer + "123\t456\toff\n" + other, "", header + other]
            self.assertFalse(move._runtime(row, server, wanted=False))
            command.assert_any_call("awg", "set", row["iface"], "peer", row["public"], "remove")

    def test_runtime_touches_only_one_peer_and_rechecks_after_set(self):
        self.totals()  # A peer without a totals row must still have zero counters.
        row = self.row
        server = dict(public=self.server, port=50000)
        live = {key(66): "10.1.5.4/32"}
        changes = []

        def command(*args, data=None):
            if args[1] == "show":
                self.assertEqual(args, ("awg", "show", row["iface"], "dump"))
                return "(hidden)\t" + self.server + "\t50000\toff\n" + "".join(
                    f"{pub}\t{key(99)}\t(none)\t{ip}\t0\t0\t0\toff\n" for pub, ip in live.items())
            self.assertEqual(args[:5], ("awg", "set", row["iface"], "peer", row["public"]))
            changes.append(args[5])
            if args[5] == "remove":
                del live[row["public"]]
            else:
                self.assertEqual(args[5:], ("preshared-key", "/dev/stdin", "allowed-ips", row["ip"]))
                self.assertEqual(data, key(99) + "\n")
                live[row["public"]] = args[-1]

        with patch.object(move, "LIVE", self.a), patch.object(move, "_wg", command):
            for wanted in (True, True, False, False):
                self.assertEqual(move._runtime(row, server, wanted=wanted), wanted)
            self.assertEqual(live, {key(66): "10.1.5.4/32"})
            live[key(66)] = "10.1.5.0/24"
            with self.assertRaises(ValueError):
                move._runtime(row, server, wanted=True)
        self.assertEqual(changes, ["preshared-key", "remove"])


if __name__ == "__main__":
    unittest.main()
