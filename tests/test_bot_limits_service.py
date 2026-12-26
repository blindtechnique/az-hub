"""Only synthetic credentials. Use the real registry in a temporary filesystem."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"overlay/bin"), str(ROOT/"bot")]
import aiogram_stub
aiogram_stub.install()
import az_bot_limits as writer
import az_bot_reader as reader
import az_clients as hub
import az_quota
import az_speed
import registry_reader


class Limits(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        conf = self.root/"etc/wireguard/antizapret.conf"
        conf.parent.mkdir(parents=True)
        conf.write_text("[Interface]\nPrivateKey = secret-test\n# Client = alex\n[Peer]\nPublicKey = public-test\n"
                        "AllowedIPs = 10.77.0.2/32\n# Client = bob\n[Peer]\nPublicKey = second-test\n"
                        "AllowedIPs = 10.77.0.3/32\n")
        self.registry = self.root / hub.STORE
        self.registry.parent.mkdir(parents=True)
        self.env = self.registry.parent / "bot.env"
        self.acl("42,43")
        self.key, self.other = [c["id"] for c in hub.request(self.root, "list")["clients"]]
        db = sqlite3.connect(self.registry.parent/"stats.db")
        db.execute("CREATE TABLE totals(pubkey TEXT,rx_life INT,tx_life INT)")
        db.close()

    def test_preview_and_commit_replies_are_not_interchangeable(self):
        def confirm(token, handler):
            return writer.confirmed(self.root, "limits", 43, dict(op="access", key=self.key),
                                    token, handler)
        with self.assertRaises(ValueError):
            confirm("", lambda *args: {"saved": True})
        channel = self.root/"run/az-hub/limits/43"
        self.assertFalse(channel.exists())
        ticket = confirm("", lambda *args: ({"preview": True}, "private"))["confirm"]
        with self.assertRaises(ValueError):
            confirm(ticket, lambda *args: ({"preview": True}, "private"))
        self.assertFalse(channel.exists())
        with self.assertRaises(FileNotFoundError):
            confirm(ticket, lambda *args: {"saved": True})

    def acl(self, ids):
        temp = self.env.with_suffix(".new")
        temp.write_text(f'AWG_BOT_TOKEN=secret-test\nAWG_BOT_ADMINS="{ids}"\n')
        temp.chmod(0o600)
        temp.replace(self.env)

    def raw(self, op="access", arg="pause", confirm="", actor=43, **kwargs):
        data = dict(op=op, actor=actor, arg=arg, confirm=confirm, key=self.key)
        return json.dumps(dict(data, **kwargs)).encode()

    def change(self, *args, **kwargs):
        return writer.change(self.root, self.raw(*args, **kwargs))

    def apply(self, op, arg):
        plan = self.change(op, arg)
        self.assertNotIn("secret-test", json.dumps(plan))
        self.assertEqual(self.change(op, arg, plan["confirm"]), {"saved":True, "id":self.key})
        return hub.request(self.root, "show", self.key)

    def test_matrix_requires_current_rights_and_one_use_ticket(self):
        card = hub.request(self.root, "show", self.key)
        arg = "matrix:" + card["connections"]["revision"] + ":wg.az.off"
        preview = self.change("access", arg)
        self.assertEqual(preview["changes"], ["Отключить WireGuard / AWG 1.5 · AntiZapret"])
        self.assertFalse(self.registry.exists())
        self.acl("42")
        with self.assertRaises(PermissionError):
            self.change("access", arg, preview["confirm"])
        self.assertFalse(self.registry.exists())
        self.acl("42,43")
        token = self.change("access", arg)["confirm"]
        self.assertTrue(self.change("access", arg, token)["saved"])
        before = self.registry.read_bytes()
        with self.assertRaises((FileNotFoundError, ValueError)):
            self.change("access", arg, token)
        self.assertEqual(before, self.registry.read_bytes())
        self.assertEqual(hub.disabled_modes(hub.load(self.registry)[self.key], "wg"), ["az"])
        import az_audit
        event = az_audit.page(self.root, 0)["rows"][0]
        self.assertIn("−wg.az", event[3])
        self.assertNotIn(card["connections"]["revision"], event[3])

    def test_only_exact_commands(self):
        with patch.object(hub, "request") as call:
            for raw in [self.raw("access-prune"), self.raw("device-revoke"), self.raw("share"),
                        self.raw(arg="temporary:1"), self.raw(arg="pause\n"), self.raw("budget", "1e9"),
                        self.raw("speed", "10/2;id"), self.raw("access", "mode-any-off"),
                        self.raw(root="/"), self.raw(key="../registry"), self.raw(actor=True),
                        self.raw(actor="43"), self.raw(actor=-1), self.raw(confirm="x"),
                        self.raw()[:-1]+b',"actor":43}', b'[]', self.raw()+b' '*512]:
                with self.assertRaises(ValueError):
                    writer.change(self.root, raw)
            call.assert_not_called()

    def test_acl_must_be_private_and_current(self):
        with self.assertRaises(PermissionError):
            self.change(actor=41)
        ticket = self.change()["confirm"]
        self.acl("42")
        with self.assertRaises(PermissionError):
            self.change(confirm=ticket)
        self.acl("42,43")
        with self.assertRaises(PermissionError):
            self.change(confirm=ticket)
        self.env.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.change()
        self.env.unlink()
        self.env.symlink_to("/dev/null")
        with self.assertRaises(OSError):
            self.change()
        self.assertFalse(self.registry.exists())

    def test_regrant_while_waiting_for_plan_lock(self):
        def regrant(*args):
            self.acl("42")
            self.acl("42,43")
        with patch.object(writer.fcntl, "flock", side_effect=regrant), patch.object(hub, "request") as operation:
            with self.assertRaises(PermissionError):
                self.change()
        operation.assert_not_called()

    def test_replacement_during_acl_read_fails_closed(self):
        original = Path.lstat
        def replace(path):
            if path == self.env:
                self.acl("42")
            return original(path)
        with patch.object(Path, "lstat", replace), self.assertRaises(PermissionError):
            writer.grant(self.root, 43)

    def test_revoke_during_snapshot(self):
        plan = self.change("budget", "10")
        with patch.object(az_quota, "sample", side_effect=lambda root: self.acl("42")):
            with self.assertRaises(PermissionError):
                self.change("budget", "10", plan["confirm"])
        self.assertFalse(self.registry.exists())

    def test_binding_expiration_and_stale_card(self):
        first = self.change()["confirm"]
        token = self.change()["confirm"]
        self.assertNotEqual(first, token)
        self.change(actor=42)
        for kwargs in (dict(confirm=first), dict(actor=42), dict(arg="resume"),
                       dict(op="speed", arg="5"), dict(key=self.other)):
            with self.assertRaises(ValueError):
                self.change(**dict({"confirm":token}, **kwargs))
        with patch.object(writer.time, "monotonic", return_value=10**12):
            with self.assertRaises(PermissionError):
                self.change(confirm=token)
        self.assertFalse(self.registry.exists())
        token = self.change()["confirm"]
        cli = hub.request(self.root, "access", self.key, "30")
        hub.request(self.root, "access", self.key, "30", cli["confirm"])
        with self.assertRaises(ValueError):
            self.change(confirm=token)
        self.assertFalse(hub.request(self.root, "show", self.key)["access"]["paused"])

    def test_access_modes_and_preview(self):
        preview = self.change()
        self.assertNotIn("ref", preview["profiles"][0])
        self.assertNotIn("public-test", json.dumps(preview))
        self.assertFalse(self.registry.exists())
        until = self.apply("access", "30")["access"]["until"]
        self.assertTrue(self.apply("access", "pause")["access"]["paused"])
        access = self.apply("access", "mode-az-off")["access"]
        self.assertEqual(access["until"], until)
        self.assertTrue(access["paused"])
        self.assertEqual(access["disabled_modes"], ["az"])
        self.assertNotIn("disabled_modes", self.apply("access", "mode-az-on")["access"])
        self.apply("access", "resume")
        self.apply("access", "unlimited")
        self.assertNotIn("access", hub.request(self.root, "show", self.other))

    def test_top_up_replay(self):
        self.apply("budget", "10")
        self.apply("budget", "period-week")
        plan = self.change("budget", "+2,5")
        self.assertNotIn("profiles", plan)

        def submit(_):
            try:
                return self.change("budget", "+2,5", plan["confirm"])["saved"]
            except FileNotFoundError:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(submit, range(2))), [False, True])
        budget = hub.request(self.root, "show", self.key)["budget"]
        self.assertEqual(budget["limit"], 25 * 1024**3 // 2)
        self.assertEqual(budget["period"], "week")
        self.assertEqual(self.apply("budget", "slow-2")["budget"]["throttle"], 2)
        self.apply("budget", "block")
        self.apply("budget", "reset")
        self.apply("budget", "0")

    def test_speed_preview_and_normal_limit(self):
        with (patch.object(az_speed, "binding", return_value=("down", "up")),
              patch.object(az_speed, "rates", return_value=(0, 0)),
              patch.object(az_speed, "apply") as apply):
            plan = self.change("speed", "20/5")
            self.assertEqual(set(plan), {"down", "up", "confirm"})
            apply.assert_not_called()
            self.change("speed", "20/5", plan["confirm"])
            apply.assert_called_once_with(("down", "up"), (0, 0), (20, 5))
        card = hub.request(self.root, "show", self.key)
        card.update(normal_speed={"down":20, "up":5}, speed={"down":2,"up":2})
        self.assertEqual(reader.card_view(card)["normal_speed"], card["normal_speed"])

    def test_socket_denial_and_private_errors(self):
        for uid in (0, os.geteuid()+1):
            client, server = socket.socketpair()
            with client, server, patch.object(writer, "change") as method:
                writer.serve(server, uid, self.root)
                method.assert_not_called()
        with patch.object(registry_reader, "exchange", side_effect=OSError("secret-test")) as call:
            with self.assertRaisesRegex(ValueError, "Проверьте карточку") as exc:
                registry_reader.change_limits(43, "budget", self.key, "+2", "a"*64)
            self.assertNotIn("secret-test", str(exc.exception))
            self.assertEqual(call.call_count, 1)

    def test_wire_reply_hides_unexpected_errors(self):
        for problem, expected in (("Проверьте дату", {"error":"validation", "message":"Проверьте дату"}),
                                  ("secret-test", {"error":"unavailable"})):
            client, server = socket.socketpair()
            with (client, server, patch.object(writer, "change", side_effect=ValueError(problem)),
                  patch.object(reader.struct, "unpack", return_value=(1, 123, 123))):
                client.sendall(self.raw())
                client.shutdown(socket.SHUT_WR)
                writer.serve(server, 123, self.root)
                self.assertEqual(json.loads(client.recv(1024)), expected)
        with patch.object(registry_reader, "exchange", return_value=writer.respond(self.root, self.raw(arg="2025-02-31"))):
            with self.assertRaisesRegex(ValueError, "Проверьте дату"):
                registry_reader.change_limits(43, "access", self.key, "2025-02-31", "")

    def test_revoke_before_save(self):
        ticket = self.change()["confirm"]
        with patch.object(hub.access_module(), "ensure_timer", side_effect=lambda root: self.acl("42")):
            with self.assertRaises(PermissionError):
                self.change(confirm=ticket)
        self.assertFalse(self.registry.exists())

    def test_revoke_during_speed_rolls_back(self):
        actual = [0, 0]

        def apply(links, old, target):
            self.assertEqual(tuple(actual), old)
            actual[:] = target
            self.acl("42")

        with (patch.object(az_speed, "binding", return_value=("down", "up")),
              patch.object(az_speed, "rates", return_value=(0, 0)),
              patch.object(az_speed, "apply", side_effect=apply)):
            with self.assertRaises(PermissionError):
                self.apply("speed", "10/2")
        self.assertEqual(actual, [0, 0])
        self.assertFalse(self.registry.exists())

    def test_wake_budget(self):
        access = hub.access_module()
        with (patch.object(access.time, "monotonic", side_effect=[1, 2, 3, 5, 12]),
              patch.object(access, "wake") as wake):
            for _ in range(4):
                access.wake_limited(self.root)
            self.assertEqual(wake.call_count, 3)
            access.wake_limited(self.root)
            self.assertEqual(wake.call_count, 4)

    def test_cli_and_bot_share_wakes_after_confirmation_only(self):
        access = hub.access_module()
        limited = access.wake_limited
        directory = self.root / "run/az-hub/limits"
        # Exercise the installed-system branch with all state inside the fixture.
        with (patch.object(hub, "Path", side_effect=lambda path: self.root if path == "/" else Path(path)),
              patch.object(access, "wake_limited", side_effect=lambda: limited(directory)) as notify,
              patch.object(access, "wake") as wake):
            for _ in range(2):
                args = self.root, "access", self.key, "pause"
                token = hub.request(*args)["confirm"]
                hub.request(*args, token)
                plan = self.change("access", "resume")
                self.assertTrue(self.change("access", "resume", plan["confirm"])["saved"])
            self.assertEqual(notify.call_count, 4)
            self.assertEqual(wake.call_count, 3)
        self.assertFalse(hub.load(self.registry)[self.key].get("access", {}).get("paused"))

    def test_concurrent_wakes_preserve_the_timer_slot(self):
        access = hub.access_module()
        directory = self.root / "limits"
        with patch.object(access, "wake") as wake, ThreadPoolExecutor(8) as pool:
            list(pool.map(access.wake_limited, [directory] * 16))
            self.assertEqual(wake.call_count, 3)
        self.assertEqual(len((directory / "wake").read_text().split()), 3)

    def test_wake_recovers_after_interrupted_record_and_failed_start(self):
        access = hub.access_module()
        path = self.root / "wake"
        path.write_bytes(b"1.0 broken")
        with patch.object(access, "wake", side_effect=[ValueError, None, None, None]) as wake:
            with self.assertRaises(ValueError):
                access.wake_limited(self.root)
            for _ in range(4):
                access.wake_limited(self.root)
            self.assertEqual(wake.call_count, 4)

    def test_wake_rejects_symlink(self):
        destination = self.root / "unrelated"
        destination.write_text("unchanged")
        (self.root / "wake").symlink_to(destination)
        with patch.object(hub.access_module(), "wake") as wake, self.assertRaises(OSError):
            hub.access_module().wake_limited(self.root)
        wake.assert_not_called()
        self.assertEqual(destination.read_text(), "unchanged")


if __name__ == "__main__":
    unittest.main()
