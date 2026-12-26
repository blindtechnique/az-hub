"""Client-side IPC contracts, with no Telegram connection or system sockets."""
import errno
import json
from pathlib import Path
import socket
import struct
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bot"), str(ROOT / "overlay/bin")]
import aiogram_stub
aiogram_stub.install()
import registry_reader as reader
from bot_admins import Revoked


class RegistryTransport(unittest.TestCase):
    def test_deadline_is_shared_by_the_read_slot_and_retry(self):
        clock = Mock()
        clock.monotonic.side_effect = [10.0, 11.5, 12.1]
        reset = ConnectionResetError(errno.ECONNRESET, "busy")
        slots = Mock()
        with reader.reading_as(42), patch.object(reader, "time", clock), \
                patch.object(reader, "_read_slots", slots), patch.object(reader, "exchange", side_effect=reset) as call:
            with self.assertRaises(TimeoutError):
                reader.fetch("list")
            call.assert_called_once_with(reader.SOCKET, {"op": "list", "actor": 42}, 0.5)
            slots.release.assert_called_once()
            clock.monotonic.side_effect = None
            clock.monotonic.return_value = 14.0
            slots.acquire.return_value = False
            with self.assertRaises(TimeoutError):
                reader.fetch("show", "card")
            slots.release.assert_called_once()
            call.assert_called_once()

    def test_read_actor_is_scoped_even_on_failure(self):
        with patch.object(reader, "exchange", return_value={}) as send:
            for uid in (0, True, 2**52):
                with self.assertRaises(PermissionError), reader.reading_as(uid):
                    self.fail("invalid reader identity")
            with reader.reading_as(42):
                with self.assertRaises(ValueError), reader.reading_as(43):
                    reader.fetch("show")
                reader.fetch("features")
                self.assertEqual(send.call_args.args[1]["actor"], 42)
            with self.assertRaises(PermissionError):
                reader.fetch("list")
            send.assert_called_once()

    def test_multipart_reply_and_unavailable_service(self):
        conn = Mock()
        conn.getsockopt.return_value = struct.pack("3i", 77, 0, 0)
        with patch.object(socket, "socket") as create:
            create.return_value.__enter__.return_value = conn
            conn.recv.side_effect = [b'{"clients"', b':[]}', b'']
            self.assertEqual(reader.exchange(reader.SOCKET, {"op": "list"}, 2), {"clients": []})
            self.assertEqual(json.loads(conn.sendall.call_args.args[0]), {"op": "list"})
            conn.shutdown.assert_called_once_with(socket.SHUT_WR)
            for raw in (b"[]", b'{"error":"unavailable"}', b'{"truncated"', b"x" * (reader.MAX_REPLY + 1)):
                conn.recv.side_effect = [raw, b""]
                with self.assertRaises(ValueError):
                    reader.exchange(reader.SOCKET, {}, 2)
            for path, error in ((reader.SOCKET, ConnectionResetError), (reader.LIMITS_SOCKET, ValueError)):
                conn.recv.side_effect = [b""]
                with self.assertRaises(error):
                    reader.exchange(path, {}, 2)

    def test_lost_confirmation_is_not_replayed(self):
        for command, op in ((reader.change_limits, "speed"), (reader.change_profile, "profile-attach"),
                            (reader.deliver, "share")):
            with self.subTest(op=op), patch.object(reader, "exchange", side_effect=TimeoutError) as send:
                with self.assertRaisesRegex(ValueError, "перед повтором"):
                    command(42, op, "card", "", "once")
                send.assert_called_once()
            with patch.object(reader, "exchange", return_value={"error": "validation", "message": "invalid"}) as send:
                with self.assertRaisesRegex(ValueError, "^invalid$"):
                    command(42, op, "card", "", "")
                send.assert_called_once()

    def test_home_preview_and_commit_use_the_same_revision(self):
        with patch.object(reader, "exchange", side_effect=[{"confirm": "plan"}, {"saved": True}]) as send:
            preview = reader.component(42, "appearance", key="public", value=True)
            self.assertEqual(preview, {"revision": "plan"})
            reader.component(42, "appearance", key="public", value=True, apply=True, **preview)
            self.assertEqual([c.args[1] for c in send.call_args_list],
                             [dict(actor=42, op="home", enabled=True, confirm=x) for x in ("", "plan")])
            with self.assertRaises(reader.Restricted):
                reader.component(42, "appearance", key="other", value=True)
            self.assertEqual(send.call_count, 2)

    def test_report_resolves_only_the_requested_profile(self):
        rows = [dict(service="ovpn", name="alex", ref="other"), dict(service="vpn3", name="alex", ref="allowed")]
        with patch.object(reader, "fetch", side_effect=[{"clients": [{"profiles": rows}]}, {"text": "report"}]) as fetch:
            self.assertEqual(reader.report("client", "alex", "awg3"), "report")
            self.assertEqual(fetch.call_args.args, ("profile", "allowed"))
        with patch.object(reader, "fetch", return_value={"clients": [{"profiles": rows}]}) as fetch:
            with self.assertRaises(ValueError):
                reader.report("client", "alex", "vless")
            fetch.assert_called_once_with("list")


class RegistryScope(unittest.IsolatedAsyncioTestCase):
    async def test_reply_is_bound_to_its_recipient_and_revocation_stops_later_parts(self):
        method = SimpleNamespace(__api_method__="sendDocument", chat_id=42)
        send = AsyncMock(return_value="part 1")
        bot = object()

        async def handler(event, data):
            self.assertTrue(reader.features()["scope"])
            self.assertEqual(reader.deliver(42, "files", "card"), {"count": 2})
            self.assertEqual(await reader.guard_delivery(send, bot, method), "part 1")
            method.chat_id = 43
            with self.assertRaises(Revoked):
                await reader.guard_delivery(send, bot, method)
            method.chat_id = 42
            with self.assertRaises(Revoked):
                await reader.guard_delivery(send, bot, method)

        replies = [dict(payload={"count": 2}, grant="grant"), {"valid": True}, {"valid": False}]
        with patch.object(reader, "snapshot", return_value={"scope": True}), \
                patch.object(reader, "exchange", side_effect=replies) as exchange:
            await reader.middleware(handler, object(), {})
            self.assertEqual([c.args[1]["op"] for c in exchange.call_args_list], ["files", "recheck", "recheck"])
            send.assert_awaited_once()
            self.assertIsNone(reader._delivery.get())
            self.assertNotIn("scope", reader.features())

    async def test_failed_vless_confirmation_consumes_only_this_actor_ticket(self):
        for uid in (42, 43):
            self.addCleanup(reader.cancel_vless, uid)
        with patch.object(reader, "deliver", side_effect=[{"confirm": "a"}, {"confirm": "b"},
                                                         ValueError("lost"), {"saved": True}]) as send:
            first = await reader.vless_delivery(42, ("prepare", "rotate", "alex", "42"))
            other = await reader.vless_delivery(43, ("prepare", "rotate", "alex", "43"))
            for uid in (43, 42, 42):
                with self.assertRaises(RuntimeError):
                    await reader.vless_delivery(uid, ("confirm", first, str(uid)))
            self.assertEqual(send.call_count, 3)
            self.assertEqual(await reader.vless_delivery(43, ("confirm", other, "43")), {"saved": True})
            self.assertEqual([c.args[-1] for c in send.call_args_list[2:]], ["a", "b"])


if __name__ == "__main__":
    unittest.main()
