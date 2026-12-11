"""List and card callbacks while another administrator is running maintenance."""
import asyncio
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bot"), str(ROOT / "overlay/bin")]
import aiogram_stub
aiogram_stub.install()
os.environ.update(AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42,43")
import awg_bot as bot
import az_backup
import az_clients
import backup_restore


class ConcurrentAdmins(unittest.IsolatedAsyncioTestCase):
    async def test_typing_while_waiting_and_cleanup_on_cancellation(self):
        first_pulse = asyncio.Event()
        second_pulse = asyncio.Event()
        calls = []

        async def send(chat, action):
            calls.append((chat, action))
            (first_pulse if len(calls) == 1 else second_pulse).set()

        async def queued():
            async with bot.bot_jobs.activity(bot.bot, 42):
                async with bot.bot_jobs.maintenance:
                    self.fail("cancelled job acquired the occupied slot")

        with patch.object(bot.bot_jobs, "maintenance", asyncio.Lock()), \
                patch.object(bot.bot_jobs, "ACTIVITY_DELAY", 0), \
                patch.object(bot.bot_jobs, "ACTIVITY_INTERVAL", .01), \
                patch.object(bot.bot, "send_chat_action", send):
            async with bot.bot_jobs.maintenance:
                task = asyncio.create_task(queued())
                try:
                    await asyncio.wait_for(first_pulse.wait(), 1)
                    async with bot.bot_jobs.activity(bot.bot, 42):
                        self.assertEqual(len(bot.bot_jobs._activities), 1)
                        await asyncio.wait_for(second_pulse.wait(), 1)
                finally:
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                self.assertFalse(bot.bot_jobs._activities)
                count = len(calls)
                await asyncio.sleep(.03)
                self.assertEqual(calls, [(42, "typing")] * count)

    async def test_fast_operations_and_indicator_network_errors(self):
        failed = asyncio.Event()

        async def unavailable(*args):
            failed.set()
            raise OSError("offline")

        with patch.object(bot.bot, "send_chat_action", unavailable):
            async with bot.bot_jobs.activity(bot.bot, 42):
                pass
            self.assertFalse(failed.is_set())
            with patch.object(bot.bot_jobs, "ACTIVITY_DELAY", 0):
                async with bot.bot_jobs.activity(bot.bot, 42):
                    await asyncio.wait_for(failed.wait(), 1)
            self.assertFalse(bot.bot_jobs._activities)

    async def test_cancelled_doctor_holds_slot_until_process_finishes(self):
        started = asyncio.Event()
        release = threading.Event()
        loop = asyncio.get_running_loop()

        def held():
            loop.call_soon_threadsafe(started.set)
            self.assertTrue(release.wait(5))

        with patch.object(bot.bot_jobs, "maintenance", asyncio.Lock()):
            doctor = asyncio.create_task(bot.bot_jobs.diagnose(held))
            try:
                await asyncio.wait_for(started.wait(), 2)
                doctor.cancel()
                await asyncio.sleep(0)
                self.assertTrue(bot.bot_jobs.maintenance.locked())
            finally:
                release.set()
                with self.assertRaises(asyncio.CancelledError):
                    await doctor
            self.assertFalse(bot.bot_jobs.maintenance.locked())

    async def test_backup_pair_shares_doctor_slot_but_upload_does_not(self):
        order = []
        stock_started, finish_stock = asyncio.Event(), asyncio.Event()
        upload_started, finish_upload = asyncio.Event(), asyncio.Event()

        async def make(kind):
            order.append(kind)
            if kind == "stock":
                stock_started.set()
                await finish_stock.wait()
            return Path(kind), "fixture"

        async def upload(*args):
            upload_started.set()
            await finish_upload.wait()
            return 1

        user = SimpleNamespace(id=42, type="private")
        event = SimpleNamespace(from_user=user, message=SimpleNamespace(chat=user, answer=AsyncMock()))
        with patch.object(bot.bot_jobs, "maintenance", asyncio.Lock()), patch.multiple(
                bot.archives, make_archive=make, send_hub_archive=upload, send_guide=AsyncMock(), show=AsyncMock()):
            backup = asyncio.create_task(bot.archives.deliver(event, ["stock", "hub"]))
            try:
                await asyncio.wait_for(stock_started.wait(), 2)
                doctor = asyncio.create_task(bot.bot_jobs.diagnose(order.append, "doctor"))
                await asyncio.sleep(0)
                self.assertFalse(doctor.done())
                finish_stock.set()
                await asyncio.wait_for(upload_started.wait(), 2)
                await asyncio.wait_for(doctor, 2)
                self.assertEqual(order, ["stock", "hub", "doctor"])
                self.assertFalse(backup.done())
            finally:
                finish_stock.set()
                finish_upload.set()
                await backup

    async def test_only_the_same_wg_export_waits_for_delivery(self):
        started, release = asyncio.Event(), asyncio.Event()
        delivered = []

        async def deliver(chat, name):
            delivered.append(name)
            if name == "vpn-first":
                started.set()
                await release.wait()

        with patch.object(bot, "_deliver_vanilla_wg", deliver):
            first = asyncio.create_task(bot.send_vanilla_wg_files(42, "vpn-first"))
            try:
                await asyncio.wait_for(started.wait(), 2)
                second = asyncio.create_task(bot.send_vanilla_wg_files(43, "first"))
                await asyncio.wait_for(bot.send_vanilla_wg_files(43, "other"), 2)
                self.assertEqual(delivered, ["vpn-first", "other"])
            finally:
                release.set()
                await first
            await second
            self.assertEqual(delivered[-1], "first")

    async def test_backup_retries_only_reservation_failures(self):
        busy = (os.EX_TEMPFAIL, "", "")
        with tempfile.TemporaryDirectory() as work, patch.object(asyncio, "sleep", AsyncMock()):
            path = Path(work) / "hub-test.tar.gz"
            path.touch()
            ok = (0, f"SHA256 {'a'*64}\n{path}", "")
            with patch.object(backup_restore, "HUB_ARCHIVES", path.parent):
                for replies, succeeds in [([busy, ok], True), ([busy] * 5, False), ([(1, "", "error")], False)]:
                    with patch.object(bot.archives, "run", side_effect=replies) as run:
                        if succeeds:
                            self.assertEqual(await bot.archives.make_archive("hub"), (path, "a"*64))
                        else:
                            with self.assertRaises(ValueError):
                                await bot.archives.make_archive("hub")
                        self.assertEqual(run.call_count, len(replies))

    async def test_stock_client_lock_timeout_leaves_the_bot_responsive(self):
        with tempfile.TemporaryDirectory() as work, ExitStack() as patches:
            root = Path(work)
            script = root / "client.sh"
            script.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$0.calls"\n')
            script.chmod(0o700)
            lock = patches.enter_context((root / "lock").open("w"))
            fcntl.flock(lock, fcntl.LOCK_EX)
            patches.enter_context(patch.object(bot, "CLIENT_SH_LOCK", lock.name))
            patches.enter_context(patch.object(bot, "CLIENT_SH_LOCK_WAIT", 1))
            patches.enter_context(patch.object(bot, "UPSTREAM_SH", str(script)))
            patches.enter_context(patch.object(bot, "send_vanilla_wg_files", AsyncMock()))
            patches.enter_context(patch.object(bot, "after_creation", AsyncMock()))
            patches.enter_context(patch.object(bot, "menu_header", return_value="home"))
            patches.enter_context(patch.object(bot, "main_menu", return_value=None))
            run_stock = bot.run_client_sh
            loop = asyncio.get_running_loop()
            started = asyncio.Event()

            def timed_stock(args):
                loop.call_soon_threadsafe(started.set)
                return run_stock(args)

            patches.enter_context(patch.object(bot, "run_client_sh", timed_stock))
            state = AsyncMock()
            state.get_data.return_value = {"kind": "vanilla"}
            message = SimpleNamespace(chat=SimpleNamespace(id=42), text="fixture",
                                      delete=AsyncMock(), answer=AsyncMock())
            request = asyncio.create_task(bot.on_name(message, state))
            await asyncio.wait_for(started.wait(), 3)
            other = SimpleNamespace(chat=SimpleNamespace(id=43), answer=AsyncMock())
            await bot.cmd_start(other, AsyncMock())
            other.answer.assert_awaited_once()
            self.assertFalse(request.done(), "stock flock blocked the Telegram event loop")
            await request
            self.assertIn("Другой процесс", message.answer.await_args.args[0])
            self.assertFalse(Path(str(script) + ".calls").exists())
            fcntl.flock(lock, fcntl.LOCK_UN)
            await bot.on_name(message, state)
            self.assertEqual(Path(str(script) + ".calls").read_text(), "4 fixture\n")

    async def test_list_and_card_during_maintenance(self):
        with tempfile.TemporaryDirectory() as work, ExitStack() as patches:
            root = Path(work)
            hub = az_backup.Hub(root)
            for path in (hub.root / "run", hub.dest, hub.page.parent, hub.store, root / "etc/wireguard"):
                path.mkdir(parents=True, exist_ok=True)
            hub.page.write_text('{"enabled":true,"base":"https://example.org"}')
            peers = [f"# Client = client{i:03}\n[Peer]\nPublicKey = fixture{i}\n" for i in range(100)]
            (root / "etc/wireguard/antizapret.conf").write_text("\n".join(peers))
            entry = root / "registry.py"
            entry.write_text(
                f"import runpy, sys\nsys.path.insert(0, {str(ROOT / 'overlay/bin')!r})\n"
                f"sys.argv[1:1] = ['--root', {work!r}]\n"
                f"runpy.run_path({az_clients.__file__!r}, run_name='__main__')\n"
            )
            patches.enter_context(patch.object(bot, "hub_script", return_value=entry))
            patches.enter_context(patch.object(bot, "standalone_vless", return_value=False))
            patches.enter_context(patch.object(bot, "page_enabled", return_value=False))
            patches.enter_context(patch.object(bot.bot_doctor, "SELFTEST", str(root / "selftest")))
            patches.enter_context(patch.object(bot.archives, "component_bundle", return_value=entry))
            patches.enter_context(patch.object(bot.archives, "versions", return_value="fixture"))
            patches.enter_context(patch.object(backup_restore, "HUB_ARCHIVES", hub.store))
            screens = {}

            async def display(callback, text, markup, **kwargs):
                screens[callback.from_user.id] = (text, markup.inline_keyboard)

            patches.enter_context(patch.object(bot, "show", display))
            patches.enter_context(patch.object(bot.archives, "show", display))

            async def click(uid, action):
                user = SimpleNamespace(id=uid, type="private")
                msg = SimpleNamespace(chat=user, from_user=user, answer=AsyncMock(), answer_photo=AsyncMock(), delete=AsyncMock())
                cb = SimpleNamespace(from_user=user, message=msg, data=action, answer=AsyncMock())
                state = AsyncMock()
                state.get_data.return_value = {}
                await bot.on_cb(cb, state)

            async def browse():
                start = time.perf_counter()
                await click(43, "clients:menu")
                listed = time.perf_counter()
                buttons = [btn for row in screens[43][1] for btn in row]
                card = next(btn.callback_data for btn in buttons if btn.callback_data.startswith("hub:card:"))
                await click(43, card)
                end = time.perf_counter()
                self.assertIn("client000", screens[43][0])
                return (listed - start) * 1000, (end - listed) * 1000

            def timing(label, times):
                print(f"{label}: list {times[0]:.1f} ms, card {times[1]:.1f} ms")

            timing("idle", await browse())
            for action in ("doctor:deep", "archive:send", "vl:app-happ-az:client000",
                           "obf:regen", "obf:show", "clinfo:vpn:client000"):
                with self.subTest(action=action), ExitStack() as active:
                    loop = asyncio.get_running_loop()
                    started, release = asyncio.Event(), threading.Event()

                    def hold():
                        loop.call_soon_threadsafe(started.set)
                        if not release.wait(10):
                            raise AssertionError("maintenance blocked the second administrator")

                    if action == "doctor:deep":
                        def doctor_run(cmd, timeout):
                            self.assertEqual(cmd[-1], "--deep")
                            hold()
                            return 0, json.dumps({"checks": []}), ""
                        active.enter_context(patch.object(bot, "run", doctor_run))
                    elif action == "archive:send":
                        snapshot = hub.snapshot

                        def slow_snapshot(*args):
                            hold()  # The real backup already holds its locks here.
                            return snapshot(*args)

                        def backup_run(cmd, timeout):
                            self.assertEqual(cmd[-2:], ["hub-backup", "backup"])
                            path = hub.store / "hub-test.tar.gz"
                            az_backup.execute(hub, az_backup.parser().parse_args(["backup", str(path)]))
                            digest = hashlib.sha256(path.read_bytes()).hexdigest()
                            return 0, f"SHA256 {digest}\n{path}", ""

                        active.enter_context(patch.object(hub, "snapshot", slow_snapshot))
                        active.enter_context(patch.object(bot.archives, "run", backup_run))
                    elif action.startswith("vl:"):
                        def slow_qr(value):
                            hold()
                            return b"fixture"

                        active.enter_context(patch.object(bot.vless_delivery, "qr_png", slow_qr))
                        active.enter_context(patch.object(bot, "vl_call", AsyncMock(side_effect=[
                            {"client000": {"expires": 0}}, {"happ": "https://example.org/fixture"},
                        ])))
                    elif action == "obf:regen":
                        def count(v3):
                            hold()
                            return 100
                        active.enter_context(patch.object(bot, "layer_client_count", count))
                    else:
                        def read(*args, **kwargs):
                            hold()
                            return 0, "fixture", ""
                        active.enter_context(patch.object(bot, "run", read))
                    maintenance = asyncio.create_task(click(42, action))
                    try:
                        await asyncio.wait_for(started.wait(), 5)
                        timing(action, await browse())
                        self.assertFalse(maintenance.done())
                    finally:
                        release.set()
                        await maintenance
                    if action == "archive:send":
                        self.assertTrue((hub.store / "hub-test.tar.gz").is_file())


if __name__ == "__main__":
    unittest.main()
