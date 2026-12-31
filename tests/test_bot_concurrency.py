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
    @staticmethod
    def callback(uid, action):
        return SimpleNamespace(data=action, from_user=SimpleNamespace(id=uid), answer=AsyncMock(),
                               message=SimpleNamespace(chat=SimpleNamespace(id=uid, type="private"), message_id=1))

    async def test_update_io_does_not_block_clients(self):
        loop = asyncio.get_running_loop()

        async def check_update(action):
            started, release = asyncio.Event(), threading.Event()

            def slow(*args, **kwargs):
                loop.call_soon_threadsafe(started.set)
                self.assertTrue(release.wait(5))
                return (0, "{}", "") if action == "upd:check" else True

            with (patch.object(bot.bot_updates, "managers", return_value={42,43}),
                  patch.object(bot, "is_admin", return_value=True),
                  patch.object(bot, "standalone_vless", return_value=False),
                  patch.object(bot.bot_updates, "read_update", return_value={"phase": "checking"}),
                  patch.object(bot, "hub_call", AsyncMock(return_value=dict(clients=[], issues=[]))),
                  patch.object(bot, "run" if action == "upd:check" else "unit_active", side_effect=slow) as work,
                  patch.object(bot, "show", AsyncMock()) as display):
                tasks = [asyncio.create_task(bot.on_cb(self.callback(42, action), AsyncMock()))]
                try:
                    await asyncio.wait_for(started.wait(), 2)
                    if action == "upd:check":
                        tasks.append(asyncio.create_task(bot.on_cb(self.callback(43, action), AsyncMock())))
                        await asyncio.sleep(0)
                    visitor = self.callback(44, "hub:page:")
                    await bot.hub_menu(visitor, AsyncMock(), "page:")
                    self.assertIs(display.await_args.args[0], visitor)
                    self.assertFalse(any(task.done() for task in tasks))
                finally:
                    release.set()
                    await asyncio.gather(*tasks)
                work.assert_called_once()
                replies = display.await_args_list[-len(tasks):]
                self.assertCountEqual([event.args[0].from_user.id for event in replies],
                                      [42, 43] if action == "upd:check" else [42])
                for event in replies:
                    self.assertEqual(event.args[2].inline_keyboard[-1][0].callback_data, "upd:menu")

        for action in ("upd:check", "upd:result"):
            with self.subTest(action=action):
                await check_update(action)

    async def test_vless_cards_share_parallel_reads_and_keep_separate_navigation(self):
        loop = asyncio.get_running_loop()
        history, online, lookup = asyncio.Event(), asyncio.Event(), asyncio.Event()
        release = threading.Event()

        def stats(*args):
            loop.call_soon_threadsafe(history.set)
            self.assertTrue(release.wait(5))
            return "traffic"

        async def cli(*args):
            if args[0] == "list":
                return {"alice": dict(expires=0)}
            self.assertEqual(args, ("online", "alice"))
            online.set()
            await history.wait()
            await lookup.wait()
            return dict(online=False, addresses=[])

        async def inventory(op):
            lookup.set()
            await online.wait()
            return dict(clients=[dict(id="merged", profiles=[dict(service="vless", name="alice")])])

        with (patch.object(bot, "hub_script", return_value=Path(__file__)),
              patch.object(bot, "hub_call", side_effect=inventory) as cards,
              patch.object(bot, "vl_call", side_effect=cli) as call,
              patch.object(bot, "stats", side_effect=stats) as usage,
              patch.object(bot, "show", AsyncMock()) as display):
            tasks = [asyncio.create_task(bot.vl_menu(self.callback(uid, ""), AsyncMock(), "user:alice", parent))
                     for uid, parent in ((42, None), (43, "other"))]
            try:
                await asyncio.wait_for(asyncio.gather(history.wait(), lookup.wait(), online.wait()), 2)
            finally:
                release.set()
                lookup.set()
                online.set()
                await asyncio.gather(*tasks)
            self.assertEqual([x.args for x in call.await_args_list], [("list", "--all"), ("online", "alice")])
            usage.assert_called_once_with("client", "alice", "vless")
            cards.assert_awaited_once_with("list")
            targets = {x.args[0].from_user.id: x.args[2].inline_keyboard[-1][0].callback_data
                       for x in display.await_args_list}
            self.assertEqual(targets, {42: "hub:card:merged", 43: "hub:protocols:other"})

    async def test_vless_prepare_not_shared(self):
        async def cli(*args):
            if args[0] == "list":
                return {"alice": dict(expires=0)}
            await asyncio.sleep(0)
            return args[-1] * 16

        with (patch.object(bot, "vl_call", side_effect=cli) as call,
              patch.object(bot, "show", AsyncMock()) as display):
            await asyncio.gather(*(bot.vl_menu(self.callback(uid, ""), AsyncMock(), "rotate:alice")
                                   for uid in (42, 43)))
            for uid in (42, 43):
                call.assert_any_await("prepare", "rotate", "alice", str(uid))
            self.assertEqual(display.await_count, 2)
            for event in display.await_args_list:
                expected = "vl:confirm:" + str(event.args[0].from_user.id) * 16
                self.assertEqual(event.args[2].inline_keyboard[0][0].callback_data, expected)

    async def test_page_choices_share_only_reads_and_preserve_admin_drafts(self):
        opts = dict(shared=False, options={str(i): f"demo · profile {i}" for i in range(12)},
                    awg_options=["0", "11"])
        requests = []
        screens = {}
        states = {}
        drafts = {}

        async def registry(op, key, arg=""):
            requests.append((op, key, arg))
            await asyncio.sleep(0)
            if op == "options":
                return opts
            self.assertEqual(op, "share")
            return dict(confirm="digest-" + arg, labels=[arg], description="", replacing=False)

        async def show(cb, text, markup):
            screens[cb.from_user.id] = {b.text: b.callback_data for row in markup.inline_keyboard for b in row}

        async def click(uid, action):
            await bot.hub_menu(self.callback(uid, ""), states[uid], action.removeprefix("hub:"))

        for uid in (42, 43):
            draft = drafts[uid] = {}
            state = states[uid] = AsyncMock()
            state.get_data.side_effect = draft.copy
            state.clear.side_effect = draft.clear
            state.update_data.side_effect = lambda draft=draft, **kw: draft.update(kw)
        with patch.object(bot, "hub_call", registry), patch.object(bot, "show", show):
            await asyncio.gather(click(42, "choose:id"), click(43, "choose:id"))
            self.assertEqual(requests, [("options", "id", "")])
            await click(43, screens[43]["➡️"])
            await asyncio.gather(click(42, screens[42]["☐ profile 0"]), click(43, screens[43]["☐ profile 11"]))
            await asyncio.gather(click(42, screens[42]["AmneziaVPN"]), click(43, screens[43]["AmneziaWG"]))
            self.assertEqual(drafts[42]["share_selection"], ("id", ["0"], 0, "amnezia"))
            self.assertEqual(drafts[43]["share_selection"], ("id", ["11"], 1, "awg"))
            await asyncio.gather(*(click(uid, screens[uid]["Проверить выбор · 1"]) for uid in (42, 43)))
            self.assertNotEqual(drafts[42]["hub_pending"][0], drafts[43]["hub_pending"][0])
            self.assertEqual(drafts[42]["hub_pending"][-2:], ("0:amnezia", "digest-0:amnezia"))
            self.assertEqual(drafts[43]["hub_pending"][-2:], ("11:awg", "digest-11:awg"))
            self.assertEqual(sum(op == "share" for op, _, _ in requests), 2)

    async def test_same_inventory_separate_searches_and_cancelled_waiter(self):
        started, release = asyncio.Event(), asyncio.Event()

        async def inventory(op):
            self.assertEqual(op, "list")
            started.set()
            await release.wait()
            return dict(issues=[], clients=[
                dict(id=name, name=name, description="") for name in ("alice", "bob")])

        async def search(query):
            return await bot.client_list.search(query, AsyncMock(), bot.browse_list)

        with patch.object(bot, "hub_call", side_effect=inventory) as call:
            first = asyncio.create_task(search("alice"))
            await asyncio.wait_for(started.wait(), 2)
            others = [asyncio.create_task(search(q)) for q in ("alice", "bob")]
            await asyncio.sleep(0)
            first.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await first
            release.set()
            for name, (_, markup) in zip(("alice", "bob"), await asyncio.gather(*others)):
                cards = [b.callback_data for row in markup.inline_keyboard for b in row
                         if b.callback_data.startswith("hub:card:")]
                self.assertEqual(cards, ["hub:card:" + name])
            call.assert_awaited_once_with("list")
            await search("alice")
            self.assertEqual(call.await_count, 2)

    async def test_card_reads_isolated_by_key_and_retried_after_error(self):
        async def read(op, key):
            await asyncio.sleep(0)
            if key == "bad":
                raise ValueError("unavailable")
            return {"id": key}

        async def render(card, *, view):
            self.assertEqual(view, "card")
            return card["id"], None

        with patch.object(bot, "hub_call", side_effect=read) as call, \
                patch.object(bot, "hub_card", side_effect=render), \
                patch.object(bot, "show", AsyncMock()) as display:
            async def visit(user, key):
                await bot.hub_menu(user, AsyncMock(), "card:" + key)

            await asyncio.gather(visit(42, "a"), visit(43, "a"), visit(44, "b"))
            self.assertEqual(call.await_count, 2)
            self.assertCountEqual([c.args for c in display.await_args_list],
                                  [(42, "a", None), (43, "a", None), (44, "b", None)])
            for _ in range(2):
                with self.assertRaisesRegex(ValueError, "unavailable"):
                    await visit(42, "bad")
            self.assertEqual(call.await_count, 4)
            self.assertFalse(bot.bot_jobs._reads)

    async def test_confirmed_change_detaches_pending_read(self):
        started, release = asyncio.Event(), asyncio.Event()

        async def stale():
            started.set()
            await release.wait()
            return "old"

        reader = AsyncMock(side_effect=stale)
        old = asyncio.create_task(bot.bot_jobs.shared_read(reader))
        try:
            await asyncio.wait_for(started.wait(), 2)
            with patch.object(bot.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout='{"id":"a"}')):
                await bot.hub_call("access", "a", "pause", "confirmed")
            reader.side_effect = None
            reader.return_value = "new"
            self.assertEqual(await asyncio.wait_for(bot.bot_jobs.shared_read(reader), 2), "new")
        finally:
            release.set()
            self.assertEqual(await old, "old")

    async def test_same_profile_shares_presence_but_preserves_each_history(self):
        async def online(*args):
            await asyncio.sleep(0)
            return dict(online=True, addresses=[dict(ip="192.0.2.1")])

        with patch.object(bot, "vl_call", side_effect=online) as vless, \
                patch.object(bot.profile_status, "ovpn_snapshot", return_value=({"demo": [
                    ("vpn", "192.0.2.2", "0", 0, 0)]}, True)) as ovpn:
            histories = [dict(recent=[dict(ip=f"192.0.2.{i}")]) for i in (3, 4)]
            for service, ip in (("vless", "192.0.2.1"), ("ovpn", "192.0.2.2")):
                row = dict(name="demo", service=service, certificate_record="V")
                results = await asyncio.gather(*(bot.card_presence(row, h) for h in histories))
                for history, (live, addresses) in zip(histories, results):
                    self.assertTrue(live)
                    self.assertEqual(len(history["recent"]), 1)
                    self.assertEqual(addresses[0], history["recent"][0])
                    self.assertEqual(addresses[1]["ip"], ip)
            vless.assert_awaited_once_with("online", "demo")
            ovpn.assert_called_once_with()

    async def test_slow_vless_indicator_survives_card_deadline_only_for_same_key(self):
        release, finished = asyncio.Event(), asyncio.Event()
        row = dict(name="demo", service="vless", ref="key-1")
        previous = [dict(ip="192.0.2.3", seen=123)]
        card = dict(profiles=[row], traffic={"key-1": dict(recent=previous)})

        async def online(*args):
            await release.wait()
            finished.set()
            return dict(online=True, addresses=[])

        self.addCleanup(bot.bot_jobs.invalidate_reads)
        with patch.object(bot, "vl_call", side_effect=online) as query:
            statuses = await asyncio.wait_for(
                bot.profile_status.card_statuses(card, bot.card_presence, .05), 1)
            self.assertEqual(statuses, [(None, previous)])
            release.set()
            await asyncio.wait_for(finished.wait(), 1)
            self.assertEqual(await bot.card_presence(row, {}), (True, []))
            self.assertEqual(query.await_count, 1)
            await bot.card_presence(dict(row, ref="key-2"), {})
            self.assertEqual(query.await_count, 2)
            bot.bot_jobs.invalidate_reads()
            await bot.card_presence(row, {})
            self.assertEqual(query.await_count, 3)

    async def test_presence_cache_expires_and_never_reuses_errors(self):
        row = dict(name="demo", service="vless", ref="key-1")
        query = AsyncMock(side_effect=[RuntimeError(), dict(online=True), dict(online=False)])
        self.addCleanup(bot.bot_jobs.invalidate_reads)
        with patch.object(bot.bot_jobs, "PRESENCE_TTL", .02):
            self.assertEqual(await bot.profile_status.presence(row, {}, query), (None, []))
            self.assertEqual(await bot.profile_status.presence(row, {}, query), (True, []))
            await asyncio.sleep(.04)
            self.assertEqual(await bot.profile_status.presence(row, {}, query), (False, []))

    async def test_invalidated_presence_does_not_repopulate_after_a_change(self):
        started, release = asyncio.Event(), asyncio.Event()

        async def stale():
            started.set()
            await release.wait()
            return False

        reader = AsyncMock(side_effect=stale)
        old = asyncio.create_task(bot.bot_jobs.shared_read(reader, presence_ref="old"))
        self.addCleanup(bot.bot_jobs.invalidate_reads)
        await asyncio.wait_for(started.wait(), 1)
        bot.bot_jobs.invalidate_reads()
        release.set()
        self.assertFalse(await old)
        reader.side_effect = None
        reader.return_value = True
        self.assertTrue(await bot.bot_jobs.shared_read(reader, presence_ref="old"))

    async def test_openvpn_different_cards_and_details_share_only_active_read(self):
        sessions = {"alice": [("vpn-udp", "192.0.2.1", "now", 12, 4)],
                    "bob": [("vpn-tcp", "192.0.2.2", "now", 34, 6)]}
        started, release = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()

        def snapshot():
            loop.call_soon_threadsafe(started.set)
            self.assertTrue(release.wait(5))
            return sessions, True

        async def card(name):
            return await bot.card_presence(dict(service="ovpn", name=name, certificate_record="V"), {})

        c = SimpleNamespace(message=SimpleNamespace(chat=SimpleNamespace(id=42)),
                            answer=AsyncMock(), data="clinfo:ovpn:bob")
        with patch.object(bot.profile_status, "ovpn_snapshot", side_effect=snapshot) as read, \
                patch.object(bot, "stats", return_value="history"), patch.object(bot, "show", AsyncMock()) as display:
            tasks = [asyncio.create_task(card(name)) for name in ("alice", "bob", "offline")]
            tasks.append(asyncio.create_task(bot.on_cb(c, AsyncMock())))
            try:
                await asyncio.wait_for(started.wait(), 2)
                await asyncio.sleep(0)
            finally:
                release.set()
            alice, bob, offline, _ = await asyncio.gather(*tasks)
            read.assert_called_once_with()
            self.assertEqual(alice, (True, [dict(ip="192.0.2.1", live=True)]))
            self.assertEqual(bob, (True, [dict(ip="192.0.2.2", live=True)]))
            self.assertEqual(offline, (False, []))
            _, body, markup = display.await_args.args
            self.assertIn("192.0.2.2", body)
            self.assertNotIn("192.0.2.1", body)
            self.assertIn("history", body)
            self.assertEqual([row[0].callback_data for row in markup.inline_keyboard],
                             ["clinfo:ovpn:bob", "cli:ovpn:bob"])
            sessions.clear()
            self.assertEqual(await card("alice"), (False, []))
            self.assertEqual(read.call_count, 2)

    async def test_protocol_discovery_does_not_block_second_admin(self):
        started, release = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()

        def installed():
            loop.call_soon_threadsafe(started.set)
            self.assertTrue(release.wait(5))
            return {"ovpn": "OpenVPN"}

        with patch.object(bot, "installed_profiles", installed), \
                patch.object(bot, "hub_call", AsyncMock(return_value=dict(clients=[], issues=[]))), \
                patch.object(bot, "show", AsyncMock()) as display:
            create = asyncio.create_task(bot.creation_flow().new_client(
                SimpleNamespace(message=None), AsyncMock(), {"name":"demo", "temporary":False}))
            try:
                await asyncio.wait_for(started.wait(), 2)
                visitor = self.callback(43, "hub:page:")
                await bot.hub_menu(visitor, AsyncMock(), "page:")
                self.assertIs(display.await_args.args[0], visitor)
                self.assertFalse(create.done())
            finally:
                release.set()
                await create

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

        async def deliver(_delivery, chat, name):
            delivered.append(name)
            if name == "vpn-first":
                started.set()
                await release.wait()

        with patch.object(bot.profile_files.ProfileDelivery, "_deliver_vanilla_wg", deliver):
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
            path = Path(work) / "hub-test.tar.gz.enc"
            path.write_bytes(backup_restore.core.MAGIC)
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
                screens.pop(43, None)
                start = time.perf_counter()
                await click(43, "clients:menu")
                listed = time.perf_counter()
                buttons = [btn for row in screens.pop(43)[1] for btn in row]
                card = next(btn.callback_data for btn in buttons if btn.callback_data.startswith("hub:card:"))
                await click(43, card)
                end = time.perf_counter()
                self.assertIn("client000", screens[43][0])
                return (listed - start) * 1000, (end - listed) * 1000

            def timing(label, times):
                print(f"{label}: list {times[0]:.1f} ms, card {times[1]:.1f} ms")

            async def check_maintenance(action):
                with ExitStack() as active:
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
                        outgoing = []
                        snapshot = hub.snapshot

                        def slow_snapshot(*args):
                            hold()  # The real backup already holds its locks here.
                            return snapshot(*args)

                        def backup_run(cmd, timeout):
                            self.assertEqual(cmd[-3:-1], ["hub-backup", "backup"])
                            path = Path(cmd[-1])
                            self.assertTrue(path.parent.name.startswith("az-outgoing-"))
                            self.assertNotEqual(path.parent, hub.store)
                            with patch.dict(os.environ, BACKUP_PASS="local-test-password"):
                                path = az_backup.execute(hub, az_backup.parser().parse_args(["backup", str(path)]))
                            self.assertTrue(path.name.endswith(".tar.gz.enc"))
                            outgoing.append(path)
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
                    elif action == "style:menu":
                        async def appearance(op):
                            self.assertEqual(op, "appearance")
                            await asyncio.to_thread(hold)
                            return dict(settings=dict(heading="Demo", tab="", accent="", icon=False))
                        active.enter_context(patch.object(bot, "component_call", appearance))
                    elif action == "azcfg:edit:include-hosts":
                        def preview(which):
                            self.assertEqual(which, "include-hosts")
                            hold()
                            return "example.org"
                        active.enter_context(patch.object(bot.antizapret_settings, "preview", preview))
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
                        self.assertEqual(len(outgoing), 1)
                        self.assertFalse(outgoing[0].parent.exists())
                        self.assertFalse((hub.store / outgoing[0].name).exists())

            timing("idle", await browse())
            for action in ("doctor:deep", "archive:send", "vl:app-happ-az:client000",
                           "obf:regen", "obf:show", "clinfo:vpn:client000",
                           "style:menu", "azcfg:edit:include-hosts"):
                with self.subTest(action=action):
                    await check_maintenance(action)


if __name__ == "__main__":
    unittest.main()
