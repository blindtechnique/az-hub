"""Local-only Telegram, SQLite, journal and client registry fixtures."""
import asyncio
import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace as NS
import unittest
from unittest.mock import AsyncMock, patch

from test_vless import bot
import az_schedule
import bot_notifications as notices
import bot_schedule
import bot_updates
import notify_sources as sources

KEY = "a"*20


class Notifications(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tasks = az_schedule.Schedules(self.root / "state")
        self.show = AsyncMock()
        self.api = NS(send_message=AsyncMock())
        self.admins = {42, 77, 99}
        self.env = self.root / "bot.env"
        self.env.write_text("AWG_BOT_ADMINS='42,77,99'\n")
        self.enterContext(patch.object(bot_updates, "UPDATE_ROOT", self.root))
        self.enterContext(patch.object(bot_schedule, "tasks", self.tasks))
        self.enterContext(patch.multiple(bot, ADMINS=self.admins, OWNER=42, show=self.show))
        for module in (notices, bot_schedule):
            self.enterContext(patch.object(module, "kb", lambda rows: rows))
        self.now = int(time.time())
        self.card = dict(id=KEY, name="demo", profiles=[], access=dict(until=self.now+3600))

    def event(self, uid, data, chat=None):
        return NS(from_user=NS(id=uid, username="user"+str(uid)), answer=AsyncMock(), data=data,
                  message=NS(message_id=123, chat=NS(id=chat or uid, type="private")))

    async def click(self, uid, data, chat=None):
        self.show.reset_mock()
        await bot.on_cb(self.event(uid, data, chat), AsyncMock())
        return str(self.show.await_args.args[1:]) if self.show.await_count else ""

    def rows(self, table):
        with self.tasks.connect() as db:
            return [tuple(r) for r in db.execute("SELECT * FROM "+table)]

    async def test_menu_routes_for_all_roles_and_installations(self):
        bot_updates.write_json(self.root/".bot-superadmins.json", dict(owner=42, ids=[77]))

        def targets(markup):
            values = [b.callback_data for row in markup.inline_keyboard for b in row]
            self.assertEqual(len(values), len(set(values)))
            self.assertTrue(all(0 < len(value.encode()) <= 64 for value in values))
            return set(values)

        for standalone in (False, True):
            inventory = bot.bot_components.Inventory(
                standalone=standalone, awg2=not standalone, third_version="" if standalone else "3.1",
                parallel31=False, vless=True, hub=True, page=True, page_configured=True,
                home=True, wireguard=not standalone, openvpn=not standalone)
            with (patch.object(bot, "standalone_vless", return_value=standalone),
                  patch.object(bot, "hub_script", return_value=Path(__file__)),
                  patch.object(bot, "component_bundle", return_value=Path(__file__)),
                  patch.object(bot, "component_inventory", return_value=inventory)):
                for uid in (42, 77, 99):
                    full = uid in (42, 77)
                    home = targets(bot.main_menu(uid))
                    self.assertTrue({"clients:menu", "menu:settings", "menu:service", "menu:reports"} <= home)
                    await self.click(uid, "menu:settings")
                    self.assertIn("notify:menu", targets(self.show.await_args.args[2]))
                    await self.click(uid, "menu:service")
                    service = targets(self.show.await_args.args[2])
                    self.assertIn("archive:save", service)
                    self.assertEqual("upd:menu" in service, full)
                    self.assertEqual("archive:restore" in service, full)
                    self.assertEqual("component:list" in home, full or not standalone)
                    if "component:list" not in home:
                        continue
                    await self.click(uid, "component:list")
                    actions = targets(self.show.await_args.args[2])
                    self.assertIn("menu:main", actions)
                    self.assertNotIn("vl:menu", actions)
                    if full:
                        self.assertIn("vl:settings", actions)
                    else:
                        self.assertEqual(actions, {"azcfg:menu", "menu:main"})
                        self.assertFalse(any(bot.requires_manager(a) for a in home | actions))

    async def test_doctor_toggle_and_navigation(self):
        bot_updates.write_json(self.root/".bot-superadmins.json", dict(owner=42, ids=[77]))
        for uid in (42,77):
            self.assertIn("notify:set:doctor:0", await self.click(uid, "notify:server"))
        self.assertIn("notify:set:load:0", await self.click(42, "notify:server"))
        self.assertNotIn("notify:set:load:0", await self.click(77, "notify:server"))
        self.assertFalse(await self.click(77, "notify:set:load:0"))
        self.assertIn("notify:set:load:1", await self.click(42, "notify:set:load:0"))
        self.assertIn("notify:set:doctor:1", await self.click(77, "notify:set:doctor:0"))
        self.assertIn("notify:set:doctor:0", await self.click(42, "notify:server"))
        self.assertFalse(await self.click(99, "notify:set:doctor:0"))
        await notices.send_notice(self.api, 42, 42, "doctor", "", "Ошибка")
        self.assertEqual(self.api.send_message.await_args.kwargs["reply_markup"][0][0][1], "doctor:run")

    async def test_doctor_background_no_fallback_or_deep_checks(self):
        import bot_admins
        import registry_reader
        with patch.object(registry_reader, "isolated", return_value=True), \
                patch.object(bot_admins, "exchange", return_value={"enabled":False}) as admin, \
                patch.object(registry_reader, "exchange") as run, \
                patch.object(notices.subprocess, "run") as local:
            notices.monitor_once(42, self.admins)
            run.assert_not_called()
            admin.return_value = {"enabled":True}
            notices.monitor_once(42, self.admins)
            run.assert_called_once_with("/run/az-hub-bot-ipc/doctor.sock",
                                        dict(actor=42, op="run", domain=""), 255)
            run.side_effect = OSError
            with self.assertRaises(OSError):
                notices.monitor_once(42, self.admins)
            local.assert_not_called()

    async def test_doctor_loop_skips_busy_cycle_then_resumes(self):
        import bot_jobs
        with patch.object(notices.asyncio, "sleep", side_effect=[None, None, asyncio.CancelledError]) as wait, \
                patch.object(bot_jobs.maintenance, "locked", side_effect=[True, False]), \
                patch.object(bot_jobs, "diagnose", new_callable=AsyncMock) as run:
            with self.assertRaises(asyncio.CancelledError):
                await notices.doctor_loop(42, self.admins)
            self.assertEqual([a.args[0] for a in wait.await_args_list], [60, 300, 300])
            run.assert_awaited_once_with(notices.monitor_once, 42, self.admins)

    async def test_roles_and_revocation(self):
        owner = await self.click(42, "notify:menu")
        self.assertNotIn("schedule:report", owner)
        with patch.object(bot, "stats", return_value="Топ-5"):
            for uid in (42, 77):
                await self.click(uid, "menu:reports")
                actions = [b.callback_data for row in self.show.await_args.args[2].inline_keyboard for b in row]
                self.assertEqual("schedule:report" in actions, uid == 42)
        self.assertIn("notify:set:ssh:0", owner)
        self.assertIn("notify:set:services:0", await self.click(42, "notify:server"))
        admin = await self.click(77, "notify:menu")
        self.assertNotIn("schedule:report", admin)
        self.assertNotIn("ssh", admin)
        self.assertIn("notify:set:quota:1", await self.click(77, "notify:set:quota:0"))
        self.assertIn("notify:set:quota:0", await self.click(99, "notify:menu"))
        for raw in ("notify:server", "notify:set:ssh:0", "notify:set:quota:0:42", "notify:release:0",
                    "schedule:report:both", "schedule:report:preview-weekly"):
            self.assertFalse(await self.click(77, raw))
        self.assertFalse(await self.click(42, "notify:set:ssh:0", 77))
        self.assertEqual(self.rows("notice_options"), [(77, "quota", 0)])
        bot_schedule.tasks = az_schedule.Schedules(self.root / "state")
        self.assertEqual(notices.options(77), {"quota":False})
        self.tasks.revoke(77)
        self.assertEqual(notices.options(77), {})
        bot_updates.write_json(self.root/".release-alerts.json", dict(owner=42, last="v1", enabled=True))
        await self.click(42, "notify:release:0")
        self.assertEqual(bot_updates.alerts(42), dict(owner=42, last="v1", enabled=False))

    async def test_superadmin_lifecycle(self):
        self.enterContext(patch.object(bot, "UPDATE_ROOT", self.root))
        self.enterContext(patch.object(bot.dp, "fsm", NS(get_context=lambda **kw: AsyncMock()), create=True))
        self.enterContext(patch.object(bot.bot, "get_chat", AsyncMock(return_value=NS(username="demo")), create=True))
        self.enterContext(patch.dict(bot.os.environ))
        state = AsyncMock()
        async def change(actor, target, verb):
            self.show.reset_mock()
            await bot.on_cb(self.event(actor, f"admins:{verb}:{target}"), state)
            change = state.update_data.await_args.kwargs["admin_change"]
            self.assertEqual(change[1:3], (target, verb))
            state.get_data.return_value = {"admin_change": change}
            await bot.on_cb(self.event(actor, "admins:apply:"+change[0]), state)
            self.assertIn("Список обновлён",self.show.await_args.args[1])
        async def service(uid):
            self.assertIn("menu:service", {k.callback_data for row in bot.main_menu(uid).inline_keyboard for k in row})
            await self.click(uid, "menu:service")
            return {k.callback_data for row in self.show.await_args.args[2].inline_keyboard for k in row}

        original = self.env.read_bytes()
        self.assertNotIn("upd:menu", await service(77))
        self.assertIn("archive:save", await service(77))
        await change(42,77,"promote")
        self.assertEqual(await service(77), await service(42))
        self.assertIn("archive:restore",await service(77))
        self.assertEqual((self.root/".bot-superadmins.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual(bot_updates.configured_managers(),{42,77})
        for actor, target, op in [(77,42,False),(77,42,"demote"),(77,77,"demote"),(99,77,"demote")]:
            with self.assertRaises(ValueError):
                await bot.save_admins(actor,target,op)
        await change(77,99,"promote")
        await self.click(77,"notify:release:0")
        self.assertTrue(bot_updates.alerts(42)["enabled"])
        self.assertFalse(bot_updates.alerts(77)["enabled"])
        await self.click(77,"notify:set:ssh:0")
        await self.click(77,"schedule:report:weekly")
        await self.click(42,"schedule:report:daily")
        await self.click(77,"schedule:personal:monthly")
        notices.personal_threshold(77,34)
        self.tasks.reconcile(self.admins,42,bot_updates.configured_managers())
        self.assertEqual({row[:3] for row in self.rows("jobs")}, {
            ("report",77,"weekly"),("report",42,"daily"),("personal",77,"monthly")})
        with (patch.object(sources,"health",return_value={}),
              patch.object(sources,"ssh_events",return_value=[("session","login")]) as journal):
            notices.server_events(42, self.now-60, {42,77,99})
            rows = notices.server_events(42, self.now, {42,77,99})
            self.assertEqual({row["uid"] for row in rows if row["kind"]=="ssh"},{42,99})
            journal.assert_called_once()
        await notices.audit(self.event(42,"test"),"created","demo",KEY,owner=42)
        self.assertEqual({row[0] for row in self.rows("notice_queue") if row[1]=="created"},{77,99})
        await change(99,77,"demote")
        self.assertEqual(self.env.read_bytes(),original)
        self.assertNotIn("archive:restore", await service(77))
        self.assertEqual(bot_updates.configured_managers(),{42,99})
        self.assertEqual(notices.personal_threshold(77)[0],34)
        self.assertEqual({row[:3] for row in self.rows("jobs")}, {
            ("report",42,"daily"),("personal",77,"monthly")})
        self.assertFalse(any(row[0]==77 for row in self.rows("notice_queue")))
        for raw in ("admins:promote:77","geo:off","vl:settings","component:install:2","style:menu",
                    "restore:ask","archive:apply:test","upd:check","schedule:report:both","notify:server"):
            self.assertFalse(await self.click(77,raw),raw)
        await bot.save_admins(42,99,False)
        await bot.save_admins(42,99,True)
        self.assertEqual(bot_updates.configured_managers(),{42})

    async def test_report_preview_and_migration(self):
        self.tasks.change("report", 42, "both", self.now-9*sources.DAY)
        jobs = self.rows("jobs")
        for period in ("daily", "weekly"):
            with patch.object(bot_schedule.az_reports, "report", return_value="demo <ok>") as render:
                result = await self.click(42, "schedule:report:preview-"+period)
                self.assertIn("&lt;ok&gt;", result)
                self.assertEqual(render.call_args.args[1], period)
        self.assertIn("menu:reports", await self.click(42, "schedule:report"))
        await self.click(42, "schedule:report:both")
        self.assertEqual(jobs, self.rows("jobs"))
        self.assertEqual(len(self.tasks.due(False)), 2)

    async def scan(self, fresh=None):
        async def call(op, key=None):
            if op == "list":
                return dict(clients=[self.card])
            self.assertEqual((op, key), ("show", KEY))
            return fresh() if fresh else self.card
        self.api.send_message.reset_mock()
        await notices.clients(self.api, self.admins, 42, call)
        return sorted(args.args[0] for args in self.api.send_message.await_args_list)

    async def test_renewal_pause_removal_and_no_duplicates(self):
        notices.options(77, "expiry", False)
        self.assertEqual(await self.scan(lambda:dict(self.card, access=dict(until=self.now+999999))), [])
        self.assertEqual(await self.scan(), [42,99])
        self.assertIn("notify:card:"+KEY, str(self.api.send_message.await_args.kwargs))
        bot_schedule.tasks = az_schedule.Schedules(self.root / "state")
        self.assertEqual(await self.scan(), [])
        self.card["access"] = dict(until=self.now+7200, paused=True)
        self.assertEqual(await self.scan(), [])
        self.card["access"] = dict(until=self.now-2*sources.DAY-1)
        self.card["delete_at"] = self.now+sources.DAY-1
        self.assertEqual(await self.scan(lambda:dict(self.card,delete_at=self.now+9*sources.DAY)), [])
        self.assertEqual(await self.scan(), [42,77,99])
        self.assertEqual(await self.scan(), [])
        self.card.pop("delete_at")
        self.card["access"] = dict(until=0)
        self.card["profiles"] = [dict(service="ovpn", expires=self.now+200)]
        self.assertEqual(await self.scan(), [])
        self.card["profiles"] += [dict(service="vless", expires=self.now+200)]*3
        self.assertEqual(await self.scan(), [42,99])

    async def test_quota_threshold_topup_and_new_period(self):
        self.card.pop("access")
        q = self.card["budget"] = dict(limit=100,used=89)
        notices.options(77, "quota", False)
        notices.options(99, "warning", False)
        self.assertEqual(await self.scan(), [])
        q["used"] = 90
        self.assertEqual(await self.scan(), [42,77])
        self.assertEqual(await self.scan(), [])
        q.update(used=108,slowed=True)
        self.assertEqual(await self.scan(), [42,99])
        self.assertIn("Скорость", self.api.send_message.await_args.args[1])
        self.assertEqual(await self.scan(), [])
        q.update(limit=200, used=201)
        self.assertEqual(await self.scan(), [42,99])
        q["next_reset"] = self.now+50000
        self.assertEqual(await self.scan(), [42,99])
        q["limit"] = 0
        self.assertEqual(await self.scan(), [])

    async def test_personal_remaining_and_custom_input(self):
        self.assertIn("Остаток · 10%", await self.click(42, "notify:menu"))
        self.assertIn("notify:threshold:90", await self.click(77, "notify:threshold"))
        self.assertIn("Ваш порог · 90%", await self.click(77, "notify:threshold:90"))
        self.assertIn("notify:threshold", await self.click(99, "notify:threshold:custom"))
        for bad in ("0", "100", "-1", "10:42", "1.5"):
            self.assertFalse(await self.click(99,"notify:threshold:"+bad))
        self.assertFalse(await self.click(99, "notify:threshold:20", 42))
        state = AsyncMock()
        msg = NS(from_user=NS(id=99), chat=NS(id=99,type="private"), answer=AsyncMock(),text="101")
        await bot.notice_percent(msg,state)
        state.clear.assert_not_awaited()
        msg.text = "17 %"
        await bot.notice_percent(msg,state)
        state.clear.assert_awaited_once()
        bot_schedule.tasks = az_schedule.Schedules(self.root / "state")
        self.assertEqual([notices.personal_threshold(u)[0] for u in (42,77,99)], [10,90,17])
        self.card.pop("access")
        q = self.card["budget"] = dict(limit=10000,used=999)
        self.assertEqual(await self.scan(), [])
        q["used"] = 1000
        self.assertEqual(await self.scan(), [77])
        self.assertIn("(90%)", self.api.send_message.await_args.args[1])
        q["used"] = 8299
        self.assertEqual(await self.scan(), [])
        q["used"] += 1
        self.assertEqual(await self.scan(), [99])
        q["used"] = 9000
        def lower():
            notices.personal_threshold(42, 5)
            return self.card
        self.assertEqual(await self.scan(lower), [])
        q["used"] = 9500
        self.assertEqual(await self.scan(), [42])
        q["used"] = 10000
        self.assertEqual(await self.scan(), [42,77,99])
        self.assertIn("Доступ приостановлен", self.api.send_message.await_args.args[1])
        self.assertEqual(await self.scan(), [])
        self.tasks.revoke(77)
        self.tasks.reconcile({42,77},42)
        self.assertEqual([notices.personal_threshold(u)[0] for u in (42,77,99)], [5,10,10])

    async def test_warning_and_speed_message(self):
        gb = 1024**3
        self.card.pop("access")
        q = self.card["budget"] = dict(limit=100*gb,used=90*gb,throttle=2,next_reset=self.now+3600)
        self.assertEqual(await self.scan(), [42,77,99])
        body = self.api.send_message.await_args.args[1]
        for part in ("Осталось 10 ГБ (10%)", "90 ГБ из 100 ГБ", "снизится до 2 Мбит/с", "Обновление квоты"):
            self.assertIn(part, body)
        q.update(used=100*gb,slowed=True)
        self.assertEqual(await self.scan(), [42,77,99])
        body = self.api.send_message.await_args.args[1]
        self.assertIn("квота исчерпана", body)
        self.assertIn("Скорость ограничена до 2 Мбит/с", body)
        self.assertNotIn("приостановлен", body)
        q["used"] = 0
        self.assertEqual(await self.scan(), [])
        q["used"] = q["limit"]-1
        self.assertEqual(await self.scan(), [42,77,99])
        self.assertIn("менее 0,1%", self.api.send_message.await_args.args[1])

    async def test_revoked_during_delivery_and_link(self):
        async def send(uid, *args, **kwargs):
            self.admins.difference_update(self.admins-{uid})
        self.api.send_message.side_effect = send
        self.assertEqual(len(await self.scan()), 1)
        self.admins.update((42,77,99))
        self.env.write_text("AWG_BOT_ADMINS=42\n")
        self.api.send_message.side_effect = None
        self.card["access"]["until"] += 200
        self.assertEqual(await self.scan(), [42])
        with patch.object(bot, "hub_call", AsyncMock(return_value=self.card)) as call, \
                patch.object(bot, "hub_card", AsyncMock(return_value=("demo", []))):
            self.assertIn("demo", await self.click(42, "notify:card:"+KEY))
            self.admins.discard(99)
            self.assertFalse(await self.click(99, "notify:card:"+KEY))
            call.assert_awaited_once_with("show", KEY)
            call.side_effect = ValueError()
            self.assertIn("недоступна", await self.click(42, "notify:card:"+KEY))

    async def test_actor_and_dedup(self):
        for uid in (42,77,77):
            await bot.client_notice(self.event(uid,""), "created", "demo", KEY)
        await bot.client_notice(self.event(77,""), "deleted", "demo", KEY, "VLESS")
        self.assertEqual(len(self.rows("notice_queue")), 2)
        notices.options(42, "deleted", False)
        with patch.object(sources, "health", return_value={}):
            rows = notices.server_events(42, self.now)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertIn("@user77", row["body"])
        for _ in range(2):
            await notices.deliver(self.api,self.admins,42,42,row["kind"],row["card"],
                                  row["stamp"],row["body"],queued=True)
        self.api.send_message.assert_awaited_once()
        self.assertFalse(self.rows("notice_queue"))

    async def test_real_creation_and_delete_callbacks(self):
        profile = dict(service="vless", name="demo")
        self.card.update(missing=0, profiles=[profile])
        self.card.pop("access")
        draft = dict(name="demo", temporary=False, service="vless", confirmed=True)
        for failed in (True, False):
            with (patch.object(bot, "hub_call", AsyncMock(side_effect=[dict(clients=[]), dict(clients=[self.card])])),
                  patch.object(bot, "installed_profiles", return_value={"vless":"VLESS"}),
                  patch.object(bot, "attach_create", AsyncMock(side_effect=RuntimeError() if failed else None)),
                  patch.object(bot, "send_created", AsyncMock())):
                await bot.creation_flow().new_client(self.event(77, ""), AsyncMock(), draft)
            self.assertEqual(len(self.rows("notice_queue")), int(not failed))
        for failed in (True, False):
            event = self.event(77, "")
            event.message.reply_markup = bot.kb([bot.back("vl:user:demo")])
            with (patch.object(bot, "hub_script", return_value=Path(__file__)),
                  patch.object(bot, "browse_list", AsyncMock(return_value=dict(clients=[self.card]))),
                  patch.object(bot, "vl_call", AsyncMock(side_effect=RuntimeError() if failed else [None,{}])) as call):
                await bot.vl_menu(event, AsyncMock(), "confirm:delete-"+"b"*32)
                call.assert_any_await("confirm", "b"*32, "77")
            self.assertEqual(len(self.rows("notice_queue")), 1+int(not failed))
        self.assertEqual({row[4] for row in self.rows("notice_queue")}, {KEY})

    async def test_receipt_without_personal_data(self):
        target = "notify:card:"+KEY
        self.api.send_message.return_value = NS(chat=NS(id=77),reply_markup=NS(
            inline_keyboard=[[NS(callback_data=target)]]))
        with patch("builtins.print") as log:
            await notices.deliver(self.api, self.admins, 42, 77, "expiry", KEY, "stamp", "private")
            log.assert_called_once_with("AZ Hub notice accepted", "expiry", "admin", "card", flush=True)

    async def test_dco_change_after_boot_owner_only_once_when_confirmed(self):
        def poll(status, stamp):
            with (patch.object(sources, "health", return_value={}),
                  patch.object(sources, "ssh_events", return_value=[]),
                  patch.object(sources, "calls_driver", return_value=status)):
                return notices.server_events(42, self.now + stamp, {42, 77})
        def reboot():
            with self.tasks.connect() as db:
                db.execute("DELETE FROM notice_queue")
                db.execute("UPDATE notice_state SET value='previous' WHERE name IN ('boot', 'calls-boot')")
        self.assertFalse(poll("calls", 0))
        reboot()
        self.assertEqual(len(poll(None, 1)), 2)
        result = poll("stock", 2)
        self.assertEqual([r["uid"] for r in result if "штатным DCO" in r["body"]], [42])
        self.assertIn("Диагностика → Звонки WhatsApp", next(r["body"] for r in result if "штатным DCO" in r["body"]))
        self.assertEqual(len(poll("stock", 3)), 3)
        reboot()
        result = poll("calls", 4)
        self.assertEqual(len(result), 2)
        self.assertEqual([r["uid"] for r in result if "снова" in r["body"]], [42])
        reboot()
        self.assertFalse(any("DCO" in r["body"] for r in poll("calls", 5)))
        notices.options(42, "boot", False)
        reboot()
        self.assertEqual([r["uid"] for r in poll("stock", 6)], [77])

    async def test_server_sources_and_reboot(self):
        unit = "Id=az-vless.service\nLoadState=loaded\nUnitFileState=enabled\nActiveState=failed"
        timer = "Id=az-hub-access.timer\nLoadState=loaded\nActiveState=active"
        failure = "Id=az-hub-access.service\nLoadState=loaded\nResult=exit-code"
        unrelated = unit.replace("az-vless", "wg-quick@unrelated")
        with patch.object(sources, "run", return_value="\n\n".join([unit, timer, failure, unrelated])):
            statuses = sources.units(self.now)
            self.assertTrue(statuses["services", "az-vless.service"][0])
            self.assertNotIn(("services", "wg-quick@unrelated.service"), statuses)
            self.assertTrue(statuses["sync", "access"][0])
        with self.tasks.connect() as db:
            db.execute("INSERT INTO notice_state VALUES ('boot','previous')")
        with patch.object(sources,"health",return_value={}), patch.object(sources,"ssh_events",return_value=[]):
            for i in range(2):
                result = notices.server_events(42, self.now+i)
                self.assertEqual([r["kind"] for r in result], ["boot"])

    async def test_restart_during_incident_and_recovery_after_reboot(self):
        bot_updates.write_json(self.root/".bot-superadmins.json", dict(owner=42, ids=[77]))
        notices.options(77, "boot", False)
        notices.personal_threshold(77, 23)
        self.tasks.change("report", 42, "both")
        self.tasks.change("personal", 99, "weekly")
        jobs = sorted(self.rows("jobs"))
        unit = "awg3@vpn-awg3.service"

        def poll(seconds, failed):
            # A new worker opens the same on-disk database after restart.
            bot_schedule.tasks = az_schedule.Schedules(self.root/"state")
            health = {("services", unit): (failed, "Служба " + unit)}
            with patch.object(sources, "health", return_value=health), \
                    patch.object(sources, "ssh_events", return_value=[]):
                return notices.server_events(42, self.now + seconds, bot_updates.configured_managers())

        async def send(rows):
            for row in rows:
                await notices.deliver(self.api, self.admins, 42, row["uid"], row["kind"],
                                      row["card"], row["stamp"], row["body"], queued=True)

        self.assertEqual(poll(0, False), [])
        failed = poll(60, True)
        self.assertCountEqual([row["uid"] for row in failed], [42, 77])
        await send(failed[:1])
        await send(poll(120, True))
        await send(failed)  # A stale batch must not claim either message twice.
        self.assertEqual(self.api.send_message.await_count, 2)
        self.assertEqual(poll(180, True), [])
        recovered = poll(240, False)
        self.assertCountEqual([row["uid"] for row in recovered], [42, 77])
        self.assertTrue(all("Снова в норме" in row["body"] for row in recovered))
        await send(recovered)
        self.assertEqual(poll(300, False), [])

        notices.options(77, "services", False)
        await send(poll(360, True))
        with self.tasks.connect() as db:
            db.execute("UPDATE notice_state SET value='previous' WHERE name='boot'")
        after_boot = poll(420, False)
        self.assertCountEqual([(r["uid"],r["kind"]) for r in after_boot],
                              [(42,"boot"),(42,"services")])
        await send(after_boot)
        self.assertEqual(poll(480, False), [])
        self.assertCountEqual([call.args[0] for call in self.api.send_message.await_args_list],
                              [42]*5 + [77]*2)
        self.assertEqual(sorted(self.rows("jobs")), jobs)
        self.assertEqual(notices.personal_threshold(77)[0], 23)
        self.assertFalse(notices.options(77)["services"])

    async def test_journal_and_service_transitions(self):
        row = dict(_COMM="sshd-session", _UID="0", __REALTIME_TIMESTAMP=self.now*1000000,
                   __CURSOR="cursor", MESSAGE="Accepted publickey for alice from 2001:db8::1 port 125 ssh2: private")
        raw = "\n".join(map(json.dumps, (row, dict(row,_UID="99"),dict(row,MESSAGE="Failed password"))))
        with patch.object(sources,"run",return_value=raw):
            ssh = sources.ssh_events(self.now-60,self.now)
            self.assertEqual(len(ssh),1)
            self.assertNotIn("private", str(ssh))
            self.assertIn("2001:db8::1", str(ssh))
        with patch.object(sources,"ssh_events",return_value=ssh) as journal, \
                patch.object(sources,"health") as health:
            health.return_value = {("services","demo"):(True,"demo")}
            notices.server_events(42,self.now)
            journal.assert_not_called()
            notices.server_events(42,self.now+60)
            health.return_value = {("services","demo"):(False,"demo")}
            all_rows = notices.server_events(42,self.now+120)
            self.assertEqual(sorted(r["kind"] for r in all_rows),["services","services","ssh"])
            self.assertIn("Снова в норме", all_rows[-1]["body"])
            notices.options(42,"ssh",False)
            self.assertEqual(len(notices.server_events(42,self.now+180)),2)


if __name__ == "__main__":
    unittest.main()
