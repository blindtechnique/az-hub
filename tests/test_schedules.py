"""Disposable UTC clock, Telegram transport and VPS. Never access a real bot."""
import asyncio
import contextlib
from datetime import datetime, timezone
import hashlib
import io
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from test_vless import bot
import az_reports
import az_schedule as schedule
import awg_stats
import backup_restore
import bot_schedule


def at(day, hour=0):
    return int(datetime.fromisoformat(day).replace(hour=hour, tzinfo=timezone.utc).timestamp())


class Cases(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tasks = schedule.Schedules(self.root / schedule.STATE.relative_to("/"))
        self.base = self.root / schedule.BASE.relative_to("/")
        self.base.mkdir(mode=0o700, parents=True)
        for name in ("az_schedule.py", "az_reports.py", "components.pyz"):
            (self.base / name).touch()
        (self.base / "bot.env").write_text("AWG_BOT_ADMINS='42,99'\n")
        self.start = at("2026-02-28", 15)
        self.monday = at("2026-03-02", 6)
        self.enterContext(patch.object(bot_schedule, "tasks", self.tasks))

    def test_calendar_catch_up_and_restart(self):
        self.assertFalse(self.tasks.due(True))
        self.assertFalse(self.tasks.path.exists())
        self.tasks.change("vps", 0, "monthly", self.start)
        self.tasks.change("personal", 42, "daily", self.start)
        self.tasks.change("personal", 99, "weekly", self.start)
        self.tasks.change("report", 42, "both", self.start)
        self.assertFalse(self.tasks.due(True, at("2026-03-01", 2)))
        self.assertFalse(self.tasks.due(False, at("2026-03-01", 3)))
        self.assertEqual(len(self.tasks.due(True, at("2026-03-01", 3))), 1)
        self.assertEqual(len(self.tasks.due(False, at("2026-03-01", 4))), 1)
        jobs = self.tasks.due(False, self.monday)
        self.assertEqual(len(jobs), 4)
        other = schedule.Schedules(self.tasks.directory)
        for job in jobs:
            self.assertTrue(self.tasks.claim(job))
            self.assertFalse(other.claim(job))
        self.assertFalse(other.due(False, self.monday))
        self.tasks.change("personal", 42, "off", self.monday)
        self.assertEqual([j["uid"] for j in other.due(False, at("2026-03-03", 6))], [42])
        self.assertEqual(len(other.due(False, at("2027-01-04", 6))), 3)
        self.assertEqual(other.directory.stat().st_mode & 0o077, 0)
        self.assertEqual(schedule.slot("vps", "monthly", at("2027-01-01", 2)), at("2026-12-01", 3))

    def test_private_permissions_and_old_buttons(self):
        show = AsyncMock()
        self.enterContext(patch.multiple(bot, ADMINS={42, 99}, OWNER=42, show=show))
        self.enterContext(patch.object(bot_schedule, "kb", lambda rows: rows))
        self.enterContext(patch.object(backup_restore, "kb", lambda rows: rows))
        self.enterContext(patch.multiple(bot.archives, show=show, component_bundle=lambda: Path(__file__),
                                         standalone_vless=lambda: False))

        def click(uid, data, chat=None):
            event = SimpleNamespace(from_user=SimpleNamespace(id=uid), answer=AsyncMock(), data=data,
                                    message=SimpleNamespace(chat=SimpleNamespace(id=chat or uid, type="private")))
            asyncio.run(bot.on_cb(event, AsyncMock()))

        click(99, "backup:run")
        self.assertNotIn("backup:run", str(show.await_args.args[2]))
        self.assertIn("schedule:menu", str(show.await_args))
        show.reset_mock()
        click(99, "archive:restore")
        click(99, "restore:ask")
        show.assert_not_awaited()
        click(42, "archive:restore")
        self.assertIn("archive:load:awg", str(show.await_args))
        click(99, "schedule:menu")
        self.assertNotIn("schedule:vps", str(show.await_args))
        click(99, "schedule:report:both")
        click(99, "schedule:vps:daily")
        click(42, "schedule:vps:daily", 99)
        click(99, "schedule:personal:weekly:42")
        self.assertFalse(self.tasks.path.exists())
        click(99, "schedule:personal:weekly")
        self.assertIn("понедельникам", self.tasks.describe("personal", 99))
        self.assertEqual(self.tasks.describe("personal", 42), "Выключено")
        click(42, "schedule:report:both")
        click(42, "schedule:vps:monthly")
        self.assertIn("Ежедневно", self.tasks.describe("report", 42))
        self.assertIn("числа", self.tasks.describe("vps", 0))

    def test_delivery_guide_and_revocation_between_parts(self):
        sent = []
        admins = {42, 99}

        async def make(kind):
            path = self.root / (("backup" if kind == "stock" else kind) + "-demo.tar.gz.enc")
            path.write_bytes(backup_restore.core.MAGIC + kind.encode())
            return path, hashlib.sha256(path.read_bytes()).hexdigest()

        async def send(uid, file, **kwargs):
            self.assertEqual(uid, 99)
            sent.append((file.name, file.read_bytes()))
            if ".part" in file.name:
                admins.remove(uid)

        self.enterContext(patch.multiple(bot.archives, make_archive=make, versions=lambda: "local"))
        self.enterContext(patch.object(backup_restore, "FSInputFile", lambda p, **kw: p))
        self.enterContext(patch.object(bot.bot, "send_document", side_effect=send))
        self.enterContext(patch.object(bot.bot, "send_message", AsyncMock()))
        self.tasks.change("personal", 99, "daily", self.start)
        job, = self.tasks.due(False, self.monday)
        for _ in range(2):
            asyncio.run(bot_schedule.dispatch(job, bot.archives, admins, 42))
        self.assertEqual([name for name, _ in sent], ["backup-demo.tar.gz.enc", "hub-demo.tar.gz.enc", "restore.txt"])
        for _, body in sent[:2]:
            self.assertIn(hashlib.sha256(body).hexdigest(), sent[-1][1].decode())
        self.assertFalse(list(self.root.glob("*.tar.gz*")))
        self.assertIn("готово", self.tasks.describe("personal", 99))
        second, = self.tasks.due(False, self.monday + 86400)
        with patch.object(backup_restore, "ARCHIVE_PART", 2), patch.object(asyncio, "sleep", AsyncMock()):
            asyncio.run(bot_schedule.dispatch(second, bot.archives, admins, 42))
        self.assertEqual(len(sent), 4)
        self.assertTrue(sent[-1][0].endswith(".part001"))
        self.assertFalse(list(self.root.glob("*.tar.gz*")))
        bot.bot.send_message.assert_not_awaited()
        self.tasks.revoke(99)
        self.assertFalse(self.tasks.current(second))

    def test_owner_only_and_switch(self):
        self.tasks.change("report", 42, "both", self.start)
        jobs = self.tasks.due(False, self.monday)
        with patch.object(az_reports, "report", return_value="👤 A&B\n<private>") as render, \
             patch.object(bot.bot, "send_message", AsyncMock()) as send:
            for job in jobs:
                asyncio.run(bot_schedule.dispatch(job, bot.archives, {42,99}, 42))
            self.assertEqual(send.await_count, 2)
            for call in send.await_args_list:
                self.assertEqual(call.args, (42, "👤 <b>A&amp;B</b>\n&lt;private&gt;"))
                self.assertEqual(call.kwargs["parse_mode"], "HTML")
            self.assertEqual({call.args[1] for call in render.call_args_list}, {"daily", "weekly"})
            for job in self.tasks.due(False, self.monday + 86400):
                asyncio.run(bot_schedule.dispatch(job, bot.archives, {42,99}, 99))
            self.assertEqual(send.await_count, 2)

    def test_local_history_without_bot_or_report_jobs(self):
        (self.base / "bot.env").unlink()
        self.assertFalse(self.tasks.path.exists())
        with patch.object(schedule, "Schedules", return_value=self.tasks), \
                patch.object(schedule.time, "time", return_value=self.start) as clock, \
                patch.object(schedule.subprocess, "run") as run, \
                patch.object(az_reports, "counters", side_effect=[("eth0", 100, 200), ("eth0", 150, 300)]):
            schedule.tick({"wg": 2})
            clock.return_value += 60
            schedule.tick({"wg": 4})
            run.assert_not_called()
        with self.tasks.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)
            self.assertEqual(tuple(db.execute("SELECT samples,total,peak FROM metrics WHERE name='wg'").fetchone()),
                             (2, 6, 4))
            self.assertEqual(tuple(db.execute("SELECT rx,tx,seconds FROM network").fetchone()), (50, 100, 60))

    def test_change_via_cli_and_timer(self):
        for kind, uid in (("personal", 99), ("report", 42), ("vps", 0)):
            self.tasks.change(kind, uid, "daily", self.start)
        (self.base / "bot.env").write_text("AWG_BOT_ADMINS=77,42\n")
        self.tasks.reconcile({77, 42}, schedule.owner_id(self.base))
        self.assertFalse(self.tasks.due(False, self.monday))
        self.tasks.change("report", 77, "daily", self.start)
        with patch.object(schedule, "Schedules", return_value=self.tasks), \
                patch.object(schedule.time, "time", return_value=self.monday), \
                patch.object(schedule.subprocess, "run") as run, patch.object(az_reports, "sample") as sample:
            schedule.tick()
            sample.assert_called_once()
            self.assertEqual(run.call_args.args[0][-1], "run-vps")
            self.assertIn("--no-block", run.call_args.args[0])
            cmd = run.call_args.args[0]
            self.assertEqual([x for x in cmd if "CapabilityBoundingSet=" in str(x)],
                             ["--property=CapabilityBoundingSet=CAP_SYS_ADMIN"])
            for p in ("RestrictNamespaces=mnt", "ProtectSystem=strict", "NoNewPrivileges=yes",
                      "ProtectHome=tmpfs", "BindReadOnlyPaths=/root/antizapret", "IPAddressDeny=any"):
                self.assertIn("--property=" + p, cmd)
            self.assertNotIn("bot.env", str(run.call_args))
            self.assertIn("--property=ReadOnlyPaths=/opt/antizapret-awg", cmd)
            writable = [str(x) for x in cmd if str(x).startswith("--property=ReadWritePaths=")]
            self.assertNotIn("/opt/antizapret-awg", " ".join(writable))
            self.assertIn("/var/lib/az-hub/state", " ".join(writable))

    def test_report_owner_in_state_programs_remain_in_opt(self):
        import az_paths
        unit = self.root / "etc/systemd/system/awg-bot.service"
        unit.parent.mkdir(parents=True)
        unit.touch()
        (self.base / "bot").mkdir()
        (self.base / "bot/awg_bot.py").touch()
        env = self.base / "bot.env"
        env.write_text("AWG_BOT_ADMINS=42,99\nAWG_BOT_TOKEN=42:offline\n")
        env.chmod(0o600)
        with contextlib.redirect_stdout(io.StringIO()):
            schedule.main(["--schedule", "report", "weekly"], self.root)
        az_paths.activate(self.base)
        self.assertTrue(schedule.bot_installed(self.root))
        self.assertEqual(schedule.owner_id(self.base), 42)
        self.assertIn("понедельникам", schedule.status(self.tasks, self.base))
        with contextlib.redirect_stdout(io.StringIO()):
            schedule.main(["--schedule", "report", "daily"], self.root)
        self.assertIn("Ежедневно", self.tasks.describe("report", 42))
        self.assertFalse(env.exists())
        az_paths.revert(self.base)
        self.assertTrue(env.is_file())
        self.assertTrue(schedule.bot_installed(self.root))
        self.assertIn("Ежедневно", schedule.status(self.tasks, self.base))
        (self.base / "bot/awg_bot.py").unlink()
        self.assertFalse(schedule.bot_installed(self.root))

    def test_failed_job_does_not_repeat_or_advance_another_admin(self):
        self.tasks.change("personal", 42, "daily", self.start)
        self.tasks.change("personal", 99, "daily", self.start)
        job, other = self.tasks.due(False, self.monday)
        archives = SimpleNamespace(scheduled=AsyncMock(side_effect=OSError("sensitive")),
                                   bot=SimpleNamespace(send_message=AsyncMock()))
        asyncio.run(bot_schedule.dispatch(job, archives, {42, 99}, 42))
        self.assertEqual(archives.bot.send_message.await_args.args[0], 42)
        self.assertNotIn("sensitive", str(archives.bot.send_message.await_args))
        self.assertIn("ошибка", self.tasks.describe("personal", 42))
        self.assertEqual(self.tasks.due(False, self.monday), [other])

    def test_server_and_combined_card(self):
        start = at("2026-03-01")
        with self.tasks.connect() as db, patch.object(az_reports, "counters", side_effect=[
                ("boot", 0, 0), ("boot", 120, 140), ("new", 800, 900), ("new", 832, 932)]):
            for t in (-30, 30, 60, 120):
                az_reports.sample(db, start + t)
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db, db:
            db.executescript(awg_stats.SCHEMA)
            db.executescript("""
                INSERT INTO peers(pubkey,origin) VALUES ('key','awg31'), ('ov','openvpn');
                INSERT INTO daily VALUES ('key','2026-03-01',100,10),('ov','2026-03-01',20,30),
                                         ('key','2026-03-02',99999,0),('key','2026-02-24',1,0);
                INSERT INTO ovpn_owner VALUES ('ov','ref2');
                INSERT INTO vless_daily VALUES ('id','az','2026-03-01',1,2,1),('id','vpn','2026-03-01',3,4,1);
            """)
        card = dict(name="user", missing=0, profiles=[
            dict(source="awg31/vpn", ref="ref"), dict(source="openvpn", ref="ref2"),
            dict(source="vless", ref="ref3", traffic_id="id")])
        with patch.object(az_reports, "inventory", return_value=(
                dict(peer_keys={"ref": "key"}, issues=[]), {"person": card})):
            report = az_reports.report(self.tasks, "daily", self.monday, self.root)
            weekly = az_reports.report(self.tasks, "weekly", self.monday, self.root)
        for fragment in ("Входящий 92 Б", "исходящий 102 Б", "неполные данные", "С трафиком 1 из 1",
                         "user · 170 Б", "↓ 46 Б · ↑ 124 Б", "OpenVPN · 50 Б", "VLESS · 10 Б", "AWG 3.1 · 110 Б"):
            self.assertIn(fragment, report)
        self.assertIn("user · 171 Б", weekly)
        self.assertNotIn("99999", report)

    def test_vps_independent_and_cli(self):
        with patch.object(schedule.time, "time", return_value=self.start), contextlib.redirect_stdout(io.StringIO()):
            schedule.main(["--schedule", "vps", "daily"], self.root)
            with self.assertRaisesRegex(ValueError, "Telegram"):
                schedule.main(["--schedule", "report", "both"], self.root)
            unit = self.root / "etc/systemd/system/awg-bot.service"
            unit.parent.mkdir(parents=True, exist_ok=True)
            unit.touch()
            (self.base / "bot").mkdir(exist_ok=True)
            (self.base / "bot/awg_bot.py").touch()
            (self.base / "bot.env").write_text("AWG_BOT_ADMINS=42,99\nAWG_BOT_TOKEN=42:offline\n")
            schedule.main(["--schedule", "report", "both"], self.root)
            with self.assertRaises(ValueError):
                schedule.main(["--schedule", "report", "monthly"], self.root)
            # Maintenance → VPS backups → weekly, Reports → owner → off.
            answers = ["x", "7", "4", "2", "0", "4", "3", "4", "0", "0"]
            with patch("builtins.input", side_effect=answers) as prompts:
                schedule.main(["--menu"], self.root)
            self.assertEqual(prompts.call_count, len(answers))
        self.assertIn("понедельникам", self.tasks.describe("vps", 0))
        self.assertEqual(self.tasks.describe("report", 42), "Выключено")
        with patch.object(schedule.time, "time", return_value=self.monday), \
             patch.object(schedule.subprocess, "run", return_value=SimpleNamespace(returncode=0, check_returncode=lambda: None)) as run:
            schedule.run_vps(self.tasks, self.base)
            schedule.run_vps(self.tasks, self.base)
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][-3:], ["hub-backup", "bundle", "--scheduled"])


if __name__ == "__main__":
    unittest.main()
