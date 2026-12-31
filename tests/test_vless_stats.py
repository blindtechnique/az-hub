"""Offline tests. No root, installed services or network required."""
import asyncio
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("overlay/bin", "vless", "bot")]
import aiogram_stub
aiogram_stub.install()
os.environ.update(AWG_BOT_TOKEN="123456:AAstub", AWG_BOT_ADMINS="42", AWG_SERVICES_ENV="/nonexistent")
import awg_bot as bot
import bot_doctor as doctor
import awg_stats as stats
import manage
import profiles


class DoctorPages(unittest.TestCase):
    def test_turn_without_rerunning_probe_and_expiry(self):
        checks = [dict(status="SECTION", text="DNS & сеть")]
        checks += [dict(status="OK", text=f"result-{n:03}") for n in range(45)]
        body = doctor.render_doctor(json.dumps(dict(checks=checks)))
        pages = doctor.doctor_pages(body)
        self.assertGreater(len(pages), 2)
        self.assertTrue(all("DNS &amp; сеть" in page and "пройдено проверок 45" in page for page in pages))
        self.assertEqual(sum(page.count("result-") for page in pages), 45)
        c = SimpleNamespace(message=SimpleNamespace(chat=SimpleNamespace(id=42)), answer=AsyncMock())
        with patch.object(doctor, "_doctor_reports", {}), patch.object(doctor, "kb", side_effect=lambda r:r), \
                patch.object(bot, "is_admin", return_value=True), patch.object(bot,"show",AsyncMock()) as show, \
                patch.object(bot,"run") as run:
            text, rows = doctor.doctor_report(42, body, [bot.back()])
            self.assertIn("Страница 1", text)
            c.data = rows[0][0][1]
            asyncio.run(bot.on_cb(c, AsyncMock()))
            self.assertIn("Страница 2", show.await_args.args[1])
            self.assertIn("Предыдущая", str(show.await_args.args[2]))
            c.message.chat.id = 43
            asyncio.run(bot.on_cb(c, AsyncMock()))
            self.assertIn("недоступен", show.await_args.args[1])
            c.message.chat.id = 42
            with patch.object(bot.time, "monotonic", return_value=10**14):
                asyncio.run(bot.on_cb(c, AsyncMock()))
            self.assertIn("недоступен", show.await_args.args[1])
            run.assert_not_called()

    def test_back_from_report_and_vless_probe(self):
        chat = SimpleNamespace(id=42, type="private")
        msg = SimpleNamespace(chat=chat, from_user=chat, answer=AsyncMock(), text="example.org")
        callback = SimpleNamespace(message=msg, from_user=chat, answer=AsyncMock())
        state = AsyncMock()
        result = json.dumps({"checks": [{"status": "OK", "text": str(n)} for n in range(32)]})

        async def click(action):
            callback.data = action
            await bot.on_cb(callback, state)

        def button(markup, label):
            return next(btn.callback_data for row in markup.inline_keyboard for btn in row if btn.text == label)

        async def scenario():
            await click("doctor:run")
            await click(button(show.await_args.args[2], "Следующая ▶"))
            await click(button(show.await_args.args[2], "◀ Предыдущая"))
            self.assertIn("Страница 1", show.await_args.args[1])
            run.assert_called_once()
            await click(button(show.await_args.args[2], "⬅️ Назад"))
            main_menu.assert_called_once()
            await click("vl:doctor")
            self.assertEqual(button(show.await_args.args[2], "⬅️ Назад"), "vl:menu")
            await click(button(show.await_args.args[2], "Проверить Fake IP"))
            state.set_state.assert_awaited_once_with(bot.Flow.vless_probe)
            self.assertEqual(button(show.await_args.args[2], "⬅️ Назад"), "vl:doctor")
            await bot.vl_probe_input(msg, state)
            self.assertEqual(run.call_args.args[0][-2:], ["--vless-domain", "example.org"])
            markup = msg.answer.await_args.kwargs["reply_markup"]
            await click(button(markup, "Следующая ▶"))
            self.assertIn("example.org", show.await_args.args[1])
            self.assertEqual(run.call_count, 3)
            await click(button(show.await_args.args[2], "⬅️ Назад"))
            self.assertNotIn("example.org", show.await_args.args[1])
            self.assertEqual(button(show.await_args.args[2], "⬅️ Назад"), "vl:menu")

        with patch.object(bot, "run", return_value=(0, result, "")) as run, \
                patch.object(bot, "standalone_vless", return_value=False), \
                patch.object(bot, "menu_header", return_value="Главное меню"), \
                patch.object(bot, "main_menu") as main_menu, patch.object(bot, "show", AsyncMock()) as show:
            asyncio.run(scenario())

    def test_fake_ip_returns_to_exact_general_report_page(self):
        chat = SimpleNamespace(id=42, type="private")
        msg = SimpleNamespace(chat=chat, from_user=chat, answer=AsyncMock(), text="example.org")
        cb = SimpleNamespace(message=msg, from_user=chat, answer=AsyncMock())
        data, state = {}, AsyncMock()
        state.get_data.side_effect = data.copy
        state.clear.side_effect = data.clear
        state.update_data.side_effect = lambda **kwargs: data.update(kwargs)
        result = json.dumps({"checks": [{"status": "OK", "text": str(n)} for n in range(32)]})

        async def click(action):
            cb.data = action
            await bot.on_cb(cb, state)
            return {b.text:b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row}

        async def scenario():
            buttons = await click("doctor:deep")
            page = buttons["Следующая ▶"]
            buttons = await click(page)
            original = show.await_args.args[1]
            for submit in (False, True):
                prompt = await click(buttons["Проверить Fake IP VLESS"])
                self.assertEqual(prompt["⬅️ Назад"], page)
                if submit:
                    await doctor.probe_input(msg, state, run=bot.run)
                    reply = msg.answer.await_args.kwargs["reply_markup"]
                    self.assertEqual(reply.inline_keyboard[-1][0].callback_data, page)
                buttons = await click(page)
                self.assertNotIn("probe_back", data)
                self.assertEqual(show.await_args.args[1], original)
            self.assertEqual(run.call_count, 2)
            for manager, target in ((True, "vl:settings"), (False, "clients:menu")):
                with patch.object(bot, "manager", return_value=manager):
                    self.assertEqual((await click("vl:doctor"))["⬅️ Назад"], target)

        with (patch.object(bot, "run", return_value=(0, result, "")) as run,
              patch.object(bot, "standalone_vless", return_value=False),
              patch.object(bot, "hub_script", return_value=Path(__file__)),
              patch.object(bot, "VLESS", sys.executable),
              patch.object(bot, "show", AsyncMock()) as show):
            asyncio.run(scenario())

    def test_long_selftest_keeps_html_and_last_result(self):
        import xml.etree.ElementTree as ET
        pages = doctor.doctor_pages(doctor.render_selftest("a<&" * 1700 + "\n✓ last"))
        for page in pages:
            self.assertLess(len(page), 3900)
            ET.fromstring("<root>" + page + "</root>")
        self.assertIn("last", pages[-1])


class History(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = str(self.root / "stats.db")
        paths = patch.multiple(stats, DB_PATH=self.db, AWG_DIR=tmp.name, WG_DIR=tmp.name, IFACES=[])
        paths.start()
        self.addCleanup(paths.stop)
        self.c = {"users": {"same": profiles.new_user()}}
        # Start with an older, populated AWG database, including a namesake.
        with sqlite3.connect(self.db) as c:
            c.executescript("""
                CREATE TABLE peers(pubkey TEXT PRIMARY KEY,name TEXT,iface TEXT,first_seen INTEGER,last_seen INTEGER);
                INSERT INTO peers VALUES('pk','same','vpn',1,2);
            """)
        stats.init_db()
        with stats.db() as c:
            c.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('pk',1024,1024)")

    def snapshot(self, up, down, vpn=0, run="a"):
        raw = {"user>>>same@az>>>traffic>>>uplink": up, "user>>>same@az>>>traffic>>>downlink": down,
               "user>>>same@vpn>>>traffic>>>downlink": vpn, "inbound>>>clients>>>traffic>>>uplink": 999}
        return manage.traffic_snapshot(self.c, run*32, raw)

    def test_history(self):
        first = self.snapshot(100, 200, 724)
        self.assertNotIn(self.c["users"]["same"]["az"], json.dumps(first))
        for _ in range(2):
            stats.ingest_vless(first)
        with stats.db() as c:
            self.assertEqual(c.execute("SELECT sum(up+down) FROM vless_daily").fetchone(), (1024,))
            before = c.execute("SELECT max(activity) FROM vless_daily").fetchone()
        with patch.object(stats.time, "time", return_value=2000000000):
            stats.ingest_vless(first)
        with stats.db() as c:
            self.assertEqual(c.execute("SELECT max(activity) FROM vless_daily").fetchone(), before)
        self.assertIn("Σ 1.0KB", stats.client("same","vless"))
        self.assertIn("Σ 2.0KB", stats.client("same","awg2"))
        self.assertEqual(stats.overview().count("same [VLESS]"), 1)
        with patch.object(stats, "_cpu_pct", return_value=0):
            view = stats.server_info()
        self.assertIn("Клиентов: 2", view)
        self.assertIn("всего 3.0KB", view)
        self.assertIn("same · VLESS — 1.0KB", view)
        stats.ingest_vless(self.snapshot(150, 10, 724))  # one decreasing counter
        stats.ingest_vless(self.snapshot(200, 20, 800, "b"))  # larger after restart
        with stats.db() as c:
            self.assertEqual(c.execute("SELECT sum(up+down) FROM vless_daily").fetchone(), (2104,))
            self.assertEqual(c.execute("SELECT rx_life,tx_life FROM totals").fetchall(), [(1024,1024)])
            self.assertEqual(c.execute("SELECT name,origin FROM peers").fetchall(), [("same","awg2")])

    def test_rotation_delete_recreate_and_rollback(self):
        stats.ingest_vless(self.snapshot(100,200))
        self.c["users"]["same"]["token"] = "rotated"
        stats.ingest_vless(self.snapshot(110,200))
        self.assertIn("Σ 310B", stats.client("same","vless"))
        self.c["users"].clear()
        stats.ingest_vless(self.snapshot(110,200))
        self.assertIn("архив", stats.client("same","vless"))
        self.c["users"]["same"] = profiles.new_user()
        stats.ingest_vless(self.snapshot(113,205))
        self.assertIn("Σ 8B", stats.client("same","vless"))
        with self.assertRaises(ValueError):
            stats.ingest_vless(self.snapshot(115,207,-1))
        stats.ingest_vless(self.snapshot(115,207))
        self.assertIn("Σ 12B", stats.client("same","vless"))
        self.assertIn("Σ 2.0KB", stats.client("same","awg2"))
        with stats.db() as c:
            self.assertEqual(c.execute("SELECT sum(up+down) FROM vless_daily").fetchone(), (322,))
            self.assertEqual(c.execute("SELECT sum(active) FROM vless_clients").fetchone(), (1,))

    def test_writer_and_lock(self):
        env = dict(os.environ, AWG_STATS_DB=self.db, AWG_LOCK=str(self.root/"lock"))
        cmd = [sys.executable, "-I", stats.__file__, "ingest-vless"]
        data = json.dumps(self.snapshot(10,20))
        with patch.object(stats, "AWG_LOCK", env["AWG_LOCK"]), stats.state_lock():
            self.assertNotEqual(subprocess.run(cmd, input=data, text=True, capture_output=True, env=env).returncode, 0)
        self.assertEqual(subprocess.check_output(cmd, input=data, text=True, env=env).strip(), "saved")
        self.assertIn("Σ 30B", stats.client("same","vless"))

    def test_bot_card(self):
        chat = SimpleNamespace(id=42, type="private")
        callback = SimpleNamespace(message=SimpleNamespace(chat=chat), from_user=chat)
        with patch.object(bot,"vl_call",AsyncMock(return_value={"same":0})), patch.object(bot,"stats",return_value="Σ 1.2MB") as read, patch.object(bot,"show",AsyncMock()) as show:
            asyncio.run(bot.vl_menu(callback, AsyncMock(), "user:same"))
            read.assert_called_once_with("client","same","vless")
            self.assertIn("Σ 1.2MB",show.await_args.args[1])

    def test_day_boundary_and_unavailable_module(self):
        with patch.object(stats.time, "time", return_value=1704067199):
            stats.ingest_vless(self.snapshot(100,200))
        with patch.object(stats.time, "time", return_value=1704067201):
            stats.ingest_vless(self.snapshot(110,220))
        with stats.db() as c:
            self.assertEqual(c.execute("SELECT day,sum(up+down) FROM vless_daily GROUP BY day").fetchall(),
                             [("2023-12-31",300),("2024-01-01",30)])
        with patch.object(stats, "VLESS", sys.executable), patch.object(stats.subprocess, "run",
                side_effect=subprocess.TimeoutExpired("az-vless",10)):
            self.assertFalse(stats.refresh_vless())
        self.assertIn("Σ 330B",stats.client("same","vless"))
        self.assertIn("Σ 2.0KB",stats.client("same","awg2"))

    def test_restart_during_snapshot(self):
        with patch.object(manage.subprocess,"check_output",side_effect=["a"*32,"{}", "b"*32]), \
             patch.object(manage.subprocess,"run") as writer:
            with self.assertRaises(ValueError):
                manage.record_traffic(self.c)
            writer.assert_not_called()


class Doctor(unittest.TestCase):
    def test_bot_section_and_probe(self):
        chat = SimpleNamespace(id=42,type="private")
        msg = SimpleNamespace(chat=chat,from_user=chat,answer=AsyncMock(),text="youtube.com")
        callback = SimpleNamespace(message=msg,from_user=chat)
        result = json.dumps(dict(problems=0,checks=[
            dict(status="SECTION",text="VLESS Reality"),dict(status="OK",text="Xray"),
            dict(status="SECTION",text="DNS и Fake IP"),dict(status="INFO",text="TCP через Fake IP")]))
        with patch.object(bot,"run",return_value=(0,result,"")) as run, patch.object(bot,"show",AsyncMock()) as show, \
             patch.object(doctor,"kb",side_effect=lambda rows:rows):
            asyncio.run(bot.vl_menu(callback,AsyncMock(),"doctor"))
            body = show.await_args.args[1]
            self.assertIn("<b>VLESS Reality</b>",body)
            self.assertIn("<b>DNS и Fake IP</b>",body)
            self.assertIn("🟢 Xray",body)
            self.assertNotIn('"checks"',body)
            self.assertIn("vl:probe",str(show.await_args.args[2]))
            asyncio.run(bot.vl_probe_input(msg,AsyncMock()))
            self.assertEqual(run.call_args.args[0][-2:],["--vless-domain","youtube.com"])
            msg.text = "--help"
            asyncio.run(bot.vl_probe_input(msg,AsyncMock()))
            self.assertEqual(run.call_count,2)

    def test_optional_and_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            script = root/"doctor"
            source = (ROOT/"overlay/bin/awg-doctor.sh").read_text()
            for path in ("/usr/local/bin/az-vless","/etc/antizapret-vless/","/opt/antizapret-vless/",
                         "/etc/systemd/system/az-vless.service", "/etc/systemd/system/az-vless-xhttp.socket"):
                source = source.replace(path, td+"/"+path.split("/")[-1])
            script.write_text(source)
            helper = ROOT / "overlay/bin/awg-doctor-vless.py"
            (root / helper.name).write_text(helper.read_text().replace(
                "/etc/antizapret-vless/", td + "/").replace("/etc/systemd/system/", td + "/"))
            def check(code=0, extra=()):
                r = subprocess.run(["bash",script,"--json","--strict","--vless-only",*extra],
                                   capture_output=True,text=True,env=dict(os.environ,PATH=td+":"+os.environ["PATH"]))
                self.assertEqual(r.returncode,code,r.stderr)
                self.assertNotIn("PRIVATE",r.stdout)
                self.assertEqual(bool(json.loads(r.stdout)["problems"]),bool(code))
                return doctor.render_doctor(r.stdout)
            self.assertIn("необязателен",check())
            ctl = root/"az-vless"
            ctl.write_text("#!/bin/sh\necho PRIVATE >&2\nexit 1\n")
            ctl.chmod(0o755)
            self.assertIn("Неполная",check(1))
            (root/"state.json").touch()
            (root/"systemctl").symlink_to("/bin/false")
            self.assertIn("не активен",check(1))
            (root/"state.json").write_text(json.dumps(dict(xhttp_port=24443, private="PRIVATE")))
            failure = check(1)
            self.assertIn("XHTTP настроен на TCP 24443", failure)
            self.assertIn("az-vless-xhttp.socket не активен", failure)
            self.assertIn("az-vless-sync.timer не активен", failure)
            self.assertIn("таймер отвечает за запуск Xray", failure)
            data = dict(port=443,az="10.74.1.0/24",vpn="10.74.2.0/24",fake="10.80.0.0/15",
                        dns="udp+tcp",mapping="tcp-ok",secret="PRIVATE",
                        warp=dict(policies=[dict(mode="az",route_and_nat=True)]))
            ctl.write_text("#!/bin/sh\n[ \"$*\" = 'doctor --domain blocked.test' ] || exit 1\necho '"+json.dumps(data)+"'\n")
            report = check(extra=("--vless-domain","blocked.test"))
            for text in ("10.74.1.0/24","TCP через Fake IP проверен","NAT WARP","не проверялся"):
                self.assertIn(text,report)
            self.assertNotIn("XHTTP", report)
            for port, expected in ((0, "XHTTP REALITY выключен"), (24443, "XHTTP REALITY · TCP 24443")):
                ctl.write_text("#!/bin/sh\necho '" + json.dumps(dict(data, xhttp_port=port)) + "'\n")
                self.assertIn(expected, check())


if __name__ == "__main__":
    unittest.main()
