"""Telegram formatting with fake identities and local counters only."""
import asyncio
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bot"), str(ROOT / "overlay/bin")]
import aiogram_stub
aiogram_stub.install()
import awg_stats as stats
import az_reports
import bot_info
import bot_doctor
import client_devices
import client_limits
import message_format as fmt
import profile_status


class Messages(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "stats.db"
        context = patch.object(stats, "DB_PATH", str(self.file))
        context.start()
        self.addCleanup(context.stop)
        self.db = sqlite3.connect(self.file)
        self.addCleanup(self.db.close)
        self.db.executescript(stats.SCHEMA)
        self.today = datetime.now(timezone.utc).date().isoformat()

    def test_units_zero_time_and_markup(self):
        for raw, text in [(None, "—"), (0, "0 Б"), (999, "999 Б"), (1024, "1 КБ"),
                          (1536, "1,5 КБ"), (10*1024**2, "10 МБ"), (1024**4, "1 ТБ"),
                          (1024**5, "1 ПБ"), (1024**6, "1024 ПБ")]:
            self.assertEqual(fmt.volume(raw), text)
        self.assertEqual(fmt.utc(1704067200), "01.01.2024 00:00 UTC")
        self.assertEqual(fmt.headings("👤 A&B\n<admin>"), "👤 <b>A&amp;B</b>\n&lt;admin&gt;")

    def test_vless_totals_and_archive_preserve_direction_and_escaping(self):
        parts = {"az": (512, 1536, 8, 24, 1704067200), "vpn": (0, 512, 0, 120, None)}
        text = fmt.vless("<alex>", False, 1704067260, parts)
        for token in ("&lt;alex&gt;", "архив", "↓ 2 КБ    ↑ 512 Б", "↓ 144 Б    ↑ 8 Б",
                      "AntiZapret    ↓ 1,5 КБ    ↑ 512 Б", "Полный VPN    ↓ 512 Б    ↑ 0 Б",
                      "01.01.2024 00:00 UTC", "01.01.2024 00:01 UTC"):
            self.assertIn(token, text)
        self.assertNotIn("Последний трафик", fmt.vless("alex", True, None, {"az": (0, 0, 0, 0, 0)}))

    def test_two_peers_use_latest_session_and_keep_keys_private(self):
        rows = [("old", "awg2", 10, 40, 100, "", "private-old"),
                ("active", "awg2", 512, 768, 990, "[2001:db8::1]:4000", "private-new")]
        text = fmt.peers("alex", "AWG 2.0", rows, (40, 10), [(900, "192.0.2.1")],
                         lambda ip: "A&B", 1000, 180, (900, "2001:db8::1", 256, 512))
        self.assertIn("↓ 808 Б    ↑ 522 Б", text)
        self.assertIn("↓ 256 Б    ↑ 256 Б", text)
        self.assertIn("🟢 active", text)
        self.assertIn("⚪ old", text)
        self.assertIn("<code>2001:db8::1</code>", text)
        self.assertIn("<code>192.0.2.1</code> · A&amp;B", text)
        self.assertNotIn("private-", text)
        vpn = fmt.peers("alex", "OpenVPN", rows, (0, 0), [], lambda ip: "", 1000, 180, None)
        self.assertNotIn("Онлайн", vpn)
        self.assertNotIn("🟢", vpn)

    def test_device_status_traffic_and_navigation(self):
        profile = dict(label="VLESS", service="vless", device="d", ref="one", hwid="bound")
        device = dict(label="<Phone>", refs=["one"])
        card = dict(id="a", name="A&B", devices={"d":device}, device_limit=1,
                    profiles=[profile, dict(profile, device="other", ref="two")],
                    traffic={"one":dict(down=1536, up=12, total=1548), "two":dict(down=500, up=0, total=500)})
        body, markup = client_devices.device_list(card, 0)
        self.assertIn("1 из 1", body)
        self.assertNotIn("hub:dadd:", str(markup.inline_keyboard))
        for status in (True, False, None):
            seen = [dict(ip="192.0.2.1", location="A <B> & C", live=status, seen=1704067200)]
            body, markup = asyncio.run(client_devices.device_card(card, "d", device, AsyncMock(return_value=(status, seen))))
            for phrase in ("📱 <b>&lt;Phone&gt;</b> · A&amp;B", fmt.presence(status), "Привязка устройства (HWID) · включена",
                           "<code>192.0.2.1</code>", "A &lt;B&gt; &amp; C", "↓ 1,5 КБ    ↑ 12 Б"):
                self.assertIn(phrase, body)
            self.assertEqual(markup.inline_keyboard[-1][0].callback_data, "hub:devices:a")

    def test_limits_keep_client_and_return_path(self):
        card = dict(name="<A&B>", speed=dict(down=50, up=0), budget={}, access={"until":1704067200})
        for action, title in (("speed","Скорость"), ("access","Доступ и срок"), ("budget","Лимит трафика")):
            body, markup = asyncio.run(client_limits.menu(action,"abc","",card,state=None,input_state=None,call=None))
            self.assertIn("<b>" + title + "</b> · &lt;A&amp;B&gt;", body)
            self.assertEqual(markup.inline_keyboard[-1][0].callback_data, "hub:card:abc")
            if action == "access":
                self.assertIn("01.01.2024 00:00 UTC", body)
                self.assertIn("Доступ приостановлен · общий срок истёк", body)
        card["access"] = {"paused": True}
        body, _ = asyncio.run(client_limits.menu("access","abc","",card,state=None,input_state=None,call=None))
        self.assertIn("Без ограничения срока", body)
        self.assertIn("Доступ приостановлен · ручная пауза", body)

    def test_diagnostics_time_failures_and_escape(self):
        body = bot_doctor.render_doctor('{"checks":[{"status":"FAIL","text":"<DNS> & upstream"}]}')
        self.assertIn("🔴",body)
        self.assertNotIn("Всё в порядке",body)
        self.assertIn("&lt;DNS&gt; &amp; upstream",body)
        with patch.object(bot_doctor.time, "time", return_value=1704067200):
            text, _ = bot_doctor.doctor_report(42, body, [])
        self.assertIn("01.01.2024 00:00 UTC", text)
        self.assertIn("Не удалось прочитать отчёт", bot_doctor.render_doctor("[]"))

    def test_long_openvpn_and_ssh(self):
        rows = [("UDP<&>", "2001:db8::1", "1704067200", 10, 2)] * 35
        with patch.object(profile_status, "ovpn_sessions", return_value=rows):
            text = asyncio.run(profile_status.ovpn_status("alex"))
        self.assertIn("↓ 350 Б    ↑ 70 Б", text)
        self.assertEqual(text.count("UDP&lt;&amp;&gt;"), 8)
        self.assertIn("8 из 35", text)
        self.assertLess(len(text.encode("utf-16-le")) // 2, 2000)
        self.assertIn("<code>2001:db8::1</code> · &lt;stamp&gt;",
                      fmt.headings("🖥 AZ Hub · example\n\n🔑 Вход по SSH · user\n2001:db8::1 · <stamp>"))

    def test_vless_cli_and_bot_use_same_data(self):
        self.db.execute("INSERT INTO vless_clients VALUES('id','test',1,1704067200)")
        self.assertIn("Пока нет", stats.vless_card(self.db, "test", fmt))
        self.db.executemany("INSERT INTO vless_daily VALUES('id',?,?,?,?,?)",
                            [("az", self.today, 512, 1536, 1704067200), ("vpn", "2020-01-01", 0, 512, 0)])
        self.db.commit()
        env = dict(os.environ, AWG_STATS_DB=str(self.file), TZ="Pacific/Honolulu")
        # Use the actual command dispatcher without contacting a running VLESS.
        code = ("import sys; sys.path.insert(0,sys.argv.pop(1));import awg_stats as s;"
                "s.VLESS='/nonexistent';s.main()")
        def command(*extra):
            return subprocess.check_output([sys.executable, "-IB", "-c", code, str(ROOT/"overlay/bin"),
                                            "client", "test", "vless", *extra], env=env, text=True)
        self.assertIn("↓2.0KB ↑512B", command())
        text = command("--telegram")
        for phrase in ("Всего    ↓ 2 КБ    ↑ 512 Б", "Сегодня (UTC)    ↓ 1,5 КБ    ↑ 512 Б",
                       "Полный VPN    ↓ 512 Б    ↑ 0 Б", "01.01.2024 00:00 UTC"):
            self.assertIn(phrase, text)

    def test_peer_and_openvpn_direction(self):
        self.db.execute("INSERT INTO peers(pubkey,name,iface,origin) VALUES('a','alex','wg0','awg2')")
        self.db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('a',512,1536)")
        self.db.execute("INSERT INTO daily VALUES('a',?,5,15)", (self.today,))
        self.db.commit()
        with patch.object(stats, "load_names", return_value={"a": ("alex", "wg0", "awg2")}):
            text = stats.client("alex", "awg2", view=fmt)
        self.assertIn("Всего    ↓ 1,5 КБ    ↑ 512 Б", text)
        self.assertIn("Сегодня (UTC)    ↓ 15 Б    ↑ 5 Б", text)
        with patch.object(profile_status, "ovpn_sessions", return_value=[("vpn", "192.0.2.1", "1704067200", 1536, 512)]):
            live = asyncio.run(profile_status.ovpn_status("alex"))
        self.assertIn("↓ 1,5 КБ    ↑ 512 Б", live)
        self.assertIn("01.01.2024 00:00 UTC", live)
        self.assertIn("<code>192.0.2.1</code>", live)

    def test_registry_counts_and_ranking(self):
        data = {"peer_keys": {"a":"pk1", "b":"pk2"}, "issues": []}
        cards = {"merged": dict(name="A&B", profiles=[
            dict(source="awg2/az", ref="a"), dict(source="awg2/vpn", ref="b"),
            dict(source="openvpn", ref="o"), dict(source="vless", ref="v", traffic_id="uid")])}
        for key in ("pk1", "pk2", "ovpn"):
            origin = "openvpn" if key == "ovpn" else "awg2"
            self.db.execute("INSERT INTO peers(pubkey,name,origin) VALUES(?, 'old', ?)", (key, origin))
            self.db.execute("INSERT INTO totals(pubkey,rx_life,tx_life,last_handshake) VALUES(?,10,30,999)", (key,))
        self.db.execute("INSERT INTO ovpn_owner VALUES('ovpn','o')")
        for uid, active, n in [("uid",1,100), ("retired",0,200)]:
            self.db.execute("INSERT INTO vless_clients VALUES(?, 'old', ?, 999)", (uid,active))
            self.db.execute("INSERT INTO vless_daily VALUES(?, 'az', ?, 0, ?, 999)", (uid,self.today,n))
        with patch.object(az_reports, "inventory", return_value=(data,cards)):
            counts, top = stats.telegram_inventory(self.db,1000,Path("/"))
            self.assertEqual(counts, (1,4,1))
            self.assertEqual([r[2] for r in top], [220,200])
            self.assertIn("архив", top[1][1])
            text = stats.telegram_server(self.db,fmt,1000,3.5,(512,1024),"10%","0.23 / 0.19 / 0.14")
            self.db.commit()
            with patch.object(stats, "init_db", side_effect=AssertionError("readonly")):
                report = stats.traffic_info(fmt, readonly=True)
        for phrase in ("3,5%", "0,23 / 0,19", "Профили · 4", "Онлайн без VLESS · 1"):
            self.assertIn(phrase, text)
        for phrase in ("Топ-5", "A&amp;B", "420 Б"):
            self.assertNotIn(phrase, text)
        for phrase in ("Топ-5", "A&amp;B", "всего 420 Б", "Из них VLESS · сегодня 300 Б", "архив"):
            self.assertIn(phrase, report)
        self.assertNotIn("CPU", report)
        self.assertNotIn("Профили ·", report)
        self.assertNotIn("pk1", text + report)

    def test_server_buttons_and_version_escaping(self):
        event = SimpleNamespace(message=SimpleNamespace(chat=SimpleNamespace(id=42)))
        for privileged in (True, False):
            show = AsyncMock()
            manager = Mock(return_value=privileged)
            asyncio.run(bot_info.server(event, stats=lambda _: "test", versions=lambda: "AZ-Hub · <alpha>",
                                        manager=manager, show=show, stats_py=stats.__file__))
            manager.assert_called_once_with(42)
            show.assert_awaited_once()
            _, body, markup = show.await_args.args
            self.assertIn("&lt;alpha&gt;", body)
            buttons = [b.callback_data for row in markup.inline_keyboard for b in row]
            self.assertNotIn("admins:list", buttons)
            self.assertEqual("geo:status" in buttons, privileged)
            self.assertEqual(buttons[-1], "menu:service")
            event.from_user = event.message.chat
            asyncio.run(bot_info.section(event, "menu:settings", stats=None, manager=manager, show=show, backup=True))
            rows = show.await_args.args[2].inline_keyboard
            self.assertEqual(any(b.callback_data == "admins:list" for row in rows for b in row), privileged)
            self.assertEqual(rows[-1][0].callback_data, "menu:main")


if __name__ == "__main__":
    unittest.main()
