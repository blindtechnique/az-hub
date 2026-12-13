"""Exercise the real registry, temporary keys, offline bot and a pseudo-terminal."""
import asyncio
import contextlib
import io
import json
import os
from pathlib import Path
import pty
import select
import sqlite3
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_console as ui
import az_clients as hub
import az_schedule
import az_reports
import awg_stats
from test_vless import bot


class Console(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root / hub.STORE.parent
        self.base.mkdir(parents=True)
        self.tasks = az_schedule.Schedules(self.root / "jobs")
        self.v = self.root / "etc/antizapret-vless/state.json"
        self.v.parent.mkdir(parents=True)
        self.v.write_text(json.dumps(dict(users={"one": dict(az="a", vpn="b", expires=0)})))
        self.key = hub.request(self.root, "list")["clients"][0]["id"]
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db:
            db.executescript(awg_stats.SCHEMA)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def card(self):
        return hub.request(self.root, "show", self.key)

    def test_confirm_cancel_pause_extend_and_manual_quota(self):
        old = self.v.read_bytes()
        with patch("builtins.input", side_effect=["2", "0"]):
            ui.policy(self.root, self.card(), "access")
        self.assertNotIn("access", self.card())
        with patch("builtins.input", side_effect=["2","1","6","1","1","1","6","1"]):
            ui.policy(self.root, self.card(), "access")
            end = self.card()["access"]["until"]
            ui.policy(self.root, self.card(), "access")
            self.assertTrue(self.card()["access"]["paused"])
            ui.policy(self.root, self.card(), "access")
            self.assertEqual(self.card()["access"]["until"], end + 7 * 86400)
            self.assertTrue(self.card()["access"]["paused"])
            ui.policy(self.root, self.card(), "access")
            self.assertFalse(self.card()["access"]["paused"])
        with patch("builtins.input", side_effect=["4","12,5","1","5","0.5","1","6","1"]):
            ui.policy(self.root, self.card(), "budget")
            self.assertEqual(self.card()["budget"]["limit"], 12.5 * 1024**3)
            ui.policy(self.root, self.card(), "budget")
            self.assertEqual(self.card()["budget"]["limit"], 13 * 1024**3)
            ui.policy(self.root, self.card(), "budget")
            self.assertFalse(self.card().get("budget", {}).get("limit"))
        self.assertEqual(self.v.read_bytes(), old)

    def test_period_and_rate_action(self):
        with patch.object(ui,"confirm",return_value=True):
            ui.edit(self.root,self.card(),"budget","100")
            with patch.object(ui,"choose",side_effect=[8,3,9,2]), patch("builtins.input",return_value="2"):
                ui.policy(self.root,self.card(),"budget")
                ui.policy(self.root,self.card(),"budget")
        q = self.card()["budget"]
        self.assertEqual((q["period"],q["throttle"]), ("month",2))
        self.assertIn("сброс",ui.quota(q))
        self.assertIn("2 Мбит/с",ui.quota(q))

    def test_stale_confirmation_and_unknown_input(self):
        def changed(*args):
            plan = hub.request(self.root, "describe", self.key, "new")
            hub.request(self.root, "describe", self.key, "new", plan["confirm"])
            return True
        with patch.object(ui, "confirm", changed), self.assertRaises(ValueError):
            ui.edit(self.root, self.card(), "access", "30")
        self.assertNotIn("access", self.card())
        for op, value in (("access","temporary:1"), ("budget","reset"), ("budget","0")):
            with patch("builtins.input", side_effect=["4",value]), self.assertRaises(ValueError):
                ui.policy(self.root, self.card(), op)

    def test_new_client_and_search(self):
        binary = self.root / "usr/local/bin/az-vless"
        binary.parent.mkdir(parents=True)
        binary.touch(mode=0o755)
        self.assertEqual(list(ui.protocols(self.root)), ["vless"])
        def add(cmd, **kwargs):
            self.assertEqual(cmd, [binary, "add", "new", "--days", "0"])
            record = json.loads(self.v.read_text())
            record["users"]["new"] = dict(az="c", vpn="d", expires=0)
            self.v.write_text(json.dumps(record))
        with patch("builtins.input", side_effect=["2","new","1","3","1"]), patch.object(ui.subprocess, "run", add):
            key = ui.create(self.root)
        card = hub.request(self.root, "show", key)
        self.assertTrue(card["temporary"])
        self.assertEqual(card["delete_at"],card["access"]["until"]+3*86400)
        with patch("builtins.input", side_effect=["3","NEW","1","3","secret","1","0","0"]):
            ui.clients(self.root)
        self.assertEqual(hub.request(self.root, "show", key)["description"], "secret")
        self.assertFalse(hub.request(self.root, "show", key)["public"])
        self.assertNotIn("secret", self.v.read_text())
        with patch("builtins.input", side_effect=["1","NEW"]), self.assertRaises(ValueError):
            ui.create(self.root)
        with patch("builtins.input", side_effect=["1","--help"]), self.assertRaises(ValueError):
            ui.create(self.root)

    def test_real_arrow_keys_and_terminal_restore(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        settings = termios.tcgetattr(slave)
        code = ("from az_console import choose,confirm;print('result',choose('demo',['one','two']));"
                "print('confirm',confirm('guard','safe'));print('exit',choose('end',['one']))")
        proc = subprocess.Popen([sys.executable, "-B", "-c", code], cwd=ROOT / "overlay/bin",
                                stdin=slave, stdout=slave, stderr=slave, env=dict(os.environ, TERM="xterm"))
        def read(marker):
            data = b""
            while marker not in data:
                self.assertTrue(select.select([master], [], [], 4)[0], data)
                data += os.read(master, 8192)
            return data
        try:
            self.assertIn(b"\x1b[",read(b"two"))
            os.write(master, b"\x1b[B\x1b[A\x1b[B\r")
            self.assertIn(b"result 2", read(b"guard"))
            os.write(master, b"\r")
            self.assertIn(b"confirm False", read(b"/   end"))
            os.write(master, b"\x1b[D")
            read(b"exit 0")
            self.assertEqual(proc.wait(timeout=3), 0)
            self.assertEqual(settings, termios.tcgetattr(slave))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_ovpn_status_v1_v2_v3_and_unavailable(self):
        log = self.root / "vpn-udp-status.log"
        with patch.multiple(awg_stats, OVPN_RUN=str(self.root), OVPN_STATUS_DIR=str(self.root)):
            self.assertIsNone(asyncio.run(bot.profile_status.ovpn_sessions("sam")))
            log.write_text("OpenVPN CLIENT LIST\nROUTING TABLE\n")
            self.assertEqual(asyncio.run(bot.profile_status.ovpn_sessions("sam")), [])
            with patch.object(awg_stats, "OVPN_READABLE_STATUS", False):
                self.assertIsNone(asyncio.run(bot.profile_status.ovpn_sessions("sam")))
            log.write_text("OpenVPN CLIENT LIST\nsam,1.2.3.4:5678,111,222,now\nROUTING TABLE\n")
            self.assertEqual(asyncio.run(bot.profile_status.ovpn_sessions("sam"))[0][3:], (222,111))
            for sep in (",","\t"):
                log.write_text(("HEADER,CLIENT_LIST,Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since\n"
                                "CLIENT_LIST,sam,1.2.3.4:5678,111,222,now\nEND\n").replace(",",sep))
                self.assertEqual(asyncio.run(bot.profile_status.ovpn_sessions("sam"))[0][3:], (222,111))
            for value, dot in ((None,"⚪"), ([], "⚪"), ([("udp","1.2.3.4","now",222,111)],"🟢")):
                c = self.card()
                c["profiles"][0].update(service="ovpn", source="openvpn", name="sam", label="OpenVPN", certificate_record="V")
                with patch.object(bot.profile_status, "ovpn_sessions", return_value=value):
                    body, _ = asyncio.run(bot.hub_card(c))
                    _, markup = asyncio.run(bot.hub_card(c, view="protocols"))
                self.assertTrue(markup.inline_keyboard[0][0].text.startswith(dot + " OpenVPN"))
                if value is None:
                    self.assertIn("неизвестна",body)

    def test_period_summary(self):
        now = int(time.time()) // 86400 * 86400
        with self.tasks.connect() as db, patch.object(az_reports, "counters", return_value=None):
            for i, count in enumerate([2,4]):
                az_reports.sample(db, now-120+i*60, {"ovpn":count,"wg":3,"vless":1})
        previous, today = [time.strftime("%Y-%m-%d",time.gmtime(now-n*86400)) for n in (2,1)]
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db, db:
            uid = self.card()["profiles"][0]["traffic_id"]
            db.executemany("INSERT INTO vless_daily VALUES(?, 'az', ?, ?, ?, 0)",
                           [(uid,previous,50,50),(uid,today,20,130)])
        report = az_reports.report(self.tasks,"daily",now,self.root)
        for label in ("+50%", "OpenVPN · сессии   3.0 / 4","RAM","Диск","one · 150 Б  ↓ 130 Б  ↑ 20 Б"):
            self.assertIn(label,report)
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db, db:
            db.execute("DELETE FROM vless_daily WHERE day=?", (today,))
        self.assertNotIn("-100%", az_reports.report(self.tasks,"daily",now,self.root))

    def test_activity_and_disabled_module(self):
        card = self.card()
        profile = card["profiles"][0]
        self.assertEqual(ui.recent_activity(self.root, card), {})
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db, db:
            db.execute("INSERT INTO vless_daily VALUES(?, 'az', '2026-01-02', 20, 10, ?)",
                       (profile["traffic_id"], int(time.time())))
        self.assertTrue(ui.recent_activity(self.root, card)[profile["ref"]])
        binary = self.root / "usr/local/bin/awg-client"
        binary.parent.mkdir(parents=True)
        binary.touch(mode=0o755)
        layer = self.root / "etc/amnezia/amneziawg"
        layer.mkdir(parents=True)
        (layer / "antizapret-awg.conf").touch()
        self.assertIn("antizapret", ui.protocols(self.root))
        (layer / "services.env").write_text("LAYER2=0\n")
        self.assertNotIn("antizapret", ui.protocols(self.root))


if __name__ == "__main__":
    unittest.main()
