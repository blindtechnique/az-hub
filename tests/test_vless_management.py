"""Exercise the real file transaction, SQLite migration and rollback in a temp tree."""
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vless"))
import management as m


class Tools(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        r = self.r = Path(tmp.name)
        sys.path.insert(0, str(m.ROOT / "overlay/bin"))
        import az_bot_runtime
        sys.path.pop(0)
        for name, result in (("account", None), ("frontend", "frontend-" + "0"*64), ("verify_frontend", None)):
            mocked = patch.object(az_bot_runtime, name, return_value=result)
            mocked.start()
            self.addCleanup(mocked.stop)
        self.calls = []
        self.fail = False
        self.states = {}
        for p in [patch.multiple(m, DEST=r/"dest", UNITS=r/"units", BIN=r/"bin",
                                 AWG=r/"services.env", LOCK=r/"lock", BACKUPS=r/"backups",
                                 ctl=self.ctl, prepare_bot=lambda: m.DEST / "venv/bin/python"),
                  patch.object(m.time, "sleep"), patch.object(m, "credentials", return_value=b"secret")]:
            p.start()
            self.addCleanup(p.stop)
        for d in (m.DEST, m.UNITS, m.BIN):
            d.mkdir()
        az = m.BIN/"az-vless"
        az.write_text(f'#!/bin/sh\ncase "$*" in\n'
                      '"stats --help") echo --record;;\n'
                      f'"stats --record") flock -n "{m.LOCK}" touch "{r}/record";;\n'
                      '*) exit 33;;\nesac\n')
        az.chmod(0o755)
        self.db = m.DEST/"stats.db"

    def ctl(self, cmd, *args, check=True):
        self.calls.append((cmd, *args))
        if cmd == "daemon-reload":
            return ""
        unit = args[-1]
        self.assertIn(unit, [m.TIMER, m.BOT])
        enabled, active = self.states.get(unit, ("not-found", "inactive"))
        if cmd == "is-enabled":
            return enabled
        if cmd == "is-active":
            if check and (active != "active" or (self.fail and unit == m.BOT)):
                raise subprocess.CalledProcessError(3, "systemctl")
            return active
        if cmd == "enable":
            enabled, active = "enabled", "active"
        if cmd == "restart":
            active = "active"
        if cmd == "stop":
            active = "inactive"
        if cmd == "disable":
            enabled = "disabled"
        self.states[unit] = enabled, active
        return ""

    def apply(self, **kw):
        m.install(SimpleNamespace(**({"yes": True, "bot": False, "plan": False} | kw)))

    def legacy(self, branch, active="active"):
        m.AWG.write_text("LAYER2=1\n")
        (m.DEST/".layer-branch").write_text(branch)
        (m.DEST/"install-state.env").write_text("original")
        (m.DEST/"bot").mkdir()
        (m.DEST/"bot/awg_bot.py").write_text("old")
        (m.DEST/"awg_stats.py").write_text("old stats")
        (m.UNITS/"awg-expire.timer").write_text("unchanged")
        env = "Environment=AWG_BOT_TOKEN=secret\nEnvironment=AWG_BOT_ADMINS=42"
        if branch == "beta":
            (m.DEST/"bot.env").write_text(env)
            env = "EnvironmentFile=" + str(m.DEST/"bot.env")
        (m.UNITS/m.BOT).write_text(f"{env}\nExecStart={m.DEST}/venv/bin/python {m.DEST}/bot/awg_bot.py\n")
        self.states[m.BOT] = ("enabled", active)
        self.states[m.TIMER] = ("enabled", "active")
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.conn.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE peers(pubkey TEXT PRIMARY KEY,name TEXT,iface TEXT,first_seen INTEGER,last_seen INTEGER);
            INSERT INTO peers VALUES('pk','phone','vpn',1,2);
        """)
        subprocess.run([sys.executable, m.ROOT/"overlay/bin/awg_stats.py", "init"],
                       env={"AWG_STATS_DB": str(self.db)}, check=True)
        self.conn.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('pk',1234,5678)")
        self.conn.commit()

    def test_main_live_and_repeat(self):
        self.legacy("main")
        protected = [m.AWG, m.DEST/".layer-branch", m.DEST/"install-state.env",
                     m.UNITS/"awg-expire.timer"]
        before = [p.read_bytes() for p in protected]
        self.apply()
        self.apply()
        self.assertEqual(before, [p.read_bytes() for p in protected])
        self.assertEqual(self.calls.count(("restart", m.BOT)), 1)
        self.assertTrue((self.r/"record").exists())
        self.assertTrue((m.BIN/"awg-doctor").is_symlink())
        console = m.BIN / "az-hub"
        self.assertEqual(console.resolve(), m.DEST / "az_schedule.py")
        help_text = subprocess.check_output([console, "--help"], cwd=self.r, text=True)
        self.assertIn("--schedule", help_text)
        self.assertIn("--menu", help_text)
        self.assertIn("User=az-hub-bot", (m.UNITS/m.BOT).read_text())
        self.assertIn("AWG_BOT_ADMINS=42", (m.DEST/"bot.env").read_text())
        self.assertNotIn("secret", (m.UNITS/m.BOT).read_text())
        self.assertTrue((m.UNITS/"az-hub-admin.socket").is_file())
        self.assertIn("vl:menu", (m.DEST/"bot/awg_bot.py").read_text())
        for module in (m.ROOT / "bot").glob("*.py"):
            installed = m.DEST / "bot" / module.name
            self.assertEqual(installed.read_bytes(), module.read_bytes(), module.name)
        for db in [self.db, *m.BACKUPS.glob("*/stats.db")]:
            with closing(sqlite3.connect(db)) as c:
                self.assertEqual(c.execute("SELECT rx_life,tx_life FROM totals").fetchall(), [(1234, 5678)])
        self.assertEqual(len(list(m.BACKUPS.glob("*/stats.db"))), 2)

    def test_beta_stopped(self):
        self.legacy("beta", "inactive")
        env = (m.DEST/"bot.env").read_bytes()
        self.apply()
        self.assertEqual((m.DEST/"bot.env").read_bytes(), env)
        self.assertEqual(self.states[m.BOT], ("enabled", "inactive"))
        self.assertFalse((m.DEST/".vless-tools").exists())

    def test_standalone(self):
        self.apply()
        self.assertTrue((m.DEST/".vless-tools").exists())
        self.assertTrue((m.DEST / "awg-doctor-vless.py").is_file())
        self.assertFalse((m.UNITS/m.BOT).exists())
        self.assertEqual(self.states[m.TIMER], ("enabled", "active"))
        self.assertFalse(m.AWG.exists())
        self.apply(bot=True)
        self.apply()
        self.assertEqual((m.DEST/"bot.env").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.states[m.BOT], ("enabled", "active"))

    def test_plan_and_decline(self):
        self.apply(plan=True)
        with patch("builtins.input", return_value="нет"):
            self.apply(yes=False)
        self.assertFalse(m.BACKUPS.exists())
        self.assertFalse(self.calls)
        self.assertFalse(self.db.exists())
        self.assertFalse((self.r/"record").exists())

    def test_rollback(self):
        self.legacy("beta")
        self.fail = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.apply()
        self.assertEqual((m.DEST/"bot/awg_bot.py").read_text(), "old")
        self.assertEqual([p.name for p in (m.DEST / "bot").glob("*.py")], ["awg_bot.py"])
        self.assertEqual((m.DEST/"awg_stats.py").read_text(), "old stats")
        self.assertFalse((m.BIN/"awg-doctor").is_symlink())
        self.assertFalse((m.BIN/"az-hub").is_symlink())
        self.assertEqual(self.calls.count(("restart", m.BOT)), 2)
        self.assertEqual(self.conn.execute("SELECT rx_life FROM totals").fetchone(), (1234,))

    def test_new_bot_rollback(self):
        self.fail = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.apply(bot=True)
        self.assertFalse((m.DEST/"bot.env").exists())
        self.assertFalse((m.UNITS/m.BOT).exists())
        self.assertFalse(list(m.UNITS.glob("az-hub-*")))
        self.assertFalse(list(m.DEST.glob("az_bot_*.py")))
        self.assertEqual(self.states[m.BOT], ("disabled", "inactive"))
        self.assertEqual(self.states[m.TIMER], ("disabled", "inactive"))

    def test_foreign_console(self):
        console = m.BIN / "az-hub"
        console.write_text("external")
        self.apply()
        self.assertEqual(console.read_text(), "external")
        console.unlink()
        console.symlink_to(self.r / "missing")
        self.apply()
        self.assertEqual(console.readlink(), self.r / "missing")

    def test_foreign_doctor(self):
        (m.BIN/"awg-doctor").write_text("foreign")
        with self.assertRaises(ValueError):
            self.apply()
        self.assertEqual((m.BIN/"awg-doctor").read_text(), "foreign")
        self.assertFalse(self.db.exists())

    def test_custom_database_refused_before_changes(self):
        (m.UNITS/"awg-stats.service").write_text(
            f"Environment=AWG_STATS_DB=/custom/db\nExecStart=python3 {m.DEST}/awg_stats.py poll\n")
        with self.assertRaisesRegex(ValueError, "AWG_STATS_DB"):
            self.apply()
        self.assertFalse(self.db.exists())
        self.assertFalse(m.BACKUPS.exists())

    def test_old_bot_dependencies_use_isolated_python(self):
        self.legacy("main")
        unit = m.UNITS/m.BOT
        original = unit.read_bytes()
        runtime = m.DEST / "bot-envs" / ("cpython-312-" + "0"*64) / "bin/python"
        with patch.object(m, "prepare_bot", side_effect=ValueError("bad hash")):
            with self.assertRaisesRegex(ValueError, "bad hash"):
                self.apply()
        self.assertEqual(unit.read_bytes(), original)
        with patch.object(m, "prepare_bot", return_value=runtime):
            self.apply()
            self.apply()
        self.assertIn(str(runtime.parents[1]), unit.read_text())
        self.assertIn("User=az-hub-bot", unit.read_text())
        self.assertEqual(self.calls.count(("restart", m.BOT)), 1)


if __name__ == "__main__":
    unittest.main()
