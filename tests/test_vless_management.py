"""Exercise the real file transaction, SQLite migration and rollback in a temp tree."""
from contextlib import closing
import fcntl
import json
import os
from pathlib import Path
import runpy
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vless"))
import management as m
import az_state_readers as readers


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

    def assert_standalone_stats(self):
        # Strip only the fixture root. Removal compares the full installed unit.
        actual = (m.UNITS / "awg-stats.service").read_bytes().replace(os.fsencode(self.r), b"")
        shipped = (m.ROOT / "bot/awg-stats.service").read_bytes()
        self.assertIn(b"ExecStart=/usr/bin/python3 /opt/antizapret-awg/awg_stats.py poll\n", actual)
        self.assertEqual(actual, m.az_paths.system_stats_unit(shipped))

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
        self.assertEqual((m.DEST / "hub_update.py").read_bytes(), (m.ROOT / "bot/hub_update.py").read_bytes())
        self.assertFalse((m.UNITS/m.BOT).exists())
        self.assertEqual(self.states[m.TIMER], ("enabled", "active"))
        self.assertFalse(m.AWG.exists())
        self.apply(bot=True)
        self.apply()
        self.assertEqual((m.DEST/"bot.env").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.states[m.BOT], ("enabled", "active"))

    def test_managed_vless_without_a_second_bot(self):
        with patch.dict(os.environ, AZ_HUB_NODE_INSTALL="1"):
            self.assertRaises(ValueError, self.apply, bot=True)
            self.apply()
        self.assertFalse((m.UNITS / m.BOT).exists())
        self.assertFalse((m.DEST / "bot.env").exists())
        self.assertNotIn(m.BOT, self.states)
        code = ("import sys; sys.path.insert(0,sys.argv[1]); "
                "import az_move,az_nodes_join,az_nodes_admin,az_nodes_console,az_bot_clients,az_bot_reader")
        subprocess.run([sys.executable, "-IB", "-c", code, str(m.DEST)], check=True)
        self.assertEqual(self.states[m.TIMER], ("enabled", "active"))

    def test_plan_and_decline(self):
        self.apply(plan=True)
        with patch("builtins.input", return_value="нет"):
            self.apply(yes=False)
        self.assertFalse(m.BACKUPS.exists())
        self.assertFalse(self.calls)
        self.assertFalse(self.db.exists())
        self.assertFalse((self.r/"record").exists())

    def test_new_standalone_state_and_repeated_install(self):
        with patch.object(m, "DEST", self.r / "opt/antizapret-awg"):
            self.apply(plan=True)
            self.assertFalse(m.DEST.exists())
            self.apply(bot=True)
            self.apply()
            state = self.r / "var/lib/az-hub/state"
            self.assertEqual(m.az_paths.data(m.DEST), state)
            for name in (*m.az_paths.DOCTOR_MODULES, *m.az_paths.CALL_MODULES, *m.az_paths.MOVE_MODULES, "az_kmod.py",
                         "awg-doctor.sh", *m.az_paths.MTPROXYL_MODULES):
                self.assertEqual((m.DEST / name).read_bytes(), (m.ROOT / "overlay/bin" / name).read_bytes())
            self.assertEqual((state / "bot.env").read_bytes(), b"secret")
            self.assertTrue((state / "stats.db").is_file())
            self.assertIn(f"EnvironmentFile={state}/bot.env", (m.UNITS / m.BOT).read_text())
            stats = (m.UNITS / "awg-stats.service").read_text()
            self.assertIn(f"AWG_STATS_DB={state}/stats.db", stats)
            self.assertIn(f"ReadOnlyPaths={m.DEST}", stats)
            self.assert_standalone_stats()
            self.assertFalse(any(m.az_paths.managed(p.name) for p in m.DEST.iterdir()))

    def test_page_only_initialization_and_old_reader(self):
        import page_setup
        code = self.r / "opt/antizapret-awg"
        state = self.r / "var/lib/az-hub/state"
        with (patch.multiple(page_setup, TOOLS=code, UNITS=m.UNITS), patch.object(m.az_paths, "PROGRAM", code),
              patch.object(m.az_paths, "deploy") as migrate):
            page_setup.prepare_data()
            self.assertEqual(m.az_paths.data(code), state)
            self.assertIn(page_setup.APP / "az_paths.py", page_setup.files({"managed": False}))
            m.az_paths.revert(code)
            (code / "client-registry.json").write_bytes(b"kept")
            (m.UNITS / m.BOT).touch()
            page_setup.prepare_data()
            migrate.assert_not_called()
            (m.UNITS / m.BOT).unlink()
            page_setup.prepare_data()
            migrate.assert_called_once_with()
            self.assertEqual((code / "client-registry.json").read_bytes(), b"kept")

    def test_previous_standalone_rollback_and_retry(self):
        m.DEST = self.r / "opt/antizapret-awg"
        m.DEST.mkdir(parents=True, mode=0o700)
        self.db = m.DEST / "stats.db"
        self.legacy("beta")
        self.conn.close()
        m.AWG.unlink()
        (m.DEST / ".layer-branch").unlink()
        old = (m.DEST / "bot.env").read_bytes()
        unit = m.UNITS / "awg-stats.service"
        raw = f"Environment=AWG_STATS_DB={self.db}\nExecStart=/usr/bin/python3 {m.DEST}/awg_stats.py poll\n"
        unit.write_text(raw)
        with m.LOCK.open("a") as busy:
            fcntl.flock(busy, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.apply()
            self.assertFalse((m.DEST / ".state-v1").exists())
            self.assertTrue(self.db.is_file())
        self.fail = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.apply()
        self.assertEqual(m.az_paths.data(m.DEST), m.DEST)
        self.assertTrue(self.db.is_file())
        self.assertEqual((m.DEST / "bot.env").read_bytes(), old)
        self.assertEqual(unit.read_text(), raw)
        self.fail = False
        # A failure after deploy() has already verified the new bot must
        # still put the old tools and original unit back with the old files.
        with (patch.object(m.az_paths, "PROGRAM", m.DEST), patch.object(m.az_paths, "_active", return_value=set()),
              patch.object(m.az_paths, "_quiesce"), patch.object(m.az_paths, "_start",
                                                                  side_effect=[RuntimeError("resume failed"), None])):
            with self.assertRaisesRegex(RuntimeError, "resume failed"):
                self.apply()
        self.assertEqual(m.az_paths.data(m.DEST), m.DEST)
        self.assertEqual((m.DEST / "awg_stats.py").read_text(), "old stats")
        self.assertEqual(unit.read_text(), raw)
        self.assertEqual((m.DEST / "bot.env").read_bytes(), old)
        self.apply()
        state = self.r / "var/lib/az-hub/state"
        self.assertEqual((state / "bot.env").read_bytes(), old)
        self.assertIn(f"AWG_STATS_DB={state}/stats.db", unit.read_text())
        self.assert_standalone_stats()
        self.assertFalse(self.db.exists())
        with closing(sqlite3.connect(state / "stats.db")) as db:
            self.assertEqual(db.execute("SELECT rx_life,tx_life FROM totals").fetchall(), [(1234, 5678)])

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

    def test_rollback_keeps_existing_empty_dropin_directory(self):
        folder = m.UNITS / "az-hub-access.service.d"
        folder.mkdir()
        self.fail = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.apply(bot=True)
        self.assertTrue(folder.is_dir())
        self.assertEqual(list(folder.iterdir()), [])
        self.assertFalse((m.UNITS / "az-hub-access.boot.service.d").exists())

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


class StateReaders(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.code = self.root / "opt/antizapret-awg"
        self.code.mkdir(parents=True, mode=0o700)

    def test_readers_change_together(self):
        import client_endpoints
        import manage
        dest = self.root / "var/lib/az-hub/state"
        data = {"version": 1, "groups": {"g": {"speed": 8, "refs": ["vless:old"]}}}
        (self.code / "client-registry.json").write_text(json.dumps(data))
        rel = Path("clients/vpn/vpn-old-am.conf")
        (self.code / rel.parent).mkdir(parents=True)
        (self.code / rel).write_bytes(b"untouched")
        with patch.object(manage, "ETC", self.root / "etc/antizapret-vless"):
            for path in (self.code, dest, self.code):
                if path == dest:
                    m.az_paths.activate(self.code)
                elif m.az_paths.data(self.code) == dest:
                    m.az_paths.revert(self.code)
                self.assertEqual(manage.speed_refs(), {"vless:old"})
                with patch.object(manage.access, "project_access") as project:
                    manage.project_access({})
                    project.assert_called_once_with({}, path / "client-registry.json")
                self.assertEqual(client_endpoints.client_files(self.code, "vpn"), [path / rel])
                self.assertEqual((path / rel).read_bytes(), b"untouched")

    def test_old_db_environment_and_override(self):
        old = "/opt/antizapret-awg/stats.db"
        new = "/var/lib/az-hub/state/stats.db"
        for marker, env, expected in ((False, old, old), (True, old, new), (True, "/custom/db", "/custom/db")):
            with patch.dict(os.environ, AWG_STATS_DB=env), patch("os.path.isfile", return_value=marker):
                stats = runpy.run_path(str(m.ROOT / "overlay/bin/awg_stats.py"))
                self.assertEqual(stats["DB_PATH"], expected)
                self.assertEqual(stats["OVPN_EVENTS_DB"], new if marker else old)

    def test_only_active_known_readers_and_exact_rollback(self):
        folder = self.root / "opt/antizapret-vless/release-current"
        page = self.root / "opt/az-hub-page"
        for path in (self.root / "opt", folder.parent, folder, page):
            path.mkdir(exist_ok=True)
            path.chmod(0o755)
        link = folder.parent / "current"
        link.symlink_to(folder.name)
        # 1.5.1 imported az_share at exactly two sites. Newer readers also
        # import relay settings and cannot stand in for the old source.
        old_feed = readers.REGISTRY + b"""
def page_descriptions(data, registry=REGISTRY):
    return data

def share_worker(channel, standalone=False):
    if channel:
        sys.path.insert(0, str(REGISTRY.parent))
        import az_share
    if not standalone:
        sys.path.insert(0, str(REGISTRY.parent))
    import az_share
"""
        feed = old_feed.replace(readers.REGISTRY, readers.FEED).replace(b"str(REGISTRY.parent)", b"str(TOOLS)")
        manage = (m.ROOT / "vless/manage.py").read_bytes()
        # Only speed_refs and project_access had hardcoded paths in 1.5.1.
        # New UUID checks also use registry_path but never used the old path.
        old_manage = manage
        for assignment in (b"registry = ", b"path = "):
            expr = assignment + b"delivery.registry_path(ETC.parent.parent)"
            self.assertEqual(old_manage.count(expr), 1)
            old_manage = old_manage.replace(expr, assignment + readers.ACCESS)
        self.assertEqual(old_manage.count(readers.ACCESS), 2)
        old = {folder / "feed.py": old_feed, page / "feed.py": old_feed,
               folder / "manage.py": old_manage,
               page / "az_clients.py": readers.STORE + b"\ndef load(path):\n    return " + readers.EXPIRY + b"\n",
               page / "page_server.py": b"# server\n"}
        for p, contents in old.items():
            p.write_bytes(contents)
            p.chmod(0o644)
        with self.assertRaisesRegex(RuntimeError, "cancel"):
            with m.az_paths.upgrade(self.code):
                self.assertEqual((folder / "feed.py").read_bytes(), feed)
                self.assertEqual((folder / "manage.py").read_bytes(), manage)
                self.assertEqual((page / "feed.py").read_bytes(), feed)
                self.assertIn(b"root / STORE.parent", (page / "az_clients.py").read_bytes())
                self.assertEqual(readers.edits(self.root), [])
                raise RuntimeError("cancel")
        self.assertEqual({p: p.read_bytes() for p in old}, old)
        (folder / "feed.py").write_bytes(old_feed + b"\nsys.path.insert(0, str(REGISTRY.parent))\n")
        with self.assertRaises(ValueError):
            readers.edits(self.root)
        (folder / "feed.py").write_bytes(old_feed)
        link.unlink()
        link.symlink_to("../az-hub-page")
        with self.assertRaises(ValueError):
            readers.edits(self.root)


if __name__ == "__main__":
    unittest.main()
