"""Exercise bot retention in a private tree with simulated systemd mounts."""
import fcntl
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_bot_envs as gc
import az_bot_runtime as runtime


class Cleanup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dest = self.root / "installed"
        self.parent = self.dest / "bot-envs"
        self.parent.mkdir(parents=True, mode=0o700)
        self.unit = self.root / "awg-bot.service"
        self.proc = self.root / "proc"
        self.tree = self.proc / "12/root/run/az-hub-frontend"
        self.tree.parent.mkdir(parents=True)
        self.mounts = self.proc / "self/mountinfo"
        self.mounts.parent.mkdir()
        self.mounts.touch()
        self.backups = self.root / "backups"
        self.mock(gc, "JOURNALS", (self.root,))
        self.mock(runtime, "account", lambda: None)
        self.pid = self.mock(runtime.sp, "check_output", return_value="12")
        # Only the service namespace sees the nested venv bind.
        samefile = Path.samefile
        self.mock(Path, "samefile", lambda a, b: samefile(a, self.venv if b == self.tree / "venv" else b))

    def mock(self, *args, **kwargs):
        p = patch.object(*args, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def install(self, version, env=None, verify=True):
        env = version if env is None else env
        venv = self.parent / f"cpython-312-{env:064x}-isolated"
        (venv / "bin").mkdir(parents=True, exist_ok=True)
        python = venv / "bin/python"
        python.touch()
        (venv / "pyvenv.cfg").touch()
        edits = [(self.dest / "bot/awg_bot.py", str(version).encode(), 0o644)]
        edits += runtime.deployment(self.dest, self.root, edits, python)
        self.unit.write_bytes(next(data for p, data, _ in edits if p == self.unit))
        code = self.parent / runtime.frontend(self.dest, edits)
        self.venv = venv
        self.tree.unlink(missing_ok=True)
        self.tree.symlink_to(code)
        if verify:
            runtime.verify_frontend(self.dest, edits, self.proc)
        return code, venv

    def collect(self):
        return gc.collect(self.dest, self.unit, self.backups, self.proc)

    def test_retention_reuse_and_rollback(self):
        a = self.install(1)
        self.collect()
        b = self.install(2)
        self.collect()
        c = self.install(3)
        self.collect()
        for _ in range(2):
            self.install(1)
            self.assertEqual(self.collect(), 0)
        d = self.install(4)
        self.assertEqual(self.collect(), 2)
        self.assertTrue(all(p.exists() for p in (*a, *c, *d)))
        self.assertFalse(any(p.exists() for p in b))
        self.assertEqual(self.collect(), 0)

    def test_shared_runtime_and_pinned_backup(self):
        old = self.install(1, 1)
        saved = self.backups / "saved" / self.unit.relative_to("/")
        saved.parent.mkdir(parents=True)
        saved.write_bytes(self.unit.read_bytes())
        self.collect()
        shared = self.install(2, 1)
        for version in (3, 4, 5):
            self.install(version, 1)
            self.collect()
        self.assertTrue(all(p.exists() for p in old))
        self.assertFalse(shared[0].exists())
        self.assertTrue(shared[1].exists())

    def test_two_distinct_working_runtimes_even_when_code_changes(self):
        for version in (1, 2, 3):
            _, venv = self.install(version)
            self.collect()
        for version in (4, 5, 6):
            self.install(version, 1)
            self.collect()
        self.assertTrue(venv.is_dir())
        self.assertEqual(len(list(self.parent.glob("cpython-*"))), 3)
        self.assertEqual(len(list(self.parent.glob("frontend-*"))), 3)

    def test_env_pin_and_nonfatal_failure(self):
        old = self.install(1)
        self.collect()
        (self.dest / "bot.env").write_text(f"AWG_VENV_PY={old[1]}/bin/python")
        for version in (2, 3):
            self.install(version)
            self.collect()
        self.install(4)
        with patch.object(gc.shutil, "rmtree", side_effect=OSError("busy"), avoids_symlink_attacks=True):
            self.assertEqual(self.collect(), 0)
        self.install(4)
        self.assertEqual(self.collect(), 1)
        self.assertTrue(old[1].exists())

    def test_failed_or_uncommitted_update(self):
        for version in range(1, 4):
            self.install(version)
            self.collect()
        self.install(4, verify=False)
        self.assertEqual(self.collect(), 0)
        self.install(4)
        for marker in ("pending.json", "manual"):
            (self.root / marker).touch()
            self.assertEqual(self.collect(), 0)
            (self.root / marker).unlink()
        for name in (".stage.lock", ".install.lock"):
            with (self.parent / name).open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_SH)
                self.assertEqual(self.collect(), 0)
        self.pid.side_effect = ["12", "13"]
        self.assertEqual(self.collect(), 0)
        self.pid.side_effect = None
        self.assertEqual(self.collect(), 2)

    def test_unexpected_mount_history_or_service(self):
        old, _ = self.install(1)
        for version in (2, 3, 4):
            code, _ = self.install(version)
        self.tree.unlink()
        self.tree.symlink_to(old)
        self.assertEqual(self.collect(), 0)
        self.tree.unlink()
        self.tree.symlink_to(code)
        service = self.unit.read_bytes()
        self.unit.write_bytes(service + b"# changed")
        self.assertEqual(self.collect(), 0)
        self.unit.write_bytes(service)
        (self.parent / gc.HISTORY).write_text(json.dumps({"pairs": [["bad"]], "runtimes": []}))
        self.assertEqual(self.collect(), 0)
        self.assertTrue(old.exists())

    def test_migration_protect_previous_unknown_and_mount(self):
        old = self.install(1)
        mounted = self.install(2)
        self.install(3)
        self.install(4)
        self.assertEqual(self.collect(), 0)
        self.install(5)
        self.assertEqual(self.collect(), 0)
        self.install(1)
        self.install(6)
        self.mounts.write_text(f"1 0 0:1 / {mounted[0]}/bot rw - tmpfs none rw")
        alien = self.parent / ("frontend-" + "f"*64)
        alien.mkdir()
        link = self.parent / ("frontend-" + "e"*64)
        link.symlink_to(old[0])
        legacy = self.parent / ("cpython-311-" + "d"*64)
        legacy.mkdir()
        self.assertGreater(self.collect(), 0)
        for path in (*old, mounted[0], alien, link, legacy):
            self.assertTrue(path.exists())


if __name__ == "__main__":
    unittest.main()
