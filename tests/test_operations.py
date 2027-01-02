"""Local aggregates, queue inspection and CI inventory. No live service or external client."""
from contextlib import closing
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tests"), str(ROOT/"overlay/bin")]
import az_access
import az_audit
import az_clients
import az_metrics as metrics
import az_schedule
import check_suites


class Metrics(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.root / metrics.DIRECTORY

    def test_histogram_rollover_and_no_secret(self):
        self.assertIn("пока нет", metrics.report(self.root))
        self.assertFalse(any(self.root.iterdir()))
        with patch.object(metrics.time, "time_ns", return_value=200000 * 10**9):
            for _ in range(19):
                self.assertTrue(metrics.record(self.root, "card", 43, "ok"))
            self.assertTrue(metrics.record(self.root, "card", 850, "error"))
            self.assertFalse(metrics.record(self.root, "secret-tag", 88, "ok"))
            self.assertFalse(metrics.record(self.root, "card", 88, "secret-tag"))
            self.assertEqual(metrics.totals(self.root)["card"], dict(count=20, average=83, p95=50, peak=850,
                                                                      errors=1, denied=0, deferred=0))
            with self.assertRaises(PermissionError):
                with az_audit.action(self.root, 12345678, "speed", "a"*20, value="secret-tag"):
                    raise PermissionError("secret-tag")
            self.assertEqual(metrics.totals(self.root)["action"]["denied"], 1)
        raw = (self.folder/"local.db").read_bytes()
        for value in (b"secret-tag", b"12345678", b"a"*20):
            self.assertNotIn(value, raw)
        self.assertEqual(self.folder.stat().st_mode & 0o777, 0o700)
        with patch.object(metrics.time, "time_ns", return_value=(200000+86401) * 10**9):
            self.assertEqual(metrics.totals(self.root), {})
            self.assertTrue(metrics.record(self.root, "access", 20, "ok"))
            with closing(sqlite3.connect(self.folder/"local.db")) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM samples").fetchone()[0], 1)

    def test_contention_and_untrusted_directories_do_not_change_operation(self):
        metrics.record(self.root, "card", 10, "ok")
        with closing(sqlite3.connect(self.folder/"local.db")) as db:
            db.execute("BEGIN EXCLUSIVE")
            self.assertFalse(metrics.record(self.root, "card", 20, "ok"))
            self.assertIn("временно недоступны", metrics.report(self.root))
            with self.assertRaisesRegex(ValueError, "original"):
                with metrics.measure(self.root, "restore"):
                    raise ValueError("original")
        self.folder.chmod(0o755)
        self.assertFalse(metrics.record(self.root, "card", 12, "ok"))
        self.folder.chmod(0o700)
        self.folder.rename(self.folder.with_name("untouched"))
        self.folder.symlink_to(self.folder.with_name("untouched"), target_is_directory=True)
        self.assertFalse(metrics.record(self.root, "card", 12, "ok"))
        self.assertIsNone(metrics.totals(self.root))

    def test_counts_only_scheduled_work_and_never_claims_jobs(self):
        schedules = az_schedule.Schedules(self.root/"var/lib/az-hub-schedules")
        with schedules.connect() as db:
            db.execute("INSERT INTO jobs VALUES ('report',42,'daily','private',0,'')")
            db.execute("INSERT INTO notice_queue VALUES (42,'boot','secret','private','abcdef',1)")
        before = schedules.path.read_bytes()
        self.assertEqual(metrics.backlog(self.root), (1, 1))
        text = metrics.report(self.root)
        self.assertIn("Уведомлений в очереди · 1", text)
        self.assertNotIn("private", text)
        self.assertEqual(before, schedules.path.read_bytes())

    def test_missing_proc_samples_and_normalized_load(self):
        folder = self.root / "proc"
        folder.mkdir()
        (folder/"stat").write_text("cpu 0 0\ncpu0 0\ncpu1 0\n")
        (folder/"loadavg").write_text("3.20 0.1 2.00 2/80 999")
        (folder/"meminfo").write_text("MemTotal: 10000 kB\nMemAvailable: 600 kB\n")
        self.assertEqual(metrics.pressure(self.root), {"cpu":160, "ram":94})
        (folder/"loadavg").write_text("nan")
        (folder/"meminfo").write_text("MemTotal: 100 kB")
        self.assertEqual(metrics.pressure(self.root), {})

    def test_deferral_is_separate_from_failures_and_retries(self):
        report = dict(pending=["opaque"], waiting_since=50, speed_warnings=[az_clients.SPEED_BUSY])
        with patch.object(az_access, "_scheduled_sync", side_effect=[report, dict(errors=["secret"]), OSError]):
            self.assertIs(az_access.scheduled_sync(self.root, None), report)
            az_access.scheduled_sync(self.root, None)
            with self.assertRaises(OSError):
                az_access.scheduled_sync(self.root, None)
        data = metrics.totals(self.root)["access"]
        self.assertEqual((data["count"], data["deferred"], data["errors"]), (3, 3, 2))

    def test_repeated_guide_visits_cannot_evict_admin_history(self):
        key = "a"*20
        with az_audit.console(self.root, "speed", key, "12"):
            pass
        with patch.object(az_audit, "LIMIT", 110):
            for i in range(123):
                az_audit.guide(self.root, key, "guide-save" if i%2 else "guide-forget")
        rows = az_audit.entries(self.root, key, 0, 200)
        self.assertEqual(len(rows), 101)
        self.assertEqual(rows[-1][2], "speed")
        self.assertIsNone(az_audit.page(self.root, 0, key)["rows"][0][1])
        with patch("builtins.print") as output:
            az_schedule.main(["--audit", "--card", key], self.root)
        self.assertIn("Клиент · Помощник", output.call_args_list[0].args[0])
        self.assertIn("CLI", output.call_args_list[-1].args[0])
        with az_audit.database(self.root) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM action_cards").fetchone()[0], 101)


class Inventory(unittest.TestCase):
    def test_empty_missing_summary_and_all_skipped(self):
        for output in ("", "OK", "Ran 0 tests in 0s\nOK", "Ran 2 tests in 3s\nOK (skipped=2)"):
            with self.assertRaises(ValueError):
                check_suites.check_result("test_sample.py", output)
        check_suites.check_result("test_sample.py", "Ran 1 test in 0.1s\nOK")
        with self.assertRaises(ValueError):
            check_suites.check_result("test_junk_range.py", "ВСЁ ЗЕЛЁНОЕ")
        with self.assertRaises(ValueError):
            check_suites.check_result("test_awg_only.py", "Ran 6 tests in 1.0s\nOK")

    def test_comments_and_printed_paths_never_count(self):
        text = '# run "x" bash tests/test_a.sh\necho "run y"\nrun "works" "$PY" -u tests/test_b.py'
        self.assertEqual(check_suites.launches(text), {"tests/test_b.py"})
        with self.assertRaises(ValueError):
            check_suites.launches(text+"\n"+text)
        steps = check_suites.workflow("  - name: bash tests/run.sh\n    # run: bash tests/run.sh\n    run: echo ok")
        self.assertEqual(list(steps), ["echo ok"])
        with self.assertRaises(ValueError):
            check_suites.network_lab("print('tests/vless_calls.py')")

    def test_no_orphans_and_workflow_removal(self):
        self.assertGreater(check_suites.inventory(ROOT), 0)
        original = Path.read_text
        for match, command in (("ci.yml", "bash tests/run.sh"), ("run.sh", "tests/test_workflows.py"),
                               ("run.py", "tests/vless_calls.py"), ("runtime122.py", "test_dialog_storage.py")):
            def modified(p, *args, name=match, remove=command, **kwargs):
                text = original(p, *args, **kwargs)
                return text.replace(remove, "orphan.py") if p.name == name else text
            with patch.object(Path, "read_text", modified), self.assertRaises(ValueError):
                check_suites.inventory(ROOT)


if __name__ == "__main__":
    unittest.main()
