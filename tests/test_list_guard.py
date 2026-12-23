"""Local generation and failure tests. Neither curl nor the real resolver is used."""
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_base_update as base
import az_job_limits as jobs
import az_list_guard as guard


REQUESTS = r"""
source ../setup
printf 'download/bol-van-domain.txt\0https://first.test/list\0'
printf 'download/antifilter-download-domain.txt\0https://second.test/list\0'
printf 'download/include-hosts.txt\0https://third.test/list\0'
"""


class Lists(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.home = self.root / base.AZ
        self.live = self.home / "download"
        self.live.mkdir(parents=True)
        (self.home / "client.sh").write_bytes(b"client")
        (self.home / "setup").write_bytes(b"RECONNECT_WARP=y\n")
        base.register(self.root, "install")
        self.extra = self.live / guard.EXTRA
        self.extra.write_bytes(b"old.example\n")
        self.first = self.live / "bol-van-domain.txt"
        self.first.write_bytes(b"before.example\n")
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(self.home)

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.live.iterdir() if not p.is_symlink()}

    def run_lists(self, fail="", body=b"prefix.example", code=28, status=b"200", args=(), script=REQUESTS):
        run = subprocess.run
        attempts = []

        def fake(cmd, **kwargs):
            if cmd[0] == "/bin/bash":
                return run(cmd, **kwargs)
            self.assertEqual(cmd[0], "/usr/bin/curl")
            dst = Path(cmd[cmd.index("-o") + 1])
            self.assertNotEqual(dst.parent, self.live)
            attempts.append(dst.name)
            if dst.name == fail:
                dst.write_bytes(body)
                return subprocess.CompletedProcess(cmd, code, stdout=status)
            dst.write_bytes(b"192.0.2.0/24\n" if dst.name.endswith("-ips.txt") else b"new.example\n")
            return subprocess.CompletedProcess(cmd, 0, stdout=b"200")

        with patch.object(guard.subprocess, "run", side_effect=fake):
            guard.refresh(script, list(args))
        return attempts

    def test_partial_optional_source_uses_previous_complete_file(self):
        self.extra.with_suffix(".txt.tmp").write_bytes(b"partial")
        with patch("builtins.print") as messages:
            requests = self.run_lists(guard.EXTRA)
        self.assertEqual(requests.count(guard.EXTRA), 2)
        self.assertIn("AZ_LIST_CACHED:", str(messages.call_args_list))
        self.assertEqual(self.extra.read_bytes(), b"old.example\n")
        self.assertEqual(self.first.read_bytes(), b"new.example\n")
        self.assertEqual(len(self.snapshot()), 3)
        self.assertFalse(list(self.home.glob(".az-lists-*")))

    def test_http1_retry_replaces_the_partial_file_with_new_input(self):
        work = self.home / "staging"
        work.mkdir()
        target = work / guard.EXTRA

        def fake(cmd, **kwargs):
            self.assertEqual(cmd[-1], "https://example.test/hosts")
            if "--http1.1" not in cmd:
                target.write_bytes(b"partial.example\n")
                return subprocess.CompletedProcess(cmd, 28, stdout=b"200")
            self.assertFalse(target.exists())
            target.write_bytes(b"complete.example\n")
            return subprocess.CompletedProcess(cmd, 0, stdout=b"200")

        with patch.object(guard.subprocess, "run", side_effect=fake) as run, patch("builtins.print") as messages:
            guard.load(target, self.extra, "https://example.test/hosts")
        self.assertEqual(run.call_count, 2)
        self.assertNotIn("AZ_LIST_CACHED:", str(messages.call_args_list))
        self.assertEqual(target.read_bytes(), b"complete.example\n")
        self.assertEqual(self.extra.read_bytes(), b"old.example\n")

    def test_missing_optional_cache_and_malformed_required_sources_do_not_publish(self):
        self.extra.unlink()
        before = self.snapshot()
        for fail, body, code, status in (
                (guard.EXTRA, b"incomplete", 28, b"200"),
                ("include-hosts.txt", b"unfinished", 18, b"200"),
                ("include-hosts.txt", b"", 0, b"200"),
                ("include-hosts.txt", b"<html>not a list", 0, b"200"),
                ("include-hosts.txt", b"Bad Gateway\n", 0, b"200"),
                ("include-hosts.txt", b"real.example\n", 0, b"206")):
            with self.subTest(fail=fail, status=status), self.assertRaises(ValueError):
                self.run_lists(fail, body, code, status)
            self.assertEqual(self.snapshot(), before)
            self.assertFalse(list(self.home.glob(".az-lists-*")))

    def test_adblock_headers_and_cidr_validation(self):
        rules = self.live / "adguard.txt"
        rules.write_bytes(b"[Adblock Plus 2.0]\n! example\n||example.org^\n")
        self.assertTrue(guard.valid(rules))
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.run_lists("new-ips.txt", b"# ignored.example\nno.network\n", 0, args=["ip"],
                           script=r"printf 'download/new-ips.txt\0https://one.test/ips\0'")
        self.assertEqual(self.snapshot(), before)

    def test_suspicious_short_response_and_bad_cache(self):
        content = b"old.example\n" * 10000
        self.extra.write_bytes(content)
        self.run_lists(guard.EXTRA, b"one.example\n", 0)
        self.assertEqual(self.extra.read_bytes(), content)
        self.extra.write_bytes(b"<html>not a list")
        with self.assertRaises(ValueError):
            self.run_lists(guard.EXTRA)

    def test_partial_refresh_retains_unrequested_inputs(self):
        other = self.live / "network-ips.txt"
        other.write_bytes(b"192.0.2.0/24\n")
        self.run_lists(args=["hosts"])
        self.assertEqual(other.read_bytes(), b"192.0.2.0/24\n")
        self.run_lists(args=["ip"], script=r"printf 'download/new-ips.txt\0https://one.test/ips\0'")
        self.assertEqual(self.extra.read_bytes(), b"new.example\n")
        self.assertFalse(other.exists())

    def test_install_proof_lock_symlinks_and_exchange_failure(self):
        before = self.snapshot()
        for origin in ("adopt", "install"):
            base.register(self.root, origin)
            if origin == "adopt":
                with self.assertRaises(ValueError):
                    self.run_lists()
        lock = os.open(self.home, os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):
                self.run_lists()
        finally:
            os.close(lock)
        with patch.object(guard.ctypes, "CDLL") as lib, self.assertRaises(OSError):
            lib.return_value.renameat2.return_value = -1
            self.run_lists()
        self.assertEqual(self.snapshot(), before)
        self.extra.unlink()
        self.extra.symlink_to(self.first)
        with self.assertRaises(ValueError):
            self.run_lists(guard.EXTRA)
        self.assertTrue(self.extra.is_symlink())
        self.assertEqual(self.first.read_bytes(), b"before.example\n")

    def test_summary_never_passes_download_details(self):
        self.assertEqual(jobs.list_outcome(0, b"AZ_LIST_CACHED: secret"), {"ok": True, "cached": True})
        self.assertEqual(jobs.list_outcome(1, b"AZ_LIST_FAILED: secret"), {"ok": False, "download_failed": True})
        self.assertEqual(jobs.list_outcome(2, b"AZ_LIST_CACHED: secret"), {"ok": False})


if __name__ == "__main__":
    unittest.main()
