"""RPZ staging, activation handshake and rollback without a live resolver."""
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_dns_guard as guard
import az_job_limits as jobs


class DnsGuard(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name).resolve()
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(home)
        self.live = home / "resolver"
        self.work = self.live / ".az-rpz-1234"
        self.work.mkdir(parents=True)
        self.enterContext(patch.object(guard, "KNOT", self.live))
        self.result = home / "result"
        self.result.mkdir()
        for zone in guard.ZONES:
            name = zone + ".rpz"
            (self.result / name).write_bytes(b"old")
            (self.live / name).write_bytes(b"old")
            (self.live / name).chmod(0o640)
        self.output = self.enterContext(patch("sys.stdout", new_callable=io.StringIO))
        self.before = self.snapshot()

    def snapshot(self):
        return {p.name: (p.read_bytes(), p.stat().st_mode, p.stat().st_gid) for p in self.live.glob("*.rpz")}

    def change(self, *zones):
        for zone in zones:
            (self.result / (zone + ".rpz")).write_bytes(b"new")

    @unittest.skipUnless(shutil.which("luajit"), "requires LuaJIT")
    def test_resolver_yields_on_elapsed_time_and_record_budget(self):
        # Use the same single-line form sent through the Knot control socket.
        program = """
        local t, turns = 0, 0
        local function sleep(delay)
            assert(delay == 0.001)
            turns = turns + 1
            t = t + 0.1
        end
        for _, available in ipairs({true, false}) do
            turns = 0
            package.loaded.cqueues = {sleep=sleep, monotime=available and function() return t end}
        """ + guard.PACE + """
            pace(128, 1024)
            assert(turns == 0)
            t = t + 0.010
            pace(256, 1024)
            assert(turns == (available and 1 or 0))
            pace(384, 1024)
            assert(turns == (available and 1 or 0))
            pace(1024, 1024)
            pace(4096, 4096)
            assert(turns == (available and 3 or 2))
        end
        """
        for script in (guard.ARM, guard.CHECK):
            self.assertIn(guard.PACE, script)
        subprocess.run(["luajit", "-"], input=" ".join(program.splitlines()), text=True, check=True, timeout=5)

    @unittest.skipUnless(shutil.which("luajit"), "requires LuaJIT")
    def test_large_rules_preserve_exact_wildcard_and_native_overrides(self):
        program = guard.RULES + r"""
        local a, b = '\1a\3net\0', '\1b\3net\0'
        local wildcard = '\1*\3net\0'
        local child = '\1x' .. a
        local function lookup(rules, label)
            local rule = rules[label]
            while rule == nil and #label > 0 do
                label = string.sub(label, string.byte(label) + 2)
                rule = rules['\1*' .. label]
            end
            return rule
        end
        for _, count in ipairs({0, 65536, 65537, 1000000}) do
            local rules = new_rules(count)
            assert((getmetatable(rules) ~= nil) == (count > 65536))
            rules[a], rules[b], rules[wildcard] = 'deny', 'pass', 'proxy'
            collectgarbage()
            assert(lookup(rules, a) == 'deny' and lookup(rules, b) == 'pass')
            assert(lookup(rules, child) == 'proxy' and lookup(rules, '\1a\3org\0') == nil)
            rules[a] = 'custom'
            assert(lookup(rules, a) == 'custom' and lookup(rules, b) == 'pass')
        end
        """
        self.assertIn(guard.RULES, guard.ARM)
        subprocess.run(["luajit", "-"], input=" ".join(program.splitlines()), text=True, check=True, timeout=5)

    def test_unchanged_files_are_not_reloaded(self):
        with patch.object(guard, "control", side_effect=AssertionError):
            guard.refresh(self.work, False)
        self.assertEqual(self.snapshot(), self.before)

    def test_validate_entire_batch_before_rename(self):
        self.change("deny", "proxy")
        with patch.object(guard, "validate", side_effect=["Y100", guard.Unavailable()]), \
                patch.object(guard, "publish", side_effect=AssertionError), \
                patch.object(guard, "clear_cache", side_effect=AssertionError), self.assertRaises(guard.Unavailable):
            guard.refresh(self.work, True)
        self.assertEqual(self.snapshot(), self.before)

    def test_wait_for_reader_before_rename_and_before_cache(self):
        self.change("proxy")
        target = self.live / "proxy.rpz"
        steps = []

        def observe(instance, token, expected="ready"):
            steps.append((instance, expected, target.read_bytes()))

        with patch.object(guard, "validate", return_value="Y42"), \
                patch.object(guard, "start", return_value="job") as start, \
                patch.object(guard, "wait", side_effect=observe), \
                patch.object(guard, "clear_cache", side_effect=lambda: steps.append("cache")):
            guard.refresh(self.work, True)
        self.assertEqual(steps, [(1, "armed", b"old"), (1, "ready", b"new"), "cache"])
        self.assertEqual(target.stat().st_mode & 0o777, 0o640)
        self.assertIn(".az-rpz-1234/proxy.rpz", start.call_args.args[1])
        self.assertNotIn("RECORDS", start.call_args.args[1])

    def test_build_failure_leaves_live_inode(self):
        self.change("deny")
        target = self.live / "deny.rpz"
        inode = target.stat().st_ino
        with patch.object(guard, "validate", return_value="N1"), \
                patch.object(guard, "start", return_value="job"), \
                patch.object(guard, "wait", side_effect=guard.Unavailable()), self.assertRaises(guard.Unavailable):
            guard.refresh(self.work, True)
        self.assertEqual(target.stat().st_ino, inode)
        self.assertEqual(self.snapshot(), self.before)

    def test_missing_second_ack_restores_both_in_reverse(self):
        self.change("deny", "deny3")
        with patch.object(guard, "validate", return_value="Y1"), \
                patch.object(guard, "start", return_value="job") as start, \
                patch.object(guard, "wait", side_effect=[None, None, None, guard.Unavailable(),
                                                       None, None, None, None]), \
                patch.object(guard, "clear_cache", side_effect=AssertionError), self.assertRaises(guard.Unavailable):
            guard.refresh(self.work, True)
        self.assertEqual([call.args[0] for call in start.call_args_list], [1, 3, 3, 1])
        self.assertEqual(self.snapshot(), self.before)

    def test_cache_error_restores_content_and_metadata(self):
        self.change("proxy", "warp2")
        with patch.object(guard, "validate", return_value="N2"), \
                patch.object(guard, "start", return_value="job"), patch.object(guard, "wait"), \
                patch.object(guard, "clear_cache", side_effect=OSError()), self.assertRaises(OSError):
            guard.refresh(self.work, True)
        self.assertEqual(self.snapshot(), self.before)

    def test_unavailable_rollback_preserves_backup_without_unwatched_reload(self):
        self.change("deny")
        with patch.object(guard, "validate", side_effect=["Y2", guard.Unavailable()]), \
                patch.object(guard, "start", return_value="job"), patch.object(guard, "wait"), \
                patch.object(guard, "clear_cache", side_effect=OSError()), \
                patch("sys.stderr", new_callable=io.StringIO) as err, self.assertRaises(OSError):
            guard.refresh(self.work, True)
        self.assertIn("откат deny.rpz", err.getvalue())
        self.assertEqual((self.live / ".az-rpz-1234-deny.rpz.old").read_bytes(), b"old")

    def test_concurrent_replacement_not_overwritten(self):
        self.change("proxy")
        target = self.live / "proxy.rpz"

        def changed(*args):
            target.write_bytes(b"concurrent")

        with patch.object(guard, "validate", return_value="Y1"), \
                patch.object(guard, "start", return_value="job"), \
                patch.object(guard, "wait", side_effect=changed), self.assertRaises(guard.Unavailable):
            guard.refresh(self.work, False)
        self.assertEqual(target.read_bytes(), b"concurrent")

    def test_paths_and_metadata(self):
        with patch.object(guard, "control", side_effect=AssertionError):
            for name in ("bad'.rpz", "deny3.rpz", "../deny.rpz"):
                with self.assertRaises(guard.Unavailable):
                    guard.validate("deny", self.work / name)
            with self.assertRaises(guard.Unavailable):
                guard.publish("deny", self.work / "deny.rpz", "Y1()", ())
            path = self.result / "deny.rpz"
            path.chmod(0o666)
            with self.assertRaises(guard.Unavailable):
                guard.refresh(self.work, False)
            path.unlink()
            path.symlink_to(self.live / path.name)
            with self.assertRaises(guard.Unavailable):
                guard.refresh(self.work, False)

    def test_only_warp2_can_be_empty(self):
        with patch.object(guard, "control", return_value="Y0"), \
                patch.object(guard, "start", return_value="job"), patch.object(guard, "wait"):
            with self.assertRaises(guard.Unavailable):
                guard.validate("deny", self.work / "deny.rpz")
            self.assertEqual(guard.validate("warp2", self.work / "warp2.rpz"), "Y0")

    def test_fail_closed_on_lost_or_expired_job(self):
        for result in ("lost", "failed", "expired", "ready", "unknown"):
            with patch.object(guard, "control", return_value=result), self.assertRaises(guard.Unavailable):
                guard.wait(1, "job", "armed")
        with patch.object(guard.time, "monotonic", side_effect=[0, 0, 121]), \
                patch.object(guard.time, "sleep"), patch.object(guard, "control", return_value="checking"), \
                self.assertRaises(guard.Unavailable):
            guard.wait(1, "job")
        with patch.object(guard, "control", return_value="another"), self.assertRaises(guard.Unavailable):
            guard.start(1, "TOKEN")

    def test_cache_counts_and_private_errors(self):
        with patch.object(guard, "control", side_effect=["0", "14", "nil"]), self.assertRaises(guard.Unavailable):
            guard.clear_cache()
        self.assertEqual(len(self.output.getvalue().splitlines()), 2)
        with patch.object(guard, "locked", side_effect=OSError("private.test")), self.assertRaises(SystemExit) as exc:
            guard.main("y")
        self.assertNotIn("private.test", str(exc.exception))
        self.assertEqual(jobs.list_outcome(1, str(exc.exception).encode()), {"ok": False, "dns_failed": True})

    def test_control_only_accepts_complete_single_replies(self):
        with patch.object(guard.socket, "socket") as create:
            conn = create.return_value.__enter__.return_value
            stream = conn.makefile.return_value.__enter__.return_value
            stream.read.return_value = b"> ready\n> "
            self.assertEqual(guard.control(2, "return\n'ready'"), "ready")
            conn.connect.assert_called_once_with("/run/knot-resolver/control/2")
            conn.sendall.assert_called_once_with(b"return 'ready'\n")
            for response in (b"", b"> 0", b"> nil\n> 0\n> ", b"> private.test\n> "):
                stream.read.return_value = response
                with self.assertRaises(guard.Unavailable) as exc:
                    guard.control(1, "return 0")
                self.assertNotIn("private.test", str(exc.exception))

    def test_guard_requires_install_receipt_and_exclusive_lock(self):
        home = Path.cwd()
        proof = Path(".az-hub-managed")
        with patch.object(guard, "Path", return_value=home) as paths:
            paths.cwd.return_value = home
            for value in (f"{home.stat().st_ino} adopt", "0 install"):
                proof.write_text(f"AZ Hub v1 {value}\n")
                with self.assertRaisesRegex(guard.Unavailable, "не подтверждена установка"), guard.locked():
                    self.fail("unexpected authority")
            proof.write_text(f"AZ Hub v1 {home.stat().st_ino} install\n")
            with guard.locked(), self.assertRaises(BlockingIOError), guard.locked():
                self.fail("double lock")
        self.assertEqual(self.before, self.snapshot())


if __name__ == "__main__":
    unittest.main()
