"""Local UAPI startup, server statistics and obfuscation CLI error paths."""
from contextlib import redirect_stderr, redirect_stdout
import importlib
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch

OVERLAY = Path(__file__).resolve().parents[1] / "overlay"
sys.path.insert(0, str(OVERLAY / "bin"))
stats = importlib.import_module("awg_stats")
uapi = importlib.import_module("awg3-uapi")


class UapiWait(unittest.TestCase):
    def test_wait_for_missing_then_refused_then_ready_socket(self):
        with tempfile.TemporaryDirectory() as root, patch.object(uapi, "RUN_DIRS", (root,)), \
                patch.object(uapi, "time") as clock, patch.object(uapi, "socket") as ipc, \
                redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            path = Path(root) / "test.sock"
            with self.assertRaises(SystemExit) as missing:
                uapi.cmd_get("test")
            self.assertIn(f"нет UAPI-сокета {path}", str(missing.exception))
            clock.time.side_effect = [0, 0, 0.25, 0.5]
            clock.sleep.side_effect = lambda _: path.touch()
            sock = ipc.socket.return_value
            sock.connect.side_effect = [ConnectionRefusedError(), None]
            sock.recv.return_value = b"private_key=secret\nerrno=0\n\n"
            self.assertEqual(uapi.cmd_wait("test", 1), 0)
            self.assertEqual(clock.sleep.call_args_list, [call(0.25), call(0.25)])
            sock.sendall.assert_called_once_with(b"get=1\n\n")
            self.assertEqual(sock.close.call_count, 2)
            self.assertEqual(out.getvalue() + err.getvalue(), "")

    def test_wait_requires_a_complete_success_reply(self):
        incomplete = ("", "private_key=secret\n", "errno=0\n", "errno=1\n\n", "not_errno=0\n\n")
        with patch.object(uapi, "time") as clock, patch.object(uapi, "talk") as talk, \
                redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            clock.time.side_effect = [0, 0, 0.25, 0.5, 0.75, 1, 1.25]
            talk.side_effect = [*incomplete, "errno=0\n\n"]
            self.assertEqual(uapi.cmd_wait("test", 2), 0)
            self.assertEqual(clock.sleep.call_args_list, [call(0.25)] * len(incomplete))
            self.assertEqual(out.getvalue() + err.getvalue(), "")

    def test_timeout_keeps_cli_message_and_unexpected_failure_is_redacted(self):
        with patch.object(uapi, "time") as clock, patch.object(uapi, "talk") as talk:
            clock.time.side_effect = [0, 0, 1, 0, 0]
            talk.side_effect = [TimeoutError("secret"), RuntimeError("secret")]
            with self.assertRaises(SystemExit) as timeout:
                uapi.cmd_wait("test", 1.0)
            self.assertEqual(str(timeout.exception), "[awg3-uapi] test: UAPI-сокет не появился за 1.0s")
            with self.assertRaises(SystemExit) as failed:
                uapi.cmd_wait("test", 1.0)
            self.assertIn("RuntimeError", str(failed.exception))
            self.assertNotIn("secret", str(failed.exception))
            clock.sleep.assert_called_once_with(0.25)


class ServerLoad(unittest.TestCase):
    def test_cli_and_telegram_keep_other_metrics_when_load_is_unavailable(self):
        view = Mock()
        with tempfile.TemporaryDirectory() as root, \
                patch.multiple(stats, DB_PATH=str(Path(root) / "stats.db"), _cpu_pct=Mock(return_value=12.5),
                               _mem=Mock(return_value=(4096, 1024)), _uptime=Mock(return_value="1д"),
                               load_names=Mock(return_value={}), telegram_inventory=Mock(return_value=(None, []))), \
                patch.object(stats, "open", create=True) as proc:
            for error in (None, PermissionError("secret"), UnicodeError("secret"), RuntimeError("secret")):
                with self.subTest(error=type(error).__name__), redirect_stderr(StringIO()) as err:
                    proc.side_effect = error
                    proc.return_value.__enter__.return_value.read.return_value = "0.10 0.20 0.30 1/100 42\n"
                    load = "?" if error else "0.10 / 0.20 / 0.30"
                    text = stats.server_info()
                    self.assertIn("CPU 12.5% · RAM 25%", text)
                    self.assertIn(f"Load avg: {load}\n", text)
                    stats.server_info(view=view)
                    self.assertEqual(view.server.call_args.args[4], load)
                    if isinstance(error, RuntimeError):
                        self.assertIn("RuntimeError", err.getvalue())
                        self.assertNotIn("secret", err.getvalue())
                    else:
                        self.assertEqual(err.getvalue(), "")


class GeneratorPipe(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX EPIPE")
    def test_closed_pipe_is_quiet_for_buffered_and_unbuffered_output(self):
        for script in ("awg_obfuscate.py", "awg3_obfuscate.py"):
            for flags in ("-IB", "-IBu"):
                with self.subTest(script=script, flags=flags):
                    reader, writer = os.pipe()
                    os.close(reader)
                    with os.fdopen(writer, "wb") as out:
                        proc = subprocess.run(
                            [sys.executable, flags, OVERLAY / "obfuscation" / script, "--format", "env"],
                            stdout=out, stderr=subprocess.PIPE, timeout=10)
                    self.assertEqual((proc.returncode, proc.stderr), (0, b""))


if __name__ == "__main__":
    unittest.main()
