"""Guest telemetry must never forward private logs or change step status."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from recovery_vm import progress


class Progress(unittest.TestCase):
    def test_only_known_labels_and_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "wizard-base.log").write_bytes(b"fixture-password")
            (root / "unrelated.log").write_bytes(b"private")
            for pid, name in enumerate(("apt-get", "unknown-private", "apt-get")):
                folder = root / str(pid)
                folder.mkdir()
                (folder / "comm").write_text(name + "\n")
                (folder / "cmdline").write_text("private argument")
            message = progress.activity("base", root, root)
            self.assertRegex(message, r"^wizard-base\.log 16 bytes, last write \d+s ago \| guest processes: apt-get$")
            self.assertEqual(progress.activity("compare", root, root), "guest processes: apt-get")

    def test_heartbeat_and_exit_status(self):
        for status, expected in ((0, 0), (17, 17), (-9, 137)):
            out = io.StringIO()
            with patch.object(subprocess, "Popen") as popen, redirect_stdout(out):
                child = popen.return_value.__enter__.return_value
                child.wait.side_effect = [subprocess.TimeoutExpired("private", 60), status]
                with patch.object(progress, "activity", return_value="apt-get"):
                    result = progress.monitor("source", "base", ["private"])
            self.assertEqual(result, expected)
            child.wait.assert_called_with(timeout=60)
            self.assertIn("source: base", out.getvalue())
            self.assertIn("apt-get", out.getvalue())
            self.assertIn("failed" if status else "done", out.getvalue())
            self.assertNotIn("private", out.getvalue())


if __name__ == "__main__":
    unittest.main()
