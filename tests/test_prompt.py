"""Exercise the actual installer in a terminal without kernel UTF-8 erase."""
import os
from pathlib import Path
import pty
import select
import subprocess
import tempfile
import termios
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Prompt(unittest.TestCase):
    def run_prompt(self, keys, expected, rc=0, confirm=True):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        saved = termios.tcgetattr(slave)
        saved[0] &= ~0x4000  # Linux IUTF8
        termios.tcsetattr(slave, termios.TCSANOW, saved)
        snippet = (ROOT / "install.sh").read_text()
        snippet = snippet[snippet.index("has_tty() {"):snippet.index("ask_pick() {")]
        command = ('if ask_yn "Вопрос?" n; then echo yes; else echo no; fi'
                   if confirm else 'read_choice item 3 || exit 2; echo "$item"')
        with subprocess.Popen(["bash", "-c", 'REPO_DIR=$PWD\n' + snippet + command],
                              cwd=ROOT, stdin=slave, stderr=slave, stdout=subprocess.PIPE,
                              start_new_session=True) as proc:
            try:
                self.assertTrue(select.select([master], [], [], 5)[0])
                self.assertIn(b"\033[7m", os.read(master, 2048))
                os.write(master, keys.encode())
                output = proc.communicate(timeout=5)[0]
                self.assertEqual(proc.returncode, rc)
                self.assertEqual(output.decode().strip(), expected)
                self.assertEqual(termios.tcgetattr(slave), saved)
            finally:
                if proc.poll() is None:
                    os.write(master, b"\x04\n")
                    proc.kill()

    def test_russian_no_cancels_before_profile_writes(self):
        with tempfile.TemporaryDirectory() as d:
            result = subprocess.run(["bash", "overlay/bin/awg-obfuscation.sh"], cwd=ROOT,
                                    env={**os.environ, "AWG_DIR": d}, capture_output=True,
                                    input="3\n0\n1\n\nН\n", text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Отменено", result.stdout)
            self.assertFalse(list(Path(d).iterdir()))

    def test_letters(self):
        for keys, expected in [("Н\n", "no"), ("Д\n", "yes"), ("\n", "no"),
                               ("н\x7fy\n", "yes"), ("д\bN\n", "no"),
                               ("ошибка\nДа\n", "yes"), ("\x7fYES\n", "yes")]:
            with self.subTest(keys=keys):
                self.run_prompt(keys, expected)

    def test_numbers_and_abort(self):
        self.run_prompt("\n", "3", confirm=False)
        self.run_prompt("2\n", "2", confirm=False)
        self.run_prompt("\x7f4\n", "4", confirm=False)
        self.run_prompt("\x04", "", rc=2)


if __name__ == "__main__":
    unittest.main()
