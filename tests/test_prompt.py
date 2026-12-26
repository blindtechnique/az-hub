"""Exercise the actual installer in a terminal without kernel UTF-8 erase."""
import os
from pathlib import Path
import pty
import select
import subprocess
import tempfile
import termios
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Prompt(unittest.TestCase):
    def read_frame(self, master, marker):
        deadline = time.monotonic() + 5
        frame = bytearray()
        while marker not in frame and len(frame) < 8192:
            timeout = max(0, deadline - time.monotonic())
            self.assertTrue(select.select([master], [], [], timeout)[0])
            chunk = os.read(master, 8192 - len(frame))
            self.assertTrue(chunk)
            frame.extend(chunk)
        self.assertIn(marker, frame)
        return frame

    def run_prompt(self, keys, expected, rc=0, confirm=True):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        saved = termios.tcgetattr(slave)
        saved[0] &= ~0x4000  # Linux IUTF8
        termios.tcsetattr(slave, termios.TCSANOW, saved)
        snippet = (ROOT / "overlay/bin/az_install_wizard.sh").read_text()
        snippet = snippet[snippet.index("has_tty() {"):snippet.index("ask_valid() {")]
        command = ('if ask_yn "Вопрос?" n; then echo yes; else echo no; fi'
                   if confirm else 'read_choice item 3 || exit 2; echo "$item"')
        with subprocess.Popen(["bash", "-c", 'REPO_DIR=$PWD\n' + snippet + command],
                              cwd=ROOT, stdin=slave, stderr=slave, stdout=subprocess.PIPE,
                              start_new_session=True) as proc:
            try:
                self.read_frame(master, b"\033[7m")
                os.write(master, keys.encode())
                output = proc.communicate(timeout=5)[0]
                self.assertEqual(proc.returncode, rc)
                self.assertEqual(output.decode().strip(), expected)
                self.assertEqual(termios.tcgetattr(slave), saved)
            finally:
                if proc.poll() is None:
                    os.write(master, b"\x04\n")
                    proc.kill()

    def test_component_menu_keeps_numbers_and_terminal(self):
        text = (ROOT / "overlay/bin/az_install_menu.sh").read_text()
        menu = text[text.index("installer_menu() {"):].split("\n}", 1)[0] + "\n}"
        script = ('REPO_DIR=$PWD\n' + menu +
                  '\ninstaller_menu answer_id 3 "Установка" "Тест" 1:AWG 3:Оба 4:VLESS 6:HTTPS 12:Страница || exit 2\n'
                  'echo "$answer_id"')
        for keys, expected in ((b"\r", 3), (b"\x1b[A\r", 1), (b"\x1b[B\x1b[B\r", 6),
                               (b"12\r", 12), (b"\x1b[D", 0), (b"5\r\r", 0), ("н\r".encode(), 0)):
            with self.subTest(keys=keys):
                master, slave = pty.openpty()
                self.addCleanup(os.close, master)
                self.addCleanup(os.close, slave)
                saved = termios.tcgetattr(slave)
                with subprocess.Popen(["bash", "-c", script], cwd=ROOT, stdin=slave, stderr=slave,
                                      stdout=subprocess.PIPE, start_new_session=True,
                                      env=dict(os.environ, TERM="xterm")) as proc:
                    try:
                        frame = self.read_frame(master, b"VLESS")
                        self.assertIn(b"AZ Hub", frame)
                        os.write(master, keys)
                        output = proc.communicate(timeout=5)[0]
                        self.assertEqual(proc.returncode, 0)
                        self.assertEqual(output.decode().strip(), str(expected))
                        self.assertEqual(termios.tcgetattr(slave), saved)
                    finally:
                        if proc.poll() is None:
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
