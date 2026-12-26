# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise awg-doctor and its installed modules without VPNs or root."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


BIN = Path(__file__).resolve().parents[1] / "overlay/bin"
MODULES = ("awg-doctor-endpoints.sh", "awg-doctor-profiles.sh", "awg-doctor-kernel.sh")


class DoctorModules(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.lib = self.root / "installed files"
        self.lib.mkdir()
        for name in ("awg-doctor.sh", *MODULES):
            source = (BIN / name).read_text()
            for path in ("/etc/", "/root/", "/opt/", "/var/lib/", "/usr/local/"):
                source = source.replace(path, str(self.root) + path)
            (self.lib / name).write_text(source)
        self.doctor = self.root / "awg-doctor"
        self.doctor.symlink_to(self.lib / "awg-doctor.sh")
        for name, result in (("systemctl", "exit 0"), ("sysctl", "echo 1")):
            stub = self.root / name
            stub.write_text(f"#!/bin/sh\n{result}\n")
            stub.chmod(0o755)
        self.services = self.root / "etc/amnezia/amneziawg/services.env"
        self.services.parent.mkdir(parents=True)
        self.services.write_text("LAYER2=0\nLAYER3=0\n")
        client = self.root / "root/antizapret/client.sh"
        client.parent.mkdir(parents=True)
        client.touch()

    def invoke(self, *args, status=0):
        result = subprocess.run(
            ["bash", self.doctor, *args], cwd=self.root, text=True, capture_output=True,
            env={"PATH": os.pathsep.join((str(self.root), "/usr/bin", "/bin"))}, timeout=10,
        )
        self.assertEqual(result.returncode, status, result.stderr + result.stdout)
        if status in (0, 1):
            self.assertEqual(result.stderr, "")
        return result.stdout

    def test_symlink_ignores_modules_in_working_directory(self):
        for name in MODULES:
            (self.root / name).write_text("exit 72\n")
        flags = ("--json", "--deep", "--strict")
        self.assertEqual(json.loads(self.invoke(*flags))["problems"], 0)
        # A stale config on a disabled layer must still be diagnosed.
        config = self.services.with_name("antizapret-awg.conf")
        config.write_bytes(b"untouched\n")
        result = json.loads(self.invoke(*flags, status=1))
        self.assertEqual(result["problems"], 1)
        self.assertTrue(any("слой объявлен выключенным" in c["text"] for c in result["checks"]))
        self.assertEqual(config.read_bytes(), b"untouched\n")
        self.assertIn("План против диска", self.invoke())

    def test_partial_install_reports_failure_with_valid_json(self):
        for name in MODULES:
            with self.subTest(module=name):
                path = self.lib / name
                original = path.read_bytes()
                path.unlink()
                trap = self.root / name
                trap.write_text("exit 72\n")
                for state in ("missing", "symlink", "empty"):
                    if state == "symlink":
                        path.symlink_to(trap)
                    if state == "empty":
                        path.unlink()
                        path.touch()
                    result = json.loads(self.invoke("--json", "--strict", status=1))
                    self.assertEqual(result["problems"], 1, state)
                    self.assertEqual(result["checks"][-1]["status"], "FAIL", state)
                path.write_bytes(original)

    def test_cli_and_vless_only_do_not_require_awg_modules(self):
        for name in MODULES:
            (self.lib / name).unlink()
        self.assertIn("--strict", self.invoke("--help"))
        self.invoke("--unknown", status=2)
        self.assertEqual(json.loads(self.invoke("--json", "--vless-only"))["problems"], 0)
        self.services.unlink()
        self.invoke("--json", status=3)
        marker = self.root / "opt/antizapret-awg/.vless-tools"
        marker.parent.mkdir(parents=True)
        marker.touch()
        self.assertEqual(json.loads(self.invoke("--json"))["problems"], 0)


if __name__ == "__main__":
    unittest.main()
