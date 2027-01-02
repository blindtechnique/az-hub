"""Verify the program tree is protected, including files added after installation."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_job_limits as jobs

CODE = "/opt/antizapret-awg"
STATE = "/var/lib/az-hub/state"
STATE_WRITERS = {"admin", "archive", "delivery", "limits", "profiles", "updates"}


def services():
    yield from sorted((ROOT / "overlay/systemd").glob("az-hub-*.service"))
    for name in ("stats", "expire"):
        yield ROOT / f"bot/awg-{name}.service"


def paths(lines, prop):
    return {path.lstrip("-") for line in lines if line.startswith(prop + "=")
            for path in line.partition("=")[2].split()}


class ServiceCode(unittest.TestCase):
    def assert_protected(self, lines):
        self.assertIn(jobs.code_paths(), lines)
        self.assertNotIn("ReadOnlyPaths=", lines)
        for path in paths(lines, "ReadWritePaths") | paths(lines, "BindPaths"):
            self.assertNotIn(path, {"/", "/opt", CODE, "/var/lib/az-hub"})
            self.assertFalse(path.startswith(CODE + "/"), path)

    def test_reader_metrics_are_volatile_and_do_not_grant_state_or_code_writes(self):
        unit = Path(__file__).resolve().parents[1] / "overlay/systemd/az-hub-reader@.service"
        lines = unit.read_text().splitlines()
        self.assertIn("RuntimeDirectoryMode=0700", lines)
        self.assertIn("RuntimeDirectoryPreserve=yes", lines)
        self.assertEqual([s for s in lines if s.startswith("RuntimeDirectory=")], ["RuntimeDirectory=az-hub/metrics"])
        self.assertFalse(any(s.startswith(("ReadWritePaths=", "BindPaths=", "StateDirectory=")) for s in lines))
        self.assertIn("ProtectSystem=strict", lines)
        self.assertIn("CapabilityBoundingSet=", lines)

    def test_installed_code_and_units(self):
        self.assertEqual(jobs.code_paths(), "ReadOnlyPaths=" + CODE)
        for path in services():
            lines = path.read_text(encoding="utf-8").splitlines()
            with self.subTest(path=path):
                self.assertIn("ProtectSystem=strict", lines)
                self.assert_protected(lines)
                worker = path.name.removeprefix("az-hub-").removesuffix("@.service")
                writes = worker in STATE_WRITERS or "@" not in path.name
                self.assertEqual(STATE in paths(lines, "ReadWritePaths"), writes)
                hidden = paths(lines, "InaccessiblePaths")
                self.assertFalse({"/var/lib/az-hub", STATE} & hidden)
                if path.name == "az-hub-quic-repair.service":
                    self.assertIn(STATE + "/clients", paths(lines, "ReadOnlyPaths"))
                    self.assertIn(STATE + "/bot.env", hidden)
                    self.assertIn(STATE + "/install-state.env", hidden)
                if path.name == "awg-stats.service":
                    self.assertIn("Environment=AWG_STATS_DB=" + STATE + "/stats.db", lines)

    def test_transient(self):
        for name in ("ovpn-finals", "counters", "vless-edit", "diagnose", "restore"):
            with self.subTest(job=name):
                lines = [p.removeprefix("--property=") for p in jobs._isolated(name, 60)]
                self.assert_protected(lines)
                self.assertIn(STATE, paths(lines, "ReadWritePaths"))
                if name == "ovpn-finals":
                    self.assertIn(STATE + "/bot.env", paths(lines, "InaccessiblePaths"))
        for name in ("refresh", "awg", "prune", "vless", "patch"):
            with self.subTest(job=name):
                self.assert_protected([p.removeprefix("--property=") for p in jobs.properties(name)])
        for command in (jobs.properties("dco"), jobs._isolated("speed", 60)):
            self.assertIn("--property=ProtectSystem=strict", command)
            self.assertTrue(paths([p.removeprefix("--property=") for p in command], "ReadWritePaths")
                            <= {"/etc/openvpn/server", "/run"})


def probe_vm():
    """Activate the real sockets on a disposable VM, without executing any bot operation."""
    import errno
    import os
    import pwd
    import socket
    import subprocess
    import tempfile
    import time
    import az_bot_runtime

    account = pwd.getpwnam("az-hub-bot")
    assert os.geteuid() == 0 and account.pw_uid != 0
    for worker in az_bot_runtime.WORKERS:
        name = "registry" if worker == "reader" else worker
        pattern = f"az-hub-{worker}@*.service"

        def running(unit=pattern):
            output = subprocess.check_output(["systemctl", "show", "--property=MainPID", "--value", unit],
                                             text=True)
            return {pid for pid in output.split() if pid.isdigit() and pid != "0"}

        previous = running()
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(8)
            group = os.getegid()
            try:
                os.setegid(account.pw_gid)
                os.seteuid(account.pw_uid)
                conn.connect(f"/run/az-hub-bot-ipc/{name}.sock")
            finally:
                os.seteuid(0)
                os.setegid(group)
            # MainPID exists before systemd has applied the mount namespace.
            # Wait for the worker interpreter, then inspect that exact mount.
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                processes = [Path("/proc", pid) for pid in running() - previous]
                if len(processes) == 1 and (processes[0] / "exe").resolve().name.startswith("python3"):
                    break
                time.sleep(.04)
            else:
                raise AssertionError(f"{name} did not start or VM is not idle")
            root = processes[0] / "root"
            base = root / CODE.lstrip("/")
            # Opening an existing script misses writable gaps between file
            # mounts. Probe new names in the worker's actual mount as well.
            try:
                fd, created = tempfile.mkstemp(prefix=".az-hub-probe-", dir=base)
            except OSError as exc:
                if exc.errno not in (errno.EROFS, errno.EPERM, errno.EACCES):
                    raise
            else:
                try:
                    os.close(fd)
                finally:
                    Path(created).unlink()
                raise AssertionError(f"{name} can create files in the program directory")
            assert os.statvfs(base).f_flag & os.ST_RDONLY, name
            readonly = os.statvfs(root / STATE.lstrip("/")).f_flag & os.ST_RDONLY
            assert bool(readonly) == (worker not in STATE_WRITERS), name
            files = [p for p in base.iterdir() if p.suffix in (".py", ".sh", ".pyz")]
            files.append(base / "bot/awg_bot.py")
            files.extend(base.glob("bot-envs/*/pyvenv.cfg"))
            assert base / f"az_bot_{worker}.py" in files
            for path in files:
                try:
                    fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
                except OSError as exc:
                    if exc.errno not in (errno.EROFS, errno.EPERM, errno.EACCES):
                        raise
                else:
                    os.close(fd)
                    raise AssertionError(f"{name} can open {path.name} for writing")
            conn.shutdown(socket.SHUT_WR)
            print(f"{name}: read-only directory, {len(files)} read-only files")


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe-vm"]:
        probe_vm()
    else:
        unittest.main()
