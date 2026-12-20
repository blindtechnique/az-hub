"""Use temporary trees only. Never invoke DKMS on the test host."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_kmod as guard


class Reintegration(unittest.TestCase):
    def test_only_enabled_layers_start_at_boot(self):
        source = (ROOT / "overlay/bin/awg-reintegrate.sh").read_text()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            script = source.replace("/etc/amnezia/amneziawg", work).replace(
                "/opt/antizapret-awg", work).replace("/root/antizapret", work)
            # No real network, systemd or filesystem commands in the test PATH.
            for name in ("systemctl", "ip", "iptables"):
                tool = root / name
                tool.write_text('#!/bin/bash\necho "${0##*/} $*" >> "$LOG"\nexit 1\n')
                tool.chmod(0o700)
            log = root / "log"
            for flag, third in (("0", 1), ("1", 1), ("1", 0), (None, 0)):
                with self.subTest(layer2=flag, layer3=third):
                    log.write_text("")
                    (root / "services.env").write_text(
                        f"MODE=parallel\nLAYER3={third}\nAZ_IFACE=test-az\nVPN_IFACE=test-vpn\n"
                        + ("" if flag is None else f"LAYER2={flag}\n"))
                    subprocess.run(["/bin/bash"], input=script, text=True, capture_output=True,
                                   env={"PATH": work, "LOG": str(log)}, check=True)
                    calls = log.read_text()
                    if flag == "0":
                        self.assertNotIn("test-", calls)
                        self.assertNotIn("awg-quick@", calls)
                    else:
                        for iface in ("test-az", "test-vpn"):
                            self.assertIn("systemctl start awg-quick@" + iface, calls)
                    for iface in ("antizapret-awg3", "vpn-awg3"):
                        self.assertEqual("systemctl start awg3@" + iface in calls, bool(third))


class Guard(unittest.TestCase):
    kernel = "7.0.0-44-generic"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        self.enterContext(patch.multiple(guard, STATE=root/"services.env", LOCK=root/"lock",
                          SOURCE=root/"dkms", MODULES=root/"modules", POLICY=root/"amneziawg.conf",
                          BUILDER=root/"build.py", BOOT=root/"boot", VIEW=root/"view"))
        spec = importlib.util.spec_from_file_location("build", ROOT/"patches/kmod-udp-tunnel-sig.py")
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        builder.HOOK, builder.CONF = guard.BUILDER, guard.POLICY
        builder.install()
        guard.STATE.write_text("LAYER2=1\n")
        self.headers = guard.MODULES / self.kernel / "build/Makefile"
        self.headers.parent.mkdir(parents=True)
        self.headers.touch()
        self.source = guard.SOURCE / "1.0.0"
        (self.source / "source").mkdir(parents=True)
        (self.source / "source/dkms.conf").touch()
        self.run = self.enterContext(patch.object(guard.sp, "run"))
        self.run.return_value.returncode = 0
        self.run.return_value.stdout = "installed\n"
        self.real_magic = guard.vermagic
        self.magic = self.enterContext(patch.object(guard, "vermagic", return_value=""))
        self.real_plan = guard.check_load_plan
        self.plan = self.enterContext(patch.object(guard, "check_load_plan"))
        self.enterContext(patch.object(guard.os, "uname", return_value=os.uname_result(
            ("Linux", "lab", "6.8.0-155-generic", "1", "x86_64"))))

    def test_hooks_idempotent_and_foreign_files_preserved(self):
        paths = guard.hooks(self.root)
        paths[1].parent.mkdir(parents=True)
        paths[1].write_bytes(b"custom")
        with self.assertRaises(ValueError):
            guard.install(paths)
        self.assertFalse(paths[0].exists())
        self.assertEqual(paths[1].read_bytes(), b"custom")
        paths[1].unlink()
        paths[1].symlink_to(paths[0])
        with self.assertRaises(ValueError):
            guard.install(paths)
        paths[1].unlink()
        guard.install(paths)
        guard.install(paths, replace=lambda *a: self.fail("unexpected write"))
        for path in paths:
            body, mode = guard.hook_spec(path)
            self.assertEqual(path.stat().st_mode & 0o777, mode)
            self.assertEqual(path.read_bytes(), body)
        self.assertEqual(paths[2], self.root / "dpkg/dpkg.cfg.d/az-hub-awg")
        paths[2].write_bytes(b"custom")
        with self.assertRaises(ValueError):
            guard.install(paths)
        self.assertEqual(paths[2].read_bytes(), b"custom")

    def test_failed_configuration_retries_only_the_inactive_kernel(self):
        with patch.object(guard, "targets", return_value=[os.uname().release, self.kernel]), \
                patch.object(guard, "protect") as repair, patch.dict(os.environ, {}, clear=True):
            guard.after_dpkg()
            repair.assert_not_called()
            self.run.return_value.returncode = 1
            self.run.return_value.stdout = "half-configured\ninstalled\n"
            guard.after_dpkg()
            repair.assert_called_once_with(self.kernel)
            repair.reset_mock()
            with patch.dict(os.environ, DPKG_ROOT="/mnt/guest"):
                guard.after_dpkg()
            with patch.dict(os.environ, DPKG_ADMINDIR="/mnt/test"):
                guard.after_dpkg()
            guard.STATE.write_text("LAYER2=0\n")
            guard.after_dpkg()
            repair.assert_not_called()

    def test_one_failed_kernel_does_not_skip_other_repairs(self):
        unknown, broken = "7.0.0-42-generic", "7.0.0-43-generic"
        with patch.dict(os.environ, {}, clear=True), \
                patch.object(guard, "targets", return_value=[unknown, broken, self.kernel]), \
                patch.object(guard, "incomplete", side_effect=[OSError("dpkg-query"), True, True]), \
                patch.object(guard, "protect", side_effect=[ValueError("headers"), None]) as repair:
            with self.assertRaises(ValueError) as result:
                guard.after_dpkg()
        self.assertEqual([call.args for call in repair.call_args_list], [(broken,), (self.kernel,)])
        self.assertEqual(str(result.exception).splitlines(), [f"{unknown} · dpkg-query", f"{broken} · headers"])

    def test_successful_build_does_not_hide_unfinished_kernel_package(self):
        self.magic.side_effect = lambda name, view: name
        self.run.return_value.stdout = "half-configured\n"
        self.assertIn("dpkg --audit", next(guard.warnings(False)))

    def test_only_one_target_then_noop(self):
        self.magic.side_effect = ["", self.kernel, self.kernel]
        guard.protect(self.kernel)
        guard.protect(self.kernel)
        self.run.assert_called_once_with(["dkms", "install", "-m", "amneziawg", "-v", "1.0.0", "-k", self.kernel])
        self.assertEqual(self.plan.call_count, 2)

    def test_version_override_is_not_bypassed(self):
        path = guard.POLICY.with_name(f"amneziawg-1.0.0-{self.kernel}.conf")
        path.write_text("custom")
        with self.assertRaisesRegex(ValueError, "отдельная настройка"):
            guard.protect(self.kernel)
        self.run.assert_not_called()
        self.assertEqual(path.read_text(), "custom")

    def test_stale_registration_without_file(self):
        target = self.source / self.kernel / "x86_64"
        target.mkdir(parents=True)
        (guard.SOURCE / f"kernel-{self.kernel}-x86_64").symlink_to(target)
        self.magic.side_effect = ["", self.kernel]
        guard.protect(self.kernel)
        self.assertEqual(self.run.call_args.args[0][-1], "--force")

    def test_wrong_registration_fails_closed(self):
        (guard.SOURCE / f"kernel-{self.kernel}-x86_64").symlink_to(self.root)
        with self.assertRaisesRegex(ValueError, "регистрацию"):
            guard.protect(self.kernel)
        self.run.assert_not_called()

    def test_never_replace_existing_driver(self):
        (self.headers.parent.parent / "amneziawg.ko.zst").touch()
        with self.assertRaisesRegex(ValueError, "depmod"):
            guard.protect(self.kernel)
        self.magic.return_value = "wrong-kernel"
        with self.assertRaisesRegex(ValueError, "не соответствует"):
            guard.protect(self.kernel)
        self.run.assert_not_called()

    def test_defer_without_headers_and_reject_ambiguous_source(self):
        self.headers.unlink()
        with self.assertRaisesRegex(ValueError, "linux-headers"):
            guard.protect(self.kernel)
        self.headers.touch()
        (guard.SOURCE / "2.0/source").mkdir(parents=True)
        (guard.SOURCE / "2.0/source/dkms.conf").touch()
        with self.assertRaisesRegex(ValueError, "однозначно"):
            guard.protect(self.kernel)
        guard.POLICY.write_text("foreign\n")
        with self.assertRaisesRegex(ValueError, "обработчик"):
            guard.protect(self.kernel)
        self.run.assert_not_called()

    def test_noop_without_layer_and_never_rebuild_live_kernel(self):
        guard.STATE.write_text("LAYER2=0\n")
        guard.protect(self.kernel)
        guard.STATE.unlink()
        guard.protect(self.kernel)
        self.magic.assert_not_called()
        guard.STATE.write_text("LAYER2=1\n")
        running = guard.MODULES / "6.8.0-155-generic/build"
        running.mkdir(parents=True)
        (running / "Makefile").touch()
        for kernel in ("../etc", "--force", "6.8.0-155-generic"):
            with self.assertRaises(ValueError):
                guard.protect(kernel)
        self.run.assert_not_called()

    def test_must_verify_after_install(self):
        with self.assertRaisesRegex(ValueError, "не подтверждена"):
            guard.protect(self.kernel)

    def test_interrupted_dkms_can_retry_without_mutating_current_kernel(self):
        self.magic.side_effect = ["", "", self.kernel, self.kernel]
        self.run.side_effect = [subprocess.CompletedProcess([], 137), subprocess.CompletedProcess([], 0)]
        with self.assertRaisesRegex(ValueError, "не подтверждена"):
            guard.protect(self.kernel)
        guard.protect(self.kernel)
        guard.protect(self.kernel)
        self.assertEqual(self.run.call_count, 2)
        for call in self.run.call_args_list:
            self.assertEqual(call.args[0][-2:], ["-k", self.kernel])

    def test_blocked_load_plan_never_runs_install_command_or_rebuilds(self):
        self.magic.return_value = self.kernel
        self.plan.side_effect = self.real_plan
        for code, output in ((0, "install /bin/false \n"), (0, "install /usr/bin/true\n"),
                             (0, "install /usr/local/bin/custom\n"), (1, "")):
            self.run.return_value = subprocess.CompletedProcess([], code, output, "")
            with self.assertRaisesRegex(ValueError, "modprobe"):
                guard.protect(self.kernel)
        self.run.return_value = subprocess.CompletedProcess([], 0,
            f"insmod /lib/modules/{self.kernel}/updates/dkms/amneziawg.ko.zst \n", "")
        self.real_plan(self.kernel, guard.VIEW)
        self.assertIn(str(guard.VIEW), self.run.call_args.args[0])
        for call in self.run.call_args_list:
            self.assertEqual(call.args[0][:3], ["modprobe", "--dry-run", "--show-depends"])

    def test_images_detected_before_postinst_and_if_explicit_older_link(self):
        guard.BOOT.mkdir()
        running = guard.os.uname().release
        (guard.BOOT / ("vmlinuz-" + self.kernel)).touch()
        old = guard.BOOT / "vmlinuz-6.1-old"
        old.touch()
        (guard.BOOT / "vmlinuz").symlink_to(old)
        self.assertEqual(guard.targets(), ["6.1-old", running, self.kernel])
        self.headers.unlink()
        self.magic.side_effect = lambda name, view: "" if name == self.kernel else name
        self.assertIn("linux-headers-" + self.kernel, next(guard.warnings(False)))
        self.assertFalse(any(c.args[0][0] == "dkms" for c in self.run.call_args_list))

    def test_doctor_is_read_only(self):
        guard.BOOT.mkdir()
        (guard.BOOT / ("vmlinuz-" + self.kernel)).touch()
        self.assertIn("недоступен", next(guard.warnings(True)))
        (guard.VIEW / "lib").mkdir(parents=True)
        (guard.VIEW / "lib/modules").symlink_to(guard.MODULES)
        self.magic.side_effect = lambda name, view: "" if name == self.kernel else name
        self.assertIn(self.kernel, next(guard.warnings(True)))
        self.magic.assert_called_with(self.kernel, guard.VIEW)
        self.magic.side_effect = lambda name, view: name
        self.assertEqual(list(guard.warnings(False)), [])
        self.assertTrue(all(call.args[0][:2] in (["dpkg", "--compare-versions"], ["dpkg-query", "-W"])
                            for call in self.run.call_args_list))

    def test_modinfo_error_is_not_a_missing_module(self):
        self.run.return_value = subprocess.CompletedProcess([], 1, "", "permission denied")
        with self.assertRaises(OSError):
            self.real_magic(self.kernel)

    def test_stale_index_and_malformed_module_have_distinct_results(self):
        prefix = "modinfo: ERROR: could not get modinfo from 'amneziawg': "
        self.run.return_value = subprocess.CompletedProcess([], 1, "", prefix+"No such file or directory")
        self.assertEqual(self.real_magic(self.kernel), "")
        self.run.return_value = subprocess.CompletedProcess([], 1, "", prefix+"Exec format error")
        with self.assertRaisesRegex(ValueError, "формат"):
            self.real_magic(self.kernel)


if __name__ == "__main__":
    unittest.main()
