"""Read-only reboot prediction, ABI isolation, driver fallback and controller start."""
from dataclasses import replace
from pathlib import Path
import fcntl
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

import test_bot_components as fixture  # noqa: F401
import az_boot as boot
import az_calls_kernels as kernels
import az_calls_linux as linux
import az_diagnosis_reboot as dx

K44 = linux.KERNEL
K56 = "7.0.0-56-generic"
MODULE = "ovpn-14-udp21.ko"
GRUB = """
load_env
if [ "${next_entry}" ]; then
 set default="${next_entry}"
else
 set default="0"
fi
menuentry 'Ubuntu' --id 'simple' {
  linux /vmlinuz-7.0.0-56-generic quiet
  initrd /initrd.img-7.0.0-56-generic
}
submenu 'Advanced options for Ubuntu' $menuentry_id_option 'advanced' {
 menuentry 'Previous' --id 'previous' {
   linux /boot/vmlinuz-7.0.0-44-generic ro
   initrd /boot/initrd.img-7.0.0-44-generic
 }
}
"""


class Reboot(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.spec = dict(module=MODULE, devices=["antizapret-udp", "vpn-udp"], nets=sorted(linux.CIDRS),
                         udp21=["antizapret-udp", "vpn-udp"])
        self.props = dict(ActiveState="active", UnitFileState="enabled", NeedDaemonReload="no")

    def test_selected_entry_can_differ_from_symlink_never_runs_grub(self):
        self.assertEqual(boot.grub_choice(GRUB, {}), K56)
        for key in ("1>0", "advanced>previous", "Advanced options for Ubuntu>Previous"):
            self.assertEqual(boot.grub_choice(GRUB, {"next_entry": key}), K44)
        conf = GRUB.replace('default="0"', 'default="${saved_entry}"')
        self.assertEqual(boot.grub_choice(conf, {"saved_entry": "advanced>previous"}), K44)
        self.assertEqual(boot.grub_choice(conf, dict(next_entry="simple", saved_entry="advanced>previous")), K56)
        for cfg in (GRUB.replace("0-56", "0-unknown", 1), GRUB + '\nset default=1', GRUB.replace("quiet", "recovery"),
                    GRUB.replace('default="0"', 'default="$(other)"'), GRUB.replace("linux /vmlinuz", "chainloader /vmlinuz")):
            self.assertFalse(boot.grub_choice(cfg, {}))
        self.assertFalse(boot.grub_choice(GRUB, {"next_entry": "no-such-entry"}))
        self.assertFalse(boot.grub_choice(GRUB, {"initrdfail": "1"}))
        grub = self.root / "boot/grub"
        grub.mkdir(parents=True)
        (grub / "grub.cfg").write_text(GRUB)
        (grub / "grubenv").write_text("# GRUB Environment Block\nnext_entry=1>0\n")
        (grub.parent / "vmlinuz").symlink_to("vmlinuz-" + K56)
        kexec = self.root / "sys/kernel/kexec_loaded"
        kexec.parent.mkdir(parents=True)
        kexec.write_text("0")
        with patch.object(boot.subprocess, "run", side_effect=AssertionError):
            self.assertEqual(boot.selected(self.root), K44)
            kexec.write_text("1")
            self.assertFalse(boot.selected(self.root))
            kexec.write_text("0")
            (grub / "grubenv").unlink()
            self.assertFalse(boot.selected(self.root))

    def test_unknown_boot_and_dco_are_not_success(self):
        rows = {"vpn-udp": self.props}
        with patch.object(boot, "images_ok", side_effect=AssertionError), patch.object(dx, "dco", return_value=None):
            text = dx.forecast(None, "", rows, "")
        self.assertIn("неизвестно", text)
        self.assertIn("DCO · неизвестно", text)
        with patch.object(linux, "dco_status", side_effect=OSError):
            self.assertIn("DCO неизвестно", dx.current("vpn-udp", self.props, None))

    def test_forecast_does_not_conflate_native_and_calls(self):
        with patch.object(dx, "dco", return_value=True), \
                patch.object(boot, "images_ok", return_value=True), patch.object(boot, "availability", return_value="готов"), \
                patch.object(boot.az_kmod, "incomplete", return_value=False), patch.object(linux, "verify"), \
                patch.object(linux, "boot_pools_ok", return_value=True), patch.object(dx, "routes", return_value=linux.CIDRS), \
                patch.object(linux, "module_issue", return_value="нет комплекта") as probe:
            text = dx.forecast(self.spec, "", {"antizapret-udp": self.props}, K56)
            self.assertIn("Штатный модуль DCO · готов", text)
            self.assertIn("Звонки через OpenVPN · нет комплекта", text)
            probe.assert_called_once_with(MODULE, K56, boot.view())
            with patch.object(linux, "boot_pools_ok", return_value=False):
                self.assertIn("подсети", dx.next_driver(self.spec, K56, "готов"))
            self.assertEqual(probe.call_count, 1)

    def test_vless_timer_and_calls_have_separate_evidence(self):
        with patch.object(dx.repair, "unit_properties", return_value=dict(self.props, Triggers="az-vless-sync.service")):
            self.assertIn("запуск через таймер", dx.vless_boot(dict(self.props, UnitFileState="disabled")))
        with patch.object(linux, "running"), patch.object(linux, "active_vless_transports", return_value=[]) as inputs:
            spec = dict(self.spec, devices=["vless"])
            self.assertIn("проверьте", dx.current("vless", self.props, spec))
            inputs.return_value = ["XHTTP TLS"]
            self.assertIn("XHTTP TLS", dx.current("vless", self.props, spec))
            with patch.object(dx, "routes", return_value=set()), patch.object(linux, "verify", return_value=[]):
                text = dx.call_report(spec, "", {"vless": self.props})
                self.assertIn("нет разрешённых", text)
                self.assertNotIn("DCO", text)

    def test_known_abi_never_uses_another_image_build_or_path(self):
        target = kernels.EXTRA[K56]
        self.assertEqual(set(target.notes), set(target.files))
        self.assertEqual(set(target.notes), set(linux.MODULES))
        for name in target.notes:
            self.assertNotEqual(linux.module_path(name, K44), linux.module_path(name, K56))
        with patch.object(os, "uname", return_value=Mock(release=K56)), \
                patch.object(linux, "driver", return_value=linux.MODULES[MODULE]), \
                patch.object(linux, "sha", return_value=linux.IMAGE):
            self.assertFalse(linux.dco_ready(MODULE))
            self.assertFalse(linux.native_dco(linux.STOCK))
            self.assertTrue(linux.native_dco(target.stock))
            self.assertIn("образ ядра", linux.compatibility_issue())
        with self.assertRaises(ValueError):
            linux.module_path(MODULE, K56 + "/..")
        with self.assertRaises(ValueError):
            kernels.directory(self.root, "../other")

    def test_staged_addition_cannot_overwrite_unknown_files(self):
        import hashlib
        source = self.root / "package"
        source.mkdir()
        (source / MODULE).write_bytes(b"sample")
        v1 = self.root / linux.PACK
        v1.mkdir(parents=True)
        pins = replace(kernels.EXTRA[K56], files={MODULE: hashlib.sha256(b"sample").hexdigest()})
        with patch.dict(kernels.EXTRA, {K56: pins}), patch.object(kernels, "verify", wraps=linux.verify) as check:
            check.side_effect = lambda path, **kw: [] if path == v1 else linux.verify(path, **kw)
            dest = kernels.directory(self.root, K56)
            (source / "other").touch()
            with self.assertRaises(ValueError):
                kernels.install(self.root, K56, source)
            self.assertFalse(dest.exists())
            (source / "other").unlink()
            kernels.install(self.root, K56, source)
            kernels.install(self.root, K56, source)
            self.assertEqual((dest / MODULE).read_bytes(), b"sample")
            (dest / MODULE).write_bytes(b"other")
            with self.assertRaises(ValueError):
                kernels.install(self.root, K56, source)
            self.assertEqual((dest / MODULE).read_bytes(), b"other")
            self.assertFalse(list(v1.iterdir()))

    def test_same_vermagic_cannot_mask_replaced_stock_file(self):
        view = self.root / "view"
        file = view / "lib/modules" / K56 / "ovpn.ko.zst"
        file.parent.mkdir(parents=True)
        file.write_bytes(b"other")
        with patch.object(linux, "module_path", return_value=file), patch.object(linux, "compatibility_issue", return_value=""), \
                patch.object(kernels, "check"), patch.object(linux, "run", return_value=str(file)) as read:
            self.assertIn("отличается", linux.module_issue(MODULE, K56, view))
            read.assert_called_once_with("modinfo", "-b", str(view), "-k", K56, "-F", "filename", "ovpn")

    def test_bad_pack_at_boot_keeps_native_dco_and_live_change_is_refused(self):
        with patch.object(os, "uname", return_value=Mock(release=K56)), \
                patch.object(linux, "driver", return_value=kernels.EXTRA[K56].stock), \
                patch.object(linux, "verify", side_effect=ValueError), patch.object(linux, "run") as run:
            linux.switch_driver(MODULE, True, boot=True)
            with self.assertRaises(ValueError):
                linux.switch_driver(MODULE, True)
            run.assert_not_called()

    def test_wait_for_access_pass_without_holding_client_locks(self):
        spec = dict(devices=["vpn"], module="", nets=sorted(linux.CIDRS))
        old = linux.service_files(spec)[linux.wg_unit("vpn")]
        new = linux.service_files(dict(spec, wait_wg=True))[linux.wg_unit("vpn")]
        self.assertNotIn("--wait-wg", old)
        self.assertIn("--wait-wg", new)
        fd = self.enterContext((self.root / "antizapret-awg.lock").open("w"))
        fcntl.flock(fd, fcntl.LOCK_EX)
        def release(_):
            with (self.root / "antizapret-client.lock").open("r") as stream:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
        (self.root / "antizapret-client.lock").touch()
        with patch.object(linux, "properties", return_value=dict(ActiveState="inactive")), \
                patch.object(linux.time, "sleep", side_effect=release):
            with self.assertRaises(linux.Refused):
                linux.wait_wg(self.root, 0)
            linux.wait_wg(self.root)
        with patch.object(linux, "properties", return_value=dict(ActiveState="activating")):
            with self.assertRaises(linux.Refused):
                linux.wait_wg(self.root, 0)
        with patch.object(linux, "properties", side_effect=[dict(ActiveState="activating"), dict(ActiveState="inactive")]), \
                patch.object(linux.time, "sleep") as pause:
            linux.wait_wg(self.root)
            pause.assert_called_once()


if __name__ == "__main__":
    unittest.main()
