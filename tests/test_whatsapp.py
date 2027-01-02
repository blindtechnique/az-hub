"""Small integration fixture: real plans, unit files, approvals, rollback and both UIs, no network."""
import asyncio
import ipaddress
from copy import deepcopy
import hashlib
import io
import json
import os
import shutil
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import test_bot_components as fixture
import az_approval
import az_bot_components as worker
import az_bot_settings as settings
import az_calls as calls
import az_calls_assets as assets
import az_calls_delivery as delivery
import az_calls_linux as linux
import az_console as ui
import az_console_components as cli
import az_console_protocols as protocols


class Calls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / calls.SYSTEM).mkdir(parents=True)
        self.base = self.root / worker.BASE
        self.base.mkdir(parents=True)
        for name, body in (("bot.env", "AWG_BOT_ADMINS=42,43,44\n"),
                           (".bot-superadmins.json", '{"owner":42,"ids":[44]}')):
            path = self.base / name
            path.write_text(body)
            path.chmod(0o600)
        self.active = ["antizapret", "antizapret-awg", "vpn-awg3", "vless", "antizapret-udp", "vpn-udp"]
        self.rows = {d: dict(reason="", clients=1, config="digest", pid=str(i+1), enabled="enabled")
                     for i, d in enumerate(self.active)}
        for name in ("antizapret-udp", "vpn-udp"):
            self.rows[name]["dco"] = True
        self.rows["vpn"] = dict(reason="внешняя установка")
        self.before = dict(kernel=linux.KERNEL, services=self.rows, busy=False, driver=linux.STOCK, pack="готов",
                           nets=sorted(linux.CIDRS), module="ovpn-14.ko", live_dco=["antizapret-udp", "vpn-udp"])
        self.probe = self.stub(linux, "inspect", side_effect=lambda *a: deepcopy(self.before))
        self.stub(calls, "verify")
        self.arm = self.stub(calls, "arm")
        self.stub(linux, "run")
        self.stub(linux, "properties", return_value={"ActiveState": "inactive"})
        self.service = self.stub(linux, "unit")
        self.driver = self.stub(linux, "switch_driver")
        self.health = self.stub(linux, "check_after")
        self.mtu = self.stub(linux, "restore_mtu")

    def stub(self, obj, name, **kwargs):
        p = patch.object(obj, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def bot(self, mode="", ticket="", actor=42):
        raw = json.dumps(dict(actor=actor, op="whatsapp", mode=mode, confirm=ticket)).encode()
        return worker.respond(self.root, raw)

    def toggle(self, mode):
        plan = calls.preview(self.root, mode)
        return calls.apply(self.root, mode, plan["digest"], lambda: None)

    def test_vless_plan_shows_actual_inputs_and_rechecks_before_approval(self):
        self.rows["vless"]["transports"] = ["TCP REALITY Vision", "XHTTP REALITY"]
        plan = self.bot("on")
        self.assertEqual(plan["text"], calls.preview(self.root, "on")["text"])
        self.assertIn("VLESS · TCP REALITY Vision, XHTTP REALITY", plan["text"])
        self.assertNotIn("XHTTP TLS", plan["text"])
        self.rows["vless"]["transports"].append("XHTTP TLS")
        with self.assertRaisesRegex(calls.Refused, "изменились"):
            self.bot("on", plan["confirm"])
        self.arm.assert_not_called()
        self.toggle("on")
        self.assertIn("XHTTP TLS", self.bot()["text"])
        self.before["pack"] = "устарел"
        status = self.bot()
        self.assertNotIn("Vision", status["text"])
        self.assertIn("обновите пакет", status["text"])
        self.assertEqual(status["mode"], "off")
        with self.assertRaisesRegex(calls.Refused, "отключите"):
            calls.package_plan(self.root)
        self.toggle("off")

    def test_upgrade_vless_pair_only_when_recognised_and_idle(self):
        data = self.package()
        self.root.joinpath("opt").mkdir(exist_ok=True)
        for name, body in data:
            target = self.root / (assets.UDP21_PACK if name.startswith("udp21/") else assets.PACK) / Path(name).name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(body)
        folder = self.root / assets.PACK
        core, launcher = folder / "xray", folder / "xray_start.py"
        source = self.root / "source"
        shutil.copytree(folder, source)
        unchanged = {f: f.stat().st_ino for f in folder.iterdir() if f not in (core, launcher)}
        core.write_bytes(b"old")
        launcher.write_bytes(b"old-launcher")
        with patch.dict(assets.PREVIOUS_ENGINES, {"xray": assets.sha(core)}), \
                patch.dict(assets.PREVIOUS_LAUNCHER, {"xray_start.py": assets.sha(launcher)}):
            self.assertEqual(delivery.inventory(self.root), ["xray", "xray_start.py"])
            text = calls.package_plan(self.root)["text"]
            self.assertIn("Vision, XHTTP REALITY и XHTTP TLS", text)
            self.assertNotIn("обработчики WG", text)
            launcher.write_bytes(b"foreign")
            with self.assertRaises(ValueError):
                assets.stage(self.root, source)
            self.assertEqual(core.read_bytes(), b"old")
            launcher.write_bytes(b"old-launcher")
            assets.stage(self.root, source)
            self.assertEqual(core.stat().st_mode & 0o777, 0o755)
            self.assertEqual(launcher.stat().st_mode & 0o777, 0o644)
            core_inode = core.stat().st_ino
            launcher.write_bytes(b"old-launcher")
            self.assertEqual(delivery.inventory(self.root), ["xray_start.py"])
            assets.stage(self.root, source)
            self.assertEqual(delivery.inventory(self.root), [])
            self.assertEqual(core.stat().st_ino, core_inode)
            self.assertEqual({f: f.stat().st_ino for f in unchanged}, unchanged)
        self.service.assert_not_called()
        self.driver.assert_not_called()

    def test_roundtrip_preserves_config_and_only_active_services(self):
        paths = []
        for name in ("etc/openvpn/server/antizapret-udp.conf", "etc/wireguard/antizapret.conf",
                     "etc/amnezia/amneziawg/antizapret-awg.conf", "var/lib/az-hub/state/client-registry.json"):
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"untouched")
            paths.append(p)
        with patch.object(cli, "portal_installed", return_value=False), patch.object(ui, "protocols", return_value={}):
            (self.base / "az_calls.py").touch()
            self.assertIn("whatsapp", cli.inventory(self.root, {})[0])
        self.assertEqual(self.bot()["mode"], "on")
        self.assertNotIn("digest", self.bot())
        p = self.bot("on", actor=44)
        self.assertEqual(p["text"], calls.preview(self.root, "on")["text"])
        for word in ("DCO", "UDP", "Secure Boot", "скорости", "повторное подключение", "внешняя установка"):
            self.assertIn(word, p["text"])
        self.assertNotIn("digest", str(p))
        self.arm.assert_not_called()
        self.bot("on", p["confirm"], actor=44)
        self.assertEqual(self.bot()["mode"], "off")
        self.assertTrue(linux.dco_managed(self.root))
        overrides = {x.name: x.read_text() for x in (self.root / calls.SYSTEM).glob("openvpn*.d/*.conf")}
        self.assertIn(linux.LOADER, str(overrides))
        self.assertNotIn("ExecStart", str(overrides))
        self.assertNotIn("disable-dco", str(overrides))
        self.assertNotIn("tcp", str(self.service.call_args_list))
        self.assertNotIn("wg-quick@vpn", str(self.service.call_args_list))
        self.driver.assert_called_once_with("ovpn-14.ko", True)
        with self.assertRaises((ValueError, OSError)):
            self.bot("on", p["confirm"], actor=44)
        with patch.object(ui, "choose", side_effect=[1, 0]), patch.object(ui, "approve", return_value=True):
            calls.console(self.root)
        self.driver.assert_called_with("ovpn-14.ko", False)
        self.assertFalse(linux.dco_managed(self.root))
        self.assertFalse((self.root / calls.STATE).exists())
        self.assertFalse(any(x.is_file() for x in (self.root / calls.SYSTEM).rglob("*")))
        self.assertTrue(all(x.read_bytes() == b"untouched" for x in paths))

    def test_mixed_udp_pools_keep_their_masks_in_bot_and_cli(self):
        module = "ovpn-14-udp21.ko"
        self.before["module"] = module
        self.rows["antizapret-udp"]["prefix"] = 21
        self.rows["vpn-udp"]["prefix"] = 22
        offer = self.bot("on", actor=44)
        self.assertEqual(offer["text"], calls.preview(self.root, "on")["text"])
        self.assertEqual(offer["text"].count(" /21"), 1)
        self.bot("on", offer["confirm"], actor=44)
        self.driver.assert_called_once_with(module, True)
        spec = calls.read(self.root, calls.STATE)
        self.assertEqual(spec["udp21"], ["antizapret-udp"])
        for bad in ([], ["vpn-tcp"], ["other-udp"]):
            with self.assertRaises(linux.Refused):
                linux.service_files(dict(spec, udp21=bad))
        with patch.object(ui, "choose", side_effect=[1, 0]), patch.object(ui, "approve", return_value=True):
            calls.console(self.root)
        self.driver.assert_called_with(module, False)
        self.assertIsNone(calls.read(self.root, calls.STATE))

    def test_telegram_ipc_roundtrip(self):
        reader = fixture.bot.registry_reader
        def send(path, payload, timeout):
            self.assertEqual((path, timeout), (reader.COMPONENT_SOCKET, 255))
            return worker.broker(self.root, json.dumps(payload).encode())
        with patch.object(reader, "exchange", side_effect=send):
            request = reader.component(42, "whatsapp", mode="on", confirm="")
            applied = reader.component(42, "whatsapp", mode="on", confirm=request["confirm"])
            self.assertIn("включена", applied["text"])
            self.assertEqual(self.bot()["mode"], "off")

    def test_offer_ssh_on_first_activation_never_changes_other_categories(self):
        az_approval.configure(self.root, "roles:on")
        policy = az_approval.policy(self.root)
        prior = self.bot("on")
        self.assertIn("az-hub --approval components:on", prior["text"])
        self.assertEqual(az_approval.policy(self.root), policy)
        with patch.object(ui, "choose", side_effect=[2, 0]), patch.object(ui, "approve", return_value=True):
            calls.console(self.root, first=True)
        self.arm.assert_not_called()
        saved = az_approval.policy(self.root)
        self.assertEqual(az_approval.enabled(saved), {"admin-roles", "components"})
        self.assertEqual(az_approval.configure(self.root, "add-components"), saved)
        with self.assertRaises((ValueError, PermissionError)):
            self.bot("on", prior["confirm"])
        offer = self.bot("on")
        self.assertIn("approval", offer)
        self.assertIn("разовое подтверждение по SSH", offer["text"])
        self.assertNotIn("components:on", offer["text"])
        self.assertEqual(az_approval.policy(self.root), saved)

    def test_rights_independent_approval_and_replay(self):
        for actor in (43, 99):
            with self.assertRaises(PermissionError):
                self.bot("on", actor=actor)
        for item in (dict(mode="off", path="/other"), dict(mode="reset"), dict(mode="on", service="sshd"),
                     dict(mode="on", confirm=True), dict(mode="", confirm="e"*64)):
            with self.assertRaises(ValueError):
                worker.decode(json.dumps(dict({"actor": 42, "op": "whatsapp", "confirm": ""}, **item)).encode())
        p = self.bot("on", actor=44)
        (self.base / ".bot-superadmins.json").write_text('{"owner":42,"ids":[]}')
        with self.assertRaises(PermissionError):
            self.bot("on", p["confirm"], actor=44)
        az_approval.configure(self.root, "components:on")
        p = self.bot("on")
        self.assertIn("approval", p)
        with self.assertRaises(PermissionError):
            self.bot("on", p["confirm"])
        with self.assertRaises((PermissionError, ValueError, OSError)):
            self.bot("off", p["confirm"])
        self.arm.assert_not_called()
        with patch("builtins.input", return_value=p["approval"]):
            az_approval.cli(self.root, p["approval"])
        self.bot("on", p["confirm"])
        self.arm.assert_called_once()

    def test_stale_plan_and_external_units_fail_closed(self):
        p = self.bot("on")
        self.rows["antizapret"]["config"] = "new"
        with self.assertRaisesRegex(calls.Refused, "изменились"):
            self.bot("on", p["confirm"])
        self.arm.assert_not_called()
        unit = self.root / calls.SYSTEM / linux.LOADER
        unit.write_text("external")
        with self.assertRaises(calls.Refused):
            self.toggle("on")
        self.assertEqual(unit.read_text(), "external")
        unit.unlink()
        self.toggle("on")
        unit.write_text("later edit")
        self.service.reset_mock()
        with self.assertRaises(calls.Refused):
            self.toggle("off")
        self.service.assert_not_called()
        self.assertEqual(unit.read_text(), "later edit")

    def test_fallback_detach_and_undo_preserve_openvpn_and_changed_xray(self):
        self.toggle("on")
        self.before["driver"] = "new-kernel"
        self.assertIn("другой драйвер", self.bot()["text"])
        for d in self.before["live_dco"]:
            self.rows[d].update(retain_dco="new-kernel", reason="штатный DCO")
        self.rows["vless"].update(retain_core=True, reason="другая сборка")
        self.assertIn("Нужна проверка", self.bot()["text"])
        preview = calls.preview(self.root, "off")
        self.assertFalse(preview["driver"])
        self.assertIn("без перезапуска OpenVPN", preview["text"])
        self.assertNotIn("Перезапуск общего Xray", preview["text"])
        self.driver.reset_mock()
        self.service.reset_mock()
        with patch.object(linux, "driver", return_value="new-kernel"), patch.object(linux, "native_dco", return_value=True):
            self.health.side_effect = [RuntimeError(), None, None]
            with self.assertRaisesRegex(calls.Refused, "Прежнее состояние восстановлено"):
                self.toggle("off")
            self.assertTrue((self.root / calls.STATE).exists())
            self.assertFalse((self.root / calls.PENDING).exists())
            self.toggle("off")
        self.arm.assert_called_with(self.root, False)
        self.driver.assert_not_called()
        self.assertNotIn("openvpn-server@", str(self.service.call_args_list))
        self.assertNotIn("az-vless", str(self.service.call_args_list))
        self.assertFalse((self.root / calls.STATE).exists())

    def test_kernel_checks_cannot_authorize_swap_or_retention_of_external_driver(self):
        with patch.object(os, "uname", return_value=Mock(release=linux.KERNEL)), \
                patch.object(linux, "sha", return_value="other-image") as image, \
                patch.object(Path, "read_text", side_effect=["0", "Y"]):
            self.assertIn("образ ядра", linux.compatibility_issue())
            image.return_value = linux.IMAGE
            self.assertIn("подписанные", linux.compatibility_issue())
            self.assertFalse(linux.native_dco("external"))
        with patch.object(os, "uname", return_value=Mock(release="new-kernel")), \
                patch.object(Path, "exists", return_value=False), \
                patch.object(Path, "read_text", return_value="OE") as taint, \
                patch.object(linux, "run", return_value="Y") as run:
            self.assertFalse(linux.native_dco("external"))
            self.assertFalse(linux.native_dco(next(iter(linux.MODULES.values()))))
            taint.return_value = ""
            self.assertTrue(linux.native_dco("new-native"))
            run.return_value = ""
            self.assertFalse(linux.native_dco("new-external"))

    def test_failed_activation_and_failed_disable_restore_previous_state(self):
        for mode in ("on", "off"):
            with self.subTest(mode=mode):
                saved = calls.read(self.root, calls.STATE)
                self.mtu.reset_mock()
                self.health.side_effect = [RuntimeError("loss of DCO"), None]
                with self.assertRaisesRegex(calls.Refused, "восстановлено"):
                    self.toggle(mode)
                self.assertEqual(calls.read(self.root, calls.STATE), saved)
                self.assertEqual(self.bot()["mode"], mode)
                self.assertFalse((self.root / calls.PENDING).exists())
                self.assertEqual(linux.dco_managed(self.root), mode == "off")
                self.assertEqual([(a[0], a[2]) for a, _ in self.mtu.call_args_list], [
                    (dev, enabled) for enabled in (mode == "on", mode == "off")
                    for dev in ("antizapret-awg", "vpn-awg3")])
                self.health.side_effect = None
                if mode == "on":
                    self.toggle("on")

    def test_recover_after_second_fault(self):
        self.health.side_effect = RuntimeError("unavailable")
        with self.assertRaisesRegex(calls.Refused, "откат"):
            self.toggle("on")
        self.assertTrue((self.root / calls.PENDING).exists())
        self.assertNotIn(("stop", calls.TIMER + ".timer"), [args for args, _ in self.service.call_args_list])
        with self.assertRaisesRegex(calls.Refused, "откат"):
            self.bot()
        self.health.side_effect = None
        # Simulate root only at the CLI boundary. The trust check must still
        # compare the fixture's owner with the real uid of the test process.
        caller = SimpleNamespace(**{**vars(os), "geteuid": lambda: 0})
        with patch.object(calls, "Path", return_value=self.root), patch.object(calls, "os", caller):
            calls.main(["--recover"])
        self.service.assert_called_with("stop", calls.TIMER + ".timer")
        calls.restore(self.root)
        self.assertFalse(linux.dco_managed(self.root))
        self.toggle("on")

    def test_unsupported_dco_is_excluded_and_skip_is_inert(self):
        for dev in ("antizapret-udp", "vpn-udp"):
            self.rows[dev]["reason"] = "несовместимое ядро"
        self.before["module"] = ""
        with patch.object(ui, "choose", return_value=0) as choose:
            calls.console(self.root, first=True)
            self.assertEqual(choose.call_args.kwargs["default"], 0)
            self.assertIn("Пропустить", choose.call_args.args)
        self.arm.assert_not_called()
        self.toggle("on")
        self.assertFalse(calls.read(self.root, calls.STATE)["module"])
        self.driver.assert_not_called()
        self.assertNotIn("openvpn", str(self.service.call_args_list))
        with patch.object(ui, "choose") as choose:
            calls.console(self.root, first=True)
            choose.assert_not_called()
        self.toggle("off")
        self.before["pack"] = "отсутствует"
        self.assertEqual(self.bot()["mode"], "prepare")
        with self.assertRaises(calls.Refused):
            self.toggle("on")

    def test_cli_dco_guard(self):
        self.toggle("on")
        (self.root / "root/antizapret").mkdir(parents=True)
        (self.root / "root/antizapret/openvpn-dco.sh").touch()
        # A stale numeric selection must not enqueue a job either.
        with patch.object(ui, "choose", side_effect=[1, 0]) as ask, patch.object(protocols, "job") as job:
            protocols.openvpn(self.root)
        self.assertEqual(ask.call_args.args[1], [])
        self.assertIn("Ручная смена DCO заблокирована", ask.call_args.args[2])
        self.assertIn("WhatsApp", ask.call_args.args[2])
        job.assert_not_called()

    def test_bot_manual_dco_cannot_bypass_guard(self):
        self.toggle("on")
        raw = json.dumps(dict(op="dco", value="n", confirm="", actor=42)).encode()
        with patch.object(settings, "launch") as launch:
            self.assertTrue(settings.respond(self.root, raw)["calls_guard"])
            launch.assert_not_called()

    def test_transient_job_only_grants_module_access_for_a_matching_ticket(self):
        with patch.object(worker, "manager"), patch.object(worker.subprocess, "run") as run:
            run.return_value.stdout = b"{}"
            worker._calls_job(b"preview", 42, dict(mode="on", confirm=""))
            preview = " ".join(run.call_args.args[0])
            self.assertIn("~@module", preview)
            self.assertNotIn("CAP_SYS_MODULE", preview)
            self.assertNotIn("ReadWritePaths=/etc/systemd", preview)
            request = dict(mode="on", confirm="a"*64)
            ticket = dict(request=dict(action="whatsapp", mode="on"), ticket=request["confirm"])
            for has_driver in (True, False):
                data = json.dumps(dict(ticket, confirm=dict(driver=has_driver))).encode()
                with patch.object(worker.az_mtproxyl, "_read", return_value=data):
                    worker._calls_job(b"apply", 42, request)
                    self.assertEqual("CAP_SYS_MODULE" in " ".join(run.call_args.args[0]), has_driver)
                    with self.assertRaises(ValueError):
                        worker._calls_job(b"wrong", 42, dict(request, mode="off"))
            ticket["request"]["mode"] = "prepare"
            ticket["confirm"] = {"driver": False}
            with patch.object(worker.az_mtproxyl, "_read", return_value=json.dumps(ticket).encode()):
                worker._calls_job(b"prepare", 42, dict(request, mode="prepare"))
            job = " ".join(run.call_args.args[0])
            self.assertIn("ReadWritePaths=/opt/az-hub-whatsapp", job)
            self.assertIn("IPAddressDeny=any", job)
            self.assertNotIn("CAP_", job)
            self.assertNotIn("ReadWritePaths=/etc", job)

    def package(self):
        source = [(name, name.encode()) for name in sorted(delivery.manifest())]
        for hashes, prefix in ((assets.HASHES, ""), (assets.UDP21_HASHES, "udp21/")):
            p = patch.dict(hashes, {name: hashlib.sha256((prefix + name).encode()).hexdigest() for name in hashes})
            self.addCleanup(p.stop)
            p.start()
        self.before["pack"] = "отсутствует"
        self.probe.side_effect = lambda *a: dict(self.before, pack="готов") if (self.root / assets.PACK).is_dir() else self.before
        return source

    def archive(self, source):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:xz", format=tarfile.USTAR_FORMAT, preset=0) as tar:
            for name, body in source:
                item = tarfile.TarInfo(name)
                if body is None:
                    item.type = tarfile.SYMTYPE
                    item.linkname = "wg"
                    body = b""
                item.size = len(body)
                tar.addfile(item, io.BytesIO(body))
        raw = data.getvalue()
        for attr, value in (("SIZE", len(raw)), ("SHA256", hashlib.sha256(raw).hexdigest())):
            p = patch.object(delivery, attr, value)
            self.addCleanup(p.stop)
            p.start()
        return raw

    def test_delivery_bot_and_cli_require_separate_activation(self):
        payload = self.archive(self.package())
        with patch.object(delivery, "download", side_effect=lambda out: out.write(payload)) as fetch:
            self.assertEqual(self.bot()["mode"], "prepare")
            with self.assertRaises(PermissionError):
                self.bot("prepare", actor=43)
            for bad in (dict(url="https://invalid"), dict(path="/opt"), dict(digest="0"*64), dict(op="mt_selfmask")):
                req = dict(actor=42, mode="prepare", confirm="", op="whatsapp")
                with self.assertRaises(ValueError):
                    worker.decode(json.dumps(dict(req, **bad)).encode())
            az_approval.configure(self.root, "components:on")
            offer = self.bot("prepare")
            self.assertIn("SHA-256", offer["text"])
            with self.assertRaises(PermissionError):
                self.bot("prepare", offer["confirm"])
            fetch.assert_not_called()
            with patch("builtins.input", return_value=offer["approval"]):
                az_approval.cli(self.root, offer["approval"])
            self.assertIn("установлен", self.bot("prepare", offer["confirm"])["text"])
            for mode in ("prepare", "on"):
                with self.assertRaises((PermissionError, ValueError, OSError)):
                    self.bot(mode, offer["confirm"])
            self.assertEqual(delivery.inventory(self.root), [])
            self.assertEqual(self.bot()["mode"], "on")
            with patch.object(ui, "choose", return_value=0):
                calls.console(self.root)
            fetch.assert_called_once()
            self.service.assert_not_called()
            self.driver.assert_not_called()
            self.arm.assert_not_called()
            self.assertIsNone(calls.read(self.root, calls.STATE))
            self.toggle("on")
            with self.assertRaises(calls.Refused):
                self.toggle("prepare")
            self.toggle("off")

    def test_first_download_then_cancel_keeps_dco_and_profiles(self):
        payload = self.archive(self.package())
        with patch.object(delivery, "download", side_effect=lambda out: out.write(payload)) as fetch, \
                patch.object(ui, "choose", side_effect=[0, 1, 1]) as choose, \
                patch.object(ui, "approve", side_effect=[True, False]) as approve:
            calls.console(self.root, first=True)
            fetch.assert_not_called()
            calls.console(self.root, first=True)
            fetch.assert_called_once()
            self.assertEqual(choose.call_args_list[1].args[1], ["Скачать пакет"])
            self.assertIn("DCO", str(approve.call_args))
            self.assertEqual(delivery.inventory(self.root), [])
            self.assertFalse((self.root / calls.STATE).exists())
            self.service.assert_not_called()
            self.driver.assert_not_called()

    def test_failed_or_changed_delivery_never_touches_installed_files(self):
        source = self.package()
        payload = self.archive(source)
        with patch.object(delivery, "download", side_effect=subprocess.TimeoutExpired("curl", 15)), \
                self.assertRaisesRegex(calls.Refused, "GitHub"):
            self.toggle("prepare")
        for bad in (payload[:-1], payload + b"x", b"!" + payload[1:]):
            with patch.object(delivery, "download", side_effect=lambda out, b=bad: out.write(b)), \
                    self.assertRaises(calls.Refused):
                self.toggle("prepare")
        for items in (source[1:], source + [source[0]], source + [("../outside", b"x")],
                      [(source[0][0], None)] + source[1:], [(source[0][0], b"changed")] + source[1:]):
            bad = self.archive(items)
            with patch.object(delivery, "download", side_effect=lambda out, b=bad: out.write(b)), \
                    self.assertRaises(calls.Refused):
                self.toggle("prepare")
        self.assertFalse((self.root / assets.PACK).parent.exists())
        self.driver.assert_not_called()
        self.service.assert_not_called()

    def test_delivery_checks_role_and_destination_again_after_download(self):
        payload = self.archive(self.package())
        offer = self.bot("prepare", actor=44)

        def revoke(out):
            out.write(payload)
            (self.base / ".bot-superadmins.json").write_text('{"owner":42,"ids":[]}')

        with patch.object(delivery, "download", side_effect=revoke), self.assertRaises(PermissionError):
            self.bot("prepare", offer["confirm"], actor=44)
        self.assertFalse((self.root / assets.PACK).exists())
        base = self.root / assets.PACK

        def collision(out):
            out.write(payload)
            base.mkdir(parents=True)
            (base / "wg").write_bytes(b"foreign")

        with patch.object(delivery, "download", side_effect=collision), self.assertRaisesRegex(calls.Refused, "внешняя"):
            self.toggle("prepare")
        self.assertEqual((base / "wg").read_bytes(), b"foreign")
        self.assertFalse((self.root / assets.UDP21_PACK).exists())
        with patch.object(os, "uname", return_value=Mock(machine="aarch64")), self.assertRaisesRegex(calls.Refused, "x86"):
            self.bot("prepare")
        self.driver.assert_not_called()
        self.service.assert_not_called()

    def test_simultaneous_dco_change_and_new_external_interface(self):
        with linux.manual_dco(self.root) as free:
            self.assertTrue(free)
            with self.assertRaises(calls.Refused):
                self.toggle("on")
        self.arm.assert_not_called()
        with calls.locked(self.root), linux.manual_dco(self.root) as free:
            self.assertFalse(free)
        self.toggle("on")
        self.before["live_dco"].append("another-vpn")
        self.service.reset_mock()
        self.assertIn("Состав интерфейсов", self.bot()["text"])
        with self.assertRaises(calls.Refused):
            self.toggle("off")
        self.service.assert_not_called()

    def test_initial_choice_cancel_and_counter_flush_before_stop(self):
        with patch.object(ui, "choose", return_value=1), patch.object(ui, "approve", return_value=False):
            calls.console(self.root, first=True)
        self.service.assert_not_called()
        self.arm.assert_not_called()
        (self.root / calls.SYSTEM / "awg-stats.service").touch()
        self.service.side_effect = OSError
        with self.assertRaisesRegex(calls.Refused, "расхода"):
            self.toggle("on")
        self.service.assert_called_once_with("start", "awg-stats.service")
        self.assertFalse((self.root / calls.PENDING).exists())
        self.driver.assert_not_called()

    def test_bot_keyboard_cancel_and_confirm_twice(self):
        payload = self.archive(self.package())

        async def run():
            panel = fixture.bot.bot_components
            state, message, show, cache = AsyncMock(), AsyncMock(), AsyncMock(), {}
            message.from_user.id = 42
            state.get_data.side_effect = lambda: dict(cache)
            state.update_data.side_effect = lambda **kw: cache.update(kw)
            state.clear.side_effect = cache.clear

            async def call(op, mode, confirm):
                self.assertEqual(op, "whatsapp")
                return self.bot(mode, confirm)

            async def press(suffix):
                await panel.whatsapp(message, state, "component:whatsapp" + suffix, call=call, show=show)
                return show.await_args.args[1]

            self.assertIn("Выключено", await press(""))
            self.assertIn("отдельное подтверждение", await press(":prepare"))
            nonce = cache["calls_pending"][1]
            with patch.object(delivery, "download", side_effect=lambda out: out.write(payload)) as fetch:
                self.assertIn("установлен", await press(":apply:" + nonce))
                self.assertIn("устарело", await press(":apply:" + nonce))
                fetch.assert_called_once()
            self.arm.assert_not_called()
            self.assertIn("План действует", await press(":on"))
            nonce = cache["calls_pending"][1]
            await press("")
            self.assertIn("устарело", await press(":apply:" + nonce))
            await press(":on")
            nonce = cache["calls_pending"][1]
            self.assertIn("включена", await press(":apply:" + nonce))
            self.assertIn("устарело", await press(":apply:" + nonce))
            self.arm.assert_called_once()
        asyncio.run(run())


class Platform(unittest.TestCase):
    def test_restore_separate_live_mtu_only_on_recognised_awg(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(linux, "NET", Path(folder)), \
                patch.object(linux, "properties") as props, patch.object(linux, "running"), \
                patch.object(linux, "check_peers") as peers, patch.object(linux, "run") as run:
            unit = Path(folder) / "unit"
            unit.write_text("original")
            props.return_value = dict(ActiveState="active", FragmentPath=str(unit), NeedDaemonReload="no")
            def set_mtu(*args):
                self.assertEqual(args[:4], ("/usr/sbin/ip", "link", "set", "dev"))
                self.assertEqual(args[5], "mtu")
                (Path(folder) / args[4] / "mtu").write_text(args[6])
            run.side_effect = set_mtu
            for dev, mtu in (("antizapret-awg3", 1360), ("vpn-awg3", 1296)):
                link = Path(folder) / dev
                link.mkdir()
                (link / "mtu").write_text("1380")
                (link / "ifindex").write_text("17")
                entry = dict(mtu=mtu, unit=linux.sha(unit))
                linux.restore_mtu(dev, entry, True)
                self.assertEqual((link / "mtu").read_text(), str(mtu))
                linux.restore_mtu(dev, entry, True)
            self.assertEqual(run.call_count, 2)
            (link / "mtu").write_text("1380")
            for bad in (dict(mtu=0), dict(mtu=True), dict(mtu="1360"), dict(unit="changed")):
                with self.assertRaises(linux.Refused):
                    linux.restore_mtu(dev, {**entry, **bad}, False)
            peers.side_effect = linux.Refused("changed")
            with self.assertRaises(linux.Refused):
                linux.restore_mtu(dev, entry, True)
            self.assertEqual(run.call_count, 2)

    def test_expiry_requires_exact_receipt_remaining_file_and_live_peers(self):
        import awg_state
        import az_registry_store as registry
        dev = "vpn-awg3"
        with tempfile.TemporaryDirectory() as folder, patch.object(linux, "config") as conf, \
                patch.object(linux, "peer_state") as state, patch.object(registry, "load") as load:
            root = Path(folder)
            ledger = root / "var/lib/az-hub/state/expiry.tsv"
            ledger.parent.mkdir(parents=True)
            ledger.write_text("test\tvpn3\t100\n")
            path = conf.return_value = root / "server.conf"
            path.write_text("[Interface]\nMTU = 1380\n\n[Peer]\n# valid\nPublicKey = keep\n\n"
                            "[Peer]\n# test\nPublicKey = expired\n")
            peers = [("keep", "psk", "10.1.1.1/32", "off"), ("expired", "psk", "10.1.1.2/32", "off")]
            state.return_value = (["server"], peers, 0)
            entry = dict(signature=linux.peer_signature("awg", dev)[0], config=linux.sha(path))
            linux.expiry_proofs(root, {dev: entry})
            self.assertNotIn("psk", json.dumps(entry))
            awg_state.remove_peer(path, "expired")
            state.return_value = (["server"], peers[:1], 0)
            ref = hashlib.sha256(b'["awg3/vpn","expired"]').hexdigest()
            for receipt in ({}, {ref: 101}, {"other": 100}):
                load.return_value = {"card": {"expired_awg": receipt}}
                with self.assertRaises(linux.Refused):
                    linux.check_peers(dev, entry)
            load.return_value = {"card": {"expired_awg": {ref: 100}}}
            linux.check_peers(dev, entry)
            state.return_value = (["server"], peers, 0)
            with self.assertRaises(linux.Refused):
                linux.check_peers(dev, entry)
            state.return_value = (["server"], peers[:1], 0)
            path.write_text(path.read_text().replace("1380", "1360"))
            with self.assertRaises(linux.Refused):
                linux.check_peers(dev, entry)

    def test_downloader_is_bounded_and_unprivileged(self):
        with patch.object(subprocess, "run") as run, \
                patch.object(delivery.az_release, "signed_digest", return_value=delivery.SHA256) as verify:
            delivery.download(None)
        self.assertEqual(verify.call_args.args[0], delivery.TAG)
        argv = run.call_args.args[0]
        self.assertIn("--property=DynamicUser=yes", argv)
        self.assertIn("--property=CapabilityBoundingSet=", argv)
        self.assertIn(f"--property=LimitFSIZE={delivery.SIZE}", argv)
        self.assertEqual(argv[argv.index("--proto-redir") + 1], "=https")
        self.assertEqual(argv[argv.index("--max-filesize") + 1], str(delivery.SIZE))
        self.assertEqual(argv[-1], f"https://github.com/blindtechnique/az-hub/releases/download/{delivery.TAG}/{delivery.FILENAME}")
        self.assertNotIn("latest", argv[-1])

    def test_list_refresh_waiting_for_restart_is_idle_only_without_processes(self):
        for active, sub, main, control, expected in (
                ("activating", "auto-restart", 0, 0, False),
                ("inactive", "dead", 0, 0, False), ("failed", "failed", 0, 0, False),
                ("activating", "start-pre", 0, 19, True), ("activating", "start", 21, 0, True),
                ("activating", "start-post", 0, 0, True), ("active", "running", 0, 0, True),
                ("deactivating", "stop-post", 0, 0, True), ("reloading", "reload", 0, 0, True),
                ("activating", "auto-restart", 91, 0, True), ("activating", "auto-restart", 0, 91, True),
                ("unknown", "auto-restart", 0, 0, True)):
            with self.subTest(state=(active, sub, main, control)):
                response = (f"MainPID={main}\nControlPID={control}\n"
                            f"ActiveState={active}\nSubState={sub}")
                with patch.object(linux, "run", return_value=response) as command:
                    self.assertIs(linux.list_update_busy(command), expected)
                    command.assert_called_once_with("systemctl", "show", "antizapret-update.service",
                                                    "--property=ActiveState,SubState,MainPID,ControlPID")
        for partial in ("", "ActiveState=activating\nSubState=auto-restart\nMainPID=0",
                        "ActiveState=activating\nMainPID=0\nControlPID=0"):
            self.assertTrue(linux.list_update_busy(Mock(return_value=partial)))

    def test_wg_wait_extends_start_only_while_a_real_process_runs(self):
        wait = "ActiveState=activating\nSubState=auto-restart\nMainPID=0\nControlPID=0"
        running = wait.replace("auto-restart", "start-pre").replace("ControlPID=0", "ControlPID=42")
        command, clock, notify = Mock(return_value=wait), Mock(), Mock()
        assets.wait_for_lists(command, notify, clock)
        clock.sleep.assert_not_called()
        notify.assert_not_called()
        clock.monotonic.side_effect = [0, 0, 95]
        command.side_effect = [running, running, wait]
        assets.wait_for_lists(command, notify, clock)
        self.assertEqual(clock.sleep.call_count, 2)
        self.assertEqual(notify.call_count, 2)
        self.assertIn("EXTEND_TIMEOUT_USEC=", notify.call_args.args[0])
        clock.monotonic.side_effect = [0, 3600]
        with self.assertRaises(TimeoutError):
            assets.wait_for_lists(lambda *a: running, notify, clock)

    def test_list_refresh_blocks_switch_until_only_retry_timer_remains(self):
        with patch.object(linux, "properties", return_value=dict(ActiveState="inactive")), \
                patch.object(os, "geteuid", return_value=0), patch.object(linux, "verify"), \
                patch.object(Path, "exists", return_value=False) as pending, \
                patch.object(linux, "policy", return_value=sorted(linux.CIDRS)), patch.object(linux, "run") as run:
            run.return_value = "MainPID=0\nControlPID=0\nActiveState=activating\nSubState=auto-restart"
            self.assertFalse(linux.inspect(Path("/"), [])["busy"])
            pending.return_value = True
            self.assertTrue(linux.inspect(Path("/"), [])["busy"])
            pending.return_value = False
            run.return_value = "MainPID=71\nControlPID=0\nActiveState=activating\nSubState=start"
            self.assertTrue(linux.inspect(Path("/"), [])["busy"])

    def test_both_wg_helpers_serialize_their_shared_client_lock(self):
        spec = dict(devices=["antizapret", "vpn"], module="", nets=sorted(linux.CIDRS))
        units = linux.service_files(spec)
        first, second = map(linux.wg_unit, spec["devices"])
        self.assertIn("Type=notify", units[first])
        self.assertIn("wg-quick@vpn.service " + first + "\n", units[second])
        self.assertNotIn(second, units[first])
        self.assertNotIn(first, str(linux.service_files(dict(spec, devices=["vpn"]))))

    def test_cold_start_uses_both_trusted_lists_only_before_antizapret(self):
        with tempfile.TemporaryDirectory() as d, patch.object(linux, "RESULTS", Path(d)), \
                patch.object(linux, "run", return_value="other") as run, \
                patch.object(linux, "properties", return_value=dict(ActiveState="inactive")) as service:
            forward, drop = Path(d)/"forward-ips.txt", Path(d)/"drop-ips.txt"
            forward.write_text("\n".join(sorted(linux.CIDRS)) + "\n")
            with self.assertRaises(FileNotFoundError):
                linux.boot_policy()
            drop.write_text("103.4.8.0/22\n")
            self.assertEqual(linux.variant(linux.boot_policy()), "ovpn-13.ko")
            drop.write_text("157.240.1.1\n")
            self.assertFalse(linux.variant(linux.boot_policy()))
            drop.chmod(0o666)
            with self.assertRaises(ValueError):
                linux.boot_policy()
            drop.chmod(0o600)
            drop.write_text("")
            service.return_value = dict(ActiveState="active")
            with self.assertRaises(linux.Refused):
                linux.boot_policy()
            # A half loaded live ruleset must never be replaced with stale files.
            run.return_value = "antizapret-forward"
            with self.assertRaises(linux.Refused):
                linux.boot_policy()

    def test_changed_lists_at_boot_keep_stock_dco_without_retrying_or_forcing_module(self):
        nets = linux.CIDRS - {"103.4.8.0/22"}
        with patch.object(os, "uname", return_value=Mock(release=linux.KERNEL)), \
                patch.object(linux, "verify"), patch.object(linux, "module_ok", return_value=True), \
                patch.object(linux, "boot_policy", return_value=nets), patch.object(linux, "policy", return_value=nets), \
                patch.object(linux, "driver", return_value=linux.STOCK) as driver, patch.object(linux, "run") as run:
            linux.switch_driver("ovpn-14.ko", True, boot=True)
            with self.assertRaises(linux.Refused):
                linux.switch_driver("ovpn-14.ko", True)
            driver.return_value = linux.MODULES["ovpn-14.ko"]
            with self.assertRaises(linux.Refused):
                linux.switch_driver("ovpn-14.ko", True, boot=True)
            run.assert_not_called()

    @unittest.skipUnless(shutil.which("bash"), "requires bash")
    def test_stock_awg3_launcher_identifiable_by_restricted_recovery(self):
        source = Path(linux.__file__).with_name("awg3-datapath.sh").read_text()
        launcher = source[source.index("cmd_run()"):source.index("cmd_configure()")]
        # Record the exact exec arguments without touching the network or sockets.
        script = launcher + """
            set -eu
            PATH="$1"
            CONF=amneziawg-go
            IFACE=vpn-awg3
            err() { :; }
            ip() { echo cleanup; }
            rm() { :; }
            exec() { printf '%s\\0' "$@"; }
            cmd_run
        """
        with tempfile.TemporaryDirectory() as directory:
            engine = Path(directory) / "amneziawg-go"
            engine.touch(mode=0o755)
            cmd = ["bash", "--noprofile", "--norc", "-c", script, "test"]
            result = subprocess.check_output([*cmd, directory], cwd=directory)
            self.assertEqual(result, b"cleanup\n" + os.fsencode(engine) + b"\0-f\0vpn-awg3\0")
            with patch.object(os, "readlink", side_effect=PermissionError), \
                    patch.object(Path, "read_bytes", return_value=result.split(b"\n", 1)[1]):
                self.assertEqual(linux.executable("32"), str(engine))
            for path in (".", "/nonexistent"):
                failure = subprocess.run([*cmd, path], cwd=directory, capture_output=True)
                self.assertNotEqual(failure.returncode, 0)
                self.assertFalse(failure.stdout)

    def test_worker_resolves_packaged_openvpn_only_for_verified_mainpid(self):
        with tempfile.TemporaryDirectory() as directory:
            program = Path(directory)/"openvpn"
            program.touch(mode=0o755)
            with patch.object(os, "readlink", side_effect=PermissionError), \
                    patch.object(Path, "read_bytes", return_value=b"openvpn\0--config\0vpn-udp.conf\0"), \
                    patch("az_ovpn_speed.program", return_value="openvpn"), \
                    patch("az_ovpn_speed.process", return_value=(32, True)) as process, \
                    patch.object(linux, "run", return_value=directory):
                self.assertEqual(linux.executable("32", stock_openvpn="vpn-udp"), str(program))
                process.return_value = (33, True)
                with self.assertRaises(linux.Refused):
                    linux.executable("32", stock_openvpn="vpn-udp")
                with self.assertRaises(linux.Refused):
                    linux.executable("32")

    def test_udp21_requires_config_and_no_overlapping_tcp_interface_or_route(self):
        dev = "antizapret-udp"
        spec = dict(devices=[dev, "vpn-udp"], udp21=[dev])
        pools = {dev: "10.29.0.0/21", "antizapret-tcp": "10.29.16.0/21", "vpn-udp": "10.28.0.0/22"}
        links = [dict(ifname=dev, addr_info=[dict(local="10.29.0.1", prefixlen=21)]),
                 dict(ifname="wg", addr_info=[dict(local="10.29.8.1", prefixlen=24)])]
        routes = [dict(dev=dev, dst=pools[dev]), dict(dev="eth0", dst="default")]
        with patch.object(linux, "server_pool", side_effect=lambda d: ipaddress.IPv4Network(pools[d])), \
                patch.object(os.path, "lexists", return_value=True), \
                patch.object(linux, "run", side_effect=lambda *a: json.dumps(links if "address" in a else routes)):
            self.assertTrue(linux.boot_pools_ok(spec))
            for name, net in ((dev, "10.29.0.0/22"), ("antizapret-tcp", "10.29.4.0/22"),
                              ("vpn-udp", "10.28.0.0/21")):
                with patch.dict(pools, {name: net}):
                    self.assertFalse(linux.boot_pools_ok(spec))
            routes.append(dict(dev="other", dst="10.29.7.254"))
            self.assertFalse(linux.boot_pools_ok(spec))
            routes.pop()
            links[-1]["addr_info"][0]["local"] = "10.29.4.1"
            self.assertFalse(linux.boot_pools_ok(spec))

    def test_only_supported_live_udp_pools_are_selected(self):
        props = dict(MainPID="90", FragmentPath="/unit", NeedDaemonReload="no")
        with patch.object(linux, "trusted_path"), patch.object(linux, "sha", return_value="same"), \
                patch.object(linux, "dco_status", return_value=(True, 1)), \
                patch.object(linux, "executable", return_value="/usr/sbin/openvpn"), \
                patch.object(Path, "read_text", return_value=""), patch.object(Path, "is_file", return_value=True), \
                patch.object(os.path, "samefile", side_effect=lambda a, b: str(a) == str(b)), \
                patch.object(linux, "run") as run:
            with patch.object(linux, "check_udp21") as check:
                for transport, addr, prefix, allowed in (
                        ("udp", "10.29.0.1", 21, True), ("udp", "10.29.0.1", 22, True),
                        ("udp", "10.29.0.1", 20, False), ("udp", "10.29.1.1", 21, False),
                        ("tcp", "10.29.4.1", 21, False), ("tcp", "10.29.4.1", 22, True)):
                    run.return_value = json.dumps([dict(addr_info=[dict(local=addr, prefixlen=prefix)])])
                    row = linux.inspect_service("antizapret-" + transport, props, False)
                    self.assertTrue(row["dco"])
                    self.assertEqual(not row["reason"], allowed)
                check.assert_called_once_with("antizapret-udp")

    def test_first_offer_only_seeds_in_interactive_fresh_install(self):
        with patch.object(os, "geteuid", return_value=0), patch.object(calls, "console") as menu, \
                patch.object(calls, "stage") as prepare, patch.object(Path, "is_file", return_value=True), \
                patch.object(calls, "offline_pack", return_value=Path("/source/calls-linux-amd64")), \
                patch.object(os.path, "lexists", return_value=False) as exists, \
                patch.object(calls.sys.stdin, "isatty", return_value=False) as interactive:
            calls.main(["--first"])
            interactive.return_value = True
            exists.return_value = True
            calls.main(["--first"])
            menu.assert_not_called()
            prepare.assert_not_called()
            exists.return_value = False
            calls.main(["--first"])
            menu.assert_called_once_with(Path("/"), first=True)
            prepare.assert_called_once_with(Path("/"), Path("/source/calls-linux-amd64"))

    def test_vless_supports_each_published_transport_without_a_tls_requirement(self):
        def inbound(tag, network, security):
            return dict(tag=tag, protocol="vless", streamSettings=dict(network=network, security=security))

        tcp = inbound("clients", "tcp", "reality")
        xhttp = inbound("clients-xhttp", "xhttp", "reality")
        tls = inbound("clients-tls", "xhttp", "none")
        titles = ["TCP REALITY Vision", "XHTTP REALITY", "XHTTP TLS"]
        service = dict(MainPID="51", UnitFileState="enabled", FragmentPath="/unit", NeedDaemonReload="no")
        with tempfile.TemporaryDirectory() as work, patch.object(linux, "trusted_path"), \
                patch.object(linux, "sha", return_value=assets.XRAY), patch.object(linux, "executable"), \
                patch.object(os.path, "samefile", return_value=True), \
                patch.object(linux, "config", return_value=Path(work)/"server.json") as conf:
            def probe(*inbounds):
                data = json.dumps(dict(inbounds=list(inbounds))).encode()
                conf.return_value.write_bytes(data)
                info = linux.inspect_service("vless", service, False)
                self.assertEqual(conf.return_value.read_bytes(), data)
                return info
            for mask in range(1, 8):
                selected = [i for i in range(3) if mask & (1 << i)]
                info = probe(dict(tag="api"), *[(tcp, xhttp, tls)[i] for i in reversed(selected)])
                self.assertFalse(info["reason"])
                self.assertEqual(info["transports"], [titles[i] for i in selected])
            self.assertTrue(probe(dict(tcp, tag="foreign"))["reason"])
            for unknown in (tcp, None, dict(xhttp, streamSettings=None), dict(xhttp, protocol="other"),
                            dict(xhttp, streamSettings=tls["streamSettings"]),
                            inbound("clients-tls", "tcp", "none")):
                self.assertTrue(probe(tcp, unknown)["reason"])
            with patch.object(linux, "sha", return_value="custom"):
                self.assertIn("другая сборка", probe(xhttp)["reason"])

    def test_policy_subtracts_denied_ranges_and_does_not_add_routes(self):
        def ipset(*args):
            self.assertEqual(args[:2], ("ipset", "save"))
            return ("add antizapret-forward 31.13.24.0/21\nadd antizapret-forward 192.0.2.0/24"
                    if args[-1] == "antizapret-forward" else "add antizapret-drop 31.13.24.0/22")
        with patch.object(linux, "run", side_effect=ipset):
            self.assertEqual(linux.policy(), ["31.13.28.0/22"])
            self.assertFalse(linux.variant(linux.policy()))

    def test_dco_pair_requires_both_status_reports_and_no_extra_interfaces(self):
        devs = ["antizapret-udp", "vpn-udp"]
        rows = {dev: dict(pid="22", enabled="enabled", config="same") for dev in devs}
        spec = dict(devices=devs, nets=sorted(linux.CIDRS), module="ovpn-14.ko")
        with patch.object(linux, "properties", return_value=dict(ActiveState="active", UnitFileState="enabled")), \
                patch.object(linux, "sha", return_value="same"), patch.object(linux, "devices", return_value=devs), \
                patch.object(linux, "dco_ready", return_value=True), patch.object(linux, "policy", return_value=spec["nets"]), \
                patch.object(linux, "dco_status", return_value=(True, 1)) as status:
            linux.check_after(spec, rows, True)
            self.assertEqual(status.call_count, 2)
            status.side_effect = [(True, 1), (False, 1)]
            with self.assertRaisesRegex(linux.Refused, "DCO"):
                linux.check_after(spec, rows, True)

    def test_unknown_dco_and_inactive_tcp_are_never_selected(self):
        udp = ["antizapret-udp", "vpn-udp"]
        def props(name):
            active = any(name == linux.UNITS[dev][1] for dev in udp)
            return dict(ActiveState="active" if active else "inactive")
        with patch.object(os, "uname", return_value=Mock(release=linux.KERNEL, machine="x86_64")), \
                patch.object(linux, "properties", side_effect=props), patch.object(os, "geteuid", return_value=0), \
                patch.object(linux, "list_update_busy", return_value=False), \
                patch.object(linux, "verify"), patch.object(linux, "driver", return_value=linux.STOCK), \
                patch.object(linux, "policy", return_value=sorted(linux.CIDRS)), \
                patch.object(linux, "devices", return_value=udp) as devices, \
                patch.object(linux, "inspect_service", side_effect=lambda *a: dict(reason="", dco=True)), \
                patch.object(linux, "module_ok", return_value=True), patch.object(os.path, "lexists", return_value=False):
            services = linux.inspect(Path("/"), [])["services"]
            self.assertEqual(set(services), set(udp))
            self.assertFalse(any(row["reason"] for row in services.values()))
            devices.return_value = udp + ["unrelated"]
            services = linux.inspect(Path("/"), [])["services"]
            self.assertTrue(all(row["reason"] for row in services.values()))

    def test_status_and_driver_variants(self):
        self.assertEqual(linux.variant(linux.CIDRS), "ovpn-14.ko")
        self.assertEqual(linux.variant(linux.CIDRS - {"103.4.8.0/22"}), "ovpn-13.ko")
        self.assertEqual(linux.variant(linux.CIDRS, udp21=True), "ovpn-14-udp21.ko")
        self.assertEqual(linux.variant(linux.CIDRS - {"103.4.8.0/22"}, udp21=True), "ovpn-13-udp21.ko")
        self.assertFalse(linux.variant(["0.0.0.0/0"]))
        with patch("awg_stats_ovpn.ovpn_status", return_value="GLOBAL_STATS\tdco_enabled\t1\nCLIENT_LIST\tA\nEND\n"), \
                patch.object(Path, "lstat") as st:
            st.return_value.st_uid, st.return_value.st_mode = 0, 0o140600
            self.assertEqual(linux.dco_status("antizapret-udp"), (True, 1))
        with patch.object(linux, "module_ok", return_value=False), patch.object(linux, "run") as run, \
                patch.object(linux, "verify"):
            with self.assertRaises(linux.Refused):
                linux.switch_driver("ovpn-14.ko", True)
            run.assert_not_called()

    def test_prepare_upgrades_only_pinned_wg_controllers_and_resumes_a_partial_pair(self):
        def hashes(files):
            return {name: assets.hashlib.sha256(body).hexdigest() for name, body in files.items()}

        old = {"wg.py": b"old-az", "wg-vpn.py": b"old-vpn"}
        new = {"wg.py": b"new-az", "wg-vpn.py": b"new-vpn", "wg": b"engine"}
        with tempfile.TemporaryDirectory() as tmp, patch.dict(assets.HASHES, hashes(new), clear=True), \
                patch.dict(assets.PREVIOUS_WG, hashes(old), clear=True):
            root = Path(tmp)
            source, installed = root / "input", root / assets.PACK
            source.mkdir()
            installed.mkdir(parents=True)
            for name, data in new.items():
                (source / name).write_bytes(data)
                (installed / name).write_bytes(old.get(name, data))
            engine, az, vpn = (installed / name for name in ("wg", "wg.py", "wg-vpn.py"))
            engine_inode = engine.stat().st_ino
            vpn.write_bytes(b"edited")
            with self.assertRaises(ValueError):
                assets.stage(root, source)
            self.assertEqual((az.read_bytes(), vpn.read_bytes()), (old["wg.py"], b"edited"))
            vpn.write_bytes(old["wg-vpn.py"])
            az.write_bytes(new["wg.py"])
            az_inode = az.stat().st_ino
            assets.stage(root, source)
            self.assertEqual(vpn.read_bytes(), new["wg-vpn.py"])
            self.assertEqual((az.stat().st_ino, engine.stat().st_ino), (az_inode, engine_inode))
            assets.verify(installed)

    def test_upgrade_calls_engines_only_from_pinned_older_build(self):
        prior = {"wg": b"old", "wg-vpn": b"oldvpn", "amneziawg-go": b"oldawg"}
        wanted = {name: data + b"2" for name, data in prior.items()}
        def hashes(files):
            return {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}
        with tempfile.TemporaryDirectory() as work, patch.dict(assets.HASHES, hashes(wanted), clear=True), \
                patch.dict(assets.PREVIOUS_ENGINES, hashes(prior), clear=True):
            root = Path(work)
            src, dst = root / "incoming", root / assets.PACK
            src.mkdir()
            dst.mkdir(parents=True)
            for name in prior:
                (src / name).write_bytes(wanted[name])
                (dst / name).write_bytes(prior[name])
            (dst / "amneziawg-go").write_bytes(b"edited")
            with self.assertRaises(ValueError):
                assets.stage(root, src)
            self.assertEqual((dst / "wg").read_bytes(), prior["wg"])
            (dst / "amneziawg-go").write_bytes(prior["amneziawg-go"])
            assets.stage(root, src)
            self.assertEqual(assets.verify(dst), [])
            for name in wanted:
                self.assertEqual((dst / name).stat().st_mode & 0o777, 0o755)

    def test_pack_integrity_and_reuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "opt").mkdir()
            source = root / "input"
            source.mkdir()
            (source / "wg").write_bytes(b"pinned")
            with patch.dict(assets.HASHES, {"wg": assets.hashlib.sha256(b"pinned").hexdigest()}, clear=True):
                previous = os.umask(0o077)
                try:
                    assets.stage(root, source)
                finally:
                    os.umask(previous)
                self.assertEqual((root / assets.PACK).parent.stat().st_mode & 0o777, 0o755)
                assets.stage(root, source)
                original = (root / assets.PACK / "wg").stat().st_ino
                addon = source / "udp21"
                addon.mkdir()
                with patch.dict(assets.UDP21_HASHES, {"module": assets.hashlib.sha256(b"wide").hexdigest()}, clear=True):
                    (addon / "module").write_bytes(b"bad")
                    with self.assertRaises(ValueError):
                        assets.stage(root, source)
                    self.assertFalse((root / assets.UDP21_PACK).exists())
                    (addon / "module").write_bytes(b"wide")
                    assets.stage(root, source)
                    self.assertEqual((root / assets.UDP21_PACK / "module").read_bytes(), b"wide")
                    self.assertEqual((root / assets.PACK / "wg").stat().st_ino, original)
                    (addon / "module").unlink()
                    addon.rmdir()
                (root / assets.PACK / "wg").write_text("different")
                with self.assertRaises(ValueError):
                    assets.stage(root, source)


if __name__ == "__main__":
    unittest.main()
