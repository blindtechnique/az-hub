"""Offline console update and same-server recovery contract."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"overlay/bin"), str(ROOT/"bot")]
import az_console as ui
import az_console_maintenance as menu
import az_console_restore as restore
import az_stock as stock
import hub_update as hub
import restore_guide
import update_install as tx


class Maintenance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = self.d = Path(tmp.name)
        for setting in (patch.multiple(hub, DEST=d, CURRENT=d/"current", AWG=d/"awg",
                                       STATE=d/"vless", STYLE=d/"style", PAGE=d/"page"),
                        patch.object(tx, "BOT_UNIT", d/"bot.service"),
                        patch.multiple(restore, BACKUPS=d, PENDING=d/"resume", BOOT=d/"boot"),
                        patch.object(menu, "STATUS", d/"report"), patch("sys.stdout", new=io.StringIO())):
            setting.start()
            self.addCleanup(setting.stop)
        self.channel = d/".hub-channel"
        self.channel.write_text("alpha")
        (d/".hub-rev").write_text("a"*12)
        self.target = "b"*40
        self.refs = {"alpha": self.target, "main": "c"*40}
        self.boot = d/"boot"
        self.boot.write_text("one")
        self.file = d/"hub-local.tar.gz"
        self.file.write_bytes(b"backup")

    def plan(self, target="alpha"):
        with patch.object(hub, "refs", return_value=(self.refs, {})), \
                patch.object(hub, "commit_stamp", return_value="202612131313 UTC"):
            return menu.plan_update(target)

    def test_release_not_branch_and_no_implicit_channel_write(self):
        with patch.object(hub, "stable_target", return_value=("v1.2.3", self.target, "switch")) as stable:
            plan, lines = self.plan("main")
        stable.assert_called_once_with("a"*12, switching=True)
        self.assertEqual(plan["sha"], self.target)
        self.assertIn("1.2.3", str(lines))
        self.assertIn("Инструменты консоли", lines)
        self.assertEqual(self.channel.read_text(), "alpha")
        self.channel.write_text("main")
        with patch.object(hub, "stable_target", return_value=("v1.2.3", self.target, "newer")):
            self.assertIsNone(self.plan("main")[0])
        with patch.object(hub, "stable_target", side_effect=ValueError), self.assertRaises(ValueError):
            self.plan("main")

    def test_old_release_checks_active_policies_before_confirm(self):
        registry = self.d / "client-registry.json"
        with patch.object(hub, "stable_target", return_value=("v1.1.1", self.target, "switch")):
            for group, reason in [
                ({"access": {"disabled_modes": ["vpn"]}}, "режимов"),
                ({"speed": {"up": 1, "down": 2}}, "скорости"),
                ({"budget": {"limit": 200, "throttle": 1}}, "скорости"),
                ({"budget": {"period": "month"}}, "квоты"),
            ]:
                registry.write_text(json.dumps({"groups": {"id": group}}))
                plan, lines = self.plan("main")
                self.assertIsNone(plan)
                self.assertIn(reason, lines[-1])
            registry.write_text("{")
            self.assertIsNone(self.plan("main")[0])
            registry.write_text('{"groups":{"id":{"access":{"until":123,"paused":false},"budget":{"limit":5}}}}')
            plan, lines = self.plan("main")
            self.assertIsNotNone(plan)
            self.assertIn("понадобится установщик", str(lines))
            hub.STATE.write_text('{"users":{"test":{"hub_access":{"disabled_modes":["vpn"]}}}}')
            self.assertIsNone(self.plan("main")[0])
            self.assertEqual(self.channel.read_text(), "alpha")

    def test_alpha_current_and_cancel(self):
        plan, lines = self.plan()
        self.assertIn("202612131313 UTC", plan["display"])
        with patch.object(menu, "plan_update", return_value=(plan, lines)), \
                patch.object(menu.info, "version", return_value="alpha"), \
                patch("builtins.input", side_effect=["2", "2", "0", "0"]), patch.object(menu, "launch") as start:
            menu.updates()
            start.assert_not_called()
        self.refs["alpha"] = "a"*40
        self.assertIsNone(self.plan()[0])

    def test_authority_is_not_a_json_field(self):
        plan, _ = self.plan()
        (self.d/"bot.env").write_text("AWG_BOT_ADMINS=1,2\n")
        with patch.object(menu.os, "geteuid", return_value=0), patch.object(tx, "command") as cmd:
            tx.verify_plan(tx.ConsolePlan(plan))
            cmd.assert_not_called()
            with self.assertRaises(ValueError):
                tx.verify_admin(dict(plan, actor=2, console=True))
            tx.BOT_UNIT.touch()
            with self.assertRaises(ValueError):
                tx.verify_plan(tx.ConsolePlan(plan))
            tx.verify_plan(dict(plan, actor=1))
            cmd.assert_called_once_with("systemctl", "is-active", "--quiet", "awg-bot")
            self.channel.write_text("main")
            with self.assertRaises(ValueError):
                tx.verify_plan(dict(plan, actor=1))

    def test_stale_and_non_root_plans(self):
        plan, _ = self.plan()
        for uid, issued in [(0, time.time()-180), (1, time.time()), (0, time.time()+30)]:
            with patch.object(menu.os, "geteuid", return_value=uid), patch.object(tx, "main") as main:
                with self.assertRaises(ValueError):
                    menu.worker(dict(plan, issued=issued))
                main.assert_not_called()

    def test_base_check_returns_to_updates_without_install(self):
        import az_setup_runner as runner
        setup = self.d / "setup"
        setup.write_text("ALTERNATIVE_CLIENT_IP=y\n")
        report = dict(state="unavailable", settings={}, reference=runner.BASE_COMMIT)
        with patch.object(menu, "STOCK_SETUP", setup), patch.object(menu, "launch") as launch, \
                patch.object(menu, "plan_update") as plan, patch.object(runner, "review_base", return_value=report), \
                patch.object(ui, "choose", side_effect=[4, 0, 0, 0]) as choose:
            menu.updates()
            self.assertEqual(choose.call_args_list[0].args[1][3], "Проверить код AntiZapret")
            self.assertIn("Ничего не изменено", choose.call_args_list[1].args[2])
            self.assertEqual(choose.call_args_list[2].kwargs["default"], 4)
            setup.unlink()
            menu.updates()
            self.assertEqual(len(choose.call_args_list[-1].args[1]), 3)
            plan.assert_not_called()
            launch.assert_not_called()

    def test_base_backup_preserves_only_contention_code(self):
        for rc, expected in ((menu.os.EX_TEMPFAIL, menu.os.EX_TEMPFAIL), (1, 1), (2, 1)):
            with self.subTest(rc=rc), patch.object(menu.os,"geteuid",return_value=0), \
                    patch.object(tx, "backup", side_effect=menu.sp.CalledProcessError(rc,["backup"])):
                self.assertEqual(menu.main(["base-backup"]),expected)

    def test_base_update_explicit_confirmation(self):
        import az_base_update as base
        setup = self.d / "setup"
        setup.touch()
        with (patch.object(menu, "STOCK_SETUP", setup), patch.object(base, "launch", return_value=0) as launch,
              patch.object(base, "status", return_value="OK"), patch.object(base, "plan", return_value=("digest", ["plan"])),
              patch.object(ui, "choose", side_effect=[5, 2, 0, 5, 2, 0, 0]),
              patch.object(ui, "approve", side_effect=[False, True])):
            menu.updates()
            launch.assert_not_called()
            menu.updates()
            launch.assert_called_once_with("digest", wait=True)

    def test_update_result_with_verified_archive_path(self):
        menu.STATUS.write_text(json.dumps(dict(display="1.2.3", target="main", phase="rolled_back",
                                               time=42, sha=self.target, backup="/saved", step="tools")))
        self.assertIn("/saved", menu.result())
        self.assertIn("откат", menu.result())
        self.assertNotIn("/saved", menu.result(dict(sha=self.target, issued=43)))

    def test_checkout_in_progress_or_interrupted(self):
        menu.STATUS.write_text(json.dumps(dict(phase="checkout", time=1, target="alpha", sha=self.target)))
        with patch.object(menu.recovery, "pending", return_value=False), patch.object(menu.sp, "run") as unit:
            unit.return_value.returncode = 0
            self.assertIn("Проверка версии", menu.result())
            unit.return_value.returncode = 3
            self.assertIn("прервана", menu.result())

    def test_set_parts_and_checksum(self):
        name = "backup-test.tar.gz"
        for part in (1, 2):
            (self.d/f"{name}.part{part:03d}").write_bytes(b"p")
        records = {"hub": (self.file.name, stock.checksum(self.file), 1),
                   "stock": (name, hashlib.sha256(b"pp").hexdigest(), 2)}
        guide = self.d/"restore.txt"
        guide.write_text(restore_guide.render(records, [], "lab"))
        with tempfile.TemporaryDirectory() as work:
            result = restore.prepare("both", guide, Path(work))
            self.assertEqual(result["stock"].read_bytes(), b"pp")
            self.file.write_bytes(b"changed")
            self.assertEqual(result["hub"].read_bytes(), b"backup")
        with tempfile.TemporaryDirectory() as work, self.assertRaises(ValueError):
            restore.prepare("both", self.d, Path(work))

    def test_resume_requires_success_boot_and_unchanged_copy(self):
        restore.remember(self.file, "x")
        with self.assertRaisesRegex(ValueError, "подтверждения"):
            restore.resume_file()
        (restore.PENDING/"stock-ok").write_text("x")
        with self.assertRaisesRegex(ValueError, "перезагрузки"):
            restore.resume_file()
        self.boot.write_text("two")
        self.assertEqual(restore.resume_file().read_bytes(), b"backup")
        restore.resume_file().write_bytes(b"changed")
        with self.assertRaises(ValueError):
            restore.resume_file()

    def test_transient_unit_limits(self):
        import az_base_update as base
        with patch.object(menu.sp, "run") as run, patch.object(menu, "result", return_value=""):
            run.return_value.returncode = 0
            menu.launch({})
            with patch.object(restore.stock, "stage", return_value="digest"):
                restore.native({"stock": self.file})
            base.launch("b"*64, wait=True)
            self.assertEqual(run.call_count, 3)
            for call, kind in zip(run.call_args_list, ("update", "restore", "base")):
                args = call.args[0]
                self.assertIn("--property=NoNewPrivileges=yes", args)
                self.assertEqual({a for a in args if str(a).startswith("--property=")}, set(menu.hub.job_properties(kind)))
                self.assertEqual("CAP_NET_ADMIN" in str(args), kind != "base")
                self.assertEqual("CAP_SYS_PTRACE" in str(args), kind == "update")
                self.assertNotIn("CAP_SYS_BOOT", str(args))
            self.assertIn("--wait", args)
            self.assertTrue(any(str(a).startswith("ExecStopPost=") for a in args))
        with self.assertRaises(ValueError):
            menu.hub.job_properties("other")

    def test_stock_profiles_change_after_export(self):
        files = set(stock.REQUIRED) | {"easyrsa3/pki/index.txt", "easyrsa3/pki/serial",
                                       "easyrsa3/pki/issued/active.crt"}
        with tarfile.open(self.file, "w:gz") as archive:
            for name in files:
                base = self.d / ("etc" if name.startswith("wireguard") else "etc/openvpn")
                p = base/name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(b"local")
                archive.add(p, arcname=name)
        stock.check_profiles(self.file, self.d)
        key = self.d/"etc/wireguard/key"
        key.write_bytes(b"other")
        with self.assertRaises(ValueError):
            stock.check_profiles(self.file, self.d)
        key.write_bytes(b"local")
        (self.d/"etc/openvpn/easyrsa3/pki/issued/extra.crt").touch()
        with self.assertRaises(ValueError):
            stock.check_profiles(self.file, self.d)

    def test_restore_refuses_changed_preview_or_cancel(self):
        for approved in (False, True):
            with patch.object(restore, "maintenance_lock", return_value=contextlib.nullcontext()), \
                    patch.object(restore, "checked", side_effect=[["old"], ["new"]]) as run, \
                    patch.object(restore, "review_pages", return_value=True), \
                    patch.object(ui, "approve", return_value=approved):
                if approved:
                    with self.assertRaisesRegex(ValueError, "изменился"):
                        restore.restore("hub", self.file)
                else:
                    restore.restore("hub", self.file)
                self.assertEqual(run.call_count, 1 + approved)
                self.assertTrue(all("--plan" in c.args[0] for c in run.call_args_list))

    def test_staging_rejects_symlink_and_legacy_preserves_clients(self):
        alias = self.d/"alias"
        alias.symlink_to(self.file)
        with self.assertRaises(ValueError):
            restore.prepare("hub", alias, self.d)
        cmd = restore.command("awg", self.file, True)
        self.assertIn("--preserve-profiles", cmd)
        self.assertNotIn("--accept-clients", cmd)
        self.assertNotIn("--migrate", restore.command("hub", self.file, True))

    def test_entry_points(self):
        with patch.object(ui, "dashboard", return_value=""), patch.object(menu, "main") as enter, \
                patch("builtins.input", side_effect=["7", "2", "5", "0", "0"]):
            ui.console(None, self.d)
            self.assertEqual([x.args[0] for x in enter.call_args_list], [["update"], ["restore"]])


if __name__ == "__main__":
    unittest.main()
