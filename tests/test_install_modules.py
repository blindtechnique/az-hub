"""Run the shipped installer from an unrelated cwd, without a network or host units."""
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "overlay/bin"
sys.path.insert(0, str(BIN))
import az_paths
import component_bundle


class InstallerModules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = component_bundle.build(ROOT)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.repo = self.work / "local checkout"
        self.entry = self.repo / "install.sh"
        self.lib = self.repo / "overlay/bin"
        self.host = self.work / "server"
        with zipfile.ZipFile(io.BytesIO(self.bundle)) as archive:
            archive.extractall(self.repo)
        self.modules = sorted(self.lib.glob("az_install_*.sh"))
        self.assertEqual(len(self.modules), 5)
        for file in (self.entry, *self.modules):
            self.assertEqual(file.read_bytes(), (ROOT / file.relative_to(self.repo)).read_bytes())
            text = file.read_text().replace('$(id -u)', '0')
            for path in ("/root/", "/etc/", "/opt/", "/var/lib/", "/usr/local/", "/run/"):
                text = text.replace(path, str(self.host) + path)
            file.write_text(text)
        self.trace = self.work / "trace"
        self.env = dict(PATH=str(self.work) + os.pathsep + os.environ["PATH"], AWG_REPO_BRANCH="alpha",
                        AWG_NO_BOOTSTRAP="1", TMPDIR=str(self.work), TRACE=str(self.trace))
        self.stub("systemctl", 'echo "$*" >>"$TRACE"; exit 91')
        self.stub("git", 'exit 92')

    def stub(self, name, body):
        file = self.work / name
        file.write_text("#!/bin/bash\nset -eu\n" + body + "\n")
        file.chmod(0o700)

    def invoke(self, *args, status=0, stdin=""):
        result = subprocess.run(["bash", self.entry, *args], cwd=self.work, env=self.env,
                                input=stdin, capture_output=True, text=True, timeout=15, start_new_session=True)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def test_standalone_bootstrap_reexecutes_the_cloned_installer(self):
        self.stub("git", '[[ $1 == clone && $4 == --branch && $5 == alpha ]]\n'
                         'cp -R "$CHECKOUT" "$7"\necho cloned >>"$TRACE"')
        self.env["CHECKOUT"] = str(self.repo)
        del self.env["AWG_NO_BOOTSTRAP"]
        self.entry = self.work / "bootstrap.sh"
        self.entry.write_bytes((self.repo / "install.sh").read_bytes())
        out = self.invoke("--plan", "--awg", "3.1")
        self.assertIn("План: сначала база", out)
        self.assertEqual(self.trace.read_text(), "cloned\n")

    def test_missing_empty_or_linked_module_fails_before_changes(self):
        other = self.work / "other.sh"
        other.write_text('echo unexpected >>"$TRACE"\n')
        for module in self.modules:
            original = module.read_bytes()
            for state in ("missing", "empty", "link"):
                with self.subTest(module=module.name, state=state):
                    module.unlink(missing_ok=True)
                    if state == "empty":
                        module.touch()
                    elif state == "link":
                        module.symlink_to(other)
                    self.assertIn(module.name, self.invoke("--update", "--plan", status=1))
                    self.assertFalse(self.trace.exists())
            module.unlink()
            module.write_bytes(original)

    def test_early_cli_and_stdin_validation_survive_a_partial_checkout(self):
        self.modules[0].unlink()
        self.assertIn("--awg3-ports", self.invoke("--help"))
        self.assertIn("Неизвестный флаг", self.invoke("--invalid", status=2))
        out = self.invoke("--install-bot", "--bot-token-stdin", stdin="invalid-secret\n", status=2)
        self.assertIn("Неверный формат токена", out)
        self.assertNotIn("invalid-secret", out)
        self.assertFalse(self.trace.exists())

    def prepare_plan(self):
        self.stub("ss", "exit 0")
        base = self.host / "root/antizapret/client.sh"
        base.parent.mkdir(parents=True)
        base.touch()
        entry = self.repo / "patches/antizapret-awg-integration.sh"
        entry.write_text('printf "%s\\n" "$@" >"$TRACE"\n')

    def test_existing_plan_keeps_pinned_ports_and_profiles(self):
        self.prepare_plan()
        state = self.host / "opt/antizapret-awg/install-state.env"
        state.parent.mkdir(parents=True)
        state.write_text("AWG_VER='both'\nAWG_MTU='1340'\n")
        profile = self.host / "etc/amnezia/amneziawg/existing.conf"
        profile.parent.mkdir(parents=True)
        profile.write_text("[Interface]\nPrivateKey = fixture\n")
        before = {p: p.read_bytes() for p in self.host.rglob("*") if p.is_file()}
        self.assertIn("--update", self.invoke("--plan", "--awg", "both", "--awg31", status=2))
        self.assertFalse(self.trace.exists())
        self.invoke("--plan", "--awg-ports", "42110,42111", "--awg3-ports", "42112,42113")
        args = self.trace.read_text().splitlines()
        self.assertIn("--plan", args)
        self.assertFalse({"--az-port", "--vpn-port", "--az3-port", "--vpn3-port"} & set(args))
        self.assertEqual(before, {p: p.read_bytes() for p in self.host.rglob("*") if p.is_file()})

    def test_fresh_plan_passes_both_layers_and_all_ports(self):
        self.prepare_plan()
        self.invoke("--plan", "--awg", "both", "--awg-ports", "42110,42111",
                    "--awg3-ports", "42112,42113", "--awg3-mtu", "1320", "--awg31")
        args = self.trace.read_text().splitlines()
        self.assertIn("--plan", args)
        self.assertNotIn("--reconfigure", args)
        for flag, value in (("--awg", "both"), ("--az-port", "42110"), ("--vpn-port", "42111"),
                            ("--az3-port", "42112"), ("--vpn3-port", "42113"), ("--mtu3", "1320"),
                            ("--random-trailers", "on"), ("--disable-cookies", "on")):
            self.assertEqual(args[args.index(flag) + 1], value)

    def test_invalid_admin_list_leaves_both_files_untouched(self):
        self.assertIn("Бот не установлен", self.invoke("--bot-admins", "42", status=1))
        unit = self.host / "etc/systemd/system/awg-bot.service"
        unit.parent.mkdir(parents=True)
        unit.write_text("[Service]\n")
        env = self.host / "opt/antizapret-awg/bot.env"
        env.parent.mkdir(parents=True)
        state = env.with_name("install-state.env")
        for file in (env, state):
            file.write_text("AWG_BOT_ADMINS=42\n")
        out = self.invoke("--bot-admins", "42,,43", status=2)
        self.assertIn("chat_id", out)
        for file in (env, state):
            self.assertEqual(file.read_text(), "AWG_BOT_ADMINS=42\n")
        self.assertFalse(self.trace.exists())

    def test_doctor_dependencies_precede_the_entry_on_legacy_upgrade(self):
        self.host.mkdir()
        doctor = self.host / "awg-doctor.sh"
        self.assertFalse(set(az_paths.DOCTOR_MODULES) &
                         {p.name for p in az_paths._state_consumers(self.lib, self.host)})
        doctor.write_text("# previous version\n")
        order = [p.name for p in az_paths._state_consumers(self.lib, self.host)]
        for name in az_paths.DOCTOR_MODULES:
            self.assertEqual((self.lib / name).read_bytes(), (BIN / name).read_bytes())
            self.assertLess(order.index(name), order.index(doctor.name))

    def test_mtproxyl_helpers_precede_installed_entry_points_on_legacy_upgrade(self):
        self.host.mkdir()
        names = set(az_paths.MTPROXYL_MODULES)
        self.assertEqual(names, {"az_mtproxyl.py", "az_mt_telemt.py", "az_mt_store.py", "az_mt_delivery.py",
                                 "az_mt_users.py", "az_mt_policy.py", "az_mt_docker.py", "az_mt_selfmask.py",
                                 "az_mt_status.py"})
        self.assertTrue(names.isdisjoint(p.name for p in az_paths._state_consumers(self.lib, self.host)))
        for entry in ("az_console_card.py", "az_bot_components.py"):
            (self.host / entry).touch()
            order = [p.name for p in az_paths._state_consumers(self.lib, self.host)]
            self.assertTrue(names.issubset(order[:order.index(entry)]))
            self.assertTrue(set(az_paths.CALL_MODULES).issubset(order[:order.index(entry)]))
            self.assertTrue(set(az_paths.MOVE_MODULES).issubset(order[:order.index(entry)]))
            self.assertTrue(set(az_paths.NODE_READERS).issubset(order[:order.index(entry)]))
            self.assertLess(order.index("az_entrypoints.py"), order.index("az_ingress.py"))
            if entry == "az_console_card.py":
                for name in ("az_console_connections.py", "az_console_common.py"):
                    self.assertLess(order.index(name), order.index(entry))
                self.assertLess(order.index("az_connections.py"), order.index(entry))
            self.assertEqual(len(order), len(set(order)))
            (self.host / entry).unlink()

    def test_legacy_console_without_bot_loads_antizapret_after_state_switch(self):
        # Only the existing helpers are replaced during this transition.
        # Without a bot unit there is no second pass via bot_upgrade.prepare().
        self.host.mkdir()
        for name in ("az_console.py", "az_console_protocols.py", "az_console_components.py", "az_console_info.py",
                     "az_schedule.py", "az_reports.py", "az_clients.py", "az_audit.py", "az_approval.py",
                     "az_base_update.py", "bot_upgrade.py"):
            (self.host / name).write_text("# previous version\n")
        for src in az_paths._state_consumers(self.lib, self.host):
            (self.host / src.name).write_bytes(src.read_bytes())
        probe = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import az_console_protocols as cli
seen = []
cli.select = lambda title, options, hint: seen.append((title, options))
cli.stock(Path(sys.argv[1]))
assert len(seen) == 1 and seen[0][0] == "AntiZapret" and "info" in seen[0][1] and "warp" not in seen[0][1]
import az_install_manifest
"""
        proc = subprocess.run([sys.executable, "-IB", "-c", probe, str(self.host)],
                              text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for name in ("az_list_guard.py", "az_dns_guard.py"):
            self.assertEqual((self.host / name).read_bytes(), (BIN / name).read_bytes())
        self.assertFalse((self.host / "az_bot_clients.py").exists())

    def test_legacy_console_refuses_incomplete_sources_before_switch(self):
        self.host.mkdir()
        (self.host / "az_console_protocols.py").touch()
        guard = self.lib / "az_dns_guard.py"
        guard.unlink()
        for state in ("missing", "empty", "link"):
            if state == "empty":
                guard.touch()
            elif state == "link":
                guard.unlink()
                guard.symlink_to(BIN / guard.name)
            with self.subTest(state=state), self.assertRaisesRegex(ValueError, guard.name):
                az_paths._state_consumers(self.lib, self.host)

    def test_incomplete_installer_cannot_replace_the_component_bundle(self):
        paths = [self.modules[0], *az_paths._state_consumers(self.lib, self.host)]
        paths.extend(self.lib / name for name in (
            *az_paths.BASE_UPDATE_MODULES, "az_access.py", "az_bot_runtime.py", "bot_upgrade.py",
            "az_console_protocols.py", "az_approval.py", "az_audit.py",
            *az_paths.REGISTRY_MODULES, *az_paths.STATS_MODULES, *az_paths.DOCTOR_MODULES,
            "az_clients.py", "az_console_common.py", "az_console_connections.py", "awg_stats.py", "az_install_manifest.py", *az_paths.MTPROXYL_MODULES))
        paths.extend(self.repo / "vless" / name for name in (
            "management.py", "management_confirm.py", "profile_delivery.py", "speed_routes.py", "xray_runtime.py"))
        for path in paths:
            original = path.read_bytes()
            path.unlink()
            with self.subTest(module=path.name), self.assertRaisesRegex(ValueError, path.name):
                component_bundle.build(self.repo)
            path.write_bytes(original)

    def test_empty_or_linked_python_module_cannot_replace_existing_bundle(self):
        helper = self.lib / "component_bundle.py"
        module = self.lib / "az_registry_cards.py"
        installed = self.work / "components.pyz"
        installed.write_bytes(self.bundle)
        module.write_bytes(b"")
        for state in ("empty", "link"):
            with self.subTest(state=state):
                if state == "link":
                    module.unlink()
                    module.symlink_to(BIN / module.name)
                proc = subprocess.run([sys.executable, "-IB", helper, installed],
                                      text=True, capture_output=True, timeout=10)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(module.name, proc.stderr)
                self.assertEqual(installed.read_bytes(), self.bundle)


if __name__ == "__main__":
    unittest.main()
