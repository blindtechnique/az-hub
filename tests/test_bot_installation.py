"""Installation contract. No system users, services or network are needed."""
import os
from pathlib import Path
import sys
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_bot_runtime as runtime
import az_paths
import awg_rollback
import bot_upgrade


class IsolatedInstall(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dest = Path(tmp.name) / "opt"
        self.units = Path(tmp.name) / "units"
        self.units.mkdir()
        (self.dest / "bot-envs").mkdir(parents=True, mode=0o700)
        self.python = runtime.directory(self.dest) / "bin/python"
        self.edits = bot_upgrade.bot_files(ROOT, self.dest)

    def deploy(self):
        with patch.object(runtime, "account"):
            return {p: data for p, data, _ in bot_upgrade.isolated_files(
                self.dest, self.units, self.edits, self.python)}

    def install_bot(self, failure=None):
        from io import StringIO
        with patch.object(sys, "stdin", StringIO("123456:offline\n42,43\n")), \
                patch.object(runtime, "prepare", return_value=self.python), \
                patch.object(runtime, "account"), \
                patch.object(runtime, "verify_frontend", side_effect=failure), \
                patch("component_bundle.build", return_value=b"fixture"), \
                patch("parallel31.run", return_value=SimpleNamespace(returncode=1)), \
                patch("az_bot_envs.collect"):
            bot_upgrade.install(self.dest, self.units, "alpha")

    def test_first_bot_after_no_bot_and_retry(self):
        folder = self.dest / "bot"
        self.assertFalse(folder.exists())
        with self.assertRaisesRegex(ValueError, "stale"):
            self.install_bot(ValueError("stale"))
        self.assertFalse(folder.exists())
        self.assertFalse((self.dest / "bot.env").exists())
        self.assertFalse((self.units / "awg-bot.service").exists())
        self.install_bot()
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        self.assertEqual((folder / "awg_bot.py").read_bytes(), (ROOT / "bot/awg_bot.py").read_bytes())
        self.assertEqual((folder / "quick_keyboard.py").read_bytes(), (ROOT / "bot/quick_keyboard.py").read_bytes())
        self.assertEqual((folder / "mt_card.py").read_bytes(), (ROOT / "bot/mt_card.py").read_bytes())
        for name in ("client_connections.py", "client_confirm.py", "client_workflow.py", "bot_workers.py"):
            self.assertEqual((folder / name).read_bytes(), (ROOT / "bot" / name).read_bytes())

    def test_first_bot_preserves_existing_directory_and_rejects_symlink(self):
        folder = self.dest / "bot"
        folder.symlink_to(self.units, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "пути"):
            self.install_bot()
        self.assertFalse((self.units / "awg_bot.py").exists())
        folder.unlink()
        folder.mkdir()
        (folder / "extra").write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "stale"):
            self.install_bot(ValueError("stale"))
        self.assertEqual((folder / "extra").read_bytes(), b"keep")

    def test_bot_install_and_upgrade_provision_signer_outside_writable_state(self):
        root = self.dest.parent
        self.dest /= "antizapret-awg"
        state = az_paths.activate(self.dest)
        (self.dest / "bot-envs").mkdir(mode=0o700)
        self.python = runtime.directory(self.dest) / "bin/python"
        key = root / "var/lib/az-hub/backup.key"
        self.assertFalse(key.exists())
        self.install_bot()
        self.assertEqual(len(key.read_bytes()), 32)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.assertFalse(key.is_relative_to(state))
        # Simulate a pre-fix installation that never made a backup.
        key.unlink()
        with (patch.object(runtime, "prepare", return_value=self.python),
              patch.object(runtime, "account"),
              patch("runpy.run_path", return_value={"build": lambda *args: b"bundle"})):
            edits = bot_upgrade.prepare(self.dest, self.units, False, "alpha")
        self.assertNotIn(key, {path for path, _, _ in edits})
        self.assertEqual(len(key.read_bytes()), 32)
        key.chmod(0o400)
        before = key.read_bytes(), key.stat().st_ino, key.stat().st_mode
        self.install_bot()
        self.assertEqual((key.read_bytes(), key.stat().st_ino, key.stat().st_mode), before)
        service = (self.units / "az-hub-archive@.service").read_text()
        self.assertIn("ProtectSystem=strict", service.splitlines())
        for line in service.splitlines():
            if line.startswith(("ReadWritePaths=", "StateDirectory=")):
                for entry in line.split("=", 1)[1].split():
                    path = Path("/var/lib") / entry.lstrip("-")
                    self.assertFalse(Path("/var/lib/az-hub/backup.key").is_relative_to(path))

    def test_bot_leaves_invalid_signer_and_foreign_paths_untouched(self):
        root = self.dest.parent
        self.dest /= "antizapret-awg"
        self.dest.mkdir()
        key = root / "var/lib/az-hub/backup.key"
        key.parent.mkdir(mode=0o700, parents=True)
        other = root / "outside"
        other.write_bytes(b"x" * 32)
        other.chmod(0o600)
        for data, mode in ((b"invalid", 0o600), (b"a"*32, 0o644)):
            key.write_bytes(data)
            key.chmod(mode)
            with self.assertRaisesRegex(ValueError, "ключ подписи"):
                self.install_bot()
            self.assertEqual((key.read_bytes(), key.stat().st_mode & 0o777), (data, mode))
        key.unlink()
        key.symlink_to(other)
        with self.assertRaisesRegex(ValueError, "ключ подписи"):
            self.install_bot()
        self.assertTrue(key.is_symlink())
        self.assertEqual(other.read_bytes(), b"x" * 32)
        self.assertFalse((self.units / "awg-bot.service").exists())

    def test_bot_only_reserves_empty_calls_mount_and_leaves_existing_files(self):
        mount = self.dest / "az-hub-whatsapp"
        self.dest = self.dest / "antizapret-awg"
        (self.dest / "bot-envs").mkdir(parents=True)
        self.edits = bot_upgrade.bot_files(ROOT, self.dest)
        self.deploy()
        self.assertEqual(list(mount.iterdir()), [])
        self.assertEqual(mount.stat().st_mode & 0o777, 0o755)
        (mount / "keep").write_bytes(b"existing")
        mount.chmod(0o750)
        self.deploy()
        self.assertEqual((mount / "keep").read_bytes(), b"existing")
        self.assertEqual(mount.stat().st_mode & 0o777, 0o750)

    def test_bot_only_carries_complete_doctor(self):
        files = {path: (data, mode) for path, data, mode in self.edits}
        self.assertEqual(files[self.dest / "bot/doctor_guided.py"][0], (ROOT / "bot/doctor_guided.py").read_bytes())
        for name in ("awg-doctor-endpoints.sh", "awg-doctor-profiles.sh", "awg-doctor-kernel.sh",
                     "az_boot.py", "az_diagnosis_reboot.py", "az_calls_kernels.py",
                     "az_metrics.py", "az_diagnosis_net.py", "az_diagnosis_compare.py", "az_diagnosis_operations.py",
                     "az_diagnosis_route.py", "az_diagnosis.py", "az_diagnosis_ip.py", "az_diagnosis_repair.py", "az_console_doctor.py",
                     "awg-doctor.sh", "awg-doctor-deep.py", "awg-doctor-vless.py", "az_kmod.py"):
            self.assertEqual(files[self.dest / name],
                             ((ROOT / "overlay/bin" / name).read_bytes(), 0o755))
        self.assertNotIn(self.dest / ".layer-rev", files)
        self.assertNotIn(self.dest / "bot.env", files)

    def test_bot_only_includes_named_connection_templates(self):
        files = {path: data for path, data, _ in self.edits}
        self.assertEqual(files[self.dest / "bot/client_templates.py"], (ROOT / "bot/client_templates.py").read_bytes())
        for name in ("az_templates.py", "az_template_issue.py", "az_template_menu.py"):
            self.assertEqual(files[self.dest / name], (ROOT / "overlay/bin" / name).read_bytes())
        self.assertNotIn(self.dest / "connection-templates.json", files)

    def test_bot_only_upgrade_replaces_legacy_worker_dependencies(self):
        # No checkout on sys.path in the child. Model an older layer with
        # stale modules and no router library, without touching live services.
        for name in ("az_identity.py", "az_clients.py", "az_access.py", "az_share.py", "az_geo.py", "awg_stats.py"):
            (self.dest / name).write_text("raise RuntimeError('legacy API')")
        installed = {path: data for path, data, _ in self.edits}
        installed.update(self.deploy())
        for path, data in installed.items():
            if self.dest in path.parents:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
        subprocess.run([sys.executable, "-IB", "-c", """
import inspect, sys
sys.path.insert(0, sys.argv[1])
import az_bot_delivery, az_bot_presence, az_bot_geo, az_bot_limits, az_bot_admin, az_bot_clients
assert callable(az_bot_clients.respond) and callable(az_bot_admin.respond)
import az_bot_requests, az_bot_decisions, az_bot_support, az_console_requests
assert callable(az_console_requests.menu)
assert callable(az_bot_requests.respond) and callable(az_bot_decisions.change) and callable(az_bot_support.respond)
import az_access, awg_stats
import az_base_update, az_list_guard, az_dns_guard, az_warp
assert callable(az_dns_guard.refresh)
assert az_warp.base is az_base_update and callable(az_list_guard.refresh)
import az_bot_components, az_mtproxyl
import az_ingress, az_entrypoints, az_scan_watch
assert az_ingress.entry is az_entrypoints and az_ingress.az_scan_watch is az_scan_watch
assert az_bot_components.az_mtproxyl is az_mtproxyl and callable(az_mtproxyl.adopt)
import az_calls, az_calls_assets, az_calls_delivery, az_calls_linux
assert az_calls.delivery is az_calls_delivery and callable(az_calls_delivery.download)
assert az_calls.linux is az_bot_components.az_calls_linux is az_calls_linux
assert callable(az_calls.console) and callable(az_calls_assets.stage)
import az_mt_users
assert callable(az_mt_users.console)
assert az_bot_delivery.az_router.VENDORS
assert callable(az_bot_delivery.az_share.router_files)
assert callable(az_bot_presence.az_clients.stats_reader)
assert callable(az_bot_presence.az_clients.az_identity.server_id)
assert callable(az_bot_geo.az_geo.manage)
assert callable(az_access.router_command)
assert {"authorize", "wake", "list_presence"} <= set(inspect.signature(az_bot_limits.az_clients.request).parameters)
assert {"view", "readonly"} <= set(inspect.signature(awg_stats.server_info).parameters)
""", str(self.dest)], check=True)

    def test_system_qr_uses_only_apt(self):
        script = (ROOT / "patches/antizapret-awg-integration.sh").read_text()
        script += (ROOT / "overlay/bin/az_awg_kernel.sh").read_text()
        self.assertNotIn("--break-system-packages", script)
        self.assertNotIn("pip3 install", script)
        qr = script[script.index("install_qr() {"):].split("\n}", 1)[0] + "\n}\n"
        for available, result in ((True, 0), (False, 0), (False, 1)):
            stub = ("set -eu\nerr(){ echo warning; }\n"
                    'apt-get(){ echo "$@"; return ' + str(result) + "; }\n")
            output = subprocess.check_output(["bash", "-c", stub + qr.replace(
                "/usr/bin/python3", "true" if available else "false") + "install_qr"], text=True)
            self.assertEqual("python3-segno" in output, not available)
            self.assertEqual("warning" in output, bool(result))

    def test_gateway_upgrade_and_exact_legacy_match(self):
        template = (ROOT / "bot/awg-bot.service").read_text()
        deployed = self.deploy()
        unit = deployed[self.units / "awg-bot.service"].decode().replace(str(self.dest), "/opt/antizapret-awg")
        stripped = unit.replace("UnsetEnvironment=AWG_BOT_TOKEN\n", "")
        self.assertFalse(runtime.matches(template, stripped))
        stripped = stripped.replace("Environment=AZ_HUB_TELEGRAM_TRANSPORT=unix\n", "")
        old = stripped.replace(" az-hub-telegram.socket\n", "\n").replace(
            "RestrictAddressFamilies=AF_UNIX\n", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n")
        self.assertTrue(runtime.matches(template, old))
        path = self.units / runtime.TRANSPORT
        path.write_bytes(deployed[path])
        self.assertEqual(self.deploy()[path], deployed[path])
        path.write_bytes(deployed[path] + b"User=root\n")
        with self.assertRaises(ValueError):
            self.deploy()

    def test_sandbox_and_rollback_inventory(self):
        deployed = self.deploy()
        self.assertIn(self.dest / "az_bot_clients.py", deployed)
        self.assertIn(self.dest / "az_bot_files.py", deployed)
        for script in ("az_bot_requests.py", "az_bot_support.py", "az_bot_decisions.py", "az_bot_hwid.py",
                       "az_console_requests.py"):
            self.assertIn(self.dest / script, deployed)
        for script in ("quick_keyboard.py", "client_requests.py", "client_support.py", "request_review.py", "client_downloads.py", "client_guide.py", "client_hwid.py", "mt_card.py"):
            self.assertIn(self.dest / "bot" / script, {path for path, _, _ in self.edits})
        self.assertIn(self.dest / "bot/client_portal.py", {path for path, _, _ in self.edits})
        unit = deployed[self.units / "awg-bot.service"].decode()
        self.assertIn("UnsetEnvironment=AWG_BOT_TOKEN", unit.splitlines())
        self.assertIn("Environment=AZ_HUB_TELEGRAM_TRANSPORT=unix", unit.splitlines())
        self.assertIn("RestrictAddressFamilies=AF_UNIX", unit.splitlines())
        gateway = deployed[self.units / runtime.TRANSPORT].decode()
        self.assertIn("DynamicUser=yes", gateway)
        self.assertIn("LoadCredential=bot.env:" + str(self.dest / "bot.env"), gateway)
        self.assertNotIn("EnvironmentFile=", gateway)
        self.assertIn("PartOf=awg-bot.service", gateway)
        self.assertIn("CapabilityBoundingSet=\n", gateway)
        self.assertIn("-/run/az-hub-bot-ipc", gateway)
        self.assertIn("-/var/lib/az-hub-bot", gateway)
        gate = "BindReadOnlyPaths=/run/az-hub-outbound/check.sock:/run/az-hub-verify.sock"
        self.assertEqual([x for x in unit.splitlines() if x.startswith("BindReadOnlyPaths=")] + [gate],
                         [x for x in gateway.splitlines() if x.startswith("BindReadOnlyPaths=")])
        self.assertNotIn(gate, unit)
        source_gateway = (ROOT / "bot" / runtime.TRANSPORT).read_text()
        normalized = gateway.replace(str(self.dest / "bot.env"), "/var/lib/az-hub/state/bot.env")
        normalized = normalized.replace(str(self.dest), "/opt/antizapret-awg")
        prior = normalized.replace("Requires=az-hub-outbound.socket\nAfter=az-hub-outbound.socket\n", "")
        self.assertTrue(runtime.matches(source_gateway, prior.replace(gate + "\n", "")))
        self.assertFalse(runtime.matches(source_gateway, prior))
        self.assertFalse(runtime.matches(source_gateway, normalized.replace(gate + "\n", "")))
        self.assertIn("Requires=az-hub-outbound.socket", gateway.splitlines())
        self.assertIn("DirectoryMode=0700", deployed[self.units / "az-hub-outbound.socket"].decode())
        self.assertIn(self.dest / "az_bot_outbound.py", deployed)
        self.assertIn(self.dest / "bot/telegram_policy.py", {path for path, _, _ in self.edits})
        template = (ROOT / "bot/awg-bot.service").read_text()
        self.assertTrue(runtime.matches(template, unit.replace(str(self.dest), "/opt/antizapret-awg")))
        isolated = "InaccessiblePaths=-/opt/mtproxyl\n"
        self.assertIn(isolated, unit)
        socket_guard = "InaccessiblePaths=-/run/docker.sock\n"
        self.assertIn(socket_guard, unit)
        current = unit.replace(str(self.dest), "/opt/antizapret-awg")
        self.assertFalse(runtime.matches(template, current.replace(isolated, "")))
        previous = current.replace(socket_guard, "")
        self.assertTrue(runtime.matches(template, previous))
        old = previous.replace(isolated, "")
        self.assertTrue(runtime.matches(template, old))
        self.assertFalse(runtime.matches(template, old.replace("User=az-hub-bot", "User=root")))
        self.assertIn(b"touch /run/az-hub-components.lock", deployed[self.units / "az-hub-components.socket"])
        self.assertFalse(runtime.matches(template, template + "\nUser=root"))
        for key in ("User=az-hub-bot", "Group=az-hub-bot", "NoNewPrivileges=yes", "CapabilityBoundingSet=",
                    "Type=notify", "ProtectSystem=strict", "Environment=AZ_HUB_BOT_ISOLATED=1"):
            self.assertIn(key, unit.splitlines())
        self.assertIn("ExecStart=/usr/bin/env AZ_HUB_BOT_ISOLATED=1 ", unit)
        self.assertNotIn("AWG_BOT_TOKEN=", unit)
        self.assertNotIn("isolated-lab", unit)
        self.assertIn(str(self.python.parents[1]), unit)
        sockets = {n for n in runtime.UNITS if n.endswith(".socket")}
        # Only the transport may require this private endpoint.
        self.assertNotIn("az-hub-outbound.socket", unit)
        sockets.remove("az-hub-outbound.socket")
        self.assertEqual(set(unit.split("Requires=")[1].splitlines()[0].split()), sockets)
        with patch.object(awg_rollback, "SYSTEM", self.units):
            targets = set(awg_rollback.targets(self.dest))
            self.assertFalse(set(deployed) - targets)
            self.assertIn(self.dest / "bot/mt_card.py", targets)
            self.assertIn(self.dest / "bot/quick_keyboard.py", targets)
            frontend = runtime.frontend_files(self.dest, self.edits)
            self.assertIn(Path("bot/mt_card.py"), frontend)
            self.assertIn(Path("bot/quick_keyboard.py"), frontend)
            self.assertIn(Path("bot/client_connections.py"), frontend)
            for name in ("bot_workers.py", "client_workflow.py", "client_confirm.py"):
                self.assertIn(self.dest / "bot" / name, targets)
                self.assertIn(Path("bot") / name, frontend)
            for name in ("az_connections.py", "az_guide.py", "az_console_connections.py", "az_console_common.py",
                         "az_access_network.py", "az_access_units.py", "az_share_files.py", "az_share_policy.py"):
                self.assertIn(self.dest / name, targets)
                self.assertNotIn(name, {path.name for path in frontend})
            for name in ("az_mtproxyl.py", "az_mt_telemt.py", "az_mt_store.py", "az_mt_delivery.py",
                         "az_mt_users.py", "az_mt_policy.py", "az_mt_docker.py", "az_mt_selfmask.py",
                         "az_mt_status.py"):
                self.assertIn(self.dest / name, targets)
                self.assertIn((self.dest / name, (ROOT / "overlay/bin" / name).read_bytes(), 0o755), self.edits)
                self.assertNotIn(name, {path.name for path in frontend})
            for part in ("postinst.d", "header_postinst.d"):
                self.assertIn(self.units.parent.parent / "kernel" / part / "zz-az-hub-awg", targets)
        doctor = deployed[self.units / "az-hub-doctor@.service"].decode()
        self.assertIn("ProtectKernelModules=yes", doctor)
        self.assertIn("BindReadOnlyPaths=-/usr/lib/modules:/run/az-hub-bot-ipc/kmod/lib/modules", doctor)
        # Speed accounting can create /run/az-hub as root:root 0700 before the bot.
        clients = b"\n".join(data for path, data, _ in self.edits if path.parent == self.dest / "bot")
        self.assertNotIn(b"/run/az-hub/", clients)
        # Permit further reductions but require review for any new capability.
        net = {"CAP_NET_ADMIN"}
        write = net | {"CAP_DAC_OVERRIDE", "CAP_CHOWN", "CAP_FOWNER"}
        ceilings = {"delivery": net | {"CAP_SETUID", "CAP_SETGID"}, "doctor": net,
                    "limits": net, "profiles": write, "archive": write | {"CAP_FSETID"}}
        for name in sockets:
            body = deployed[self.units / name].decode()
            endpoint = body.split("ListenStream=")[1].splitlines()[0]
            self.assertEqual(Path(endpoint).parent, Path("/run/az-hub-bot-ipc"))
            self.assertIn(endpoint.encode(), clients)
            self.assertIn("DirectoryMode=0711", body)
            self.assertIn("SocketGroup=az-hub-bot", body)
            self.assertIn("SocketMode=0660", body)
            self.assertIn("StopWhenUnneeded=yes", body)
            if name == "az-hub-telegram.socket":
                self.assertIn("Accept=no", body.splitlines())
                self.assertIn("SocketUser=root", body.splitlines())
                continue
            service = deployed[self.units / name.replace(".socket", "@.service")].decode()
            self.assertNotIn("isolated-lab", service)
            for item in ("Accept=yes", "SocketUser=root", "SocketMode=0660"):
                self.assertIn(item, body.splitlines(), name)
            for item in ("NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes",
                         "LimitCORE=0", "RestrictSUIDSGID=yes", "LockPersonality=yes",
                         "ProtectKernelLogs=yes", "ProtectClock=yes", "UMask=0077", "StandardInput=socket"):
                self.assertIn(item, service.splitlines(), name)
            for limit in ("RuntimeMaxSec", "MemoryMax", "TasksMax"):
                self.assertRegex(service, rf"(?m)^{limit}=[1-9]", name)
            cap_lines = [s.partition("=")[2] for s in service.splitlines() if s.startswith("CapabilityBoundingSet=")]
            self.assertEqual(len(cap_lines), 1, name)
            caps = set(cap_lines[0].split())
            worker = name.removeprefix("az-hub-").removesuffix(".socket")
            self.assertFalse(caps - ceilings.get(worker, set()), name)
            self.assertIn("RestrictNamespaces=yes", service.splitlines(), name)
            self.assertIn("ProtectControlGroups=yes", service.splitlines(), name)
            self.assertRegex(service, r"(?m)^SystemCallFilter=~.*@mount .*@reboot ", name)
            if worker in ("archive", "profiles"):
                writes = service.split("ReadWritePaths=")[1].splitlines()[0]
                self.assertNotIn("/etc/antizapret-vless", writes)
                if worker == "archive":
                    self.assertIn("-/etc/az-hub", writes)  # appearance.lock for backups
                    self.assertNotIn("/var/lib/az-hub-hwid", writes)
            self.assertIn("-/etc/shadow", service)
            self.assertIn("RestrictAddressFamilies=", service)
            self.assertNotIn("EnvironmentFile=", service)
            self.assertIn("ConditionPathExists=/var/lib/az-hub/state/bot.env", service)
            self.assertIn("ReadOnlyPaths=/opt/antizapret-awg", service.splitlines())
            self.assertIn(self.dest / Path(service.split("ExecStart=")[1].splitlines()[0].split()[-1]).name, deployed)

    def test_system_service_permissions(self):
        net = {"CAP_NET_ADMIN"}
        raw = net | {"CAP_NET_RAW"}
        for path, caps in (("bot/awg-stats", net), ("bot/awg-expire", net),
                           ("bot/awg-reintegrate", raw),
                           ("overlay/systemd/awg3@", raw | {"CAP_NET_BIND_SERVICE"})):
            body = (ROOT / (path + ".service")).read_text()
            self.assertEqual(body.count("CapabilityBoundingSet="), 1)
            self.assertEqual(set(body.split("CapabilityBoundingSet=")[1].splitlines()[0].split()), caps)
            for entry in ("NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes",
                          "RestrictNamespaces=yes", "ProtectControlGroups=yes", "ProtectKernelModules=yes",
                          "SystemCallErrorNumber=EPERM", "RestrictSUIDSGID=yes"):
                self.assertIn(entry, body.splitlines(), path)
            self.assertRegex(body, r"(?m)^SystemCallFilter=~.*@mount .*@reboot ", path)
            if path.endswith("@"):
                self.assertIn("DeviceAllow=/dev/net/tun rw", body)
            else:
                self.assertIn("ProtectKernelTunables=yes", body)

    def test_restricted_jobs_and_unmodified_cli(self):
        import az_job_limits as jobs
        import az_stock
        self.assertIn(self.dest / "az_vless_speed.py", {path for path, _, _ in self.edits})
        cli = "/usr/local/bin/az-vless"
        args = ["stats", "--record"]
        work = Path("/run/az-hub/az-recovery-ab_1/tmp13243")
        base = Path("/root/antizapret")
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(jobs.vless_command(args), [cli, *args])
            self.assertEqual(jobs.vless_addresses()[:3], ["ip", "-n", "az-vless"])
            self.assertEqual(az_stock.export_command(base, work)[0], "unshare")
            os.environ["AZ_HUB_RESTRICTED_WORKER"] = "archive"
            addresses = jobs.vless_addresses()
            self.assertIn("--property=CapabilityBoundingSet=", addresses)
            self.assertIn("--property=NetworkNamespacePath=/run/netns/az-vless", addresses)
            self.assertIn("--property=User=nobody", addresses)
            with self.assertRaises(ValueError):
                jobs.vless_command(["speed-prepare", "--help"])
            speed = jobs.vless_command(["speed-prepare", "a"*64])
            self.assertIn("--property=ReadWritePaths=/run", speed)
            self.assertIn("--property=IPAddressDeny=any", speed)
            self.assertEqual(speed[-4:], ["--", cli, "speed-prepare", "a"*64])
            stock = az_stock.export_command(base, work)
            self.assertIn("--property=CapabilityBoundingSet=", stock)
            self.assertIn("--property=BindPaths=" + str(work) + ":/root/antizapret", stock)
            self.assertNotIn("BACKUP_PASS", repr(stock))
            for invalid in (base, work / "..", work.parent / "tmp1:/etc"):
                with self.assertRaises(ValueError):
                    az_stock.export_command(base, invalid)
            self.assertEqual(jobs.vless_command(["export", "name"]), [cli, "export", "name"])
            counters = jobs.vless_command(args, quota=True)
            self.assertIn("--property=IPAddressDeny=any", counters)
            self.assertIn("--setenv=AZ_QUOTA_SNAPSHOT=1", counters)
            self.assertEqual(counters[-4:], ["--", cli, *args])
            tag = "--property=RootDirectory=/tmp"
            edit = jobs.vless_command(["confirm", tag])
            self.assertEqual(edit[-4:], ["--", cli, "confirm", tag])
            self.assertNotIn(tag, edit[:-1])
            with patch.object(jobs, "_needs_hwid_header", return_value=True):
                binding = ["--device-key", "a"*64, "device-binding", "azd" + "0"*12]
                for action in ("bind", "reset"):
                    with patch.object(Path, "is_dir", return_value=False):
                        cmd = jobs.vless_command([*binding, action])
                    self.assertIn("--property=ConfigurationDirectory=az-subscription/guard", cmd)
                    self.assertIn("CAP_NET_BIND_SERVICE", str(cmd))
                    self.assertIn("TemporaryFileSystem=/var/log/nginx:", str(cmd))
                    self.assertNotIn("CAP_DAC_OVERRIDE", str(cmd))
                    with patch.object(Path, "is_dir", return_value=True):
                        existing = jobs.vless_command([*binding, action])
                    self.assertIn("--property=ReadWritePaths=/etc/az-subscription/guard", existing)
                    self.assertNotIn("ConfigurationDirectory", str(existing))
                for cmd in (edit, counters, jobs.vless_command([*binding, "off"])):
                    self.assertNotIn("az-subscription/guard", str(cmd))
                    self.assertNotIn("CAP_NET_BIND_SERVICE", str(cmd))
            with patch.object(jobs, "_needs_hwid_header", return_value=False):
                self.assertNotIn("CAP_NET_BIND_SERVICE", str(jobs.vless_command([*binding, "reset"])))
            with self.assertRaises(ValueError):
                jobs.doctor_command(["sh"])
            with self.assertRaises(ValueError):
                jobs.restore_command(work / "../hub.tar.gz")
            job = jobs.restore_command(work.parent / "open-hub/plain")
            self.assertIn("--setenv=AZ_HUB_JOB_ROLE", job)
            for cmd in (job, counters, edit, jobs.doctor_command(["/usr/local/bin/awg-doctor", "--deep"])):
                self.assertIn("--property=RestrictNamespaces=mnt net", cmd)
                self.assertIn("--property=ProtectSystem=strict", cmd)
                self.assertIn("--property=NoNewPrivileges=yes", cmd)
                self.assertNotIn("BACKUP_PASS", repr(cmd))

    def test_frontend_has_no_private_files_and_old_code_stays(self):
        self.edits.append((self.dest / "bot.env", b"secret", 0o600))
        current = self.deploy()
        self.assertEqual(self.deploy(), current)
        path, data, mode = self.edits[0]
        self.edits[0] = path, data + b"\n# test", mode
        self.assertNotEqual(self.deploy(), current)
        trees = list((self.dest / "bot-envs").glob("frontend-*"))
        self.assertEqual(len(trees), 2)
        self.assertIn(data, [(t / path.relative_to(self.dest)).read_bytes() for t in trees])
        for tree in trees:
            self.assertEqual({f.name for f in tree.iterdir()}, {"bot", "venv", "az_schedule.py", "az_reports.py"})
            self.assertTrue(all(not p.stat().st_mode & 0o022 for p in tree.rglob("*")))

    def test_access_units_are_staged_before_the_first_limit(self):
        staged = self.deploy()
        for ext in ("boot.service", "service", "timer"):
            path = self.units / ("az-hub-access." + ext)
            path.write_bytes(staged[path])
        self.assertNotIn(path, self.deploy())
        path.write_text("external")
        with self.assertRaisesRegex(ValueError, "Конфликт"):
            self.deploy()

    def test_running_frontend_must_match_in_same_pid(self):
        tree = self.dest/"42/root/run/az-hub-frontend"
        files = runtime.frontend_files(self.dest, self.edits)
        for name, data in files.items():
            (tree/name).parent.mkdir(parents=True,exist_ok=True)
            (tree/name).write_bytes(data)
        with patch.object(runtime.sp, "check_output", return_value="42"):
            runtime.verify_frontend(self.dest,self.edits,self.dest)
            module = tree/"bot/antizapret_settings.py"
            module.write_bytes(b"old")
            with self.assertRaisesRegex(ValueError,"antizapret_settings"):
                runtime.verify_frontend(self.dest,self.edits,self.dest)
            module.write_bytes(files[module.relative_to(tree)])
        with patch.object(runtime.sp, "check_output", side_effect=["42","43"]), self.assertRaises(ValueError):
            runtime.verify_frontend(self.dest,self.edits,self.dest)

    def test_active_stale_bot_triggers_rollback(self):
        from contextlib import ExitStack
        from unittest.mock import Mock
        edits = [*self.edits, (self.units/"awg-bot.service", b"new", 0o644)]
        run = Mock(return_value=SimpleNamespace(returncode=0))
        rolled_back = []
        def replace(stack,path,content,mode):
            stack.callback(rolled_back.append,path)
        with patch.object(runtime,"verify_frontend", side_effect=ValueError("old")) as check:
            with self.assertRaisesRegex(ValueError,"old"), ExitStack() as stack:
                bot_upgrade.apply(edits,stack,replace,run)
                stack.pop_all()
            check.assert_called_once_with(self.dest,edits)
        self.assertEqual(len(rolled_back),len(edits))
        self.assertEqual(sum(call.args[1] == "restart" for call in run.call_args_list),2)

    def test_foreign_units_and_no_bot(self):
        with patch.object(runtime, "account", side_effect=AssertionError):
            self.assertEqual(bot_upgrade.prepare(self.dest, self.units, False, "alpha"), [])
        other = self.units / "az-hub-limits.socket"
        other.write_text("external")
        with self.assertRaises(ValueError):
            self.deploy()
        self.assertEqual(other.read_text(), "external")
        (self.units / "awg-bot.service").write_text("ExecStart=/bin/false\n")
        with self.assertRaisesRegex(ValueError, "ExecStart"):
            self.deploy()

    def test_dedicated_account(self):
        user = SimpleNamespace(pw_uid=990, pw_gid=990, pw_name=runtime.USER, pw_dir="/nonexistent",
                               pw_shell="/usr/sbin/nologin")
        group = SimpleNamespace(gr_gid=990, gr_mem=[])
        with patch.object(runtime.pwd, "getpwnam", side_effect=[KeyError(), user, user, user]), \
                patch.object(runtime.pwd, "getpwall", return_value=[user]), \
                patch.object(runtime.grp, "getgrnam", return_value=group), \
                patch.object(os, "getgrouplist", return_value=[990]), patch.object(runtime.sp, "run") as create:
            runtime.account()
            self.assertIn("--system", create.call_args.args[0])
            group.gr_mem.append("unrelated")
            with self.assertRaises(ValueError):
                runtime.account()
            group.gr_mem.clear()
            user.pw_uid = 0
            with self.assertRaises(ValueError):
                runtime.account()
            create.assert_called_once()


if __name__ == "__main__":
    unittest.main()
