"""Local fixtures only. No real systemd, network or /etc changes."""
import contextlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_uninstall as u
import component_bundle
import restore_guide


class Uninstall(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.files = self.root / "vault"
        self.plan = u.Plan()
        self.args = SimpleNamespace(rollback=False, plan=False)

    def common_plan(self):
        plan = u.Plan()
        with patch.object(u, "SYSTEM", self.root), patch.object(u.events, "SYSTEM", self.root), \
                patch.multiple(u.speed, SYSTEM=self.root, HOOK=self.root / "no-hook"):
            plan.common()
        return plan

    def test_stats_service_both_installers_and_missing_unit(self):
        path = self.root / "awg-stats.service"
        timer = self.root / "awg-stats.timer"
        timer.write_bytes((ROOT / "bot" / timer.name).read_bytes())
        self.assertEqual(self.common_plan().units, {timer.name: str(timer)})
        template = (ROOT / "bot" / path.name).read_bytes()
        for python in (b"/opt/antizapret-awg/venv/bin/python", b"/usr/bin/python3"):
            with self.subTest(python=python):
                data = template.replace(b"/opt/antizapret-awg/venv/bin/python", python)
                self.assertIn(b"ExecStart=" + python + b" /opt/antizapret-awg/awg_stats.py poll\n", data)
                path.write_bytes(data)
                plan = self.common_plan()
                self.assertEqual(plan.units, {p.name: str(p) for p in (path, timer)})
                self.assertEqual(plan.files[str(path)], u.backup.digest(path))
                u.relocate(self.files, plan.files)
                u.restore_files(self.files, plan.files)
                self.assertEqual(path.read_bytes(), data)

    def test_stats_never_trust_execstart_alone_or_follow_a_link(self):
        path = self.root / "awg-stats.service"
        template = (ROOT / "bot" / path.name).read_bytes()
        system = template.replace(b"/opt/antizapret-awg/venv/bin/python", b"/usr/bin/python3")
        for body in (system.replace(b"/usr/bin/python3", b"/usr/local/bin/python3"),
                     system.replace(b"/stats.db", b"/other.db"), system + b"ExecStartPost=/bin/true\n",
                     template.replace(b"ProtectSystem=strict", b"ProtectSystem=no")):
            path.write_bytes(body)
            with self.assertRaisesRegex(ValueError, "awg-stats.service"):
                self.common_plan()
            self.assertEqual(path.read_bytes(), body)
        path.write_bytes(system)
        path.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "владельца и права"):
            self.common_plan()
        target = self.root / "other.service"
        path.rename(target)
        target.chmod(0o644)
        path.symlink_to(target)
        for missing in (False, True):
            if missing:
                target.unlink()
            with self.assertRaisesRegex(ValueError, "ссылк.*awg-stats.service"):
                self.common_plan()
            self.assertEqual(path.readlink(), target)

    def test_generated_common_units_and_local_edits(self):
        import az_bot_runtime as bot
        # Deployment now provisions the archive key and component directory.
        # Keep all of those writes in the fixture, including when CI runs as root.
        stage = Path(self.enterContext(tempfile.TemporaryDirectory()))
        dest = stage / u.DEST.relative_to("/")
        dest.mkdir(parents=True)
        u.az_paths.activate(dest)
        runtime = dest / "bot-envs" / ("cpython-312-" + "0" * 64 + "-isolated") / "bin/python"
        with patch.multiple(bot, account=lambda: None, frontend=lambda *_: "frontend-" + "1" * 64, _plans={}):
            edits = bot.deployment(dest, self.root, [], runtime)
        for path, body, _ in edits:
            if path.is_relative_to(self.root):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body.replace(str(stage).encode(), b""))
        for name in ("awg-expire.service", "awg-expire.timer", "awg-reintegrate.service"):
            (self.root / name).write_bytes((ROOT / "bot" / name).read_bytes())
        for legacy in (False, True):
            watch = u.safe_update.recovery_units(legacy=legacy)
            for ext, text in zip((".service", ".timer"), watch):
                (self.root / (u.safe_update.WATCH + ext)).write_text(text)
            (self.root / (u.speed.UNIT + ".socket")).write_text(u.speed.OLD_LISTENER if legacy else u.speed.LISTENER)
            (self.root / (u.speed.UNIT + "@.service")).write_text(u.speed.OLD_WORKER if legacy else u.speed.WORKER)
            plan = self.common_plan()
            self.assertEqual(set(plan.files), {str(p) for p in self.root.rglob("*") if p.is_file()})
        reader = self.root / "az-hub-reader@.service"
        current = reader.read_bytes()
        previous = b"".join(line for line in current.splitlines(True) if not line.startswith(b"RuntimeDirectory"))
        self.assertNotEqual(current, previous)
        reader.write_bytes(previous)
        self.assertIn(str(reader), self.common_plan().files)
        reader.write_bytes(current.replace(b"RuntimeDirectoryMode=0700\n", b""))
        with self.assertRaisesRegex(ValueError, "az-hub-reader"):
            self.common_plan()
        reader.write_bytes(current)
        for name in ("awg-bot.service", "awg-expire.timer", "az-hub-reader@.service", "az-hub-reader.socket",
                     "az-hub-telegram.service", "az-hub-telegram.socket", "az-hub-access.quota.timer"):
            with self.subTest(name=name):
                path = self.root / name
                original = path.read_bytes()
                path.write_bytes(original + b"# local\n")
                with self.assertRaisesRegex(ValueError, name):
                    self.common_plan()
                path.write_bytes(original)

    def test_legacy_modes_explain_migration_before_service_inspection(self):
        hub = u.RemovalHub(self.root)
        hub.etc.mkdir(parents=True)
        path = hub.etc / "services.env"
        with patch.object(u.Plan, "common", side_effect=AssertionError("unexpected service inspection")):
            for mode in ("keep", "replace", ""):
                data = (f"MODE={mode}\n" if mode else "") + "AZ_IFACE=antizapret\nVPN_IFACE=vpn\n"
                path.write_text(data)
                with self.assertRaisesRegex(ValueError, "(?s)" + (mode or "replace") + ".*--migrate.*--uninstall --plan"):
                    u.discover(hub)
                self.assertEqual(path.read_text(), data)
                self.assertFalse(hub.store.exists())
            path.write_text("MODE=custom\n")
            with self.assertRaisesRegex(ValueError, "Неизвестная схема"):
                u.check_awg_mode(hub)
            path.write_text("MODE=parallel\n")
            u.check_awg_mode(hub)

    def test_kernel_hooks_only_owned_scripts(self):
        etc = self.root / "etc"
        own, foreign, dpkg = u.az_kmod.hooks(etc)
        u.az_kmod.install([own, foreign, dpkg])
        foreign.write_text("# local changes")
        hub = SimpleNamespace(awg=True, reg=self.root/"registry", db=self.root/"stats.db")
        with patch.multiple(u, SYSTEM=etc/"systemd/system", DEST=self.root/"opt", BIN=self.root/"bin"), \
                patch.object(u.safe_update.rollback, "targets", return_value=[]):
            self.plan.tools(hub)
        self.assertIn(str(own), self.plan.files)
        self.assertIn(str(dpkg), self.plan.files)
        self.assertNotIn(str(foreign), self.plan.files)
        self.assertEqual(foreign.read_text(), "# local changes")

    def test_access_code_policies_retire_with_their_services(self):
        with patch.object(u, "SYSTEM", self.root), patch.object(u.events, "TUNNELS", ()), \
                patch.object(u.speed, "HOOK", self.root / "no-hook"), patch.object(u.az_access, "run"):
            u.az_access.install_timer(self.root)
            policies = list(u.az_access.code_dropins(self.root))
            other = policies[0].with_name("local.conf")
            other.write_text("# local")
            self.plan.common()
            self.assertTrue(all(str(p) in self.plan.files for p in policies))
            self.assertNotIn(str(other), self.plan.files)
            policies[0].write_text("# local replacement")
            with self.assertRaises(ValueError):
                u.Plan().common()

    def test_retire_state_files_without_foreign_data_and_restore_layout(self):
        code = self.root / "opt/antizapret-awg"
        code.mkdir(parents=True)
        marker = code / ".state-v1"
        marker.write_bytes(b"1\n")
        marker.chmod(0o600)
        state = self.root / "var/lib/az-hub/state"
        state.mkdir(mode=0o700, parents=True)
        known = ("bot.env", "install-state.env", ".backup-signing-key", ".hub-channel",
                 ".bot-superadmins.json", ".release-alerts.json", ".release-alerts-123.json")
        mutable = ("client-registry.json", "stats.db", "access-status.json", "expiry.tsv")
        untouched = ("private.txt", "client-registry.lock", "client-registry.actions.lock",
                     "clients/untracked/file.conf", ".before-restore-demo/paths.json")
        for name in known + mutable + untouched:
            path = state / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name)
            path.chmod(0o600)
        hub = u.RemovalHub(self.root)
        with patch.object(u, "DEST", code):
            self.plan.data_files(hub)
        self.assertEqual(set(self.plan.mutable), {str(state / name) for name in mutable})
        self.assertEqual(set(self.plan.files), {str(marker), *(str(state / name) for name in known)})
        u.relocate(self.files, self.plan.files)
        self.assertFalse(marker.exists())
        self.assertTrue(all(not (state / name).exists() for name in known))
        self.assertTrue(all((state / name).read_text() == name for name in untouched))
        u.restore_files(self.files, self.plan.files)
        self.assertEqual(u.RemovalHub(self.root).dest, state)
        self.assertTrue(all((state / name).read_text() == name for name in known))
        with patch.object(u, "DEST", code):
            marker.chmod(0o644)
            with self.assertRaises(ValueError):
                u.Plan().data_files(hub)
            marker.chmod(0o600)
            marker.write_bytes(b"unknown")
            with self.assertRaises(ValueError):
                u.Plan().data_files(hub)
            (code / u.az_paths.TRANSFER).touch()
            with self.assertRaisesRegex(ValueError, "завершите"):
                u.discover(hub)

    def test_move_only_confirmed_files_and_restore(self):
        template = "awg-quick@.service.d/override.conf"
        data = (ROOT / "overlay/systemd" / template).read_bytes()
        for name in ("antizapret-awg", "vpn-awg"):
            path = self.root / template.replace("@", "@" + name)
            path.parent.mkdir()
            path.write_bytes(data)
            self.plan.add(path, data)
        custom = self.root / template
        custom.parent.mkdir()
        custom.write_text("custom")
        other = path.with_name("local.conf")
        other.write_text("keep")
        with self.assertRaises(ValueError):
            self.plan.add(custom, data)
        u.relocate(self.files, self.plan.files)
        self.assertFalse(path.exists())
        self.assertEqual(custom.read_text(), "custom")
        self.assertEqual(other.read_text(), "keep")
        u.restore_files(self.files, self.plan.files)
        self.assertEqual(path.read_bytes(), data)
        u.restore_files(self.files, self.plan.files)

    def test_no_follow_and_no_overwrite(self):
        target = self.root / "foreign"
        target.write_text("outside")
        link = self.root / "az-hub"
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            self.plan.add(link)
        self.plan.link(link, self.root / "wrong")
        self.assertFalse(self.plan.files)
        parent = self.root / "redirect"
        parent.symlink_to(self.root)
        with self.assertRaises(ValueError):
            self.plan.add(parent / "foreign")
        self.plan.link(link, target)
        u.relocate(self.files, self.plan.files)
        self.assertEqual(target.read_text(), "outside")
        link.write_text("replacement")
        with self.assertRaises(ValueError):
            u.restore_files(self.files, self.plan.files)
        self.assertEqual(link.read_text(), "replacement")

    def test_change_during_operation_undo(self):
        a, b = self.root / "first", self.root / "second"
        for path in (a, b):
            path.write_text("ours")
            self.plan.add(path)
        b.write_text("other")
        with self.assertRaises(ValueError):
            u.relocate(self.files, self.plan.files)
        u.restore_files(self.files, self.plan.files)
        self.assertEqual(a.read_text(), "ours")
        self.assertEqual(b.read_text(), "other")

    def test_shared_hook_roundtrip(self):
        path = self.root / "custom-up.sh"
        old = b"#!/bin/bash\n# admin\n" + u.HOOK + b"echo local\n"
        path.write_bytes(old)
        path.chmod(0o750)
        self.plan.add(path)
        with patch.object(u, "CUSTOM", path):
            u.relocate(self.files, self.plan.files)
            self.assertEqual(path.read_bytes(), old.replace(u.HOOK, b""))
            self.assertEqual(path.stat().st_mode & 0o777, 0o750)
            u.restore_files(self.files, self.plan.files)
            self.assertEqual(path.read_bytes(), old)

    def test_closed_stock_clients(self):
        row = dict(name="user", source="wg/antizapret", ref="a"*64)
        groups = {"card": dict(refs=[row["ref"]], access={"until": 0, "paused": False})}
        cards = {"card": dict(profiles=[row], revision="1")}
        with patch.object(u.clients, "inspect", return_value=dict(issues=[], records=[row])), \
             patch.object(u.clients, "load", return_value=groups), patch.object(u.clients, "cards", return_value=cards):
            self.assertTrue(u.inventory(self.root)["stock"])
            for rule in (dict(paused=True), dict(until=1), dict(disabled_modes=["az"])):
                groups["card"]["access"] = rule
                with self.assertRaisesRegex(ValueError, "штатного клиента"):
                    u.inventory(self.root)
            groups["card"]["access"] = {}
            groups["card"]["connections"] = {"wg": {"az": False}}
            with self.assertRaises(ValueError):
                u.inventory(self.root)
            groups["card"]["connections"] = {"vless": {"az": False}}
            self.assertTrue(u.inventory(self.root)["stock"])
            groups["card"].pop("connections")
            groups["card"]["budget"] = dict(used=10, limit=10)
            with patch.object(u.clients, "exhausted", return_value=True), self.assertRaises(ValueError):
                u.inventory(self.root)

    def test_verified_pair(self):
        records = {}
        for kind, prefix in (("hub", "hub"), ("stock", "backup")):
            path = self.root / (prefix + "-old.tar.gz")
            with tarfile.open(path, "w:gz") as archive:
                archive.addfile(tarfile.TarInfo("contents"))
            records[kind] = (path.name, u.backup.digest(path), 1)
        receipt = self.root / "restore.txt"
        receipt.write_text(restore_guide.render(records, [], ""))
        self.assertEqual(len(u.verify(self.root)), 3)
        path.write_bytes(b"damaged")
        with self.assertRaisesRegex(ValueError, "SHA256"):
            u.verify(self.root)

    def test_plan_refuses_cross_device_including_custom_hook(self):
        path = self.root / "custom-up.sh"
        path.write_bytes(u.HOOK)
        self.plan.add(path)
        with patch.object(u, "STORE", self.root / "not-created"), patch.object(u, "CUSTOM", path):
            u.check_filesystem(self.plan)
            self.assertFalse(u.STORE.exists())
            with patch.object(Path, "lstat") as stat:
                stat.return_value.st_dev = self.root.stat().st_dev + 1
                with self.assertRaisesRegex(ValueError, "разных файловых системах"):
                    u.check_filesystem(self.plan)

    def test_confirm_exact(self):
        for value in ("", "y", "yes", "REMOVE AZ HUB ", "REMOVE AZ HUB"):
            with patch("builtins.input", return_value=value):
                self.assertEqual(u.confirm(u.CONFIRM), value == u.CONFIRM)

    def test_gates(self):
        self.plan.clients = dict(stock=[], layer=[], shares=0)
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stack.enter_context(patch.object(u.os, "geteuid", return_value=0))
            stack.enter_context(patch("az_stock.private_directory"))
            stack.enter_context(patch("az_stock.password", return_value="demo-passphrase"))
            stack.enter_context(patch.object(u, "STORE", self.root))
            stack.enter_context(patch.object(u, "PENDING", self.root / ".pending"))
            tty = stack.enter_context(patch.object(sys.stdin, "isatty", return_value=True))
            discover = stack.enter_context(patch.object(u, "discover", return_value=self.plan))
            bundle = stack.enter_context(patch.object(u.backup, "bundle", return_value=self.root))
            verify = stack.enter_context(patch.object(u, "verify", return_value=["a"]))
            confirm = stack.enter_context(patch.object(u, "confirm", return_value=False))
            apply = stack.enter_context(patch.object(u, "apply"))
            self.args.plan = True
            u.main(self.args)
            self.args.plan = False
            tty.return_value = False
            with self.assertRaises(ValueError):
                u.main(self.args)
            bundle.assert_not_called()
            tty.return_value = True
            bundle.side_effect = OSError("no space")
            with self.assertRaises(OSError):
                u.main(self.args)
            confirm.assert_not_called()
            bundle.side_effect = None
            u.main(self.args)
            confirm.assert_called_once()
            confirm.return_value = True
            verify.side_effect = [["a"], ["b"]]
            with self.assertRaisesRegex(ValueError, "архивы"):
                u.main(self.args)
            verify.side_effect = None
            discover.side_effect = [self.plan, u.Plan()]
            with self.assertRaisesRegex(ValueError, "План изменился"):
                u.main(self.args)
            apply.assert_not_called()

    def test_partial_rollback_drops_locks_before_restart(self):
        import host_guard
        held = []

        @contextlib.contextmanager
        def lock():
            held.append(True)
            try:
                yield
            finally:
                held.pop()

        def refresh(state):
            self.assertFalse(held)
            if not path.exists():
                raise ValueError("foreign port disappeared")

        path = self.root / "unit.service"
        path.write_text("previous")
        self.plan.add(path)
        folder = self.root / ".uninstall-1"
        folder.mkdir()
        pending = self.root / ".uninstall-pending"
        hub = SimpleNamespace(locked=lock, db=self.root / "db")
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            for name, value in (("STORE", self.root), ("PENDING", pending), ("QUEUES", self.root / "queues"),
                                ("refresh", refresh), ("run", lambda *args: ""), ("inventory", lambda *_: {}),
                                ("protected", lambda *_: {}), ("discover", lambda *_: self.plan)):
                stack.enter_context(patch.object(u, name, value))
            check = stack.enter_context(patch.object(host_guard, "verify"))
            with self.assertRaisesRegex(ValueError, "foreign port"):
                u.apply(self.plan, folder, hub)
            check.assert_not_called()
            self.assertFalse(pending.exists())
            # A second failure during rollback must not hide the first error.
            folder.mkdir()
            with patch.object(u, "refresh", side_effect=[ValueError("foreign port"), OSError("restart failed")]), \
                    self.assertRaisesRegex(ValueError, "(?s)foreign port.*restart failed"):
                u.apply(self.plan, folder, hub)
            self.assertTrue(pending.is_dir())
            u.recover(pending, u.backup.read(pending / "journal.json"))
        self.assertEqual(path.read_text(), "previous")
        self.assertFalse(pending.exists())

    def test_post_check_retires_only_planned_vless_listeners(self):
        import host_guard as guard
        import units
        config = dict(port=38443, old_ports=[34443], xhttp_port=24443, transit="10.202.0.0/30")
        entry = ["tcp 0.0.0.0:38443", "tcp 0.0.0.0:34443"]
        xhttp, feed = "tcp 0.0.0.0:24443", "tcp " + guard.FEED_ADDRESS
        request = "az-vless-feed@7-127.0.0.1:18089-127.0.0.1:54510.service"
        other = "az-vless-feed@other.service"
        keep = {"tcp 192.0.2.1:18089": "foreign", "tcp 0.0.0.0:22": "sshd"}
        after = dict(units=["ssh.service", other], ports=keep, dns=["127.1.1.1"])
        with patch.object(u, "SYSTEM", self.root):
            for name, body in units.units(config).items():
                (self.root / name).write_text(body)
                self.plan.unit(name, body)
            before = dict(units=[*self.plan.units, request, *after["units"]], entry=entry,
                          xhttp=xhttp, feed="verified", dns=after["dns"],
                          ports={**keep, **dict.fromkeys([*entry, xhttp, feed], "systemd")})
            with patch.object(guard, "snapshot", return_value=before):
                protected = u.protected(self.plan)
        with patch.object(guard, "snapshot", return_value=after):
            guard.verify(protected, 1)
        for lost in (dict(units=[other]), dict(units=["ssh.service"]), dict(dns=[]),
                     dict(ports={"tcp 0.0.0.0:22": "sshd"})):
            with patch.object(guard, "snapshot", return_value=after | lost), self.assertRaises(ValueError):
                guard.verify(protected, 1)
        # A concurrent listener outside this removal must still be checked.
        unplanned = dict(units=[guard.XHTTP_SOCKET], ports={xhttp: "systemd"}, xhttp=xhttp)
        with patch.object(guard, "snapshot", return_value=unplanned):
            protected = u.protected(u.Plan())
        with patch.object(guard, "snapshot", return_value=after), self.assertRaisesRegex(ValueError, "xhttp"):
            guard.verify(protected, 1)

    def test_reject_foreign_dependency_and_overrides(self):
        self.plan.units["awg-stats.timer"] = "/etc/systemd/system/awg-stats.timer"
        info = "FragmentPath=/etc/systemd/system/awg-stats.timer\nNeedDaemonReload=no\nDropInPaths="
        for suffix in ("/etc/systemd/system/awg-stats.timer.d/other.conf", "\nRequiredBy=x-ui.service"):
            with patch.object(u, "run", return_value=info + suffix), self.assertRaises(ValueError):
                self.plan.dependencies()

    def test_only_verified_awg_exports_leave_the_live_tree(self):
        path = self.root / "vpn3-client-am.conf"
        server = "PrivateKey = server\n[Peer]\nPublicKey = user\n"
        path.write_text("PrivateKey = user\n[Peer]\nPublicKey = server\n")
        link = self.root / "vpn3-client.vpn"
        link.write_text("vpn://example")
        other = self.root / "other.conf"
        other.write_text("unrelated")
        with patch.object(u.backup.awg, "pubkey", side_effect=lambda text: u.backup.awg.field(text, "PrivateKey")):
            self.plan.exports(self.root, "vpn3", server)
            self.assertEqual(set(self.plan.files), {str(path), str(link)})
            u.relocate(self.files, self.plan.files)
            self.assertTrue(other.exists())
            self.assertFalse(list(self.root.glob("*-am.conf")))
            u.restore_files(self.files, self.plan.files)
            self.assertTrue(link.exists())
            with self.assertRaisesRegex(ValueError, "принадлежность"):
                self.plan.exports(self.root, "vpn3", server.replace("user", "different"))
            path.write_text("PrivateKey = user\n[Peer]\nPublicKey = other\n")
            with self.assertRaisesRegex(ValueError, "принадлежность"):
                self.plan.exports(self.root, "vpn3", server)

    def test_https_reuse_requires_same_site_and_unchanged_nginx(self):
        import https_reinstall as web
        import json
        base = "https://example.test:8443/az"
        folder = self.root / "uninstall-example"
        files = {}
        for path, content in ((web.BASE, base + "\n"), (web.SITE, "original")):
            saved = folder / "files" / path
            saved.parent.mkdir(parents=True, exist_ok=True)
            saved.write_text(content)
            files["/" + path] = u.stamp(saved)
        with patch.object(web, "signature", return_value="previous") as signature:
            self.assertFalse(web.allowed(base, self.root))
            (folder / "journal.json").write_text(json.dumps(dict(web=True, files=files, nginx_after="previous")))
            self.assertTrue(web.allowed(base, self.root))
            self.assertFalse(web.allowed(base.replace("8443", "443"), self.root))
            self.assertFalse(web.allowed(base.replace("example", "other"), self.root))
            signature.return_value = "other"
            self.assertFalse(web.allowed(base, self.root))
            signature.return_value = "previous"
            saved.write_text("changed")
            self.assertFalse(web.allowed(base, self.root))

    def test_retry_busy_writer_never_repeats_operation(self):
        hub = u.RemovalHub(self.root)
        with patch.object(u.backup.Hub, "locked", side_effect=[
                u.backup.BackupBusy(), contextlib.nullcontext()]) as acquire, patch.object(u.time, "sleep"):
            calls = []
            with self.assertRaises(u.backup.BackupBusy), hub.locked():
                calls.append("once")
                raise u.backup.BackupBusy()
            self.assertEqual(calls, ["once"])
            self.assertEqual(acquire.call_count, 2)
        with patch.object(u.backup.Hub, "locked", side_effect=u.backup.BackupBusy()), \
                patch.object(u.time, "monotonic", side_effect=[1, 10]):
            with self.assertRaisesRegex(ValueError, "Сервер занят"), hub.locked():
                self.fail("unlocked")

    def test_managed_home_and_connection_page_use_different_nginx_files(self):
        import https_socket
        import page_setup as page
        hub = SimpleNamespace(v=self.root / "state.json", page=self.root / "page.json")
        base = "https://test.example:8443/az"
        hub.page.write_text('{"managed":true,"enabled":false}')
        with patch.multiple(page, APP=self.root / "app", BASE=self.root / "base",
                            LOCATION=self.root / "az-hub.conf", UNITS=self.root / "units"), \
                patch.object(page.page_style, "front_plan", return_value=(None, None)), \
                patch.object(page.https, "SITE", self.root / "az-tls.conf"), \
                patch.object(https_socket, "HELPER", self.root / "https_socket.py"), \
                patch.multiple(u, SYSTEM=page.UNITS, run=lambda *args: ""):
            page.APP.mkdir()
            page.UNITS.mkdir()
            page.BASE.write_text(base)
            page.https.SITE.write_bytes(page.https.render("test.example", [8443]))
            extra = page.APP / "nginx.conf"
            assets = page.managed_guide(dict(base=base, managed=True))
            for path in (page.LOCATION, extra):
                path.write_bytes(assets[path])
            self.plan.https(hub)
            self.assertIn(str(page.LOCATION), self.plan.files)
            (page.UNITS / page.SOCKET).write_bytes(page.SOCKET_UNIT)
            (page.UNITS / "az-hub-page@.service").write_bytes(page.SERVICE)
            for full in (False, True):
                if full:
                    files = page.files(dict(base=base, managed=True))
                    for path in (page.LOCATION, extra):
                        path.write_bytes(files[path][0])
                plan = u.Plan()
                plan.https(hub)
                for path in (page.LOCATION, extra):
                    self.assertIn(str(path), plan.files)
                    original = path.read_bytes()
                    path.write_bytes(original + b"# local\n")
                    with self.assertRaisesRegex(ValueError, "чужой"):
                        u.Plan().https(hub)
                    path.write_bytes(original)

    def test_https_restart_guard_owned_files_only(self):
        import https_socket
        import page_setup
        hub = SimpleNamespace(v=self.root / "state.json", page=self.root / "page.json")
        with patch.object(u, "SYSTEM", self.root / "units"), patch.object(page_setup, "BASE", self.root / "base"), \
                patch.object(https_socket, "HELPER", self.root / "https_socket.py"):
            drop = u.SYSTEM / https_socket.DROP_IN
            for path, data, mode in https_socket.artifacts(u.SYSTEM):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                path.chmod(mode)
            self.plan.https(hub)
            self.assertEqual(set(self.plan.files), {str(https_socket.HELPER), str(drop)})
            self.assertNotIn("nginx.service", self.plan.units)
            temporary, body = u.safe_update.legacy_https_drop(u.SYSTEM)
            temporary.write_bytes(body)
            recovered = u.Plan()
            recovered.https(hub)
            self.assertEqual(set(recovered.files), set(self.plan.files) | {str(temporary)})
            temporary.write_bytes(b"foreign")
            with self.assertRaisesRegex(ValueError, "чужой"):
                u.Plan().https(hub)
            self.assertEqual(temporary.read_bytes(), b"foreign")
            temporary.unlink()
            drop.write_bytes(b"custom")
            with self.assertRaisesRegex(ValueError, "чужой"):
                u.Plan().https(hub)
            self.assertEqual(drop.read_bytes(), b"custom")

    def test_cli_and_installed_bundle(self):
        bundle = self.root / "components.pyz"
        bundle.write_bytes(component_bundle.build(ROOT))
        result = subprocess.run([sys.executable, "-IB", bundle, "uninstall", "--help"],
                                capture_output=True, text=True, check=True)
        self.assertIn("--rollback", result.stdout)
        for args in (["--uninstall", "--yes"], ["--plan", "--uninstall", "--update"], ["--update", "--uninstall"]):
            result = subprocess.run(["bash", ROOT / "install.sh", *args], capture_output=True)
            self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
