"""Exercise the update gate with real signed archives and isolated service stubs."""
import fcntl
import json
import os
from pathlib import Path
from types import SimpleNamespace
import socket
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str((ROOT / "overlay" if (ROOT / "overlay").exists() else ROOT) / "bin"))
import safe_update as su
import az_paths

ar = su.archive
UPGRADE_MODULES = (*az_paths.DOCTOR_MODULES, *az_paths.MTPROXYL_MODULES, "bot/mt_card.py",
                   "az_connections.py", "az_console_connections.py", "bot/client_connections.py",
                   "az_console_common.py", "az_share_files.py", "az_share_policy.py",
                   "az_access_network.py", "az_access_units.py", "bot/bot_workers.py",
                   "bot/client_workflow.py", "bot/client_confirm.py")


class Update(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.calls = []
        self.ctl = []
        self.enabled = set()
        self.running = {"unit", "awg-bot"}
        self.local = self.root / "bin"
        self.local.mkdir()
        self.system = self.root / "systemd" / "units"
        self.system.mkdir(parents=True)
        if su.rollback.AZ:
            az = patch.object(ar, "AZ", self.root / "az")
            az.start()
            self.addCleanup(az.stop)
        self.fault = ""
        for mock in (patch.object(su.host_guard, "UNITS", self.system),
                     patch.multiple(su.host_guard, ETC=self.root / "etc", WG=self.root / "wg", STOCK_SETUP=self.root / "setup"),
                     patch.object(su.host_guard, "snapshot", return_value={"units": [], "ports": {}}),
                     patch.multiple(su, JOURNAL=self.root / "journal", ETC=self.root / "etc", DEST=self.root / "opt",
                                    UNIT=self.system / "awg-bot.service", LOCK=self.root / "lock",
                                    active=self.running.__contains__, run=self.command),
                     patch.multiple(su.rollback, LOCAL=self.local, SYSTEM=self.system, enabled=self.enabled.__contains__),
                     patch.multiple(ar, snapshot_extra=lambda folder: None,
                                    validate=lambda *args: {"wg": ("unit", 123, "vpn", "2")},
                                    verify_live=lambda *args: self.calls.append("live")),
                     patch.dict(os.environ, AWG_REPO_BRANCH="beta", BACKUP_PASS="", AWG_LOCK=str(self.root / "lock"),
                                AWG_UPDATE_RESULT=str(self.root / "result.json"),
                                AWG_BACKUP_DIR=str(self.root)), patch.object(su, "os", SimpleNamespace(**{**vars(os), "geteuid": lambda: 0}))):
            mock.start()
            self.addCleanup(mock.stop)
        su.ETC.mkdir()
        (su.ETC / "services.env").write_text("PORT=123\n")
        (su.DEST / "clients").mkdir(parents=True)
        (su.DEST / "clients/old.conf").write_text("original")
        (su.DEST / "awg-doctor.sh").write_text("old doctor")
        (su.DEST / "awg-doctor.sh").chmod(0o751)
        (su.DEST / (su.PREFIX + "rev")).write_text("old revision")
        (self.local / "awg-client").symlink_to("previous")
        su.UNIT.write_text("Environment=AWG_BOT_TOKEN=fake\nEnvironment=AWG_BOT_ADMINS=11,22\n")

    def command(self, *args, **kwargs):
        if args[0] == "systemctl":
            self.ctl.append(args[1:])
            if args[1] == "restart" and self.fault == "restart":
                raise subprocess.CalledProcessError(1, args)
            if args[1] in ("restart", "start"):
                self.running.add(args[2])
            if args[1] == "enable" and "--now" not in args:
                self.enabled.add(args[2])
            if args[1] == "disable" and "--now" not in args:
                self.enabled.discard(args[2])
            if args[1] == "stop":
                self.running.discard(args[2])
            return
        if args[0] == "git":
            value = "beta" if "branch" in args else "a" * (12 if "--short=12" in args else 40)
            return subprocess.CompletedProcess(args, 0, value)
        if args[2] == "backup":
            self.calls.append("backup")
            self.assertIn("--include-legacy-bot", args)
            if self.fault == "backup":
                raise subprocess.CalledProcessError(1, args)
            stage = self.root / "snapshot"
            ar.snapshot(stage, su.ETC, su.DEST)
            self.assertIn("--for-update", args)
            su.rollback.capture(stage / ar.STATE, su.DEST)
            ar.include_legacy_bot(stage / ar.STATE, su.UNIT)
            key = su.DEST / ".backup-signing-key"
            ar.seal(stage, key)
            ar.publish(stage, args[3], bool(os.environ.get("BACKUP_PASS")))
            if self.fault == "signature":
                key.write_bytes(os.urandom(32))
        elif args[2] == "--update":
            self.calls.append("update")
            with su.LOCK.open("a") as lock:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            (su.DEST / "awg-doctor.sh").write_text("new doctor")
            (su.DEST / "awg-doctor.sh").chmod(0o755)
            if self.fault == "doctor":
                for name in UPGRADE_MODULES:
                    source = ROOT if name.startswith("bot/") else ROOT / "overlay/bin"
                    (su.DEST / name).parent.mkdir(exist_ok=True)
                    (su.DEST / name).write_bytes((source / name).read_bytes())
            (self.local / "awg-client").unlink()
            (self.local / "awg-client").symlink_to("new")
            (self.local / "amneziawg-go").write_text("new binary")
            if self.fault == "sockets":
                self.running.add("az-hub-admin.socket")
                self.running.discard("az-hub-reader.socket")
                raise subprocess.CalledProcessError(1, args)
            if self.fault == "settings":
                self.running.add("awg-expire.timer")
                self.enabled.add("awg-expire.timer")
                (su.ETC / "services.env").write_text("PORT=999")
                (su.DEST / "expiry.tsv").unlink()
                with sqlite3.connect(su.DEST / "stats.db") as db:
                    db.execute("DELETE FROM traffic")
            if self.fault == "update":
                raise subprocess.CalledProcessError(1, args)
            for name, value in (("branch", "beta"), ("rev", "a" * 12)):
                (su.DEST / (su.PREFIX + name)).write_text(value)
            if self.fault == "revision":
                (su.DEST / (su.PREFIX + "rev")).write_text("wrong")
            if not su.UNIT.exists():
                return
            su.UNIT.write_text("EnvironmentFile=bot.env\n")
            admins = "11" if self.fault == "admins" else "11,22"
            (su.DEST / "bot.env").write_text(f"AWG_BOT_TOKEN=fake\nAWG_BOT_ADMINS={admins}\n")
        elif args[1] == su.BIN / "awg-doctor.sh":
            self.assertEqual(kwargs["env"]["AWG_DOCTOR_AWG_ONLY"], "1")
            self.calls.append("recheck")
            self.assertEqual(args[2:], ("--deep", "--strict"))
            if self.fault == "recheck":
                raise subprocess.CalledProcessError(1, args)
        else:
            self.assertEqual(args[1:], (su.DEST / "awg-doctor.sh", "--deep", "--strict"))
            self.assertEqual(kwargs["env"]["AWG_DOCTOR_AWG_ONLY"], "1")
            self.calls.append("doctor")
            if self.fault in ("doctor", "recheck", "restart"):
                raise subprocess.CalledProcessError(1, args)
            if self.fault == "client":
                (su.DEST / "clients/old.conf").write_text("modified")

    def test_revocation_on_success(self):
        with patch("az_ovpn_speed.after_update", return_value=True) as speed:
            self.cross_deadline(False)
            speed.assert_called_once_with(su.DEST)

    def test_revocation_on_rollback(self):
        with patch("az_ovpn_speed.after_update") as speed:
            self.cross_deadline(True)
            speed.assert_not_called()

    def test_speed_warning_is_reported_only_after_commit(self):
        def activate(dest):
            self.assertEqual(dest, su.DEST)
            self.assertFalse((su.JOURNAL / "pending.json").exists())
            return False
        with patch("az_ovpn_speed.after_update", side_effect=activate):
            su.main(ROOT)
        result = json.loads((self.root / "result.json").read_text())
        self.assertEqual((result["phase"], result["step"]), ("ok", "speed"))

    def cross_deadline(self, fail):
        # Timer is inactive. Only the update transaction can revoke this key.
        server = su.ETC / "wg.conf"
        server.write_text("[Interface]\nPrivateKey = server\n[Peer]\nPublicKey = pub-phone\n")
        client = su.DEST / "clients/vpn/vpn-phone-am.conf"
        client.parent.mkdir()
        client.write_text("[Interface]\nPrivateKey = phone\n")
        for ext in (".vpn", ".conf.png", ".vpn.png"):
            client.with_name("vpn-phone" + ext).write_text("private")
        ledger = su.DEST / "expiry.tsv"
        ledger.write_text("phone\tvpn\t2000000000\n")
        now = [1999999999]

        def command(*args, **kw):
            if args[1] == su.DEST / "awg-doctor.sh":
                now[0] += 2
            if args[1:3] == ("restart", "unit"):
                self.assertNotIn("pub-phone", server.read_text())
            return self.command(*args, **kw)

        with patch.object(su.time, "time", side_effect=lambda: now[0]), \
             patch.object(ar, "pubkey", lambda data: "pub-" + ar.field(data, "PrivateKey")), \
             patch.object(su, "run", command):
            if fail:
                self.fault = "doctor"
                with self.assertRaises(su.UpdateFailure) as result:
                    su.main(ROOT)
                self.assertEqual(result.exception.code, 2)
            else:
                su.main(ROOT)
        self.assertIn(("restart", "unit"), self.ctl)
        self.assertFalse(list(client.parent.iterdir()))
        self.assertFalse(ledger.read_text().strip())
        self.assertNotIn("pub-phone", server.read_text())

    def interrupt(self):
        def crash(*args, **kw):
            result = self.command(*args, **kw)
            if args[2:3] == ("--update",):
                (su.ETC / "services.env").write_text("damaged")
                raise SystemExit(137)
            return result
        with patch.object(su, "run", crash), self.assertRaises(SystemExit):
            su.main(ROOT)
        self.assertTrue((su.JOURNAL / "pending.json").exists())
        self.assertEqual((su.JOURNAL / "pending.json").stat().st_mode & 0o777, 0o600)
        for suffix in (".service", ".timer"):
            self.assertEqual((self.system / (su.WATCH + suffix)).stat().st_mode & 0o777, 0o644)
        guard = (self.system / (su.WATCH + ".service")).read_text()
        self.assertIn("NoNewPrivileges=yes", guard)
        self.assertIn("CapabilityBoundingSet=", guard)
        self.assertNotIn("CAP_SYS_MODULE", guard)
        self.assertIn("CAP_SYS_PTRACE", guard)
        self.assertIn("SystemCallFilter=~@module ptrace process_vm_readv process_vm_writev", guard)
        self.assertIn("ReadOnlyPaths=-/usr/lib/modules", guard)
        self.assertNotIn("ProtectKernelModules=yes", guard)
        self.assertTrue((su.JOURNAL / "bin/safe_update.py").exists())
        self.assertIn(("enable", "--now", su.WATCH + ".timer"), self.ctl)

    @unittest.skipUnless(su.rollback.AZ, "AZ Hub shared lock only")
    def test_queued_boot_sync_precedes_recovery_without_pulling_in_vless(self):
        service, timer = su.recovery_units()
        line = "After=network-online.target az-vless-sync.service"
        self.assertIn(line, service.splitlines())
        self.assertEqual(service.count("az-vless"), 1)
        self.assertEqual((service.replace(line, "After=network-online.target"), timer),
                         su.recovery_units(legacy=True))

    def shared_https(self):
        guard = su.https_guard_module()
        guard.PRIVATE = self.root / "private"
        guard.HELPER = guard.PRIVATE / "https_socket.py"
        guard.PRIVATE.mkdir(mode=0o700)
        web = guard.PRIVATE / "web"
        web.mkdir()
        web.chmod(0o755)
        self.listener = web / "https.sock"
        self.server = self.enterContext(socket.socket(socket.AF_UNIX))
        self.server.bind(str(self.listener))
        self.server.listen()
        self.protected = {"units": ["nginx.service", su.host_guard.ENTRY_SOCKET], "ports": {},
                          "entry": ["tcp 0.0.0.0:443"]}
        su.host_guard.snapshot.return_value = self.protected
        self.enterContext(patch.object(su, "https_guard_module", return_value=guard))
        self.enterContext(patch.object(guard, "managed_site", return_value=True))
        # Model only these root-owned paths, also on an unprivileged CI runner.
        original = Path.lstat
        self.temporary, _ = su.legacy_https_drop(self.system)
        self.permanent = self.system / guard.DROP_IN
        self.owners = dict.fromkeys((guard.PRIVATE, web, self.listener, guard.HELPER,
                                     self.temporary.parent, self.temporary, self.permanent), 0)

        def metadata(path):
            st = original(path)
            if path not in self.owners:
                return st
            return SimpleNamespace(st_uid=self.owners[path], st_mode=st.st_mode, st_nlink=st.st_nlink,
                                   st_ino=st.st_ino, st_dev=st.st_dev, st_ctime_ns=st.st_ctime_ns)

        self.enterContext(patch.object(Path, "lstat", metadata))
        return guard

    @unittest.skipUnless(su.rollback.AZ, "AZ Hub shared HTTPS only")
    def test_standalone_update_guards_legacy_https_only_while_pending(self):
        guard = self.shared_https()
        protected = self.protected
        su.JOURNAL.mkdir()
        directory = self.system / "nginx.service.d"
        temporary = directory / "az-hub-update-https.conf"
        permanent = directory / "az-hub-https.conf"
        su.legacy_https_guard(dict(protected, entry=None))
        su.legacy_https_guard(dict(protected, units=[]))
        self.assertFalse(directory.exists())
        su.legacy_https_guard(protected)
        helper = su.JOURNAL / "https_socket.py"
        self.assertEqual(helper.read_bytes(), (ROOT / "vless/https_socket.py").read_bytes())
        self.assertIn(f"{helper} --pending", temporary.read_text())
        su.legacy_https_guard()
        self.assertFalse(temporary.exists())
        permanent.write_text("foreign")
        with self.assertRaisesRegex(RuntimeError, "чужой"):
            su.legacy_https_guard(protected)
        self.assertEqual(permanent.read_text(), "foreign")
        for path, data, mode in guard.artifacts(self.system):
            path.write_bytes(data)
            path.chmod(mode)
        su.legacy_https_guard(protected)
        self.assertFalse(temporary.exists())
        self.assertEqual(permanent.read_bytes(), guard.CONFIG)
        permanent.unlink()
        temporary.write_text("foreign")
        with self.assertRaises(RuntimeError):
            su.legacy_https_guard(protected)
        su.legacy_https_guard()
        self.assertEqual(temporary.read_text(), "foreign")
        self.assertFalse(self.ctl)

    @unittest.skipUnless(su.rollback.AZ, "AZ Hub shared HTTPS only")
    def test_standalone_commit_keeps_https_guard_and_live_socket(self):
        guard = self.shared_https()
        original = self.listener.stat()
        finish = su.finish

        def cut(committed):
            self.assertTrue(committed)
            self.assertTrue((su.JOURNAL / "pending.json").is_file())
            self.assertTrue(self.temporary.is_file())
            for path, data, mode in guard.artifacts(self.system):
                self.assertTrue(guard.matches(path, data))
                self.assertEqual(path.stat().st_mode & 0o777, mode)
            finish(committed)
            raise SystemExit(137)

        with patch.object(su, "finish", cut), self.assertRaises(SystemExit):
            su.main(ROOT)
        self.assertFalse((su.JOURNAL / "pending.json").exists())
        self.assertFalse(self.temporary.exists())
        self.assertEqual(self.permanent.read_bytes(), guard.CONFIG)
        self.assertNotIn(("restart", "nginx"), self.ctl)
        guard.cleanup(guard.PRIVATE, guard.managed_site)
        self.assertTrue(os.path.samestat(original, self.listener.stat()))
        self.server.close()
        guard.cleanup(guard.PRIVATE, guard.managed_site)
        self.assertFalse(self.listener.exists())

    @unittest.skipUnless(su.rollback.AZ, "AZ Hub shared HTTPS only")
    def test_standalone_guard_interrupted_publish_rolls_back_only_new_files(self):
        guard = self.shared_https()
        guard.HELPER.write_bytes(Path(guard.__file__).read_bytes())
        install = guard.install

        def cut(*args):
            self.assertTrue(install(*args))
            raise SystemExit(137)

        with patch.object(guard, "install", cut), self.assertRaises(SystemExit):
            su.main(ROOT)
        self.assertTrue(self.permanent.exists() and self.temporary.exists())
        with self.assertRaises(su.UpdateFailure) as result:
            su.main("--automatic")
        self.assertEqual(result.exception.code, 2)
        self.assertFalse(self.permanent.exists() or self.temporary.exists())
        self.assertEqual(guard.HELPER.read_bytes(), Path(guard.__file__).read_bytes())
        self.assertTrue(self.listener.is_socket())

    @unittest.skipUnless(su.rollback.AZ, "AZ Hub shared HTTPS only")
    def test_standalone_guard_refuses_foreign_paths(self):
        guard = self.shared_https()
        su.JOURNAL.mkdir()
        directory = self.temporary.parent
        directory.mkdir()
        for path in (directory, guard.PRIVATE, self.listener):
            self.owners[path] = 1000
            with self.assertRaises(RuntimeError):
                su.legacy_https_guard(self.protected)
            self.owners[path] = 0
        foreign = self.root / "foreign"
        foreign.write_bytes(b"untouched")
        guard.HELPER.symlink_to(foreign)
        with self.assertRaisesRegex(RuntimeError, "чужой"):
            su.legacy_https_guard(self.protected)
        self.assertTrue(guard.HELPER.is_symlink())
        self.assertFalse(self.temporary.exists() or self.permanent.exists())
        self.assertEqual(foreign.read_bytes(), b"untouched")
        guard.HELPER.unlink()
        guard.managed_site.return_value = False
        with self.assertRaisesRegex(RuntimeError, "общего HTTPS"):
            su.legacy_https_guard(self.protected)

    def test_recovery_paths_synced_before_pending_is_published(self):
        wants = self.system / "timers.target.wants"
        wants.mkdir()
        synced = set()
        atomic, sync = ar.atomic, su.sync_dir

        def remember(folder):
            if folder == wants:
                self.assertIn(("enable", "--now", su.WATCH + ".timer"), self.ctl)
            sync(folder)
            synced.add(folder)

        def publish(path, data):
            if path == su.JOURNAL / "pending.json":
                backup = Path(json.loads(data)["archive"])
                self.assertTrue({backup.parent, backup.parent.parent, su.JOURNAL.parent,
                                 self.system, wants} <= synced)
            atomic(path, data)

        with patch.object(su, "sync_dir", remember), patch.object(ar, "atomic", publish):
            self.interrupt()
        self.assertIn(su.JOURNAL, synced)

    def test_timer_removal_synced_after_commit_and_rollback(self):
        su.JOURNAL.mkdir()
        wants = self.system / "timers.target.wants"
        wants.mkdir()
        events = []
        sync = su.sync_dir

        def remember(folder):
            sync(folder)
            events.append(folder)

        def disable(*args):
            self.assertEqual(args, ("systemctl", "disable", "--now", su.WATCH + ".timer"))
            link.unlink()
            if not committed:
                wants.rmdir()
            events.append("disabled")

        for committed in (True, False):
            with self.subTest(committed=committed):
                (su.JOURNAL / "pending.json").write_text("{}")
                link = wants / (su.WATCH + ".timer")
                link.symlink_to(self.system / link.name)
                events.clear()
                with patch.object(su, "sync_dir", remember), patch.object(su, "run", disable):
                    su.finish(committed)
                self.assertEqual(events, [su.JOURNAL, "disabled"] + ([wants] if committed else []) + [self.system])

    def test_resume_after_crash_and_second_interruption(self):
        self.interrupt()
        with self.assertRaisesRegex(RuntimeError, "завершите откат"):
            su.main(ROOT)
        with patch.object(su.rollback, "restore", side_effect=SystemExit(137)), self.assertRaises(SystemExit):
            su.main("--automatic")
        with self.assertRaises(su.UpdateFailure) as result:
            su.main("--automatic")
        self.assertEqual(result.exception.code, 2)
        self.assertEqual((su.ETC / "services.env").read_text(), "PORT=123\n")
        self.assertEqual((su.DEST / "awg-doctor.sh").read_text(), "old doctor")
        self.assertFalse((su.JOURNAL / "pending.json").exists())
        su.main("--automatic")
        self.assertEqual(self.calls.count("recheck"), 1)

    def test_encrypted_resume_waits_for_password(self):
        os.environ["BACKUP_PASS"] = "only-in-memory"
        self.interrupt()
        self.assertNotIn("only-in-memory", (su.JOURNAL / "pending.json").read_text())
        with self.assertRaises(su.UpdateFailure) as result:
            su.main("--automatic")
        self.assertEqual(result.exception.code, 3)
        self.assertTrue((su.JOURNAL / "manual").exists())
        su.main("--automatic")
        self.assertNotIn(("restart", "unit"), self.ctl)
        os.environ["BACKUP_PASS"] = "wrong"
        with self.assertRaises(su.UpdateFailure) as result:
            su.main("--recover")
        self.assertEqual(result.exception.code, 3)
        os.environ["BACKUP_PASS"] = "only-in-memory"
        with self.assertRaises(su.UpdateFailure) as result:
            su.main("--recover")
        self.assertEqual(result.exception.code, 2)
        self.assertFalse((su.JOURNAL / "manual").exists())

    def test_recovery_waits_for_update_lock(self):
        self.interrupt()
        with su.LOCK.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                su.main("--automatic")
        self.assertNotIn(("restart", "unit"), self.ctl)

    def test_resume_rejects_changed_archive(self):
        self.interrupt()
        backup, = self.root.glob("*/backup.tar.gz.enc")
        original = backup.read_bytes()
        backup.write_bytes(b"wrong")
        with self.assertRaises(su.UpdateFailure) as result:
            su.main("--automatic")
        self.assertEqual(result.exception.code, 3)
        self.assertTrue((su.JOURNAL / "manual").exists())
        self.assertTrue((su.JOURNAL / "pending.json").exists())
        su.main("--automatic")
        self.assertNotIn(("restart", "unit"), self.ctl)
        self.assertEqual(self.calls, ["backup", "update"])
        self.assertEqual((su.DEST / "clients/old.conf").read_text(), "original")
        backup.write_bytes(original)
        with self.assertRaises(su.UpdateFailure) as result:
            su.main("--recover")
        self.assertEqual(result.exception.code, 2)
        self.assertFalse((su.JOURNAL / "pending.json").exists())
        self.assertFalse((su.JOURNAL / "manual").exists())
        su.main("--recover")
        self.assertEqual(self.calls.count("recheck"), 1)

    @unittest.skipUnless(su.rollback.AZ, "AZ Hub only")
    def test_interrupted_worker_units(self):
        self.check_bot_recovery(switched=False)

    @unittest.skipUnless(su.rollback.AZ, "AZ Hub only")
    def test_interrupted_bot_generation(self):
        self.check_bot_recovery(switched=True)

    def check_bot_recovery(self, switched):
        sock = self.system / "az-hub-profiles.socket"
        worker = self.system / "az-hub-profiles@.service"
        sock.write_bytes(b"old socket")
        worker.write_bytes(b"old worker")
        self.running.add(sock.name)
        frontend = su.DEST / "bot-envs" / ("frontend-" + "0"*64)
        frontend.mkdir(parents=True)
        (frontend / "version").write_bytes(b"old")
        service = su.UNIT.read_bytes() + f"BindReadOnlyPaths={frontend}:/run/az-hub-frontend\n".encode()
        su.UNIT.write_bytes(service)

        def crash(*args, **kw):
            if args[2:3] != ("--update",):
                return self.command(*args, **kw)
            self.calls.append("update")
            sock.write_bytes(b"new socket")
            self.running.discard(sock.name)
            if switched:
                worker.write_bytes(b"new worker")
                su.UNIT.write_bytes(service.replace(b"frontend-" + b"0"*64, b"frontend-" + b"1"*64))
            raise SystemExit(137)

        with patch.object(su, "run", crash), self.assertRaises(SystemExit):
            su.main(ROOT)
        with self.assertRaises(su.UpdateFailure) as result:
            su.main("--automatic")
        self.assertEqual(result.exception.code, 2)
        self.assertEqual(sock.read_bytes(), b"old socket")
        self.assertEqual(worker.read_bytes(), b"old worker")
        self.assertEqual(su.UNIT.read_bytes(), service)
        self.assertEqual((frontend / "version").read_bytes(), b"old")
        self.assertLess(self.ctl.index(("start", sock.name)), self.ctl.index(("start", "awg-bot")))
        su.main("--automatic")
        self.assertEqual(self.calls, ["backup", "update", "recheck", "live"])

    def test_unknown_new_files_not_deleted_or_reported_clean(self):
        self.interrupt()
        extra = su.ETC / "foreign.env"
        extra.write_text("other service")
        with self.assertRaises(su.UpdateFailure) as result:
            su.main("--automatic")
        self.assertEqual(result.exception.code, 3)
        self.assertTrue((su.JOURNAL / "pending.json").exists())
        self.assertEqual(extra.read_text(), "other service")
        extra.unlink()
        with self.assertRaises(su.UpdateFailure) as result:
            su.main("--recover")
        self.assertEqual(result.exception.code, 2)

    def test_signal_waits_for_child_then_rolls_back(self):
        def stop(*args, **kw):
            if args[2:3] == ("--update",):
                su.request_stop(15, None)
            return self.command(*args, **kw)
        with patch.object(su, "run", stop), self.assertRaises(su.UpdateFailure) as result:
            su.main(ROOT)
        self.assertEqual(result.exception.code, 2)
        self.assertEqual(self.calls, ["backup", "update", "recheck", "live"])


    def test_legacy_probe_removes_only_its_single_trailing_separator(self):
        stage = self.root / "probe"
        (stage / "amneziawg").mkdir(parents=True)
        (stage / ar.CLIENTS).mkdir(parents=True)
        (stage / ar.CLIENTS / "old.conf").write_text("original")
        original = b"[Interface]\n\n[Peer]\nPublicKey = keep\n\n"
        (stage / "amneziawg/wg.conf").write_bytes(original)
        server = su.ETC / "wg.conf"
        server.write_bytes(original + b"\n")
        su.verify_profiles(stage)
        self.assertEqual(server.read_bytes(), original + b"\n")
        su.verify_profiles(stage, after_legacy_probe=True)
        self.assertEqual(server.read_bytes(), original)
        server.write_bytes(original + b"\n\n")
        su.verify_profiles(stage, after_legacy_probe=True)
        self.assertEqual(server.read_bytes(), original + b"\n\n")
        edited = original.replace(b"keep", b"new")
        server.write_bytes(edited)
        with self.assertRaises(RuntimeError):
            su.verify_profiles(stage, after_legacy_probe=True)
        self.assertEqual(server.read_bytes(), edited)

    @unittest.skipUnless(su.rollback.AZ, "AZ Hub release channels")
    def test_detached_release_refuses_channel_conflict_before_backup(self):
        def detached(*args, **kwargs):
            if args[0] == "git" and "branch" in args:
                return subprocess.CompletedProcess(args, 0, "")
            return self.command(*args, **kwargs)

        with patch.object(su, "run", detached), patch.dict(os.environ, AWG_REPO_BRANCH="alpha"):
            for detected in ("main", ""):
                with patch("component_bundle.checkout_channel", return_value=detected):
                    with self.assertRaisesRegex(RuntimeError, "ветку Git"):
                        su.main(ROOT)
        self.assertEqual(self.calls, [])
        self.assertEqual((su.DEST / "clients/old.conf").read_text(), "original")

    def test_success(self):
        su.main(ROOT)
        self.assertEqual(self.calls, ["backup", "update", "doctor", "live"])
        backup, = self.root.glob("*/backup.tar.gz.enc")
        outcome = json.loads((self.root / "result.json").read_text())
        self.assertEqual(outcome["phase"], "ok")
        self.assertEqual(outcome["backup"], str(backup))
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(backup.parent.stat().st_mode & 0o777, 0o700)

    def fails(self, fault, calls):
        self.fault = fault
        if fault in ("backup", "signature"):
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                su.main(ROOT)
            self.assertFalse(self.ctl)
            self.assertFalse((self.root / "result.json").exists())
        else:
            with self.assertRaises(su.UpdateFailure) as result:
                su.main(ROOT)
            self.assertEqual(result.exception.code, 3 if fault in ("restart", "recheck") else 2)
            outcome = json.loads((self.root / "result.json").read_text())
            self.assertEqual(outcome["phase"], "rolled_back" if result.exception.code == 2 else "recovery_failed")
            self.assertTrue(Path(outcome["backup"]).is_file())
            if fault != "restart":
                calls.append("recheck")
                if fault != "recheck":
                    calls.append("live")
            self.assertIn(("restart", "unit"), self.ctl)
            self.assertEqual((su.DEST / "awg-doctor.sh").read_text(), "old doctor")
            self.assertEqual((su.DEST / "awg-doctor.sh").stat().st_mode & 0o777, 0o751)
            self.assertEqual((su.DEST / (su.PREFIX + "rev")).read_text(), "old revision")
            self.assertEqual(os.readlink(self.local / "awg-client"), "previous")
            self.assertFalse((self.local / "amneziawg-go").exists())
            self.assertEqual((su.DEST / "clients/old.conf").read_text(), "original")
            self.assertIn("Environment=AWG_BOT_ADMINS=11,22", su.UNIT.read_text())
            self.assertFalse((su.DEST / "bot.env").exists())
        self.assertEqual(self.calls, calls)
        if fault != "backup":
            self.assertTrue(list(self.root.glob("*/backup.tar.gz*")))

    @unittest.skipUnless(su.rollback.AZ, "AZ Hub only")
    def test_rollback_restores_bot_sockets_before_bot(self):
        self.running.update(("az-hub-reader.socket", "az-hub-ovpn-speed.socket"))
        self.fails("sockets", ["backup", "update"])
        self.assertNotIn("az-hub-admin.socket", self.running)
        self.assertIn("az-hub-reader.socket", self.running)
        self.assertNotIn(("stop", "az-hub-ovpn-speed.socket"), self.ctl)
        # Arming recovery also reloads systemd, before the installer starts.
        stopped = self.ctl.index(("stop", "az-hub-admin.socket"))
        self.assertIn(("daemon-reload",), self.ctl[stopped + 1:self.ctl.index(("start", "awg-bot"))])
        self.assertLess(self.ctl.index(("start", "az-hub-reader.socket")), self.ctl.index(("start", "awg-bot")))

    def test_settings_stats_expiry_and_timers(self):
        self.running.add("awg-stats.timer")
        self.enabled.add("awg-stats.timer")
        with sqlite3.connect(su.DEST / "stats.db") as db:
            db.execute("CREATE TABLE traffic (bytes INTEGER)")
            db.execute("INSERT INTO traffic VALUES (123)")
        (su.DEST / "expiry.tsv").write_text("phone\tvpn\t2000000000\n")
        self.fails("settings", ["backup", "update"])
        self.assertEqual((su.ETC / "services.env").read_text(), "PORT=123\n")
        self.assertEqual((su.DEST / "expiry.tsv").read_text(), "phone\tvpn\t2000000000\n")
        with sqlite3.connect(su.DEST / "stats.db") as db:
            self.assertEqual(db.execute("SELECT bytes FROM traffic").fetchone(), (123,))
        self.assertEqual(self.enabled, {"awg-stats.timer"})
        self.assertIn("awg-stats.timer", self.running)
        self.assertNotIn("awg-expire.timer", self.running)

    def test_changed_stock_range_stops_before_backup_or_restart(self):
        plan = su.ETC / "services.env"
        plan.write_text("MODE=parallel\nAZ_DNS=10.29.8.1\n")
        su.host_guard.WG.mkdir()
        (su.host_guard.WG / "antizapret.conf").write_text("Address = 172.29.8.1/24\n")
        with self.assertRaisesRegex(ValueError, "10.29.8.1"):
            su.main(ROOT)
        self.assertEqual(self.calls, [])
        self.assertEqual(plan.read_text(), "MODE=parallel\nAZ_DNS=10.29.8.1\n")

    def test_foreign_override_blocks_update_before_backup(self):
        path = self.system / "awg-quick@.service.d/override.conf"
        path.parent.mkdir()
        path.write_text("custom")
        with self.assertRaisesRegex(ValueError, "systemd"):
            su.main(ROOT)
        self.assertEqual(self.calls, [])
        self.assertEqual(path.read_text(), "custom")

    def test_other_service_lost_triggers_rollback_and_recheck(self):
        with patch.object(su.host_guard, "verify", side_effect=[ValueError("ssh.socket"), None]) as verify:
            self.fails("guard", ["backup", "update", "doctor", "live"])
            self.assertEqual(verify.call_count, 2)

    def test_persistent_listener_failure_needs_manual_check(self):
        with patch.object(su.host_guard, "verify", side_effect=ValueError("ssh.socket")):
            with self.assertRaises(su.UpdateFailure) as result:
                su.main(ROOT)
        self.assertEqual(result.exception.code, 3)
        self.assertEqual(json.loads((self.root / "result.json").read_text())["phase"], "recovery_failed")
        self.assertEqual((su.DEST / "awg-doctor.sh").read_text(), "old doctor")

    def test_failed_restart(self):
        self.fails("restart", ["backup", "update", "doctor"])

    def test_failed_recheck_does_not_loop(self):
        self.fails("recheck", ["backup", "update", "doctor"])

    def test_preserve_stopped_bot(self):
        self.running.discard("awg-bot")
        self.fails("doctor", ["backup", "update", "doctor"])
        self.assertNotIn(("start", "awg-bot"), self.ctl)

    def test_without_bot(self):
        su.UNIT.unlink()
        su.main(ROOT)
        self.assertFalse(su.UNIT.exists())
        self.assertFalse((su.DEST / "bot.env").exists())

    def test_stopped_bot(self):
        with patch.object(su, "active", lambda name: name != "awg-bot"):
            su.main(ROOT)
        self.assertIn("live", self.calls)

    def test_backup_failure(self):
        self.fails("backup", ["backup"])

    def test_invalid_signature(self):
        self.fails("signature", ["backup"])

    def test_update_failure(self):
        self.fails("update", ["backup", "update"])

    def test_wrong_revision(self):
        self.fails("revision", ["backup", "update"])

    def test_lost_admin(self):
        self.fails("admins", ["backup", "update"])

    def test_doctor_failure(self):
        self.fails("doctor", ["backup", "update", "doctor"])
        for name in UPGRADE_MODULES:
            self.assertFalse((su.DEST / name).exists())

    def test_doctor_failure_restores_existing_modules(self):
        for name in UPGRADE_MODULES:
            (su.DEST / name).parent.mkdir(exist_ok=True)
            (su.DEST / name).write_text("old " + name)
        self.fails("doctor", ["backup", "update", "doctor"])
        for name in UPGRADE_MODULES:
            self.assertEqual((su.DEST / name).read_text(), "old " + name)

    def test_changed_client(self):
        self.fails("client", ["backup", "update", "doctor"])


if __name__ == "__main__":
    unittest.main()
