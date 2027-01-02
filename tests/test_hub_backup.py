"""Disposable source and target trees. No service or network access on the host."""
import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_backup as backup
import restore_cases
import test_hub_share
from test_vless import fixture, bot, m
import backup_restore
import page_style

BUILD = m.build


def old_tar(stage, target):
    # Produce a historical plaintext fixture outside the production writer.
    subprocess.run(["tar", "-czf", target, "-C", stage, "."], check=True)
    return target


class Cases(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.a = self.host("source")
        self.b = self.host("target")
        self.file = self.root / "archive.tar.gz"
        self.saves = self.start(patch.dict(os.environ, {}))
        os.environ.pop("BACKUP_PASS", None)
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def host(self, name):
        h = backup.Hub(self.root / name)
        for directory in (h.root / "run", h.dest, h.page.parent):
            directory.mkdir(parents=True)
        return h

    def cli(self, hub, *args):
        if args == ("backup", self.file):
            # Exercise backwards compatibility with the pre-encryption format.
            with tempfile.TemporaryDirectory() as tmp:
                stage = Path(tmp) / "legacy"
                with hub.locked():
                    hub.snapshot(stage)
                return old_tar(stage, self.file)
        return backup.execute(hub, backup.parser().parse_args(list(map(str, args))))

    def migrate(self, *args):
        return self.cli(self.b, "restore", self.file, "--migrate", "--sha256", backup.digest(self.file), *args)

    def page(self, h):
        h.page.write_text('{"enabled":true,"base":"https://example.org"}')
        return self.start(patch.object(page_style, "CONFIG", h.style))

    def recovery_pair(self, *, ca_mode=None):
        import tarfile
        import az_recover as r
        home = self.root / "fresh/root"
        home.mkdir(parents=True)
        native = home / "backup-test.tar.gz"
        with tarfile.open(native, "w:gz") as tar:
            for name in sorted(r.REQUIRED):
                path = self.a.root / r.info.IDENTITY.get(name, "fixture/" + name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
                if name == r.CA_CERT and ca_mode is not None:
                    path.chmod(ca_mode)
                tar.add(path, arcname=name)
        setup = self.a.root / "root/antizapret/setup"
        setup.parent.mkdir(parents=True)
        setup.write_text("ANTIZAPRET_WARP=3\nVPN_WARP_PRIVATE_KEY=secret\nALTERNATIVE_CLIENT_IP=y\n")
        self.file = home / "hub-test.tar.gz"
        self.cli(self.a, "backup", self.file)
        args = ["--stock-sha256", backup.digest(native), "--hub-sha256", backup.digest(self.file)]
        return home.parent, native, args

    def test_calls_pending_forbids_snapshot_and_restore_until_recovery(self):
        pending = self.a.root / "var/lib/az-hub/components/whatsapp-pending.json"
        pending.parent.mkdir(exist_ok=True, parents=True)
        pending.write_text("{}")
        with self.assertRaisesRegex(ValueError, "Звонки WhatsApp"), self.a.locked():
            self.fail("unexpected write access")
        with patch("az_stock.export") as export, self.assertRaisesRegex(ValueError, "Звонки WhatsApp"):
            backup.bundle(self.a, "fixture")
        export.assert_not_called()
        pending.unlink()
        with self.a.locked():
            self.assertTrue(self.a.writers)

    def test_calls_and_backup_interlock_even_before_first_journal(self):
        import az_calls
        root = self.a.root
        # The first operation has no pre-existing lock from the other subsystem.
        with az_calls.locked(root):
            with self.assertRaises(backup.BackupBusy), self.a.locked():
                self.fail("concurrent backup")
        with self.b.locked():
            with self.assertRaisesRegex(az_calls.Refused, "резервного"), az_calls.locked(self.b.root):
                self.fail("concurrent call switch")
        for host in (self.a, self.b):
            with host.locked():
                self.assertTrue(host.writers)
            with az_calls.locked(host.root):
                self.assertFalse((host.root / az_calls.PENDING).exists())

    def test_legacy_update_requires_held_components_lock(self):
        import fcntl
        lock = self.root / "components.lock"
        entry = self.root / "az-hub-update-test/repo/overlay/bin/az_backup.py"
        with lock.open("w") as stream, patch.object(sys.stdin, "isatty", return_value=False):
            with self.assertRaisesRegex(ValueError, "BACKUP_PASS"):
                self.cli(self.a, "bundle")
            with patch.object(backup, "__file__", str(entry)):
                self.assertFalse(backup.old_update_context(lock))
                fcntl.flock(stream, fcntl.LOCK_EX)
                self.assertTrue(backup.old_update_context(lock))
                with patch.dict(os.environ, BACKUP_PASS="manual"):
                    self.assertFalse(backup.old_update_context(lock))
            self.assertFalse(backup.old_update_context(lock))

    def test_cli_bundle_drives_recovery_without_checksum_prompts(self):
        import az_recover as r
        import restore_guide
        self.vless(self.a, fixture())
        root, native, _ = self.recovery_pair()
        import subprocess
        import az_stock
        real = subprocess.run
        (self.a.root/"root/antizapret/client.sh").touch()
        def native_export(cmd, *args, **kw):
            if isinstance(cmd, list) and cmd[0] == "unshare":
                shutil.copyfile(native, Path(cmd[-2])/native.name)
                return subprocess.CompletedProcess(cmd, 0)
            return real(cmd, *args, **kw)
        with patch.object(az_stock.subprocess, "run", native_export):
            os.environ["BACKUP_PASS"] = "demo-passphrase"
            folder = self.cli(self.a, "bundle")
        self.assertEqual(len(list(folder.glob("*.tar.gz.enc"))), 2)
        self.assertFalse(list(self.a.store.rglob("*.tar.gz")))
        self.assertTrue(az_stock.issued(self.a.store, backup.digest(native)))
        import az_schedule
        import awg_archive
        with patch.object(az_stock.subprocess, "run", native_export), patch.object(backup, "old_update_context", return_value=True):
            legacy = self.cli(self.a, "bundle")
        archives = list(legacy.glob("*.tar.gz"))
        self.assertEqual(len(archives), 2)
        for path in archives:
            self.assertTrue(awg_archive.encrypted_name(path))
            self.assertFalse(path.name.startswith("backup-"))
            self.assertTrue(path.read_bytes().startswith(awg_archive.MAGIC))
        key = az_schedule.server_password(self.a.root / "var/lib/az-hub-schedules", create=False)
        with patch.dict(os.environ, BACKUP_PASS=key):
            r.main(r.options(["--plan", "--guide", str(legacy / "restore.txt")]), root)
        os.environ.pop("BACKUP_PASS", None)
        self.assertEqual(len(list(folder.iterdir())), 3)
        guide = folder / "restore.txt"
        self.assertEqual(guide.stat().st_mode & 0o777, 0o600)
        records = restore_guide.read(guide)
        self.assertNotIn("demo-passphrase", guide.read_text())
        with patch("getpass.getpass", return_value="wrong password"), self.assertRaises(ValueError):
            r.main(r.options(["--plan", "--guide", str(guide)]), root)
        with patch("getpass.getpass", return_value="demo-passphrase"), patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
            plan = r.options(["--plan", "--guide", str(guide)])
            r.main(plan, root)
            hub = folder / records["hub"][0]
            hub.write_bytes(b"damaged")
            with self.assertRaisesRegex(ValueError, "SHA256"):
                r.main(plan, root)
            self.assertFalse((root / "var/lib/az-hub/recovery").exists())

    def issued_stock(self):
        import az_stock
        import tarfile
        home, store = self.a.root / "root", self.a.store
        home.mkdir()
        native = self.root / "issued.tar.gz"
        with tarfile.open(native, "w:gz") as tar:
            for name in sorted(az_stock.REQUIRED | {"easyrsa3/pki/index.txt", "easyrsa3/pki/serial",
                                                    "easyrsa3/pki/revoked/certs_by_serial/42.crt"}):
                base = "etc" if name.startswith("wireguard/") else "etc/openvpn"
                path = self.a.root / base / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(name.encode())
                tar.add(path, arcname=name)
        digest = backup.digest(native)
        receipts = store / ".stock-issued"
        receipts.mkdir(mode=0o700, parents=True)
        (receipts / digest).touch()
        return home, store, native, digest

    def test_late_stock_rechecks_receipt_against_live_access_before_each_write(self):
        import az_stock
        home, store, native, digest = self.issued_stock()
        lock = self.a.root / "run/stock.lock"
        self.assertEqual(az_stock.stage(home, store, native, plan=True), digest)
        pki = self.a.root / "etc/openvpn/easyrsa3/pki"
        wg = self.a.root / "etc/wireguard"
        for path in (wg / "key", wg / "vpn.conf", pki / "index.txt",
                     pki / "revoked/certs_by_serial/42.crt", pki / "issued/antizapret-server.crt"):
            with self.subTest(path=path.name):
                saved = path.read_bytes()
                changed = bytes([saved[0] ^ 1]) + saved[1:]
                path.write_bytes(changed)
                for plan in (True, False):
                    with self.assertRaisesRegex(ValueError, "Архив изменит"):
                        az_stock.stage(home, store, native, plan=plan)
                self.assertEqual(path.read_bytes(), changed)
                path.write_bytes(saved)
        self.assertFalse(list(store.glob("stock-restore-*")))
        self.assertFalse((self.a.root / "var/lib/az-hub-schedules/vps-password").exists())
        self.assertEqual(az_stock.stage(home, store, native), digest)
        # A new certificate after approval must prevent even the rescue export.
        extra = pki / "issued/new.crt"
        extra.write_bytes(b"new")
        with patch.object(az_stock, "export") as rescue, self.assertRaisesRegex(ValueError, "Архив изменит"):
            az_stock.restore(home, store, lock, digest)
        rescue.assert_not_called()
        extra.unlink()
        # A revoke during rescue must stop before client.sh or any plaintext copy in /root.
        def revoke(*args):
            (pki / "index.txt").write_text("R revoked")
        with (patch.object(az_stock, "export", side_effect=revoke),
              patch("az_restore_guard.Guard.arm_stock") as arm,
              self.assertRaisesRegex(ValueError, "Архив изменит")):
            az_stock.restore(home, store, lock, digest)
        arm.assert_not_called()
        self.assertEqual((pki / "index.txt").read_text(), "R revoked")
        self.assertFalse(list(home.iterdir()))

    def test_stock_stage_sealed_and_safety_backup_without_interactive_password(self):
        import az_stock
        import az_schedule
        home, store, native, digest = self.issued_stock()
        self.assertEqual(az_stock.stage(home,store,native), digest)
        sealed, = store.glob("stock-restore-*")
        self.assertTrue(sealed.name.endswith(".tar.gz.enc"))
        self.assertTrue(sealed.read_bytes().startswith(backup.awg.MAGIC))
        key = self.a.root/"var/lib/az-hub-schedules/vps-password"
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        def execute(home, lock, expected, plain, *, temporary):
            self.assertTrue(temporary)
            self.assertEqual(backup.digest(plain), expected)
        with patch.object(az_stock,"export") as rescue, patch.object(az_stock,"apply_stock",side_effect=execute):
            az_stock.restore(home,store,self.a.root/"run/test.lock",digest)
            self.assertEqual(rescue.call_args.args[-1], az_schedule.server_password(key.parent, create=False))
            key.unlink()
            with self.assertRaises(FileNotFoundError):
                az_stock.restore(home,store,self.a.root/"run/test.lock",digest)
            self.assertFalse(key.exists())
            rescue.assert_called_once()

    def test_update_bundle_durable_before_return(self):
        import az_stock
        store = self.a.store
        store.mkdir(parents=True, mode=0o700)
        stock = store / "backup-fixture.tar.gz.enc"
        hub = store / "hub-fixture.tar.gz.enc"
        stock.write_bytes(b"stock")
        hub.write_bytes(b"hub")
        seen = []
        real_sync = os.fsync

        def watch(fd):
            path = Path(os.readlink(f"/proc/self/fd/{fd}"))
            seen.append(path.name)
            if path.name == "restore.txt":
                self.assertIn(backup.digest(stock), path.read_text())
                self.assertIn(backup.digest(hub), path.read_text())
                self.assertFalse(any(store.glob("set-*")))
            if path == store:
                self.assertTrue((store / "set-fixture/restore.txt").is_file())
            real_sync(fd)

        with patch.object(az_stock, "export", return_value=(stock, backup.digest(stock))), \
                patch.object(backup, "execute", return_value=hub):
            with patch.object(os, "fsync", side_effect=OSError("disk")), self.assertRaises(OSError):
                backup.bundle(self.a, "fixture")
            self.assertFalse(any(store.glob("set-*")))
            with patch.object(os, "fsync", side_effect=watch):
                backup.bundle(self.a, "fixture")
        self.assertEqual(seen, [stock.name, hub.name, "restore.txt", "complete", store.name])

    def test_scheduled_rotation_and_restore_plan(self):
        import az_recover as recovery
        import az_stock
        self.vless(self.a, fixture())
        root, native, _ = self.recovery_pair()
        def export(source, store, lock, password):
            output = store / "backup-fixture.tar.gz"
            shutil.copyfile(native, output)
            receipts = store / ".stock-issued"
            receipts.mkdir(mode=0o700, exist_ok=True)
            digest = backup.digest(output)
            (receipts / digest).touch()
            return output, digest

        with patch.object(az_stock, "export", export):
            os.environ["BACKUP_PASS"] = "demo-passphrase"
            manual = self.cli(self.a, "bundle")
            original = set(self.a.store.iterdir())
            first = backup.scheduled_bundle(self.a, keep=1)
            with patch.object(backup, "bundle", side_effect=ValueError("broken")), self.assertRaises(ValueError):
                backup.scheduled_bundle(self.a, keep=1)
            self.assertTrue(first.exists())
            last = backup.scheduled_bundle(self.a, keep=1)
        self.assertFalse(first.exists())
        self.assertEqual(set(self.a.store.iterdir()), original | {self.a.store / "scheduled"})
        self.assertTrue((manual / "restore.txt").is_file())
        self.assertEqual(len(list(last.iterdir())), 3)
        os.environ["BACKUP_PASS"] = (self.a.root/"var/lib/az-hub-schedules/vps-password").read_text()
        recovery.main(recovery.options(["--plan", "--guide", str(last / "restore.txt")]), root)

    def test_receipt_parts_and_manual_fallback(self):
        import az_recover as r
        import restore_guide
        self.vless(self.a, fixture())
        root, native, args = self.recovery_pair()
        guide = native.parent / "restore.txt"
        records = {"stock": (native.name, args[1], 2), "hub": (self.file.name, args[3], 1)}
        text = restore_guide.render(records, [], "fixture")
        guide.write_text(text.replace("\n", "\r\n"), encoding="utf-8-sig")
        data = native.read_bytes()
        native.unlink()
        first = Path(str(native) + ".part001")
        last = Path(str(native) + ".part002")
        first.write_bytes(data[:30])
        plan = r.options(["--plan"])
        with patch("builtins.input", side_effect=AssertionError("unexpected prompt")):
            with self.assertRaisesRegex(ValueError, "частей"):
                r.main(plan, root)
            last.write_bytes(data[30:])
            r.main(plan, root)
            self.assertFalse(native.exists())
            with self.assertRaisesRegex(ValueError, "SHA256"):
                r.main(r.options(["--plan", "--stock-sha256", "0"*64]), root)
            for bad in (text.replace(native.name, "../escape"), text + "\n" + text, "broken"):
                guide.write_text(bad)
                with self.assertRaises(ValueError):
                    r.main(plan, root)
        native.write_bytes(data)
        with patch("builtins.input", side_effect=[args[1], args[3]]):
            r.main(r.options(["--plan", "--manual"]), root)

    def test_native_install_preserves_source_requires_complete_restore(self):
        import az_base_install as installer
        self.page(self.a)
        root, native, _ = self.recovery_pair()
        expected = installer.preview(root)
        self.assertEqual(expected, backup.digest(native))
        target = root/"staging"
        target.mkdir()
        installer.stage(root, expected, target)
        for name in (installer.base.CLIENT, installer.base.AZ+"setup", installer.base.AZ+"up.sh"):
            (target/name).parent.mkdir(parents=True, exist_ok=True)
            (target/name).write_text("installed")
        restored = target/"root"/native.name
        restored.write_bytes(native.read_bytes())
        key = target/"etc/wireguard/key"
        key.write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            installer.finish(target, expected)
        self.assertFalse((target/installer.base.RECEIPT).exists())
        key.write_bytes(b"wireguard/key")
        with self.assertRaisesRegex(ValueError, "update.sh"):
            installer.finish(target, expected)
        self.assertFalse((target/installer.base.RECEIPT).exists())
        updater = target / installer.base.UPDATE
        updater.write_bytes(b"fixture")
        parser = target / installer.base.PARSE
        parser.write_bytes(b"fixture-parser")
        with patch.object(installer.base, "verified_guard", return_value=b"guarded") as verify, \
                patch.object(installer.base, "verified_parser", return_value=b"guarded-parser") as check_parser:
            installer.finish(target, expected)
            verify.assert_called_once_with(b"fixture")
            check_parser.assert_called_once_with(b"fixture-parser")
        self.assertEqual(updater.read_bytes(), b"guarded")
        self.assertEqual(parser.read_bytes(), b"guarded-parser")
        self.assertTrue((target/installer.base.RECEIPT).is_file())
        self.assertEqual(backup.digest(restored), expected)
        self.assertEqual(backup.digest(native), expected)

    def test_native_ca_permissions_survive_import_and_resume(self):
        import az_base_install as installer
        import az_recover as recovery
        self.page(self.a)
        root, native, _ = self.recovery_pair(ca_mode=0o600)
        stage = root/"staging"
        stage.mkdir()
        installer.stage(root, installer.preview(root), stage)
        cert = stage / installer.destination(recovery.CA_CERT)
        self.assertEqual(cert.stat().st_mode & 0o7777, 0o600)
        self.assertEqual(cert.read_bytes(), recovery.CA_CERT.encode())
        recovery.verify_peers(stage, native)
        cert.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "ca.crt"):
            recovery.verify_peers(stage, native)
        other = cert.rename(cert.with_suffix(".original"))
        other.chmod(0o600)
        cert.symlink_to(other)
        with self.assertRaisesRegex(ValueError, "ca.crt"):
            recovery.verify_peers(stage, native)
        self.assertEqual(other.stat().st_mode & 0o7777, 0o600)

    def test_native_ca_modes_are_scoped_to_the_public_certificate(self):
        import az_base_install as installer
        import az_recover as recovery
        import tarfile
        self.page(self.a)
        root, native, _ = self.recovery_pair()
        for mode in (0o400, 0o440, 0o444, 0o600, 0o640, 0o644, 0o666, 0o755, 0o777):
            with self.subTest(mode=oct(mode)):
                with tarfile.open(native, "w:gz") as tar:
                    for name in sorted(recovery.REQUIRED):
                        path = self.a.root / recovery.info.IDENTITY.get(name, "fixture/" + name)
                        path.chmod(mode)
                        tar.add(path, arcname=name)
                expected = installer.preview(root)
                stage = root / str(mode)
                stage.mkdir()
                installer.stage(root, expected, stage)
                for name in recovery.REQUIRED:
                    dest = stage / installer.destination(name)
                    want = mode if name == recovery.CA_CERT and mode <= 0o644 else 0o600
                    self.assertEqual(dest.stat().st_mode & 0o7777, want)
                    self.assertEqual(dest.read_bytes(), name.encode())
                recovery.verify_peers(stage, native)
                self.assertEqual(backup.digest(native), expected)

    def test_native_install_refuses_ambiguous_or_replaced_archive(self):
        import az_base_install as installer
        self.page(self.a)
        root, native, _ = self.recovery_pair()
        expected = installer.preview(root)
        extra = native.with_name("backup-extra.tar.gz")
        extra.write_bytes(b"broken")
        with self.assertRaises(ValueError):
            installer.preview(root)
        native.unlink()
        with self.assertRaises(ValueError):
            installer.stage(root, expected, root)
        self.assertEqual(extra.read_bytes(), b"broken")
        extra.unlink()
        self.assertEqual(installer.preview(root), "none")
        with self.assertRaises(ValueError):
            installer.stage(root, expected, root)
        for name in ("custom/client.sh", "wireguard/../key", "config/name.sh"):
            with self.assertRaises(ValueError):
                installer.destination(name)

    def test_interrupted_encrypted_base_install(self):
        import az_recover as r
        root = self.root
        home = root / "root"
        home.mkdir(exist_ok=True)
        boot = root / "proc/sys/kernel/random/boot_id"
        boot.parent.mkdir(parents=True, exist_ok=True)
        boot.write_text("first")
        work = root / "var/lib/az-hub/recovery"
        work.mkdir(parents=True, exist_ok=True)
        state = dict(phase="base", target="backup-recovery.tar.gz", stock="stock.tar.gz.enc", hub="hub.tar.gz.enc")
        for key in ("stock", "hub"):
            (work / state[key]).write_bytes(b"sealed")
        plain, target = root / "plain", home / state["target"]
        plain.write_bytes(b"temporary")
        def failed(cmd, interactive):
            self.assertIn("--install-base", cmd)
            self.assertEqual(target.read_bytes(), plain.read_bytes())
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            raise subprocess.CalledProcessError(100, cmd)
        for _ in range(2):
            with self.assertRaises(subprocess.CalledProcessError):
                r.advance(root, work, state, {}, [], {}, None, call=failed, ask=lambda _: None, plain=plain)
            self.assertFalse(target.exists())
            self.assertEqual(state["phase"], "installing")
            for key in ("stock", "hub"):
                self.assertEqual((work / state[key]).read_bytes(), b"sealed")

    def test_install_archive_only_cleans_its_own_copy(self):
        import az_recover as r
        plain, target = self.root / "plain", self.root / "backup-recovery.tar.gz"
        plain.write_bytes(b"temporary")
        expected = backup.digest(plain)
        with patch.object(r.shutil, "copyfileobj", side_effect=OSError("disk full")):
            with self.assertRaisesRegex(OSError, "disk full"):
                with r.install_archive(plain, target, expected, temporary=True):
                    self.fail("Incomplete copy reached installer")
        self.assertFalse(target.exists())
        with r.install_archive(plain, target, expected, temporary=True):
            target.unlink()
            target.write_bytes(b"replacement")
        self.assertEqual(target.read_bytes(), b"replacement")
        target.write_bytes(plain.read_bytes())
        with r.install_archive(plain, target, expected, temporary=True):
            pass
        self.assertEqual(target.read_bytes(), plain.read_bytes())

    def test_clean_recovery_roundtrip(self):
        import az_recover as r
        import restore_guide
        c = fixture()
        self.vless(self.a, c)
        root, native, args = self.recovery_pair()
        guide = native.parent / "restore.txt"
        guide.write_text(restore_guide.render({"stock": (native.name, args[1], 1),
                                              "hub": (self.file.name, args[3], 1)}, [], "fixture"))
        args = []
        work = root / "var/lib/az-hub/recovery"
        target = backup.Hub(root)
        boot = root / "proc/sys/kernel/random/boot_id"
        boot.parent.mkdir(parents=True)
        boot.write_text("first")
        calls = []
        def run(cmd, interactive=False):
            calls.append(cmd)
            if cmd[0] in ("systemctl", "/usr/local/bin/awg-doctor"):
                return
            self.assertTrue(Path(cmd[1]).exists())
            if "--install-base" in cmd:
                self.assertTrue(interactive)
                native.unlink()
                for path in r.info.IDENTITY.values():
                    (root/path).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(self.a.root/path, root/path)
                for mode in ("antizapret","vpn"):
                    (root/f"etc/wireguard/{mode}.conf").touch()
                shutil.copytree(self.a.root/"fixture/easyrsa3",root/"etc/openvpn/easyrsa3",dirs_exist_ok=True)
                base = root/"root/antizapret"
                base.mkdir()
                for name in ("client.sh","up.sh"):
                    (base/name).touch()
            elif "--vless" in cmd:
                empty = json.loads((work/"empty.json").read_bytes())
                self.assertEqual(empty["users"], {})
                if "--plan" not in cmd:
                    (root/"run").mkdir()
                    target.dest.mkdir(parents=True)
                    self.vless(target, empty)
            elif "--hub-backup" in cmd:
                self.cli(target, *cmd[3:])
        r.main(r.options(args+["--plan"]), root, run)
        self.assertFalse(work.exists())
        self.assertFalse(calls)
        with patch("builtins.input",side_effect=["", "да", "да", "да", "повтор", "да", "", ""]):
            r.main(r.options(args+["--keep-links"]),root,run)
            self.assertFalse(native.exists())
            guide.unlink()  # Resume uses the verified, staged copy.
            self.assertTrue((work/"stock.tar.gz").exists())
            r.main(r.options([]),root,run)
            self.assertEqual(len(calls),1)
            boot.write_text("second")
            peer = root/"etc/wireguard/vpn.conf"
            peer.write_text("[Peer]\nPublicKey = unexpected\n")
            with self.assertRaisesRegex(ValueError,"список клиентов"):
                r.main(r.options([]),root,run)
            peer.write_text("")
            def interrupted(cmd, interactive=False):
                if "--vless-tools" in cmd:
                    raise OSError("lost connection")
                run(cmd,interactive)
            with self.assertRaisesRegex(OSError,"lost connection"):
                r.main(r.options([]),root,interrupted)
            r.main(r.options([]),root,run)
        self.assertTrue((work/"completed.json").exists())
        self.assertFalse((work/"state.json").exists())
        self.assertEqual(m.read()["users"],c["users"])
        self.assertEqual(sum("--install-base" in x for x in calls),1)
        self.assertEqual(sum("--vless" in x and "--plan" not in x for x in calls),1)
        self.assertFalse((root/"etc/systemd/system/awg-stats.service.d/az-hub-recovery.conf").exists())

    def test_external_page_preflight_preserves_published_path(self):
        import az_recover as r
        self.page(self.a)
        root, native, args = self.recovery_pair()
        with self.assertRaisesRegex(ValueError, "/connect"):
            r.main(r.options(args + ["--plan"]), root)
        self.assertFalse((root / "var/lib/az-hub/recovery").exists())
        stage = self.root / "external"
        r.pair(native, self.file, stage, dict(stock=args[1], hub=args[3]), "")
        source = stage / "hub/page.json"
        base = "https://sub.example:8443/connect"
        r.info.write(source, dict(enabled=True, managed=False, base=base))
        commands, _ = r.steps(stage, root, {}, True)
        self.assertIn(("Страница", ["--page", "--yes", "--external-base", base]), commands)

    def test_recovery_shared_https(self):
        import az_recover as r
        c = dict(fixture(),port=443,base="https://sub.example:8443/az",tls_port=8443,
                 xhttp_port=24443,primary="tls",shared_443="on")
        self.vless(self.a,c)
        marker = self.a.root/"etc/az-subscription/base"
        marker.parent.mkdir()
        marker.write_text(c["base"])
        r.info.write(self.a.page,dict(enabled=True,managed=True,base="https://sub.example:8443/connect"))
        root,native,args = self.recovery_pair()
        stage = self.root/"shared"
        r.pair(native,self.file,stage,dict(stock=args[1],hub=args[3]),"")
        commands, empty = r.steps(stage,root,{"sub.example":"new.example"},False)
        self.assertEqual([cmd[0] for _,cmd in commands],
                         ["--vless-https","--vless","--vless","--page","--vless-tools"])
        self.assertEqual(commands[0][1][-3:],["new.example","--port","8443"])
        self.assertEqual(empty,dict(c,users={},base="https://new.example:8443/az"))

    def test_recovery_guards(self):
        import az_recover as r
        import tarfile
        self.page(self.a)
        root, native, args = self.recovery_pair()
        with self.assertRaises(ValueError):
            r.main(r.options(args+["--plan","--stock-sha256","0"*64]),root)
        stage = self.root/"pair"
        r.pair(native,self.file,stage,dict(stock=args[1],hub=args[3]),"")
        meta = r.info.load(stage/"hub/recovery.json")
        self.assertEqual(meta["base"],dict(ANTIZAPRET_WARP="3",ALTERNATIVE_CLIENT_IP="y"))
        self.assertNotIn("secret",json.dumps(meta))
        with tarfile.open(native,"w:gz") as tar:
            for name in sorted(r.REQUIRED):
                tar.add(self.file,arcname=name)
        with self.assertRaisesRegex(ValueError,"разным"):
            r.main(r.options(args+["--plan","--stock-sha256",backup.digest(native)]),root)
        with tarfile.open(native,"w:gz") as tar:
            tar.add(self.file,arcname="custom/../outside")
        with self.assertRaisesRegex(ValueError,"пути"):
            r.stock_keys(native)
        (root/"root/antizapret").mkdir()
        with self.assertRaises(ValueError):
            r.clean(root,native)

    def test_recovery_map(self):
        import recovery_info as info
        c = fixture()
        c.update(host="old.example.org",base="https://old.example.org:8443/az")
        self.vless(self.a,c)
        self.cli(self.a,"backup",self.file)
        new = dict(c,host="new.example.org",base="https://new.example.org:8443/az",users={})
        self.vless(self.b,new)
        option = ["--map-host","old.example.org=new.example.org"]
        with self.assertRaises(ValueError):
            self.migrate("--plan","--keep-links",*option)
        with self.assertRaises(ValueError):
            info.mapping(["a=b","b=a"])
        self.migrate("--apply","--accept-clients",*option)
        for key in ("host","base","private","sni","sid"):
            self.assertEqual(m.read()[key],new[key])
        self.assertEqual(m.read()["users"]["alice"]["az"],c["users"]["alice"]["az"])

    def test_late_geo_change_preserved_and_previous_settings_rolled_back(self):
        from contextlib import ExitStack
        path = self.b.page.with_name("geo-mode")
        period = path.with_name("geo-period")
        edits = [(period, b"weekly\n", None), (path, b"local\n", b"https\n")]
        path.write_bytes(b"off\n")
        with self.assertRaisesRegex(ValueError, "Параметры геолокации изменились"), ExitStack() as undo:
            self.b._apply_local_settings(undo, None, edits, None)
        self.assertFalse(period.exists())
        self.assertEqual(path.read_bytes(), b"off\n")
        path.write_bytes(b"https\n")
        with ExitStack() as undo:
            self.b._apply_local_settings(undo, None, edits, None)
            self.assertEqual(path.read_bytes(), b"local\n")
        self.assertFalse(period.exists())
        self.assertEqual(path.read_bytes(), b"https\n")

    def test_geo_files_excluded_and_consent_not_migrated(self):
        import tarfile
        self.page(self.a)
        self.a.page.with_name("geo-mode").write_text("https")
        self.a.page.with_name("geo-period").write_text("monthly")
        folder = self.a.root / "var/lib/az-hub/geo/db-test"
        folder.mkdir(parents=True)
        (folder.parent / "current").write_text(folder.name)
        for kind in ("City", "ASN"):
            (folder / f"GeoLite2-{kind}.mmdb").write_bytes(b"fixture")
        self.cli(self.a, "backup", self.file)
        with tarfile.open(self.file) as archive:
            self.assertFalse(any(n.endswith(".mmdb") for n in archive.getnames()))
        self.page(self.b)
        target = self.b.page.with_name("geo-mode")
        target.write_text("https")
        with patch.object(backup,"log") as report:
            self.migrate("--plan")
            self.assertIn("az_geo.py update", str(report.call_args_list))
            self.assertEqual(target.read_text(),"https")
            self.assertFalse(target.with_name("geo-period").exists())
            self.migrate("--apply","--accept-clients")
            self.assertEqual(target.read_text().strip(),"local")
            import az_geo
            self.assertEqual(az_geo.period(target.parent), "monthly")
            self.assertEqual(target.with_name("geo-period").read_text().strip(),"monthly")
            shutil.copytree(folder.parent,self.b.root/"var/lib/az-hub/geo")
            report.reset_mock()
            self.migrate("--plan")
            self.assertNotIn("az_geo.py update", str(report.call_args_list))

    def test_mandatory_password_and_encrypted_name(self):
        self.page(self.a)
        with patch.object(sys.stdin, "isatty", return_value=False), self.assertRaises(ValueError):
            backup.execute(self.a, backup.parser().parse_args(["backup", str(self.file)]))
        with self.assertRaises(ValueError):
            backup.awg.publish(self.root, self.file, False)
        self.assertFalse(self.file.exists())
        encrypted = Path(str(self.file) + ".enc")
        with patch.dict(os.environ, BACKUP_PASS="offline-passphrase"):
            self.assertEqual(self.cli(self.a,"backup",encrypted), encrypted)
        self.assertTrue(encrypted.read_bytes().startswith(backup.awg.MAGIC))
        self.assertFalse(self.file.exists())

    def test_encrypted_proxy_hints_never_import_rights_keys_or_change_external_install(self):
        import az_mt_store as mt
        self.page(self.a)
        self.page(self.b)
        source = self.a.root / mt.BINDINGS
        source.parent.mkdir(parents=True)
        client = "017f5877-105f-4835-9773-f50eae704ac8"
        row = dict(id="1"*16, client=client, identity="2"*64, owned=True, named=True)
        mt.replace(source, json.dumps(dict(alice=row)))
        vendor = self.b.root / mt.DB
        vendor.parent.mkdir(parents=True)
        vendor.write_text("external-only")
        target = self.b.root / mt.HINTS
        os.environ["BACKUP_PASS"] = "disposable test password"
        self.file = self.cli(self.a, "backup", self.file, "--encrypt")
        self.assertTrue(self.file.read_bytes().startswith(backup.awg.MAGIC))
        os.environ["BACKUP_PASS"] = "disposable test password"
        self.migrate()
        self.assertFalse(target.exists())
        os.environ["BACKUP_PASS"] = "disposable test password"
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertEqual(mt.references(target), {mt.reference(client, "alice", row["identity"])})
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertFalse((self.b.root / mt.BINDINGS).exists())
        self.assertFalse((self.b.root / mt.POLICIES).exists())
        self.assertFalse((self.b.root / mt.proxy.MARKER).exists())
        self.assertEqual(vendor.read_text(), "external-only")

    def test_encrypted_restore_across_layouts_preserves_ledger_key_and_version(self):
        f = self.awg()
        code = self.a.dest
        state = self.a.root / "var/lib/az-hub/state"
        state.mkdir(mode=0o700, parents=True)
        (code / ".layer-branch").write_text("alpha\n")
        (code / ".layer-rev").write_text("abcdef012345\n")
        (code / "bot.env").write_text("AWG_BOT_ADMINS=42\n")
        (code / "install-state.env").write_text("AWG_BOT_ADMINS=42\n")
        with closing(sqlite3.connect(self.a.db)) as db:
            db.executescript("CREATE TABLE totals(n); INSERT INTO totals VALUES(5);")
        key = (code / ".backup-signing-key").read_bytes()
        profile, expiry = f.profile.read_bytes(), f.ledger.read_bytes()
        os.environ["BACKUP_PASS"] = "disposable test password"
        encrypted = self.cli(self.a, "backup", self.file, "--encrypt", "--include-bot")

        # A previous installation was backed up before moving the data.
        for name in ("clients", "expiry.tsv", "stats.db", "bot.env", "install-state.env", ".backup-signing-key"):
            (code / name).rename(state / name)
        marker = code / ".state-v1"
        marker.write_bytes(b"1\n")
        marker.chmod(0o600)
        before = backup.contents(code)
        target = backup.Hub(self.a.root)
        self.assertEqual(target.dest, state)
        self.assertEqual(target.db, state / "stats.db")
        self.assertEqual(target.reg, state / "client-registry.json")
        os.environ["BACKUP_PASS"] = "disposable test password"
        self.cli(target, "restore", encrypted, "--apply")
        self.assertEqual((state / f.profile.relative_to(code)).read_bytes(), profile)
        self.assertEqual((state / "expiry.tsv").read_bytes(), expiry)
        stage = self.root / "split-archive"
        with target.locked():
            target.snapshot(stage, credentials=True)
        self.assertEqual((stage / "hub/.layer-branch").read_text(), "alpha\n")
        self.assertEqual((stage / "hub/.layer-rev").read_text(), "abcdef012345\n")
        self.assertEqual((stage / "hub/bot.env").read_bytes(), (state / "bot.env").read_bytes())
        with closing(sqlite3.connect(stage / "hub/stats.db")) as db:
            self.assertEqual(db.execute("SELECT n FROM totals").fetchone(), (5,))

        f.env["PYTHONDONTWRITEBYTECODE"] = "1"
        f.call("awg-backup.sh", "backup", f.file)
        native = self.root / "native"
        backup.awg.unpack(f.file, native, state / ".backup-signing-key")
        for name in ("bot.env", "install-state.env", "expiry.tsv", f.profile.relative_to(code)):
            self.assertEqual((native / backup.awg.STATE / name).read_bytes(), (state / name).read_bytes())
        self.assertFalse((native / backup.awg.STATE / ".state-v1").exists())
        self.assertEqual((state / ".backup-signing-key").read_bytes(), key)
        self.assertEqual(backup.contents(code), before)
        with self.assertRaisesRegex(ValueError, "перенос"):
            with self.a.locked():
                self.fail("a stale backup object should not write to the old tree")
        (code / backup.az_paths.TRANSFER).touch()
        with self.assertRaisesRegex(ValueError, "перенос"):
            with target.locked():
                self.fail("a partial transfer must not produce an archive")
        self.assertIn("перенос", f.call("awg-backup.sh", "backup", f.file, fail=True).stderr)

    def test_cli_signs_with_key_published_during_first_backup(self):
        self.page(self.a)
        link = os.link
        key = self.a.key
        published = []

        def finish_install(src, dst):
            self.assertEqual(dst, key)
            # The installer wins just before the first CLI backup publishes.
            with patch.object(os, "link", link):
                backup.az_paths.prepare_backup_key(self.a.root)
            published.append(key.read_bytes())
            link(src, dst)

        with patch.object(os, "link", side_effect=finish_install), patch.dict(os.environ, BACKUP_PASS="fixture-password"):
            archive = self.cli(self.a, "backup", self.file, "--encrypt")
        self.assertEqual(published, [key.read_bytes()])
        self.assertEqual(key.stat().st_nlink, 1)
        with patch.dict(os.environ, BACKUP_PASS="fixture-password"):
            self.cli(self.a, "restore", archive, "--plan")

    def test_signed_encrypted_and_bundle(self):
        self.page(self.a)
        (self.a.dest / "bot.env").write_text("private")
        with self.assertRaises(ValueError):
            self.cli(self.a, "backup", self.file, "--include-bot")
        os.environ["BACKUP_PASS"] = "private password"
        encrypted = self.cli(self.a, "backup", self.file, "--encrypt", "--include-bot")
        self.assertEqual(encrypted.stat().st_mode & 0o777, 0o600)
        os.environ["BACKUP_PASS"] = "private password"
        self.cli(self.a, "restore", encrypted)
        os.environ["BACKUP_PASS"] = "private password"
        out = self.root / "recovered"
        self.cli(self.a, "restore", encrypted, "--extract-bot", out)
        self.assertEqual(out.read_text(), "private")
        transition = self.root / "hub-test.enc.tar.gz"
        shutil.copyfile(encrypted, transition)
        os.environ["BACKUP_PASS"] = "private password"
        self.cli(self.b, "restore", transition, "--migrate", "--sha256", backup.digest(transition),
                 "--extract-bot", self.root / "moved")
        self.assertEqual((self.root / "moved").read_text(), "private")
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        os.environ["BACKUP_PASS"] = "wrong"
        with self.assertRaises(SystemExit):
            self.cli(self.a, "restore", encrypted)
        self.cli(self.a, "backup", self.file)
        with self.assertRaises(ValueError):
            self.cli(self.b, "restore", self.file)
        with self.assertRaises(ValueError):
            self.cli(self.b, "restore", self.file, "--migrate", "--sha256", "0"*64)
        with self.assertRaises(ValueError):
            backup.awg.unpack(self.file, self.root / "legacy")
        bundle = self.root / "components.pyz"
        subprocess.run([sys.executable, ROOT / "overlay/bin/component_bundle.py", bundle], check=True)
        # CLI help is also available to unprivileged CI workers.
        subprocess.run([sys.executable, "-IB", bundle, "hub-backup", "--help"], check=True)

    def test_encrypted_migration_keeps_schedules_and_recipients_local(self):
        from az_schedule import Schedules, STATE, owner_id

        def schedules(host):
            return Schedules(host.root / STATE.relative_to("/"))

        def rows(tasks):
            with tasks.connect() as db:
                return list(map(tuple, db.execute("SELECT * FROM jobs ORDER BY kind,uid,period")))

        self.page(self.a)
        (self.a.dest / "bot.env").write_text("AWG_BOT_ADMINS=101,202\n")
        source = schedules(self.a)
        source.change("personal", 101, "daily")
        source.change("personal", 202, "monthly")
        source.change("report", 101, "both")
        source.change("vps", 0, "weekly")
        original = rows(source)
        self.assertEqual(len(original), 5)
        os.environ["BACKUP_PASS"] = "disposable test password"
        self.file = self.cli(self.a, "backup", self.file, "--encrypt", "--include-bot")

        for configured in (False, True):
            with self.subTest(configured=configured):
                self.b = self.host("scheduled" if configured else "new")
                self.page(self.b)
                (self.b.dest / "bot.env").write_text("AWG_BOT_ADMINS=303\n")
                target = schedules(self.b)
                if configured:
                    target.change("personal", 303, "weekly")
                    target.change("report", 303, "weekly")
                    target.change("vps", 0, "monthly")
                expected = rows(target) if configured else []
                for flags in (("--plan",), ("--apply", "--accept-clients")):
                    os.environ["BACKUP_PASS"] = "disposable test password"
                    self.migrate("--keep-links", *flags)
                    self.assertEqual(owner_id(self.b.dest), 303)
                    self.assertEqual(rows(target) if target.path.exists() else [], expected)
        self.assertEqual(rows(source), original)

    def test_connection_templates_only_into_empty_catalog(self):
        import az_templates as t
        self.page(self.a)
        self.page(self.b)
        item = t.draft("mobile", t.BUILTINS["mobile"])
        arg = t.packed(dict(draft=item, title="Для телефона"))
        _, stamp = t.edit(self.a.root, "template-save", arg, "", None)
        t.edit(self.a.root, "template-save", arg, stamp, lambda: None)
        self.cli(self.a, "backup", self.file)
        self.migrate("--plan")
        self.assertFalse(self.b.templates.exists())
        self.migrate("--apply", "--accept-clients")
        self.assertEqual(t.saved(self.b.root), t.saved(self.a.root))
        existing = t.packed(dict(version=1, items={}))
        self.b.templates.write_text(existing)
        self.migrate("--apply", "--accept-clients")
        self.assertEqual(self.b.templates.read_text(), existing)

    def test_speed_recovered_on_empty_registry_without_inheriting_by_name(self):
        hub = backup.registry
        self.page(self.a)
        self.page(self.b)
        for host, key in [(self.a, "old"), (self.b, "new")]:
            wg = host.root / "etc/wireguard"
            wg.mkdir(parents=True)
            for mode, public in [("vpn", key), ("antizapret", "same")]:
                (wg / (mode + ".conf")).write_text("# Client = guest\n[Peer]\nPublicKey = " + public + "\n")
        rows = hub.inspect(self.a.root)["records"]
        refs = sorted(r["ref"] for r in rows)
        key = refs[0][:20]
        limit = dict(down=8, up=4)
        hub.save(self.a.reg, {key:dict(refs=refs, description="", public=[], speed=limit)})
        self.cli(self.a, "backup", self.file)
        with patch.object(hub.access_module(), "ensure_timer") as timer:
            self.migrate("--plan")
            self.assertFalse(self.b.reg.exists())
            timer.assert_not_called()
            self.migrate("--apply", "--accept-clients")
            timer.assert_called_once_with(self.b.root)
        groups = hub.load(self.b.reg)
        self.assertEqual(groups[key]["speed"], limit)
        view = hub.cards(hub.inspect(self.b.root), groups)
        self.assertEqual(view[key]["missing"], 1)
        self.assertEqual(view[key]["profiles"][0]["source"], "wg/antizapret")
        self.assertEqual(len(view), 2)
        self.assertEqual(set(view) & groups.keys(), {key})
        with self.assertRaises(ValueError):
            self.cli(self.b, "restore", self.file, "--recover-cards", "--apply")
        self.assertEqual(groups, hub.load(self.b.reg))

    def test_identity_across_encrypted_migration_does_not_clone_the_server(self):
        hub = backup.registry
        self.page(self.a)
        self.page(self.b)
        for host in (self.a, self.b):
            wg = host.root / "etc/wireguard/antizapret.conf"
            wg.parent.mkdir(parents=True)
            wg.write_text("# Client = guest\n[Peer]\nPublicKey = fixturekey\n")
        card, = hub.request(self.a.root, "list")["clients"]
        hub.register_issued(self.a.root, card)
        key = card["id"]
        add = (self.a.root, "device-add", key, "Phone")
        did = hub.request(*add, hub.request(*add)["confirm"])["device"]
        groups = hub.load(self.a.reg)
        groups[key].update(access=dict(until=2050000000, paused=False),
                           budget=dict(limit=10000, used=999, marks={}, vless={}))
        hub.save(self.a.reg, groups)
        source = hub.identities(self.a.root)
        target = hub.identities(self.b.root)["server_id"]
        self.assertNotEqual(source["server_id"], target)
        os.environ["BACKUP_PASS"] = "test-archive"
        self.file = self.cli(self.a, "backup", self.file, "--encrypt")
        with patch.object(hub.access_module(), "ensure_timer"):
            for flags in (("--plan",), ("--apply", "--accept-clients")):
                os.environ["BACKUP_PASS"] = "test-archive"
                self.migrate("--keep-links", *flags)
                self.assertEqual(hub.identities(self.b.root)["server_id"], target)
        self.assertEqual(hub.identities(self.b.root)["clients"], source["clients"])
        restored = hub.load(self.b.reg)[key]
        self.assertEqual(restored["devices"][did], groups[key]["devices"][did])
        self.assertEqual(restored["budget"], groups[key]["budget"])
        self.assertEqual(restored["access"], groups[key]["access"])

    def quota_archive(self):
        import az_quota
        import awg_stats
        self.page(self.a)
        conf = self.a.root / "etc/wireguard/antizapret.conf"
        conf.parent.mkdir(parents=True)
        conf.write_text("# Client = guest\n[Peer]\nPublicKey = fixturekey\n")
        with closing(sqlite3.connect(self.a.db)) as db, db:
            db.executescript(awg_stats.SCHEMA)
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('fixturekey',0,0)")
        hub = backup.registry
        key = hub.request(self.a.root, "list")["clients"][0]["id"]

        def update(amount):
            args = (self.a.root, "budget", key, amount)
            hub.request(*args, hub.request(*args)["confirm"])

        def traffic(gib):
            with closing(sqlite3.connect(self.a.db)) as db, db:
                db.execute("UPDATE totals SET rx_life=rx_life+?1,last_rx=last_rx+?1 WHERE pubkey='fixturekey'",
                           (gib*az_quota.GIB,))
            for _ in range(2):
                self.assertEqual(az_quota.refresh(self.a.root, self.a.reg), [])
            return hub.request(self.a.root, "show", key)["budget"]

        update("100")
        self.assertEqual(traffic(50)["used"], 50*az_quota.GIB)
        os.environ["BACKUP_PASS"] = "test-archive"
        archive = self.cli(self.a, "backup", self.file, "--encrypt")
        update("+20")
        self.assertEqual(traffic(40)["used"], 90*az_quota.GIB)

        def restore(*options):
            os.environ["BACKUP_PASS"] = "test-archive"
            self.cli(self.a, "restore", archive, "--apply", *options)

        return restore, traffic

    def test_old_archive_keeps_newer_usage_and_topup(self):
        from az_quota import GIB
        restore, traffic = self.quota_archive()
        before = self.a.reg.read_bytes()
        for option in ("--recover-cards", "--recover-stats"):
            with self.assertRaises(ValueError):
                restore(option)
        restore()
        self.assertEqual(self.a.reg.read_bytes(), before)
        self.assertEqual(traffic(0), dict(limit=120*GIB, used=90*GIB, exhausted=False))
        self.assertEqual(traffic(2)["used"], 92*GIB)

    def test_recover_older_stats_against_live_budget(self):
        from az_quota import GIB
        restore, traffic = self.quota_archive()
        self.a.db.unlink()
        restore("--recover-stats")
        self.assertEqual(traffic(0)["used"], 90*GIB)
        self.assertEqual(traffic(2)["used"], 92*GIB)

    def test_recover_stats_replayed_live_bytes_are_not_new_usage(self):
        import awg_stats
        from az_quota import GIB
        restore, traffic = self.quota_archive()
        self.a.db.unlink()

        def sample(staging):
            # Kernel still reports the 40 GiB since the old snapshot, all
            # already billed, plus 2 GiB that have not yet been charged.
            row = f"iface\nfixturekey\t-\t(none)\t-\t0\t{92*GIB}\t0\t0\n"
            with (patch.object(awg_stats, "IFACES", [("test", "wg", "vanilla")]),
                  patch.object(awg_stats, "load_names", return_value={}),
                  patch.object(awg_stats, "parse_openvpn_status", return_value=[]),
                  patch.object(awg_stats, "ovpn_owners", return_value={}),
                  patch.object(awg_stats, "collect_ovpn_finals", side_effect=AssertionError)):
                awg_stats.poll({"test": row}, fast=True, staging=staging)
            self.assertFalse(self.a.db.exists())

        with patch.object(self.a, "sample_restored_stats", sample):
            restore("--recover-stats")
        self.assertEqual(traffic(0)["used"], 92*GIB)
        self.assertEqual(traffic(3)["used"], 95*GIB)

    def test_restore_with_gap_is_idempotent_and_preserves_history(self):
        from az_quota import GIB
        restore, traffic = self.quota_archive()
        self.a.db.unlink()
        with patch.object(self.a, "sample_restored_stats", side_effect=ValueError("snapshot failed")):
            with self.assertRaisesRegex(ValueError, "snapshot failed"):
                restore("--recover-stats")
        self.assertFalse(self.a.db.exists())
        restore("--recover-stats")
        with closing(sqlite3.connect(self.a.db)) as db:
            self.assertEqual(db.execute("SELECT rx_life FROM totals").fetchone()[0], 50*GIB)
        self.assertEqual(traffic(2)["used"], 92*GIB)
        with patch.dict(os.environ, BACKUP_PASS="again"):
            copy = self.cli(self.a, "backup", self.root / "again.tar.gz", "--encrypt")
        self.assertEqual(traffic(1)["used"], 93*GIB)
        self.a.db.unlink()
        with patch.dict(os.environ, BACKUP_PASS="again"):
            self.cli(self.a, "restore", copy, "--recover-stats", "--apply")
        self.assertEqual(traffic(1)["used"], 94*GIB)

    def test_partially_used_quota_on_clean_target(self):
        import az_quota
        import awg_stats
        self.page(self.a)
        self.page(self.b)  # Fresh installation, before restoring clients or counters.
        # The base backup restores the stock peer on the destination.
        for host in (self.a, self.b):
            conf = host.root / "etc/wireguard/antizapret.conf"
            conf.parent.mkdir(parents=True, exist_ok=True)
            conf.write_text("# Client = guest\n[Peer]\nPublicKey = fixturekey\n")
        with closing(sqlite3.connect(self.a.db)) as db, db:
            db.executescript(awg_stats.SCHEMA)
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('fixturekey',100,200)")
        hub = backup.registry
        key = hub.request(self.a.root, "list")["clients"][0]["id"]
        plan = hub.request(self.a.root, "budget", key, "0.000001")
        hub.request(self.a.root, "budget", key, "0.000001", plan["confirm"])
        with closing(sqlite3.connect(self.a.db)) as db, db:
            db.execute("UPDATE totals SET tx_life=800")
        self.assertEqual(az_quota.refresh(self.a.root, self.a.reg), [])
        self.cli(self.a, "backup", self.file)
        self.migrate("--apply", "--accept-clients")
        for _ in range(2):
            self.assertEqual(az_quota.refresh(self.b.root, self.b.reg), [])
            q = hub.request(self.b.root, "show", key)["budget"]
            self.assertEqual((q["used"], q["limit"], q["exhausted"]), (600, 1073, False))
        with closing(sqlite3.connect(self.b.db)) as db, db:
            db.execute("UPDATE totals SET rx_life=600")
        self.assertEqual(az_quota.refresh(self.b.root, self.b.reg), [])
        q = hub.request(self.b.root, "show", key)["budget"]
        self.assertEqual((q["used"], q["exhausted"]), (1100, True))

    def test_recovery_renderer_uses_kit_templates(self):
        # The installed VLESS directory also has page_style.py but no home-*.html.
        fake = self.root / "current"
        fake.mkdir()
        (fake / "page_style.py").write_text("raise AssertionError('renderer without assets')")
        script = """
import sys
from pathlib import Path
src, installed = map(Path, sys.argv[1:])
sys.path[:0] = [str(installed), str(src / "overlay/bin")]
import az_backup as backup
assert Path(backup.page_style.__file__).parent == src / "vless"
for name in backup.page_style.SITES:
    assert backup.page_style.landing({"site":name}) == (src / "vless" / name).read_bytes()
"""
        subprocess.run([sys.executable, "-IB", "-c", script, ROOT, fake], check=True)

    def test_wal_history_and_style(self):
        self.page(self.a)
        contact = self.a.style.with_name("support-url")
        contact.write_text("https://t.me/az_test_support\n")
        self.a.style.write_text('{"heading":"Source","accent":"#aa2200"}')
        db = sqlite3.connect(self.a.db)
        self.addCleanup(db.close)
        db.executescript("PRAGMA journal_mode=WAL; CREATE TABLE totals(n); INSERT INTO totals VALUES(5);")
        self.cli(self.a, "backup", self.file)
        db.execute("UPDATE totals SET n=9")
        db.commit()
        self.a.style.write_text('{"heading":"Other"}')
        contact.write_text("https://t.me/other_support\n")
        self.cli(self.a, "restore", self.file, "--apply")
        self.assertEqual(contact.read_text().strip(), "https://t.me/other_support")
        self.assertEqual(page_style.read()["heading"], "Source")
        self.assertEqual(db.execute("SELECT n FROM totals").fetchone(), (9,))
        self.page(self.b)
        self.migrate("--plan")
        self.assertFalse(self.b.db.exists() or self.b.style.exists())
        migrated = self.b.style.with_name("support-url")
        self.assertFalse(migrated.exists())
        with self.assertRaises(ValueError):
            self.migrate("--apply")
        self.migrate("--apply", "--accept-clients")
        self.assertEqual(migrated.read_text().strip(), "https://t.me/az_test_support")
        with sqlite3.connect(self.b.db) as restored:
            self.assertEqual(restored.execute("SELECT n FROM totals").fetchone(), (5,))
        with self.assertRaises(ValueError):
            self.migrate("--apply", "--accept-clients")

    def vless(self, h, state):
        h.v.parent.mkdir(exist_ok=True)
        h.v.write_bytes(m.encode(state))
        binary = shutil.which("xray")
        self.start(patch.multiple(m, STATE=h.v, ETC=h.v.parent, XR=binary,
                                  build=lambda c, nets, xr: BUILD(c, nets, xr, verify=bool(binary)),
                                  record_traffic=lambda c: None,
                                  apply=lambda c: h.v.write_bytes(m.encode(c))))
        self.start(patch.object(m.net, "discover", return_value=["198.18.0.0/15"]))

    def checkpoint(self, hub, state, counters=None):
        import awg_stats
        snapshot = m.traffic_snapshot(state, "1" * 32, counters or {})
        awg_stats.ingest_vless(snapshot, staging=hub.db)

    def vless_archive(self):
        state = fixture()
        self.vless(self.a, state)
        self.checkpoint(self.a, state, {"user>>>alice@az>>>traffic>>>uplink": 123})
        self.cli(self.a, "backup", self.file)
        self.vless(self.b, dict(state, users={}))
        return state

    def test_retry_legacy_vless_checkpoint_only_for_same_migration(self):
        state = self.vless_archive()
        empty = m.read()
        self.checkpoint(self.b, state)
        with self.assertRaisesRegex(ValueError, "история статистики"):
            self.migrate("--plan")  # Still active.
        self.checkpoint(self.b, empty)
        self.b.key.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(self.a.key, self.b.key)
        with self.assertRaisesRegex(ValueError, "история статистики"):
            self.cli(self.b, "restore", self.file, "--recover-stats", "--plan")
        # An old rollback left only inactive accounts. Planning must not clean the database.
        self.migrate("--plan", "--keep-links")
        with closing(sqlite3.connect(self.b.db)) as db:
            self.assertEqual(db.execute("SELECT name,active FROM vless_clients").fetchall(), [("alice", 0)])
            db.execute("INSERT INTO vless_cursor SELECT 'alice@vpn','run',identity,0,0 FROM vless_clients")
            db.commit()
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertEqual(m.read()["users"], state["users"])
        with closing(sqlite3.connect(self.b.db)) as db:
            self.assertEqual(db.execute("SELECT up,down FROM vless_daily").fetchall(), [(123, 0)])

    def test_retry_refuses_unrelated_or_used_statistics(self):
        state = self.vless_archive()
        self.checkpoint(self.b, state)
        self.checkpoint(self.b, m.read())
        original = self.root / "inactive.db"
        backup.db_copy(self.b.db, original)
        for sql in (
            "UPDATE vless_clients SET identity=lower(hex(randomblob(32)))",
            "UPDATE vless_clients SET name='bob'",
            "INSERT INTO vless_clients SELECT lower(hex(randomblob(32))),'bob',0,seen FROM vless_clients",
            "INSERT INTO vless_cursor SELECT 'alice@az','run',identity,0,1 FROM vless_clients",
            "INSERT INTO vless_cursor SELECT 'alice@vpn','run',identity,1,0 FROM vless_clients",
            "INSERT INTO vless_cursor SELECT 'bob@az','run',identity,0,0 FROM vless_clients",
            "INSERT INTO vless_daily SELECT identity,'az','2026-01-01',1,0,1 FROM vless_clients",
            "INSERT INTO vless_last SELECT identity,'192.0.2.1',1,1 FROM vless_clients",
            "INSERT INTO totals(pubkey,rx_life) VALUES('wg',1)",
            "INSERT INTO ovpn_sessions(session,tx) VALUES('ovpn',1)",
        ):
            with self.subTest(sql=sql), closing(sqlite3.connect(self.b.db)) as db:
                backup.db_copy(original, self.b.db)
                db.execute(sql)
                db.commit()
                before = list(db.iterdump())
                with self.assertRaisesRegex(ValueError, "история статистики"):
                    self.migrate("--apply", "--accept-clients")
                self.assertEqual(list(db.iterdump()), before)

    def test_traffic_during_vless_start_blocks_restore_and_survives_undo(self):
        self.vless_archive()

        def apply(config):
            self.b.v.write_bytes(m.encode(config))
            counters = {"user>>>alice@az>>>traffic>>>uplink": 11} if config["users"] else {}
            self.checkpoint(self.b, config, counters)

        with patch.object(m, "apply", apply), self.assertRaisesRegex(ValueError, "появилась статистика"):
            self.migrate("--apply", "--accept-clients")
        self.assertFalse(m.read()["users"])
        with closing(sqlite3.connect(self.b.db)) as db:
            self.assertEqual(db.execute("SELECT up,down FROM vless_daily").fetchall(), [(11, 0)])

    def test_rollback_keeps_new_vless_traffic(self):
        state = self.vless_archive()

        def apply(config):
            if not config["users"]:
                self.checkpoint(self.b, state, {"user>>>alice@vpn>>>traffic>>>downlink": 17})
            else:
                (self.b.dest / "expiry.tsv").write_text("concurrent change")
            self.b.v.write_bytes(m.encode(config))
            self.checkpoint(self.b, config)

        with patch.object(m, "apply", apply):
            with self.assertRaisesRegex(ValueError, "изменились AWG"):
                self.migrate("--apply", "--accept-clients")
        with closing(sqlite3.connect(self.b.db)) as db:
            self.assertEqual(db.execute("SELECT up,down FROM vless_daily").fetchall(), [(0, 17)])
        with self.assertRaisesRegex(ValueError, "история статистики"):
            self.migrate("--plan")

    def test_relink_vless_requires_same_owner_signed_proof_and_fresh_plan(self):
        hub = backup.registry
        h = self.a
        state = fixture()
        source = state["users"]["alice"]
        source.update(page_apps=["happ"], page_json=False,
                      hub_access=dict(until=0, paused=False, disabled_modes=["vpn"]))
        self.vless(h, state)
        counter = "user>>>alice@az>>>traffic>>>uplink"
        self.checkpoint(h, state, {counter: 120})
        before = m.device_ref(source)
        other = self.root / "source/etc/wireguard/antizapret.conf"
        other.parent.mkdir(parents=True, exist_ok=True)
        other.write_text("# Client = one\n[Peer]\nPublicKey = AAA\nAllowedIPs = 10.77.1.5/32\n")
        wg = hub.fingerprint("wg/antizapret", "AAA")
        key = "a"*20
        previous = m.traffic_snapshot(state, "", {})["users"]["alice"]["identity"]
        page = hub.fingerprint(m.mobile_path(state, source, "page-az"))
        group = dict(refs=[before, wg], description="original", public=[before],
                     speed=dict(down=8, up=8), connections={"vless": {"vpn": False}},
                     share=dict(token="e"*64, items=[dict(ref=before, fmt="vless", mode="az", digest=page)]),
                     budget=dict(limit=10000, used=163, marks={before:120}, vless={before:previous}))
        hub.save(h.reg, {key:group})
        os.environ["BACKUP_PASS"] = "local-relink-test"
        archive = self.cli(h, "backup", self.file, "--encrypt")
        def relink(*args):
            os.environ["BACKUP_PASS"] = "local-relink-test"
            return self.cli(h, "restore", archive, "--relink-vless", "alice", *args)
        # 10 extra bytes on the old pair, then 25 on the new pair in the same Xray run.
        self.checkpoint(h, state, {counter:130})
        new = m.p.new_user()
        target = dict(source, az=new["az"], vpn=new["vpn"])
        after = m.device_ref(target)
        current = dict(state, users={"alice": target})
        h.v.write_bytes(m.encode(current))
        self.checkpoint(h, current, {counter:155})
        saved = h.reg.read_bytes()
        code = relink("--plan")
        self.assertEqual(h.reg.read_bytes(), saved)
        with self.assertRaises(ValueError):
            relink("--apply", "--confirm-relink", "0"*24)
        with self.assertRaises(ValueError):
            relink("--plan", "--recover-stats")
        for patch_fields in (dict(token=new["token"]), dict(page_json=True), dict(hub_access={}),
                             dict(az=source["az"], vpn=source["vpn"])):
            h.v.write_bytes(m.encode(dict(state, users={"alice":dict(target, **patch_fields)})))
            with self.assertRaises(ValueError):
                relink("--apply", "--confirm-relink", code)
            self.assertEqual(h.reg.read_bytes(), saved)
        h.v.write_bytes(m.encode(current))
        hub.save(h.reg, {key:dict(group, description="newer")})
        with self.assertRaisesRegex(ValueError, "План сопоставления"):
            relink("--apply", "--confirm-relink", code)
        code = relink("--plan")
        def ledger():
            with closing(sqlite3.connect(h.db)) as db:
                return db.execute("SELECT * FROM vless_daily ORDER BY identity").fetchall()
        history = ledger()
        self.assertEqual(len(history), 2)
        # Reconciliation must also work if the cap was removed or a new
        # accounting period began during the gap. Test on private copies.
        from copy import deepcopy
        import az_vless_relink
        import time
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            db = data / h.db.name
            with closing(sqlite3.connect(h.db)) as source_db, closing(sqlite3.connect(db)) as earlier:
                source_db.backup(earlier)
                earlier.execute("DELETE FROM vless_clients WHERE identity<>?", (previous,))
                earlier.commit()
            latest = m.traffic_snapshot(current, "", {})["users"]["alice"]["identity"]
            def account(q):
                az_vless_relink._account(h, data, key, dict(group, budget=q),
                                         hub.inspect(h.root), before, after, previous, latest)
            uncapped = dict(used=163, limit=0, marks={}, vless={})
            account(uncapped)
            self.assertEqual(uncapped, dict(used=163, limit=0, marks={}, vless={}))
            periodic = deepcopy(group["budget"])
            periodic.update(period="day", next_reset=1, base_limit=periodic["limit"])
            with self.assertRaisesRegex(ValueError, "сверки периода"):
                account(periodic)
            # All sample traffic preceded the start of this synthetic UTC day.
            now = int(time.time()) + 2 * 86400
            periodic["next_reset"] = hub.quota_module().bounds("day", now)[1]
            with patch.object(az_vless_relink.time, "time", return_value=now):
                account(periodic)
            self.assertEqual(periodic["used"], 163)
            self.assertEqual(periodic["marks"], {after:25})
        relink("--apply", "--confirm-relink", code)
        linked = hub.load(h.reg)[key]
        self.assertEqual(linked["client_id"], group["client_id"])
        self.assertEqual(linked["refs"], [after, wg])
        self.assertEqual(linked["public"], [after])
        self.assertEqual(linked["description"], "newer")
        self.assertEqual(linked["speed"], group["speed"])
        self.assertEqual(linked["connections"], group["connections"])
        self.assertEqual(linked["share"]["token"], group["share"]["token"])
        self.assertEqual(linked["share"]["items"], [dict(ref=after, fmt="vless", mode="az",
                         digest=hub.fingerprint(m.mobile_path(current, target, "page-az")))])
        self.assertEqual(linked["budget"]["used"], 198)
        self.assertEqual(linked["budget"]["marks"], {after:25})
        self.assertEqual(h.v.read_bytes(), m.encode(current))
        self.assertEqual(ledger(), history)
        with self.assertRaises(ValueError):
            relink("--apply", "--confirm-relink", code)
        for total, expected in ((155, 198), (165, 208), (165, 208)):
            self.checkpoint(h, current, {counter:total})
            hub.quota_module().account(h.root, {key:linked}, hub.inspect(h.root))
            self.assertEqual(linked["budget"]["used"], expected)

    def test_late_encrypted_restore_keeps_rotated_users_and_only_current_page(self):
        g = test_hub_share.Grants()
        g.setUp()
        self.addCleanup(g.doCleanups)
        h = backup.Hub(g.root)
        (g.root / "run").mkdir(exist_ok=True)
        h.page.parent.mkdir(exist_ok=True)
        self.page(h)
        h.style.write_text('{"heading":"Original"}')
        state = dict(fixture(), base="https://example.org/az")
        state["users"]["removed"] = m.p.new_user()
        self.vless(h, state)
        g.put("root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf", g.raw)

        def resolve(token):
            return test_hub_share.share.resolve(g.root, token, standalone=True)

        old = g.issue()
        revoked_file = json.loads(resolve(old)[1])["bundles"][0]["file"]
        admin = g.put("opt/antizapret-awg/bot.env", "AWG_BOT_ADMINS=1,2\n")
        os.environ["BACKUP_PASS"] = "local-late-test"
        archive = self.cli(h, "backup", self.file, "--encrypt", "--include-bot")
        self.assertTrue(archive.read_bytes().startswith(backup.awg.MAGIC))

        def restore(action):
            os.environ["BACKUP_PASS"] = "local-late-test"
            self.cli(h, "restore", archive, action)

        h.style.write_text('{"heading":"Later"}')
        restore("--plan")
        g.apply("unshare")
        current = g.issue()
        self.assertNotEqual(current, old)
        file = json.loads(resolve(current)[1])["bundles"][0]["file"]
        ref = g.call("show")["profiles"][0]["ref"]
        g.apply("wg-policy", ref + ":incy:off:v2")
        self.assertIsNone(resolve(file))
        quota = m.meter("alice", 1024, ("a"*32, {}))
        quota.update(up=80, down=400)
        live = dict(state, users={"alice": dict(m.p.new_user(3), quota=quota),
                                  "new": m.p.new_user(1)})
        h.v.write_bytes(m.encode(live))
        admin.write_text("AWG_BOT_ADMINS=1\n")
        before = {p: p.read_bytes() for p in (h.v, h.reg, admin, h.key, g.server, g.wg)}
        page = resolve(current)
        self.assertTrue(page)
        feed = json.loads(page[1])["incy"]
        profiles = resolve(feed)
        self.assertEqual(profiles[0], "incy")
        self.assertEqual([p["type"] for p in json.loads(profiles[1])["profiles"]], ["amneziawg"])
        for action in ("--apply", "--plan", "--apply"):
            restore(action)
            self.assertEqual(page_style.read()["heading"], "Original")
            for path, data in before.items():
                self.assertEqual(path.read_bytes(), data, path.name)
            self.assertEqual(m.read()["users"], live["users"])
            self.assertEqual(resolve(current), page)
            self.assertEqual(resolve(feed), profiles)
            self.assertIsNone(resolve(old))
            self.assertIsNone(resolve(revoked_file))
            self.assertIsNone(resolve(file))
        self.assertEqual(len(list(h.store.glob("*.tar.gz.enc"))), 1)

    def test_late_stats_appearing_during_rescue_survive_refusal(self):
        self.page(self.a)
        self.a.style.write_text('{"heading":"Saved"}')
        with closing(sqlite3.connect(self.a.db)) as db:
            db.executescript("CREATE TABLE totals(n); INSERT INTO totals VALUES(5);")
        self.cli(self.a, "backup", self.file)
        self.a.db.unlink()
        self.a.style.write_text('{"heading":"Live"}')
        publish = self.a.publish

        def concurrent(*args):
            result = publish(*args)
            with closing(sqlite3.connect(self.a.db)) as db:
                db.executescript("CREATE TABLE totals(n); INSERT INTO totals VALUES(100);")
            return result

        with patch.object(self.a, "publish", side_effect=concurrent), self.assertRaisesRegex(ValueError, "статистик"):
            self.cli(self.a, "restore", self.file, "--recover-stats", "--apply")
        with closing(sqlite3.connect(self.a.db)) as db:
            self.assertEqual(db.execute("SELECT n FROM totals").fetchall(), [(100,)])
        self.assertEqual(page_style.read()["heading"], "Live")

    def test_late_stats_missing_database_with_orphaned_transactions(self):
        Path(str(self.a.db) + "-shm").write_bytes(bytes(32768))
        for suffix in ("-wal", "-journal"):
            path = Path(str(self.a.db) + suffix)
            path.touch()
            self.assertTrue(backup.empty_db(self.a.db))
            path.write_bytes(b"pending transactions")
            self.assertFalse(backup.empty_db(self.a.db))
            self.assertEqual(path.read_bytes(), b"pending transactions")
            path.unlink()
        self.assertFalse(self.a.db.exists())

    def test_late_empty_registry_is_not_a_lost_registry(self):
        self.page(self.a)
        ref = "f" * 64
        backup.registry.save(self.a.reg, {ref[:20]: dict(refs=[ref], description="private", public=[])})
        self.cli(self.a, "backup", self.file)
        backup.registry.save(self.a.reg, {})
        self.assertTrue(self.a.reg.is_file())
        self.cli(self.a, "restore", self.file, "--apply")
        for action in ("--plan", "--apply"):
            with self.assertRaisesRegex(ValueError, "Реестр существует"):
                self.cli(self.a, "restore", self.file, "--recover-cards", action)
        self.assertEqual(backup.registry.load(self.a.reg), {})

    def test_late_vless_change_during_rescue_aborts_before_applying(self):
        self.page(self.a)
        self.a.style.write_text('{"heading":"Archived"}')
        c = fixture()
        self.vless(self.a, c)
        self.cli(self.a, "backup", self.file)
        self.a.style.write_text('{"heading":"Live"}')
        self.a.v.write_bytes(m.encode(dict(c, update_hours=12)))
        publish = self.a.publish

        def revoke(*args):
            result = publish(*args)
            self.a.v.write_bytes(m.encode(dict(c, users={})))
            return result

        with (patch.object(self.a, "publish", side_effect=revoke),
              patch.object(m, "apply") as apply,
              self.assertRaisesRegex(ValueError, "изменились во время копирования")):
            self.cli(self.a, "restore", self.file, "--apply")
        apply.assert_not_called()
        self.assertFalse(m.read()["users"])
        self.assertEqual(page_style.read()["heading"], "Live")

    def test_vless_rollback_preserves_revocation_and_migration_rotates(self):
        c = fixture()
        self.vless(self.a, c)
        self.cli(self.a, "backup", self.file)
        empty = dict(c, users={})
        self.a.v.write_bytes(m.encode(empty))
        self.cli(self.a, "restore", self.file, "--apply")
        self.assertEqual(m.read()["users"], {})
        self.vless(self.b, empty)
        self.migrate("--apply", "--accept-clients")
        got = m.read()["users"]["alice"]
        original = c["users"]["alice"]
        self.assertEqual(got["az"], original["az"])
        self.assertNotEqual(got["token"], original["token"])
        with self.assertRaises(ValueError):
            self.migrate("--apply", "--accept-clients")
        self.b.v.write_bytes(m.encode(empty))
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertEqual(m.read()["users"], c["users"])

    def test_paused_grant_survives_migration_without_granting_early(self):
        g = test_hub_share.Grants()
        g.setUp()
        self.addCleanup(g.doCleanups)
        h = backup.Hub(g.root)
        (g.root / "run").mkdir(exist_ok=True)
        self.vless(h, dict(fixture(), base="https://example.org/az", users={}))
        token = g.issue()
        g.apply("access", "pause")
        self.cli(h, "backup", self.file)
        h.reg.unlink()
        self.b = h
        self.migrate("--apply", "--accept-clients", "--keep-links")
        with self.assertRaises(ValueError):
            g.get(token)
        g.apply("access", "resume")
        self.assertTrue(g.get(token))

    def test_restore_preserves_dormant_router_address_after_last_key_revoked(self):
        g = test_hub_share.Grants()
        g.setUp()
        self.addCleanup(g.doCleanups)
        h = backup.Hub(g.root)
        (g.root / "run").mkdir(exist_ok=True)
        self.vless(h, dict(fixture(), base="https://example.org/az", users={}))
        token = g.issue()
        g.apply("router-policy", "off")
        # A legacy page had only one dedicated key. Revocation kept its URL.
        groups = backup.registry.load(h.reg)
        groups[g.id]["share"]["items"] = []
        backup.registry.save(h.reg, groups)
        self.cli(h, "backup", self.file)
        h.reg.unlink()
        self.b = h
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertFalse(g.call("router-policy")["router_files"])
        self.assertTrue(g.call("link")["url"].endswith(token))
        self.assertIsNone(g.get(token))
        self.assertTrue(g.call("options")["needs_sync"])

    def test_expired_awg_keeps_mixed_page_and_checks_surviving_download(self):
        import awg_state
        hub = backup.registry
        g = test_hub_share.Grants()
        g.setUp()
        self.addCleanup(g.doCleanups)
        h = self.b = backup.Hub(g.root)
        (g.root / "run").mkdir(exist_ok=True)
        self.vless(h, dict(fixture(), base="https://example.org/az", users={}))
        peer = g.put("etc/amnezia/amneziawg/antizapret-awg.conf", "[Peer]\n# alex\nPublicKey = " + g.pub + "\n")
        export = g.put("opt/antizapret-awg/clients/antizapret/antizapret-alex-am.conf", g.raw)
        g.apply("merge", next(c["id"] for c in g.cards() if c["id"] != g.id))
        token = g.issue()
        group = hub.load(h.reg)[g.id]
        items = {i["fmt"]: i for i in group["share"]["items"]}
        self.assertEqual(set(items), {"wg", "awg"})
        keep, drop = items["wg"]["file"], items["awg"]["file"]
        original = g.get(keep)
        self.assertTrue(original and g.get(drop))
        ledger = g.put("opt/antizapret-awg/expiry.tsv", "alex\tantizapret\t1\n")
        peer.unlink()
        export.unlink()
        with self.assertRaises(ValueError):
            h.publish_cards({g.id: group})
        awg_state.record_expiry(ledger, "alex", "antizapret", "1", items["awg"]["ref"])
        ledger.write_text("")
        self.assertEqual(g.call("show")["missing"], 0)
        self.assertEqual(g.get(keep), original)
        self.assertIsNone(g.get(drop))
        self.cli(h, "backup", self.file)
        h.reg.unlink()
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertEqual(group["share"], hub.load(h.reg)[g.id]["share"])
        self.assertEqual(g.get(keep), original)
        self.assertIsNone(g.get(drop))
        self.assertEqual([i["file"] for i in g.page(token)["bundles"]], [keep])
        g.wg.unlink()
        with self.assertRaises(ValueError):
            h.publish_cards(hub.load(h.reg))

    def test_restore_keeps_matrix_and_original_download(self):
        g = test_hub_share.Grants()
        g.setUp()
        self.addCleanup(g.doCleanups)
        h = backup.Hub(g.root)
        (g.root / "run").mkdir(exist_ok=True)
        self.vless(h, dict(fixture(), base="https://example.org/az", users={}))
        token = g.issue()
        file = g.page(token)["bundles"][0]["file"]
        original = g.get(file)
        def mode(value):
            g.apply("access", "matrix:" + g.call("show")["connections"]["revision"] + ":wg.az." + value)
        mode("off")
        self.cli(h, "backup", self.file)
        h.reg.unlink()
        self.b = h
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertFalse(g.call("show")["connections"]["rows"][0]["az"])
        self.assertIsNone(g.get(file))
        mode("on")
        self.assertEqual(token, g.call("link")["url"].split("/")[-1])
        self.assertEqual(original, g.get(file))

    def test_independent_incy_right_survives_encrypted_restore(self):
        g = test_hub_share.Grants()
        g.setUp()
        self.addCleanup(g.doCleanups)
        h = self.b = backup.Hub(g.root)
        (g.root / "run").mkdir(exist_ok=True)
        self.vless(h, dict(fixture(), base="https://example.org/az", users={}))
        g.put("root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf", g.raw)
        ref = g.call("show")["profiles"][0]["ref"]
        g.apply("wg-policy", ref + ":incy:off:v2")
        token = g.issue()
        page = g.page(token)
        profiles = g.get(page["incy"])
        group = backup.registry.load(h.reg)[g.id]
        self.assertEqual(group["wg_delivery"][ref], dict(apps=[], conf=False, incy=True))
        item, = group["share"]["items"]
        self.assertEqual(item["issued_policy"], group["wg_delivery"][ref])
        os.environ["BACKUP_PASS"] = "offline-test-archive"
        self.file = self.cli(h, "backup", self.file, "--encrypt")
        h.reg.unlink()
        os.environ["BACKUP_PASS"] = "offline-test-archive"
        self.migrate("--apply", "--accept-clients", "--keep-links")
        restored = backup.registry.load(h.reg)[g.id]
        self.assertEqual(restored["wg_delivery"], group["wg_delivery"])
        self.assertEqual(restored["share"], group["share"])
        self.assertEqual(g.page(token), page)
        self.assertEqual(g.get(page["incy"]), profiles)
        self.assertIsNone(g.get(item["file"]))

    def test_disabled_conf_stays_disabled_after_restore(self):
        g = test_hub_share.Grants()
        g.setUp()
        self.addCleanup(g.doCleanups)
        h = backup.Hub(g.root)
        (g.root / "run").mkdir(exist_ok=True)
        self.vless(h, dict(fixture(), base="https://example.org/az", users={}))
        token = g.issue()
        file = g.page(token)["bundles"][0]["file"]
        ref = g.cards()[0]["profiles"][0]["ref"]
        g.apply("wg-policy",ref+":wg:off")
        self.cli(h,"backup",self.file)
        h.reg.unlink()
        self.b = h
        self.migrate("--apply","--accept-clients","--keep-links")
        self.assertTrue(g.call("link")["url"].endswith(token))
        self.assertIsNone(g.get(file))
        self.assertFalse(g.call("wg-policy",ref)["conf"])

    def test_grants_and_private_recovery(self):
        g = test_hub_share.Grants()
        g.setUp()
        self.addCleanup(g.doCleanups)
        h = backup.Hub(g.root)
        (g.root / "run").mkdir(exist_ok=True)
        self.vless(h, dict(fixture(), base="https://example.org/az", users={}))
        token = g.issue()
        groups = backup.registry.load(h.reg)
        card = next(iter(groups.values()))
        card.update(description="private", public=card["refs"])
        backup.registry.save(h.reg, groups)
        self.cli(h, "backup", self.file)
        h.reg.unlink()
        self.cli(h, "restore", self.file, "--recover-cards", "--apply")
        closed = next(iter(backup.registry.load(h.reg).values()))
        self.assertEqual((closed["description"], closed["public"]), ("private", []))
        self.assertIsNone(g.get(token))
        h.reg.unlink()
        self.b = h
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertTrue(g.get(token))
        h.reg.unlink()
        g.wg.write_text("changed")
        with self.assertRaises(ValueError):
            self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertFalse(h.reg.exists())

    def awg(self):
        f = restore_cases.Restore()
        f.hub_dest, f.hub_etc = self.a.dest, self.a.etc
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.start(patch.dict(os.environ, f.env))
        self.a.etc = f.e
        self.a.dest = f.d
        self.a.reg = f.d / "client-registry.json"
        self.a.db = f.d / "stats.db"
        return f

    def test_recovery_awg_exports(self):
        import az_recover as r
        import client_endpoints as ce
        f = self.awg()
        f.profile.write_bytes(ce.change_endpoint(f.profile.read_bytes(), host="old.example"))
        backup.awg.update(f.s, {"AWG_ENDPOINT2":"old.example"})
        self.cli(self.a, "backup", self.file)
        stage = self.root/"preview"
        backup.awg.unpack(self.file,stage,self.a.key,project=backup.PROJECT,roots=backup.ROOTS)
        changes = {"old.example":"new.example"}
        commands, empty = r.steps(stage,self.root,changes,False)
        self.assertIn("41112,41111",commands[0][1])
        self.assertFalse(empty)
        profile = stage/"awgstate"/f.profile.relative_to(f.d)
        r.info.remap(stage,changes,None,False,preview=True)
        self.assertEqual(profile.read_bytes(),f.profile.read_bytes())
        r.info.remap(stage,changes,f.d,False)
        self.assertEqual(profile.read_bytes(),ce.change_endpoint(f.profile.read_bytes(),host="new.example"))
        self.assertEqual(backup.awg.env(stage/"amneziawg/services.env")["AWG_ENDPOINT2"],"new.example")
        self.assertTrue(profile.with_name(profile.name.removesuffix("-am.conf")+".vpn").stat().st_size)
        self.assertIn(b"old.example",f.profile.read_bytes())

    def test_awg_expired_after_backup_preserves_card_without_reviving_peer(self):
        f = self.awg()
        self.b = self.a
        key = backup.awg.pubkey(f.profile.read_text())
        ref = backup.registry.fingerprint("awg2/vpn", key)
        card = dict(refs=[ref], public=[ref], description="shared")
        backup.registry.save(self.a.reg, {ref[:20]: card})
        f.ledger.write_text(f"old\t{f.svc}\t1\n")
        self.cli(self.a, "backup", self.file)
        self.a.reg.unlink()
        f.call(restore_cases.CLI, "del", "old", f.svc)
        self.migrate("--plan", "--keep-links")
        self.assertFalse(self.a.reg.exists())
        self.migrate("--apply", "--accept-clients", "--keep-links")
        saved = backup.registry.load(self.a.reg)[ref[:20]]
        self.assertEqual(saved["expired_awg"], {ref: 1})
        self.assertEqual(saved["public"], [ref])
        self.assertFalse(f.profile.exists())
        self.assertNotIn("[Peer]", f.conf.read_text())

    def test_expiry_in_other_awg_layer_cannot_excuse_missing_public_profile(self):
        f = self.awg()
        self.b = self.a
        key = backup.awg.pubkey(f.profile.read_text())
        wrong = backup.registry.fingerprint("awg3/vpn", key)
        backup.registry.save(self.a.reg, {wrong[:20]: dict(refs=[wrong], public=[wrong], description="old")})
        f.ledger.write_text(f"old\t{f.svc}\t1\n")
        self.cli(self.a, "backup", self.file)
        self.a.reg.unlink()
        f.call(restore_cases.CLI, "del", "old", f.svc)
        with self.assertRaisesRegex(ValueError, "У публичной карточки отсутствуют"):
            self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertFalse(self.a.reg.exists())
        self.assertFalse(f.profile.exists())

    def test_late_awg_legacy_keeps_live_history_exports_and_pki(self):
        f = self.awg()
        pki = f.r / "pki/pki"
        pki.mkdir(parents=True)
        index = pki / "index.txt"
        (pki / "ca.crt").write_bytes(b"fixture")
        index.write_text("valid")
        with closing(sqlite3.connect(self.a.db)) as db:
            db.executescript("CREATE TABLE totals(n); INSERT INTO totals VALUES(5);")
            f.call("awg-backup.sh", "backup", f.file)
            db.executescript("UPDATE totals SET n=75;")
        index.write_text("revoked")
        # A newer export derivative must not be deleted with the live directory.
        extra = f.profile.with_suffix(".extra")
        extra.write_bytes(b"keep")
        before = {p: p.stat().st_ino for p in (f.profile, f.ledger, self.a.db)}
        for flag in ("--telegram", "--preserve-profiles"):
            f.restore(flag, "--plan")
            f.restore(flag)
            self.assertEqual(index.read_text(), "revoked")
            self.assertEqual(extra.read_bytes(), b"keep")
            self.assertEqual(before, {p: p.stat().st_ino for p in before})
            with closing(sqlite3.connect(self.a.db)) as db:
                self.assertEqual(db.execute("SELECT n FROM totals").fetchall(), [(75,)])
        f.restore()
        self.assertEqual(index.read_text(), "revoked")
        with closing(sqlite3.connect(self.a.db)) as db:
            self.assertEqual(db.execute("SELECT n FROM totals").fetchall(), [(75,)])

    def test_late_awg_export_and_same_name_reissue_stop_before_write(self):
        f = self.awg()
        self.page(self.a)
        self.a.style.write_text('{"heading":"Archived"}')
        self.cli(self.a, "backup", self.file)
        self.a.style.write_text('{"heading":"Live"}')
        self.cli(self.a, "restore", self.file, "--plan")
        f.restore("--telegram", "--plan")
        for change in ("endpoint", "reissue"):
            if change == "endpoint":
                import client_endpoints
                f.profile.write_bytes(client_endpoints.change_endpoint(f.profile.read_bytes(), host="later.example"))
            else:
                f.call(restore_cases.CLI, "del", "old", f.svc)
                f.call(restore_cases.CLI, "add", "old", f.svc, "--ttl", "1h")
            before = {p: p.read_bytes() for p in (f.profile, f.conf, f.ledger, self.a.style)}
            f.log.write_text("")
            for action in ("--plan", "--apply"):
                with self.assertRaisesRegex(ValueError, "AWG"):
                    self.cli(self.a, "restore", self.file, action)
            f.restore("--telegram", fail=True)
            f.restore(fail=True)
            f.restore("--preserve-profiles", "--plan", fail=True)
            self.assertNotIn("restart", f.log.read_text())
            self.assertFalse(f.marker.exists())
            self.assertFalse(list(self.a.store.glob("*.tar.gz.enc")))
            self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_awg_restore_scope_and_failure(self):
        f = self.awg()
        foreign = f.e / "foreign.conf"
        foreign.write_text("outside")
        self.cli(self.a, "backup", self.file)
        foreign.write_text("new")
        f.log.write_text("")
        self.cli(self.a, "restore", self.file, "--plan")
        self.assertNotIn("restart", f.log.read_text())
        self.cli(self.a, "restore", self.file, "--apply")
        self.assertNotIn("restart", f.log.read_text())
        self.assertEqual(foreign.read_text(), "new")
        self.assertNotIn("openvpn", f.log.read_text())
        f.call(restore_cases.CLI, "del", "old", f.svc)
        with self.assertRaises(ValueError):
            self.cli(self.a, "restore", self.file, "--apply")
        self.assertFalse(f.profile.exists())
        self.b = self.a
        verify = backup.awg.verify_live
        with patch.object(backup.awg, "verify_live", side_effect=[ValueError("injected"), None, None]):
            with self.assertRaisesRegex(ValueError, "injected"):
                self.migrate("--apply", "--accept-clients")
        self.assertFalse(f.profile.exists())
        self.assertFalse(f.marker.exists())
        verify(f.e, f.iface, 41111)
        self.migrate("--apply", "--accept-clients")
        self.assertTrue(f.profile.exists())
        self.assertNotIn("openvpn", f.log.read_text())

    def test_role_revocation_during_restore_reverts_awg_and_vless(self):
        import az_job_limits
        f = self.awg()
        c = fixture()
        self.vless(self.a, c)
        self.cli(self.a, "backup", self.file)
        f.call(restore_cases.CLI, "del", "old", f.svc)
        self.vless(self.a, dict(c, users={}))
        self.b = self.a
        def verify():
            if f.profile.exists():
                raise PermissionError("revoked")
        import az_metrics
        with (patch.object(az_job_limits, "check_manager", side_effect=verify),
              patch.object(az_metrics, "_path", side_effect=PermissionError("read-only metrics"))):
            with self.assertRaisesRegex(PermissionError, "revoked"):
                self.migrate("--apply", "--accept-clients")
        self.assertFalse(f.profile.exists() or f.marker.exists())
        self.assertFalse(m.read()["users"])
        self.assertTrue(list(self.a.store.glob("*.tar.gz.enc")))

    def test_combined_failure_reverts_style_vless_stats_and_awg(self):
        f = self.awg()
        self.page(self.a)
        self.a.style.write_text('{"heading":"Source"}')
        c = fixture()
        self.vless(self.a, c)
        ref = backup.registry.inspect(self.a.root)["records"][0]["ref"]
        backup.registry.save(self.a.reg, {ref[:20]: dict(refs=[ref], description="private", public=[])})
        with sqlite3.connect(self.a.db) as db:
            db.executescript("CREATE TABLE totals(n); INSERT INTO totals VALUES(77);")
        self.cli(self.a, "backup", self.file)
        f.call(restore_cases.CLI, "del", "old", f.svc)
        self.a.db.unlink()
        self.a.reg.unlink()
        self.a.style.write_text('{"heading":"Target"}')
        self.a.v.write_bytes(m.encode(dict(c, users={})))
        self.b = self.a

        def apply(state):
            # The live VLESS writer checkpoints both sides of each switch, including undo.
            self.checkpoint(self.a, m.read())
            self.a.v.write_bytes(m.encode(state))
            self.checkpoint(self.a, state)

        with patch.object(m, "apply", apply), patch.object(
                backup.Hub, "publish_cards", side_effect=ValueError("injected")):
            # Simulate the final registry write failing after all transports and SQLite.
            with self.assertRaisesRegex(ValueError, "injected"):
                self.migrate("--apply", "--accept-clients")
        self.assertEqual(page_style.read()["heading"], "Target")
        self.assertFalse(self.a.db.exists() or f.profile.exists() or f.marker.exists())
        self.assertFalse(m.read()["users"])
        self.assertTrue(list(self.a.store.glob("*.tar.gz.enc")))
        self.migrate("--apply", "--accept-clients", "--keep-links")
        self.assertTrue(f.profile.exists())
        self.assertEqual(m.read()["users"], c["users"])
        self.assertEqual(page_style.read()["heading"], "Source")
        self.assertEqual(backup.registry.load(self.a.reg)[ref[:20]]["description"], "private")
        with sqlite3.connect(self.a.db) as db:
            self.assertEqual(db.execute("SELECT n FROM totals").fetchone(), (77,))

    def test_stock_revocation_after_copy_leaves_no_plaintext_for_upstream(self):
        import az_job_limits
        import az_stock
        home, _, src, digest = self.issued_stock()
        with (patch.object(az_job_limits, "check_manager", side_effect=[None, PermissionError()]),
              patch.object(az_stock.subprocess, "run") as client):
            with self.assertRaises(PermissionError):
                az_stock.apply_stock(home, self.root / "stock.lock", digest, src)
            client.assert_not_called()
        self.assertEqual(list(home.iterdir()), [])

    def test_vless_can_reserve_and_concurrent_edit_is_preserved(self):
        import fcntl
        c = fixture()
        self.vless(self.a, c)
        self.cli(self.a, "backup", self.file)
        self.vless(self.b, dict(c, users={}))
        def apply(state):
            with (self.b.root / "run/antizapret-awg.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if state["users"]:
                    (self.b.dest / "expiry.tsv").write_text("concurrent")
                self.b.v.write_bytes(m.encode(state))
        with patch.object(m, "apply", apply), self.assertRaisesRegex(ValueError, "изменились AWG"):
            self.migrate("--apply", "--accept-clients")
        self.assertFalse(m.read()["users"])
        self.assertEqual((self.b.dest / "expiry.tsv").read_text(), "concurrent")

    def test_migration_resets_only_moved_interface_cursors(self):
        f = self.awg()
        peer = backup.awg.field(f.conf.read_text(), "PublicKey")
        with sqlite3.connect(self.a.db) as db:
            db.execute("CREATE TABLE totals(pubkey TEXT,rx_life,last_rx,last_tx)")
            db.executemany("INSERT INTO totals VALUES(?,100,30,40)", [(peer,), ("stock",)])
        self.cli(self.a, "backup", self.file)
        f.call(restore_cases.CLI, "del", "old", f.svc)
        self.a.db.unlink()
        self.b = self.a
        self.migrate("--apply", "--accept-clients")
        with sqlite3.connect(self.a.db) as db:
            self.assertEqual(db.execute("SELECT * FROM totals").fetchall(),
                             [(peer, 100, 0, 0), ("stock", 100, 30, 40)])

    def test_tamper_and_busy_lock(self):
        self.page(self.a)
        self.cli(self.a, "backup", self.file)
        stage = self.root / "staging"
        backup.awg.unpack(self.file, stage, self.a.key, project=backup.PROJECT, roots=backup.ROOTS)
        (stage / "hub/page.json").write_text("{}")
        (stage / "INDEX.json").write_bytes(backup.awg.index(stage, backup.PROJECT))
        forged = old_tar(stage, self.root / "forged.tar.gz")
        with self.assertRaises(ValueError):
            self.cli(self.a, "restore", forged, "--apply")
        with self.a.locked(), self.assertRaises(BlockingIOError):
            self.cli(self.a, "restore", self.file, "--apply")

    def test_bot_backup_for_all_admins_in_private_only(self):
        path = self.root / "hub-example.tar.gz.enc"
        path.write_bytes(backup_restore.core.MAGIC)
        with patch.multiple(bot.archives, show=AsyncMock(), run=unittest.mock.Mock(return_value=(0, str(path), "")),
                            component_bundle=lambda: Path(__file__), standalone_vless=lambda: False), \
                patch.multiple(backup_restore, kb=lambda rows: rows, HUB_ARCHIVES=path.parent), \
                patch.object(bot.bot_updates, "UPDATE_ROOT", self.a.code), \
                patch.multiple(bot, ADMINS={42, 99}, OWNER=99):
            def callback(sender, chat, kind="private"):
                message = SimpleNamespace(chat=SimpleNamespace(id=chat, type=kind))
                return SimpleNamespace(message=message, from_user=SimpleNamespace(id=sender))

            for uid in (42, 99):
                event = callback(uid, uid)
                asyncio.run(bot.archives.archive_menu(event, "archive:save"))
                for action in ("archive:create", "archive:store-stock"):
                    self.assertTrue(bot.requires_manager(action))
                    self.assertEqual(action in str(bot.archives.show.await_args.args[2]), uid == 99)
                self.assertIn("archive:send", str(bot.archives.show.await_args.args[2]))
                asyncio.run(bot.archives.archive_menu(event, "archive:create"))
                if uid == 42:
                    bot.archives.run.assert_not_called()
                    continue
                self.assertIn(str(path), bot.archives.show.await_args.args[1])
                self.assertEqual(bot.archives.run.call_args.args[0][-2:], ["hub-backup", "backup"])
            self.assertEqual(bot.archives.run.call_count, 1)
            bot.archives.run.return_value = (1, "", "private")
            asyncio.run(bot.archives.archive_menu(callback(99, 99), "archive:create"))
            self.assertNotIn("private", bot.archives.show.await_args.args[1])
            bot.archives.run.reset_mock()
            bot.archives.show.reset_mock()
            for event in (callback(7, 7), callback(42, 99), callback(42, 42, "group")):
                for action in ("archive:save", "archive:create", "archive:send"):
                    asyncio.run(bot.archives.archive_menu(event, action))
            bot.archives.run.assert_not_called()
            bot.archives.show.assert_not_awaited()

    def test_telegram_archive_survives_loss_of_source_server(self):
        import hashlib
        import io
        from contextlib import redirect_stdout
        self.page(self.a)
        self.a.style.write_text('{"heading":"Source","accent":"#aa2200"}')
        self.a.page.with_name("geo-mode").write_text("off\n")
        with redirect_stdout(io.StringIO()) as output:
            os.environ["BACKUP_PASS"] = "demo-passphrase"
            self.cli(self.a, "backup")
        digest, filename = output.getvalue().strip().splitlines()[-2:]
        path = Path(filename)
        event = SimpleNamespace(message=SimpleNamespace(chat=SimpleNamespace(id=42, type="private")),
                                from_user=SimpleNamespace(id=42))
        sent = []
        event.message.answer = AsyncMock()

        async def send(uid, file, **kw):
            self.assertEqual(uid, 42)
            if file.suffix == ".txt":
                self.assertIn(digest.split()[1], file.read_text())
                self.assertIn("--migrate", file.read_text())
                return
            self.assertIn(digest.split()[1], kw["caption"])
            sent.append((file.name, file.read_bytes()))

        def outgoing(cmd, timeout):
            target = Path(cmd[-1]).parent / path.name
            self.assertNotEqual(target.parent, path.parent)
            target.write_bytes(path.read_bytes())
            return 0, f"{digest}\n{target}", ""

        with patch.multiple(bot.archives, show=AsyncMock(), run=outgoing,
                            component_bundle=lambda: Path(__file__)), \
                patch.multiple(backup_restore, HUB_ARCHIVES=path.parent, FSInputFile=lambda p, **kw: p), \
                patch.multiple(bot, ADMINS={42, 99}, OWNER=99), \
                patch.object(bot.bot, "send_document", side_effect=send) as delivery, \
                patch.object(asyncio, "sleep", AsyncMock()):
            asyncio.run(bot.archives.archive_menu(event, "archive:send"))
            self.assertEqual(sent, [(path.name, path.read_bytes())])
            sent.clear()
            with patch.object(backup_restore, "ARCHIVE_PART", path.stat().st_size // 2):
                asyncio.run(bot.archives.archive_menu(event, "archive:send"))
            self.assertEqual([n for n, _ in sent], [f"{path.name}.part{i:03}" for i in range(1,len(sent)+1)])
            self.assertGreater(len(sent), 1)
            self.file = Path(str(self.file) + ".enc")
            self.file.write_bytes(b"".join(chunk for _, chunk in sent))
            sha = hashlib.sha256(self.file.read_bytes()).hexdigest()
            self.assertEqual(digest, "SHA256 " + sha)
            self.page(self.b)
            os.environ["BACKUP_PASS"] = "demo-passphrase"
            self.cli(self.b, "restore", self.file, "--migrate", "--sha256", sha, "--plan")
            os.environ["BACKUP_PASS"] = "demo-passphrase"
            self.cli(self.b, "restore", self.file, "--migrate", "--sha256", sha, "--apply", "--accept-clients")
            self.assertIn("Source", self.b.style.read_text())
            self.assertEqual(self.b.page.with_name("geo-mode").read_text().strip(), "off")
            delivery.side_effect = OSError("upload failed")
            asyncio.run(bot.archives.archive_menu(event, "archive:send"))
            self.assertIn("не подтверждена", event.message.answer.await_args.args[0])
            self.assertTrue(path.is_file())

    def test_pair_delivery_and_partial_report(self):
        import hashlib
        store = self.root
        delivered = {}
        async def send(uid, file, **kw):
            self.assertEqual(uid,42)
            delivered[file.name] = file.read_bytes()
        async def make(kind):
            path = store/(("backup" if kind=="stock" else "hub")+"-test.tar.gz.enc")
            path.write_bytes(backup.awg.MAGIC + kind.encode())
            return path,hashlib.sha256(path.read_bytes()).hexdigest()
        event = SimpleNamespace(message=SimpleNamespace(chat=SimpleNamespace(id=42,type="private"),answer=AsyncMock()),
                                from_user=SimpleNamespace(id=42))
        with patch.multiple(bot.archives,show=AsyncMock(),make_archive=make,component_bundle=lambda:Path(__file__)), \
                patch.multiple(backup_restore, HUB_ARCHIVES=store, FSInputFile=lambda p, **kw: p), \
                patch.multiple(bot, ADMINS={42,99}, OWNER=99), \
                patch.object(bot.bot,"send_document",side_effect=send):
            asyncio.run(bot.archives.archive_menu(event,"archive:both"))
            self.assertEqual(len(delivered),3)
            guide = delivered["restore.txt"].decode()
            import az_recover as recovery
            (store / "restore.txt").write_text(guide)
            files, sums = recovery.inputs(recovery.options([]), store, self.root)
            for kind, path in files.items():
                recovery.check(path, sums[kind])
            for kind in ("backup","hub"):
                self.assertIn(hashlib.sha256(delivered[kind+"-test.tar.gz.enc"]).hexdigest(),guide)
            self.assertIn("client.sh 9",guide)
            self.assertIn("--accept-clients",guide)
            async def partial(kind):
                if kind=="stock":
                    raise ValueError
                return await make(kind)
            delivered.clear()
            with patch.object(bot.archives,"make_archive",partial):
                asyncio.run(bot.archives.archive_menu(event,"archive:both"))
            self.assertIn("не подтверждена",delivered["instructions.txt"].decode())
            self.assertIn("hub-test.tar.gz.enc",delivered)

    def test_bot_restore_preview_cancel_parts_and_reboot(self):
        import io
        import tarfile
        self.page(self.a)
        self.a.style.write_text('{"heading":"Before"}')
        self.cli(self.a,"backup",self.file)
        self.a.style.write_text('{"heading":"After"}')
        payload = self.file.read_bytes()
        stock = self.root/"stock.tar.gz"
        with tarfile.open(stock,"w:gz") as tar:
            for name in ("wireguard/key","easyrsa3/pki/ca.crt"):
                tar.addfile(tarfile.TarInfo(name),io.BytesIO())
        boot = self.root/"boot"
        boot.write_text("first")
        calls = []
        def run(cmd,timeout=0):
            calls.append(cmd)
            if cmd[0]=="systemd-run":
                return 0,"",""
            if "stock-backup" in cmd:
                return 0,"a"*64,""
            if cmd[0]==backup_restore.BACKUP_SH:
                return 0,"","AWG plan"
            try:
                self.cli(self.a,*cmd[cmd.index("hub-backup")+1:])
            except ValueError:
                return 1,"",""
            return 0,"","plan"
        async def download(data,dst,**kwargs):
            dst.write(data)
        msg = SimpleNamespace(chat=SimpleNamespace(id=42,type="private"),from_user=SimpleNamespace(id=42),answer=AsyncMock())
        cb = SimpleNamespace(message=msg,from_user=msg.from_user,answer=AsyncMock())
        state = AsyncMock()
        async def click(action):
            cb.data = "archive:"+action
            await bot.on_cb(cb,state)
        async def upload(name,data):
            msg.document = SimpleNamespace(file_name=name,file_id=SimpleNamespace(file_path=data),file_size=len(data))
            await bot.on_document(msg)
        def token():
            return bot.archives._pending_restore[42]["nonce"]
        async def scenario():
            await click("load:hub")
            await upload("wrong.tar.gz",stock.read_bytes())
            self.assertIn("AntiZapret",msg.answer.await_args.args[0])
            await click("load:hub")
            await upload("broken.tar.gz",payload[:-10])
            self.assertNotIn(42,bot.archives._pending_restore)
            await click("load:hub")
            await upload("x.tar.gz.part002",payload[25:])
            self.assertIn("001",msg.answer.await_args.args[0])
            await upload("x.tar.gz.part001",payload[:25])
            await upload("x.tar.gz.part002",payload[25:])
            await click("check:"+token())
            self.assertIn("After",self.a.style.read_text())
            old = token()
            await click("restore")
            await click("apply:"+old)
            self.assertIn("After",self.a.style.read_text())
            await click("load:both")
            await upload("stock.tar.gz",stock.read_bytes())
            await upload("hub.tar.gz",payload)
            self.assertFalse(any(c[0]=="systemd-run" for c in calls))
            await click("apply:"+token())
            self.assertEqual(sum(c[0]=="systemd-run" for c in calls),1)
            self.assertIn("restore-safe", next(c for c in calls if c[0] == "systemd-run"))
            self.assertEqual(bot.archives.resume_file(42).read_bytes(),payload)
            await click("load:resume")
            self.assertNotIn(42,bot.archives._pending_restore)
            boot.write_text("second")
            await click("load:resume")
            nonce = token()
            await click("apply:"+nonce)
            await click("apply:"+nonce)
            self.assertIn("Before",self.a.style.read_text())
            self.assertFalse(bot.archives.resume_file(42).exists())
            self.assertEqual(sum("--apply" in c for c in calls),1)
            legacy = self.root/"legacy.tar.gz"
            with tarfile.open(legacy,"w:gz") as tar:
                for name in ("amneziawg/services.env","MANIFEST"):
                    tar.addfile(tarfile.TarInfo(name),io.BytesIO())
            cb.data="restore:ask"
            await bot.on_cb(cb,state)
            await upload("old.tgz",legacy.read_bytes())
            self.assertEqual(calls[-1][-2:],["--preserve-profiles","--plan"])
            await click("apply:"+token())
            self.assertEqual(calls[-1][-1],"--preserve-profiles")
        with patch.multiple(bot.archives,show=AsyncMock(),run=run,make_archive=AsyncMock(),component_bundle=lambda:Path(__file__)), \
                patch.multiple(backup_restore, HUB_ARCHIVES=self.root, BOOT_ID=boot), \
                patch.multiple(bot, ADMINS={42}, OWNER=42), \
                patch.object(bot.bot,"get_file",AsyncMock(side_effect=lambda f:f),create=True), \
                patch.object(bot.bot,"download_file",download,create=True):
            asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
