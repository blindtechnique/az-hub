"""Only disposable state, mocked restore commands and local sockets. No system changes."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch, AsyncMock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_bot_archive as worker
import aiogram_stub
aiogram_stub.install()
import archive_bridge as bridge
import archive_core as core


class ArchiveService(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root / "opt/antizapret-awg"
        self.store = self.root / "var/backups/az-hub"
        self.boot = self.root / "proc/sys/kernel/random/boot_id"
        for path in (self.base, self.store, self.boot.parent, self.root / "run/az-hub"):
            path.mkdir(parents=True)
        self.boot.write_text("first")
        self.env = self.base / "bot.env"
        self.env.write_text("AWG_BOT_ADMINS=42,43,44\n")
        self.env.chmod(0o600)
        self.roles = self.base / ".bot-superadmins.json"
        self.roles.write_text(json.dumps(dict(owner=42, ids=[44])))
        self.roles.chmod(0o600)
        self.commands = []
        self.description = "preview"
        mock = patch.object(worker, "run", self.run_command)
        mock.start()
        self.addCleanup(mock.stop)

        cipher = patch.object(worker, "credential", side_effect=lambda uid, raw, encrypt: raw[::-1])
        cipher.start()
        self.addCleanup(cipher.stop)
        for uid in (42,43,44):
            self.exchange(uid, "key-save", password=f"dummy-personal-{uid}")

    def run_command(self, cmd, timeout=300, password=None, role=None):
        self.commands.append(cmd)
        if "stage" in cmd:
            return 0, worker.checksum(Path(cmd[-1])), ""
        if "restore" in cmd or "check" in cmd or cmd[0] == "systemd-run":
            return 0, self.description, ""
        name = "backup" if "stock-backup" in cmd else "hub"
        self.assertTrue(password)
        store = (Path(cmd[-1]) if "--outgoing" in cmd else
                 Path(cmd[-1]).parent if cmd[-1].endswith(".tar.gz") else self.store)
        dest = store / (name+"-example.tar.gz.enc")
        dest.write_bytes(core.MAGIC + name.encode())
        return 0, f"SHA256 {worker.checksum(dest)}\n{dest}", ""

    def make(self, actor, op, kind="", arg="", **kwargs):
        req = dict(actor=actor, op=op, kind=kind, arg=arg, token="", job="", stamp="", sizes={})
        req.update(kwargs)
        return worker.Worker(self.root, req)

    def exchange(self, actor, op, kind="", arg="", *, blobs=None, **kw):
        blobs = blobs or {}
        obj = self.make(actor, op, kind, arg, sizes={k:len(b) for k,b in blobs.items()}, **kw)
        client, server = socket.socketpair()
        with client, server:
            for data in blobs.values():
                client.sendall(data)
            client.shutdown(socket.SHUT_WR)
            obj.execute(server)
            server.shutdown(socket.SHUT_WR)
            res = core.header(client)
            if op == "make" and arg != "store":
                data = core.read_exact(client, res["size"])
                self.assertEqual(hashlib.sha256(data).hexdigest(), res["digest"])
            self.assertFalse(client.recv(1))
            return res

    def test_first_telegram_hub_archive_roundtrip_with_read_only_signer(self):
        from contextlib import redirect_stdout
        from io import StringIO
        import az_backup
        import az_bot_runtime
        import bot_upgrade

        worker.az_paths.activate(self.base)
        hub = az_backup.Hub(self.root)
        hub.page.parent.mkdir(mode=0o700, parents=True)
        hub.page.write_text('{"enabled":true,"base":"https://example.org"}')

        # Use the real socket protocol and archive writer on a disposable root.
        def local(cmd, *, password):
            self.assertEqual(cmd[3:5], ["hub-backup", "backup"])
            output = StringIO()
            with patch.dict(os.environ, BACKUP_PASS=password), redirect_stdout(output):
                result = az_backup.execute(hub, az_backup.parser().parse_args(cmd[4:]))
            self.assertTrue(core.sealed(result))
            self.archive = result.read_bytes()
            return 0, output.getvalue().strip(), ""

        with patch.dict(os.environ, AZ_HUB_RESTRICTED_WORKER="archive"), patch.object(worker, "run", local):
            with self.assertRaisesRegex(ValueError, "ключа подписи"):
                self.exchange(42, "make", "hub")
        self.assertFalse(hub.key.exists())

        units = self.root / "units"
        units.mkdir()
        (self.base / "bot-envs").mkdir(mode=0o700)
        edits = bot_upgrade.bot_files(az_bot_runtime.ROOT, self.base)

        def deploy():
            with patch.object(az_bot_runtime, "account"):
                bot_upgrade.isolated_files(self.base, units, edits, az_bot_runtime.directory(self.base) / "bin/python")

        deploy()
        key = hub.key.read_bytes()
        hub.key.chmod(0o400)
        hub.key.parent.chmod(0o500)
        try:
            with (patch.dict(os.environ, AZ_HUB_RESTRICTED_WORKER="archive"),
                  patch.object(worker, "run", local),
                  patch.object(os, "link", side_effect=AssertionError("archive worker tried to create a key"))):
                header = self.exchange(42, "make", "hub")
        finally:
            hub.key.parent.chmod(0o700)
        self.assertEqual(header["digest"], hashlib.sha256(self.archive).hexdigest())
        self.assertEqual(hub.key.read_bytes(), key)
        self.assertEqual(hub.key.stat().st_mode & 0o777, 0o400)
        deploy()
        self.assertEqual(hub.key.read_bytes(), key)
        path = self.root / header["name"]
        path.write_bytes(self.archive)
        with (patch.dict(os.environ, BACKUP_PASS="dummy-personal-42"), redirect_stdout(StringIO()),
              patch.object(az_backup.page_style, "CONFIG", hub.style)):
            az_backup.execute(hub, az_backup.parser().parse_args(["restore", str(path), "--plan"]))

    def test_personal_password_schedule_and_revocation(self):
        task = self.make(43, "key-status").tasks
        task.change("personal", 43, "daily", now=86400)
        due = task.due(False)
        self.exchange(43, "key-remove")
        self.assertFalse(self.exchange(43, "key-status")["saved"])
        with self.assertRaises(core.RecoveryNotice):
            self.exchange(43, "make", "hub")
        with self.assertRaises(ValueError):
            self.exchange(43, "key-save", password="too short")
        self.assertFalse(self.commands)
        self.exchange(43, "make", "hub", password="use-once-demo")
        self.assertFalse(self.exchange(43, "key-status")["saved"])
        self.assertTrue(self.exchange(42, "key-status")["saved"])
        self.exchange(43, "key-save", password="new-demo-passphrase")
        self.assertEqual(task.due(False), due)
        self.assertEqual(self.make(43,"make","hub").password(), "new-demo-passphrase")
        self.assertNotIn(b"new-demo-passphrase", task.path.read_bytes())
        task.revoke(43)
        self.assertFalse(self.exchange(43, "key-status")["saved"])
        self.assertTrue(self.exchange(44, "key-status")["saved"])

    def test_missing_personal_password_skips_slot_and_does_not_send_files(self):
        task = self.make(43, "key-status").tasks
        task.change("personal",43,"daily",now=86400)
        self.exchange(43, "key-remove")
        bot = AsyncMock()
        archives = bridge.IsolatedArchives(bot=bot, run=None, show=None, component_bundle=None,
                       versions=None, private_admin=None, standalone_vless=None, client_lock=None)
        with patch.object(bridge, "call", self.exchange):
            for _ in range(2):
                asyncio.run(bridge.tick(archives,{42,43,44},42))
        bot.send_document.assert_not_called()
        bot.send_message.assert_awaited_once()
        self.assertEqual(bot.send_message.await_args.args[0], 43)
        self.assertIn("пароль", bot.send_message.await_args.args[1])
        self.assertFalse(self.commands)
        with task.connect() as db:
            self.assertEqual(db.execute("SELECT period FROM jobs WHERE uid=43").fetchone()[0], "daily")

    def test_old_output_is_never_delivered_and_encrypted_input_is_verified(self):
        import awg_archive
        import os
        import tarfile
        for ext in (".tar.gz", ".tar.gz.enc"):
            output = self.store/("hub-bad"+ext)
            output.write_bytes(b"plaintext")
            with self.assertRaises(ValueError):
                core.backup_info("hub",0,str(output),self.store)
        with tarfile.open(output,"w:gz") as archive:
            for name in ("hub/file","MANIFEST"):
                archive.addfile(tarfile.TarInfo(name))
        with patch.dict(os.environ, BACKUP_PASS="dummy-personal-42"):
            protected = awg_archive.encrypt_file(output, self.root).read_bytes()
        with self.assertRaises(core.RecoveryNotice):
            self.exchange(44,"plan","hub",blobs=dict(hub=protected))
        with self.assertRaises(core.RecoveryNotice):
            self.exchange(42,"plan","hub",blobs=dict(hub=protected[:-1]+bytes([protected[-1]^1])))
        self.assertFalse(self.commands)
        import az_approval
        (self.root/"etc").mkdir(exist_ok=True)
        az_approval.cli(self.root, "on")
        plan = self.exchange(42,"plan","hub",blobs=dict(hub=protected))
        token = plan["confirm"]
        with self.assertRaises(PermissionError):
            self.exchange(42,"apply","hub",blobs=dict(hub=protected),token=token)
        self.assertFalse(any("--apply" in cmd for cmd in self.commands))
        with patch("builtins.input", return_value=plan["approval"]):
            az_approval.cli(self.root, plan["approval"])
        self.exchange(42,"apply","hub",blobs=dict(hub=protected),token=token)
        self.assertEqual(sum("--apply" in cmd for cmd in self.commands), 1)
        self.assertNotIn("dummy-personal", str(self.commands))

    def test_password_message_removed_and_state_contains_no_secret(self):
        from types import SimpleNamespace
        import time
        secret = "demo-unsaved-passphrase"
        message = SimpleNamespace(from_user=SimpleNamespace(id=43), text=secret,
                                  delete=AsyncMock(), answer=AsyncMock())
        state = AsyncMock()
        status = self.exchange(43, "key-status")
        state.get_data.return_value = dict(archive_action="archive:key:save", stamp=status["stamp"],
                                           until=time.monotonic()+120)
        archives = bridge.IsolatedArchives(bot=AsyncMock(), run=None, show=None, component_bundle=None,
                       versions=None, private_admin=lambda _: True, standalone_vless=None, client_lock=None)
        with patch.object(bridge.bot_admins,"request_actor",return_value=43), patch.object(bridge,"call",self.exchange):
            message.delete.side_effect = PermissionError
            asyncio.run(archives.password_input(message, state))
            self.assertNotEqual(self.make(43,"make","hub").password(), secret)
            message.delete.side_effect = None
            asyncio.run(archives.password_input(message, state))
            self.assertEqual(self.make(43,"make","hub").password(), secret)
            state.get_data.return_value["archive_action"] = "archive:both"
            with patch.object(archives, "transfer", new=AsyncMock()) as transfer:
                asyncio.run(archives.password_input(message, state))
                self.assertEqual(transfer.await_args.kwargs["password"], secret)
        self.assertEqual(state.clear.await_count, 3)
        self.assertNotIn(secret, str(state.mock_calls))
        self.assertNotIn(secret, str(message.answer.mock_calls))
        self.assertNotIn(secret.encode(), (self.root/"var/lib/az-hub-audit/actions.db").read_bytes())

    def test_strict_requests_and_truncated_stream(self):
        for extra in (dict(path="/tmp/file"), dict(op="run"), dict(kind="../hub"),
                      dict(actor=True), dict(job="42"), dict(arg="--apply")):
            req = self.make(42, "make", "hub").req
            with self.assertRaises(ValueError):
                worker.validate({**req, **extra})
        for sizes in ({"stock":1}, {"hub":True}, {"hub":core.MAX_ARCHIVE+1}):
            with self.assertRaises(ValueError):
                self.make(42, "plan", "hub", sizes=sizes)
        client, server = socket.socketpair()
        with client, server:
            client.sendall(b"bad")
            client.shutdown(socket.SHUT_WR)
            with self.assertRaises(EOFError):
                self.make(42, "plan", "hub", sizes={"hub":4}).execute(server)
        self.assertFalse(self.commands)

    def test_explicit_vps_buttons_in_isolated_menu(self):
        from types import SimpleNamespace
        def rpc(actor, op, kind="", arg="", **kwargs):
            kwargs.pop("directory", None)
            return self.exchange(actor, op, kind, arg, **kwargs)
        for uid in (43,42,44):
            event = SimpleNamespace(from_user=SimpleNamespace(id=uid))
            archives = bridge.IsolatedArchives(bot=AsyncMock(), run=None, show=AsyncMock(), component_bundle=None,
                versions=None, private_admin=lambda _: True, standalone_vless=None, client_lock=None,
                manager=lambda actor: actor in (42,44), available=lambda: True)
            with (patch.object(bridge.bot_admins,"request_actor",return_value=uid),
                  patch.object(bridge,"call",rpc), patch.object(bridge.backup_restore,"kb",lambda rows: rows)):
                asyncio.run(archives.archive_menu(event,"archive:save"))
                menu = str(archives.show.await_args.args[2])
                self.assertIn("archive:both",menu)
                for action, prefix in (("archive:store-stock","backup"),("archive:create","hub")):
                    self.assertEqual(action in menu, uid != 43)
                    asyncio.run(archives.archive_menu(event, action))
                    result = archives.show.await_args.args[1]
                    self.assertEqual(prefix+"-example.tar.gz.enc" in result, uid != 43)
                    if uid == 43:
                        self.assertFalse(self.commands)

    def test_disconnected_telegram_and_revoked_store(self):
        for kind in ("stock","hub"):
            with patch.object(core, "send_header", side_effect=BrokenPipeError), self.assertRaises(BrokenPipeError):
                self.exchange(43, "make", kind)
            arg = Path(self.commands[-1][-1])
            self.assertFalse((arg if kind == "stock" else arg.parent).exists())
        job = self.make(44,"make","hub","store")
        self.roles.unlink()
        with self.assertRaises(PermissionError):
            job.authorize()
        self.assertFalse(list(self.store.glob("*.enc")))

    def test_regrant_during_stream_does_not_send_next_chunk(self):
        job = self.make(43, "make", "hub")
        chunk = 256 * 1024
        sent = []
        class Sink:
            def recv(self, size):
                return b""
            def settimeout(self, _):
                pass
            def shutdown(self, how):
                sent.append(how)
            def sendall(inner, data):
                sent.append(len(data))
                if len(sent) == 2:  # metadata, then first block
                    acl = self.env.read_bytes()
                    self.env.write_text("AWG_BOT_ADMINS=42\n")
                    tmp = self.env.with_suffix(".new")
                    tmp.write_bytes(acl)
                    tmp.chmod(0o600)
                    tmp.replace(self.env)

        def make(kind, folder):
            path = folder / "test.tar.gz.enc"
            path.write_bytes(b"x" * (chunk + 1))
            return path, worker.checksum(path)

        with patch.object(job, "make", side_effect=make), self.assertRaises(PermissionError):
            job.execute(Sink())
        self.assertEqual(sent[1:], [chunk, socket.SHUT_WR])
        self.assertFalse(job.tmp.exists())

    def test_revocation_during_restore_preview_does_not_start_second_command(self):
        def revoke(cmd, **kwargs):
            self.roles.unlink()
            return self.run_command(cmd, **kwargs)

        with patch.object(worker, "run", side_effect=revoke), self.assertRaises(PermissionError):
            self.exchange(44, "plan", "both", blobs=dict(stock=b"first", hub=b"second"))
        self.assertEqual(len(self.commands), 1)
        self.assertFalse((self.root / "run/az-hub/archives/44").exists())

    def test_revoke_while_waiting_for_schedule_write(self):
        from contextlib import contextmanager
        job = self.make(44, "schedule", "report", "daily")
        original = worker.az_schedule.Schedules.connect

        @contextmanager
        def delayed(tasks):
            with original(tasks) as db:
                self.roles.unlink()
                yield db

        with patch.object(worker.az_schedule.Schedules, "connect", delayed), self.assertRaises(PermissionError):
            job.schedule()
        with job.tasks.connect() as db:
            self.assertIsNone(db.execute("SELECT 1 FROM jobs WHERE uid=44").fetchone())

    def test_archive_acl_moves_but_executes_only_installed_bundle(self):
        state = self.root / "var/lib/az-hub/state"
        state.mkdir(mode=0o700, parents=True)
        marker = self.base / ".state-v1"
        marker.write_bytes(b"1\n")
        marker.chmod(0o600)
        self.env.rename(state / self.env.name)
        self.roles.rename(state / self.roles.name)
        (state / "components.pyz").write_text("never execute")
        job = self.make(44, "make", "hub", "store")
        self.assertIn(str(self.base / "components.pyz"), job.bundle("hub-backup"))
        with self.assertRaises(PermissionError):
            self.make(43, "make", "hub", "store")
        (state / self.roles.name).unlink()
        with self.assertRaises(PermissionError):
            job.authorize()

    def test_roles_and_schedules(self):
        for uid in (42,43,44):
            for kind in ("stock","hub"):
                res = self.exchange(uid, "make", kind)
                self.assertFalse((self.store / res["name"]).exists())
                arg = Path(self.commands[-1][-1])
                self.assertFalse((arg if kind == "stock" else arg.parent).exists())
            self.exchange(uid, "schedule", "personal", "weekly")
        for kind in ("stock","hub"):
            with self.assertRaises(PermissionError):
                self.exchange(43, "make", kind, "store")
            for uid in (42,44):
                res = self.exchange(uid, "make", kind, "store")
                self.assertTrue((self.store / res["name"]).is_file())
        for uid in (42,44):
            self.exchange(uid, "schedule", "vps", "monthly")
            self.exchange(uid, "schedule", "report", "both")
        for args in (("schedule","vps"), ("schedule","report"), ("preview","report","weekly"),
                     ("due",), ("forget",), ("plan","resume")):
            with self.assertRaises(PermissionError):
                self.make(43, *args)
        with self.assertRaises(PermissionError):
            self.make(45, "make", "hub")
        with self.make(42,"due").tasks.connect() as db:
            rows = db.execute("SELECT kind,uid FROM jobs").fetchall()
            self.assertCountEqual([tuple(r) for r in rows], [("personal",i) for i in (42,43,44)] +
                                  [("vps",0)] + [("report",i) for i in (42,44)]*2)

    def test_job_ownership_cancel_and_no_replay(self):
        tasks = self.make(42,"due").tasks
        tasks.change("personal",43,"daily",now=86400)
        key = self.exchange(42, "due")["jobs"][0]["job"]
        self.assertFalse(self.exchange(44,"claim",job=key)["claimed"])
        claim = self.exchange(43,"claim",job=key)
        self.assertTrue(claim["claimed"])
        self.assertFalse(self.exchange(43,"claim",job=key)["claimed"])
        auth = dict(job=key,stamp=claim["stamp"])
        res = self.exchange(43,"make","stock",**auth)
        self.assertFalse((self.store / res["name"]).exists())
        import az_bot_admin as admin
        import az_bot_outbound as outbound
        acl = admin.roster(self.root)
        def take(item, uid=43, extra=""):
            text = core.archive_caption(core.LABEL["stock"], item["name"], 1, 1, item["digest"])
            document = outbound.document(item["name"],item["digest"],text+extra)
            outbound.take(self.root,uid,acl,"archive",*document,False)
        with self.assertRaises(PermissionError):
            take(res,42)
        with self.assertRaises(PermissionError):
            take(res,extra="changed")
        take(res)
        with self.assertRaises(PermissionError):
            take(res)
        self.exchange(43,"finish",arg="ok",**auth)
        self.assertIn("готово", tasks.describe("personal",43))
        self.assertFalse(self.exchange(42,"due")["jobs"])
        with self.assertRaises(ValueError):
            self.exchange(43,"current",**auth)
        tasks.change("personal",43,"weekly",now=86400)
        key = self.exchange(42,"due")["jobs"][0]["job"]
        self.assertTrue(self.exchange(43,"claim",job=key)["claimed"])
        pending = self.exchange(43,"make","stock",job=key)
        tasks.change("personal",43,"off")
        with self.assertRaises(PermissionError):
            take(pending)
        with self.assertRaises(ValueError):
            self.exchange(43,"make","hub",job=key)

    def test_part_hash_is_bound_to_index_caption_and_recipient(self):
        import az_bot_admin as admin
        import az_bot_outbound as outbound
        with patch.object(core,"ARCHIVE_PART",8):
            result = self.exchange(43,"make","stock")
        original = core.MAGIC + b"backup"
        state = admin.roster(self.root)
        def redeem(i, part):
            text = core.archive_caption(core.LABEL["stock"], result["name"], i, 2, result["digest"])
            item = outbound.document(result["name"] + f".part{i:03}", outbound.sha(part), text)
            outbound.take(self.root,43,state,"archive",*item,True)
        with self.assertRaises(PermissionError):
            redeem(1,original[8:])
        redeem(1,original[:8])
        redeem(2,original[8:])
        with self.assertRaises(PermissionError):
            redeem(2,original[8:])

    def test_manual_and_scheduled_pair_are_personal(self):
        from types import SimpleNamespace
        bot = AsyncMock()
        archives = bridge.IsolatedArchives(bot=bot, run=None, show=AsyncMock(), component_bundle=lambda:self.env,
                       versions=None, private_admin=lambda _:True, standalone_vless=None, client_lock=None)
        sent = []
        passwords = []
        def run(cmd, timeout=300, password=None):
            passwords.append(password)
            return self.run_command(cmd, timeout, password)
        def local(*args, directory=None, **kw):
            result = self.exchange(*args, **kw)
            if directory:
                filename = result["name"]
                (directory / filename).write_bytes(core.MAGIC + filename.split("-")[0].encode())
            return result
        async def send(uid, file, **kw):
            import az_bot_admin as admin
            import az_bot_outbound as outbound
            document = outbound.document(file.name, outbound.sha(file.read_bytes()), kw["caption"])
            outbound.take(self.root, uid, admin.roster(self.root), "archive", *document, uid == 42)
            sent.append((uid, file.name, file.read_bytes()))
        bot.send_document.side_effect = send
        event = SimpleNamespace(from_user=SimpleNamespace(id=42), message=AsyncMock())
        task = self.make(43, "key-status").tasks
        task.change("personal",43,"daily",now=86400)
        with (patch.object(bridge,"call",local), patch.object(worker,"run",run),
              patch.object(bridge.bot_admins,"request_actor",return_value=42),
              patch.object(worker, "versions", return_value={"text":"fixture"}),
              patch.object(bridge.backup_restore,"FSInputFile",side_effect=lambda path, **kw:path)):
            asyncio.run(archives.archive_menu(event,"archive:both"))
            asyncio.run(bridge.tick(archives,{42,43,44},42))
        self.assertEqual(passwords, ["dummy-personal-42"]*2 + ["dummy-personal-43"]*2)
        for i,uid in ((0,42),(3,43)):
            self.assertEqual([(actor,name) for actor,name,_ in sent[i:i+3]], [
                (uid,"backup-example.tar.gz.enc"),(uid,"hub-example.tar.gz.enc"),(uid,"restore.txt")])
            for _,_,data in sent[i:i+2]:
                self.assertTrue(data.startswith(core.MAGIC))
                self.assertIn(hashlib.sha256(data).hexdigest().encode(), sent[i+2][2])
            self.assertNotIn(b"dummy-personal", sent[i+2][2])

    def test_change_during_scheduled_upload(self):
        self.make(42,"due").tasks.change("personal",43,"daily",now=86400)
        sent = []

        async def send(uid, file, **kw):
            sent.append(uid)
            self.env.write_text("AWG_BOT_ADMINS=42,44\n")

        bot = AsyncMock()
        bot.send_document.side_effect = send
        archives = bridge.IsolatedArchives(bot=bot, run=None, show=None, component_bundle=None,
                       versions=None, private_admin=None, standalone_vless=None, client_lock=None)

        def call(*args, directory=None, **kw):
            res = self.exchange(*args, **kw)
            if directory:
                (directory / res["name"]).write_bytes(core.MAGIC + b"local")
            return res

        with patch.object(bridge,"call",call):
            asyncio.run(bridge.tick(archives,{42,43,44},42))
        self.assertEqual(sent,[43])
        self.assertFalse(bot.send_message.called)

    def test_approval_scope_change_and_replay(self):
        blobs = dict(hub=b"first")
        token = self.exchange(44,"plan","hub",blobs=blobs)["confirm"]
        with self.assertRaises((ValueError,OSError)):
            self.exchange(42,"apply","hub",token=token,blobs=blobs)
        with self.assertRaises(ValueError):
            self.exchange(44,"apply","hub",token=token,blobs=dict(hub=b"other"))
        self.description = "changed"
        with self.assertRaises(core.RecoveryNotice):
            self.exchange(44,"apply","hub",token=token,blobs=blobs)
        token = self.exchange(44,"plan","hub",blobs=blobs)["confirm"]
        self.roles.write_text("{}")
        with self.assertRaises(PermissionError):
            self.exchange(44,"apply","hub",token=token,blobs=blobs)
        self.assertFalse(any("--apply" in cmd for cmd in self.commands))
        token = self.exchange(42,"plan","hub",blobs=blobs)["confirm"]
        self.exchange(42,"apply","hub",token=token,blobs=blobs)
        with self.assertRaises((ValueError,OSError)):
            self.exchange(42,"apply","hub",token=token,blobs=blobs)
        self.assertEqual(sum("--apply" in cmd for cmd in self.commands),1)

    def test_approval_policy_changed_during_restore_recheck(self):
        import az_approval
        (self.root / "etc").mkdir(exist_ok=True)
        blobs = dict(hub=b"first")
        ticket = self.exchange(42, "plan", "hub", blobs=blobs)["confirm"]

        def recheck(*args, **kwargs):
            result = self.run_command(*args, **kwargs)
            az_approval.cli(self.root, "on")
            return result

        with patch.object(worker, "run", side_effect=recheck), self.assertRaises(PermissionError):
            self.exchange(42, "apply", "hub", token=ticket, blobs=blobs)
        self.assertFalse(any("--apply" in cmd for cmd in self.commands))
        with self.assertRaises((ValueError, OSError)):
            self.exchange(42, "apply", "hub", token=ticket, blobs=blobs)

    def test_restored_manager_needs_new_plan(self):
        blobs = dict(hub=b"first")
        token = self.exchange(44, "plan", "hub", blobs=blobs)["confirm"]
        previous = self.roles.with_suffix(".previous")
        self.roles.replace(previous)
        self.roles.write_bytes(previous.read_bytes())
        self.roles.chmod(0o600)
        with self.assertRaises((ValueError, PermissionError)):
            self.exchange(44, "apply", "hub", token=token, blobs=blobs)
        self.assertFalse(any("--apply" in cmd for cmd in self.commands))
        token = self.exchange(44, "plan", "hub", blobs=blobs)["confirm"]
        self.exchange(44, "apply", "hub", token=token, blobs=blobs)
        self.assertTrue(any("--apply" in cmd for cmd in self.commands))

    def test_expired_ticket_never_applies(self):
        blobs = dict(hub=b"backup")
        token = self.exchange(42, "plan", "hub", blobs=blobs)["confirm"]
        with patch("az_bot_limits.time.monotonic", return_value=float("inf")), self.assertRaises(PermissionError):
            self.exchange(42, "apply", "hub", blobs=blobs, token=token)
        self.assertFalse(any("--apply" in cmd for cmd in self.commands))

    def test_missing_socket_and_wrong_peer_fail_closed(self):
        with patch.object(bridge,"SOCKET",str(self.root / "missing.sock")), self.assertRaises(OSError):
            bridge.call(42, "make", "hub", directory=self.root)
        client, server = socket.socketpair()
        with client, server, patch.object(worker,"Worker") as handler:
            worker.serve(server, worker.os.geteuid()+1, self.root)
            handler.assert_not_called()
        self.assertFalse(self.commands)

    def test_plan_retries_only_lock_contention(self):
        busy = (1, "", "Идёт другая операция. Повторите позже.")
        blobs = dict(hub=b"overlay")
        with patch.object(worker.time, "sleep") as pause, patch.object(worker, "run") as run:
            run.side_effect = [busy, (0, "plan", "")]
            ticket = self.exchange(44, "plan", "hub", blobs=blobs)["confirm"]
            pause.assert_called_once()
            run.reset_mock()
            run.side_effect = [(0, "plan", ""), busy]
            with self.assertRaises(core.RecoveryNotice):
                self.exchange(44, "apply", "hub", blobs=blobs, token=ticket)
            self.assertEqual(run.call_count, 2)
            self.assertIn("--apply", run.call_args.args[0])
            run.side_effect = [busy] * 5
            with self.assertRaisesRegex(core.RecoveryNotice, "другая операция"):
                self.exchange(44, "plan", "hub", blobs=blobs)
            run.side_effect = [(1, "", "other failure")]
            with self.assertRaisesRegex(core.RecoveryNotice, "подпись"):
                self.exchange(44, "plan", "hub", blobs=blobs)

    def test_revocation_during_busy_preview(self):
        with patch.object(worker, "run", return_value=(1, "", "Идёт другая операция. Повторите позже.")) as run, \
                patch.object(worker.time, "sleep", side_effect=lambda delay: self.roles.unlink()):
            with self.assertRaises(PermissionError):
                self.exchange(44, "plan", "hub", blobs=dict(hub=b"overlay"))
            run.assert_called_once()

    def test_stock_restore_revoke_after_preview_does_not_schedule_either_part(self):
        pair = dict(stock=b"native", hub=b"overlay")
        ticket = self.exchange(42, "plan", "both", blobs=pair)["confirm"]
        self.commands.clear()

        def recheck(cmd, *args, **kwargs):
            result = self.run_command(cmd, *args, **kwargs)
            if "check" in cmd:
                return 1, "", "private-path\nАрхив изменит ключи, профили WG или отзывы сертификатов OpenVPN."
            return result

        with patch.object(worker, "run", side_effect=recheck), self.assertRaises(core.RecoveryNotice) as notice:
            self.exchange(42, "apply", "both", blobs=pair, token=ticket)
        self.assertIn("OpenVPN", str(notice.exception))
        self.assertNotIn("private-path", str(notice.exception))
        self.assertFalse(any("stage" in cmd or "--apply" in cmd or cmd[0] == "systemd-run" for cmd in self.commands))
        self.assertFalse((self.store / ".resume-42.tar.gz").exists())

    def test_stock_timer_does_not_inherit_reissued_role(self):
        import az_job_limits as jobs
        blobs = dict(stock=b"native")
        token = self.exchange(44, "plan", "stock", blobs=blobs)["confirm"]
        self.exchange(44, "apply", "stock", blobs=blobs, token=token)
        flag, = [a for a in self.commands[-1] if a.startswith("--setenv=AZ_HUB_JOB_ROLE=")]
        with patch.dict(os.environ, AZ_HUB_JOB_ROLE=flag.split("=", 2)[2]):
            jobs.check_manager(self.root)
            original = self.roles.read_bytes()
            self.roles.write_text("{}")
            with self.assertRaises(PermissionError):
                jobs.check_manager(self.root)
            self.roles.write_bytes(original)
            with self.assertRaises(PermissionError):
                jobs.check_manager(self.root)

    def test_pair_resume_and_legacy(self):
        pair = dict(stock=b"native",hub=b"overlay")
        self.assertNotIn("confirm",self.exchange(42,"plan","first",blobs={"stock":b"native"}))
        token = self.exchange(42,"plan","both",blobs=pair)["confirm"]
        self.exchange(42,"apply","both",blobs=pair,token=token)
        self.assertEqual(self.commands[-1][0],"systemd-run")
        self.assertIn("restore-safe", self.commands[-1])
        self.assertIn("--property=NoNewPrivileges=yes", self.commands[-1])
        self.assertIn("--property=ProtectKernelModules=yes", self.commands[-1])
        self.assertNotIn("CAP_SYS_PTRACE", str(self.commands[-1]))
        self.assertNotIn("CAP_SYS_BOOT", str(self.commands[-1]))
        self.assertEqual(self.commands[-1][-1],hashlib.sha256(b"native").hexdigest())
        saved = self.store / ".resume-42.tar.gz"
        self.assertEqual(saved.read_bytes(),b"overlay")
        self.assertFalse(saved.stat().st_mode & 0o077)
        with self.assertRaises(core.RecoveryNotice):
            self.exchange(42,"plan","resume")
        self.boot.write_text("second")
        with self.assertRaises(OSError):
            self.exchange(44,"plan","resume")
        ticket = self.exchange(42,"plan","resume")["confirm"]
        self.exchange(42,"apply","resume",token=ticket)
        self.assertFalse(saved.exists())
        legacy = dict(awg=b"old")
        token = self.exchange(44,"plan","awg",blobs=legacy)["confirm"]
        self.exchange(44,"apply","awg",blobs=legacy,token=token)
        self.assertEqual(self.commands[-1][0],worker.LEGACY)
        self.assertEqual(self.commands[-1][-1],"--preserve-profiles")


if __name__ == "__main__":
    unittest.main()
