"""Local-only coverage for the isolated Doctor and update services."""
import asyncio
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, patch
from types import SimpleNamespace

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"overlay/bin"))
import az_bot_doctor as doctor
import az_bot_updates as service
import aiogram_stub
aiogram_stub.install()
import bot_updates as ui
import bot_admins
import registry_reader


class Maintenance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root/service.BASE
        self.base.mkdir(parents=True)
        (self.root/"run/az-hub").mkdir(parents=True)
        (self.root/"var/log").mkdir(parents=True)
        self.env = self.base/"bot.env"
        self.env.write_text("AWG_BOT_ADMINS=42,43,44\n")
        self.env.chmod(0o600)
        self.roles = self.base/".bot-superadmins.json"
        self.roles.write_text(json.dumps(dict(owner=42, ids=[44])))
        self.roles.chmod(0o600)
        (self.base/".layer-branch").write_text("main")
        self.stub(service.updates, "legacy_update_source", return_value=False)
        self.stub(service.hub, "inventory", return_value=dict(fingerprint="initial"))
        self.info = dict(branch="main", stable="update", fingerprint="initial", available="1.5.0")
        self.discover = self.stub(service.hub, "discover", return_value=(self.info, {"main":"a"*40,"alpha":"b"*40}, {}))
        self.start = self.stub(service, "run", return_value=(0,"",""))

    def stub(self, obj, key, **options):
        ctx = patch.object(obj, key, **options)
        self.addCleanup(ctx.stop)
        return ctx.start()

    def call(self, op, uid=42, value="", token=""):
        return service.respond(self.root, json.dumps(dict(actor=uid,op=op,value=value,token=token)).encode())

    def report(self, op, domain="", uid=43):
        return doctor.respond(self.root,json.dumps(dict(actor=uid,op=op,domain=domain)).encode())

    def test_approval_is_specific_to_actor_channel_and_plan(self):
        import az_approval
        (self.root/"etc").mkdir()
        az_approval.cli(self.root, "hub:on")
        self.info["stable"] = "same"
        self.assertNotIn("approval", self.call("menu"))
        ticket = self.call("menu", 44, "alpha")
        with self.assertRaises(PermissionError):
            self.call("apply", 44, "alpha", ticket["confirm"])
        with patch("builtins.input", return_value=ticket["approval"]), patch("builtins.print") as output:
            az_approval.cli(self.root, ticket["approval"])
        self.assertIn("b"*40, str(output.call_args_list))
        for actor, branch in ((42, "alpha"), (44, "main")):
            with self.assertRaises((ValueError, OSError)):
                self.call("apply", actor, branch, ticket["confirm"])
        self.start.assert_not_called()
        self.call("apply", 44, "alpha", ticket["confirm"])
        self.assertEqual([c.args[0][0] for c in self.start.call_args_list], ["systemctl", "systemd-run"])
        with self.assertRaises(FileNotFoundError):
            self.call("apply", 44, "alpha", ticket["confirm"])
        self.assertEqual(self.start.call_count, 2)

    def test_approval_changes_during_inventory_and_legacy_settings(self):
        import az_approval
        (self.root/"etc").mkdir()
        az_approval.store(self.root/az_approval.POLICY, "on-" + "0"*32)
        self.assertNotIn("approval", self.call("menu"))
        az_approval.cli(self.root, "hub:on")
        ticket = self.call("menu")
        with patch("builtins.input", return_value=ticket["approval"]):
            az_approval.cli(self.root, ticket["approval"])
        def reconfigure(*_):
            az_approval.cli(self.root, "hub:off")
            return dict(fingerprint="initial")
        service.hub.inventory.side_effect = reconfigure
        with self.assertRaises(PermissionError):
            self.call("apply", 42, "main", ticket["confirm"])
        self.start.assert_called_once_with(["systemctl", "is-active", "az-awg-update"], 10)
        self.assertEqual(az_approval.enabled(az_approval.policy(self.root)), {"admin-roles", "archives"})

    def test_independent_base_plan_offers_no_approval_for_lists_or_no_update(self):
        import az_base_update as base
        import az_approval
        (self.root/"etc").mkdir()
        self.stub(service, "features", return_value={"standalone": False})
        launch = self.stub(base, "launch", return_value=0)
        plan = self.stub(base, "plan", return_value=(None, ["Нет обновлений"]))
        az_approval.cli(self.root, "base:on")
        self.assertNotIn("approval", self.call("base-plan"))
        self.assertNotIn("approval", self.call("menu"))
        plan.return_value = ("b"*64, ["Обновление"])
        ticket = self.call("base-plan", 44)
        with self.assertRaises(PermissionError):
            self.call("base-apply", 44, token=ticket["confirm"])
        with patch("builtins.input", return_value=ticket["approval"]):
            az_approval.cli(self.root, ticket["approval"])
        plan.return_value = ("a"*64, ["Другой план"])
        with self.assertRaises(ValueError):
            self.call("base-apply", 44, token=ticket["confirm"])
        launch.assert_not_called()
        ticket = self.call("base-plan", 44)
        with patch("builtins.input", return_value=ticket["approval"]):
            az_approval.cli(self.root, ticket["approval"])
        self.call("base-apply", 44, token=ticket["confirm"])
        launch.assert_called_once()

    def test_base_update_ticket_and_actor(self):
        import az_base_update as base
        self.stub(service, "features", return_value={"standalone": False})
        launch = self.stub(base, "launch", return_value=0)
        plan = self.stub(base, "plan", return_value=("b"*64, ["Проверенная версия"]))
        for op in ("base-plan", "base-status", "base-apply"):
            with self.assertRaises(PermissionError):
                self.call(op, 43, token="a"*64 if op == "base-apply" else "")
        with self.assertRaises(ValueError):
            self.call("base-plan", value="main")
        ticket = self.call("base-plan", 44)["confirm"]
        with self.assertRaises((OSError, ValueError)):
            self.call("base-apply", 42, token=ticket)
        plan.return_value = ("c"*64, ["Новый план"])
        with self.assertRaises(ValueError):
            self.call("base-apply", 44, token=ticket)
        ticket = self.call("base-plan", 44)["confirm"]
        self.roles.write_text("{}")
        with self.assertRaises(PermissionError):
            self.call("base-apply", 44, token=ticket)
        launch.assert_not_called()
        ticket = self.call("base-plan")["confirm"]
        self.call("base-apply", token=ticket)
        launch.assert_called_once_with("c"*64, 42, base.epoch(self.root, 42))
        with self.assertRaises(FileNotFoundError):
            self.call("base-apply", token=ticket)
        plan.return_value = (None, ["Нет обновлений"])
        self.assertNotIn("confirm", self.call("base-plan"))

    def test_base_backup_busy_status_reaches_bot_and_cli(self):
        import az_base_update as base
        self.stub(service, "features", return_value={"standalone": False})
        folder = self.root/base.STATE
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        busy = base.sp.CalledProcessError(base.os.EX_TEMPFAIL, ["backup"])
        with (self.root/"lock").open("a") as lock, patch.object(base.sp,"check_output",side_effect=busy):
            with self.assertRaises(base.Stop) as error:
                base.backup(lock)
        base.report(folder, "База не изменена. " + str(error.exception))
        status = self.call("base-status",42)["text"]
        self.assertIn("откройте план заново",status)
        with patch("builtins.print") as output:
            base.cli(self.root,"status")
        output.assert_called_once_with(status)

    def test_review_approval_for_release_and_configured_mirror(self):
        user = SimpleNamespace(id=42)
        callback = SimpleNamespace(message=SimpleNamespace(chat=user), from_user=user)
        show = AsyncMock()
        rpc = self.stub(ui, "remote_call")
        code = "dc" * 8
        self.addCleanup(ui._plans.pop, 42, None)

        async def first(action):
            await ui.isolated_menu(callback, action, show=show, is_admin=lambda _: True, standalone=False)
            return show.await_args.args[2].inline_keyboard[0][0].callback_data

        for mirror in (False, True):
            with self.subTest(mirror=mirror):
                info = dict(self.info, rev="1234567", installed="1.5.0", parts=["AWG"])
                rpc.return_value = dict(branch="main", confirm="ef"*32, approval=code, mirror=mirror,
                                        data=[info, {"main":"a"*40}, {}], alerts=True)
                review = asyncio.run(first("upd:menu"))
                self.assertTrue(review.startswith("upd:review:"))
                action = asyncio.run(first(review))
                self.assertIn("az-hub --approval " + code, show.await_args.args[1])
                self.assertTrue(action.startswith("upd:apply:"))
                self.assertNotIn(code, action)
                rpc.return_value = dict(text="ok")
                asyncio.run(first(action))
                rpc.assert_awaited_with(42, "apply", "main", "ef"*32)
                count = rpc.await_count
                asyncio.run(first(action))
                self.assertEqual(rpc.await_count, count)

    def test_base_keyboard_and_status(self):
        user = SimpleNamespace(id=42)
        callback = SimpleNamespace(message=SimpleNamespace(chat=user), from_user=user)
        show = AsyncMock()
        async def open_menu(action):
            await ui.isolated_menu(callback, action, show=show, is_admin=lambda _: True, standalone=False)
            return [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]
        rpc = self.stub(ui, "remote_call", return_value={"text":"план", "confirm":"ff"*32, "approval":"a"*16})
        keys = asyncio.run(open_menu("upd:base"))
        self.assertIn("az-hub --approval " + "a"*16, show.await_args.args[1])
        self.assertTrue(keys[0].startswith("upd:base-go:"))
        self.assertLessEqual(len(keys[0].encode()), 64)
        self.assertEqual(keys[-1], "upd:menu")
        self.assertIn("upd:base-status", asyncio.run(open_menu(keys[0])))
        rpc.assert_awaited_with(42, "base-apply", token="ff"*32)
        self.assertEqual(asyncio.run(open_menu("upd:base-status"))[-1], "upd:base")

    def test_strict_schema_no_cli_arguments(self):
        for raw in (b'{}', b'{"actor":42,"op":"menu","op":"apply","value":"main","token":""}',
                    b'{"actor":42,"op":"menu","value":"main","token":"","sha":"HEAD"}', b'[]', b'a'*1025):
            with self.assertRaises(ValueError):
                service.decode(raw)
        for args in (("apply",42,"main",""),("menu",True),("menu",42,"main/next"),("result",42,"/tmp/log"),
                     ("alerts",42,"other"),("apply",42,"main","G"*64),("channels",42,"","a"*64)):
            with self.assertRaises(ValueError):
                self.call(*args)
        self.start.assert_not_called()
        self.discover.assert_not_called()

    def test_probe_filter_and_revocation(self):
        self.stub(doctor,"features",return_value=dict(vless=True,standalone=False,selftest=True))
        proc = SimpleNamespace(returncode=1,stdout=json.dumps(dict(checks=[
            dict(status="FAIL",text="unavailable",secret="hidden")],private="key",problems=1)))
        run = self.stub(doctor.subprocess,"run",return_value=proc)
        for op,domain in (("probe","--deep"),("run","example.org"),("probe","127.0.0.1"),
                          ("probe","a.com\n"),("probe","a"*254),("exec",""),("probe","")):
            with self.assertRaises(ValueError):
                self.report(op,domain)
        with self.assertRaises(PermissionError):
            self.report("deep",uid=100)
        run.assert_not_called()
        self.assertEqual(self.report("probe","example.org"),dict(checks=[dict(status="FAIL",text="unavailable")],problems=1))
        self.assertEqual(run.call_args.args[0],[doctor.DOCTOR,"--vless-only","--json","--vless-domain","example.org"])
        def revoke(*args, **kwargs):
            self.env.write_text("AWG_BOT_ADMINS=42,44\n")
            return proc
        run.side_effect = revoke
        with self.assertRaises(PermissionError):
            self.report("deep")

    def test_only_complete_regular_report_advances_notifications(self):
        import notify_sources
        self.stub(doctor, "features", return_value=dict(vless=True,standalone=False,selftest=True))
        proc = SimpleNamespace(returncode=0, stdout=json.dumps(dict(problems=1,checks=[
            dict(status="SECTION",text="VLESS Reality"),
            dict(status="FAIL",text="az-vless.service не активен secret-test")])))
        self.stub(doctor.subprocess, "run", return_value=proc)
        path = self.root/notify_sources.DOCTOR_SNAPSHOT
        self.report("deep")
        self.report("vless")
        self.report("probe","example.org")
        self.assertFalse(path.exists())
        self.report("run")
        self.assertNotIn("secret-test",path.read_text())
        previous = path.read_bytes()
        proc.stdout = json.dumps(dict(problems=0,checks=[
            dict(status="SECTION",text="VLESS Reality"),dict(status="OK",text="ok")]))
        proc.returncode = 1
        self.report("run")
        self.assertEqual(path.read_bytes(),previous)
        proc.returncode = 0
        self.report("run")
        self.assertEqual(json.loads(path.read_text())["issues"], [])

    def test_doctor_rejects_malformed_reports_and_revocation_before_execution(self):
        self.stub(doctor,"features",return_value=dict(vless=True,standalone=False,selftest=True))
        proc = SimpleNamespace(returncode=0, stdout="")
        run = self.stub(doctor.subprocess, "run", return_value=proc)
        for proc.stdout in ("null", "{}", '{"checks":[]}', '{"checks":[{"status":"OTHER"}]}'):
            with self.assertRaises(ValueError):
                self.report("run")
        proc.stdout = "OK"
        self.assertEqual(self.report("selftest"),dict(text="OK"))
        self.assertEqual(run.call_args.args[0][-2:],[doctor.SELFTEST,"--all"])
        proc.stdout,proc.returncode = "",1
        with self.assertRaises(ValueError):
            self.report("selftest")
        run.reset_mock()
        self.stub(doctor, "grant", side_effect=[[1],[2]])
        with self.assertRaises(PermissionError):
            self.report("run")
        run.assert_not_called()

    def test_standalone(self):
        self.stub(doctor,"features",return_value=dict(vless=False,standalone=True,selftest=True))
        self.stub(service,"features",return_value=dict(standalone=True))
        for op in ("deep","selftest","vless"):
            with self.assertRaises((PermissionError, ValueError)):
                self.report(op)
        with self.assertRaises(ValueError):
            self.call("upstream")
        self.start.assert_not_called()

    def test_reject_regular_admin_and_revoked_delegate(self):
        for op in ("menu","result","upstream","alerts","pending","channels","release"):
            with self.assertRaises(PermissionError):
                self.call(op,43)
        key = self.call("menu",44)["confirm"]
        self.roles.write_text("{}")
        with self.assertRaises(PermissionError):
            self.call("apply",44,"main",key)
        self.start.assert_not_called()

    def test_base_review_management_and_revocation(self):
        self.stub(service, "features", return_value=dict(standalone=False))
        data = dict(antizapret=dict(lines=["не подтверждено", "<input>"]))
        def read(*args, **kwargs):
            return 0, json.dumps(data), ""
        self.start.side_effect = read
        for uid in (42, 44):
            text = self.call("upstream", uid)["text"]
            self.assertIn("не подтверждено", text)
            self.assertIn("&lt;input&gt;", text)
            self.assertNotIn("wget", text)
            self.assertEqual(self.start.call_args.args[0][-2:], ["check-updates", "--antizapret-only"])
        def revoke(*args, **kwargs):
            self.roles.write_text("{}")
            return read()
        self.start.side_effect = revoke
        with self.assertRaises(PermissionError):
            self.call("upstream", 44)

    def test_only_published_main_and_one_shot(self):
        for state in ("newer","same","unknown"):
            self.info["stable"]=state
            self.assertNotIn("confirm",self.call("menu"))
        self.info["stable"]="update"
        self.info["blocker"]="old release"
        self.assertNotIn("confirm",self.call("menu"))
        del self.info["blocker"]
        ticket=self.call("menu")["confirm"]
        for uid, channel in ((42,"alpha"),(44,"main")):
            with self.assertRaises((ValueError,OSError)):
                self.call("apply",uid,channel,ticket)
        self.start.assert_not_called()
        self.assertIn("запущено",self.call("apply",42,"main",ticket)["text"])
        cmd = self.start.call_args.args[0]
        self.assertEqual(cmd[0],"systemd-run")
        self.assertIn("--property=NoNewPrivileges=yes", cmd)
        self.assertIn("--property=RestrictNamespaces=mnt net", cmd)
        self.assertIn("CAP_SYS_PTRACE", str(cmd))
        self.assertNotIn("CAP_SYS_BOOT", str(cmd))
        self.assertNotIn("bot.env",str(cmd))
        job=service.store.read_json(self.root/"run/az-hub/update-jobs"/cmd[-1])
        self.assertEqual(job["plan"]["sha"],"a"*40)
        with self.assertRaises((ValueError,OSError)):
            self.call("apply",42,"main",ticket)

    def test_regrant_during_update_inventory_stops_before_launch(self):
        ticket = self.call("menu", 44, "alpha")["confirm"]

        def inventory(*args):
            for ids in ([], [44]):
                service.store.write_json(self.roles, dict(owner=42, ids=ids))
            return dict(fingerprint="initial")

        service.hub.inventory.side_effect = inventory
        with self.assertRaises((ValueError, PermissionError)):
            self.call("apply", 44, "alpha", ticket)
        self.assertNotIn("systemd-run", str(self.start.call_args_list))
        self.assertFalse((self.root/"run/az-hub/update-jobs").exists())

    def test_installer_rejects_reissued_delegation_after_checkout(self):
        import update_install
        plan = dict(actor=44, epoch=service.manager(self.root, 44))
        with patch.object(update_install.hub, "DEST", self.base):
            update_install.verify_admin(plan)
            old = self.roles.read_bytes()
            self.roles.write_text("{}")
            self.roles.write_bytes(old)
            with self.assertRaises((ValueError, PermissionError)):
                update_install.verify_admin(plan)

    def test_mirror_rechecks_role_after_download(self):
        epoch = service.manager(self.root, 44)
        def authorize():
            self.assertEqual(service.manager(self.root, 44), epoch)
        def download(cmd, **kwargs):
            self.assertEqual(cmd[0], "curl")
            Path(cmd[cmd.index("-o")+1]).write_text("# AWG_SAFE_UPDATE_API=1\n")
            self.roles.write_text("{}")
            return SimpleNamespace(returncode=0)
        with (patch.object(ui, "INSTALL_SH_URL", "https://example.invalid/test"),
              patch.object(ui.subprocess, "run", side_effect=download) as run):
            with self.assertRaises(PermissionError):
                ui.run_update(authorize=authorize)
            run.assert_called_once()

    def test_detached_update_rechecks_rights_and_filters_recipients(self):
        import os
        ticket = self.call("menu",44)["confirm"]
        self.call("apply",44,"main",ticket)
        key = self.start.call_args.args[0][-1]
        def install(authorize):
            authorize()
            self.roles.write_text(json.dumps(dict(owner=42,ids=[])))
            authorize()
            self.fail("revoked manager passed reauthorization")
        with patch.dict(os.environ,{}), patch.object(service.os,"dup2"), \
                patch.object(service.updates,"save_update") as save, \
                patch.object(service.updates,"run_update",side_effect=install) as update, \
                patch.object(service.updates,"read_update",return_value={"phase":"starting"}):
            self.assertEqual(service.execute(self.root,key),1)
            update.assert_called_once()
            self.assertEqual(save.call_args.args[0]["phase"],"unknown")
        self.assertEqual(set(service.store.read_json(self.base/service.PENDING)),{"42"})
        self.assertFalse((self.root/"run/az-hub/update-jobs"/key).exists())

    def test_expired_or_changed_installation(self):
        ticket=self.call("menu",44,"alpha")["confirm"]
        with patch("az_bot_limits.time.monotonic",return_value=float("inf")),self.assertRaises(PermissionError):
            self.call("apply",44,"alpha",ticket)
        ticket=self.call("menu",44,"alpha")["confirm"]
        service.hub.inventory.return_value=dict(fingerprint="changed")
        with self.assertRaises(ValueError):
            self.call("apply",44,"alpha",ticket)
        self.assertNotIn("systemd-run",str(self.start.call_args_list))

    def test_base_notices_advance_silently_across_docs_and_domain_lists(self):
        import az_base_update as base
        import az_setup_runner as upstream

        self.stub(service, "features", return_value={"standalone": False})
        plan = self.stub(base, "plan", return_value=(None, []))
        self.stub(ui, "exchange", side_effect=lambda uid, op, value="", token="": self.call(op, uid, value, token))
        bot = SimpleNamespace(send_message=AsyncMock())
        trees = {}
        heads = {}

        def github(endpoint):
            ref = endpoint.removeprefix("commits/")
            return heads[ref]

        self.stub(upstream, "_github", side_effect=github)
        self.stub(upstream, "_tree", side_effect=trees.__getitem__)
        for i, (doc, hosts, parser) in enumerate((
            ("one", "a", "initial"), ("two", "a", "initial"), ("two", "b", "initial"),
            ("three", "c", "initial"), ("four", "d", "new"), ("five", "d", "new"),
        )):
            head = str(i+1)*40
            tree = format(i+10, "x")*40
            heads["main"] = heads[head] = dict(sha=head, commit=dict(tree=dict(sha=tree)))
            files = {"setup.sh": "setup", "README.md": doc, upstream.PARSER: parser,
                     "setup/root/antizapret/download/include-hosts.txt": hosts}
            trees[tree] = {path: (upstream._blob_id(data.encode()), "100644", "blob") for path, data in files.items()}
            if i == 0:
                trees[upstream.REVIEWED_TREE] = trees[tree]
            asyncio.run(ui.deliver_base_release(bot, {42}, 42))
            self.assertEqual(service.store.alerts(self.base, 42)["base_head"], head)
            self.assertEqual(bot.send_message.await_count, int(i >= 4))
        self.assertIn("не проверена", bot.send_message.await_args.args[1])
        # A newly applicable reviewed transition has its own one-shot notice.
        plan.return_value = ("stamp", [])
        asyncio.run(ui.deliver_base_release(bot, {42}, 42))
        asyncio.run(ui.deliver_base_release(bot, {42}, 42))
        self.assertEqual(bot.send_message.await_count, 2)
        self.assertIn(base.NEW[:12], bot.send_message.await_args.args[1])

    def test_base_notifications(self):
        import az_base_update as base
        import az_setup_runner as upstream
        features = self.stub(service, "features", return_value={"standalone": False})
        remote = self.stub(upstream, "code_change", return_value=("a"*40, False))
        plan = self.stub(base, "plan", return_value=(None, []))
        for op in ("base-release", "base-alerts", "base-seen"):
            with self.assertRaises(PermissionError):
                self.call(op, 43, token="a"*64 if op == "base-seen" else "")
        self.assertTrue(self.call("base-alerts", 44)["enabled"])
        self.assertFalse(self.call("base-release", 44))
        self.assertFalse(self.call("base-release"))
        head = "b"*40
        remote.side_effect = lambda previous: (head, head == "c"*40 and previous != head)
        for uid in (42, 44):
            self.assertFalse(self.call("base-release", uid))
            self.assertFalse(self.call("base-release", uid))
            remote.assert_called_with(head)
        head = "c"*40
        first = self.call("base-release", 44)
        self.assertIn("не проверена", first["text"])
        self.assertFalse(first["ready"])
        self.call("base-alerts", 44, "off")
        with self.assertRaises(ValueError):
            self.call("base-seen", 44, token=first["token"])
        self.assertFalse(self.call("base-release", 44))
        self.assertTrue(self.call("alerts", 44)["enabled"])
        self.call("alerts", 42, "off")
        self.assertTrue(self.call("base-alerts")["enabled"])
        self.stub(ui, "exchange", side_effect=lambda uid, op, value="", token="": self.call(op,uid,value,token))
        bot = SimpleNamespace(send_message=AsyncMock(side_effect=OSError))
        with self.assertRaises(OSError):
            asyncio.run(ui.deliver_base_release(bot, {42}, 42))
        bot.send_message = AsyncMock()
        asyncio.run(ui.deliver_base_release(bot, {42}, 42))
        bot.send_message.assert_awaited_once()
        self.assertFalse(self.call("base-release"))
        remote.side_effect = OSError
        plan.return_value = ("stamp", [])
        msg = self.call("base-release")
        self.assertIn(base.NEW[:12], msg["text"])
        self.assertTrue(msg["ready"])
        self.call("base-seen", token=msg["token"])
        self.assertFalse(self.call("base-release"))
        features.return_value = {"standalone": True}
        with self.assertRaises(ValueError):
            self.call("base-release")

    def test_release_opt_out_during_delivery(self):
        latest=self.stub(service.hub,"latest_main_release",return_value=("v1.4.0","a"*40))
        self.assertFalse(self.call("release",44))
        latest.return_value=("v1.5.0","b"*40)
        msg=self.call("release",44)
        self.call("alerts",44,"off")
        self.assertTrue(self.call("alerts",42)["enabled"])
        self.assertFalse(self.call("release",44))
        with self.assertRaises((ValueError, KeyError)):
            self.call("seen",44,token=msg["token"])
        self.call("alerts",44,"on")
        self.call("seen",44,token=self.call("release",44)["token"])
        self.assertFalse(self.call("release",44))

    def test_pending_manager_removal_and_ack(self):
        path = self.base/service.PENDING
        items = {str(uid): dict(token=str(uid)*32, epoch=service.manager(self.root, uid),
                                data=dict(phase="ok")) for uid in (42,44)}
        service.store.write_json(path, items)
        self.roles.write_text("{}")
        with self.assertRaises(PermissionError):
            self.call("pending",44)
        self.assertIn("Проверка пройдена", self.call("pending")["text"])
        with self.assertRaises(ValueError):
            self.call("ack",token="44"*32)
        self.call("ack",token="42"*32)
        self.assertFalse(path.exists())

    def test_delivery_ack_only_after_success(self):
        bot=SimpleNamespace(send_message=AsyncMock(side_effect=OSError))
        key="f"*64
        with patch.object(ui,"exchange",return_value=dict(text="done",token=key)) as rpc:
            with self.assertRaises(OSError):
                asyncio.run(ui.deliver_remote(bot,{42},42))
            rpc.assert_called_once_with(42,"pending")
            bot.send_message.side_effect=None
            asyncio.run(ui.deliver_remote(bot,{42},42))
            rpc.assert_called_with(42,"ack","",key)

    def test_missing_service_does_not_run_locally(self):
        with patch.object(bot_admins,"request_actor",return_value=44), \
                patch.object(registry_reader,"exchange",side_effect=OSError), \
                patch.object(ui,"start_update",side_effect=AssertionError), \
                self.assertRaises(OSError):
            asyncio.run(ui.remote_call(44,"menu"))
        with self.assertRaises(PermissionError):
            asyncio.run(ui.remote_call(44,"alerts","off"))


if __name__=="__main__":
    unittest.main()
