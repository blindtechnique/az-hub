"""Synthetic ACLs, scheduler state and local-only notification sources."""
import asyncio
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"overlay/bin"))
import az_bot_admin as service
import az_kmod
import aiogram_stub
aiogram_stub.install()
import bot_admins
import registry_reader


class Administration(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root/service.BASE
        self.base.mkdir(mode=0o700, parents=True)
        (self.root/"run").mkdir()
        self.tasks = service.az_schedule.Schedules(self.root/"var/lib/az-hub-schedules")
        self.env = self.base/"bot.env"
        self.state = self.base/"install-state.env"
        for p in (self.env, self.state):
            p.write_text("AWG_BOT_ADMINS=42,43,44\nAWG_BOT_TOKEN=secret-fixture\n")
            p.chmod(0o600)
        self.roles = self.base/".bot-superadmins.json"
        service.store.write_json(self.roles, dict(owner=42,ids=[44]))
        self.key = "a"*20
        self.card = dict(id=self.key, name="example", profiles=[],
                         access={}, budget=dict(limit=100,used=82))

    def call(self, actor, op, value=None, token=""):
        raw = json.dumps(dict(actor=actor,op=op,value=value,token=token)).encode()
        return service.respond(self.root,raw)

    def change(self, actor, op, target):
        ticket = self.call(actor, op, target)["confirm"]
        return self.call(actor, op, target, ticket)

    def test_outbound_role_epoch_recipient_digest_expiry_and_replay(self):
        import az_bot_outbound as outbound
        self.env.write_text(self.env.read_text().replace("secret-fixture", "123456:offline"))
        def deliver(uid, text, bot=123456, op="take"):
            req = [bot,uid,op,["message", "", outbound.sha(text), False]]
            return outbound.respond(self.root, json.dumps(req).encode())
        def issue():
            outbound.issue(self.root, 43, "notice", [("",outbound.sha("fixture notice"))])
        issue()
        for uid, text, opts in ((42, "fixture notice", {}), (43, "changed", {}),
                                (43, "fixture notice", dict(bot=123457)),
                                (43, "fixture notice", dict(op="add"))):
            with self.assertRaises(PermissionError):
                deliver(uid, text, **opts)
        self.assertTrue(deliver(43, "fixture notice")["ok"])
        with self.assertRaises(PermissionError):
            deliver(43, "fixture notice")
        issue()
        self.change(42, "remove", 43)
        with self.assertRaises(PermissionError):
            deliver(43, "fixture notice")
        self.change(42, "add", 43)
        with self.assertRaises(PermissionError):
            deliver(43, "fixture notice")
        issue()
        with patch.object(outbound.time, "monotonic", return_value=time.monotonic()+3601):
            with self.assertRaises(PermissionError):
                deliver(43, "fixture notice")
        self.assertNotIn(b"fixture notice", (self.root/outbound.ROOT/"outbound.sqlite").read_bytes())

    def test_late_151_update_receipt_matches_exact_operation_once(self):
        import az_bot_reader as reader
        import az_bot_updates as broker
        import bot_updates as ui

        name = service.az_paths.BOT_RECEIPT
        self.enterContext(patch.multiple(ui, UPDATE_ROOT=self.base, UPDATE_STATUS=str(self.base/name)))
        self.enterContext(patch.object(broker, "active", return_value=False))
        (self.root/"run/az-hub").mkdir()
        (self.base/".layer-branch").write_text("main")
        (self.base/".layer-rev").write_text("a"*12)
        task = dict(phase="tools", sha="a"*40, display="1.7.0", time=101, target="main",
                    backup="/var/backups/az-hub/set-20261220-164404-8bf7232a")
        service.store.write_json(self.base/name, task)
        state = service.az_paths.activate(self.base)
        receipt = dict(task, phase="ok", time=102)

        def call(uid, op="pending", token=""):
            return broker.respond(self.root, json.dumps(dict(actor=uid, op=op, value="", token=token)).encode())

        self.assertFalse(reader.features(self.root)["update_pending"])
        (self.base/name).symlink_to(state/name)
        self.assertFalse(reader.features(self.root)["update_pending"])
        for invalid in (dict(phase="unknown"), dict(time=99), dict(sha="a"*39+"b"),
                        dict(backup=task["backup"][:-1]+"f"), dict(target="alpha")):
            service.store.write_json(self.base/name, dict(receipt, **invalid))
            self.assertEqual(call(42), {})
            self.assertEqual(ui.read_update(), task)
        service.store.write_json(self.base/name, receipt)
        self.assertTrue(reader.features(self.root)["update_pending"])
        with patch.object(broker, "active", return_value=True):
            self.assertEqual(call(42), {})
        pending = self.root / "var/lib/az-hub/update/pending.json"
        pending.parent.mkdir()
        pending.touch()
        self.assertEqual(call(42), {})
        pending.unlink()
        self.assertEqual(ui.read_update(), task)
        with self.assertRaises(PermissionError):
            call(43, "result")
        self.assertIn(ui.UPDATE_LABELS["ok"], call(42, "result")["text"])
        for uid in (42, 44):
            first = call(uid)
            self.assertEqual(first, call(uid))
            self.assertIn(ui.UPDATE_LABELS["ok"], first["text"])
            self.assertEqual(call(uid, "ack", first["token"]), {})
            self.assertEqual(call(uid), {})
        self.assertFalse(reader.features(self.root)["update_pending"])
        self.assertEqual(service.store.read_json(self.base/name), receipt)
        self.assertEqual(ui.read_update(), receipt)

        # A newly delegated manager must never receive a report from an old grant.
        service.store.write_json(state/name, task)
        service.store.write_json(self.base/name, receipt)
        service.store.write_json(state/self.roles.name, dict(owner=42, ids=[43]))
        self.assertEqual(call(43), {})
        self.assertIn("token", call(42))

    def test_migrated_grants_notifications_and_update_results(self):
        import az_bot_clients as portal
        import az_bot_reader as reader
        import az_bot_updates as broker
        import bot_updates as ui

        # A long-lived update process can outlive the change of directory.
        status = "az-update-status.json.safe"
        self.enterContext(patch.multiple(ui, UPDATE_ROOT=self.base, UPDATE_STATUS=str(self.base / status)))
        (self.base / ".layer-branch").write_text("alpha")
        (self.base / "components.pyz").touch()
        (self.base / "awg-selftest.py").touch()
        ui.save_update({"phase": "starting"})
        self.env.write_text(self.env.read_text().replace("secret-fixture", "123:fixture"))
        data = service.az_paths.activate(self.base)
        self.assertEqual(data, self.root / "var/lib/az-hub/state")
        before = {p.name: p.read_bytes() for p in self.base.iterdir()}

        self.assertEqual(portal.configured_bot(self.root), (42, 123))
        self.assertEqual(self.call(42, "roster")["managers"], [42, 44])
        self.assertEqual(self.change(44, "add", 45)["admins"], [42, 43, 44, 45])
        self.assertIn(45, ui.configured_ids())
        self.assertIn("42,43,44,45", (data / self.state.name).read_text())
        self.assertEqual(self.change(42, "promote", 45)["managers"], [42, 44, 45])
        info = reader.features(self.root)
        self.assertEqual(info["delegates"], [44, 45])
        self.assertTrue(info["bundle"] and info["selftest"])
        self.assertEqual(broker.source(self.base)[0], "alpha")

        (self.root / "run/az-hub").mkdir(exist_ok=True)
        for op in ("alerts", "base-alerts"):
            request = json.dumps(dict(actor=45, op=op, value="off", token="")).encode()
            self.assertFalse(broker.respond(self.root, request)["enabled"])
        self.assertEqual(ui.alert_path(45), data / ".release-alerts-45.json")
        self.assertFalse(ui.alerts(45)["base_enabled"])
        self.assertFalse(ui.alerts(45)["enabled"])
        self.assertEqual(ui.read_update()["phase"], "starting")
        ui.save_update({"phase": "ok"})
        self.assertEqual(json.loads((data / status).read_text())["phase"], "ok")
        service.store.write_json(data / broker.PENDING, {})
        self.assertTrue(reader.features(self.root)["update_pending"])
        self.change(42, "remove", 45)
        with self.assertRaises(PermissionError):
            reader.grant(self.root, 45)
        self.assertFalse((data / ".release-alerts-45.json").exists())
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.base.iterdir()})
        service.az_paths.revert(self.base)
        self.assertEqual(portal.configured_bot(self.root), (42, 123))
        self.assertEqual(ui.read_update()["phase"], "ok")
        self.assertEqual(self.call(42, "roster")["managers"], [42, 44])

    def test_installer_preserves_policy_and_all_five_categories(self):
        import az_approval
        import az_prompt
        (self.root/"etc").mkdir(exist_ok=True)
        with patch.object(az_prompt, "interactive", return_value=False), patch.object(az_prompt, "menu") as menu:
            az_approval.offer(self.root)
            menu.assert_not_called()
        with patch.object(az_prompt, "interactive", return_value=True), patch.object(az_prompt, "menu", side_effect=[0, 1]):
            az_approval.offer(self.root)
            self.assertEqual(az_approval.policy(self.root), "")
            az_approval.offer(self.root)
            before = az_approval.policy(self.root)
            az_approval.offer(self.root)
            self.assertEqual(az_approval.policy(self.root), before)
            self.assertEqual(az_approval.enabled(before), {"admin-roles", "archives"})
        for scope, (alias, _) in az_approval.SCOPES.items():
            active = az_approval.enabled(az_approval.policy(self.root))
            az_approval.cli(self.root, alias + ":off")
            self.assertEqual(az_approval.enabled(az_approval.policy(self.root)), active - {scope})
            az_approval.cli(self.root, alias + ":on")
            self.assertEqual(az_approval.enabled(az_approval.policy(self.root)), active | {scope})
        with self.assertRaises(ValueError):
            az_approval.cli(self.root, "unknown:on")
        az_approval.cli(self.root, "off")
        self.assertFalse(az_approval.enabled(az_approval.policy(self.root)))

    def test_independent_approval_once_and_stale_challenge(self):
        import az_approval
        (self.root/"etc").mkdir(exist_ok=True)
        old = self.call(42, "promote", 43)
        self.assertNotIn("approval", old)
        service.az_schedule.main(["--approval","on"], self.root)
        with self.assertRaises(PermissionError):
            self.call(42, "promote", 43, old["confirm"])
        first = self.call(42, "promote", 43)
        with self.assertRaises(PermissionError):
            self.call(42, "promote", 43, first["confirm"])
        second = self.call(42, "promote", 43)
        with self.assertRaises(ValueError):
            az_approval.cli(self.root, first["approval"])
        with patch("builtins.input", return_value=second["approval"]):
            service.az_schedule.main(["--approval", second["approval"]], self.root)
        with self.assertRaises(ValueError):
            az_approval.cli(self.root, second["approval"])
        self.assertIn(43, self.call(42,"promote",43,second["confirm"])["managers"])
        with self.assertRaises((OSError,ValueError)):
            self.call(42,"promote",43,second["confirm"])
        service.az_schedule.main(["--approval","off"], self.root)
        self.assertNotIn("approval", self.call(42,"demote",43))

    def test_console_reply_cannot_approve_replaced_or_expired_plan(self):
        import az_approval
        (self.root / "etc").mkdir()
        az_approval.cli(self.root, "roles:on")
        old = self.call(42, "promote", 43)
        new = {}

        def reissue(_):
            new.update(self.call(42, "promote", 43))
            return old["approval"]

        with patch("builtins.input", side_effect=reissue), self.assertRaises(ValueError):
            az_approval.cli(self.root, old["approval"])
        with self.assertRaises(PermissionError):
            self.call(42, "promote", 43, new["confirm"])
        with patch.object(time, "monotonic", return_value=time.monotonic() + 121), \
                patch("builtins.input") as prompt, self.assertRaises(ValueError):
            az_approval.cli(self.root, new["approval"])
        prompt.assert_not_called()
        self.assertEqual(self.call(42,"roster")["managers"], [42, 44])

    def test_require_console_approval_if_policy_changes_before_role_write(self):
        import az_approval
        (self.root / "etc").mkdir(exist_ok=True)
        ticket = self.call(42, "promote", 43)["confirm"]
        original = service.az_schedule.Schedules.clear_server_notices

        def enable_approval(*args):
            original(*args)
            az_approval.cli(self.root, "on")

        with patch.object(service.az_schedule.Schedules, "clear_server_notices",
                          staticmethod(enable_approval)), self.assertRaises(PermissionError):
            self.call(42, "promote", 43, ticket)
        self.assertEqual(self.call(42, "roster")["managers"], [42, 44])
        self.assertIn("approval", self.call(42, "promote", 43))

    def test_kernel_alert_before_reboot_and_no_false_recovery(self):
        src = service.sources
        current = src.os.uname().release
        target = "9.0.1-test"
        failed = src.subprocess.CompletedProcess([], 1, "", "modinfo: ERROR: Module amneziawg not found.")
        unknown = src.subprocess.CompletedProcess([], 1, "", "Permission denied")
        result = failed

        def probe(args, **kw):
            if args[0] == "dpkg-query":
                return src.subprocess.CompletedProcess([], 1, "installed\n", "")
            version = args[args.index("-k")+1]
            if version == target and result:
                return result
            return src.subprocess.CompletedProcess([], 0, version + " SMP", "")

        with (patch.object(az_kmod, "targets", return_value=[current, target]),
              patch.object(az_kmod, "check_load_plan"),
              patch.object(Path, "is_dir", return_value=True),
              patch.object(az_kmod.sp, "run", side_effect=probe)):
            events = src.modules()
            self.assertFalse(events["kernel", current][0])
            self.assertTrue(events["kernel", target][0])
            self.assertIn("Перед перезагрузкой", events["kernel", target][1])
            self.assertIn("DKMS", events["kernel", target][1])
            result = unknown
            self.assertNotIn(("kernel", target), src.modules())
            result = src.subprocess.CompletedProcess([], 0, current + " SMP", "")
            self.assertIn("не соответствует", src.modules()["kernel", target][1])
            result = None
            self.assertFalse(src.modules()["kernel", target][0])

    def test_owner_load_streaks_recovery_and_forged_settings(self):
        import az_metrics
        src = service.sources
        for uid in (43, 44):
            with self.assertRaises(PermissionError):
                self.call(uid, "set", ["load", False])
            with self.assertRaises(PermissionError):
                service.epoch(self.root, uid, "load")
        now = int(time.time())
        with (patch.object(src, "health", return_value={}),
              patch.object(src, "ssh_events", return_value=[]),
              patch.object(az_metrics, "pressure") as pressure):
            def poll(i, **values):
                pressure.return_value = values
                return src.server_events(self.tasks, 42, now + 60*i, {42, 44}, root=self.root)

            for i in (0, 0, 1, 5, 6):
                self.assertEqual(poll(i, cpu=183), [])
            rows = poll(7, cpu=170)
            self.assertEqual([(r["uid"], r["kind"]) for r in rows], [(42, "load")])
            self.assertIn("1.70", rows[0]["body"])
            self.assertEqual(poll(8, cpu=180), rows)
            stamp = rows[0]["stamp"]
            self.assertTrue(src.claim_event(self.tasks, 42, "load", "", stamp, True))
            self.assertFalse(src.claim_event(self.tasks, 42, "load", "", stamp, True))
            for i, reading in enumerate((90, None, 88, 123, 80), 9):
                self.assertFalse(poll(i, cpu=reading))
            self.assertIn("снизилась", poll(14, cpu=79)[0]["body"])
            self.call(42, "set", ["load", False])
            for i in range(15, 20):
                self.assertFalse(poll(i, ram=96))
            self.call(42, "set", ["load", True])
            self.assertFalse(poll(20, ram=96))
            self.assertFalse(poll(21, ram=95))
            self.assertIn("94%", poll(22, ram=94)[0]["body"])
            poll(23, ram=65)
            # If the high alert was never claimed, drop both rather than sending a stale pair.
            self.assertFalse(poll(24, ram=70))

    def test_owner_receives_blocked_load_and_recovery_only_once(self):
        src = service.sources
        now = int(time.time())
        version = src.os.uname().release
        with (patch.object(az_kmod, "observations") as observe,
              patch.object(Path, "is_dir", return_value=True),
              patch.object(src, "health", side_effect=lambda _: src.modules()),
              patch.object(src, "ssh_events", return_value=[])):
            def poll(i, reason):
                observe.return_value = [(version, reason)]
                return src.server_events(self.tasks, 42, now + 60*i, root=self.root)

            reason = "загрузка модуля отключена в modprobe.d"
            rows = poll(0, reason)
            self.assertEqual(len(rows), 1)
            self.assertEqual((rows[0]["uid"], rows[0]["kind"]), (42, "kernel"))
            self.assertIn(reason, rows[0]["body"])
            self.assertIn("Перед перезагрузкой", rows[0]["body"])
            self.assertEqual(poll(1, reason), rows)
            self.assertEqual(poll(2, None), rows)
            recovered = poll(3, "")
            self.assertEqual(len(recovered), 2)
            self.assertIn("Снова в норме", recovered[-1]["body"])
            self.assertEqual(poll(4, ""), recovered)

    def test_disabled_kernel_layer_does_not_notify_for_a_still_loaded_driver(self):
        state = self.root / "services.env"
        state.write_text("LAYER2=0\nLAYER3=1\n")
        with (patch.object(az_kmod, "STATE", state), patch.object(Path, "is_dir", return_value=True),
              patch.object(az_kmod, "observations") as observe):
            self.assertEqual(service.sources.modules(), {})
            observe.assert_not_called()

    def test_module_check_uses_read_only_index_under_systemd(self):
        src = service.sources
        current = src.os.uname().release
        with (patch.dict(src.os.environ, AZ_HUB_MODINFO_VIEW="1"),
              patch.object(az_kmod, "targets", return_value=[current]),
              patch.object(az_kmod, "check_load_plan") as plan,
              patch.object(az_kmod.sp, "run", return_value=src.subprocess.CompletedProcess([], 0, current, "")) as run,
              patch.object(Path, "is_dir", return_value=True) as available):
            result = src.modules()
            self.assertFalse(result["kernel", current][0])
            self.assertEqual(run.call_args_list[0].args[0][:3], ["modinfo", "-b", "/run/az-hub-bot-ipc/kmod"])
            self.assertEqual(run.call_args_list[1].args[0][:2], ["dpkg-query", "-W"])
            plan.assert_called_once_with(current, az_kmod.VIEW)
            run.reset_mock()
            available.side_effect = lambda: False
            with patch.object(Path, "glob", return_value=[Path("test-awg.conf")]):
                self.assertEqual(src.modules(), {})
            run.assert_not_called()

    def test_audit_history_roles_and_retention(self):
        import az_audit
        self.assertEqual(self.call(42, "history", 0)["rows"], [])
        with self.assertRaises((ValueError, PermissionError)):
            self.call(43, "history", 0)
        with self.assertRaises(ValueError):
            self.call(42, "history", True)
        with patch.object(az_audit, "LIMIT", 9):
            for _ in range(10):
                self.call(43, "threshold", 15)
            with self.assertRaises(PermissionError), az_audit.action(self.root, 43, "export", "secret-fixture"):
                raise PermissionError
            self.change(42, "promote", 43)
            last = self.call(44, "history", 0)
            self.assertTrue(last["more"])
            self.assertEqual(last["rows"][0][1:], [42, "Повышение администратора", "43", "принято"])
            self.assertEqual(last["rows"][1][1:], [43, "Выдача конфигурации", "", "отказ"])
            self.assertEqual(len(self.call(42, "history", 7)["rows"]), 2)
        file = self.root / "var/lib/az-hub-audit/actions.db"
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b"secret-fixture", file.read_bytes())
        with self.assertRaises(ValueError), az_audit.action(self.root, 42, "secret-fixture"):
            self.fail("unexpected action")

    def test_approval_summary_shows_only_the_reviewed_target(self):
        import az_approval
        sha = "a" * 40
        plan = dict(branch="main", target="v1.5.1", sha=sha)
        record = dict(request={"token": "private-token"}, confirm={"plan": plan})
        pinned = az_approval.summary(42, record, "update-plans")
        self.assertIn("42", pinned)
        self.assertIn("main → v1.5.1", pinned)
        self.assertIn(sha, pinned)
        plan["mirror"] = "https://example.test/private"
        mirror = az_approval.summary(42, record, "update-plans")
        self.assertIn("версия не закреплена", mirror)
        self.assertNotIn(sha, mirror)
        self.assertNotIn("private", pinned + mirror)
        record["confirm"] = dict(revision="release", stamp="b" * 64)
        self.assertIn("b" * 64, az_approval.summary(42, record, "base-plans"))
        record["confirm"] = dict(kind="vless", value="1\n2", digest="c" * 64)
        component = az_approval.summary(42, record, "components")
        self.assertIn(r"1\n2", component)
        self.assertIn("c" * 64, component)
        with self.assertRaises(ValueError):
            az_approval.summary(42, record, "unknown")

    def test_failed_final_audit_write_does_not_replay_the_change(self):
        import az_audit
        import contextlib
        import io
        log = io.StringIO()
        change = Mock()
        initial = az_audit.database(self.root)
        with patch.object(az_audit, "database", side_effect=[initial, OSError("private-error")]), \
                contextlib.redirect_stderr(log):
            with az_audit.action(self.root, 42, "speed", self.key, value="20"):
                change()
        change.assert_called_once()
        self.assertIn("статус", log.getvalue())
        self.assertNotIn("private-error", log.getvalue())
        self.assertEqual(self.call(42, "history", 0)["rows"][0][-1], "начато")

    def test_cli_audit_keeps_only_safe_arguments(self):
        import az_audit
        import contextlib
        import io
        with az_audit.console(self.root, "access", self.key, "mode-vpn-off"):
            pass
        with az_audit.console(self.root, "describe", self.key, "private description"):
            pass
        with az_audit.console(self.root, "speed", self.key, "https://private"):
            pass
        view = self.call(42, "history", 0)
        self.assertEqual(view["rows"][0][1], 0)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            service.az_schedule.main(["--audit"], self.root)
        self.assertIn("CLI",out.getvalue())
        self.assertIn("mode-vpn-off",out.getvalue())
        self.assertNotIn("private",out.getvalue())
        self.assertNotIn(self.key,out.getvalue())

    def test_add_existing_admin_keeps_input_and_does_not_prepare_grant(self):
        state = AsyncMock()
        msg = SimpleNamespace(from_user=SimpleNamespace(id=42), answer=AsyncMock(), text="")
        menu = bot_admins.AdminMenu(AsyncMock(), {42, 43, 44}, 42, "input", lambda _: True,
                                    AsyncMock(), AsyncMock())
        with (patch.object(bot_admins.AdminMenu, "managers", return_value={42, 44}),
              patch.object(bot_admins, "kb", side_effect=lambda rows: rows),
              patch.object(bot_admins, "isolated", return_value=True),
              patch.object(bot_admins, "request_actor", return_value=42),
              patch.object(bot_admins, "personal", return_value={"confirm": "a" * 64}) as plan):
            asyncio.run(menu.menu(msg, state, "admins:add"))
            for value, reason in ((" 43 ", "уже администратор"), ("42", "уже владелец бота"),
                                  ("44", "уже суперадминистратор"), ("@wrong", "числовой"),
                                  ("0", "числовой"), (str(2**52), "Слишком большой"),
                                  ("9" * 5000, "Слишком большой")):
                msg.text = value
                asyncio.run(menu.typed_value(msg, state))
                self.assertIn(reason, msg.answer.await_args.args[0])
                self.assertIn("admins:list", str(msg.answer.await_args.kwargs["reply_markup"]))
            plan.assert_not_called()
            state.clear.assert_awaited_once()
            state.update_data.assert_not_awaited()
            menu.bot.get_chat.assert_not_awaited()
            # Retry a valid new ID in the same prompt. Confirming is still required.
            msg.text = "45"
            with patch.object(bot_admins.AdminMenu, "label", new=AsyncMock(return_value="@new")):
                asyncio.run(menu.typed_value(msg, state))
            plan.assert_called_once_with(42, "add", 45)
            self.assertIn("admins:apply:", str(msg.answer.await_args.kwargs["reply_markup"]))
            menu.save.assert_not_awaited()
            self.assertEqual(menu.admins, {42, 43, 44})
            msg.from_user.id = 43
            msg.answer.reset_mock()
            asyncio.run(menu.typed_value(msg, state))
            msg.answer.assert_not_awaited()

    def test_history_is_exact_across_prefix_collision_and_old_schema(self):
        import az_audit as audit
        import sqlite3
        folder = self.root / "var/lib/az-hub-audit"
        folder.mkdir(parents=True, mode=0o700)
        db = sqlite3.connect(folder / "actions.db")
        db.execute("CREATE TABLE actions(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER, actor INTEGER, "
                   "action TEXT, target TEXT, status TEXT)")
        db.execute("INSERT INTO actions VALUES(NULL,?,?,?,?,?)", (int(time.time()), 43, "speed", "aaaaaaaa · 9", "ok"))
        db.commit()
        db.close()
        other = self.key[:8] + "b" * 12
        with audit.action(self.root, 43, "profile-new") as event:
            event.bind(self.key)
        with audit.console(self.root, "budget", self.key, "+5"):
            pass
        with audit.action(self.root, 42, "speed", other, value="777"):
            pass
        for manager in (42, 44):
            rows = self.call(manager, "history", [self.key, 0])["rows"]
            self.assertEqual([r[1] for r in rows], [0, 43])
            self.assertIn("+5", rows[0][3])
            self.assertEqual(len(self.call(manager, "history", [other, 0])["rows"]), 1)
            self.assertEqual(len(self.call(manager, "history", 0)["rows"]), 4)
            self.assertEqual(self.call(manager, "history-export", [self.key, "7"])["count"], 2)
        for op, part in (("history", 0), ("history-export", "30")):
            for denied in (43, 777):
                with self.assertRaises((ValueError, PermissionError)):
                    self.call(denied, op, [self.key, part])
            for bad in (self.key[:8], self.key + "'", None, "../"):
                with self.assertRaises(ValueError):
                    self.call(42, op, [bad, part])
            with patch.object(service, "manager", side_effect=[[1], [2]]), self.assertRaises((PermissionError, ValueError)):
                self.call(44, op, [self.key, part])
        with patch.object(audit, "LIMIT", 2):
            with audit.console(self.root, "budget", other, "100"):
                pass
            self.assertEqual(audit.page(self.root, 0, self.key)["rows"], [])
            with audit.database(self.root) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM action_cards").fetchone()[0], 2)

    def test_export_utc_csv_no_free_text_or_telegram_ids_and_private_cli_file(self):
        from contextlib import redirect_stdout
        import csv
        import io
        import az_audit as audit
        from datetime import datetime, timezone
        marker = "secret-fixture"
        for op in ("access", "describe", "help-reply", "add", "speed"):
            with audit.action(self.root, 123456789, op, 987654321 if op == "add" else self.key,
                              value="=HYPERLINK(https://example.org/" + marker + ")"):
                pass
        start = int(datetime(2026, 12, 21, tzinfo=timezone.utc).timestamp())
        with audit.database(self.root) as db:
            db.executemany("UPDATE actions SET at=? WHERE id=?",
                           [(start + t, i) for i, t in enumerate((-1, 0, 60, 172799, 172800), 1)])
            db.execute("UPDATE actions SET target=? WHERE id=3", ("aaaaaaaa · " + marker,))
        period = "21.12.2026 22.12.2026"
        result = self.call(44, "history-export", ["", period])
        text = result["csv"]
        self.assertEqual(result["count"], 3)
        self.assertTrue(text.startswith("\ufeffВремя UTC;"))
        self.assertEqual([r[1] for r in list(csv.reader(io.StringIO(text), delimiter=";"))[1:]], ["Telegram 1"] * 3)
        self.assertIn("2026-12-22 23:59:59", text)
        self.assertIn("2026-12-21 00:00:00", text)
        for private in (marker, "123456789", "987654321", "=HYPERLINK", self.key, "https://"):
            self.assertNotIn(private, text)
        self.assertNotIn(marker, str(self.call(42, "history", 0)))
        self.assertEqual(self.call(42, "history-export", [self.key, "21.12.2026"])["count"], 2)
        for bad in ("22.12.2026 21.12.2026", "31.11.2026", "0", "7 30", "../bad", True):
            with self.assertRaises(ValueError):
                self.call(42, "history-export", [self.key, bad])
        output = io.StringIO()
        with redirect_stdout(output):
            service.az_schedule.main(["--audit", "--card", self.key, "--export", period], self.root)
        folder = self.root / "var/backups/az-hub-audit"
        saved, = folder.glob("*.csv")
        self.assertIn(saved.name, output.getvalue())
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        self.assertEqual(saved.read_bytes(), audit.export(self.root, self.key, period)["csv"].encode())
        self.assertNotIn(self.key, saved.name)

    def test_audit_policy_matrix_and_cancelled_or_empty_export(self):
        import az_audit as audit
        import contextlib
        import io
        secret = "deadbeef" * 3
        with audit.action(self.root, 42, "access", self.key, value=f"matrix:{secret}:wg.az.on,vless.vpn.off"):
            pass
        with audit.console(self.root, "access", self.key, "matrix:" + secret + ":private.on"):
            pass
        data = self.call(42, "history-export", [self.key, "1"])["csv"]
        self.assertIn("+wg.az −vless.vpn", data)
        self.assertNotIn(secret, data)
        self.assertNotIn("private", data)
        self.assertIn("нет", audit.save_export(self.root, self.key, "01.01.1970"))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            service.az_schedule.main(["--audit", "--card", "", "--export", "7"], self.root)
        folder = self.root / "var/backups/az-hub-audit"
        self.assertFalse(folder.exists())
        folder.parent.mkdir(parents=True, exist_ok=True)
        folder.symlink_to(self.root)
        with self.assertRaises(PermissionError):
            audit.save_export(self.root, self.key, "7")
        self.assertFalse(list(self.root.glob("*.csv")))

    def test_history_telegram_export_binds_actor_card_and_timeout(self):
        import az_audit as audit
        with audit.console(self.root, "speed", self.key, "20"):
            pass
        c = SimpleNamespace(from_user=SimpleNamespace(id=42), message=AsyncMock())
        msg = SimpleNamespace(from_user=c.from_user, text="7", answer_document=AsyncMock(), answer=AsyncMock())
        show, state = AsyncMock(), AsyncMock()
        menu = bot_admins.AdminMenu(AsyncMock(), {42, 43, 44}, 42, None, lambda _: True, show, None, "dates")
        with (patch.object(bot_admins, "isolated", return_value=True),
              patch.object(bot_admins, "personal", side_effect=self.call),
              patch.object(bot_admins, "request_actor", return_value=42),
              patch.object(bot_admins.AdminMenu, "managers", return_value={42, 44}) as managers,
              patch.object(bot_admins, "kb", side_effect=lambda rows: rows),
              patch("aiogram.types.BufferedInputFile") as upload):
            def tap(value):
                asyncio.run(menu.menu(c, state, "admins:" + value + ":" + self.key))
            tap("history:0")
            self.assertIn("hub:extra:" + self.key, str(show.await_args.args[2]))
            self.assertIn("admins:export:0:" + self.key, str(show.await_args.args[2]))
            tap("export:0")
            self.assertIn("admins:export:dates:" + self.key, str(show.await_args.args[2]))
            tap("export:dates")
            state.set_state.assert_awaited_with("dates")
            state.get_data.return_value = state.update_data.await_args.kwargs
            asyncio.run(menu.export_dates(msg, state))
            self.assertTrue(msg.answer_document.await_args.kwargs["protect_content"])
            self.assertIn(b"20", upload.call_args.args[0])
            self.assertIn("client-", upload.call_args.kwargs["filename"])
            state.get_data.return_value = dict(audit_dates=[42, self.key, 0])
            asyncio.run(menu.export_dates(msg, state))
            self.assertEqual(msg.answer_document.await_count, 1)
            managers.side_effect = [{42, 44}, {42, 44}, {44}]
            tap("export:7")
            c.message.answer_document.assert_not_awaited()

    def test_history_menu_navigation(self):
        event = SimpleNamespace(from_user=SimpleNamespace(id=42))
        show = AsyncMock()
        menu = bot_admins.AdminMenu(AsyncMock(), {42,43,44},42,None,lambda _:True,show,None)
        for _ in range(8):
            self.call(43,"threshold",20)
        with (patch.object(bot_admins,"isolated",return_value=True),
              patch.object(bot_admins,"personal",side_effect=self.call),
              patch.object(bot_admins.AdminMenu,"label",new=AsyncMock(return_value="@operator")),
              patch.object(bot_admins.AdminMenu,"managers",return_value={42,44}),
              patch.object(bot_admins,"kb",side_effect=lambda rows:rows)):
            asyncio.run(menu.menu(event,AsyncMock(),"admins:history:0"))
            self.assertIn("@operator",show.await_args.args[1])
            self.assertIn("admins:history:7",str(show.await_args.args[2]))
            asyncio.run(menu.menu(event,AsyncMock(),"admins:history:7"))
            self.assertIn("admins:history:0",str(show.await_args.args[2]))
            self.assertIn("menu:service",str(show.await_args.args[2]))
            event.from_user.id=43
            asyncio.run(menu.menu(event,AsyncMock(),"admins:history:0"))
            self.assertEqual(show.await_count,2)

    def test_strict_requests(self):
        for raw in (b'{}',b'{"op":"set","op":"options","value":null,"actor":42,"token":""}',
                    b'{"op":"server","actor":42,"value":null,"target":43,"token":""}', b' '*4097):
            with self.assertRaises(ValueError):
                service.decode(raw)
        for args in ((True,"roster"),(42,"add",True),(42,"remove",-1),(42,"remove",2**52),
                     (42,"promote",43,"f"*63),(42,"set",["disk",1]),(42,"set",["new",True]),
                     (43,"options",42),(43,"threshold",0),(43,"threshold",True),(43,"threshold",100),
                     (42,"take",["warning","../file","x","0"*64]),(42,"run","ls")):
            with self.assertRaises(ValueError):
                self.call(*args)

    def test_owner_self_and_regular_admin_protected(self):
        for args in ((44,"remove",42),(42,"demote",42),(44,"demote",44),(42,"add",43),
                     (43,"promote",43),(43,"add",47),(43,"set",["created",True]),
                     (43,"set",["ssh",False]),(43,"set",["services",False]),(43,"geo"),
                     (43,"server"),(44,"clients"),(43,"roster"),(45,"options")):
            with self.assertRaises((ValueError, PermissionError)):
                self.call(*args)
        roster = self.call(42,"roster")
        stamp = roster.pop("generation")
        self.assertRegex(stamp, r"^[a-f0-9]{64}$")
        self.assertEqual(roster, dict(owner=42,admins=[42,43,44],managers=[42,44]))
        self.assertEqual(self.call(42, "roster")["generation"], stamp)
        replacement = self.roles.with_suffix(".replacement")
        replacement.write_bytes(self.roles.read_bytes())
        replacement.chmod(0o600)
        replacement.replace(self.roles)
        self.assertNotEqual(self.call(42, "roster")["generation"], stamp)
        self.assertNotIn("secret", str(roster))

    def test_bound_and_single_use(self):
        token=self.call(44,"add",45)["confirm"]
        for args in ((42,"add",45),(44,"add",46),(44,"remove",43)):
            with self.assertRaises((ValueError,OSError)):
                self.call(*args, token)
        self.call(44,"add",45,token)
        self.assertEqual(self.env.read_bytes(), self.state.read_bytes())
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o600)
        with self.assertRaises((ValueError,OSError)):
            self.call(44,"add",45,token)
        self.assertEqual(self.call(42,"roster")["admins"],[42,43,44,45])

    def test_changed_delegation_deadline_and_restored_role(self):
        token=self.call(44,"promote",43)["confirm"]
        self.change(42,"demote",44)
        with self.assertRaises(PermissionError):
            self.call(44,"promote",43,token)
        self.change(42,"promote",44)
        with self.assertRaises(ValueError):
            self.call(44,"promote",43,token)
        token=self.call(42,"remove",43)["confirm"]
        with patch("az_bot_limits.time.monotonic",return_value=float("inf")),self.assertRaises(PermissionError):
            self.call(42,"remove",43,token)
        self.assertEqual(self.call(42,"roster")["managers"],[42,44])

    def test_regrant_during_notification_write_wait(self):
        from contextlib import contextmanager
        original = service.az_schedule.Schedules.connect

        @contextmanager
        def delayed(tasks):
            with original(tasks) as db:
                if op == "set":
                    for ids in ([], [44]):
                        service.store.write_json(self.roles, dict(owner=42, ids=ids))
                else:
                    tmp = self.env.with_suffix(".new")
                    tmp.write_bytes(self.env.read_bytes())
                    tmp.chmod(0o600)
                    tmp.replace(self.env)
                yield db

        for op, value in (("set", ["ssh", False]), ("threshold", 72)):
            with self.subTest(op=op), patch.object(service.az_schedule.Schedules, "connect", delayed):
                with self.assertRaises((ValueError, PermissionError)):
                    self.call(44, op, value)
        with self.tasks.connect() as db:
            self.assertIsNone(db.execute("SELECT 1 FROM notice_options WHERE uid=44").fetchone())
            self.assertIsNone(db.execute("SELECT 1 FROM notice_threshold WHERE uid=44").fetchone())

    def test_demote_remove_readd_and_cli(self):
        self.call(44,"set",["quota",False])
        self.call(44,"threshold",37)
        self.call(44,"set",["ssh",False])
        self.tasks.change("report",44,"both")
        self.tasks.change("personal",44,"monthly")
        self.tasks.change("report",42,"daily")
        self.change(42,"demote",44)
        self.assertEqual(service.store.personal_threshold(self.tasks,44),(37,True))
        self.assertEqual(service.store.options(self.tasks,44),{"quota":False})
        with self.tasks.connect() as db:
            self.assertEqual([tuple(r) for r in db.execute("SELECT kind,period FROM jobs WHERE uid=44")],
                             [("personal","monthly")])
        self.change(42,"remove",44)
        with self.assertRaises(PermissionError):
            self.call(44,"options")
        self.change(42,"add",44)
        self.assertEqual(self.call(44,"options")["settings"],{})
        self.assertEqual(self.call(44,"threshold")["percent"],10)
        with self.tasks.connect() as db:
            self.assertEqual([tuple(r) for r in db.execute("SELECT kind,uid FROM jobs")],[("report",42)])

    def test_personal_threshold_and_fresh_card(self):
        self.call(43,"threshold",20)
        service.store.personal_threshold(self.tasks,44,90)
        def read(root, op, key=""):
            return dict(clients=[self.card]) if op=="list" else self.card
        with patch.object(service.az_clients,"request",side_effect=read):
            batch=self.call(42,"clients")["events"]
            self.assertEqual([r[0] for r in batch],[43,44])
            self.assertNotIn("example",str(batch))
            self.call(43,"threshold",10)
            self.assertFalse(self.call(43,"take",batch[0][1:]))
            self.card["budget"]["used"]=0
            self.assertFalse(self.call(44,"take",batch[1][1:]))
            self.card["budget"]["used"]=100
            row=self.call(42,"clients")["events"][0]
            self.assertEqual(row[1],"quota")
            event=self.call(42,"take",row[1:])
            self.assertIn("приостановлен",event["body"])
            self.assertEqual(event["key"],self.key)
            self.assertFalse(self.call(42,"take",row[1:]))

    def test_doctor_incidents_are_personal_durable_and_claimed_once(self):
        src = service.sources
        self.enterContext(patch.object(src, "health", return_value={}))
        self.enterContext(patch.object(src, "ssh_events", return_value=[]))

        def report(*errors):
            rows = [dict(status="SECTION", text="Ванильный AntiZapret"),
                    dict(status="OK", text="AntiZapret на месте"),
                    dict(status="WARN", text="warning")]
            rows += [dict(status="FAIL", text=s) for s in errors]
            rows.append(dict(status="SECTION", text="VLESS Reality"))
            src.publish_doctor(self.root, dict(problems=len(errors), checks=rows))
            return [r for r in self.call(42, "server")["events"] if r[1] == "doctor"]

        def take(row):
            return self.call(row[0], "take", row[1:])["body"]

        self.assertTrue(self.call(42, "monitor")["enabled"])
        for uid in (43, 44):
            with self.assertRaises(ValueError):
                self.call(uid, "monitor")
        with self.assertRaises(PermissionError):
            self.call(43, "set", ["doctor", False])
        self.assertFalse(report())
        self.call(44, "set", ["doctor", False])
        first, = report("IP forwarding выключен · test-secret")
        self.assertEqual(first[0], 42)
        self.assertNotIn("test-secret", (self.root/src.DOCTOR_SNAPSHOT).read_text())
        self.assertIn("Пересылка IP", take(first))
        self.assertFalse(self.call(42, "take", first[1:]))
        self.assertFalse(report("IP forwarding выключен · другое время"))
        with self.tasks.connect() as db:
            db.execute("UPDATE notice_seen SET created=0 WHERE kind='doctor'")
        self.assertFalse(report("IP forwarding выключен"))
        more, = report("IP forwarding выключен", "нет client.sh")
        body = take(more)
        self.assertNotIn("Пересылка IP", body)
        self.assertIn("Скрипт", body)
        less, = report("нет client.sh")
        self.assertIn("Осталось", take(less))
        restored, = report()
        self.assertIn("устранены", take(restored))
        self.assertFalse(report())
        self.call(44, "set", ["doctor", True])
        again = report("IP forwarding выключен")
        self.assertEqual({row[0] for row in again}, {42,44})
        self.call(42, "set", ["doctor", False])
        self.assertFalse(self.call(42, "take", next(r for r in again if r[0]==42)[1:]))
        self.change(42, "demote", 44)
        with self.assertRaises(PermissionError):
            take(next(r for r in again if r[0]==44))
        self.assertFalse(self.call(42, "monitor")["enabled"])
        self.assertFalse(report())

    def test_doctor_stale_or_partial_reports_do_not_resolve(self):
        src = service.sources
        rows = [dict(status="SECTION", text="VLESS Reality"),
                dict(status="FAIL", text="DNS не подтверждён")]
        path = self.root/src.DOCTOR_SNAPSHOT
        src.publish_doctor(self.root, dict(problems=1, checks=rows))
        first = path.read_bytes()
        with self.tasks.connect() as db:
            src.doctor_events(db, {42}, int(time.time()), self.root)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM notice_queue").fetchone()[0], 1)
        for error in ("Нет ответа за 35 секунд", "Не удалось прочитать диагностику VLESS",
                      "Нет результата диагностики VLESS"):
            src.publish_doctor(self.root, dict(problems=1, checks=rows[:1]+[dict(status="FAIL",text=error)]))
            self.assertEqual(path.read_bytes(), first)
        for data in (None, {}, dict(checks=[],problems=0), dict(checks=rows,problems=0),
                     dict(checks=rows[:1],problems=0), dict(checks=[dict(status="OK",text="partial")],problems=0),
                     dict(checks=rows+[None],problems=1)):
            src.publish_doctor(self.root, data)
            self.assertEqual(path.read_bytes(), first)
        for raw in ("{}", "invalid", '{"time":1,"issues":[]}', '{"time":true,"issues":[]}'):
            path.write_text(raw)
            with self.tasks.connect() as db:
                src.doctor_events(db, {42}, int(time.time()), self.root)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM notice_queue").fetchone()[0], 1)

    def test_ssh_opt_out_revoke_and_no_duplicate(self):
        self.call(44,"set",["ssh",False])
        with self.tasks.connect() as db:
            db.execute("INSERT INTO notice_state VALUES ('ssh',?)",(int(time.time())-10,))
            service.sources.queue(db,44,"created","event","fixture",self.key)
        with patch.object(service.sources,"health",return_value={}), \
                patch.object(service.sources,"ssh_events",return_value=[("cursor","signed-in")]):
            rows=self.call(42,"server")["events"]
        self.assertEqual(sorted((r[0],r[1]) for r in rows),[(42,"ssh"),(44,"created")])
        login=next(r for r in rows if r[0]==42)
        self.assertNotIn("signed-in",str(rows))
        self.assertEqual(self.call(42,"take",login[1:])["body"],"signed-in")
        self.assertFalse(self.call(42,"take",login[1:]))
        self.change(42,"demote",44)
        with self.assertRaises(PermissionError):
            self.call(44,"take",next(r for r in rows if r[0]==44)[1:])

    def test_lost_reply_reload_without_repeating_removal(self):
        ticket = self.call(42, "remove", 44)["confirm"]
        calls = []
        def lost_reply(uid, op, value=None, token=""):
            calls.append(op)
            data = self.call(uid, op, value, token)
            if op == "remove":
                raise OSError("connection closed after commit")
            return data
        admins = {42, 43, 44}
        fsm = Mock()
        fsm.get_context.return_value.clear = AsyncMock()
        edits = {44: "pending"}
        with patch.object(bot_admins, "request_actor", return_value=42), \
                patch.object(bot_admins, "exchange", side_effect=lost_reply), \
                patch.dict(bot_admins.os.environ, AZ_HUB_BOT_ISOLATED="1"), \
                patch.dict(bot_admins._grants, {44: object()}), \
                self.assertRaisesRegex(ValueError, "актуальный список"):
            asyncio.run(bot_admins.change(self.base, 42, admins, 42, 44, False, ticket=ticket,
                        dp=SimpleNamespace(fsm=fsm), bot=Mock(), archives=Mock(), edits=edits))
        self.assertEqual(calls, ["remove", "roster"])
        self.assertEqual(admins, {42, 43})
        self.assertNotIn(44, edits)
        fsm.get_context.return_value.clear.assert_awaited_once()

    def test_no_actor_or_missing_service(self):
        with patch.object(bot_admins,"request_actor",return_value=43), \
                patch.object(registry_reader,"exchange",side_effect=OSError):
            with self.assertRaises(PermissionError):
                bot_admins.personal(44,"threshold",40)
            with self.assertRaises(ValueError):
                bot_admins.personal(43,"threshold",40)
        with patch.object(bot_admins,"exchange",return_value={"owner":99}):
            with self.assertRaises(PermissionError):
                asyncio.run(bot_admins.startup(42,{42}))


if __name__=="__main__":
    unittest.main()
