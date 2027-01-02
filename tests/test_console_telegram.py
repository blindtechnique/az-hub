"""Root console permissions without real services or Telegram requests."""
import io
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"overlay/bin"), str(ROOT/"bot")]
import az_console as ui
import az_console_telegram as tg
import az_schedule as schedule
import telegram_store as store


class ConsoleTelegram(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.base = self.root / schedule.BASE.relative_to("/")
        self.tasks = schedule.Schedules(self.root/"state")
        self.unit = self.root/"etc/systemd/system/awg-bot.service"
        self.unit.parent.mkdir(parents=True)
        self.unit.touch()
        (self.base/"bot").mkdir(parents=True)
        (self.base/"bot/awg_bot.py").touch()
        self.env = self.base/"bot.env"
        self.env.write_text("AWG_BOT_ADMINS='42,77,99'\nAWG_BOT_TOKEN='123:offline'\n")
        (self.base/"install-state.env").write_bytes(self.env.read_bytes())
        store.write_json(self.base/".bot-superadmins.json", dict(owner=42, ids=[77]))
        self.output = self.enterContext(patch("sys.stdout", new=io.StringIO()))
        self.enterContext(patch.object(ui, "dashboard", return_value=""))
        self.enterContext(patch.object(tg, "service_state", return_value="inactive"))
        self.run = self.enterContext(patch.object(tg.sp, "run"))
        self.enterContext(patch.object(tg.http.client, "HTTPSConnection", side_effect=AssertionError))

    def plan(self, uid, action):
        return dict(uid=uid, action=action, revision=tg.revision(self.root), issued=int(time.time()))

    def change(self, uid, action):
        tg.change_role(self.root, self.tasks, self.plan(uid, action))

    def menu(self, *answers):
        self.output.seek(0)
        self.output.truncate(0)
        with patch("builtins.input", side_effect=map(str, answers)):
            ui.console(self.tasks, self.root)
        return self.output.getvalue()

    def install_portal(self):
        self.unit.write_text((ROOT / "bot/awg-bot.service").read_text())
        self.env.chmod(0o600)
        (self.base / "az_bot_clients.py").touch()
        (self.base / "bot/client_portal.py").touch()

    def test_portal_in_components_only_for_isolated_bot(self):
        import az_console_components as cm
        self.install_portal()
        with patch.object(ui, "protocols", return_value={}), patch.object(cm.info, "units", return_value={}):
            self.assertEqual(cm.inventory(self.root, {})[0]["portal"], "Клиентское меню")
            text = self.menu(5, 1, 0, 0, 0)
            self.assertIn("Включить клиентское меню", text)
            self.assertNotIn("приём заявок на первый доступ", text)
            for path in (self.unit, self.env, self.base/"bot/awg_bot.py",
                         self.base/"bot/client_portal.py", self.base/"az_bot_clients.py"):
                old = path.read_bytes()
                path.unlink()
                self.assertNotIn("portal", cm.inventory(self.root, {})[0])
                with self.assertRaises(ValueError):
                    cm.portal_policy(self.root)
                path.write_bytes(old)
                path.chmod(0o600)
            self.unit.write_text("User=root\n")
            self.assertNotIn("portal", cm.inventory(self.root, {})[0])
        self.run.assert_not_called()

    def test_audit_card_and_server_menus_export_only_selected_scope(self):
        import az_audit
        import az_console_card
        key = "a" * 20
        with az_audit.console(self.root, "budget", key, "+20"):
            pass
        with az_audit.console(self.root, "speed", "b"*20, "5"):
            pass
        card = dict(id=key, name="demo", profiles=[], missing=0)
        with patch("builtins.input", side_effect=["2","1","7","","0","0"]):
            az_console_card.additional(self.root, card)
        self.assertIn("История изменений", self.output.getvalue())
        folder = self.root / "var/backups/az-hub-audit"
        card_file, = folder.glob("*-client-*.csv")
        self.assertIn("+20", card_file.read_text())
        self.assertNotIn("Скорость", card_file.read_text())
        with (patch.object(tg, "labels", return_value={i: str(i) for i in [42,77,99]}),
              patch("builtins.input", side_effect=["5","1","30","","0","0"])):
            tg.menu(self.root, self.tasks)
        general, = folder.glob("*-audit-*.csv")
        self.assertIn("Скорость", general.read_text())
        self.assertIn("+20", general.read_text())
        self.run.assert_not_called()

    def test_portal_approval_offer_separate_and_additive(self):
        import az_approval
        import az_console_components as cm
        self.install_portal()
        original = az_approval.configure(self.root, "base:on")
        with patch("builtins.input", side_effect=["1","1","3","0","0"]):
            cm.portal(self.root)
        self.assertTrue(cm.portal_policy(self.root)["enabled"])
        self.assertEqual(az_approval.policy(self.root), original)
        with patch("builtins.input", side_effect=["3","1","1","0"]):
            cm.portal(self.root)
        self.assertEqual(az_approval.enabled(az_approval.policy(self.root)), az_approval.LEGACY | {"base-plans"})
        with patch("builtins.input", side_effect=["3","1","1","0"]):
            cm.portal(self.root)
        self.assertEqual(az_approval.missing(self.root), [])
        self.run.assert_not_called()

    def test_portal_shared_policy_confirm_cancel_and_stale(self):
        import az_bot_clients as portal
        import az_console_components as cm
        import az_audit
        self.install_portal()
        old = cm.portal_policy(self.root)
        self.assertFalse(old["enabled"])
        with patch("builtins.input", side_effect=["1","0","0"]):
            cm.portal(self.root)
        self.assertEqual(cm.portal_policy(self.root), old)
        with patch("builtins.input", side_effect=["1","1","2","1","0"]):
            cm.portal(self.root)
        policy = portal.respond(self.root, 42, "settings", [123, "", ""])
        self.assertTrue(policy["enabled"] and policy["intake"])
        self.assertEqual(cm.portal_policy(self.root), policy)
        with az_audit.database(self.root) as db:
            self.assertEqual(db.execute("SELECT actor, action, status FROM actions ORDER BY id").fetchall(),
                             [(0, "tg-enable", "ok"), (0, "tg-intake-on", "ok")])
        with self.assertRaises(PermissionError):
            portal.respond(self.root, 77, "settings", [123, "", ""])
        portal.respond(self.root, 42, "intake-off", [123, "", policy["revision"]])
        with self.assertRaisesRegex(ValueError, "изменились"):
            cm.portal_policy(self.root, "disable", policy["revision"])
        self.assertTrue(cm.portal_policy(self.root)["enabled"])
        with patch("builtins.input", side_effect=["1","1","0"]):
            cm.portal(self.root)
        self.assertFalse(cm.portal_policy(self.root)["enabled"])
        self.run.assert_not_called()

    def test_partial_or_removed_install_hides_every_dependent_item(self):
        for path in (self.unit, self.env, self.base/"bot/awg_bot.py"):
            content = path.read_bytes()
            path.unlink()
            text = self.menu(4, 0, 7, 0, 0)
            for hidden in ("Telegram", "Расписание владельца", "Бот не настроен"):
                self.assertNotIn(hidden, text)
            for shown in ("За вчера", "За прошлую неделю", "Расписание копий на VPS", "Обновление и канал"):
                self.assertIn(shown, text)
            with self.assertRaises(ValueError):
                tg.roster(self.root)
            path.write_bytes(content)
        self.env.write_text("AWG_BOT_ADMINS=42\nAWG_BOT_TOKEN=''\n")
        self.assertFalse(schedule.bot_installed(self.root))
        self.run.assert_not_called()

    def test_removal_during_schedule_prompt(self):
        def remove(*args, **kwargs):
            self.unit.unlink()
            return 1
        with patch.object(ui, "choose", side_effect=remove), self.assertRaises(ValueError):
            ui.schedule_menu(self.tasks, self.base, "report", self.root)
        self.assertEqual(self.tasks.describe("report", 42), "Выключено")
        self.run.assert_not_called()

    def test_inactive_bot_and_permissions(self):
        text = self.menu(4, 0, 0)
        for item in ("За вчера", "За прошлую неделю", "Расписание владельца"):
            self.assertIn(item, text)
        text = self.menu(6, 3, 1, 0, 0, 0, 0)
        self.assertIn("Бот остановлен", text)
        self.assertIn("Назначить суперадмином", text)
        self.assertNotIn("Вход по SSH", text)
        self.assertNotIn("Релизы main", text)
        for pos in (1, 2):
            text = self.menu(6, pos, 1, 0, 0, 0, 0)
            self.assertIn("Отчёты", text)
            self.assertIn("Вход по SSH", text)
            self.assertIn("Релизы main", text)
            self.assertEqual("Отозвать права" in text, pos == 2)
        self.run.assert_not_called()

    def test_independent_schedules_and_notices(self):
        self.menu(6, 3, 1, 1, 4, 17, 0, 2, 2, 1, 0, 0, 0)
        self.assertEqual(store.personal_threshold(self.tasks, 99), (17, True))
        self.assertFalse(store.options(self.tasks, 99)["expiry"])
        self.assertEqual(store.options(self.tasks, 42), {})
        self.assertIn("понедельникам", self.tasks.describe("personal", 99))
        self.menu(6, 2, 3, 3, 1, 0, 0, 0)
        self.assertIn("Ежедневно", self.tasks.describe("report", 77))
        self.assertIn("понедельникам", self.tasks.describe("report", 77))
        self.assertEqual(self.tasks.describe("report", 42), "Выключено")
        self.assertEqual(self.tasks.describe("vps", 0), "Выключено")
        with self.assertRaises(ValueError):
            tg.delivery(self.root, self.tasks, 99, "admin", "report", "test")
        with self.assertRaises(ValueError):
            tg.delivery(self.root, self.tasks, 42, "owner", "vps", "test")

    def test_load_toggle_only_owner_and_role_change_during_choice(self):
        for uid, role in ((77, "super"), (99, "admin"), (42, "owner")):
            with patch.object(tg.ui, "choose", return_value=0) as menu:
                tg.notifications(self.root, self.tasks, uid, role, "fixture")
            self.assertEqual("Нагрузка сервера" in str(menu.call_args.args[1]), role == "owner")
        def select(_, rows, *args, **kwargs):
            self.env.write_text(self.env.read_text().replace("42,77,99", "77,42,99"))
            return next(i for i, label in enumerate(rows, 1) if "Нагрузка сервера" in label)
        with patch.object(tg.ui, "choose", side_effect=select), self.assertRaises(ValueError):
            tg.notifications(self.root, self.tasks, 42, "owner", "fixture")
        self.assertNotIn("load", store.options(self.tasks, 42))

    def test_main_release_settings_keep_last_seen(self):
        path = store.alert_path(self.base, 77)
        store.write_json(path, dict(owner=77, enabled=True, last="v1.2.0"))
        self.menu(6, 2, 1, len(store.CATEGORIES.keys() - {"load"})+2, 0, 0, 0, 0)
        self.assertEqual(store.alerts(self.base, 77), dict(owner=77, enabled=False, last="v1.2.0"))
        self.assertTrue(store.alerts(self.base, 42)["enabled"])

    def test_role_change_job_cannot_write_programs(self):
        self.run.return_value.returncode = 0
        with (patch.object(tg, "revision", return_value="offline"),
              patch.object(tg, "validate_role"), patch.object(tg.os, "geteuid", return_value=0),
              patch.object(ui, "approve", return_value=True), patch("builtins.input")):
            tg.role(Path("/"), 99, "test", "promote")
        command = self.run.call_args.args[0]
        self.assertIn("--unit=az-hub-admin-change", command)
        self.assertIn("--property=ReadOnlyPaths=/opt/antizapret-awg", command)
        self.assertEqual(command[-1], "telegram-role")
        self.assertEqual(json.loads(self.run.call_args.kwargs["input"])["uid"], 99)

    def test_owner_protected_and_stale_plan_refused(self):
        for op in ("add", "remove", "demote", "promote"):
            with self.assertRaises(ValueError):
                self.change(42, op)
        plan = self.plan(99, "promote")
        self.env.write_text(self.env.read_text().replace("77,", ""))
        with self.assertRaises(ValueError):
            tg.change_role(self.root, self.tasks, plan)
        self.run.assert_not_called()

    def test_revocation_demote_cleanup_and_reentry(self):
        self.tasks.change("report", 77, "both")
        self.tasks.change("personal", 77, "daily")
        store.options(self.tasks, 77, "ssh", False)
        store.options(self.tasks, 77, "quota", False)
        self.change(77, "demote")
        self.assertEqual(tg.roster(self.root)[77], "admin")
        self.assertEqual(store.options(self.tasks, 77), {"quota": False})
        self.assertIn("Ежедневно", self.tasks.describe("personal", 77))
        self.assertEqual(self.tasks.describe("report", 77), "Выключено")
        self.change(77, "promote")
        self.change(77, "remove")
        self.assertNotIn(77, tg.roster(self.root))
        self.change(77, "add")
        self.assertEqual(tg.roster(self.root)[77], "admin")
        self.assertEqual(store.options(self.tasks, 77), {})
        self.assertEqual(self.tasks.describe("personal", 77), "Выключено")
        self.assertEqual((self.base/"install-state.env").read_bytes(), self.env.read_bytes())
        self.run.assert_not_called()

    def test_active_bot_restart_on_failure_and_stale_report(self):
        with patch.object(tg, "service_state", return_value="active"), \
                patch.object(store, "persist", side_effect=ValueError), self.assertRaises(ValueError):
            self.change(99, "promote")
        self.assertEqual([x.args[0] for x in self.run.call_args_list],
                         [["systemctl", action, "awg-bot.service"] for action in ("stop", "start")])
        with patch.object(ui, "choose", return_value=1), \
                patch.object(ui, "approve", side_effect=lambda *a: self.change(77, "demote") or True), \
                self.assertRaises(ValueError):
            tg.delivery(self.root, self.tasks, 77, "super", "report", "account")
        self.assertEqual(self.tasks.describe("report", 77), "Выключено")

    def test_cancel_and_failure_to_resolve_address(self):
        text = self.menu(6, 3, 3, 0, 0, 0, 0)
        self.assertEqual(text.count("Назначить суперадмином"), 3)
        self.assertEqual(tg.roster(self.root)[99], "admin")
        self.menu(6, 4, 555, 0, 0, 0)
        self.assertNotIn(555, tg.roster(self.root))
        self.run.assert_not_called()
        with patch.object(tg.http.client, "HTTPSConnection") as factory:
            response = factory.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps(dict(result=dict(id=42, type="private", username="tester")))
            self.assertEqual(tg.username("fake", 42), "@tester")
            self.assertEqual(tg.username("fake", 77), "Telegram ID 77")
            response.read.return_value = json.dumps(dict(result=dict(
                id=77, type="private", first_name="Иван\n", last_name="\u202eИванов")))
            self.assertEqual(tg.username("fake", 77), "Иван Иванов · без @имени")
            with patch.object(ui, "approve", return_value=False) as confirm:
                tg.role(self.root, 77, tg.username("fake", 77), "demote")
                self.assertIn("ID 77", confirm.call_args.args[1][0])


if __name__ == "__main__":
    unittest.main()
