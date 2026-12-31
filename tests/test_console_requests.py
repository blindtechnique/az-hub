"""Console ↔ Telegram transitions on disposable registries. No live bot or network."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from threading import Barrier
import time
import unittest
from unittest.mock import patch

import test_client_requests as applications
import test_client_support as conversations
import test_client_hwid as devices
import test_connection_templates as templates
import az_audit
import az_bot_limits as limits
import az_bot_profiles as profiles
import az_clients as hub
import az_console as ui
import az_console_requests as cli
import az_speed


class Queues(unittest.TestCase):
    def lab(self, cls):
        lab = cls()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        self.root = lab.root
        self.box = cli.Inbox(self.root)
        self.sent = self.enterContext(patch.object(cli, "_post", return_value=True))
        self.enterContext(patch.object(ui, "confirm", return_value=True))
        return lab

    def audit(self, op):
        with closing(sqlite3.connect(self.root / "var/lib/az-hub-audit/actions.db")) as db:
            return db.execute("SELECT actor FROM actions WHERE status='ok' AND action=?", (op,)).fetchall()

    def route(self, *steps):
        queue = list(steps)
        self.screens = []
        def select(title, labels, hint="", *args, **kwargs):
            self.screens.append((title, labels, hint))
            step = queue.pop(0)
            if step is None:
                return 0
            found = [i for i, label in enumerate(labels, 1) if step in label]
            self.assertEqual(len(found), 1, (step, labels))
            return found[0]
        self.enterContext(patch.object(ui, "choose", side_effect=select))
        self.addCleanup(self.assertEqual, queue, [])

    def approve(self, rid, selection=""):
        item = self.box.request("item", rid)
        return cli.decisions.console_apply(self.root, item, selection, cli.preview)

    def test_home_includes_support_without_requests_database_and_hides_when_disabled(self):
        lab = self.lab(conversations.Support)
        lab.admins("42")
        ticket = lab.new()["id"]
        screens = []
        def select(title, labels, *args, **kwargs):
            screens.append(labels)
            if len(screens) == 1:
                return 2
            if len(screens) == 2:
                return 1
            if len(screens) == 4:
                lab.portal.toggle("disable")
            return 0
        with (patch.object(ui, "bot_installed", return_value=True),
              patch("az_console_components.portal_installed", return_value=True),
              patch.object(ui.info, "version", return_value="main"), patch.object(ui, "dashboard", return_value=""),
              patch.object(ui, "choose", side_effect=select)):
            ui.console(None, self.root)
        self.assertEqual(screens[0][2], "Заявки")
        self.assertIn("Обращения клиентов", screens[1])
        self.assertIn(ticket[:6], str(screens[2]))
        self.assertNotIn(2, screens[-1])
        self.assertFalse((self.root / "var/lib/az-hub-requests/requests.db").exists())

    def test_template_choice_and_open_client_do_not_bypass_confirmation(self):
        lab = self.lab(templates.Templates)
        lab.lab.portal.toggle("intake-on")
        rid = lab.lab.submit("new", 72, "-")
        self.route("По шаблону", "Мобильный", "Проверить выдачу", "Карточка клиента")
        with patch.object(ui, "card_menu") as card:
            self.box.access(rid)
        item = lab.lab.call(43, "item", rid)
        self.assertEqual(item["state"], "done")
        card.assert_called_once_with(self.root, item["card"])
        self.sent.assert_called_once()
        lab.intact()

    def test_running_then_skipped_cannot_be_applied_or_reconciled_again(self):
        lab = self.lab(applications.Requests)
        lab.set_rule("access", "pause")
        rid = lab.submit("resume")
        token = lab.change(rid)["confirm"]
        with patch.object(limits, "limits_request", side_effect=SystemExit), self.assertRaises(SystemExit):
            lab.change(rid, token)
        self.route(None, "Не применено")
        self.box.access(rid)
        self.assertNotIn("Проверить изменение", self.screens[0][1])
        with patch.object(cli.requests.time, "time", return_value=time.time()+1210):
            old = self.box.request("item", rid)
            self.box.access(rid)
        self.assertEqual(lab.call(43, "item", rid)["state"], "skipped")
        with self.assertRaises(PermissionError):
            self.box.request("done", rid, old["revision"])
        self.assertTrue(hub.load(lab.path)[lab.card]["access"]["paused"])
        self.assertEqual(self.audit("rq-skip"), [(0,)])

    def test_invalid_or_cancelled_answer_does_not_change_messages(self):
        lab = self.lab(conversations.Support)
        lab.admins("42")
        self.box = cli.Inbox(self.root)
        rid = lab.new()["id"]
        lab.edit(42, "take", rid)
        self.route("Ответить", "Ответить", "Ответить", None)
        with patch("builtins.input", side_effect=["", "/start", "не отправлять"]), patch.object(ui, "confirm", return_value=False):
            self.box.conversation(rid)
        self.assertEqual(len(lab.call(71, "view", rid)["messages"]), 1)
        self.sent.assert_not_called()

    def test_notice_uses_configured_bot_once_without_network_or_real_environment(self):
        lab = applications.Requests()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        box = cli.Inbox(lab.root)
        env = lab.portal.env.parent
        data = {"chat_id": 71, "text": "test"}
        with patch.object(cli.http.client, "HTTPSConnection") as https:
            self.assertFalse(cli._post(lab.root, box.bot, data))
            https.assert_not_called()
            with patch.object(cli.az_paths, "data", return_value=env):
                with self.assertRaises(PermissionError):
                    cli._post(Path("/"), box.bot + 1, data)
                https.assert_not_called()
                response = https.return_value.getresponse.return_value
                response.status = 200
                response.read.return_value = b'{"ok":true}'
                self.assertTrue(cli._post(Path("/"), box.bot, data))
            https.return_value.request.assert_called_once()
            args = https.return_value.request.call_args.args
            self.assertEqual(args[0], "POST")
            self.assertTrue(args[1].endswith("/sendMessage"))
            self.assertEqual(json.loads(args[2]), data)
            https.return_value.close.assert_called_once()

    def test_limit_speed_term_pause_protocol_and_single_mode(self):
        lab = self.lab(applications.Requests)
        lab.set_rule("access", "30")
        until = hub.load(lab.path)[lab.card]["access"]["until"]
        lab.set_rule("access", "pause")
        lab.set_rule("access", "mode-az-off")
        lab.set_rule("budget", "10")
        for code in ("resume", "maz", "d30", "q5"):
            rid = lab.submit(code)
            self.assertTrue(self.approve(rid)["saved"])
            self.assertEqual(lab.call(71, "result", rid)["state"], "done")
            with self.assertRaises(PermissionError):
                lab.change(rid)
        with patch.object(profiles, "issue", side_effect=lab.issue) as issue:
            attached = self.approve(lab.submit("pvless"))
            issue.assert_called_once()
            self.assertEqual(attached["card"], lab.card)
        self.assertEqual(hub.disabled_modes(hub.load(lab.path)[lab.card], "vless"), ["vpn"])
        self.approve(lab.submit("mvlessvpn"))
        with (patch.object(az_speed, "binding", return_value=("down", "up")),
              patch.object(az_speed, "rates", return_value=(0, 0)), patch.object(az_speed, "apply")):
            lab.set_rule("speed", "20/5")
            self.approve(lab.submit("s10"))
        group = hub.load(lab.path)[lab.card]
        self.assertEqual(group["speed"], {"down": 30, "up": 15})
        self.assertEqual(group["budget"]["limit"], 15*1024**3)
        self.assertEqual(group["access"]["until"], until + 30*86400)
        self.assertFalse(group["access"].get("paused"))
        self.assertFalse(hub.disabled_modes(group, "vless"))
        self.assertEqual(self.audit("rq-apply"), [(0,)]*7)
        self.assertFalse(lab.portal.tg(71, "card", lab.handle)["page"])

    def test_owner_cannot_review_self_or_switch_identity(self):
        lab = self.lab(applications.Requests)
        lab.portal.toggle("intake-on")
        rid = lab.submit("new", 42, "-")
        row = self.box.request("item", rid)
        with self.assertRaises(PermissionError):
            self.approve(rid, "vless.7")
        with self.assertRaises(PermissionError):
            self.box.request("decline", rid, row["revision"])
        with self.assertRaises(PermissionError):
            cli.requests.respond(self.root, 43, "item", [self.box.bot, rid, ""], console=True)
        self.route(None)
        self.box.access(rid)
        self.assertEqual(self.screens[0][1], ["Обновить"])
        self.assertEqual(lab.call(43, "item", rid)["state"], "pending")
        lab.portal.toggle("disable")
        lab.portal.toggle()
        with self.assertRaises(PermissionError):
            self.box.request("list", "0")

    def test_cancel_role_change_and_confirmation_timeout_do_not_claim(self):
        lab = self.lab(applications.Requests)
        lab.set_rule("budget", "5")
        rid = lab.submit("q5")
        row = self.box.request("item", rid)
        apply = cli.decisions.console_apply
        self.assertIsNone(apply(self.root, row, "", lambda _: False))
        now = cli.decisions.time.monotonic()
        def timeout(_):
            with_time.return_value = now + 121
            return True
        with patch.object(cli.decisions.time, "monotonic", return_value=now) as with_time:
            with self.assertRaises(PermissionError):
                apply(self.root, row, "", timeout)
        def regrant(_):
            lab.portal.env.write_bytes(lab.original)
            return True
        with self.assertRaises(PermissionError):
            apply(self.root, row, "", regrant)
        self.assertEqual(lab.call(43, "item", rid)["state"], "pending")
        self.box = cli.Inbox(self.root)
        row = self.box.request("item", rid)
        def cancel(_):
            lab.call(71, "cancel", rid)
            return True
        with self.assertRaises(PermissionError):
            apply(self.root, row, "", cancel)
        self.assertEqual(lab.call(43, "item", rid)["state"], "cancelled")
        self.assertEqual(hub.load(lab.path)[lab.card]["budget"]["limit"], 5*1024**3)

    def test_simultaneous_cli_and_telegram_top_up_once(self):
        lab = self.lab(applications.Requests)
        lab.set_rule("budget", "10")
        rid = lab.submit("q5")
        row, token = self.box.request("item", rid), lab.change(rid)["confirm"]
        barrier = Barrier(2, timeout=8)
        def approve(_):
            barrier.wait()
            return True
        def run(local):
            try:
                if local:
                    return cli.decisions.console_apply(self.root, row, "", approve)["saved"]
                barrier.wait()
                return lab.change(rid, token)["saved"]
            except PermissionError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(run, (True, False))), 1)
        self.assertEqual(hub.load(lab.path)[lab.card]["budget"]["limit"], 15*1024**3)
        self.assertEqual(lab.call(71, "result", rid)["state"], "done")
        self.assertEqual(len(self.audit("rq-apply")), 1)

    def test_writer_failure_means_review_only_and_no_second_write(self):
        lab = self.lab(applications.Requests)
        lab.set_rule("budget", "5")
        writer = limits.limits_request
        def lost(*args):
            result = writer(*args)
            if args[2]:
                raise TimeoutError
            return result
        rid = lab.submit("q5")
        with patch.object(limits, "limits_request", side_effect=lost) as call:
            with self.assertRaises(TimeoutError):
                self.approve(rid)
            self.assertEqual(self.box.request("item", rid)["state"], "review")
            with self.assertRaises(PermissionError):
                self.approve(rid)
            self.route("Уже применено")
            self.box.access(rid)
            self.assertEqual(call.call_count, 2)
        self.assertEqual(self.audit("rq-done"), [(0,)])
        self.assertEqual(hub.load(lab.path)[lab.card]["budget"]["limit"], 10*1024**3)
        self.assertEqual(lab.call(71, "result", rid)["state"], "done")

    def test_first_protocol_decline_and_return_to_same_page(self):
        lab = self.lab(applications.Requests)
        lab.portal.toggle("intake-on")
        r1 = lab.submit("new", 72, "-")
        r2 = lab.submit("new", 73, "-")
        self.route("Следующая страница", r2[:6], "Отклонить", r1[:6], "VLESS", "7 дней", None, None)
        with patch.object(cli.requests, "PAGE", 1), patch.object(profiles, "issue", side_effect=lab.issue):
            cli.menu(self.root)
        self.assertEqual(lab.call(73, "result", r2)["state"], "declined")
        self.assertEqual(lab.call(72, "result", r1)["state"], "done")
        self.assertEqual(self.audit("rq-decline"), [(0,)])
        self.assertEqual([x.args[2]["chat_id"] for x in self.sent.call_args_list], [73, 72])
        self.assertEqual(len(lab.portal.tg(72, "mine")["cards"]), 1)

    def test_lost_only_selected_device_and_replay_blocked(self):
        lab = self.lab(devices.SelfService)
        rid = lab.loss()
        bot_token = lab.decide(rid)["confirm"]
        self.route("Проверить отзыв", None)
        self.box.access(rid)
        with self.assertRaises(PermissionError):
            lab.decide(rid, bot_token)
        self.assertEqual(list(lab.items()["items"]), [lab.extra])
        self.assertEqual(list(lab.items(72, lab.other)["items"]), [lab.foreign_tag])
        lab.run_cmd.assert_called_once()
        self.assertIn("Ключи отозваны", self.sent.call_args.args[2]["text"])

    def test_handoff_claim_reply_history_and_notice_exclude_correspondence(self):
        lab = self.lab(conversations.Support)
        rid = lab.new()["id"]
        self.assertFalse((self.root / "var/lib/az-hub-requests/requests.db").exists())
        self.assertFalse(self.box.thread("list", "0")["items"])
        lab.edit(43, "take", rid)
        lab.edit(43, "super", rid)
        lab.edit(44, "take", rid)
        with self.assertRaises(PermissionError):
            self.box.thread("read", rid)
        lab.edit(44, "owner", rid)
        self.assertNotIn("messages", self.box.thread("read", rid))
        self.route("Обращения клиентов", rid[:6], "Взять в работу", "Ответить", None, None, None)
        with patch("builtins.input", return_value="Private reply"):
            cli.menu(self.root)
        self.assertNotIn("Private message", self.screens[2][2])
        self.assertIn("Private message", self.screens[3][2])
        self.assertIn("Private reply", self.screens[4][2])
        messages = lab.call(71, "view", rid)["messages"]
        self.assertEqual([v["body"] for v in messages], ["Private message <one>", "Private reply"])
        self.sent.assert_called_once()
        payload = self.sent.call_args.args[2]
        self.assertEqual(payload["chat_id"], 71)
        self.assertIn("mine:s:view:" + rid, str(payload))
        self.assertNotIn("Private", str(payload))
        self.assertNotIn("Private", az_audit.export(self.root, lab.portal.a, "1")["csv"])
        self.assertEqual(self.audit("help-reply"), [(0,)])

    def test_reply_telegram_race_close_and_no_delivery_retry(self):
        lab = self.lab(conversations.Support)
        lab.admins("42,44")
        self.box = cli.Inbox(self.root)
        rid = lab.new()["id"]
        unclaimed = self.box.thread("read", rid)
        self.box.thread("take", rid, unclaimed["revision"])
        lab.deny(44, "read", rid)
        revision = self.box.thread("read", rid)["revision"]
        barrier = Barrier(2, timeout=8)
        def run(who):
            barrier.wait()
            try:
                if who:
                    self.box.thread("reply", rid, revision+".cli")
                else:
                    lab.call(42, "reply", rid, revision+".bot")
                return True
            except PermissionError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(run, (True, False))), 1)
        self.assertEqual(len(lab.call(71, "view", rid)["messages"]), 2)
        lab.edit(71, "post", rid, "question two")
        lab.edit(42, "reply", rid, "answer two")
        self.route("Раньше", "Позже", "Закрыть обращение")
        self.sent.side_effect = TimeoutError
        self.assertIn("не подтверждена", self.box.conversation(rid))
        self.sent.assert_called_once()
        self.assertIn("Private message", self.screens[1][2])
        self.assertEqual(lab.call(71, "view", rid)["state"], "closed")
        with self.assertRaises(PermissionError):
            self.box.thread("reply", rid, revision+".stale")

    def test_rebinding_after_reply_preview_revokes_both_text_and_response(self):
        lab = self.lab(conversations.Support)
        lab.admins("42")
        self.box = cli.Inbox(self.root)
        rid = lab.new()["id"]
        lab.edit(42, "take", rid)
        def unlink(*_):
            lab.portal.act("unlink", lab.portal.a, 42)
            return True
        self.route("Ответить")
        with (patch.object(ui, "confirm", side_effect=unlink),
              patch("builtins.input", return_value="private draft"), self.assertRaises(PermissionError)):
            self.box.conversation(rid)
        self.sent.assert_not_called()
        with self.assertRaises(PermissionError):
            self.box.thread("read", rid)


if __name__ == "__main__":
    unittest.main()
