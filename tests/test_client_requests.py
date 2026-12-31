"""Exercise the Telegram queue through the real admin, limits and profile IPC decoders."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import sqlite3
from threading import Event
import time
import unittest
from unittest.mock import patch

import test_client_portal as fixture
import az_bot_limits as limits
import az_bot_profiles as profiles
import az_bot_requests as inbox
import az_clients as hub
import az_console
import az_speed


class Requests(unittest.TestCase):
    def setUp(self):
        portal = self.portal = fixture.ClientPortal()
        self.addCleanup(portal.doCleanups)
        portal.setUp()
        self.root, self.path, self.card = portal.root, portal.path, portal.a
        self.original = portal.env.read_bytes()
        portal.toggle()
        self.handle = portal.bind(self.card)
        with closing(sqlite3.connect(self.path.parent / "stats.db")) as db:
            db.execute("CREATE TABLE totals(pubkey TEXT,rx_life INT,tx_life INT)")
        self.services = {"vless": "VLESS", "vanilla": "WG"}
        self.enterContext(patch.object(az_console, "protocols", return_value=self.services))

    def call(self, actor, op, key="", arg=""):
        return self.portal.tg(actor, "rq-" + op, key, arg)

    def set_rule(self, op, arg):
        request = dict(op=op, key=self.card, arg=arg)
        preview = hub.request(self.root, **request)
        hub.request(self.root, **request, confirm=preview["confirm"])

    def submit(self, code, uid=71, handle=None):
        key = handle or self.handle
        data = self.call(uid, "menu", key)
        self.assertIn(code, data["options"])
        args = code + "." + data["revision"]
        result = self.call(uid, "submit", key, args)
        self.assertEqual(result["admins"], [42, 43, 44])
        with self.assertRaises(PermissionError):
            self.call(uid, "submit", key, args)
        return result["id"]

    def change(self, rid, token="", actor=43, worker=limits, selection=""):
        raw = dict(actor=actor, op="rq-apply", key=rid, arg=f"{fixture.BOT}:{selection}", confirm=token)
        return worker.change(self.root, json.dumps(raw).encode())

    def apply(self, rid, **kwargs):
        plan = self.change(rid, **kwargs)
        self.assertNotIn("secret-test", json.dumps(plan))
        result = self.change(rid, plan["confirm"], **kwargs)
        self.assertEqual(result["state"], "done")
        self.assertNotIn("delivery", result)
        with self.assertRaises((ValueError, OSError)):
            self.change(rid, plan["confirm"], **kwargs)
        return result

    def close(self, rid, op="decline", actor=43):
        rev = self.call(actor, "item", rid)["revision"]
        return self.call(actor, op, rid, rev)

    def issue(self, root, name, svc, duration, preset):
        self.assertEqual((svc, duration, preset), ("vless", "0", "default"))
        state = self.root / "etc/antizapret-vless/state.json"
        state.parent.mkdir(exist_ok=True)
        state.write_text(json.dumps({"users": {name: {"az": "secret-test", "vpn": "personal", "expires": 0}}}))
        return hub.fingerprint("vless", ["secret-test", "personal"])

    def test_scoped_choices_cancel_stale_and_role_separation(self):
        menu = self.call(71, "menu", self.handle)
        self.assertEqual(set(menu["options"]), {"pvless"})
        self.assertNotIn("boris", str(menu))
        self.assertNotIn(self.card, str(menu))
        rid = self.submit("pvless")
        self.assertEqual(self.call(43, "list", "0")["items"][0]["id"], rid)
        self.assertNotIn("pvless", self.call(71, "menu", self.handle)["options"])
        for uid, op, key in [(72, "menu", self.handle), (72, "cancel", rid), (71, "list", "0"),
                             (71, "item", rid), (71, "result", rid), (71, "menu", self.card)]:
            with self.assertRaises(PermissionError):
                self.call(uid, op, key)
        with self.assertRaises(PermissionError):
            self.change(rid, actor=71, worker=profiles)
        with self.assertRaises(PermissionError):
            self.change(rid)
        token = self.change(rid, worker=profiles)["confirm"]
        self.call(71, "cancel", rid)
        with self.assertRaises(PermissionError):
            self.change(rid, token, worker=profiles)
        self.assertEqual(self.call(43, "item", rid)["state"], "cancelled")
        rid = self.submit("pvless")
        rev = self.call(44, "item", rid)["revision"]
        with self.assertRaises(PermissionError):
            self.call(43, "decline", rid, rev)
        self.assertEqual(self.close(rid)["notify"], 71)
        self.assertEqual(self.call(71, "result", rid)["state"], "declined")
        with self.assertRaises(PermissionError):
            self.close(rid)
        with self.assertRaises(PermissionError):
            self.call(72, "result", rid)
        self.assertEqual(self.original, self.portal.env.read_bytes())

    def test_access_modes_term_and_duplicate_ticket(self):
        self.set_rule("access", "30")
        self.set_rule("access", "pause")
        self.set_rule("access", "mode-az-off")
        until = hub.load(self.path)[self.card]["access"]["until"]
        for code in ("resume", "maz", "d30"):
            rid = self.submit(code)
            self.assertEqual(self.apply(rid)["notify"], 71)
            self.assertEqual(self.call(71, "result", rid)["state"], "done")
        rule = hub.load(self.path)[self.card]["access"]
        self.assertFalse(rule["paused"] or rule.get("disabled_modes"))
        self.assertEqual(rule["until"], until + 30*86400)
        self.assertFalse(self.call(42, "list", "0")["items"])

    def test_matrix_requests_target_only_one_protocol_and_reject_old_broad_approval(self):
        with patch.object(profiles, "issue", side_effect=self.issue):
            self.apply(self.submit("pvless"), worker=profiles)
        # Reproduce a legacy card with both modes and no per-protocol overrides.
        self.set_rule("access", "mode-vpn-on")
        self.set_rule("access", "mode-az-off")
        broad = self.submit("maz")
        old = self.change(broad)["confirm"]
        groups = hub.load(self.path)
        groups[self.card]["connections"] = {"vless": {"vpn": False}}
        hub.save(self.path, groups)
        self.assertFalse(self.call(43, "item", broad)["valid"])
        with self.assertRaises(PermissionError):
            self.change(broad, old)
        self.close(broad)
        menu = self.call(71, "menu", self.handle)["options"]
        self.assertEqual(set(menu), {"mwgaz", "mvlessaz", "mvlessvpn"})
        self.assertIn("VLESS · AntiZapret", menu["mvlessaz"]["title"])
        self.apply(self.submit("mvlessaz"))
        group = hub.load(self.path)[self.card]
        self.assertEqual(hub.disabled_modes(group, "vless"), ["vpn"])
        self.assertEqual(hub.disabled_modes(group, "wg"), ["az"])
        self.assertEqual(set(self.call(71, "menu", self.handle)["options"]), {"mwgaz", "mvlessvpn"})

    def test_two_admins_only_one_quota_topup(self):
        self.set_rule("budget", "10")
        self.set_rule("budget", "period-week")
        rid = self.submit("q10")
        tokens = {a: self.change(rid, actor=a)["confirm"] for a in (43, 44)}

        def run(a):
            try:
                return self.change(rid, tokens[a], a)["saved"]
            except PermissionError:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(run, tokens)), [False, True])
        budget = hub.load(self.path)[self.card]["budget"]
        self.assertEqual(budget["limit"], 20*1024**3)
        self.assertEqual(budget["period"], "week")
        with self.assertRaises(PermissionError):
            self.change(rid, actor=42)
        with closing(sqlite3.connect(self.root / "var/lib/az-hub-audit/actions.db")) as db:
            self.assertEqual(db.execute("SELECT target FROM actions WHERE action='budget' AND status='ok'").fetchall(),
                             [(self.card[:8] + " · +10",)])
        import az_audit
        history = az_audit.export(self.root, self.card, "1")["csv"]
        self.assertIn("Выполнение заявки клиента", history)
        self.assertIn("+10", history)
        self.assertNotIn(rid, history)

    def test_cancel_during_approval_wins_before_reservation(self):
        self.set_rule("access", "pause")
        rid = self.submit("resume")
        token = self.change(rid)["confirm"]
        verified, proceed = Event(), Event()
        verify = inbox.verify

        def wait_for_client(*args):
            result = verify(*args)
            if not verified.is_set():
                verified.set()
                self.assertTrue(proceed.wait(10))
            return result

        with (patch.object(inbox, "verify", side_effect=wait_for_client),
              patch.object(limits, "limits_request") as writer, ThreadPoolExecutor(1) as pool):
            approval = pool.submit(self.change, rid, token)
            try:
                self.assertTrue(verified.wait(10))
                self.call(71, "cancel", rid)
            finally:
                proceed.set()
            with self.assertRaises(PermissionError):
                approval.result()
            writer.assert_not_called()
        self.assertEqual(self.call(42, "item", rid)["state"], "cancelled")
        self.assertTrue(hub.load(self.path)[self.card]["access"]["paused"])

    def test_running_prevents_cancel_or_decline_and_rechecks_grant(self):
        self.set_rule("access", "pause")
        rid = self.submit("resume")
        token = self.change(rid)["confirm"]
        real = limits.limits_request

        def revoke(*args):
            with self.assertRaises(PermissionError):
                self.call(71, "cancel", rid)
            with self.assertRaises(PermissionError):
                self.close(rid, actor=44)
            self.portal.env.write_bytes(self.original.replace(b"42,43,44", b"42,44"))
            return real(*args)

        with patch.object(limits, "limits_request", side_effect=revoke):
            with self.assertRaises(PermissionError):
                self.change(rid, token)
        self.assertEqual(self.call(44, "item", rid)["state"], "review")
        self.assertTrue(hub.load(self.path)[self.card]["access"]["paused"])
        self.assertEqual(self.close(rid, "skip", 44)["state"], "skipped")

    def test_rate_increase_is_relative_and_rechecked(self):
        with (patch.object(az_speed, "binding", return_value=("down", "up")),
              patch.object(az_speed, "rates", return_value=(0, 0)),
              patch.object(az_speed, "apply")):
            self.set_rule("speed", "20/5")
            self.apply(self.submit("s10"))
            self.assertEqual(hub.load(self.path)[self.card]["speed"], {"down": 30, "up": 15})
            rid = self.submit("s5")
            token = self.change(rid)["confirm"]
            self.set_rule("speed", "100")
            self.assertFalse(self.call(43, "item", rid)["valid"])
            with self.assertRaises(PermissionError):
                self.change(rid, token)
            self.assertEqual(hub.load(self.path)[self.card]["speed"]["down"], 100)

    def test_protocol_attaches_once_no_publication(self):
        rid = self.submit("pvless")
        before = hub.load(self.path)[self.card]
        with patch.object(profiles, "issue", side_effect=self.issue) as issue:
            saved = self.apply(rid, worker=profiles)
            self.assertEqual(saved["card"], self.card)
            self.assertEqual(saved["issued"][1], "vless")
            issue.assert_called_once()
        after = hub.load(self.path)[self.card]
        self.assertEqual(after["refs"][:-1], before["refs"])
        self.assertEqual(after["public"], before["public"])
        self.assertEqual(hub.disabled_modes(after, "vless"), ["vpn"])
        self.assertEqual(hub.disabled_modes(after, "wg"), hub.disabled_modes(before, "wg"))
        self.assertEqual(set(self.call(71, "menu", self.handle)["options"]), {"mvlessvpn"})
        full = self.submit("mvlessvpn")
        self.assertEqual(hub.disabled_modes(hub.load(self.path)[self.card], "vless"), ["vpn"])
        self.apply(full)
        self.assertEqual(hub.disabled_modes(hub.load(self.path)[self.card], "vless"), [])
        self.assertFalse(self.call(71, "menu", self.handle)["options"])
        self.assertFalse(self.portal.tg(71, "card", self.handle)["page"])

    def test_opt_in_new_access_requires_owner_and_binds_exact_receipt(self):
        with self.assertRaises(PermissionError):
            self.call(72, "menu", "-")
        for actor in (43, 44, 71):
            with self.assertRaises(PermissionError):
                self.portal.tg(actor, "intake-on", rev=self.portal.tg(42, "settings")["revision"])
        self.portal.toggle("intake-on")
        with self.assertRaises(PermissionError):
            self.call(71, "menu", "-")
        revision = self.call(72, "menu", "-")["revision"]
        rid = self.submit("new", 72, "-")
        self.assertIn("vless", self.call(44, "item", rid)["protocols"])
        for selection in ("", "vpn.30", "vless.999", "vless.7:"):
            with self.assertRaises((ValueError, OSError)):
                self.change(rid, worker=profiles, selection=selection)
        with patch.object(profiles, "issue", side_effect=self.issue) as issue:
            result = self.apply(rid, worker=profiles, selection="vless.30", actor=44)
            issue.assert_called_once()
        self.assertEqual(result["notify"], 72)
        self.assertEqual(result["issued"], ["client-" + rid[:10], "vless"])
        self.assertTrue(self.call(44, "item", rid)["name"])
        self.assertEqual(self.call(72, "result", rid)["state"], "done")
        self.assertEqual(len(self.portal.tg(72, "mine")["cards"]), 1)
        handle = self.portal.tg(72, "mine")["cards"][0]["handle"]
        data = self.portal.tg(72, "card", handle)
        self.assertFalse(data["page"])
        self.assertAlmostEqual(data["until"], time.time()+30*86400, delta=120)
        self.assertEqual(self.call(72, "menu", handle)["history"][0]["id"], rid)
        self.assertEqual(self.original, self.portal.env.read_bytes())
        with self.assertRaises(PermissionError):
            self.call(72, "menu", "-")
        self.portal.act("unlink", result["card"])
        # Successful approval moves the request to a different handle. The
        # same Telegram ID must still observe its delay and daily allowance.
        self.assertTrue(self.call(72, "menu", "-")["cooldown"])
        with patch.object(inbox, "PUBLIC_PER_USER_DAY", 1):
            self.assertEqual(self.call(72, "menu", "-")["intake_limit"], "daily")
        with self.assertRaises(PermissionError):
            self.call(72, "submit", "-", "new." + revision)

    def test_wrong_receipt_cannot_bind_an_existing_account(self):
        self.portal.toggle("intake-on")
        rid = self.submit("new", 72, "-")
        token = self.change(rid, worker=profiles, selection="vless.0")["confirm"]
        forged = dict(saved=True, id=self.portal.b, delivery={"refs": [self.portal.b]})
        with patch.object(profiles, "execute", return_value=forged):
            with self.assertRaises(PermissionError):
                self.change(rid, token, worker=profiles, selection="vless.0")
        self.assertEqual(self.portal.tg(72, "mine")["cards"], [])
        self.assertEqual(self.call(42, "item", rid)["state"], "review")
        self.assertNotIn(self.portal.b, hub.load(self.path))

    def test_first_request_cancel_cooldown_and_history(self):
        self.portal.toggle("intake-on")
        rid = self.submit("new", 72, "-")
        self.call(72, "cancel", rid)
        menu = self.call(72, "menu", "-")
        self.assertTrue(menu["cooldown"])
        self.assertEqual(menu["options"], {})
        with patch.object(inbox.time, "time", return_value=time.time()+70):
            self.assertIn("new", self.call(72, "menu", "-")["options"])

    def test_public_daily_window_survives_cancellation_and_switches(self):
        self.portal.toggle("intake-on")
        start = int(time.time()) // 86400 * 86400 + 86370  # cross midnight, no calendar reset
        for i in range(3):
            with patch.object(inbox.time, "time", return_value=start + 60 * i):
                rid = self.submit("new", 72, "-")
                if i == 1:
                    self.close(rid)
                    self.portal.toggle("disable")
                    self.portal.toggle()
                else:
                    self.call(72, "cancel", rid)
                    self.portal.toggle("intake-off")
                    self.portal.toggle("intake-on")
                menu = self.call(72, "menu", "-")
                self.assertEqual(menu["history"], [])
                self.assertEqual(menu["options"], {})
                self.assertEqual(menu["intake_limit"], "daily" if i == 2 else "cooldown")
        with patch.object(inbox.time, "time", return_value=start + 86399):
            menu = self.call(72, "menu", "-")
            self.assertEqual(menu["retry_at"], start + 86400)
            self.assertIn("new", self.call(73, "menu", "-")["options"])
            with self.assertRaises(PermissionError):
                self.call(72, "submit", "-", "new." + menu["revision"])
        with patch.object(inbox.time, "time", return_value=start + 86400):
            self.submit("new", 72, "-")

    def test_public_queue_last_place_is_atomic_and_cancellation_releases_it(self):
        from test_client_hwid import add_device

        self.portal.toggle("intake-on")
        self.enterContext(patch.object(inbox, "PUBLIC_OPEN", 1))
        buttons = {uid: "new." + self.call(uid, "menu", "-")["revision"] for uid in (72, 73)}

        def send(uid):
            try:
                return self.call(uid, "submit", "-", buttons[uid])["id"]
            except PermissionError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = dict(zip(buttons, pool.map(send, buttons)))
        winner, = [uid for uid, rid in results.items() if rid]
        refused, = [uid for uid, rid in results.items() if not rid]
        self.assertEqual(self.call(refused, "menu", "-")["intake_limit"], "full")
        self.assertEqual(self.call(refused, "menu", "-")["history"], [])
        self.assertEqual(self.call(winner, "menu", "-")["history"][0]["id"], results[winner])
        self.assertEqual(len(self.call(42, "list", "0")["items"]), 1)
        self.submit("pvless")
        add_device(self.root, self.card, "Phone")
        tag, = self.portal.tg(71, "devices", self.handle)["items"]
        loss = self.submit("l" + tag)
        self.assertEqual(self.call(43, "item", loss)["kind"], "lost")
        self.call(winner, "cancel", results[winner])
        self.submit("new", refused, "-")

    def test_public_hourly_window_counts_cancelled_and_declined_requests(self):
        self.portal.toggle("intake-on")
        self.enterContext(patch.object(inbox, "PUBLIC_PER_HOUR", 2))
        start = int(time.time())
        with patch.object(inbox.time, "time", return_value=start):
            self.call(72, "cancel", self.submit("new", 72, "-"))
            self.close(self.submit("new", 73, "-"))
        with patch.object(inbox.time, "time", return_value=start + 3599):
            self.portal.toggle("intake-off")
            self.portal.toggle("intake-on")
            menu = self.call(74, "menu", "-")
            self.assertEqual(menu["intake_limit"], "busy")
            self.assertEqual(menu["options"], {})
            with self.assertRaises(PermissionError):
                self.call(74, "submit", "-", "new." + menu["revision"])
            self.assertEqual(self.call(42, "list", "0")["items"], [])
            self.submit("pvless")
            self.assertTrue(self.portal.bind(self.portal.b, 75))
        with patch.object(inbox.time, "time", return_value=start + 3600):
            self.submit("new", 74, "-")

    def test_public_pending_expiry_reclaims_places_but_keeps_history(self):
        self.portal.toggle("intake-on")
        self.enterContext(patch.object(inbox, "PUBLIC_OPEN", 1))
        old = self.submit("new", 72, "-")
        self.portal.toggle("intake-off")
        self.portal.toggle("intake-on")
        rid = self.submit("new", 73, "-")
        self.assertEqual(self.call(42, "item", old)["state"], "expired")
        with patch.object(inbox.time, "time", return_value=time.time() + 7 * 86400 + 1):
            self.submit("new", 74, "-")
            self.assertEqual(self.call(42, "item", rid)["state"], "expired")

    def test_public_unknown_outcome_keeps_place_across_intake_switch(self):
        self.portal.toggle("intake-on")
        self.enterContext(patch.object(inbox, "PUBLIC_OPEN", 1))
        rid = self.submit("new", 72, "-")
        with inbox.queue(self.root) as db:
            db.execute("UPDATE requests SET state='running' WHERE id=?", (rid,))
        self.portal.toggle("intake-off")
        self.portal.toggle("intake-on")
        self.assertEqual(self.call(72, "menu", "-")["intake_limit"], "review")
        self.assertEqual(self.call(73, "menu", "-")["intake_limit"], "full")
        with patch.object(inbox.time, "time", return_value=time.time() + 1250):
            self.assertEqual(self.call(72, "menu", "-")["intake_limit"], "review")
            self.assertEqual(self.call(73, "menu", "-")["intake_limit"], "full")
            self.close(rid, "skip")
            self.submit("new", 72, "-")

    def test_protocol_collision_and_policy_filter(self):
        self.issue(self.root, "anna", "vless", "0", "default")
        self.assertNotIn("pvless", self.call(71, "menu", self.handle)["options"])
        self.services["ovpn"] = "OpenVPN"
        with patch.object(hub, "check_profile_speed", side_effect=ValueError("not configured")):
            self.assertNotIn("povpn", self.call(71, "menu", self.handle)["options"])

    def test_revocation_regrant_and_detachment_invalidate_plans(self):
        self.set_rule("access", "pause")
        rid = self.submit("resume")
        token = self.change(rid)["confirm"]
        self.portal.env.write_bytes(self.original.replace(b"42,43,44", b"42,44"))
        with self.assertRaises(PermissionError):
            self.change(rid, token)
        self.portal.env.write_bytes(self.original)
        with self.assertRaises(PermissionError):
            self.change(rid, token)
        token = self.change(rid)["confirm"]
        self.portal.act("unlink", self.card)
        self.portal.bind(self.card, 72)
        with self.assertRaises(PermissionError):
            self.change(rid, token)
        self.assertFalse(self.call(43, "item", rid)["valid"])
        self.assertTrue(hub.load(self.path)[self.card]["access"]["paused"])
        self.close(rid)
        with self.assertRaises(PermissionError):
            self.call(71, "result", rid)

    def test_self_approval_and_switch_replay_blocked(self):
        self.portal.toggle("intake-on")
        rid = self.submit("new", 43, "-")
        with self.assertRaises(PermissionError):
            self.change(rid, worker=profiles, selection="vless.30")
        with self.assertRaises(PermissionError):
            self.close(rid)
        token = self.change(rid, actor=42, worker=profiles, selection="vless.7")["confirm"]
        self.portal.toggle("intake-off")
        self.portal.toggle("intake-on")
        with self.assertRaises(PermissionError):
            self.change(rid, token, 42, profiles, "vless.7")
        self.portal.toggle("disable")
        with self.assertRaises(PermissionError):
            self.call(43, "menu", "-")

    def test_lost_reply_after_write_only_manual_resolution(self):
        self.set_rule("budget", "5")
        rid = self.submit("q5")
        token = self.change(rid)["confirm"]
        real = limits.limits_request

        def lost(*args):
            real(*args)
            raise TimeoutError

        with patch.object(limits, "limits_request", side_effect=lost) as writer:
            with self.assertRaises(TimeoutError):
                self.change(rid, token)
            writer.assert_called_once()
        self.assertEqual(self.call(43, "item", rid)["state"], "review")
        with self.assertRaises(PermissionError):
            self.change(rid, actor=44)
        with self.assertRaises(PermissionError):
            self.call(71, "cancel", rid)
        self.assertEqual(self.close(rid, "done")["state"], "done")
        self.assertEqual(hub.load(self.path)[self.card]["budget"]["limit"], 10*1024**3)

    def test_crash_and_expiry_do_not_restart(self):
        self.set_rule("access", "pause")
        rid = self.submit("resume")
        token = self.change(rid)["confirm"]
        with patch.object(limits, "limits_request", side_effect=SystemExit):
            with self.assertRaises(SystemExit):
                self.change(rid, token)
        self.assertEqual(self.call(43, "item", rid)["state"], "running")
        with patch.object(inbox.time, "time", return_value=time.time()+1210):
            self.assertEqual(self.call(43, "item", rid)["state"], "review")
            self.assertEqual(self.close(rid, "skip")["state"], "skipped")
        rid = self.submit("resume")
        with patch.object(inbox.time, "time", return_value=time.time()+8*86400):
            self.assertEqual(self.call(43, "item", rid)["state"], "expired")
            with self.assertRaises(PermissionError):
                self.change(rid)

    def test_strict_envelope(self):
        for op, value in (("menu", []), ("bogus", [fixture.BOT, self.handle, ""]),
                          ("item", [False, self.handle, ""]), ("submit", [fixture.BOT, self.handle, "q100"]),
                          ("decline", [fixture.BOT, self.handle, ""]), ("list", [fixture.BOT, "-1", ""])):
            with self.assertRaises((PermissionError, ValueError)):
                fixture.dispatch(self.root, 43, "tg-rq-" + op, value)
        with self.assertRaises(PermissionError):
            self.portal.tg(71, "rq-menu", self.handle, "0"*20)


class InboxNavigation(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        import test_client_connections as harness
        import request_review

        self.lab = harness.Connections()
        self.lab.enterContext = self.enterContext
        self.lab.setUp()
        self.click = self.lab.click
        self.back = harness.BACK
        self.enterContext(patch.object(harness.bot.bot, "id", fixture.BOT, create=True))
        self.item = dict(id="d" * 20, uid=71, created=1700000000, state="pending", valid=True, title="Запрос",
                         card=self.lab.key, name="alex", kind="term", revision="d" * 20)
        # Both reply buttons and callbacks go through personal(). Keep its
        # actor checks and verify the actual worker envelope at the IPC boundary.
        self.enterContext(patch.object(request_review.bot_admins, "exchange", side_effect=self.admin))
        self.write = self.enterContext(patch.object(request_review, "write"))

    def admin(self, actor, op, value, token):
        self.assertEqual((actor, token), (43, ""))
        if op == "tg-rq-list":
            self.assertEqual(value, [fixture.BOT, "1", ""])
            return dict(items=[self.item], more=False)
        self.assertEqual((op, value), ("tg-rq-item", [fixture.BOT, self.item["id"], ""]))
        return self.item

    async def test_queue_card_and_cancel_return_to_same_request_and_page(self):
        queue = await self.click("rq:list:1")
        view = next(v for v in queue.values() if v.startswith("rq:view:"))
        detail = await self.click(view)
        card = await self.click(detail["👤 Карточка клиента"])
        self.assertEqual(card["📨 К заявке"], view)
        detail = await self.click(card["📨 К заявке"])
        ask = await self.click(detail["Отклонить"])
        self.assertEqual(ask[self.back], view)
        detail = await self.click(ask[self.back])
        self.assertNotIn("client_decision", self.lab.data)
        self.assertEqual(detail[self.back], "rq:list:1")
        self.assertEqual(await self.click(detail[self.back]), queue)
        await self.click(ask["Отклонить"])
        self.write.assert_not_awaited()
        legacy = await self.click("rq:view:" + self.item["id"])
        self.assertEqual(legacy[self.back], "rq:list:0")
        self.assertEqual(legacy["👤 Карточка клиента"], "rq:card:" + self.item["id"])

    async def test_first_access_preview_cancel_preserves_page_without_changing_worker_id(self):
        self.item.update(card="", name="", kind="new", protocols={"vless": "VLESS"})
        self.write.return_value = dict(self.item, days=7, protocol="VLESS", plan={}, confirm="nonce")
        queue = await self.click("rq:list:1")
        view = next(v for v in queue.values() if v.startswith("rq:view:"))
        detail = await self.click(view)
        term = await self.click(detail["VLESS"])
        preview = await self.click(term["7 дней"])
        self.write.assert_awaited_once_with(43, True, self.item["id"], f"{fixture.BOT}:vless.7")
        self.assertEqual(preview[self.back], detail["VLESS"])
        self.assertEqual((await self.click(preview[self.back]))[self.back], view)
        self.assertNotIn("client_decision", self.lab.data)
        await self.click(preview["✅ Подтвердить"])
        self.write.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
