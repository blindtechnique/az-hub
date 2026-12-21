"""Private device actions through real IPC decoders, with synthetic VLESS credentials."""
from concurrent.futures import ThreadPoolExecutor
import json
import secrets
import time
import unittest
from unittest.mock import patch

import test_client_portal as fixture
from test_client_portal import BOT, dispatch
import az_audit
import az_bot_profiles as profiles
import az_bot_limits as limits
import az_clients as hub
import az_schedule


def add_device(root, key, label):
    def apply(op, arg):
        request = (root, op, key, arg)
        return hub.request(*request, hub.request(*request)["confirm"])
    did = apply("device-add", label)["device"]
    path = root / "etc/antizapret-vless/state.json"
    path.parent.mkdir(exist_ok=True)
    state = json.loads(path.read_bytes()) if path.exists() else {"users": {}}
    name = "azd" + did
    user = dict(az="server-private-" + did, vpn="key-" + did, expires=0,
                device_binding=dict(nonce=secrets.token_hex(32), digest="b"*64))
    state["users"][name] = user
    path.write_text(json.dumps(state))
    groups = hub.load(root / hub.STORE)
    ref = hub.fingerprint("vless", [user["az"], user["vpn"]])
    groups[key]["refs"].append(ref)
    groups[key]["devices"][did]["refs"].append(ref)
    hub.save(root / hub.STORE, groups)
    return did


def command(root, cmd, expected):
    path = root / "etc/antizapret-vless/state.json"
    state = json.loads(path.read_bytes())
    user = state["users"][cmd[2]]
    assert hub.fingerprint("vless", [user["az"], user["vpn"]]) == expected
    if cmd[:2] == ["az-vless", "delete"]:
        del state["users"][cmd[2]]
    else:
        assert cmd == ["az-vless", "device-binding", cmd[2], "reset"]
        user["device_binding"] = dict(nonce=secrets.token_hex(32))
    path.write_text(json.dumps(state))
    return expected


class SelfService(unittest.TestCase):
    def setUp(self):
        p = self.portal = fixture.ClientPortal()
        self.addCleanup(p.doCleanups)
        p.setUp()
        p.toggle()
        self.root, self.key, self.db = p.root, p.a, p.db
        self.handle = p.bind(p.a)
        self.other = p.bind(p.b, 72)
        self.first = add_device(p.root, p.a, "Phone <1>")
        self.second = add_device(p.root, p.a, "Tablet")
        self.foreign = add_device(p.root, p.b, "Phone <1>")
        self.state = p.root / "etc/antizapret-vless/state.json"
        self.tg = p.tg
        self.tag, self.extra = self.items()["items"]
        self.foreign_tag, = self.items(72, self.other)["items"]
        self.run_cmd = self.enterContext(patch.object(hub, "device_command", side_effect=command))

    def items(self, uid=71, handle=None):
        return self.tg(uid, "devices", handle or self.handle)

    def enable(self):
        self.portal.act("hwid-on", self.key)

    def reset(self, token="", *, uid=71, handle=None, tag=None, bot=BOT, op="my-hwid"):
        raw = dict(actor=uid, op=op, key=handle or self.handle, arg=f"{bot}:{tag or self.tag}", confirm=token)
        return profiles.change(self.root, json.dumps(raw).encode())

    def loss(self, tag=None):
        info = self.tg(71, "rq-menu", self.handle)
        code = "l" + (tag or self.tag)
        submit = (71, "rq-submit", self.handle, code + "." + info["revision"])
        rid = self.tg(*submit)["id"]
        with self.assertRaises(PermissionError):
            self.tg(*submit)
        return rid

    def decide(self, rid, token="", actor=43, worker=profiles):
        raw = dict(actor=actor, op="rq-apply", key=rid, arg=f"{BOT}:", confirm=token)
        return worker.change(self.root, json.dumps(raw).encode())

    def test_strict_scope_and_default_off(self):
        data = self.items()
        self.assertFalse(data["allowed"])
        self.assertFalse(data["items"][self.tag]["reset"])
        client = hub.load(self.portal.path)[self.key]
        for secret in (self.key, self.other, self.first, self.foreign, "device_id", "server-private",
                       "nonce", "digest", "boris", client["client_id"], client["devices"][self.first]["device_id"]):
            self.assertNotIn(secret, json.dumps(data))
        with self.assertRaises(PermissionError):
            self.reset()
        with self.assertRaises(PermissionError):
            self.tg(71, "hwid-on", self.key, self.tg(43, "status", self.key)["revision"])
        self.enable()
        self.portal.act("hwid-on", self.portal.b)
        token = self.reset()["confirm"]
        for kwargs in (dict(uid=72), dict(uid=43), dict(tag=self.foreign_tag), dict(handle=self.other),
                       dict(tag=self.extra), dict(tag=self.first), dict(tag=self.foreign),
                       dict(bot=9999), dict(uid=72, handle=self.other, tag=self.foreign_tag),
                       dict(handle=self.key), dict(tag="off"), dict(tag="bind"), dict(op="device-hwid")):
            with self.subTest(kwargs=kwargs), self.assertRaises((ValueError, PermissionError)):
                self.reset(token, **kwargs)
        with self.assertRaises(PermissionError):
            self.items(72, self.handle)
        self.run_cmd.assert_not_called()
        self.assertTrue(self.reset(token)["saved"])
        self.assertEqual(self.run_cmd.call_args.args[1], ["az-vless", "device-binding", "azd"+self.first, "reset"])

    def test_cancel_expiry_replacement_and_consent_revocation(self):
        self.enable()
        old = self.reset()["confirm"]
        new = self.reset()["confirm"]
        with self.assertRaises(PermissionError):
            self.reset(old)
        with self.assertRaises(PermissionError):
            self.tg(72, "hwid-cancel", self.handle, new)
        self.tg(71, "hwid-cancel", self.handle, new)
        with self.assertRaises(PermissionError):
            self.reset(new)
        token = self.reset()["confirm"]
        with patch("time.time", return_value=time.time()+121), self.assertRaises(PermissionError):
            self.reset(token)
        self.portal.act("hwid-off", self.key)
        self.enable()
        with self.assertRaises(PermissionError):
            self.reset(token)
        token = self.reset()["confirm"]
        self.portal.toggle("disable")
        self.portal.toggle()
        with self.assertRaises(PermissionError):
            self.reset(token)
        token = self.reset()["confirm"]
        self.portal.act("unlink", self.key)
        relink = self.portal.bind(self.key, 73)
        self.assertFalse(self.items(73, relink)["allowed"])
        with self.assertRaises(PermissionError):
            self.reset(token)
        self.run_cmd.assert_not_called()

    def test_daily_across_devices_and_relink_notifications_and_audit(self):
        self.enable()
        dispatch(self.root, 43, "set", ["hwid", False])
        before = json.loads(self.state.read_bytes())
        token = self.reset()["confirm"]
        self.reset(token)
        after = json.loads(self.state.read_bytes())
        after["users"]["azd"+self.first]["device_binding"] = before["users"]["azd"+self.first]["device_binding"]
        self.assertEqual(after, before)
        self.assertEqual(self.items()["items"][self.tag]["hwid"], "waiting")
        with self.assertRaises(PermissionError):
            self.reset(tag=self.extra)
        tasks = az_schedule.Schedules(self.root / "var/lib/az-hub-schedules")
        tasks.reconcile({42, 43, 44}, 42, {42})
        with tasks.connect() as db:
            self.assertEqual(db.execute("SELECT enabled FROM notice_options WHERE uid=43 AND kind='hwid'").fetchone()[0], 0)
        events = dispatch(self.root, 42, "clients", None)["events"]
        notices = [event for event in events if event[1] == "hwid"]
        self.assertEqual({e[0] for e in notices}, {42, 44})
        for uid, *event in notices:
            receipt = dispatch(self.root, uid, "take", event)
            self.assertEqual(receipt["key"], self.key)
            self.assertIn("anna", receipt["body"])
            self.assertIn("Phone <1>", receipt["body"])
            self.assertNotIn(token, receipt["body"])
            self.assertFalse(dispatch(self.root, uid, "take", event))
        actions = az_audit.page(self.root, 0)["rows"]
        self.assertEqual([r[1] for r in actions if r[2] == "Сброс HWID клиентом"], [71])
        self.assertNotIn(token, str(actions))
        self.portal.act("unlink", self.key)
        self.handle = self.portal.bind(self.key)
        self.enable()
        self.tag, self.extra = self.items()["items"]
        with patch("time.time", return_value=self.items()["until"] - 1), self.assertRaises(PermissionError):
            self.reset(tag=self.extra)
        with patch("time.time", return_value=self.items()["until"]):
            self.reset(self.reset(tag=self.extra)["confirm"], tag=self.extra)
        self.assertEqual(self.run_cmd.call_count, 2)

    def test_concurrent_click_and_lost_ack(self):
        self.enable()
        token = self.reset()["confirm"]
        def apply(_):
            try:
                return self.reset(token)["saved"]
            except PermissionError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(apply, range(4))), 1)
        self.run_cmd.assert_called_once()
        self.assertFalse(apply(None))

    def test_timeout_does_not_repeat_or_announce_success(self):
        self.enable()
        token = self.reset()["confirm"]
        self.run_cmd.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.reset(token)
        with self.assertRaises(PermissionError):
            self.reset(token)
        self.assertTrue(self.items()["uncertain"])
        self.assertFalse(dispatch(self.root, 42, "clients", None)["events"])
        self.run_cmd.assert_called_once()

    def test_closed_waiting_expired_unbound_and_changed_credentials(self):
        self.enable()
        token = self.reset()["confirm"]
        initial = self.state.read_bytes()
        for changed in (dict(device_binding={}), dict(device_binding=dict(nonce="a"*64)),
                        dict(device_binding=dict(nonce="a"*64, digest="c"*64)), dict(expires=100),
                        dict(az="different"), dict(quota=dict(limit=20, up=20))):
            state = json.loads(initial)
            state["users"]["azd"+self.first].update(changed)
            self.state.write_text(json.dumps(state))
            with self.subTest(case=changed), self.assertRaises(PermissionError):
                self.reset(token)
        self.state.write_bytes(initial)
        group = hub.load(self.portal.path)
        group[self.key]["access"] = dict(paused=True, until=0)
        hub.save(self.portal.path, group)
        self.assertFalse(self.items()["items"][self.tag]["reset"])
        self.assertTrue(self.items()["items"][self.tag]["report"])
        with self.assertRaises(PermissionError):
            self.reset()
        self.run_cmd.assert_not_called()

    def test_matrix_blocks_reset_on_disabled_vless_but_preserves_loss_report(self):
        self.enable()
        token = self.reset()["confirm"]
        groups = hub.load(self.portal.path)
        groups[self.key]["connections"] = {"vless": {"az": False, "vpn": False}}
        hub.save(self.portal.path, groups)
        device = self.items()["items"][self.tag]
        self.assertTrue(device["report"])
        self.assertFalse(device["reset"])
        with self.assertRaises(PermissionError):
            self.reset(token)
        self.run_cmd.assert_not_called()
        groups[self.key]["access"] = dict(paused=False, until=0, disabled_modes=["az", "vpn"])
        groups[self.key]["connections"] = {"vless": {"vpn": True}}
        hub.save(self.portal.path, groups)
        self.assertTrue(self.items()["items"][self.tag]["reset"])
        self.assertFalse(self.items(72, self.other)["items"][self.foreign_tag]["reset"])

    def test_loss_before_confirm_and_cancellation(self):
        self.enable()
        preview = self.reset()["confirm"]
        with self.assertRaises(PermissionError):
            self.loss(self.foreign_tag)
        with self.assertRaises(PermissionError):
            self.tg(72, "rq-menu", self.handle)
        rid = self.loss()
        self.assertTrue(self.items()["items"][self.tag]["lost"])
        self.assertEqual(self.items()["items"][self.tag]["pending_loss"], rid)
        self.assertFalse(self.items()["items"][self.tag]["reset"])
        with self.assertRaises(PermissionError):
            self.reset(preview)
        with self.assertRaises(PermissionError):
            self.decide(rid, actor=71)
        with self.assertRaises(PermissionError):
            self.decide(rid, worker=limits)
        with self.assertRaises(PermissionError):
            self.tg(72, "rq-cancel", rid)
        old = self.decide(rid)["confirm"]
        self.tg(71, "rq-cancel", rid)
        with self.assertRaises(PermissionError):
            self.decide(rid, old)
        self.assertTrue(self.items()["items"][self.tag]["reset"])
        with self.assertRaises(PermissionError):
            self.reset(preview)
        self.run_cmd.assert_not_called()

    def test_loss_without_reset_permission_revokes_only_reported_device(self):
        rid = self.loss()
        other = self.loss(self.extra)
        preview = self.decide(rid)
        self.assertIn("Phone <1>", preview["plan"]["title"])
        self.run_cmd.assert_not_called()
        result = self.decide(rid, preview["confirm"])
        self.assertTrue(result["revoked"])
        self.assertEqual(self.tg(71, "rq-result", rid)["state"], "done")
        self.assertEqual(self.tg(43, "rq-item", other)["state"], "pending")
        self.assertEqual(list(self.items()["items"]), [self.extra])
        self.assertEqual(list(self.items(72, self.other)["items"]), [self.foreign_tag])
        self.assertNotIn("azd"+self.first, json.loads(self.state.read_bytes())["users"])
        with self.assertRaises((ValueError, OSError)):
            self.decide(rid, preview["confirm"])
        self.run_cmd.assert_called_once()

    def test_lost_device_key_changed_while_waiting_for_approval(self):
        rid = self.loss()
        pending = self.decide(rid)
        groups = hub.load(self.portal.path)
        groups[self.key]["devices"][self.first]["device_id"] = hub.az_identity.new_id()
        hub.save(self.portal.path, groups)
        self.assertFalse(self.tg(43, "rq-item", rid)["valid"])
        with self.assertRaises(PermissionError):
            self.decide(rid, pending["confirm"])
        self.run_cmd.assert_not_called()

    def test_device_replaced_during_approval_is_never_revoked(self):
        rid = self.loss()
        token = self.decide(rid)["confirm"]
        writer = profiles.execute

        def replace_then_write(*args):
            # Same short ID, label and keys. Only the durable identity changed.
            groups = hub.load(self.portal.path)
            groups[self.key]["devices"][self.first]["device_id"] = hub.az_identity.new_id()
            hub.save(self.portal.path, groups)
            return writer(*args)

        with patch.object(profiles, "execute", side_effect=replace_then_write), self.assertRaises(PermissionError):
            self.decide(rid, token)
        self.assertEqual(self.tg(43, "rq-item", rid)["state"], "review")
        self.run_cmd.assert_not_called()

    def test_outstanding_loss_blocks_reset_when_device_keys_change(self):
        self.enable()
        rid = self.loss()
        # An admin added a second protocol after the report was filed.
        wg = self.root / "etc/amnezia/amneziawg/antizapret-awg.conf"
        wg.parent.mkdir(parents=True, exist_ok=True)
        wg.write_text(f"[Peer]\n# azd{self.first}\nPublicKey = AAA123\n")
        added = next(row["ref"] for row in hub.inspect(self.root)["records"]
                     if row["source"] == "awg2/antizapret")
        groups = hub.load(self.portal.path)
        groups[self.key]["refs"].append(added)
        groups[self.key]["devices"][self.first]["refs"].append(added)
        hub.save(self.portal.path, groups)
        self.assertEqual(self.items()["items"][self.tag]["pending_loss"], rid)
        self.assertFalse(self.tg(43, "rq-item", rid)["valid"])
        with self.assertRaises(PermissionError):
            self.reset()
        self.run_cmd.assert_not_called()


if __name__ == "__main__":
    unittest.main()
