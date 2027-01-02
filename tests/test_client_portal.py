"""Exercise the actual admin IPC decoder against disposable registry/ACL files."""
from base64 import b64decode, urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_bot_admin as worker
import az_bot_files
import az_bot_clients as portal
import az_clients as hub
import az_mt_delivery
import test_hub_share

BOT = 123456


def vless_fixture(root, name):
    """Same offline feed and JSON renderer as the actual VLESS service."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vless"))
    import feed
    import manage
    import profiles
    user = profiles.new_user()
    config = dict(version=1, host="vpn.example", sni="tls.example", port=38443, base="https://example.org/az",
                  fake="198.18.0.0/15", az="172.29.240.0/24", vpn="172.28.240.0/24", transit="192.168.240.0/30",
                  xhttp_port=24443, tls_port=8443, sid="a"*16, users={name: user})
    key = test_hub_share.ssl("genpkey", "-algorithm", "X25519", "-outform", "DER")
    public = test_hub_share.ssl("pkey", "-inform", "DER", "-pubout", "-outform", "DER", data=key)
    for field, raw in (("private", key), ("public", public)):
        config[field] = urlsafe_b64encode(raw[-32:]).decode().rstrip("=")
    directory = root / "etc/antizapret-vless"
    directory.mkdir(exist_ok=True)
    (directory / "state.json").write_text(json.dumps(config))
    (directory / "feed.json").write_bytes(manage.build(config, [config["fake"]], None, verify=False)[manage.FEED])
    return user, (feed, profiles)


def setup_server(root):
    env = root / worker.BASE / "bot.env"
    env.parent.mkdir(parents=True, exist_ok=True)
    env.write_text("AWG_BOT_ADMINS=42,43,44\nAWG_BOT_TOKEN=123456:offline\n")
    env.chmod(0o600)
    worker.store.write_json(env.parent / ".bot-superadmins.json", dict(owner=42, ids=[44]))
    wg = root / "etc/wireguard/antizapret.conf"
    wg.parent.mkdir(parents=True, exist_ok=True)
    wg.write_text("# Client = anna\n[Peer]\nPublicKey = AAA\n# Client = boris\n[Peer]\nPublicKey = BBB\n")
    return env, {c["name"]: c["id"] for c in hub.request(root, "list")["clients"]}


def dispatch(root, actor, op, value, token=""):
    return worker.respond(root, json.dumps(dict(actor=actor, op=op, value=value, token=token)).encode())


class ClientPortal(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env, keys = setup_server(self.root)
        self.a, self.b = keys["anna"], keys["boris"]
        self.path = self.root / hub.STORE
        self.db = self.root / "var/lib/az-hub-schedules/client-telegram.db"

    def tg(self, actor, op, key="", rev=""):
        return dispatch(self.root, actor, "tg-" + op, [BOT, key, rev])

    def toggle(self, op="enable"):
        self.tg(42, op, rev=self.tg(42, "settings")["revision"])

    def act(self, op, key, issuer=43):
        return self.tg(issuer, op, key, self.tg(issuer, "status", key)["revision"])

    def bind(self, key, who=71, issuer=43):
        link = self.act("invite", key, issuer)
        self.tg(who, "claim", link["invitation"])
        self.assertEqual(self.act("approve", key, issuer)["notify"], who)
        return next(v["handle"] for v in self.tg(who, "mine")["cards"]
                    if v["name"] == self.tg(issuer, "status", key)["name"])

    def test_mine_waits_for_reconciliation_without_replaying_mutations(self):
        self.toggle()
        handle = self.bind(self.a)
        fcntl = portal.fcntl
        with self.path.with_suffix(".lock").open("a") as busy:
            fcntl.flock(busy, fcntl.LOCK_EX)

            def finish(_):
                # The caller may not hold the first lock while waiting for the second.
                with self.path.with_suffix(".actions.lock").open("a") as first:
                    fcntl.flock(first, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(busy, fcntl.LOCK_UN)

            with patch.object(portal.time, "sleep", side_effect=finish) as wait:
                self.assertEqual(self.tg(71, "mine")["cards"][0]["handle"], handle)
                wait.assert_called_once()
            rev = self.tg(43, "status", self.a)["revision"]
            fcntl.flock(busy, fcntl.LOCK_EX)
            with patch.object(portal.time, "sleep", side_effect=AssertionError):
                with self.assertRaises(BlockingIOError):
                    self.tg(43, "unlink", self.a, rev)
        self.assertEqual(self.tg(71, "mine")["cards"][0]["handle"], handle)

    def test_uuid_upgrade_preserves_binding_and_pending_invitation_without_authorizing_ids(self):
        self.toggle()
        handle = self.bind(self.a)
        invite = self.act("invite", self.b)["invitation"]
        record = json.loads(self.path.read_bytes())
        record["groups"][self.a].pop("client_id")
        self.path.write_text(json.dumps(record))
        before = self.tg(71, "card", handle)
        identities = hub.identities(self.root)
        hub.save(self.path, hub.load(self.path))
        self.assertEqual(self.tg(71, "card", handle), before)
        self.assertEqual(self.tg(71, "mine")["cards"], [dict(name="anna", handle=handle)])
        self.assertNotIn("client_id", before)
        for value in (handle, identities["server_id"], identities["clients"][self.a]["client_id"]):
            with self.assertRaises(PermissionError):
                self.tg(72, "card", value)
        self.tg(72, "claim", invite)
        self.act("approve", self.b)
        self.assertEqual([c["name"] for c in self.tg(72, "mine")["cards"]], ["boris"])
        self.assertEqual(self.tg(71, "card", handle), before)

    def test_direct_id_is_card_scoped_single_use_and_starts_without_credentials(self):
        self.toggle()
        env = self.env.read_bytes()
        rev = self.tg(43, "status", self.a)["revision"]
        for value in ("0", "-71", "071", "@anna", str(BOT), str(2**52), "71:72"):
            with self.assertRaises(PermissionError):
                self.tg(43, "id-plan", self.a, rev + ":" + value)
        with self.assertRaises(PermissionError):
            self.tg(71, "id-plan", self.a, rev + ":71")
        ticket = self.tg(43, "id-plan", self.a, rev + ":71")["ticket"]
        self.assertFalse(self.tg(71, "mine")["cards"])
        for actor, key in ((44, self.a), (43, self.b), (71, self.a)):
            with self.assertRaises(PermissionError):
                self.tg(actor, "id-bind", key, ticket)
        self.assertEqual(self.tg(43, "id-bind", self.a, ticket), dict(saved=True, uid=71))
        with self.assertRaises(PermissionError):
            self.tg(43, "id-bind", self.a, ticket)
        info = self.tg(43, "status", self.a)
        self.assertFalse(any(info[k] for k in ("hwid_reset", "downloads", "allowed", "mtproxy", "follows_card")))
        with self.assertRaises(PermissionError):
            self.tg(43, "id-plan", self.a, info["revision"] + ":72")
        handle, = (c["handle"] for c in self.tg(71, "mine")["cards"])
        self.assertEqual(self.tg(71, "card", handle)["name"], "anna")
        for uid, op in ((72, "card"), (71, "files"), (71, "page")):
            with self.assertRaises(PermissionError):
                self.tg(uid, op, handle)
        self.act("unlink", self.a)
        with self.assertRaises(PermissionError):
            self.tg(71, "card", handle)
        self.assertEqual(self.env.read_bytes(), env)

    def test_direct_id_rejects_replaced_expired_and_competing_plans(self):
        self.toggle()
        rev = self.tg(43, "status", self.a)["revision"]
        def plan(uid):
            return self.tg(43, "id-plan", self.a, rev + ":" + str(uid))["ticket"]
        old, new = plan(71), plan(72)
        with self.assertRaises(PermissionError):
            self.tg(43, "id-bind", self.a, old)
        with patch.object(portal.time, "time", return_value=time.time() + 121):
            with self.assertRaises(PermissionError):
                self.tg(43, "id-bind", self.a, new)
        self.act("invite", self.a)
        with self.assertRaises(PermissionError):
            self.tg(43, "id-bind", self.a, new)
        with self.assertRaises(PermissionError):
            self.tg(43, "id-plan", self.a, self.tg(43, "status", self.a)["revision"] + ":72")
        self.act("cancel", self.a)
        self.assertFalse(self.tg(72, "mine")["cards"])
        current = plan(72)
        groups = hub.load(self.path)
        change = hub.request(self.root, "describe", self.a, "changed")
        hub.request(self.root, "describe", self.a, "changed", change["confirm"])
        self.assertNotEqual(groups, hub.load(self.path))
        with self.assertRaises(PermissionError):
            self.tg(43, "id-bind", self.a, current)

    def test_cli_visibility_does_not_create_or_modify_telegram_database(self):
        import az_console_card
        import az_bot_clients as portal
        import az_console_components as components
        with patch.object(components, "portal_installed", return_value=True):
            self.assertFalse(az_console_card.telegram_enabled(self.root))
            self.assertFalse(self.db.exists())
            self.toggle()
            before = self.db.read_bytes()
            # A writer can keep its reservation during a concurrent card read.
            with portal.database(self.root):
                self.assertTrue(az_console_card.telegram_enabled(self.root))
            self.assertEqual(self.db.read_bytes(), before)
            self.toggle("disable")
            self.assertFalse(az_console_card.telegram_enabled(self.root))
            self.db.chmod(0o644)
            with self.assertRaises(PermissionError):
                portal.console_enabled(self.root)
            self.assertFalse(az_console_card.telegram_enabled(self.root))
            self.assertEqual(self.db.stat().st_mode & 0o777, 0o644)

    def test_direct_id_console_cancel_bind_and_separate_access(self):
        import az_console as ui
        import az_console_card
        self.toggle()
        with patch.object(ui, "terminal", return_value=False), patch("builtins.print"):
            with patch("builtins.input", side_effect=["1", "44", "0", "0"]):
                az_console_card.telegram_binding(self.root, self.b)
            self.assertNotIn("uid", self.tg(43, "status", self.b))
            with patch("builtins.input", side_effect=["1", "44", "1", "0"]):
                az_console_card.telegram_binding(self.root, self.b)
            self.assertEqual(self.tg(44, "mine")["cards"][0]["name"], "boris")
            self.assertFalse(self.tg(43, "status", self.b)["follows_card"])
            with patch("builtins.input", side_effect=["1", "1", "0"]):
                az_console_card.telegram_binding(self.root, self.b)
            self.assertTrue(self.tg(43, "status", self.b)["follows_card"])
        self.assertEqual(worker.store.configured_ids(self.env.parent), [42, 43, 44])

    def test_owner_switch_closed_by_default_and_no_role_changes(self):
        before = self.env.read_bytes()
        self.assertFalse(self.tg(42, "settings")["enabled"])
        self.assertFalse(self.tg(43, "status", self.a)["enabled"])
        self.assertEqual(self.tg(72, "mine")["cards"], [])
        revision = self.tg(42, "settings")["revision"]
        for actor in (43, 44, 71):
            with self.assertRaises(PermissionError):
                self.tg(actor, "enable", rev=revision)
        self.toggle()
        key = self.bind(self.a, who=43, issuer=44)
        self.assertEqual(self.tg(43, "card", key)["name"], "anna")
        self.assertEqual(self.env.read_bytes(), before)
        self.assertEqual(worker.store.configured_ids(self.env.parent), [42, 43, 44])
        for op in ("invite", "approve", "unlink", "allow", "cancel", "deny", "status"):
            with self.assertRaises(PermissionError):
                self.tg(71, op, self.a, "" if op == "status" else "0" * 20)
        with self.assertRaises(PermissionError):
            dispatch(self.root, 71, "history", 0)
        invite = self.act("invite", self.b)
        self.toggle("disable")
        with self.assertRaises(PermissionError):
            self.tg(43, "card", key)
        self.toggle()
        with self.assertRaises(PermissionError):
            self.tg(72, "claim", invite["invitation"])
        self.assertEqual(self.tg(43, "card", key)["name"], "anna")

    def test_claim_once_parallel_no_disclosure_until_issuer_approves(self):
        self.toggle()
        link = self.act("invite", self.a)["invitation"]
        self.assertRegex(link, r"^[A-Za-z0-9_-]{32}$")
        self.assertNotIn(link.encode(), self.db.read_bytes())
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)

        def claim(uid):
            try:
                self.tg(uid, "claim", link)
                return uid
            except PermissionError:
                return None

        with ThreadPoolExecutor(4) as pool:
            winners = [v for v in pool.map(claim, [71, 72, 73, 71]) if v]
        self.assertEqual(len(winners), 1)
        uid = winners[0]
        waiting = self.tg(uid, "mine")
        self.assertEqual(set(waiting), {"cards", "waiting", "stamp"})
        self.assertTrue(waiting["waiting"])
        self.assertEqual(waiting["cards"], [])
        self.assertEqual(self.tg(74, "mine"), {"cards": []})
        with self.assertRaises(PermissionError):
            self.tg(uid, "card", self.a)
        self.assertIsNone(claim(uid))
        self.assertEqual(self.tg(43, "status", self.a)["candidate"], uid)
        with self.assertRaises(PermissionError):
            self.act("approve", self.a, issuer=42)
        rev = self.tg(43, "status", self.a)["revision"]
        self.tg(43, "approve", self.a, rev)
        with self.assertRaises(PermissionError):
            self.tg(43, "approve", self.a, rev)
        with self.assertRaises(PermissionError):
            self.act("invite", self.a)
        self.assertEqual(self.tg(uid, "mine")["cards"][0]["name"], "anna")
        self.assertNotIn(link.encode(), (self.root / "var/lib/az-hub-audit/actions.db").read_bytes())

    def test_cancel_expire_role_regrant_and_profile_change(self):
        self.toggle()
        invite = self.act("invite", self.a)
        self.act("cancel", self.a)
        with self.assertRaises(PermissionError):
            self.tg(71, "claim", invite["invitation"])
        invite = self.act("invite", self.a)
        with patch.object(time, "time", return_value=invite["expires"]):
            with self.assertRaises(PermissionError):
                self.tg(71, "claim", invite["invitation"])
            self.assertNotIn("issuer", self.tg(43, "status", self.a))
        for change in ("revoke", "merge"):
            invite = self.act("invite", self.a)
            self.tg(71, "claim", invite["invitation"])
            old = self.tg(43, "status", self.a)["revision"]
            if change == "revoke":
                original = self.env.read_text()
                self.env.write_text(original.replace(",43,", ","))
                with self.assertRaises(PermissionError):
                    self.tg(43, "approve", self.a, old)
                self.env.write_text(original)
            else:
                plan = hub.request(self.root, "merge", self.a, self.b)
                hub.request(self.root, "merge", self.a, self.b, plan["confirm"])
            with self.assertRaises(PermissionError):
                self.tg(43, "approve", self.a, old)
            self.assertNotIn("issuer", self.tg(43, "status", self.a))
            self.assertFalse(self.tg(71, "mine")["cards"])

    def test_switcher_counts_only_cards_visible_in_my(self):
        self.toggle()
        anna = self.bind(self.a)
        boris = self.bind(self.b)
        cards = self.tg(71, "mine")["cards"]
        self.assertEqual(len(cards), 2)
        for i, row in enumerate(cards):
            self.assertEqual(self.tg(71, "card", row["handle"])["menu_index"], i)
        # A binding survives a temporarily missing peer, but /my omits its empty card.
        path = self.root / "etc/wireguard/antizapret.conf"
        original = path.read_text()
        path.write_text(original.split("# Client = boris")[0])
        self.assertEqual([r["handle"] for r in self.tg(71, "mine")["cards"]], [anna])
        self.assertNotIn("menu_index", self.tg(71, "card", anna))
        with self.assertRaises(PermissionError):
            self.tg(71, "card", boris)
        path.write_text(original)
        self.assertEqual(self.tg(71, "mine")["cards"], cards)

    def test_personal_view_and_revoke_old_buttons_after_restore_rebind_merge(self):
        self.toggle()
        a = self.bind(self.a)
        b = self.bind(self.b, 72)
        before = self.path.read_bytes()
        self.assertEqual([v["name"] for v in self.tg(71, "mine")["cards"]], ["anna"])
        for uid, key in ((71, b), (72, a), (42, a), (71, self.b), (72, self.a), (73, a)):
            for op in ("card", "page"):
                with self.assertRaises(PermissionError):
                    self.tg(uid, op, key)
        self.act("unlink", self.a)
        self.path.write_bytes(before)
        self.assertFalse(self.tg(71, "mine")["cards"])
        replacement = self.bind(self.a, 72)
        self.assertNotEqual(a, replacement)
        self.assertEqual(len(self.tg(72, "mine")["cards"]), 2)
        with self.assertRaises(PermissionError):
            self.tg(71, "card", a)
        plan = hub.request(self.root, "merge", self.a, self.b)
        hub.request(self.root, "merge", self.a, self.b, plan["confirm"])
        self.assertFalse(self.tg(72, "mine")["cards"])
        for key in (b, replacement):
            with self.assertRaises(PermissionError):
                self.tg(72, "card", key)

    def test_expiry_after_claim_and_lost_issuer_during_commit(self):
        self.toggle()
        invite = self.act("invite", self.a)
        self.tg(71, "claim", invite["invitation"])
        rev = self.tg(43, "status", self.a)["revision"]
        with patch.object(portal.time, "time", return_value=invite["expires"]):
            with self.assertRaises(PermissionError):
                self.tg(43, "approve", self.a, rev)
            self.assertFalse(self.tg(71, "mine")["cards"])
        self.assertNotIn("candidate", self.tg(43, "status", self.a))
        invite = self.act("invite", self.a)
        self.tg(71, "claim", invite["invitation"])
        save = hub.save

        def revoke(path, data):
            save(path, data)
            self.env.write_text(self.env.read_text().replace(",43,", ","))

        with patch.object(hub, "save", side_effect=revoke), self.assertRaises(PermissionError):
            self.act("approve", self.a)
        self.assertNotIn("candidate", self.tg(42, "status", self.a))
        self.assertFalse(self.tg(71, "mine")["cards"])
        with self.assertRaises(PermissionError):
            self.act("invite", self.a, issuer=43)
        self.bind(self.a, who=72, issuer=42)
        self.assertFalse(self.tg(71, "mine")["cards"])

    def test_recycled_name_and_split_do_not_inherit_grants(self):
        self.toggle()
        plan = hub.request(self.root, "merge", self.a, self.b)
        hub.request(self.root, "merge", self.a, self.b, plan["confirm"])
        handle = self.bind(self.a)
        ref = hub.load(self.path)[self.a]["refs"][1]
        plan = hub.request(self.root, "detach", self.a, ref)
        hub.request(self.root, "detach", self.a, ref, plan["confirm"])
        with self.assertRaises(PermissionError):
            self.tg(71, "card", handle)
        self.bind(self.a, who=72)
        wg = self.root / "etc/wireguard/antizapret.conf"
        wg.write_text(wg.read_text().replace("AAA", "CCC"))
        self.assertFalse(self.tg(72, "mine")["cards"])
        self.assertFalse(self.tg(71, "mine")["cards"])

    def test_vless_quota_and_hidden_credentials(self):
        state = self.root / "etc/antizapret-vless/state.json"
        state.parent.mkdir(parents=True)
        state.write_text(json.dumps(dict(users={"solo": dict(az="private-uuid", vpn="other-uuid",
                         expires=2000000000, quota=dict(limit=300, up=200, down=100))})))
        self.toggle()
        key = next(c["id"] for c in hub.request(self.root, "list")["clients"] if c["name"] == "solo")
        handle = self.bind(key)
        view = self.tg(71, "card", handle)
        profile, = view["profiles"]
        self.assertTrue(profile["exhausted"])
        self.assertEqual(profile["modes"], ["az", "vpn"])
        self.assertNotIn("uuid", json.dumps(view))
        self.assertNotIn("traffic_id", json.dumps(view))

    def test_only_safe_fields_for_own_card_and_traffic(self):
        self.toggle()
        handle = self.bind(self.a)
        groups = hub.load(self.path)
        groups[self.a].update(description="private-note", access=dict(paused=False, until=2000000000),
                              speed=dict(down=20, up=5), device_limit=2,
                              devices={"a"*12: dict(label="phone", refs=[])},
                              budget=dict(limit=10000, used=2400, marks={}, vless={}))
        hub.save(self.path, groups)
        with closing(sqlite3.connect(self.env.parent / "stats.db")) as db, db:
            db.execute("CREATE TABLE totals(pubkey TEXT,rx_life,tx_life,last_handshake,endpoint)")
            db.execute("INSERT INTO totals VALUES('AAA',100,2300,42,'192.0.2.1:42')")
            db.execute("INSERT INTO totals VALUES('BBB',91000,92000,42,'192.0.2.2:42')")
        data = self.tg(71, "card", handle)
        self.assertEqual(data["devices"], ["phone"])
        self.assertEqual(data["traffic"], dict(down=2300, up=100))
        self.assertEqual(data["budget"]["used"], 2400)
        import az_access
        with patch.object(az_access, "status", return_value={"quota_checked": 1773332211,
                                                             "access_warning": "private-note"}) as meter:
            checked = self.tg(71, "card", handle)
        self.assertEqual(meter.call_args.args[1], self.a)
        self.assertEqual(checked.pop("quota_checked"), 1773332211)
        self.assertEqual(checked, data)
        self.assertEqual(data["speed"], dict(down=20, up=5))
        self.assertEqual(data["profiles"][0]["modes"], ["az"])
        for field in ("private-note", "192.0.2.", "AAA", "BBB", "boris", "marks", "issuer", "ref", "token"):
            self.assertNotIn(field, json.dumps(data))

    def file_fixture(self):
        # Use the same on-disk fixture and credential checks as public HTTPS.
        fixture = test_hub_share.Grants()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.root = fixture.root
        self.env = self.root / worker.BASE / "bot.env"
        self.env.parent.mkdir(parents=True, exist_ok=True)
        self.env.write_text("AWG_BOT_ADMINS=42,43\nAWG_BOT_TOKEN=123456:offline\n")
        self.env.chmod(0o600)
        self.toggle()
        key = fixture.id
        handle = self.bind(key)
        return fixture, key, handle

    def test_files_are_per_binding_and_have_no_implicit_page_or_publication(self):
        fixture, key, handle = self.file_fixture()
        info = self.tg(43, "grants", key)
        option, = info["options"]
        self.assertEqual(info["defaults"][option], ["alex", "vanilla"])
        self.assertFalse(info["selected"])
        command = info["revision"] + ":" + option
        for user, action, target, arg in [(71, "grants", key, ""), (71, "grant", key, command),
                                         (71, "files", handle, ""), (43, "grant", key, command + ":" + option),
                                         (43, "grant", key, info["revision"] + ":" + "f"*20)]:
            with self.assertRaises(PermissionError):
                self.tg(user, action, target, arg)
        self.assertEqual(self.tg(43, "grant", key, command)["count"], 1)
        self.assertFalse(self.tg(71, "card", handle)["page"])
        self.assertFalse(fixture.call("options")["shared"])
        fid, = self.tg(71, "files", handle)["files"]
        data = self.tg(71, "file", handle, fid)
        self.assertEqual(b64decode(data["content"]), fixture.raw.encode())
        self.assertNotIn(data["content"], json.dumps(self.tg(71, "card", handle)))
        self.assertNotIn(data["content"].encode(), (self.root / "var/lib/az-hub-schedules/client-telegram.db").read_bytes())
        for user, action, target, arg in [(71, "page", handle, ""), (72, "file", handle, fid),
                                         (71, "file", handle, option), (43, "grant", key, command)]:
            with self.assertRaises(PermissionError):
                self.tg(user, action, target, arg)
        fixture.apply("access", "pause")
        self.assertFalse(self.tg(71, "card", handle)["downloads"])
        with self.assertRaises(PermissionError):
            self.tg(71, "file", handle, fid)
        fixture.apply("access", "resume")
        self.act("unlink", key)
        other = self.bind(key)
        for old in (other, handle):
            with self.assertRaises(PermissionError):
                self.tg(71, "file", old, fid)
        self.assertFalse(self.tg(43, "grants", key)["stored"])

    def test_visible_delivery_uses_current_grants_without_issuing_or_exposing_secrets(self):
        fixture, key, handle = self.file_fixture()
        def preview():
            data = self.tg(43, "status", key, "preview")
            self.assertEqual(set(data), {"enabled", "visible"})
            self.assertNotIn(handle, str(data))
            self.assertNotIn(fixture.pub, str(data))
            return "\n".join(data["visible"])
        for user in (71, 72):
            with self.assertRaises(PermissionError):
                self.tg(user, "status", key, "preview")
        self.assertIn("Скачивание файлов · нет", preview())
        self.assertFalse(fixture.call("options")["shared"])
        token = fixture.issue()
        self.assertIn("Страница подключения · нет", preview())
        self.act("allow", key)
        grants = self.tg(43, "grants", key)
        self.tg(43, "grant", key, grants["revision"] + ":" + next(iter(grants["options"])))
        link = self.tg(71, "page", handle)["url"]
        before = self.tg(43, "status", key)
        text = preview()
        self.assertIn("Страница подключения · доступна", text)
        self.assertNotIn(token, text)
        self.assertNotIn(link, text)
        self.assertIn(next(iter(self.tg(71, "files", handle)["files"].values())), text)
        self.assertEqual(self.tg(43, "status", key), before)
        self.assertEqual(self.tg(71, "page", handle)["url"], link)
        fixture.apply("access", "pause")
        self.assertEqual(preview(), "Доступ приостановлен.")
        self.act("unlink", key)
        self.assertEqual(preview(), "Нет привязанного аккаунта.")

    def test_follow_requires_exact_binding_and_preview_and_preserves_a_narrow_page(self):
        fixture, key, handle = self.file_fixture()
        token = fixture.issue()
        self.act("allow", key)
        old_grants = self.tg(43, "grants", key)
        event = old_grants["revision"] + ":" + next(iter(old_grants["options"]))
        self.tg(43, "grant", key, event)
        previous, = self.tg(71, "files", handle)["files"]
        url = self.tg(71, "page", handle)["url"]
        preview = self.tg(43, "status", key)
        self.assertTrue(preview["can_follow"] and preview["sync_required"] and preview["legacy_access"])
        self.assertIn(".conf", str(preview["access_summary"]))
        self.assertNotIn(token, str(preview))
        self.assertNotIn(fixture.pub, str(preview))
        ref = fixture.call("show")["profiles"][0]["ref"]
        fixture.apply("wg-policy", ref + ":wg:off")
        with self.assertRaises(PermissionError):
            self.tg(43, "follow", key, preview["revision"])
        fixture.apply("wg-policy", ref + ":wg:on")
        preview = self.tg(43, "status", key)
        self.assertTrue(self.tg(43, "follow", key, preview["revision"])["saved"])
        self.assertTrue(self.tg(43, "status", key)["follows_card"])
        self.assertFalse(self.tg(71, "card", handle)["page"])
        self.assertTrue(fixture.get(token))
        for actor, op, target, arg in ((43, "follow", key, preview["revision"]),
                                       (71, "page", handle, ""), (71, "file", handle, previous),
                                       (43, "grant", key, event), (43, "grants", key, "")):
            with self.assertRaises(PermissionError):
                self.tg(actor, op, target, arg)
        for action in ("allow", "deny"):
            with self.assertRaises(PermissionError):
                self.act(action, key)
        fixture.apply("share-keep", "card")
        self.assertEqual(self.tg(71, "page", handle)["url"], url)
        fid, = self.tg(71, "files", handle)["files"]
        self.assertEqual(b64decode(self.tg(71, "file", handle, fid)["content"]), fixture.raw.encode())
        with self.assertRaises(PermissionError):
            self.tg(72, "file", handle, fid)
        self.act("unfollow", key)
        self.assertFalse(self.tg(71, "card", handle)["page"])
        self.assertFalse(self.tg(71, "card", handle).get("downloads"))
        with self.assertRaises(PermissionError):
            self.act("allow", key)
        self.act("follow", key)
        with self.assertRaises(PermissionError):
            self.tg(71, "file", handle, fid)
        self.assertEqual(self.tg(71, "page", handle)["url"], url)
        fixture.apply("wg-policy", ref + ":wg:off")
        self.assertFalse(self.tg(71, "card", handle)["downloads"])
        self.assertEqual(fixture.wg.read_text(), fixture.raw)

    def test_approve_follow_consent_is_bound_to_candidate_and_resets_on_relink(self):
        fixture, key, _ = self.file_fixture()
        self.act("unlink", key)
        self.tg(72, "claim", self.act("invite", key)["invitation"])
        old = self.tg(43, "status", key)
        self.assertEqual(old["candidate"], 72)
        with self.assertRaises(PermissionError):
            self.act("approve-follow", key, issuer=42)
        self.act("cancel", key)
        self.tg(73, "claim", self.act("invite", key)["invitation"])
        with self.assertRaises(PermissionError):
            self.tg(43, "approve-follow", key, old["revision"])
        self.assertEqual(self.act("approve-follow", key)["notify"], 73)
        handle = self.tg(73, "mine")["cards"][0]["handle"]
        self.assertTrue(self.tg(73, "card", handle)["downloads"])
        self.assertFalse(self.tg(73, "card", handle)["page"])
        fixture.issue("card")
        self.assertTrue(self.tg(73, "card", handle)["page"])
        fid, = self.tg(73, "files", handle)["files"]
        portal.pause_after_rollback(self.root)
        with self.assertRaises(PermissionError):
            self.tg(73, "page", handle)
        self.toggle()
        with self.assertRaises(PermissionError):
            self.tg(73, "file", handle, fid)
        self.assertTrue(self.tg(73, "card", handle)["downloads"])
        previous = self.tg(43, "status", key)["revision"]
        self.act("unlink", key)
        new = self.bind(key, who=72)
        self.assertFalse(self.tg(72, "card", new).get("downloads"))
        self.assertFalse(self.tg(72, "card", new)["page"])
        with self.assertRaises(PermissionError):
            self.tg(43, "follow", key, previous)
        with self.assertRaises(PermissionError):
            self.tg(73, "files", handle)

    def test_cli_proxy_grant_reaches_only_the_current_telegram_binding(self):
        import test_mt_users
        fixture = test_mt_users.Users()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.root = fixture.root
        env = self.root / worker.BASE / "bot.env"
        env.write_text(env.read_text() + "AWG_BOT_TOKEN=123456:offline\n")
        self.toggle()
        handle = self.bind(fixture.key)
        old = self.tg(42, "status", fixture.key)["revision"]
        binding = fixture.apply("create")["binding"]
        link = fixture.cli("link", binding)["link"]
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))
        self.assertTrue(self.tg(43, "status", fixture.key)["manager_required"])
        with self.assertRaises(PermissionError):
            self.act("follow", fixture.key)
        with self.assertRaises(PermissionError):
            self.tg(42, "follow", fixture.key, old)
        # A manager can lose their role between preview and the final check.
        revision = self.tg(42, "status", fixture.key)["revision"]
        authority = portal.manager(self.root, 42)
        with patch.object(portal, "manager", side_effect=[authority, PermissionError()]):
            with self.assertRaises(PermissionError):
                self.tg(42, "follow", fixture.key, revision)
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))
        with patch.object(az_mt_delivery, "card_access", side_effect=ValueError("pending")):
            status = self.tg(43, "status", fixture.key)
            self.assertTrue(status["access_unavailable"])
            with self.assertRaises(PermissionError):
                self.tg(43, "follow", fixture.key, status["revision"])
        self.act("follow", fixture.key, issuer=42)
        # A portal read needs neither the Telemt HTTP API nor network privileges.
        with patch.object(az_mt_delivery.engine, "users", side_effect=AssertionError):
            ticket = self.tg(71, "card", handle)["mtproxy"]
            data = self.tg(71, "mt", handle, ticket)
            self.assertEqual((data["link"], data["name"]), (link, "alice"))
        with self.assertRaises(PermissionError):
            self.tg(72, "mt", handle, ticket)
        fixture.apply("card-off", binding)
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))
        fixture.apply("card-on", binding)
        with self.assertRaises(PermissionError):
            self.tg(71, "mt", handle, ticket)
        self.act("unlink", fixture.key)
        self.assertFalse({"menu-on", "menu-off"}.intersection(fixture.cli()["actions"]))
        self.tg(72, "claim", self.act("invite", fixture.key)["invitation"])
        with self.assertRaises(PermissionError):
            self.act("approve-follow", fixture.key)
        self.assertFalse(self.tg(72, "mine")["cards"])
        self.act("cancel", fixture.key)
        replacement = self.bind(fixture.key, who=72)
        self.assertNotIn("mtproxy", self.tg(72, "card", replacement))
        self.act("follow", fixture.key, issuer=42)
        new_ticket = self.tg(72, "card", replacement)["mtproxy"]
        self.assertEqual(self.tg(72, "mt", replacement, new_ticket)["link"], link)
        fixture.apply("disable", binding)
        with self.assertRaises(PermissionError):
            self.tg(72, "mt", replacement, new_ticket)
        self.assertNotIn("mtproxy", self.tg(72, "card", replacement))

    def test_legacy_proxy_grants_are_not_silently_unified_or_reactivated(self):
        import test_mt_users
        fixture = test_mt_users.Users()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.root = fixture.root
        grant = fixture.page_fixture()
        env = self.root / worker.BASE / "bot.env"
        env.write_text(env.read_text() + "AWG_BOT_TOKEN=123456:offline\n")
        self.toggle()
        handle = self.bind(fixture.key)
        url = grant.issue()
        binding = fixture.apply("create")["binding"]
        link = fixture.cli("link", binding)
        fixture.legacy("page-on", url)
        self.assertEqual(grant.page(url)["mtproxy"], link)
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))
        with self.assertRaises(PermissionError):
            self.act("allow", fixture.key)
        fixture.legacy("menu-on", handle)
        self.assertTrue(self.tg(43, "status", fixture.key)["mtproxy"])
        with patch("az_mt_delivery.card_access", side_effect=ValueError("pending")):
            pending = self.tg(43, "status", fixture.key)
            self.assertTrue(pending["access_unavailable"] and pending["legacy_access"])
            self.assertFalse(pending["can_follow"])
        card = self.tg(71, "card", handle)
        self.assertFalse(card["page"])
        self.assertFalse(card.get("downloads"))
        ticket = card["mtproxy"]
        self.assertEqual(self.tg(71, "mt", handle, ticket)["link"], link["link"])
        self.act("unfollow", fixture.key)
        self.assertEqual(grant.page(url)["mtproxy"], link)
        with self.assertRaises(PermissionError):
            self.tg(71, "mt", handle, ticket)
        self.act("follow", fixture.key, issuer=42)
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))
        fixture.apply("card-on", binding)
        grant.apply("share-keep", "card")
        preview = self.tg(42, "status", fixture.key)["access_summary"]
        self.assertEqual(sum("Прокси для Telegram" in label for label in preview), 1)
        card = self.tg(71, "card", handle)
        self.assertTrue(card["page"] and card["mtproxy"] and card["downloads"])
        self.assertEqual(grant.page(url)["mtproxy"], link)
        self.assertEqual(self.tg(71, "mt", handle, card["mtproxy"])["link"], link["link"])
        fixture.apply("card-off", binding)
        self.assertNotIn("mtproxy", grant.page(url))
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))

    def proxy_fixture(self, *, mixed=False, docker=False):
        import test_mt_users
        if docker:
            import test_mt_external
            fixture = test_mt_external.Docker()
        else:
            fixture = test_mt_users.Users()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        if docker:
            fixture.adopt()
        self.root = fixture.root
        grant = test_mt_users.Users.page_fixture(fixture, standalone=True)
        key = fixture.key
        if mixed:
            _, renderer = vless_fixture(self.root, "second")
            self.enterContext(patch.object(az_bot_files, "renderer", return_value=renderer))
            other = next(c["id"] for c in grant.cards() if c["name"] == "second")
            grant.apply("merge", other)
        env = self.root / worker.BASE / "bot.env"
        env.write_text(env.read_text() + "AWG_BOT_TOKEN=123456:offline\n")
        self.toggle()
        handle = self.bind(key)
        token = grant.issue("card")
        self.act("follow", key, issuer=42)
        binding = fixture.apply("create")["binding"]
        link = fixture.cli("link", binding)
        return fixture, grant, handle, token, binding, link

    def test_docker_preserves_previous_page_and_menu_grants_without_docker_access(self):
        import az_share
        fixture, _, handle, token, binding, link = self.proxy_fixture(docker=True)
        def page():
            return json.loads(az_share.resolve(self.root, token, standalone=True)[1])
        def verify_delivery():
            with patch("az_mtproxyl._query", side_effect=AssertionError("unexpected runtime probe")):
                self.assertEqual(page()["mtproxy"], link)
                ticket = self.tg(71, "card", handle)["mtproxy"]
                self.assertEqual(self.tg(71, "mt", handle, ticket)["link"], link["link"])
                with self.assertRaises(PermissionError):
                    self.tg(72, "mt", handle, ticket)
        verify_delivery()
        fixture.apply("disable", binding)
        self.assertNotIn("mtproxy", page())
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))
        fixture.apply("enable", binding)
        verify_delivery()
        fixture.apply("card-off", binding)
        self.assertNotIn("mtproxy", page())
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))

    def test_proxy_survives_vless_publish_without_bypassing_other_grants(self):
        import az_incy
        import az_share
        fixture, grant, handle, token, binding, link = self.proxy_fixture(mixed=True)
        issued = hub.load(self.root / hub.STORE)[fixture.key]["share"]
        self.assertIn("vless", {item["fmt"] for item in issued["items"]})
        button = self.tg(71, "card", handle)["mtproxy"]
        revision = grant.call("show")["connections"]["revision"]
        # Both modes are revoked. No part of the old VLESS grant may appear.
        grant.apply("access", f"matrix:{revision}:vless.az.off,vless.vpn.off")
        pending = self.root / "etc/antizapret-vless/pending.json"
        pending.write_bytes(pending.with_name("state.json").read_bytes())
        page = json.loads(az_share.resolve(self.root, token, standalone=True)[1])
        # The old, broader VLESS bundle must not leak its name or credentials.
        self.assertEqual(page["mtproxy"], dict(name="alex", link=link["link"]))
        self.assertNotIn("second", json.dumps(page))
        card = self.tg(71, "card", handle)
        self.assertTrue(card["page"])
        self.assertEqual(card["mtproxy"], button)
        self.assertEqual(self.tg(71, "mt", handle, button)["link"], link["link"])
        self.assertEqual(az_share.resolve(self.root, az_incy.token(issued), standalone=True), ("retry", b""))
        with self.assertRaises(PermissionError):
            az_bot_files.vless_data(self.root)
        grant.apply("access", "pause")
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))
        with self.assertRaises(PermissionError):
            self.tg(71, "mt", handle, button)
        with self.assertRaises(ValueError):
            az_share.resolve(self.root, token, standalone=True)
        pending.unlink()
        grant.apply("access", "resume")
        self.assertEqual(fixture.cli("link", binding), link)

    def test_proxy_remains_while_last_vless_bundle_is_being_narrowed(self):
        import az_share
        _, grant, handle, token, _, link = self.proxy_fixture(mixed=True)

        def change(action):
            revision = grant.call("show")["connections"]["revision"]
            grant.apply("access", f"matrix:{revision}:{action}")

        def page():
            return json.loads(az_share.resolve(self.root, token, standalone=True)[1])

        change("wg.az.off")
        original_bundle, = page()["bundles"]
        self.assertEqual({r[2] for r in original_bundle["choices"]}, {"az", "vpn", "both"})
        change("vless.vpn.off")
        directory = self.root / "etc/antizapret-vless"
        pending = directory / "pending.json"
        feed = directory / "feed.json"
        original = feed.read_bytes()
        for publishing in (False, True):
            if publishing:
                pending.touch()
            result = page()
            # A dual-mode feed already contains single-mode credentials.
            # Only the existing AntiZapret subset may survive before republish.
            narrow, = result["bundles"]
            for field in ("choices", "combined"):
                allowed = [r for r in original_bundle[field] if r[2] == "az"]
                self.assertTrue(allowed)
                self.assertEqual(narrow[field], allowed)
            files = {k: v for k, v in original_bundle["files"].items() if k.endswith("-az")}
            self.assertTrue(files)
            self.assertEqual(narrow["files"], files)
            self.assertTrue(all(set(v) == {"az"} for v in files.values()))
            self.assertEqual({o["mode"] for o in result["guide"] if o["proto"] == "vless"}, {"az"})
            self.assertNotIn("incy", result)
            self.assertEqual(result["mtproxy"], dict(name="second", link=link["link"]))
            self.assertTrue(self.tg(71, "card", handle)["page"])
            summary = grant.call("options")["summary"]
            self.assertEqual(len(summary), 2)
            self.assertIn(az_share.PROXY_LABEL, summary)
            self.assertTrue(any(label.startswith("second · VLESS · AntiZapret · ") for label in summary))
        feed.write_text("{}")
        self.assertIsNone(az_share.resolve(self.root, token, standalone=True))
        feed.write_bytes(original)
        import manage
        config = json.loads((directory / "state.json").read_bytes())
        manage.project_access(config, self.root / hub.STORE)
        (directory / "state.json").write_text(json.dumps(config))
        feed.write_bytes(manage.build(config, [config["fake"]], None, verify=False)[manage.FEED])
        pending.unlink()
        result = page()
        self.assertEqual(result["mtproxy"]["link"], link["link"])
        bundle, = result["bundles"]
        self.assertEqual({row[2] for row in bundle["choices"]+bundle["combined"]}, {"az"})

    def test_proxy_remains_when_vless_resumes_from_no_published_modes(self):
        import az_incy
        import az_share
        fixture, grant, handle, token, binding, link = self.proxy_fixture(mixed=True)
        import manage
        directory = self.root / "etc/antizapret-vless"
        state, feed, pending = (directory / name for name in ("state.json", "feed.json", "pending.json"))
        path = self.root / hub.STORE
        issued = hub.load(path)[fixture.key]["share"]

        def change(action):
            revision = grant.call("show")["connections"]["revision"]
            grant.apply("access", f"matrix:{revision}:{action}")

        def page():
            return az_share.resolve(self.root, token, standalone=True)

        def proxy_only():
            result = json.loads(page()[1])
            self.assertEqual(result["bundles"], [])
            self.assertEqual(result["mtproxy"], dict(link, only=True))
            self.assertNotIn("incy", result)
            self.assertNotIn("vless", json.dumps(result).lower())
            self.assertTrue(self.tg(71, "card", handle)["page"])
            self.assertTrue(self.tg(71, "page", handle)["url"].endswith("/" + token))
            self.assertEqual(grant.call("options")["summary"], [az_share.PROXY_LABEL])
            self.assertIn(az_share.resolve(self.root, az_incy.token(issued), standalone=True),
                          (None, ("retry", b"")))

        change("wg.az.off,vless.az.off,vless.vpn.off")
        config = json.loads(state.read_bytes())
        manage.project_access(config, path)
        state.write_text(json.dumps(config))
        feed.write_bytes(manage.build(config, [config["fake"]], None, verify=False)[manage.FEED])
        self.assertNotIn("pages", json.loads(feed.read_bytes()))
        proxy_only()
        change("vless.az.on")
        proxy_only()
        change("vless.vpn.on")
        proxy_only()
        fixture.apply("card-off", binding)
        self.assertIsNone(page())
        fixture.apply("card-on", binding)
        proxy_only()
        # A rotated VLESS page or an unreadable export is not a transition.
        original = state.read_bytes()
        rotated = json.loads(original)
        rotated["users"]["second"]["token"] = "e" * 64
        state.write_text(json.dumps(rotated))
        self.assertIsNone(page())
        state.write_bytes(original)
        inactive = feed.read_bytes()
        feed.write_text("{")
        self.assertIsNone(page())
        feed.write_bytes(inactive)
        # publish_users writes intent, state, then feed before clearing the journal.
        manage.project_access(config, path)
        pending.write_text(json.dumps(config))
        proxy_only()
        state.write_bytes(pending.read_bytes())
        proxy_only()
        pending.write_bytes(original)
        self.assertIsNone(page())
        pending.unlink()
        self.assertIsNone(page())
        feed.write_bytes(manage.build(config, [config["fake"]], None, verify=False)[manage.FEED])
        final = json.loads(page()[1])
        self.assertEqual(final["mtproxy"]["link"], link["link"])
        self.assertEqual(len(final["bundles"]), 1)

    def test_mt_policy_holds_and_returns_the_same_link_on_both_channels(self):
        import az_mt_policy
        import az_share
        fixture, grant, handle, token, binding, link = self.proxy_fixture()
        def published():
            return json.loads(az_share.resolve(self.root, token, standalone=True)[1]).get("mtproxy")
        def menu():
            return self.tg(71, "card", handle).get("mtproxy")
        fixture.apply("policy-on", binding)
        button = menu()
        self.assertTrue(button)
        self.assertEqual(published(), link)
        grant.apply("access", "pause")
        self.assertFalse(menu())
        with self.assertRaises(PermissionError):
            self.tg(71, "mt", handle, button)
        with self.assertRaises(ValueError):
            published()
        self.assertEqual(az_mt_policy.sync(self.root), [])
        grant.apply("access", "resume")
        self.assertFalse(menu())
        self.assertIsNone(published())
        self.assertEqual(az_mt_policy.sync(self.root), [])
        self.assertEqual(self.tg(71, "mt", handle, menu())["link"], link["link"])
        self.assertEqual(published(), link)
        fixture.apply("disable", binding)
        self.assertEqual(az_mt_policy.sync(self.root), [])
        self.assertFalse(menu())
        self.assertIsNone(published())

    def test_synchronised_page_and_menu_keep_proxy_when_all_vpn_modes_are_off(self):
        import az_incy
        import az_share
        fixture, grant, handle, token, binding, link = self.proxy_fixture()
        key = fixture.key

        def mode(value):
            revision = grant.call("show")["connections"]["revision"]
            grant.apply("access", f"matrix:{revision}:wg.az.{value}")

        def resolve(path=token):
            return az_share.resolve(self.root, path, standalone=True)

        original = json.loads(resolve()[1])
        self.assertEqual(original["mtproxy"], link)
        issued = hub.load(self.root / hub.STORE)[key]["share"]
        mode("off")
        card = self.tg(71, "card", handle)
        self.assertTrue(card["page"] and card["mtproxy"])
        self.assertFalse(card["downloads"])
        self.assertEqual(self.tg(71, "mt", handle, card["mtproxy"])["link"], link["link"])
        self.assertTrue(self.tg(71, "page", handle)["url"].endswith("/" + token))
        page = json.loads(resolve()[1])
        self.assertEqual(page["client"], link["name"])
        self.assertEqual(page["mtproxy"], dict(link, only=True))
        self.assertEqual(page["bundles"], [])
        self.assertNotIn("incy", page)
        self.assertIsNone(resolve(az_incy.token(issued)))
        self.assertIsNone(resolve(issued["items"][0]["file"]))
        self.assertEqual(grant.call("options")["summary"], [az_share.PROXY_LABEL])
        pending = self.root / "etc/antizapret-vless/pending.json"
        pending.touch()
        self.assertEqual(json.loads(resolve()[1]), page)
        self.assertEqual(self.tg(71, "card", handle)["mtproxy"], card["mtproxy"])
        pending.unlink()
        for hide, restore in (("disable", "enable"), ("card-off", "card-on")):
            fixture.apply(hide, binding)
            self.assertIsNone(resolve())
            card = self.tg(71, "card", handle)
            self.assertFalse(card["page"] or card.get("mtproxy"))
            fixture.apply(restore, binding)
            self.assertEqual(json.loads(resolve()[1]), page)
        grant.apply("access", "pause")
        with self.assertRaises(ValueError):
            resolve()
        grant.apply("access", "resume")
        mode("on")
        self.assertEqual(json.loads(resolve()[1]), original)

    def test_proxy_requires_current_account_menu_and_proxy_binding(self):
        fixture, key, handle = self.file_fixture()
        token = "f" * 16
        url = "https://t.me/proxy?server=example.org&port=4443&secret=" + "a" * 32
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))
        shared = self.enterContext(patch.object(az_mt_delivery, "shared", return_value=token))
        deliver = self.enterContext(patch.object(az_mt_delivery, "deliver", return_value=dict(link=url)))
        card = self.tg(71, "card", handle)
        shared.assert_called_once_with(self.root, key, "menu", anchor=handle)
        self.assertFalse(card["page"] or card.get("downloads"))
        ticket = card["mtproxy"]
        self.assertRegex(ticket, "^[0-9a-f]{20}$")
        self.assertNotIn(token, json.dumps(card))
        self.assertNotIn(url, json.dumps(card))
        for uid, target, arg in ((72, handle, ticket), (43, handle, ticket), (71, key, ticket),
                                 (71, handle, token), (71, handle, ""), (71, handle, "0" * 20)):
            with self.assertRaises(PermissionError):
                self.tg(uid, "mt", target, arg)
        deliver.assert_not_called()
        data = self.tg(71, "mt", handle, ticket)
        deliver.assert_called_once_with(self.root, key, "menu", token, anchor=handle)
        self.assertEqual((data["link"], data["name"]), (url, "alex"))
        self.assertNotIn(url.encode(), (self.root / "var/lib/az-hub-schedules/client-telegram.db").read_bytes())
        deliver.reset_mock()
        for alternative in ("", "b" * 16):
            shared.return_value = alternative
            with self.assertRaises(PermissionError):
                self.tg(71, "mt", handle, ticket)
        shared.return_value = token
        shared.side_effect = az_mt_delivery.Refused("offline")
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))
        with self.assertRaises(PermissionError):
            self.tg(71, "mt", handle, ticket)
        shared.side_effect = None
        fixture.apply("access", "pause")
        self.assertNotIn("mtproxy", self.tg(71, "card", handle))
        with self.assertRaises(PermissionError):
            self.tg(71, "mt", handle, ticket)
        fixture.apply("access", "resume")
        self.toggle("disable")
        with self.assertRaises(PermissionError):
            self.tg(71, "mt", handle, ticket)
        self.toggle()
        with self.assertRaises(PermissionError):
            self.tg(71, "mt", handle, ticket)
        ticket = self.tg(71, "card", handle)["mtproxy"]
        self.act("unlink", key)
        other = self.bind(key, who=72)
        for uid, target in ((71, handle), (72, other)):
            with self.assertRaises(PermissionError):
                self.tg(uid, "mt", target, ticket)
        deliver.assert_not_called()

    def test_profile_forbids_download_despite_telegram_grant(self):
        fixture, key, handle = self.file_fixture()
        info = self.tg(43, "grants", key)
        self.tg(43, "grant", key, info["revision"] + ":" + next(iter(info["options"])))
        fid, = self.tg(71, "files", handle)["files"]
        before = self.tg(43, "grants", key)
        ref = fixture.call("show")["profiles"][0]["ref"]
        fixture.apply("wg-policy", ref + ":wg:off")
        self.assertFalse(self.tg(71, "card", handle)["downloads"])
        self.assertFalse(self.tg(43, "grants", key)["options"])
        with self.assertRaises(PermissionError):
            self.tg(71, "file", handle, fid)
        with self.assertRaises(PermissionError):
            self.tg(43, "grant", key, before["revision"] + ":" + next(iter(before["options"])))
        self.tg(43, "grant", key, self.tg(43, "grants", key)["revision"])
        fixture.apply("wg-policy", ref + ":wg:on")
        with self.assertRaises(PermissionError):
            self.tg(71, "file", handle, fid)
        self.assertEqual(fixture.wg.read_text(), fixture.raw)

    def test_openvpn_existing_certificate_and_revocation(self):
        fixture, wg, _ = self.file_fixture()
        index, config = fixture.openvpn_files()
        key = next(c["id"] for c in fixture.cards() if c["id"] != wg)
        handle = self.bind(key, who=72)
        info = self.tg(43, "grants", key)
        option, = info["defaults"]
        self.assertIn("OpenVPN", info["options"][option])
        self.tg(43, "grant", key, info["revision"] + ":" + option)
        fid, = self.tg(72, "files", handle)["files"]
        data = self.tg(72, "file", handle, fid)
        self.assertEqual(b64decode(data["content"]), config.read_bytes())
        self.assertTrue(data["filename"].endswith("alex.ovpn"))
        index.write_text(index.read_text().replace("V\t", "R\t"))
        with self.assertRaises(PermissionError):
            self.tg(72, "file", handle, fid)

    def test_follow_openvpn_rechecks_certificate_and_never_uses_another_device(self):
        fixture, wg, other = self.file_fixture()
        index, config = fixture.openvpn_files()
        key = next(c["id"] for c in fixture.cards() if c["id"] != wg)
        handle = self.bind(key, who=72)
        self.act("follow", key)
        self.act("follow", wg)
        fid, = self.tg(72, "files", handle)["files"]
        data = self.tg(72, "file", handle, fid)
        self.assertEqual(b64decode(data["content"]), config.read_bytes())
        with self.assertRaises(PermissionError):
            self.tg(71, "file", other, fid)
        index.write_text(index.read_text().replace("V\t", "R\t"))
        with self.assertRaises(PermissionError):
            self.tg(72, "file", handle, fid)

    def test_awg2_variants_match_page_bytes_and_are_bound_to_live_file_grant(self):
        fixture, _, _ = self.file_fixture()
        source = fixture.awg2_page()
        key = fixture.id
        token = fixture.issue("card")
        handle = self.bind(key, who=72)
        self.act("follow", key)
        data = self.tg(72, "files", handle)
        primary, = data["files"]
        menu = data["presets"][primary]
        self.assertEqual(set(menu.values()), {"Имитация QUIC", "Имитация DNS", "Случайный пакет"})
        self.assertEqual(b64decode(self.tg(72, "file", handle, primary)["content"]), source.read_bytes())
        def resolve(item):
            return test_hub_share.share.resolve(self.root, item, standalone=True)[1]
        bundle, = json.loads(resolve(token))["bundles"]
        for variant, name in menu.items():
            expected, = [resolve(url) for tag, url in bundle["variants"].items()
                         if az_bot_files.PRESET_NAMES[tag] == name]
            self.assertEqual(b64decode(self.tg(72, "file", handle, variant)["content"]), expected)
            self.assertNotIn(token, repr(data))
            with self.assertRaises(PermissionError):
                self.tg(71, "file", handle, variant)
        ref = fixture.call("show")["profiles"][0]["ref"]
        fixture.apply("wg-policy", ref + ":amnezia,incy:off:v2")
        self.assertFalse(self.tg(72, "files", handle)["presets"])
        for variant in (primary, *menu):
            with self.assertRaises(PermissionError):
                self.tg(72, "file", handle, variant)

    def test_awg_app_only_or_download_prohibition_hides_files(self):
        fixture, wg, _ = self.file_fixture()
        fixture.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://example.org/connect")))
        fixture.put("etc/amnezia/amneziawg/obfuscation3.env", "AWG_RandomTrailers=on\n")
        fixture.put("etc/amnezia/amneziawg/antizapret-awg3.conf", "[Peer]\n# alex\nPublicKey = " + fixture.pub + "\n")
        fixture.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf", fixture.raw)
        fixture.id = key = next(c["id"] for c in fixture.cards() if c["id"] != wg)
        handle = self.bind(key, who=72)
        info = self.tg(43, "grants", key)
        option, = info["defaults"]
        self.tg(43, "grant", key, info["revision"] + ":" + option)
        fid, = self.tg(72, "files", handle)["files"]
        self.assertEqual(b64decode(self.tg(72, "file", handle, fid)["content"]), fixture.raw.encode())
        ref = fixture.call("show")["profiles"][0]["ref"]
        token = fixture.issue("card")
        self.act("allow", key)

        def page():
            return json.loads(test_hub_share.share.resolve(self.root, token, standalone=True)[1])

        original = page()
        direct = original["bundles"][0]["file"]
        for policy in (":amnezia:on", ":awg,amnezia:off", ":incy:off:v2", ":awg,incy:off:v2"):
            fixture.apply("wg-policy", ref + policy)
            self.assertFalse(self.tg(43, "grants", key)["options"])
            self.assertFalse(self.tg(72, "card", handle).get("downloads"))
            with self.assertRaises(PermissionError):
                self.tg(72, "file", handle, fid)
            self.assertIsNone(test_hub_share.share.resolve(self.root, direct, standalone=True))
            if "incy" in policy:
                self.assertTrue(self.tg(72, "page", handle)["url"].endswith("/" + token))
                with self.assertRaises(PermissionError):
                    self.tg(71, "page", handle)
                self.assertEqual(page()["incy"], original["incy"])
                self.assertTrue(page()["bundles"][0]["incyOnly"])
                guide = self.tg(72, "card", handle)["guide"]
                self.assertEqual(guide, page()["guide"])
                self.assertEqual([o["app"] for o in guide], ["unified"])
                self.assertNotIn(original["incy"], str(guide))
                kind, raw = test_hub_share.share.resolve(self.root, original["incy"], standalone=True)
                self.assertEqual(kind, "incy")
                profile, = json.loads(raw)["profiles"]
                self.assertEqual(profile["type"], "amneziawg")

        preview = self.tg(43, "status", key)
        self.assertIn("INCY", str(preview["access_summary"]))
        self.assertNotIn(".conf", str(preview["access_summary"]))
        self.tg(43, "follow", key, preview["revision"])
        self.assertTrue(self.tg(72, "page", handle)["url"].endswith("/" + token))
        self.assertFalse(self.tg(72, "card", handle)["downloads"])
        self.assertEqual(self.tg(72, "files", handle)["files"], {})
        self.assertEqual(page()["incy"], original["incy"])
        fixture.apply("wg-policy", ref + ":awg,incy:on:v2")
        allowed, = self.tg(72, "files", handle)["files"]
        self.assertEqual(b64decode(self.tg(72, "file", handle, allowed)["content"]), fixture.raw.encode())
        fixture.apply("wg-policy", ref + ":incy:off:v2")
        with self.assertRaises(PermissionError):
            self.tg(72, "file", handle, allowed)
        self.assertEqual(page()["incy"], original["incy"])

    def test_follow_live_vless_json_only_for_allowed_apps_and_modes(self):
        user, renderer = vless_fixture(self.root, "alice")
        self.enterContext(patch.object(az_bot_files, "renderer", return_value=renderer))
        key = next(c["id"] for c in hub.request(self.root, "list")["clients"] if c["name"] == "alice")
        self.toggle()
        handle = self.bind(key)
        old = self.tg(43, "status", key)
        state = self.root / "etc/antizapret-vless/state.json"
        conf = json.loads(state.read_bytes())
        conf["users"]["alice"] = dict(user, page_apps=["happ"])
        state.write_text(json.dumps(conf))
        with self.assertRaises(PermissionError):
            self.tg(43, "follow", key, old["revision"])
        groups = hub.load(self.path)
        groups[key]["connections"] = {"vless": {"vpn": False}}
        hub.save(self.path, groups)
        preview = self.tg(43, "status", key)
        self.assertIn("Happ", str(preview["access_summary"]))
        self.assertNotIn("v2rayNG", str(preview["access_summary"]))
        self.assertNotIn(user["az"], str(preview))
        self.tg(43, "follow", key, preview["revision"])
        granted = self.tg(71, "files", handle)["files"]
        self.assertTrue(granted)
        offers = self.tg(71, "card", handle)["guide"]
        self.assertEqual({o["file"] for o in offers}, set(granted))
        self.assertEqual({(o["mode"], o["app"]) for o in offers}, {("az", "happ")})
        self.assertNotIn(user["az"], str(offers))
        for fid, label in granted.items():
            self.assertIn("Happ", label)
            self.assertIn("AntiZapret", label)
            raw = b64decode(self.tg(71, "file", handle, fid)["content"])
            self.assertIn(user["az"].encode(), raw)
            self.assertNotIn(user["vpn"].encode(), raw)
        for policy in (dict(page_json=False), dict(device_binding=True), dict(quota={"limit": 1, "down": 1})):
            conf["users"]["alice"] = {**user, **policy}
            state.write_text(json.dumps(conf))
            self.assertFalse(self.tg(71, "card", handle)["downloads"])
            self.assertEqual(self.tg(71, "card", handle)["guide"], [])
            with self.assertRaises(PermissionError):
                self.tg(71, "file", handle, next(iter(granted)))

    def test_direct_json_files_follow_app_mode_and_hwid_without_sharing(self):
        user, renderer = vless_fixture(self.root, "alice")
        self.enterContext(patch.object(az_bot_files, "renderer", return_value=renderer))
        key = next(c["id"] for c in hub.request(self.root, "list")["clients"] if c["name"] == "alice")
        self.toggle()
        handle = self.bind(key)
        info = self.tg(43, "grants", key)
        self.assertEqual(len(info["options"]), 2)
        option, = info["defaults"]
        self.assertIn("AntiZapret", info["options"][option])
        self.tg(43, "grant", key, info["revision"] + ":" + option)
        files = self.tg(71, "files", handle)["files"]
        self.assertGreaterEqual(len(files), 6)
        for fid, label in files.items():
            self.assertIn("AntiZapret", label)
            data = self.tg(71, "file", handle, fid)
            raw = b64decode(data["content"])
            self.assertIsInstance(json.loads(raw), dict)
            self.assertIn(user["az"].encode(), raw)
            self.assertNotIn(user["vpn"].encode(), raw)
        self.assertFalse(self.tg(71, "card", handle)["page"])
        state = self.root / "etc/antizapret-vless/state.json"
        conf = json.loads(state.read_bytes())
        for policy in [dict(page_apps=["happ"]), dict(page_json=False), dict(device_binding=True),
                       dict(hub_access={"disabled_modes": ["az"]}), dict(quota={"limit": 1, "down": 1})]:
            with self.subTest(policy=policy):
                conf["users"]["alice"] = {**user, **policy}
                state.write_text(json.dumps(conf))
                choices = self.tg(71, "files", handle)["files"]
                self.assertEqual(choices, {f: label for f, label in files.items()
                                           if "Happ" in label and "page_apps" in policy})
                for fid in files.keys() - choices.keys():
                    with self.assertRaises(PermissionError):
                        self.tg(71, "file", handle, fid)
        conf["users"]["alice"] = user
        state.write_text(json.dumps(conf))
        info = self.tg(43, "grants", key)
        full, = info["options"].keys() - info["defaults"].keys()
        self.tg(43, "grant", key, info["revision"] + ":" + full)
        granted = self.tg(71, "files", handle)["files"]
        self.assertTrue(granted and not granted.keys() & files.keys())
        for fid in granted:
            raw = b64decode(self.tg(71, "file", handle, fid)["content"])
            self.assertIn(user["vpn"].encode(), raw)
            self.assertNotIn(user["az"].encode(), raw)

    def test_matrix_filters_granted_json_before_vless_feed_is_rebuilt(self):
        user, renderer = vless_fixture(self.root, "alice")
        self.enterContext(patch.object(az_bot_files, "renderer", return_value=renderer))
        key = next(c["id"] for c in hub.request(self.root, "list")["clients"] if c["name"] == "alice")
        self.toggle()
        handle = self.bind(key)
        info = self.tg(43, "grants", key)
        self.tg(43, "grant", key, ":".join([info["revision"], *info["options"]]))
        before = self.tg(71, "files", handle)["files"]
        groups = hub.load(self.path)
        groups[key]["connections"] = {"vless": {"vpn": False}}
        hub.save(self.path, groups)
        remaining = self.tg(71, "files", handle)["files"]
        self.assertTrue(remaining and remaining.keys() < before.keys())
        self.assertEqual(remaining, {k: v for k, v in before.items() if "AntiZapret" in v})
        for fid in before.keys() - remaining.keys():
            with self.assertRaises(PermissionError):
                self.tg(71, "file", handle, fid)
        raw = b64decode(self.tg(71, "file", handle, next(iter(remaining)))["content"])
        self.assertIn(user["az"].encode(), raw)
        self.assertNotIn(user["vpn"].encode(), raw)
        del groups[key]["connections"]
        hub.save(self.path, groups)
        self.assertEqual(self.tg(71, "files", handle)["files"], before)

    def test_matrix_blocks_old_page_and_files_without_reissuing_or_revoking_them(self):
        fixture, key, handle = self.file_fixture()
        token = fixture.issue()
        self.act("allow", key)
        info = self.tg(43, "grants", key)
        option, = info["options"]
        self.tg(43, "grant", key, info["revision"] + ":" + option)
        fid, = self.tg(71, "files", handle)["files"]
        old = self.tg(71, "file", handle, fid)
        direct = fixture.page(token)["bundles"][0]["file"]
        active = self.tg(71, "card", handle)
        self.assertEqual([o for o in active["guide"] if "slot" in o], fixture.page(token)["guide"])
        self.assertEqual([o["file"] for o in active["guide"] if "file" in o], [fid])
        self.assertNotIn(token, str(active))
        self.assertNotIn(direct, str(active))
        path = self.root / hub.STORE
        groups = hub.load(path)
        original = groups[key]["share"]
        groups[key]["connections"] = {"wg": {"az": False}}
        hub.save(path, groups)
        view = self.tg(71, "card", handle)
        self.assertIn("az", view["profiles"][0]["disabled_modes"])
        self.assertFalse(view["page"] or view["downloads"])
        self.assertEqual(view["guide"], [])
        self.assertNotEqual(view["stamp"], active["stamp"])
        self.assertFalse(self.tg(71, "files", handle)["files"])
        self.assertFalse(self.tg(43, "grants", key)["options"])
        self.assertFalse(fixture.call("options")["visible"])
        for action, arg in [("page", ""), ("file", fid)]:
            with self.assertRaises(PermissionError):
                self.tg(71, action, handle, arg)
        for code in (token, direct):
            self.assertIsNone(fixture.get(code))
        groups = hub.load(path)
        self.assertEqual(groups[key]["share"], original)
        groups[key]["access"] = dict(paused=False, until=0, disabled_modes=["az"])
        groups[key]["connections"] = {"wg": {"az": True}}
        hub.save(path, groups)
        view = self.tg(71, "card", handle)
        self.assertNotIn("az", view["profiles"][0]["disabled_modes"])
        self.assertTrue(view["page"] and view["downloads"])
        self.assertEqual(view["guide"], active["guide"])
        self.assertTrue(self.tg(71, "page", handle)["url"].endswith("/" + token))
        self.assertEqual(self.tg(71, "file", handle, fid)["content"], old["content"])
        self.assertEqual(fixture.get(direct)[1], fixture.wg.read_bytes())

    def test_guide_history_only_via_gateway_and_current_grant(self):
        import az_audit
        import az_bot_outbound
        fixture, key, handle = self.file_fixture()
        token = fixture.issue()
        self.act("allow", key)
        stamp = self.tg(71, "card", handle)["stamp"]

        def log(name, actor=71, ref=handle, proof=stamp):
            raw = json.dumps([BOT, actor, "guide", [ref, name, proof]]).encode()
            return az_bot_outbound.respond(self.root, raw)

        for who, ref, name, proof in ((72, handle, "guide-save", stamp), (71, key, "guide-save", stamp),
                                      (71, handle, "remove", stamp), (71, handle, "guide-save", "wrong")):
            with self.assertRaises((ValueError, PermissionError)):
                log(name, who, ref, proof)
        with self.assertRaises((ValueError, PermissionError)):
            self.tg(71, "guide", handle, stamp)
        for name in az_audit.GUIDE:
            self.assertEqual(log(name), {"ok": True})
        log(name)
        rows = [r for r in az_audit.entries(self.root, key, 0, 100) if r[2] in az_audit.GUIDE]
        self.assertEqual(len(rows), len(az_audit.GUIDE))
        self.assertEqual({r[1] for r in rows}, {0})
        self.assertFalse(any(r[2] in az_audit.GUIDE for r in az_audit.entries(self.root, self.b, 0, 100)))
        csv = az_audit.export(self.root, key, "1")["csv"]
        self.assertIn("Клиент;Помощник", csv)
        for secret in (stamp, token, handle):
            self.assertNotIn(secret, csv)
        self.act("deny", key)
        with self.assertRaises(PermissionError):
            log("guide-open")

    def test_existing_page_requires_separate_permission_and_tracks_original_grant(self):
        fixture, key, handle = self.file_fixture()
        with self.assertRaises(PermissionError):
            self.act("allow", key)
        token = fixture.issue()
        self.assertFalse(self.tg(71, "card", handle)["page"])
        self.assertEqual(self.tg(71, "card", handle)["guide"], [])
        with self.assertRaises(PermissionError):
            self.tg(71, "page", handle)
        rev = self.tg(43, "status", key)["revision"]
        self.tg(43, "allow", key, rev)
        self.assertTrue(self.tg(71, "card", handle)["page"])
        self.assertEqual(self.tg(71, "card", handle)["guide"], fixture.page(token)["guide"])
        self.assertEqual(self.tg(71, "page", handle)["url"], "https://example.org/az/" + token)
        with self.assertRaises(PermissionError):
            self.tg(72, "page", handle)
        self.act("deny", key)
        self.assertFalse(self.tg(71, "card", handle)["guide"])
        with self.assertRaises(PermissionError):
            self.tg(43, "allow", key, rev)
        self.act("allow", key)
        fixture.issue()
        with self.assertRaises(PermissionError):
            self.tg(71, "page", handle)
        self.act("allow", key)
        fixture.wg.write_text("invalid")
        with self.assertRaises((ValueError, PermissionError)):
            self.tg(71, "page", handle)

    def test_typed_ipc_bot_identity_and_no_target_override(self):
        for who, name, args in ((True, "mine", [BOT, "", ""]), (42, "grant", [BOT, self.a, ""]),
                                (42, "claim", [BOT, self.a, ""]), (42, "mine", [BOT, "", "", 71]),
                                (71, "mine", [BOT+1, "", ""]), (71, "mine", [BOT, "", self.a]),
                                (71, "card", [BOT, "../tmp", ""]), (71, "card", [BOT, 43, ""]),
                                (71, "invite", [BOT, self.a, True])):
            with self.assertRaises((ValueError, PermissionError, TypeError)):
                dispatch(self.root, who, "tg-" + name, args)
        with self.assertRaises((ValueError, PermissionError)):
            dispatch(self.root, 42, "tg-settings", [BOT, "", ""], token="abc")


if __name__ == "__main__":
    unittest.main()
