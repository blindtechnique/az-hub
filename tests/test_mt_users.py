"""MTProxyL card actions on a disposable root. No vendor scripts or external sockets."""
import json
import os
import secrets
from pathlib import Path
import subprocess
import time
import tomllib
import unittest
from unittest.mock import patch

import test_mtproxyl as fx
import az_approval
import az_bot_components as worker
import az_mt_store as store
import az_mt_policy as policy
import az_mt_users as users
import az_mtproxyl as proxy

LEGACY = "private_client"
RECORD = f"{LEGACY}|{fx.SECRET}|123|true|0|0|0|0|legacy||\n"


class Users(unittest.TestCase):
    def setUp(self):
        self.fx = fx.Adoption()
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.root, self.config = self.fx.root, self.fx.config
        self.db = self.root / store.DB
        self.fx.put(self.db, "# existing\n" + RECORD, 0o600)
        self.config.write_text(fx.CONFIG.replace("[server]", '[general.links]\nshow = ["private_client"]\n[server]')
                               + '\n[censorship]\ntls_domain = "proxy.test"\n')
        self.wg = self.root / "etc/wireguard/antizapret.conf"
        self.fx.put(self.wg, "# Client = alice\n[Peer]\nPublicKey = fixture1\n"
                             "# Client = bob\n[Peer]\nPublicKey = fixture2\n")
        cards = users.cards.cards(users.inventory.inspect(self.root), {})
        keys = {card["name"]: key for key, card in cards.items()}
        self.key, self.other = keys["alice"], keys["bob"]
        self.assertFalse(users.available(self.root))
        with self.assertRaisesRegex(proxy.Refused, users.NEED):
            self.cli()
        proxy.adopt(self.root, proxy.plan(self.root)[1])
        self.assertTrue(users.available(self.root))
        self.active = {LEGACY: 3}
        self.published = self.enterContext(patch.object(users.engine, "applied", return_value=True))
        self.engine = self.enterContext(patch.object(users.engine, "users", side_effect=self.api))
        self.baseline = self.files()

    def api(self, root, info, config):
        return {name: dict(connections=self.active.get(name, 0),
                           link=users.engine.published_link(config, "192.0.2.1", key, info.port))
                for name, key in config["access"]["users"].items()}

    def files(self):
        return [store.read(self.root, f) for f in store.FILES]

    def cli(self, op="view", user="", ticket=""):
        return users.console(self.root, self.key, op, user, ticket)

    def apply(self, op, user=""):
        preview = self.cli(op, user)
        self.assertNotIn(fx.SECRET, str(preview))
        return self.cli(op, user, preview["confirm"])

    def legacy(self, command, anchor):
        """Load a pre-unification grant, without enabling the obsolete writer."""
        state = users.snapshot(self.root, self.key)
        row = state.bindings[state.name]
        link = state.online[state.name]["link"]
        if users.delivery.enabled(row, link):
            row.pop("grants")
        channel, _, action = command.partition("-")
        self.assertIn(channel, ("page", "menu"))
        self.assertEqual(action, "on")
        nonce = secrets.token_hex(8)
        row.setdefault("grants", {})[channel] = dict(
            host="192.0.2.1", nonce=nonce, proof=users.delivery._proof(row, channel, anchor, link, nonce))
        store.replace(self.root / store.BINDINGS, json.dumps(state.bindings, sort_keys=True))

    def bot(self, command="view", user="", ticket="", actor=42):
        return worker.respond(self.root, self.raw(command, user, ticket, actor))

    def raw(self, command, user="", ticket="", actor=42):
        return json.dumps(dict(op="mt_user", actor=actor, key=self.key, command=command,
                               user=user, confirm=ticket)).encode()

    def page_fixture(self, standalone=False):
        import test_hub_share
        grant = test_hub_share.Grants()
        self.addCleanup(grant.doCleanups)
        grant.setUp()
        self.fx.put(self.wg, grant.server.read_text())
        grant.wg = self.root / grant.wg.relative_to(grant.root)
        self.fx.put(grant.wg, grant.raw)
        for name in ("state.json", "feed.json"):
            path = Path("etc/antizapret-vless") / name
            self.fx.put(self.root / path, (grant.root / path).read_text())
        if standalone:
            self.fx.put(self.root / "etc/az-hub/page.json",
                        json.dumps(dict(enabled=True, base="https://example.org/connect")))
        grant.root = self.root
        self.key = grant.id
        return grant

    def test_proxy_only_on_opted_in_landing_not_download_or_other_grants(self):
        import az_share
        grant = self.page_fixture()
        token = grant.issue("card")
        original = grant.page(token)
        preview = self.cli("create")["text"]
        self.assertIn("/my", preview)
        self.assertIn("страница подключения", preview)
        binding = self.apply("create")["binding"]
        link = self.cli("link", binding)
        self.assertEqual(link["name"], "alex")
        self.assertIn("alex|", self.db.read_text())
        self.assertEqual(grant.page(token)["mtproxy"], link)
        self.apply("card-off", binding)
        self.assertEqual(original, grant.page(token))
        before = self.files()
        path = self.root / users.registry.STORE
        registry = path.read_bytes()
        group = users.registry.load(path)[self.key]
        file = next(iter(az_share.downloads(group["share"]["items"][0], False)))
        download = grant.get(file)
        client = group["client_id"]
        self.assertFalse(users.delivery.card_access(self.root, client)[0])
        plan = self.bot("card-on", binding)
        self.assertNotIn(link["link"], str(plan))
        self.assertNotIn(token, str(plan))
        with self.assertRaises(PermissionError):
            self.bot("card-on", binding, actor=43)
        view = self.bot("card-on", binding, plan["confirm"])
        self.assertIn("card-off", view["actions"])
        self.assertNotIn("menu-on", view["actions"])
        enabled, revision = users.delivery.card_access(self.root, client)
        self.assertTrue(enabled)
        self.assertFalse(users.delivery.page_access(self.root, client, token))
        self.assertRegex(revision, "^[a-f0-9]{64}$")
        self.assertEqual(self.files()[:2], before[:2])
        self.assertEqual(path.read_bytes(), registry)
        self.assertNotIn(token, self.files()[2])
        self.assertNotIn(link["link"].split("secret=")[1][2:34], self.files()[2])
        with patch.object(users.engine, "users", side_effect=AssertionError):
            page = grant.page(token)
            self.assertEqual(page.pop("mtproxy"), link)
            self.assertEqual(page, original)
            self.assertEqual(grant.get(file), download)
            self.assertFalse(users.delivery.shared(self.root, self.other, "page", anchor=token))
            self.assertFalse(users.delivery.shared(self.root, self.key, "menu", anchor=token))
            self.assertIsNone(users.delivery.page(self.root, self.key, "f"*64, "alex"))
        self.apply("disable", binding)
        self.assertTrue(users.delivery.card_access(self.root, client)[0])
        self.assertEqual(grant.page(token), original)
        self.apply("enable", binding)
        self.assertEqual(grant.page(token)["mtproxy"], link)
        self.apply("card-off", binding)
        self.assertEqual(grant.page(token), original)
        self.assertEqual(self.cli("link", binding), link)

    def test_proxy_never_follows_replacement_page_or_binding(self):
        grant = self.page_fixture()
        token = grant.issue()
        binding = self.apply("bind", self.cli()["choices"][0]["id"])["binding"]
        client = users.registry.load(self.root / users.registry.STORE)[self.key]["client_id"]
        self.assertNotIn("mtproxy", grant.page(token))
        self.assertFalse(users.delivery.shared(self.root, self.key, "page", anchor=token, follows_card=True))
        self.legacy("page-on", token)
        self.assertTrue(users.delivery.page_access(self.root, client, token))
        self.assertFalse(users.delivery.card_access(self.root, client)[0])
        self.assertIn("mtproxy", grant.page(token))
        new = grant.issue()
        self.assertNotEqual(token, new)
        self.assertIsNone(grant.get(token))
        self.assertNotIn("mtproxy", grant.page(new))
        plan = self.cli("card-on", binding)
        new = grant.issue()
        with self.assertRaises(proxy.Refused):
            self.cli("card-on", binding, plan["confirm"])
        self.apply("card-on", binding)
        self.assertNotIn("mtproxy", grant.page(new))
        self.legacy("page-on", new)
        self.apply("card-on", binding)
        self.assertIn("mtproxy", grant.page(new))
        self.apply("unbind", binding)
        self.apply("bind", self.cli()["choices"][0]["id"])
        self.assertNotIn("mtproxy", grant.page(new))
        self.assertEqual(self.files()[:2], self.baseline[:2])

    def test_empty_page_after_profile_removal_requires_card_grant_and_disabled_siblings(self):
        import az_incy
        grant = self.page_fixture()
        token = grant.issue("card")
        binding = self.apply("create")["binding"]
        path = self.root / users.registry.STORE
        groups = users.registry.load(path)
        share = groups[self.key]["share"]
        old_file = share["items"][0]["file"]
        sub = az_incy.token(share)
        share["items"] = []
        users.registry.save(path, groups)
        self.assertIsNone(grant.get(token))  # An enabled profile without its grant is not a proxy-only page.
        grant.apply("access", "matrix:" + grant.call("show")["connections"]["revision"] + ":wg.az.off")
        page = grant.page(token)
        self.assertEqual(page["bundles"], [])
        self.assertTrue(page["mtproxy"]["only"])
        self.assertIsNone(grant.get(old_file))
        self.assertIsNone(grant.get(sub))
        self.apply("card-off", binding)
        self.assertIsNone(grant.get(token))
        self.apply("card-on", binding)
        groups = users.registry.load(path)
        groups[self.key]["share"]["follows_card"] = False
        users.registry.save(path, groups)
        self.assertIsNone(grant.get(token))

    def test_proxy_does_not_revive_a_legacy_or_broken_page(self):
        grant = self.page_fixture()
        token = grant.issue()
        self.apply("create")
        self.legacy("page-on", token)
        self.assertIn("mtproxy", grant.page(token))
        grant.apply("access", "matrix:" + grant.call("show")["connections"]["revision"] + ":wg.az.off")
        self.assertIsNone(grant.get(token))
        grant.apply("access", "matrix:" + grant.call("show")["connections"]["revision"] + ":wg.az.on")
        self.apply("card-on", self.cli()["binding"])
        token = grant.issue("card")
        self.assertIn("mtproxy", grant.page(token))
        grant.wg.unlink()
        self.assertIsNone(grant.get(token))
        grant.apply("access", "matrix:" + grant.call("show")["connections"]["revision"] + ":wg.az.off")
        self.wg.write_text("")
        self.assertIsNone(grant.get(token))

    def test_create_before_first_page_and_revoke_while_preview_is_open(self):
        grant = self.page_fixture()
        binding = self.apply("create")["binding"]
        self.assertFalse((self.root / users.registry.STORE).exists())
        first = grant.call("share", "card")
        self.assertIn("Прокси для Telegram", first["summary"])
        self.apply("card-off", binding)
        with self.assertRaises(ValueError):
            grant.call("share", "card", first["confirm"])
        self.assertNotIn("Прокси для Telegram", grant.call("share", "card")["summary"])
        self.apply("card-on", binding)
        token = grant.issue("card")
        self.assertEqual(grant.page(token)["mtproxy"], self.cli("link", binding))

    def test_legacy_grants_preserved_and_hiding_revokes_both_even_when_paused(self):
        grant = self.page_fixture()
        token = grant.issue()
        binding = self.apply("create")["binding"]
        client = users.registry.load(self.root / users.registry.STORE)[self.key]["client_id"]
        self.legacy("page-on", token)
        self.legacy("menu-on", "e" * 20)
        before = self.files()
        view = self.cli()
        self.assertTrue(view["legacy"])
        self.assertTrue({"card-on", "card-off"}.issubset(view["actions"]))
        self.assertTrue(users.delivery.page_access(self.root, client, token))
        self.assertTrue(users.delivery.menu_access(self.root, client, "e" * 20))
        self.assertFalse(users.delivery.menu_access(self.root, client, "b" * 20))
        self.assertFalse(users.delivery.card_access(self.root, client)[0])
        for stale in ("page-on", "menu-on", "menu-off", "page-off"):
            with self.assertRaises(proxy.Refused):
                self.cli(stale, binding)
        self.assertEqual(self.files(), before)
        self.apply("card-on", binding)
        self.assertTrue(users.delivery.page_access(self.root, client, token))
        self.assertFalse(users.delivery.page_access(self.root, client, "f" * 64))
        self.assertTrue(users.delivery.card_access(self.root, client)[0])
        self.assertEqual(grant.page(token)["mtproxy"], self.cli("link", binding))
        self.apply("disable", binding)
        self.assertIn("card-off", self.cli()["actions"])
        self.apply("card-off", binding)
        self.apply("enable", binding)
        self.assertNotIn("mtproxy", grant.page(token))
        self.assertFalse(users.delivery.page_access(self.root, client, token))
        self.assertFalse(users.delivery.menu_access(self.root, client, "e" * 20))
        self.assertFalse(users.delivery.card_access(self.root, client)[0])

    def test_new_proxy_rollback_when_telemt_publishes_another_endpoint(self):
        def redirected(*args):
            data = self.api(*args)
            if "alice" in data:
                data["alice"]["link"] = data["alice"]["link"].replace("192.0.2.1", "192.0.2.2")
            return data

        self.engine.side_effect = redirected
        with self.assertRaisesRegex(proxy.Refused, "восстановлены"):
            self.apply("create")
        self.assertEqual(self.files(), self.baseline)
        self.assertFalse((self.root / store.PENDING).exists())

    def test_multiple_public_hosts_require_explicit_permission_after_creation(self):
        def multiple(*args):
            data = self.api(*args)
            data[LEGACY]["link"] = data[LEGACY]["link"].replace("192.0.2.1", "192.0.2.2")
            return data

        self.apply("create")
        self.key = self.other
        pending = self.cli("create")
        self.engine.side_effect = multiple
        with self.assertRaises(proxy.Refused):
            self.cli("create", "", pending["confirm"])
        self.assertIn("несколько адресов", self.cli("create")["text"])
        created = self.apply("create")
        self.assertIn("card-on", created["actions"])
        self.assertNotIn("card-off", created["actions"])
        after = self.apply("card-on", created["binding"])
        self.assertIn("card-off", after["actions"])
        self.assertNotIn("card-on", after["actions"])

    def test_proxy_failure_does_not_hide_standalone_vpn_page(self):
        import az_share
        grant = self.page_fixture(standalone=True)
        token = grant.issue("card")

        def page():
            return json.loads(az_share.resolve(self.root, token, standalone=True)[1])

        original = page()
        self.apply("create")
        client = users.registry.load(self.root / users.registry.STORE)[self.key]["client_id"]
        self.assertIn("mtproxy", page())
        import sys
        with patch.dict(sys.modules, {"az_mt_delivery": None}):
            self.assertEqual(page(), original)
        for path in store.SHARED_UPDATES:
            self.fx.put(self.root / path, "{}")
            self.assertEqual(page(), original)
            (self.root / path).unlink()
        pending = self.root / store.PENDING
        pending.touch()
        self.assertEqual(page(), original)
        with self.assertRaises(proxy.Refused):
            users.delivery.card_access(self.root, client)
        pending.unlink()
        grant.apply("access", "pause")
        with self.assertRaises(ValueError):
            page()
        grant.apply("access", "resume")
        self.assertIn("mtproxy", page())
        self.config.write_text(self.config.read_text() + "# drift\n")
        self.assertEqual(page(), original)
        with self.assertRaises(proxy.Refused):
            users.delivery.card_access(self.root, client)
        self.config.write_text(self.config.read_text().removesuffix("# drift\n"))
        self.assertIn("mtproxy", page())
        path = self.root / store.BINDINGS
        state = json.loads(path.read_text())
        state["alex"]["grants"]["page"]["host"] = "192.0.2.200"
        path.write_text(json.dumps(state))
        self.assertEqual(page(), original)
        path.write_text("invalid")
        self.assertEqual(page(), original)

    def test_vless_publish_leaves_delivery_live_but_excludes_mt_writes(self):
        grant = self.page_fixture()
        token = grant.issue("card")
        binding = self.apply("create")["binding"]
        link = self.cli("link", binding)
        plan = self.cli("disable", binding)
        original = self.files()
        self.fx.put(self.root / "etc/antizapret-vless/pending.json", "{}")
        with self.assertRaisesRegex(proxy.Refused, store.BUSY):
            self.cli("disable", binding, plan["confirm"])
        self.assertEqual(self.files(), original)
        self.assertEqual(grant.page(token)["mtproxy"], link)
        self.assertIn("link", self.cli()["actions"])
        self.assertEqual(self.cli("link", binding), link)
        self.assertEqual(self.bot("link", binding), link)
        with self.assertRaises(PermissionError):
            self.bot("link", binding, actor=43)
        with self.assertRaises(proxy.Refused):
            users.console(self.root, self.other, "link", binding)
        self.fx.put(self.root / "var/lib/az-hub/update/pending.json", "{}")
        self.assertNotIn("mtproxy", grant.page(token))
        with self.assertRaisesRegex(proxy.Refused, store.BUSY):
            self.cli("link", binding)
        self.assertEqual(self.files(), original)

    def test_proxy_page_waits_for_registry_writer_then_rechecks_access(self):
        import fcntl
        grant = self.page_fixture()
        token = grant.issue("card")
        binding = self.apply("create")["binding"]
        link = self.cli("link", binding)
        registry = (self.root / users.registry.STORE).with_suffix(".lock")
        with registry.open("a") as busy:
            def finish(_):
                with (self.root / "run/az-hub-components.lock").open("a") as other:
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(busy, fcntl.LOCK_UN)

            fcntl.flock(busy, fcntl.LOCK_EX)
            # Only the delivery retry should release this lock. Other code (e.g.
            # subprocess.wait) may also sleep while the page is being rendered.
            with patch.object(users.delivery, "time", monotonic=time.monotonic) as clock:
                clock.sleep.side_effect = finish
                self.assertEqual(grant.page(token)["mtproxy"], link)
                clock.sleep.assert_called_once_with(0.025)

            def pause(delay):
                finish(delay)
                grant.apply("access", "pause")

            fcntl.flock(busy, fcntl.LOCK_EX)
            with patch.object(users.delivery, "time", monotonic=time.monotonic) as clock:
                clock.sleep.side_effect = pause
                with self.assertRaises(ValueError):
                    grant.get(token)
                clock.sleep.assert_called_once_with(0.025)

    def test_proxy_page_never_waits_for_a_component_or_an_unbounded_edit(self):
        import fcntl
        grant = self.page_fixture()
        token = grant.issue("card")
        original = grant.page(token)
        self.apply("create")
        with (self.root / "run/az-hub-components.lock").open("a") as busy:
            fcntl.flock(busy, fcntl.LOCK_EX)
            with patch.object(users.delivery, "time", monotonic=time.monotonic) as clock:
                self.assertEqual(grant.page(token), original)
                clock.sleep.assert_not_called()
        with (self.root / users.registry.STORE).with_suffix(".lock").open("a") as busy:
            fcntl.flock(busy, fcntl.LOCK_EX)
            with patch.object(users.delivery, "time") as clock:
                clock.monotonic.side_effect = [10, 10.1, 10.5]
                self.assertEqual(grant.page(token), original)
                clock.sleep.assert_called_once_with(0.025)

    def test_name_collision_cannot_claim_existing_user_or_replace_keys(self):
        self.wg.write_text(self.wg.read_text().replace("alice", LEGACY))
        self.assertIn("занято", self.cli("create")["text"])
        binding = self.apply("create")["binding"]
        self.assertTrue(self.db.read_text().startswith(self.baseline[0]))
        self.assertRegex(next(iter(store.bindings(self.files()[2]))), store.GENERATED)
        self.assertEqual(self.cli("link", binding)["name"], LEGACY)
        self.apply("delete", binding)
        self.assertEqual(self.files()[:2], self.baseline[:2])

    def test_existing_link_is_read_only_and_card_scoped(self):
        before = self.fx.snapshot()
        option = self.cli()["choices"][0]
        self.assertEqual(option["name"], LEGACY)
        with self.assertRaises(proxy.Refused):
            users.console(self.root, self.other, "bind", option["id"])
        view = self.apply("bind", option["id"])
        self.assertEqual(view["actions"], ["link", "card-off", "unbind"])
        self.assertEqual(users.console(self.root, self.other)["choices"], [])
        binding = view["binding"]
        with self.assertRaises(proxy.Refused):
            users.console(self.root, self.other, "link", binding)
        self.active.clear()
        for op in ("disable", "delete", "enable"):
            with self.assertRaises(proxy.Refused):
                self.cli(op, binding)
        link = self.cli("link", binding)
        self.assertIn(fx.SECRET, link["link"])
        self.assertEqual(self.bot("link", binding), link)
        self.apply("unbind", binding)
        self.assertEqual(self.fx.snapshot(), before)
        new = self.apply("bind", option["id"])["binding"]
        self.assertNotEqual(binding, new)
        with self.assertRaises(proxy.Refused):
            self.cli("link", binding)
        self.assertEqual(self.cli("link", new), link)
        self.assertNotIn(fx.SECRET, (self.root / store.BINDINGS).read_text())

    def test_create_pause_resume_delete_same_key_and_no_vpn_changes(self):
        old = {p: p.read_bytes() for p in (self.wg, self.fx.settings, self.fx.unit, self.fx.binary)}
        bind = self.apply("create")["binding"]
        link = self.cli("link", bind)
        self.assertNotIn(fx.SECRET, str(link))
        self.assertEqual(self.cli("link", bind), link)
        self.assertTrue(self.db.read_text().startswith(self.baseline[0]))
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / store.BINDINGS).stat().st_mode & 0o777, 0o600)
        self.assertEqual(proxy.status(self.root)["state"], "managed")
        view = self.apply("disable", bind)
        self.assertIn("enable", view["actions"])
        with self.assertRaises(proxy.Refused):
            self.cli("link", bind)
        choices = self.apply("unbind", bind)["choices"]
        key = next(x["id"] for x in choices if x["name"] != LEGACY)
        self.assertIn("приостановленным", self.cli("bind", key)["text"])
        bind = self.apply("bind", key)["binding"]
        self.apply("enable", bind)
        self.assertEqual(self.cli("link", bind), link)
        self.apply("delete", bind)
        self.assertEqual(self.files()[:2], self.baseline[:2])
        self.assertEqual(self.cli()["binding"], "")
        self.assertFalse((self.root / store.PENDING).exists())
        self.assertFalse((self.root / "run/mtproxyl.lock").exists())
        self.assertEqual({p: p.read_bytes() for p in old}, old)
        self.assertFalse((self.root / users.registry.STORE).exists())
        for item in (self.root / "var/lib").rglob("*"):
            if item.is_file():
                self.assertNotIn(fx.SECRET.encode(), item.read_bytes())
                self.assertNotIn(link["link"].split("=")[-1].encode(), item.read_bytes())

    def test_active_user_and_connection_between_plan_and_write(self):
        binding = self.apply("create")["binding"]
        name = next(iter(store.bindings(self.files()[2])))
        plan = self.cli("disable", binding)
        self.active[name] = 1
        self.assertNotIn("delete", self.cli()["actions"])
        with self.assertRaisesRegex(proxy.Refused, "активные"):
            self.cli("disable", binding, plan["confirm"])
        with self.assertRaises(proxy.Refused):
            self.cli("delete", binding)
        self.active.clear()
        plan = self.cli("delete", binding)
        before = self.files()

        def race(*args):
            result = self.api(*args)
            self.active[name] = 1
            return result
        self.engine.side_effect = race
        original_inode = self.config.stat().st_ino
        with self.assertRaisesRegex(proxy.Refused, "активные"):
            self.cli("delete", binding, plan["confirm"])
        self.assertEqual(self.files(), before)
        self.assertEqual(self.config.stat().st_ino, original_inode)
        self.assertFalse((self.root / store.PENDING).exists())
        self.active.clear()
        self.engine.side_effect = self.api
        self.apply("disable", binding)
        self.apply("delete", binding)
        self.assertEqual(self.files()[:2], self.baseline[:2])

    def test_last_user_cannot_be_removed_even_with_a_stale_plan(self):
        binding = self.apply("create")["binding"]
        plan = self.cli("delete", binding)
        name = next(iter(store.bindings(self.files()[2])))
        self.config.write_text(self.config.read_text().replace(
            f'private_client = "{fx.SECRET}"\n', "").replace('["private_client", ', "["))
        self.db.write_text(self.db.read_text().replace(RECORD, ""))
        with self.assertRaises(proxy.Refused):
            self.cli("delete", binding, plan["confirm"])
        proxy.adopt(self.root, proxy.plan(self.root)[1])
        self.assertEqual(self.cli()["actions"], ["link", "card-off", "unbind"])
        for op in ("delete", "disable"):
            with self.assertRaises(proxy.Refused):
                self.cli(op, binding)
            with self.assertRaisesRegex(proxy.Refused, "последнюю"):
                store.edit(self.db.read_text(), self.config.read_text(), name, op, named=True)

    def test_closed_missing_and_stale_clients_fail_closed(self):
        binding = self.apply("create")["binding"]
        card = users._card(self.root, self.key)
        path = self.root / users.registry.STORE
        path.parent.mkdir(parents=True, exist_ok=True)
        for rule in (dict(access={"until": 1, "paused": False}),
                     dict(access={"until": 0, "paused": True}),
                     dict(budget={"limit": 1, "used": 1, "marks": {}, "vless": {}})):
            users.registry.save(path, {self.key: dict(refs=[card["profiles"][0]["ref"]],
                                                     description="", public=[], **rule)})
            self.assertNotIn("link", self.cli()["actions"])
            with self.assertRaises(proxy.Refused):
                self.bot("link", binding)
            self.assertIn("create", users.console(self.root, self.other)["actions"])
        self.wg.unlink()
        with self.assertRaises(proxy.Refused):
            self.bot("link", binding)

    def set_rule(self, **rule):
        card = users._card(self.root, self.key)
        path = self.root / users.registry.STORE
        path.parent.mkdir(parents=True, exist_ok=True)
        users.registry.save(path, {self.key: dict(refs=[card["profiles"][0]["ref"]],
                                                 description="", public=[], **rule)})

    def test_follow_opt_in_expiry_pause_quota_throttle_and_same_link(self):
        binding = self.apply("create")["binding"]
        before = self.files()
        link = self.cli("link", binding)
        self.set_rule(access=dict(until=1, paused=False))
        with patch.object(users, "snapshot", side_effect=AssertionError):
            self.assertEqual(policy.sync(self.root), [])
        self.assertEqual(before, self.files())
        self.set_rule()
        self.apply("policy-on", binding)
        self.assertEqual(before[:2], self.files()[:2])
        quota = dict(limit=5, used=5, marks={}, vless={})
        for rule in (dict(access=dict(until=1, paused=False)), dict(access=dict(until=0, paused=True)),
                     dict(budget=quota)):
            self.set_rule(**rule)
            self.assertEqual(policy.sync(self.root), [])
            stopped = self.files()
            self.assertNotIn("alice", tomllib.loads(stopped[1])["access"]["users"])
            self.assertIn(RECORD, stopped[0])
            self.assertNotIn("policy", store.bindings(stopped[2])["alice"])
            self.assertEqual(store.with_policy(stopped[2], stopped[4])["alice"]["policy"]["state"], "held")
            self.assertEqual(policy.sync(self.root), [])
            self.set_rule(budget=dict(quota, throttle=1))
            self.assertEqual(policy.sync(self.root, allow_resume=False), [])
            self.assertEqual(policy.sync(self.root, skip_resume=frozenset({self.key})), [])
            self.assertEqual(self.files(), stopped)
            self.assertEqual(policy.sync(self.root, skip_resume=frozenset({"other"})), [])
            self.assertEqual(self.cli("link", binding), link)
            self.assertEqual(self.files()[:2], before[:2])
        self.apply("disable", binding)
        self.set_rule()
        self.assertEqual(policy.sync(self.root), [])
        self.assertIn("enable", self.cli()["actions"])
        self.apply("enable", binding)
        self.assertEqual(self.cli("link", binding), link)

    def test_follow_live_connections_stale_account_unbind_and_manual_override(self):
        binding = self.apply("create")["binding"]
        self.apply("policy-on", binding)
        self.active["alice"] = 2
        self.set_rule(access=dict(until=0, paused=True))
        original = self.files()
        self.assertEqual(policy.sync(self.root), [store.ACTIVE])
        self.assertEqual(original, self.files())
        self.active.clear()
        self.assertEqual(policy.sync(self.root), [])
        held = self.files()
        self.set_rule()
        self.wg.write_text(self.wg.read_text().replace("fixture1", "unrelated"))
        self.assertEqual(policy.sync(self.root), [policy.CHECK])
        self.assertEqual(self.files(), held)
        self.wg.write_text(self.wg.read_text().replace("unrelated", "fixture1"))
        self.apply("policy-off", binding)
        self.assertEqual(policy.sync(self.root), [])
        self.assertEqual(held[:2], self.files()[:2])
        self.apply("enable", binding)
        self.apply("policy-on", binding)
        self.apply("unbind", binding)
        self.assertNotIn("policy", store.with_policy(self.files()[2], self.files()[4])["alice"])
        option = next(i["id"] for i in self.cli()["choices"] if i["name"] == "alice")
        self.assertIn("policy-on", self.apply("bind", option)["actions"])

    def test_follow_rejects_foreign_identity_and_stale_confirmation(self):
        user = self.cli()["choices"][0]["id"]
        foreign = self.apply("bind", user)["binding"]
        with self.assertRaises(proxy.Refused):
            self.cli("policy-on", foreign)
        rows = store.bindings(self.files()[2])
        rows[LEGACY]["policy"] = dict(card=self.key, state="held")
        with self.assertRaises(proxy.Refused):
            store.bindings(json.dumps(rows))
        self.apply("unbind", foreign)
        binding = self.apply("create")["binding"]
        plan = self.bot("policy-on", binding)
        self.set_rule(access=dict(until=1, paused=False))
        with self.assertRaises(ValueError):
            self.bot("policy-on", binding, plan["confirm"])
        self.assertIsNone(self.files()[4])

    def test_follow_invalid_policy_wrong_client_and_stale_snapshot_do_not_act(self):
        import uuid
        binding = self.apply("create")["binding"]
        approval = self.bot("policy-on", binding)
        self.assertIn("policy-off", self.bot("policy-on", binding, approval["confirm"])["actions"])
        original = self.files()
        self.assertEqual(policy.sync(self.root), [])  # No registry policy for a standalone profile.
        self.set_rule(client_id=str(uuid.uuid4()), access=dict(until=1, paused=False))
        self.assertEqual(policy.sync(self.root), [policy.CHECK])
        self.set_rule(access=dict(until=1, paused=False))
        with patch.object(policy.time, "monotonic", side_effect=[10, 20]):
            self.assertEqual(policy.sync(self.root), [policy.CHECK])
        snapshot = users.snapshot
        def rotated(root, key):
            state = snapshot(root, key)
            state.bindings["alice"]["id"] = "0"*16
            return state
        with patch.object(users, "snapshot", side_effect=rotated):
            self.assertEqual(policy.sync(self.root), [policy.CHECK])
        self.assertEqual(self.files(), original)
        store.replace(self.root / store.POLICIES, json.dumps({"alice": "follow"}))
        self.assertEqual(policy.sync(self.root), [policy.CHECK])
        self.assertEqual(self.files()[:4], original[:4])
        store.replace(self.root / store.POLICIES, "{}")
        self.assertEqual(policy.sync(self.root), [])
        self.assertEqual(self.files()[:4], original[:4])

    def test_follow_interrupted_after_account_and_policy_write_recovers_together(self):
        binding = self.apply("create")["binding"]
        self.apply("policy-on", binding)
        old = self.files()
        self.set_rule(access=dict(until=1, paused=False))
        with patch.object(store, "finish", side_effect=SystemExit), self.assertRaises(SystemExit):
            policy.sync(self.root)
        self.assertTrue((self.root / store.PENDING).is_file())
        self.assertNotEqual(old[4], self.files()[4])
        with patch("builtins.print"):
            store.recover(self.root)
        self.assertEqual(self.files(), old)
        self.assertEqual(policy.sync(self.root), [])
        self.assertNotIn("alice", tomllib.loads(self.files()[1])["access"]["users"])

    def test_follow_prune_waits_for_live_proxy_and_scheduled_warnings_are_isolated(self):
        import az_access
        binding = self.apply("create")["binding"]
        self.apply("policy-on", binding)
        self.set_rule(access=dict(until=1, paused=False), temporary=True)
        self.active["alice"] = 1
        self.assertEqual(policy.sync(self.root), [store.ACTIVE])
        self.assertIn("MTProxyL", str(az_access.prune(self.root, lambda *args: self.fail())))
        self.active.clear()
        self.assertEqual(policy.sync(self.root), [])
        users.registry.check_proxy_detach(self.root, self.key, users._card(self.root, self.key)["client_id"],
                                          pruning=True)
        with patch.object(az_access, "sync", return_value={"errors": []}), patch.object(Path, "is_file", return_value=True), \
                patch.object(policy, "sync", return_value=[store.ACTIVE]) as sync:
            result = az_access.scheduled_sync(Path("/"), lambda _: [])
            sync.assert_called_once_with(Path("/"), allow_resume=True, skip_resume=frozenset())
            self.assertEqual(result, {"errors": [], "mt_warnings": [store.ACTIVE]})

    def test_follow_merging_away_a_card_requires_release_including_after_preview(self):
        import az_clients
        import az_bot_profiles
        binding = self.apply("create")["binding"]
        def merge(token=""):
            return az_clients.request(self.root, "merge", self.other, self.key, token)
        plan = merge()
        self.apply("policy-on", binding)
        with self.assertRaisesRegex(ValueError, "MTProxyL"):
            merge(plan["confirm"])
        with self.assertRaisesRegex(ValueError, "MTProxyL"):
            merge()
        other_side = self.wg.with_name("vpn.conf")
        self.fx.put(other_side, "# Client = alice\n[Peer]\nPublicKey = fixture3\n")
        with patch("az_console.protocols", return_value={"vanilla"}):
            with self.assertRaisesRegex(ValueError, "MTProxyL"):
                az_bot_profiles.check(self.root, "profile-delete", self.key, "alice", "vanilla")
        other_side.unlink()
        self.apply("policy-off", binding)
        before = self.files()[:2]
        self.assertTrue(merge(merge()["confirm"])["saved"])
        self.assertEqual(policy.sync(self.root), [])
        self.assertFalse(users.console(self.root, self.other)["binding"])
        self.assertEqual(before, self.files()[:2])

    def test_backup_hint_requires_same_client_login_and_identity_and_new_consent(self):
        binding = self.apply("bind", self.cli()["choices"][0]["id"])["binding"]
        refs = store.export_references(self.root)
        self.assertEqual(len(refs), 1)
        self.apply("unbind", binding)
        path = self.root / store.HINTS
        path.parent.mkdir(parents=True, exist_ok=True)
        store.replace(path, json.dumps(refs))
        choices = self.cli()["choices"]
        self.assertIn("совпадает с архивом", choices[0]["name"])
        self.assertNotIn("link", self.cli()["actions"])
        self.assertNotIn("совпадает", str(users.console(self.root, self.other)))
        self.db.write_text(self.db.read_text().replace("|123|", "|456|"))
        self.assertNotIn("совпадает", str(self.cli()))
        store.replace(path, json.dumps([dict(client="fake", owned=True)]))
        with self.assertRaises(proxy.Refused):
            store.references(path)
        self.assertNotIn("совпадает", str(self.cli()))
        self.assertEqual(store.bindings(self.files()[2]), {})

    def test_orphan_detach_requires_missing_card_exact_name_and_terminal(self):
        self.apply("create")
        name = next(iter(store.bindings(self.files()[2])))
        original = self.files()[:2]
        with patch.object(users.sys.stdin, "isatty", return_value=False), self.assertRaises(proxy.Refused):
            proxy.cli(self.root, "detach")
        with patch.object(users.sys.stdin, "isatty", return_value=True), patch("builtins.print"):
            with patch("builtins.input", side_effect=AssertionError):
                proxy.cli(self.root, "detach")
            self.wg.write_text(self.wg.read_text().replace("fixture1", "unrelated"))
            with patch("builtins.input", return_value=LEGACY), self.assertRaises(proxy.Refused):
                proxy.cli(self.root, "detach")
            self.assertTrue(store.bindings(self.files()[2])[name]["client"])
            with patch("builtins.input", return_value=name):
                proxy.cli(self.root, "detach")
            self.assertEqual(self.files()[:2], original)
            self.assertFalse(store.bindings(self.files()[2])[name]["client"])
            self.assertIn(name, [x["name"] for x in users.console(self.root, self.other)["choices"]])

    def test_vendor_lock_files_replacement_and_stale_consent(self):
        busy = self.root / "run/mtproxyl.lock"
        busy.mkdir()
        with self.assertRaisesRegex(proxy.Refused, "занят"):
            self.cli()
        busy.rmdir()
        plan = self.cli("create")
        (self.root / "var/lib/az-hub/update").mkdir()
        update = self.root / "var/lib/az-hub/update/pending.json"
        update.touch()
        with self.assertRaisesRegex(proxy.Refused, "занят"):
            self.cli("create", "", plan["confirm"])
        update.unlink()
        with self.assertRaises(proxy.Refused):
            self.cli("create", "", plan["confirm"])
        plan = self.cli("create")
        self.db.write_text(self.db.read_text() + "# drift\n")
        with self.assertRaises(proxy.Refused):
            self.cli("create", "", plan["confirm"])
        self.db.chmod(0o644)
        with self.assertRaises(proxy.Refused):
            self.cli()
        self.db.unlink()
        self.db.symlink_to(self.wg)
        with self.assertRaises(proxy.Refused):
            self.cli()
        self.assertEqual(self.config.read_text(), self.baseline[1])

    def test_api_unavailable_and_automatic_rollback_after_writes(self):
        self.published.return_value = False
        with self.assertRaisesRegex(proxy.Refused, "ещё не"):
            self.cli()
        self.published.return_value = True
        real = store.wait

        def fail(root, info, raw):
            if raw != self.baseline[1]:
                self.assertEqual(self.config.read_text(), raw)
                self.assertEqual((self.root / store.PENDING).stat().st_mode & 0o777, 0o600)
                raise proxy.Refused("test")
            return real(root, info, raw)
        with patch.object(store, "wait", side_effect=fail), self.assertRaisesRegex(proxy.Refused, "восстановлены"):
            self.apply("create")
        self.assertEqual(self.files(), self.baseline)
        self.assertFalse((self.root / store.PENDING).exists())

    def test_interrupted_write_manual_recovery_refuses_foreign_changes(self):
        with patch.object(store, "wait", side_effect=SystemExit), self.assertRaises(SystemExit):
            self.apply("create")
        self.assertNotEqual(self.files(), self.baseline)
        with self.assertRaisesRegex(proxy.Refused, "recover"):
            self.cli()
        with self.assertRaises(proxy.Refused):
            proxy.plan(self.root)
        lock = self.root / "run/mtproxyl.lock"
        lock.mkdir(mode=0o700)
        self.fx.put(lock / "pid", f"{os.getpid()}\n", 0o600)
        self.fx.put(lock / "cmd", "az-hub\n", 0o600)
        with self.assertRaisesRegex(proxy.Refused, "занят"):
            proxy.cli(self.root, "recover")
        self.assertTrue(lock.exists())
        self.fx.put(lock / "pid", "99999999\n", 0o600)
        self.fx.put(lock / "cmd", "vendor\n", 0o600)
        with self.assertRaisesRegex(proxy.Refused, "занят"):
            proxy.cli(self.root, "recover")
        self.assertTrue(lock.exists())
        self.fx.put(lock / "cmd", "az-hub\n", 0o600)
        after = self.db.read_text()
        self.db.write_text(after + "# operator edit\n")
        with self.assertRaises(proxy.Refused):
            proxy.cli(self.root, "recover")
        self.assertIn("operator edit", self.db.read_text())
        self.assertFalse(lock.exists())
        self.db.write_text(after)
        with patch("builtins.print"):
            proxy.cli(self.root, "recover")
            proxy.cli(self.root, "recover")
        self.assertEqual(self.files(), self.baseline)
        self.assertFalse((self.root / store.PENDING).exists())

    def test_one_time_expired_or_invalid_cli_ticket(self):
        old = self.cli("create")
        users.discard_plan(self.root)
        with self.assertRaises(proxy.Refused):
            self.cli("create", "", old["confirm"])
        preview = self.cli("create")
        with self.assertRaises(proxy.Refused):
            self.cli("create", "", "a" * 64)
        with patch.object(users.time, "monotonic", return_value=10**12), self.assertRaisesRegex(proxy.Refused, "истекло"):
            self.cli("create", "", preview["confirm"])
        with self.assertRaises(proxy.Refused):
            self.cli("create", "", preview["confirm"])
        self.assertEqual(self.files(), self.baseline)

    def test_revocation_during_reload_rolls_back_without_link(self):
        plan = self.bot("create", actor=44)
        wait = store.wait

        def revoke(root, info, raw):
            if raw != self.baseline[1]:
                self.fx.roles.write_text("{}")
            return wait(root, info, raw)

        with patch.object(store, "wait", side_effect=revoke), self.assertRaisesRegex(proxy.Refused, "восстановлены"):
            self.bot("create", ticket=plan["confirm"], actor=44)
        self.assertEqual(self.files(), self.baseline)
        self.assertFalse((self.root / store.PENDING).exists())
        self.fx.roles.write_text('{"owner":42,"ids":[44]}')
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.bot("create", ticket=plan["confirm"], actor=44)

    def test_bot_roles_optional_independent_approval_and_replay(self):
        self.assertIn("create", self.bot(actor=44)["actions"])
        for actor in (43, 45):
            with self.assertRaises(PermissionError):
                self.bot(actor=actor)
            with self.assertRaises(PermissionError):
                self.bot("create", actor=actor)
        plan = self.bot("create", actor=44)
        self.fx.roles.write_text("{}")
        with self.assertRaises(PermissionError):
            self.bot("create", ticket=plan["confirm"], actor=44)
        self.assertEqual(self.files(), self.baseline)
        self.fx.roles.write_text('{"owner":42,"ids":[44]}')
        az_approval.configure(self.root, "components:on")
        plan = self.bot("create")
        with self.assertRaises(PermissionError):
            self.bot("create", ticket=plan["confirm"])
        with patch("builtins.input", return_value=plan["approval"]), patch("builtins.print") as output:
            az_approval.cli(self.root, plan["approval"])
        self.assertIn("MTProxyL", str(output.call_args_list))
        self.assertNotIn(fx.SECRET, str(output.call_args_list))
        result = self.bot("create", ticket=plan["confirm"])
        self.assertNotIn("link", result)
        self.assertIn("link", self.bot("link", result["binding"], actor=44))
        with self.assertRaises(PermissionError):
            self.bot("link", result["binding"], actor=43)
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.bot("create", ticket=plan["confirm"])
        self.assertEqual(len(store.bindings(self.files()[2])), 1)

    def test_bot_fixed_job_and_no_secret_in_arguments(self):
        raw = self.raw("create", ticket="a" * 64)
        with patch.object(worker, "manager"), patch.object(proxy, "_read", return_value=json.dumps(
                {"ticket": "a" * 64}).encode()), patch.object(subprocess, "run") as run:
            run.return_value.stdout = b'{"ok":true}'
            self.assertEqual(worker.broker(Path("/"), raw), {"ok": True})
            args = run.call_args.args[0]
            self.assertEqual(args[0], "/usr/bin/systemd-run")
            self.assertEqual(args[-2:], ["/opt/antizapret-awg/az_bot_components.py", "--mt-confirm"])
            self.assertIn("--property=ProtectSystem=strict", args)
            self.assertNotIn("a" * 64, str(args))
            self.assertEqual(run.call_args.kwargs["input"], raw)
            with self.assertRaises(PermissionError):
                worker.broker(Path("/"), self.raw("create", ticket="b" * 64))
            run.assert_called_once()
            for action, user, ticket in (("view", "", ""), ("link", "e" * 16, ""),
                                         ("bind", "e" * 16, "a" * 64), ("create", "", "")):
                self.assertFalse(worker._write_request(worker.decode(self.raw(action, user, ticket))[1]))
        for changes in (dict(command="restart"), dict(path="/opt"), dict(user=LEGACY),
                        dict(key="alice"), dict(confirm=True), dict(user=None), dict(command="link")):
            with self.assertRaises(ValueError):
                worker.decode(json.dumps(dict(json.loads(self.raw("view")), **changes)).encode())

    def test_inconsistent_records_protected_custom_limits_and_metadata(self):
        raw = self.config.read_text()
        config = tomllib.loads(raw)
        for db in (RECORD + RECORD, RECORD.replace("true", "false"), RECORD.replace(fx.SECRET, "bad")):
            with self.assertRaises(proxy.Refused):
                store.parse(db, config)
        for data in ("[]", '{"broken":{}}'):
            with self.assertRaises(proxy.Refused):
                store.bindings(data)
        for malformed in (raw.replace('show = ["private_client"]', 'show = []'),
                          raw.replace("[access.users]", "[access.users] # custom")):
            with self.assertRaises(proxy.Refused):
                store.edit(RECORD, malformed, "az_" + "e" * 16, "create")
        with self.assertRaises(proxy.Refused):
            store.edit(RECORD, raw, LEGACY, "disable")
        binding = self.apply("create")["binding"]
        name = next(iter(store.bindings(self.files()[2])))
        self.db.write_text(self.db.read_text().replace("|true|0|0|0|0|||", "|true|0|3|0|0|||"))
        self.assertNotIn("delete", self.cli()["actions"])
        with self.assertRaises(proxy.Refused):
            self.cli("disable", binding)
        meta = store.bindings(self.files()[2])
        meta[name]["identity"] = "0" * 64
        store.replace(self.root / store.BINDINGS, json.dumps(meta))
        self.assertEqual(self.cli()["actions"], ["unbind"])
        with self.assertRaises(proxy.Refused):
            self.cli("link", binding)


if __name__ == "__main__":
    unittest.main()
