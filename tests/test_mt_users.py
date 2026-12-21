"""MTProxyL card actions on a disposable root. No vendor scripts or external sockets."""
import json
import os
from pathlib import Path
import subprocess
import tomllib
import unittest
from unittest.mock import patch

import test_mtproxyl as fx
import az_approval
import az_bot_components as worker
import az_mt_store as store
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
        self.config.write_text(fx.CONFIG.replace("[server]", '[general.links]\nshow = ["private_client"]\n[server]'))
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
        return {name: dict(connections=self.active.get(name, 0), link="https://t.me/proxy?secret=" + key)
                for name, key in config["access"]["users"].items()}

    def files(self):
        return [store.read(self.root, f) for f in store.FILES]

    def cli(self, op="view", user="", ticket=""):
        return users.console(self.root, self.key, op, user, ticket)

    def apply(self, op, user=""):
        preview = self.cli(op, user)
        self.assertNotIn(fx.SECRET, str(preview))
        return self.cli(op, user, preview["confirm"])

    def bot(self, command="view", user="", ticket="", actor=42):
        return worker.respond(self.root, self.raw(command, user, ticket, actor))

    def raw(self, command, user="", ticket="", actor=42):
        return json.dumps(dict(op="mt_user", actor=actor, key=self.key, command=command,
                               user=user, confirm=ticket)).encode()

    def test_existing_link_is_read_only_and_card_scoped(self):
        before = self.fx.snapshot()
        option = self.cli()["choices"][0]
        self.assertEqual(option["name"], LEGACY)
        with self.assertRaises(proxy.Refused):
            users.console(self.root, self.other, "bind", option["id"])
        view = self.apply("bind", option["id"])
        self.assertEqual(view["actions"], ["link", "unbind"])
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
        self.assertEqual(self.cli()["actions"], ["link", "unbind"])
        for op in ("delete", "disable"):
            with self.assertRaises(proxy.Refused):
                self.cli(op, binding)
            with self.assertRaisesRegex(proxy.Refused, "последнюю"):
                store.edit(self.db.read_text(), self.config.read_text(), name, op)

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
