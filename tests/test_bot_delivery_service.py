"""Narrow delivery socket, using the actual CLI grant/resolution code on disposable keys."""
import asyncio
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import test_hub_share as fixture

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bot"))
import az_bot_delivery as worker
import aiogram_stub
aiogram_stub.install()
import registry_reader


class Delivery(unittest.TestCase):
    # Reuse the stock WG fixture, without inheriting the entire grant test suite.
    put = fixture.Grants.put
    cards = fixture.Grants.cards
    call = fixture.Grants.call
    apply = fixture.Grants.apply
    issue = fixture.Grants.issue
    get = fixture.Grants.get
    page = fixture.Grants.page

    def setUp(self):
        fixture.Grants.setUp(self)
        self.acl = self.put("opt/antizapret-awg/bot.env", "AWG_BOT_ADMINS=42,43\n")
        self.acl.chmod(0o600)
        self.short = self.call("show")["profiles"][0]["ref"][:20]

    def rpc(self, op, arg="", token="", actor=43, key=None):
        data = dict(op=op, actor=actor, key=self.id if key is None else key, arg=arg, confirm=token)
        result = worker.respond(self.root, json.dumps(data).encode())
        return result.get("payload", result)

    def test_mobile_copy_export_and_original_grant(self):
        import az_console_files as console
        import az_bot_reader as reader
        import importlib
        exporter = importlib.import_module("awg-export")
        self.put("etc/amnezia/amneziawg/obfuscation3.env", "AWG_RandomTrailers=on\n")
        for svc, iface, version in (("antizapret", "antizapret-awg", "2.0"),
                                    ("antizapret3", "antizapret-awg3", "3.1"),
                                    ("antizapret31", "az-awg31", "3.1")):
            with self.subTest(svc=svc):
                self.put(f"etc/amnezia/amneziawg/{iface}.conf", "[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
                raw = self.raw.replace("[Peer]", "Address = 10.1.0.2/32\nDNS = 10.1.0.1\nMTU = 1380\n"
                                       "Jc = 4\n[Peer]\nEndpoint = example.org:443\nPersistentKeepalive = 15\nPublicKey = "+self.pub)
                conf = self.put(f"opt/antizapret-awg/clients/{svc}/{svc}-alex-am.conf", raw)
                self.id = next(c["id"] for c in self.cards() if c["profiles"][0]["service"] == svc)
                token = self.issue()
                grant = self.page(token)["bundles"][0]["file"]
                before = self.get(grant)
                card = self.call("show")
                self.assertEqual(reader.card_view(card)["profiles"][0]["version"], version)
                expected = raw.replace("MTU = 1380", "MTU = 1280")
                with patch.object(worker, "qr", return_value="png") as qr:
                    item, = self.rpc("files", svc+":mobile", key="alex")["files"]
                    qr.assert_called_once_with(expected)
                self.assertTrue(item["mobile"])
                self.assertFalse(item["unchanged"])
                self.assertEqual(item["text"], expected)
                exporter.verify_uri(item["uri"], expected, "mobile")
                with patch.object(console.ui, "choose", return_value=1), patch.object(console, "output") as send:
                    console.local_file(self.root, card, card["profiles"][0], mobile=True)
                    self.assertTrue(send.call_args.args[2].endswith("-mobile.conf"))
                    self.assertEqual(send.call_args.args[3], expected.encode())
                self.assertEqual(self.rpc("files", svc, key="alex")["files"][0]["text"], raw)
                self.assertEqual(conf.read_text(), raw)
                self.assertEqual(self.get(grant), before)
                self.assertEqual(self.page(token)["bundles"][0]["file"], grant)
                conf.write_text(expected)
                same, = self.rpc("files", svc+":mobile", key="alex")["files"]
                self.assertTrue(same["unchanged"])
                self.assertEqual(same["text"], expected)

    def test_mobile_mtu_and_unsupported_services(self):
        raw = self.raw.replace("[Peer]", "[Peer]\nEndpoint = example.org:443\nPublicKey = "+self.pub).encode()
        copy = worker.az_share.mobile_copy
        self.assertEqual(copy(raw), raw.replace(b"[Interface]", b"[Interface]\nMTU = 1280"))
        self.assertEqual(copy(b"# preamble\n"+raw), b"# preamble\n"+copy(raw))
        for mtu in (b"1200", b"1280", b"1320", b"1380"):
            old = raw.replace(b"[Peer]", b"MTU = "+mtu+b"\n[Peer]").replace(b"\n", b"\r\n")
            self.assertEqual(copy(old), old.replace(b"MTU = "+mtu, b"MTU = "+str(min(1280, int(mtu))).encode()))
            self.assertEqual(copy(copy(old)), copy(old))
        for value in (b"MTU = 1380\nMTU = 1320", b"MTU = broken", b"MTU = 0", b"[Peer]"):
            with self.assertRaises(ValueError):
                copy(raw.replace(b"[Peer]", value+b"\n[Peer]"))
        for svc in ("vanilla:mobile", "ovpn:mobile", "vless:mobile", "vpn:mobile:mobile", "vpn:unknown"):
            with self.assertRaises(ValueError):
                self.rpc("files", svc, key="alex")
        self.put("etc/amnezia/amneziawg/obfuscation3.env", "AWG_RandomTrailers=off\n")
        self.put("etc/amnezia/amneziawg/antizapret-awg3.conf", "[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
        self.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf", raw.decode())
        with self.assertRaises(ValueError):
            self.rpc("files", "antizapret3:mobile", key="alex")

    def test_existing_link_and_mutually_exclusive_tickets(self):
        self.put("root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf", self.raw)
        opts = self.rpc("options")["options"]
        wg = next(k for k, label in opts.items() if "WireGuard" in label)
        old = self.issue(wg)
        original = self.page(old)["bundles"][0]["file"]
        self.assertTrue(self.rpc("link")["url"].endswith(old))
        both = ",".join(opts)
        plan = self.rpc("share", both)
        self.assertNotEqual(plan["keep_confirm"], plan["confirm"])
        for op, arg, action in (("share-keep",both,"confirm"),("share",both,"keep_confirm"),
                                ("share-keep",wg,"keep_confirm")):
            with self.assertRaises(ValueError):
                self.rpc(op, arg, plan[action])
        self.assertEqual(len(self.page(old)["bundles"]), 1)
        self.assertTrue(self.rpc("share-keep", both, plan["keep_confirm"])["url"].endswith(old))
        self.assertEqual(len(self.page(old)["bundles"]), 2)
        with self.assertRaises(FileNotFoundError):
            self.rpc("share", both, plan["confirm"])
        self.assertIsNotNone(self.get(original))
        plan = self.rpc("share", wg)
        new = self.rpc("share", wg, plan["confirm"])["url"].split("/")[-1]
        self.assertIsNone(self.get(old))
        self.assertIsNone(self.get(original))
        self.assertEqual(len(self.page(new)["bundles"]), 1)
        self.rpc("unshare", token=self.rpc("unshare")["confirm"])
        self.assertIsNone(self.get(new))

    def test_admin_export_does_not_restore_restricted_file(self):
        old = self.issue()
        direct = self.page(old)["bundles"][0]["file"]
        self.assertTrue(self.rpc("wg-policy", self.short)["conf"])
        arg = self.short + "::off"
        saved = self.rpc("wg-policy", arg, self.rpc("wg-policy", arg)["confirm"])
        self.assertEqual(saved["wg_ref"], self.short)
        self.assertIsNone(self.get(direct))
        self.assertEqual(self.rpc("files", "vanilla", key="alex")["files"][0]["text"], self.raw)
        self.assertIsNone(self.get(direct))
        self.assertNotIn(self.raw, json.dumps(self.rpc("options")))

    def test_changed_credentials_and_revoked_admin(self):
        opts = next(iter(self.rpc("options")["options"]))
        ticket = self.rpc("share", opts)["confirm"]
        with self.assertRaises(FileNotFoundError):
            self.rpc("share", opts, ticket, actor=42)
        self.acl.write_text("AWG_BOT_ADMINS=42\n")
        with self.assertRaises(PermissionError):
            self.rpc("files", "vanilla", key="alex")
        self.acl.write_text("AWG_BOT_ADMINS=42,43\n")
        with self.assertRaises(PermissionError):
            self.rpc("share", opts, ticket)
        with patch.object(worker, "files", wraps=worker.files) as verified:
            def revoke(*args, **kwargs):
                self.acl.write_text("AWG_BOT_ADMINS=42\n")
                return dict(files=[{"text":"private"}])
            verified.side_effect = revoke
            with self.assertRaises(PermissionError):
                self.rpc("files", "vanilla", key="alex")
        self.acl.write_text("AWG_BOT_ADMINS=42,43\n")
        self.wg.write_text("bad key")
        with self.assertRaises(ValueError):
            self.rpc("files", "vanilla", key="alex")

    def test_description_stays_private_until_confirmed(self):
        old = self.issue()
        for op, value in (("describe", "private"), ("publish", ""), ("hide", "")):
            plan = self.rpc(op, value)
            self.assertNotIn("ref", plan["profiles"][0])
            self.rpc(op, value, plan["confirm"])
            self.assertEqual(self.page(old).get("description"), "private" if op=="publish" else None)

    def test_no_paths_commands_extra_flags_or_unbound_confirmations(self):
        for op, key, arg in (("export", "alex", '["--output","/tmp/x"]'),
                             ("subscriptions","alex",'["--page","both"]'),
                             ("files","../alex","vanilla"), ("files","alex","vless"),
                             ("export","--help","[]"), ("confirm","alex",""), ("rotate","alex","bad"),
                             ("prepare","alex","delete"), ("appearance","install","x"),
                             ("page-policy","alex","all:on"), ("share", self.id, "x"),
                             ("repair-quic",self.id,""), ("options",self.id,"anything")):
            with self.subTest(op=op), patch.object(worker.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    self.rpc(op, arg, key=key)
                run.assert_not_called()
        with self.assertRaises(ValueError):
            worker.decode(b'{"op":"export","op":"files","actor":42,"arg":"ovpn","key":"alex","confirm":""}')
        with self.assertRaises(ValueError):
            self.rpc("options", actor=True)

    def test_first_delivery_checks_creation_receipt_before_read(self):
        ref = "c"*64
        with patch.object(worker, "current", return_value=[dict(ref=ref)]), patch.object(worker, "vless") as cli:
            cli.return_value = {"happ":"url", "vpn":"extra"}
            with self.assertRaises(ValueError):
                self.rpc("first", "vless:"+"a"*20, key="alex")
            cli.assert_not_called()
            first = self.rpc("first", "vless:"+ref[:20], key="alex")
            self.assertEqual(set(first), {"happ","qr"})
            cli.assert_called_once_with("subscriptions", "alex", "--app", "happ", "--access", "az")

    def test_stale_replacement_and_expired_ticket(self):
        value = next(iter(self.rpc("options")["options"]))
        self.issue(value)
        stale = self.rpc("share", value)
        fresh = self.issue(value)
        with self.assertRaises(ValueError):
            self.rpc("share-keep", value, stale["keep_confirm"])
        plan = self.rpc("unshare")
        with patch("az_bot_limits.time.monotonic", return_value=10**11), self.assertRaises(PermissionError):
            self.rpc("unshare", token=plan["confirm"])
        self.assertTrue(self.rpc("link")["url"].endswith(fresh))

    def test_delivery_interrupted_between_parts_even_after_regrant(self):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        from bot_admins import Revoked

        def exchange(path, request, timeout):
            return worker.respond(self.root, json.dumps(request).encode())

        async def send():
            scope = registry_reader._delivery.set({})
            try:
                with patch.object(registry_reader, "exchange", exchange):
                    await asyncio.to_thread(registry_reader.deliver, 43, "files", "alex", "vanilla")
                    send_part = AsyncMock()
                    method = SimpleNamespace(chat_id=43, __api_method__="sendDocument")
                    await registry_reader.guard_delivery(send_part, None, method)
                    self.acl.write_text("AWG_BOT_ADMINS=42\n")
                    self.acl.write_text("AWG_BOT_ADMINS=42,43\n")
                    method.__api_method__ = "sendPhoto"
                    with self.assertRaises(Revoked):
                        await registry_reader.guard_delivery(send_part, None, method)
                    send_part.assert_awaited_once()
            finally:
                registry_reader._delivery.reset(scope)
        asyncio.run(send())

    def test_no_retry_or_local_export_if_service_is_down(self):
        with patch.object(registry_reader, "exchange", side_effect=OSError("secret")) as exchange, \
                patch.object(worker.subprocess, "run") as process:
            with self.assertRaises(ValueError) as error:
                registry_reader.deliver(43, "files", "alex", "vanilla")
            self.assertNotIn("secret", str(error.exception))
            exchange.assert_called_once()
            process.assert_not_called()

    def test_vless_admin_file_and_subscription_are_separate(self):
        name = "test"
        with patch.object(worker, "current", return_value=[dict(ref="identity")]), \
                patch.object(worker, "vless") as cli:
            cli.return_value = {"happ":"test", "vpn":"unrequested", "private":"unused"}
            result = self.rpc("subscriptions", json.dumps(["--app","happ","--access","az"]), key=name)
            self.assertEqual(set(result), {"happ","_qr"})
            cli.return_value = {"outbounds":[]}
            for flag in worker.TRANSPORTS:
                args = [flag, "--file-app", "happ", "--mode", "vpn"]
                self.assertEqual(self.rpc("export", json.dumps(args), key=name), cli.return_value)
                cli.assert_called_with("export", name, *args)
            with patch.object(worker, "current", side_effect=[[dict(ref="a")],[dict(ref="b")]]):
                with self.assertRaises(ValueError):
                    self.rpc("export", "[]", key=name)

    def test_vless_changes_validate_before_cli(self):
        bad = (("renew", "-1"), ("renew", "36501"), ("renew", "1\n"), ("renew", ""),
               ("quota", "2GB"), ("quota", "0.0001"), ("quota", "-1"), ("quota", str(2**33)),
               ("quota", "1,2.3"), ("reset-quota", "1"), ("transport", "vpn:edge:on"),
               ("transport", "all:chrome:off"), ("transport", "happ:custom:on"),
               ("transport", "singbox:default:on"), ("transport", "v2rayng:chrome:on:extra"),
               ("transport", "happ:edge:off\n"))
        with patch.object(worker,"vless") as cli:
            for op, arg in bad:
                with self.subTest(op=op, arg=arg), self.assertRaises(ValueError):
                    self.rpc(op, arg, key="alex")
            with self.assertRaises(PermissionError):
                self.rpc("quota", "1", key="alex", actor=999)
            cli.assert_not_called()

    def test_vless_changes_bound_to_exact_values_and_live_grant(self):
        with patch.object(worker, "vless", return_value="b"*32) as cli:
            ticket = self.rpc("quota", "0,5", key="alex")["confirm"]
            self.assertNotEqual(ticket, "b"*32)
            for op, key, arg in (("quota","alex","0"), ("quota","bob","0,5"),
                                 ("reset-quota","alex",""), ("renew","alex","1")):
                with self.assertRaises(ValueError):
                    self.rpc(op, arg, ticket, key=key)
            self.acl.write_text("AWG_BOT_ADMINS=42\n")
            with self.assertRaises(PermissionError):
                self.rpc("quota", "0,5", ticket, key="alex")
            self.acl.write_text("AWG_BOT_ADMINS=42,43\n")
            with self.assertRaises(PermissionError):
                self.rpc("quota", "0,5", ticket, key="alex")
            cli.assert_called_once_with("prepare", "quota", "alex", "43", "0,5")

    def test_vless_individual_changes_through_bridge(self):
        def exchange(path, request, timeout):
            self.assertEqual(path, registry_reader.DELIVERY_SOCKET)
            return worker.respond(self.root, json.dumps(request).encode())

        async def exercise():
            with patch.object(worker, "vless", return_value="b"*32) as cli, \
                    patch.object(registry_reader, "exchange", exchange):
                run = registry_reader.vless_delivery
                for op, value in (("renew","0"), ("renew","36500"), ("quota","0,5"), ("quota","1.125"),
                                  ("quota","0"), ("reset-quota",""), ("transport","happ:edge:off"),
                                  ("transport","vpn:ios:off"), ("transport","singbox:default"),
                                  ("transport","v2rayng:chrome:on")):
                    command = ("prepare", op, "alex", "43") + ((value,) if value else ())
                    nonce = await run(43, command)
                    cli.assert_called_with(*command)
                    self.assertLessEqual(len("vl:confirm:"+nonce),64)
                    with self.assertRaises(RuntimeError):
                        await run(42, ("confirm", nonce, "42"))
                    self.assertTrue((await run(43, ("confirm", nonce, "43")))["saved"])
                    cli.assert_called_with("confirm", "b"*32, "43")
                    with self.assertRaises(RuntimeError):
                        await run(43, ("confirm", nonce, "43"))
                nonce = await run(43, ("prepare", "renew", "alex", "43", "3"))
                registry_reader.cancel_vless(43)
                with self.assertRaises(RuntimeError):
                    await run(43, ("confirm", nonce, "43"))
        asyncio.run(exercise())

    def test_vless_policy_opaque_once_and_bound_to_actor(self):
        def exchange(path, request, timeout):
            self.assertEqual(path, registry_reader.DELIVERY_SOCKET)
            return worker.respond(self.root, json.dumps(request).encode())

        async def exercise():
            with patch.object(worker, "vless", return_value="b"*32) as cli, \
                    patch.object(registry_reader, "exchange", exchange):
                run = registry_reader.vless_delivery
                code = await run(43, ("prepare", "page-policy", "alex", "43", "happ:off"))
                self.assertNotEqual(code, "b"*32)
                with self.assertRaises(RuntimeError):
                    await run(42, ("confirm", code, "42"))
                with self.assertRaises(RuntimeError):
                    await run(43, ("confirm", "b"*32, "43"))
                await run(43, ("confirm", code, "43"))
                cli.assert_called_with("confirm", "b"*32, "43")
                with self.assertRaises(RuntimeError):
                    await run(43, ("confirm", code, "43"))
                self.assertEqual(cli.call_count, 2)
        asyncio.run(exercise())

    def test_safe_errors_only(self):
        message = "Введите цвет в формате #2563EB."
        with patch.object(worker, "respond", side_effect=ValueError(message)):
            self.assertEqual(worker.public_reply(self.root, b"{}"), {"error":"validation", "message":message})
        with patch.object(worker, "respond", side_effect=ValueError("private URL")):
            with self.assertRaises(ValueError):
                worker.public_reply(self.root, b"{}")

    def test_appearance_ticket_does_not_survive_regrant(self):
        roles = self.acl.with_name(".bot-superadmins.json")
        roles.write_text(json.dumps(dict(owner=42, ids=[43])))
        roles.chmod(0o600)
        with patch.object(worker.subprocess, "run") as run:
            run.return_value.stdout = b'{"revision":"original"}'
            token = self.rpc("appearance", key="heading", arg="Demo")["revision"]
            roles.unlink()
            replacement = roles.with_suffix(".new")
            replacement.write_text(json.dumps(dict(owner=42, ids=[43])))
            replacement.chmod(0o600)
            replacement.replace(roles)
            with self.assertRaises((ValueError, PermissionError)):
                self.rpc("appearance", key="heading", arg="Demo", token=token)
            self.assertEqual(run.call_count, 1)
            token = self.rpc("appearance", key="heading", arg="Demo")["revision"]
            run.return_value.stdout = b'{"ok":true}'
            self.assertTrue(self.rpc("appearance", key="heading", arg="Demo", token=token)["ok"])
            self.assertTrue(json.loads(run.call_args.kwargs["input"])["apply"])

    def test_appearance_is_manager_only(self):
        with patch.object(worker.subprocess, "run") as run:
            with self.assertRaises(PermissionError):
                self.rpc("appearance", key="")
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
