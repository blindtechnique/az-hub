"""Exercise the isolated component broker without running real systemd jobs."""
import asyncio
import json
import os
import socket
import unittest
from unittest.mock import AsyncMock, patch

import test_bot_components as fixture
import az_bot_components as worker
import registry_reader


class PreviewUnit(unittest.TestCase):
    def test_only_network_plans_get_nft_access(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp, patch.object(worker.subprocess, "run") as run:
            root = Path(tmp)
            bundle = root / worker.BASE / "components.pyz"
            bundle.parent.mkdir(parents=True)
            bundle.touch()
            run.return_value.stdout = b'{}'
            for kind in sorted(worker.KINDS):
                worker.invoke(root, "plan", kind=kind, value="demo.example.org")
                args = run.call_args.args[0]
                self.assertNotIn("demo.example.org", args)
                self.assertEqual(json.loads(run.call_args.kwargs["input"])["kind"], kind)
                if kind in ("awg2", "awg31", "vless"):
                    self.assertEqual(args[0], "/usr/bin/systemd-run")
                    self.assertEqual([x for x in args if "CapabilityBoundingSet" in x],
                                     ["--property=CapabilityBoundingSet=CAP_NET_ADMIN"])
                    for prop in ("ProtectSystem=strict", "NoNewPrivileges=yes", "PrivateTmp=yes",
                                 "ProtectKernelModules=yes", "RestrictNamespaces=yes"):
                        self.assertIn("--property=" + prop, args)
                    self.assertIn("--wait", args)
                else:
                    self.assertEqual(args[0], "/usr/bin/python3")
                worker.invoke(root, "start", kind=kind)
                self.assertEqual(run.call_args.args[0], ["/usr/bin/python3", "-IB", str(bundle)])


class ComponentsService(unittest.TestCase):
    command = fixture.Components.command

    def setUp(self):
        fixture.Components.setUp(self)
        self.base = self.root / worker.BASE
        self.base.mkdir(parents=True)
        self.env = self.base / "bot.env"
        self.env.write_text("AWG_BOT_ADMINS=42,43,44\n")
        self.env.chmod(0o600)
        self.roles = self.base / ".bot-superadmins.json"
        self.roles.write_text(json.dumps(dict(owner=42,ids=[44])))
        self.roles.chmod(0o600)
        self.started = []
        self.previews = []

        def bundle(root, op, **args):
            self.assertEqual(root, self.root)
            if op == "start":
                self.started.append(args)
                return dict(job="0"*20)
            # Exercise the actual planner, including automatic UDP port allocation.
            result = fixture.c.request(self.bundle,dict(op=op,**args))
            if op == "plan":
                self.previews.append(dict(result))
            return result
        stub = patch.object(worker,"invoke",side_effect=bundle)
        self.invoke = stub.start()
        self.addCleanup(stub.stop)

    def call(self, actor, op, **params):
        return worker.respond(self.root,json.dumps(dict(actor=actor,op=op,**params)).encode())

    def plan(self, actor=42, kind="awg2", value="entry.example.org"):
        return self.call(actor,"plan",kind=kind,value=value)

    def test_owner_only_ingress_and_single_use_ticket(self):
        import az_entrypoints as entry
        def call(mode, confirm="", actor=42):
            return self.call(actor, "ingress", mode=mode, value="", confirm=confirm)
        for actor in (43, 44):
            self.assertRaises(PermissionError, call, "", actor=actor)
        self.assertIn("Антисканер", str(call("")))
        plan = call("watch")
        self.assertFalse((self.root / entry.PATH).exists())
        self.assertIn("сохранены", str(call("watch", plan["confirm"])))
        self.assertGreater(entry.read(self.root)["current"]["since"], 0)
        self.assertRaisesRegex(worker.Refused, "уже использован", call, "watch", plan["confirm"])
        self.invoke.assert_not_called()

    def test_exact_schema_and_peer(self):
        valid = dict(actor=42,op="plan",kind="awg31",value="site.example.org")
        for extra in (dict(op="worker"),dict(value="line\nline"),dict(value="a"*301),
                      dict(actor=True),dict(kind="other"),dict(bundle="/tmp/file"),
                      dict(issued=123),dict(digest="0"*64),dict(command="unknown")):
            with self.assertRaises(ValueError):
                worker.decode(json.dumps({**valid,**extra}).encode())
        for data in (b'{"op":"status","actor":42,"actor":44}',
                     b'{"op":"home","actor":42,"enabled":1,"confirm":""}',
                     b'{"op":"start","actor":42,"confirm":""}'):
            with self.assertRaises(ValueError):
                worker.decode(data)
        client, server = socket.socketpair()
        with client,server,patch.object(worker,"reply") as reply:
            worker.serve(server, os.geteuid()+1, self.root)
            reply.assert_not_called()
        self.invoke.assert_not_called()

    def test_no_direct_fallback(self):
        with patch.object(registry_reader,"COMPONENT_SOCKET",str(self.root/"missing")), \
                patch.object(fixture.bot.bot_components,"call_installer",side_effect=AssertionError), \
                patch.object(fixture.bot.bot_admins,"request_actor",return_value=42), \
                patch.object(fixture.bot,"manager",return_value=True), \
                patch.object(registry_reader,"isolated",return_value=True):
            with self.assertRaisesRegex(ValueError,"Служба компонентов"):
                asyncio.run(fixture.bot.component_call("status"))

    def test_ordinary_or_revoked_admin_cannot_operate(self):
        for uid in (43,45):
            for op, args in (("plan",dict(kind="page",value="")), ("status",{}),
                             ("start",dict(confirm="a"*64)), ("home",dict(enabled=False,confirm=""))):
                with self.assertRaises(PermissionError):
                    self.call(uid,op,**args)
        self.invoke.assert_not_called()
        self.assertEqual(self.call(44,"status")["state"], "idle")
        token = self.plan(44)["confirm"]
        self.roles.write_text("{}")
        with self.assertRaises(PermissionError):
            self.call(44,"start",confirm=token)
        self.assertFalse(self.started)

    def test_delegation_changes_during_authorization(self):
        lookup = worker.hub_update.managers

        def demote(*args):
            result = lookup(*args)
            changed = self.roles.with_suffix(".new")
            changed.write_text("{}")
            changed.chmod(0o600)
            changed.replace(self.roles)
            return result
        with patch.object(worker.hub_update, "managers", side_effect=demote):
            with self.assertRaises(PermissionError):
                self.call(44, "status")
        self.invoke.assert_not_called()
        self.assertEqual(self.call(42, "status")["state"], "idle")

    def test_component_requires_independent_approval_of_exact_ports(self):
        import az_approval
        (self.root/"etc").mkdir(exist_ok=True)
        az_approval.cli(self.root, "components:on")
        plan = self.plan(44)
        with self.assertRaises(PermissionError):
            self.call(44, "start", confirm=plan["confirm"])
        self.assertFalse(self.started)
        with patch("builtins.input", return_value=plan["approval"]), patch("builtins.print") as output:
            az_approval.cli(self.root, plan["approval"])
        self.assertIn(self.previews[-1]["value"], str(output.call_args_list))
        self.assertIn(self.previews[-1]["digest"], str(output.call_args_list))
        self.assertTrue(self.call(44, "start", confirm=plan["confirm"])["started"])
        with self.assertRaises(FileNotFoundError):
            self.call(44, "start", confirm=plan["confirm"])
        self.assertEqual(len(self.started), 1)

    def test_canonical_awg_ports_and_single_use(self):
        for actor, kind in ((42,"awg2"),(44,"awg31")):
            info = self.plan(actor,kind)
            self.assertEqual(set(info),{"text","confirm"})
            expected = self.previews[-1]
            self.assertEqual(len(expected["value"].split()),3)
            with self.assertRaises((ValueError, FileNotFoundError)):
                self.call(86-actor,"start",confirm=info["confirm"])
            self.assertTrue(self.call(actor,"start",confirm=info["confirm"])["started"])
            self.assertEqual(expected,self.previews[-1])
            self.assertEqual(self.started[-1]["digest"],expected["digest"])
            with self.assertRaises((ValueError, FileNotFoundError)):
                self.call(actor,"start",confirm=info["confirm"])
        self.assertEqual(len(self.started),2)

    def test_detached_awg_cannot_publish_after_role_regrant_in_package_step(self):
        import az_job_limits as jobs
        token = self.plan(44)["confirm"]
        self.call(44, "start", confirm=token)
        role = self.started[-1]["role"]
        self.assertEqual(role, jobs.delegation(44, worker.manager(self.root, 44)))
        plan = fixture.a.inspect("awg2", "entry.example.org", "")
        def packages(*args, **kwargs):
            old = self.roles.read_bytes()
            self.roles.write_text("{}")
            self.roles.unlink()
            self.roles.write_bytes(old)
            self.roles.chmod(0o600)
        verify = jobs.check_manager
        with (patch.dict(os.environ, AZ_HUB_JOB_ROLE=role),
              patch.object(jobs, "check_manager", side_effect=lambda: verify(self.root)),
              patch.object(fixture.a.sp, "run", side_effect=packages) as apt,
              patch.object(fixture.a, "deploy_tools") as deploy):
            with self.assertRaises(PermissionError):
                fixture.a.install(plan)
            apt.assert_called_once()
            deploy.assert_not_called()
        self.assertFalse((fixture.a.aw.ETC / "services.env").exists())

    def test_worker_stops_between_commands_and_rejects_bad_delegation(self):
        import az_job_limits as jobs
        c = fixture.c
        token = self.plan(44)["confirm"]
        self.call(44, "start", confirm=token)
        req = self.started[-1]
        job = "a"*20
        folder = c.STORE/job
        folder.mkdir(parents=True)
        (folder/"request.json").write_text(json.dumps(req))
        verify = jobs.check_manager
        def drop(cmd):
            self.roles.write_text("{}")
        plan = dict(req, commands=[["one"], ["two"]])
        with (patch.dict(os.environ), patch.object(c, "plan", return_value=plan),
              patch.object(jobs, "check_manager", side_effect=lambda: verify(self.root)),
              patch.object(c, "status") as status, patch.object(c, "run", side_effect=drop) as run):
            with self.assertRaises(PermissionError):
                c.worker(self.bundle, job)
            run.assert_called_once_with(["one"])
            self.assertEqual(status.call_args.args[0], "error")
        for value in ("", "cli", "0:abc", "44:invalid"):
            with patch.dict(os.environ, AZ_HUB_JOB_ROLE=value), self.assertRaises(PermissionError):
                verify(self.root)

    def test_vless_page_home_and_stale_bundle(self):
        c = fixture.c
        c.BASE.write_text("https://example.org:8443/az")
        with (patch.object(c, "run",return_value='{"az":"a","vpn":"b","transit":"c","fake":"d"}'),
              patch.object(c, "free_tcp"), patch.object(c.shutil,"which",return_value=None),
              patch.object(c.platform,"machine",return_value="x86_64")):
            for kind,value in (("vless","entry.example.org 443"),("page",""),("home","")):
                token = self.plan(42,kind,value)["confirm"]
                self.call(42,"start",confirm=token)
                self.assertEqual(self.started[-1]["kind"],kind)
            token = self.plan(42,"page","")["confirm"]
            self.bundle.write_bytes(b"changed")
            with self.assertRaises(worker.Refused):
                self.call(42,"start",confirm=token)
            self.assertEqual(len(self.started),3)

    def test_expired_superseded_or_changed_during_validation(self):
        old = self.plan()["confirm"]
        latest = self.plan()["confirm"]
        with self.assertRaises(ValueError):
            self.call(42,"start",confirm=old)
        with patch("az_bot_limits.time.monotonic",return_value=float("inf")), self.assertRaises(PermissionError):
            self.call(42,"start",confirm=latest)
        token = self.plan(44)["confirm"]
        original = self.invoke.side_effect

        def revoke(*args, **kw):
            result = original(*args, **kw)
            self.roles.write_text("{}")
            return result
        self.invoke.side_effect = revoke
        with self.assertRaises(PermissionError):
            self.call(44,"start",confirm=token)
        self.assertFalse(self.started)

    def test_home_requires_existing_site_boolean_and_matching_preview(self):
        import az_approval
        (self.root/"etc").mkdir(exist_ok=True)
        az_approval.cli(self.root, "components:on")
        with self.assertRaises(worker.Refused):
            self.call(42,"home",enabled=True,confirm="")
        with patch.object(worker,"present",return_value=True):
            self.invoke.side_effect = None
            self.invoke.return_value = dict(revision="first", managed=False, root="https://example.org/",
                                            settings=dict(public=False,icon="private"))
            plan = self.call(44,"home",enabled=False,confirm="")
            self.assertNotIn("approval", plan)
            self.assertEqual(plan["settings"],{"public":False})
            with self.assertRaises(ValueError):
                self.call(44,"home",enabled=True,confirm=plan["confirm"])
            self.invoke.return_value["root"] = "https://changed.example.org/"
            with self.assertRaises(worker.Refused):
                self.call(44,"home",enabled=False,confirm=plan["confirm"])
            self.assertFalse(any(c.kwargs.get("apply") for c in self.invoke.call_args_list))

    def test_settings_views_are_scoped_and_do_not_return_keys(self):
        state = dict(vless=True, awg2=True, third_version="3.1", parallel31=True)
        data = dict(port=443, private="secret", users=["secret"], sid="secret",
                    titles=dict(az="example", current="example", example="example · alex", extra="secret"),
                    happ_flags=dict(az="DE", other="secret"))
        with patch.object(worker, "features", return_value=state), patch.object(worker.subprocess, "run") as call:
            call.return_value.stdout = json.dumps(data).encode()
            with self.assertRaises(PermissionError):
                self.call(43,"view",kind="vless")
            call.assert_not_called()
            info = self.call(42,"view",kind="vless")
            self.assertEqual(call.call_args.args[0],["/usr/local/bin/az-vless","settings"])
            self.assertEqual(info["port"],443)
            self.assertEqual(info["titles"], dict(az="example", current="example", example="example · alex"))
            self.assertNotIn("secret",json.dumps(info))
            call.return_value.stdout = b"profile"
            for kind,flags in (("2",[]), ("3",["--v3"]), ("31",["--v31"])):
                self.assertEqual(self.call(44,"view",kind=kind),{"text":"profile"})
                self.assertEqual(call.call_args.args[0],["/usr/local/bin/awg-obfuscation",*flags,"--show"])
            with self.assertRaises(ValueError):
                self.call(44,"view",kind="3",args=["--regenerate"])
        for action in ("azcfg:openvpn","azcfg:menu","azcfg:dco","obf:show:3"):
            self.assertFalse(registry_reader.needs_worker(action))
        for action in ("azcfg:dcoset:y","azcfg:clear:include-hosts","obf:regen:3","parallel31:apply:keep"):
            self.assertTrue(registry_reader.needs_worker(action))

    def test_preview_keeps_approval_out_of_callback_and_worker_arguments(self):
        async def test():
            state, message, data = AsyncMock(), AsyncMock(), {}
            state.clear.side_effect = data.clear
            state.get_data.side_effect = lambda: dict(data)
            state.update_data.side_effect = lambda **kw: data.update(kw)
            code = "ab" * 8
            call = AsyncMock(return_value=dict(text="AWG 3.1", confirm="cd"*32, approval=code))
            await fixture.bot.bot_components.preview(message, state, "awg31", "", call=call)
            self.assertIn("az-hub --approval " + code, message.answer.await_args.args[0])
            self.assertNotIn(code, str(message.answer.await_args.kwargs))
            self.assertEqual(data["component_pending"][2], dict(confirm="cd"*32))
        asyncio.run(test())

    def test_back_during_preview_keeps_next_screen(self):
        async def test():
            state, message = AsyncMock(), AsyncMock()
            data = {}
            state.clear.side_effect = data.clear
            state.get_data.side_effect = lambda: dict(data)
            state.update_data.side_effect = lambda **kw: data.update(kw)
            async def slow(*args,**kw):
                await state.clear()
                await state.update_data(next_screen=True)
                return dict(text="late",confirm="stale")
            await fixture.bot.bot_components.preview(message,state,"home","",call=slow)
            message.answer.assert_not_awaited()
            self.assertEqual(data,dict(next_screen=True))
        asyncio.run(test())


if __name__ == "__main__":
    unittest.main()
