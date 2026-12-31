"""Focused broker tests on synthetic roles, list files and command records."""
import asyncio
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"overlay/bin"))
import az_bot_settings as service
import aiogram_stub
aiogram_stub.install()
import protocol_settings as ui


class JobPermissions(unittest.TestCase):
    def test_list_refresh_repairs_only_generated_dns_zones(self):
        from az_job_limits import refresh_lists
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            generated = root/"root/antizapret/result"
            target = root/"etc/knot-resolver"
            for directory in (generated, target):
                directory.mkdir(parents=True)
                for name in ("proxy", "deny", "secret", "warp"):
                    path = directory/(name+".rpz")
                    path.write_bytes(b"same" if directory == generated or name != "deny" else b"diff")
                    path.chmod(0o600)
            os.link(target/"warp.rpz", target/"other")
            with patch.object(os, "umask") as mask, patch.object(os, "execv") as start:
                refresh_lists(root)
            mask.assert_called_once_with(0o022)
            start.assert_called_once_with("/bin/bash", ["bash", str(generated.parent/"doall.sh")])
            for path in (generated/"proxy.rpz", target/"proxy.rpz"):
                self.assertEqual(path.stat().st_mode & 0o777, 0o644)
            for path in (target/"deny.rpz", target/"warp.rpz", target/"secret.rpz", generated/"secret.rpz"):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_openvpn_menu_ids_and_package_scope(self):
        from az_job_limits import patch_script
        modern = """if [[ "$1" =~ ^[1-4]$ ]]; then
    echo '1) None 3) Strong 4) Error-Free'
fi
apt-get update
apt-get install -f -y
apt-get dist-upgrade -y --fix-missing -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
apt-get install -y openvpn curl
    apt-get autoremove --purge -y
apt-get clean
make install
"""
        for choice, expected in zip("012", "134"):
            script, n = patch_script(modern, choice)
            self.assertEqual(n, expected)
            self.assertIn("apt-get --no-remove install -y openvpn curl", script)
            self.assertIn("make install", script)
            for unsafe in ("dist-upgrade", "autoremove", "install -f", "apt-get clean"):
                self.assertNotIn(unsafe, script)
            self.assertEqual(patch_script('if [[ "$1" =~ ^[0-2]$ ]]; then', choice)[1], choice)
        for source, choice in ((modern, "3"), ("unknown", "1"), (modern + "apt-get upgrade", "1")):
            with self.assertRaises(ValueError):
                patch_script(source, choice)

    def test_background_job_denies_stale_grant_before_and_after_command(self):
        job = dict(actor=42, op="certificate", value="", epoch="valid")
        with patch.object(service,"access",side_effect=["revoked","valid","revoked"]), \
                patch.object(service.subprocess,"run") as run:
            with self.assertRaises((ValueError, PermissionError)):
                service.execute(job)
            run.assert_not_called()
            with self.assertRaises((ValueError, PermissionError)):
                service.execute(job)
            run.assert_called_once()

    def test_vless_job_filters_private_fields_and_uses_bound_nonce(self):
        job = dict(actor=44, op="vless", value=["--primary","tcp"], epoch=[1,2])
        nonce = "f"*32
        response = dict(titles={"az":"Test"}, private_key="secret", nonce=nonce,
                        certificate=dict(domain="example.test", key="secret"), notes=["info"])
        with patch.object(service,"access",return_value=[1,2]), patch.object(service.subprocess,"run") as run:
            run.return_value.stdout = json.dumps(response).encode()
            view = service.execute(job)
            self.assertNotIn("secret",json.dumps(view))
            self.assertEqual(view["nonce"],nonce)
            self.assertEqual(run.call_args.args[0][-2:],["--prepare","44"])
            run.return_value.stdout = json.dumps(dict(titles={},result="secret")).encode()
            view = service.execute(dict(job,nonce=nonce))
            self.assertNotIn("secret",json.dumps(view))
            self.assertEqual(run.call_args.args[0][2:],["--confirm",nonce,"--admin","44"])
            run.reset_mock()
            with self.assertRaises(ValueError):
                service.execute(dict(job,nonce="expired"))
            run.assert_not_called()

    def test_limits_for_writes(self):
        import az_job_limits as limits
        with patch.object(service.subprocess, "run") as run:
            run.return_value.stdout = b"{}"
            for op in ("vless", "awg", "patch", "dco", "refresh", "warp-reconnect"):
                service.launch({"op":op})
                cmd = run.call_args.args[0]
                self.assertIn("--property=NoNewPrivileges=yes", cmd)
                self.assertIn("--property=ProtectKernelModules=yes", cmd)
                self.assertEqual("CAP_SYS_ADMIN" in str(cmd), op == "vless")
                self.assertEqual("CAP_NET_ADMIN" in str(cmd), op in ("vless","awg","refresh"))
                self.assertNotIn("CAP_SYS_PTRACE", str(cmd))
                if op == "warp-reconnect":
                    self.assertIn("--property=CapabilityBoundingSet=", cmd)
                    self.assertIn("--property=IPAddressDeny=any", cmd)
                    self.assertIn("--property=ProtectSystem=strict", cmd)
                    self.assertIn("--property=ReadWritePaths=/root/antizapret /run/az-hub-components.lock", cmd)
                    self.assertIn("-/root/antizapret/update.sh", str(cmd))
                if op == "dco":
                    self.assertIn("--property=LogsDirectory=az-hub-dco", cmd)
                    self.assertIn("--property=ReadWritePaths=/etc/openvpn/server", cmd)
            run.reset_mock()
            with self.assertRaises(ValueError):
                service.launch({"op":"prune"})
            run.assert_not_called()
        with self.assertRaises(ValueError):
            limits.properties("other")

    def test_certificate_status_has_no_capabilities(self):
        with patch.object(service.subprocess, "run") as run:
            run.return_value.stdout = b"{}"
            service.launch({"op": "certificate"})
            cmd = run.call_args.args[0]
            for option in ("CapabilityBoundingSet=", "NoNewPrivileges=yes", "ProtectSystem=strict",
                           "RestrictNamespaces=yes", "ReadWritePaths=-/run/az-vless.lock"):
                self.assertIn("--property=" + option, cmd)
            self.assertEqual(cmd[-1], "--execute")
            self.assertNotIn("certificate", cmd)


class Settings(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root/"opt/antizapret-awg"
        self.base.mkdir(parents=True)
        self.env = self.base/"bot.env"
        self.env.write_text("AWG_BOT_ADMINS=42,43,44\n")
        self.env.chmod(0o600)
        self.roles = self.base/".bot-superadmins.json"
        self.roles.write_text(json.dumps(dict(owner=42,ids=[44])))
        self.roles.chmod(0o600)
        self.config = self.root/"root/antizapret/config"
        self.config.mkdir(parents=True)
        self.which = "include-hosts"
        self.path = self.config/"include-hosts.txt"
        self.path.write_text("first\nold\n")
        self.path.chmod(0o640)
        self.services = self.root/service.SERVICES.relative_to("/")
        self.services.parent.mkdir(parents=True)
        self.services.write_text("LAYER2=1\nLAYER3=1\n")
        self.stub(service.lists,"CONFIG",self.config)
        self.jobs = self.stub(service,"launch",return_value={"ok":True})
        self.stub(service,"count",return_value=3)

    def stub(self,obj,name,*args,**kwargs):
        p = patch.object(obj,name,*args,**kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def call(self,actor,op,value="",confirm=""):
        raw = json.dumps(dict(actor=actor,op=op,value=value,confirm=confirm)).encode()
        return service.respond(self.root,raw)

    def test_openvpn_runtime_modes_are_independent(self):
        import az_openvpn_status as status
        live = dict(ActiveState="active", MainPID="345")
        state = self.stub(status.linux, "properties", return_value=live)
        dco = self.stub(status.linux, "dco_status", return_value=(True, 1))
        binary = self.stub(status.linux, "executable", return_value="/usr/local/sbin/openvpn")
        mode = self.stub(status, "patch_mode", return_value="Strong")
        cache = {}

        def read(dev="antizapret-udp"):
            return status.instance(Path("/"), dev, cache)

        self.assertEqual(read(), "DCO вкл. · патч Strong")
        dco.return_value = (False, 0)
        self.assertEqual(read("vpn-tcp"), "DCO выкл. · патч не применяется")
        binary.assert_called_once_with("345", stock_openvpn="antizapret-udp")
        dco.side_effect = OSError("private")
        self.assertEqual(read("vpn-udp"), "DCO не подтверждён · патч Strong")
        mode.assert_called_once()
        dco.side_effect = None
        binary.side_effect = PermissionError("private")
        self.assertEqual(read(), "DCO выкл. · патч не подтверждён")
        state.side_effect = [dict(ActiveState="inactive"), dict(ActiveState="failed"),
                             live, dict(live, MainPID="346")]
        self.assertEqual(read(), "остановлен")
        self.assertEqual(read(), "ошибка службы")
        self.assertEqual(read(), "служба меняет состояние")

    def test_patch_requires_matching_build_or_stock_package(self):
        import az_openvpn_status as status
        import hashlib
        local = "/usr/local/sbin/openvpn"
        binary = self.root / local[1:]
        binary.parent.mkdir(parents=True)
        binary.write_bytes(b"fixture")
        src = self.root / "usr/local/src/openvpn/src/openvpn"
        src.mkdir(parents=True)
        header, build = src / "socket.h", src / "openvpn"
        for value, expected in (("0", "Strong"), ("1", "Error-Free"), ("random() & 1", "Random")):
            header.write_text(f"    _Bool error_free = {value};\n")
            build.write_bytes(binary.read_bytes())
            self.assertEqual(status.patch_mode(self.root, local), expected)
        os.utime(build, (10, 10))
        self.assertEqual(status.patch_mode(self.root, local), status.UNKNOWN)
        build.write_bytes(b"changed")
        self.assertEqual(status.patch_mode(self.root, local), status.UNKNOWN)
        stock = "/usr/sbin/openvpn"
        package = self.root / stock[1:]
        package.parent.mkdir(parents=True)
        package.write_bytes(b"original")
        sums = self.root / "var/lib/dpkg/info/openvpn.md5sums"
        sums.parent.mkdir(parents=True)
        sums.write_text(hashlib.md5(b"original", usedforsecurity=False).hexdigest() + "  usr/sbin/openvpn\n")
        self.assertEqual(status.patch_mode(self.root, stock), "выкл.")
        package.write_bytes(b"other")
        self.assertEqual(status.patch_mode(self.root, stock), status.UNKNOWN)

    def test_current_settings_are_read_only_in_bot_and_cli(self):
        import az_console_protocols as console
        import az_openvpn_status as status
        configs = self.root / "etc/openvpn/server"
        configs.mkdir(parents=True)
        for dev in ("antizapret-udp", "vpn-tcp"):
            (configs / (dev + ".conf")).touch()
        meta = self.services.with_name("obfuscation.meta")
        meta.write_text("META_PRESET='medium'\nMETA_TEMPLATE=dns\nPrivateKey=private\n")
        probe = self.stub(status, "instance", side_effect=lambda root, dev, cache:
                          "DCO вкл. · патч Strong" if dev == "antizapret-udp" else "остановлен")
        for op, value in (("openvpn-status", ""), ("awg-status", "2")):
            with self.assertRaises(PermissionError):
                self.call(43, op, value)
            with self.assertRaises(ValueError):
                self.call(42, op, "../private")
        probe.assert_not_called()
        self.assertEqual(self.call(44, "awg-status", "2")["text"], "Пресет · medium · Шаблон · dns")
        meta.write_text("META_PRESET=private\n")
        self.assertEqual(self.call(42, "awg-status", "2")["text"], "Пресет не определён")
        expected = "AntiZapret UDP · DCO вкл. · патч Strong\nVPN TCP · остановлен"
        self.assertEqual(self.call(42, "openvpn-status")["text"], expected)
        self.stub(ui.registry_reader, "features", return_value=dict(openvpn=True))
        self.stub(ui.bot_admins, "request_actor", return_value=42)
        remote = self.stub(ui, "call", AsyncMock(side_effect=lambda *args: self.call(42, *args)))
        c, state, show = SimpleNamespace(from_user=SimpleNamespace(id=42)), AsyncMock(), AsyncMock()
        state.get_data.return_value = {}
        for action in ("azcfg:openvpn", "azcfg:patch", "azcfg:dco"):
            asyncio.run(ui.handle(c, state, action, show=show, edits={}, input_state=None,
                                  is_admin=lambda _: True, is_manager=lambda _: True, view=None))
            self.assertIn(expected, show.await_args.args[1])
            remote.assert_awaited_with("openvpn-status")
        with patch.object(status.linux, "dco_managed", return_value=True):
            asyncio.run(ui.handle(c, state, "azcfg:openvpn", show=show, edits={}, input_state=None,
                                  is_admin=lambda _: True, is_manager=lambda _: True, view=None))
            rows = show.await_args.args[2].inline_keyboard
            self.assertEqual([b.callback_data for row in rows for b in row], ["azcfg:patch", "component:list"])
            asyncio.run(ui.handle(c, state, "azcfg:dco", show=show, edits={}, input_state=None,
                                  is_admin=lambda _: True, is_manager=lambda _: True, view=None))
            self.assertIn("Ручная смена DCO заблокирована", show.await_args.args[1])
            rows = show.await_args.args[2].inline_keyboard
            self.assertEqual([b.callback_data for row in rows for b in row], ["azcfg:openvpn"])
        remote.side_effect = PermissionError("private")
        self.assertEqual(asyncio.run(service.lists.openvpn_status(remote)), ("Состояние OpenVPN не подтверждено.", False))
        menu = self.stub(console.ui, "choose", return_value=0)
        job = self.stub(console, "job")
        console.openvpn(self.root)
        self.assertIn(expected, menu.call_args.args[2])
        job.assert_not_called()
        self.jobs.assert_not_called()

    def test_vless_current_values_match_bot_and_cli(self):
        import az_console_protocols as console
        import vless_settings
        settings = dict(base="https://example.org:8443", tls_port=0, xhttp_port=9443,
                        happ_flags={"az":"DE"}, key_days=0, sid_days=7, sniffing="route",
                        happ_fingerprint="firefox", update_hours=4)
        for key, value in (("xhttp-tls-port", "выключен"), ("subscription-port", "8443"),
                           ("xhttp-port", "9443"), ("happ-az-flag", "DE"), ("happ-vpn-flag", "нет"),
                           ("key-days", "автосмена выключена"), ("sid-days", "каждые 7 дн."),
                           ("happ-fingerprint", "firefox"), ("update-hours", "каждые 4 ч"),
                           ("sniffing", "Только маршрутизация")):
            with self.subTest(key=key):
                self.assertEqual(vless_settings.current_value(settings, key), value)
                self.assertEqual(console.current_hint(settings, key), "Сейчас · " + value)

    def test_denied_actors_and_request_schema(self):
        for op,value in (("patch","1"),("dco","n"),("awg",["2","","",""]),
                         ("vless",["--rotate-keys"]),("certificate","")):
            with self.assertRaises(PermissionError):
                self.call(43,op,value)
        with self.assertRaises(PermissionError):
            self.call(45,"read",self.which)
        for op,value in (("read","../include-hosts"),("edit",["include-ips","a\0b"]),
                         ("clear","other"),("dco","yes"),("patch","-1"),("exec",""),
                         ("awg",["2","medium","auto","on"]),("awg",["3","bad","auto",""]),
                         ("awg",["31","medium","tls",""]),("refresh","other")):
            with self.assertRaises(ValueError):
                self.call(42,op,value)
        with self.assertRaises(ValueError):
            service.decode(b'{"op":"read","actor":42,"actor":43,"value":"include-ips","confirm":""}')
        with self.assertRaises(ValueError):
            service.decode(b'{"op":"refresh","actor":42,"path":"x","value":"","confirm":""}')
        client, server = socket.socketpair()
        with client,server,patch.object(service,"respond") as responder:
            service.serve(server,os.geteuid()+1,self.root)
            responder.assert_not_called()
        self.jobs.assert_not_called()

    def test_admin_lists_cross_role_change_clear_replay(self):
        self.assertIn("first",self.call(43,"read",self.which)["text"])
        first = self.call(43,"clear",self.which)
        self.assertEqual(first["count"],2)
        result = self.call(44,"edit",[self.which,"first\nnew\n-old"])
        self.assertEqual(result,dict(added=1,removed=1))
        with self.assertRaises(PermissionError):
            self.call(43,"clear",self.which,first["confirm"])
        self.assertEqual(self.path.read_text(),"first\nnew\n")
        token = self.call(43,"clear",self.which)["confirm"]
        with self.assertRaises((ValueError,OSError)):
            self.call(44,"clear",self.which,token)
        with self.assertRaises(ValueError):
            self.call(43,"clear","exclude-hosts",token)
        self.assertTrue(self.call(43,"clear",self.which,token)["ok"])
        self.assertEqual(self.path.read_bytes(),b"")
        self.assertEqual(self.path.stat().st_mode & 0o777,0o640)
        self.call(43,"edit",[self.which,"again"])
        with self.assertRaises((ValueError,OSError)):
            self.call(43,"clear",self.which,token)
        self.assertEqual(self.path.read_text(),"again\n")
        self.assertTrue(self.call(43,"refresh")["ok"])

    def warp_fixture(self, origin="install"):
        import az_base_update as base
        setup = self.config.parent / "setup"
        setup.write_bytes(b"DNS_WARP=y\nRECONNECT_WARP='y'  # keep\nWARP_MTU=1337\n# RECONNECT_WARP=n\n")
        setup.chmod(0o640)
        (self.root / base.CLIENT).write_bytes(b"client")
        if origin:
            base.register(self.root, origin)
        return setup

    def test_warp_controls_only_on_original_install(self):
        import az_base_update as base
        for origin in ("", "adopt", "install"):
            setup = self.warp_fixture(origin)
            if origin == "install":
                (self.root / base.RECEIPT).write_bytes(b"AZ Hub v1 0 install\n")
            self.assertEqual(self.call(42, "warp-status"), {})
            with self.assertRaises(ValueError):
                self.call(42, "warp-reconnect", "n")
            self.assertIn("first", self.call(43, "read", self.which)["text"])
        base.register(self.root, "install")
        for op, value in (("warp-status", ""), ("warp-reconnect", "n")):
            with self.assertRaises(PermissionError):
                self.call(43, op, value)
        for val in ("", "N", "n\n", ["n"], 0, "yes"):
            with self.assertRaises(ValueError):
                self.call(42, "warp-reconnect", val)
        for val in (b"", b"RECONNECT_WARP=y#bad\n", b"RECONNECT_WARP=$(true)\n",
                    b"RECONNECT_WARP=y\nexport RECONNECT_WARP=n\n"):
            setup.write_bytes(val)
            self.assertNotIn("reconnect", self.call(42, "warp-status"))
            with self.assertRaises(ValueError):
                self.call(42, "warp-reconnect", "n")
        setup.unlink()
        setup.symlink_to(self.path)
        self.assertNotIn("reconnect", self.call(42, "warp-status"))
        with self.assertRaises(ValueError):
            self.call(42, "warp-reconnect", "n")
        self.jobs.assert_not_called()

    def test_warp_preview_replay_and_settings_job(self):
        import az_warp
        setup = self.warp_fixture()
        original = setup.read_bytes()
        self.assertEqual(self.call(44, "warp-status"), dict(reconnect="y", protected=False))
        token = self.call(44, "warp-reconnect", "n")["confirm"]
        self.assertEqual(setup.read_bytes(), original)
        with self.assertRaises((ValueError, OSError)):
            self.call(42, "warp-reconnect", "n", token)
        setup.write_bytes(original + b"MTU=1270\n")
        with self.assertRaises((ValueError, OSError)):
            self.call(44, "warp-reconnect", "n", token)
        self.jobs.assert_not_called()
        token = self.call(44, "warp-reconnect", "n")["confirm"]
        self.call(44, "warp-reconnect", "n", token)
        job = self.jobs.call_args.args[0]
        with self.assertRaises((ValueError, OSError)):
            self.call(44, "warp-reconnect", "n", token)
        self.jobs.assert_called_once()
        with patch.object(service, "Path", side_effect=lambda path: self.root if path == "/" else Path(path)), \
                patch.object(az_warp.subprocess, "check_output", return_value=b"inactive\n") as checks:
            self.assertTrue(service.execute(job)["ok"])
            self.assertTrue(all(c.args[0][:2] == ["systemctl", "show"] for c in checks.call_args_list))
            with self.assertRaises(ValueError):
                service.execute(job)
        self.assertEqual(setup.read_bytes(), original.replace(b"'y'", b"'n'") + b"MTU=1270\n")
        self.assertEqual(setup.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.call(42, "warp-status")["reconnect"], "n")

    def test_warp_busy_or_revoked_during_confirmation(self):
        import az_warp
        setup = self.warp_fixture()
        initial = setup.read_bytes()
        token = self.call(44, "warp-reconnect", "n")["confirm"]
        self.roles.write_text(json.dumps(dict(owner=42, ids=[])))
        with self.assertRaises(PermissionError):
            self.call(44, "warp-reconnect", "n", token)
        self.jobs.assert_not_called()
        stamp = az_warp.plan(self.root, "n")
        with patch.object(az_warp.subprocess, "check_output", return_value=b"active\n"), \
                self.assertRaises(ValueError):
            az_warp.apply(self.root, "n", stamp, lambda: None)
        with patch.object(az_warp, "idle"), patch.object(service, "access", side_effect=[True, PermissionError]), \
                self.assertRaises(PermissionError):
            az_warp.apply(self.root, "n", stamp, lambda: service.access(self.root, 42, "warp-reconnect"))
        self.assertEqual(setup.read_bytes(), initial)

    def test_warp_bot_menu_preview_confirm_return(self):
        import az_base_update as base
        self.warp_fixture("adopt")
        state, show = AsyncMock(), AsyncMock()
        state.get_data.return_value = {}
        self.stub(ui.registry_reader, "features", return_value=dict(openvpn=True))
        self.stub(ui.bot_admins, "request_actor", return_value=42)
        self.stub(ui, "call", AsyncMock(side_effect=lambda *args: self.call(42, *args)))
        c = SimpleNamespace(from_user=SimpleNamespace(id=42))

        def click(action, manager=True):
            asyncio.run(ui.handle(c, state, action, show=show, edits={}, input_state=None,
                                  is_admin=lambda _: True, is_manager=lambda _: manager, view=None))
            return [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]

        self.assertNotIn("azcfg:warp:n", click("azcfg:menu"))
        base.register(self.root, "install")
        regular = click("azcfg:menu", manager=False)
        self.assertNotIn("azcfg:warp:n", regular)
        self.assertIn("azcfg:edit:include-warp-hosts", regular)
        self.assertIn("azcfg:warp:n", click("azcfg:menu"))
        confirm, back = click("azcfg:warp:n")
        self.assertEqual(back, "azcfg:menu")
        self.assertTrue(confirm.startswith("azcfg:warp-go:") and len(confirm) <= 64)
        self.jobs.assert_not_called()
        state.get_data.return_value = state.update_data.await_args.kwargs
        self.assertEqual(click(confirm), ["azcfg:menu"])
        self.assertIn("выключено", show.await_args.args[1])
        self.assertEqual(click(confirm), ["azcfg:menu"])
        self.assertIn("не подтверждено", show.await_args.args[1])
        self.jobs.assert_called_once()

    def test_list_result_from_broker_to_bot(self):
        from contextlib import nullcontext
        self.stub(ui.bot_jobs, "activity", return_value=nullcontext())
        self.stub(ui.bot_jobs, "invalidate_reads")
        bot = SimpleNamespace(from_user=SimpleNamespace(id=42), bot=None)
        show = AsyncMock()
        job = dict(actor=42, op="refresh", value="", epoch="valid")
        (self.root / "var/log").mkdir(parents=True, exist_ok=True)
        self.stub(service, "access", return_value="valid")
        for marker, code, expected in ((b"AZ_LIST_CACHED:", 0, "предыдущей копией"),
                                       (b"AZ_LIST_FAILED:", 1, "Пересборка не запускалась"),
                                       (b"x"*70000 + b"AZ_RPZ_FAILED:", 1, "Загрузка правил DNS не подтверждена"),
                                       ("AZ_RPZ: проверьте откат deny.rpz\nAZ_RPZ_FAILED:".encode(), 1,
                                        "Откат правил DNS не подтверждён"),
                                       (b"", 0, "✅ Списки обновлены.")):
            def execute(cmd, *, content=marker, rc=code, **kwargs):
                kwargs["stdout"].write(content + b" secret")
                return service.subprocess.CompletedProcess(cmd, rc)

            with patch.object(service, "Path", side_effect=lambda path: self.root / str(path).lstrip("/")), \
                    patch.object(service.subprocess, "run", side_effect=execute):
                result = service.execute(job)
            self.assertNotIn("secret", str(result))
            with patch.object(ui, "call", AsyncMock(return_value=result)):
                asyncio.run(ui.run_job(bot, show, "refresh", "", "azcfg:menu", "..."))
            self.assertIn(expected, show.await_args.args[1])
            self.assertNotIn("secret", show.await_args.args[1])

    def test_warp_lists_are_independent_and_protected(self):
        for which in ("include-warp-hosts","exclude-warp-hosts"):
            path = self.config/(which+".txt")
            path.write_text("# preserved\nold.test\n")
            path.chmod(0o640)
            self.call(43,"edit",[which,"-old.test\nExample.org\nсайт.рф"])
            self.assertEqual(self.call(44,"read",which)["text"],"# preserved\nexample.org\nxn--80aswg.xn--p1ai")
            for bad in ("ok.test\nhttps://bad", "foo..bar", "a/path"):
                with self.assertRaises(ValueError):
                    self.call(43,"edit",[which,bad])
            self.assertNotIn("ok.test",path.read_text())
            plan = self.call(43,"clear",which)
            self.assertEqual(plan["count"],3)
            self.call(42,"edit",[which,"new.test"])
            with self.assertRaises((ValueError,OSError)):
                self.call(43,"clear",which,plan["confirm"])
            with self.assertRaises(PermissionError):
                self.call(45,"edit",[which,"unauthorized.test"])
            self.assertIn("new.test",path.read_text())
            self.call(43,"clear",which,self.call(43,"clear",which)["confirm"])
            self.assertEqual(path.read_bytes(),b"")
            self.assertEqual(path.stat().st_mode & 0o777,0o640)
        self.assertEqual(self.path.read_text(),"first\nold\n")
        with self.assertRaises(ValueError):
            self.call(42,"edit",["exclude-warp-hosts","."])
        self.call(42,"edit",["include-warp-hosts","."])
        self.assertEqual(self.call(43,"read","include-warp-hosts")["text"],".")
        self.jobs.assert_not_called()

    def test_symlinks_and_revoked_before_write(self):
        other = self.config/"exclude-hosts.txt"
        other.symlink_to(self.path)
        with self.assertRaises(OSError):
            self.call(43,"read","exclude-hosts")
        with self.assertRaises(OSError):
            self.call(43,"edit",["exclude-hosts","new"])
        original = service.lists.replace_list
        def revoke(*args):
            self.env.write_text("AWG_BOT_ADMINS=42,44\n")
            return original(*args)
        with patch.object(service.lists,"replace_list",side_effect=revoke), self.assertRaises(PermissionError):
            self.call(43,"edit",[self.which,"new"])
        self.assertEqual(self.path.read_text(),"first\nold\n")
        self.assertFalse(list(self.config.glob(".az-list-*")))

    def test_awg_plan_role_stamp_expiry_and_replay(self):
        req = ["2","medium","auto",""]
        ticket = self.call(44,"awg",req)["confirm"]
        self.services.write_text("LAYER2=1\n")
        with self.assertRaises(ValueError):
            self.call(44,"awg",req,ticket)
        ticket = self.call(44,"awg",req)["confirm"]
        self.roles.write_text("{}")
        with self.assertRaises(PermissionError):
            self.call(44,"awg",req,ticket)
        ticket = self.call(42,"awg",req)["confirm"]
        with patch("az_bot_limits.time.monotonic",return_value=float("inf")), self.assertRaises(PermissionError):
            self.call(42,"awg",req,ticket)
        self.jobs.assert_not_called()
        ticket = self.call(42,"awg",req)["confirm"]
        self.call(42,"awg",req,ticket)
        with self.assertRaises((ValueError,OSError)):
            self.call(42,"awg",req,ticket)
        self.jobs.assert_called_once()

    def test_vless_only_known_forms_and_no_cli_ticket(self):
        for args in (["--yes"],["--confirm","a"*32],["--prepare","42"],["--title=name","--yes"],
                     ["--shared-443","x"],["--primary","tls","--existing"],["--host=abc\nxyz"]):
            with self.assertRaises(ValueError):
                self.call(42,"vless",args)
        self.jobs.assert_not_called()
        for args in (["--port","443","--xhttp-port","8443","--primary","tcp"],
                     ["--port","0","--xhttp-port","0","--xhttp-tls-port","443","--primary","tls"],
                     ["--title="],["--happ-az-flag=🇨🇿"],["--disable-reality"],
                     ["--sniffing","auto","--existing"],["--shared-443","keep"]):
            service.vless_options(args)
        args = ["--update-hours=7"]
        self.jobs.side_effect = [{"nonce":"b"*32,"port":443},{"port":443},{"port":443}]
        data = self.call(44,"vless",args)
        self.assertNotIn("nonce",data)
        with self.assertRaises(ValueError):
            self.call(44,"vless",["--rotate-keys"],data["confirm"])
        self.call(44,"vless",args,data["confirm"])
        self.assertEqual(self.jobs.call_args.args[0]["nonce"],"b"*32)
        with self.assertRaises((ValueError,OSError)):
            self.call(44,"vless",args,data["confirm"])
        self.assertNotIn("confirm",self.call(44,"vless",args))

    def test_no_local_fallback(self):
        with patch.object(ui.bot_admins,"request_actor",return_value=43), \
                patch.object(ui,"SOCKET",str(self.root/"missing.sock")), \
                patch.object(service.lists,"update",side_effect=AssertionError), self.assertRaises(PermissionError):
            asyncio.run(ui.call("edit",[self.which,"new"]))


if __name__=="__main__":
    unittest.main()
