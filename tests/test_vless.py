"""Offline regression tests. No root, active services, network or real secrets."""
import asyncio
import base64
import copy
import contextlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import ssl
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch, AsyncMock, Mock
from types import SimpleNamespace
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "vless"), str(ROOT / "bot")]
import aiogram_stub
aiogram_stub.install()
os.environ.update(AWG_BOT_TOKEN="123456:AAstub", AWG_BOT_ADMINS="42", AWG_SERVICES_ENV="/nonexistent")
import awg_bot as bot
import android_profile as android
import feed
import https_socket
import options
import setup_vless
import subscription_port as https
import manage as m
import network as n
import probe
import profiles as p
import units
import upstream
import vless_singbox


def fixture():
    secret = bytes(range(32))
    public = subprocess.check_output(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                                    input=bytes.fromhex("302e020100300506032b656e04220420") + secret)[-32:]
    def key(data):
        return base64.urlsafe_b64encode(data).decode().rstrip("=")
    return dict(version=1, host="vpn.example", sni="tls.example", port=38443, base="https://sub.example/az",
                fake="198.18.0.0/15", az="172.29.240.0/24", vpn="172.28.240.0/24",
                transit="192.168.240.0/30", private=key(secret), public=key(public), sid="a"*16, users={"alice": p.new_user()})


class SharedSocketRecovery(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.private = root / "private"
        self.private.mkdir(mode=0o700)
        self.web = self.private / "web"
        self.web.mkdir()
        self.web.chmod(0o755)
        self.path = self.web / "https.sock"
        self.units = root / "units"
        self.units.mkdir()
        self.enterContext(patch.object(https_socket, "HELPER", self.private / "https_socket.py"))
        # Use real Linux sockets without requiring the test runner to be root.
        original = Path.lstat
        def as_root(path):
            st = original(path)
            return SimpleNamespace(st_uid=0, st_mode=st.st_mode, st_nlink=st.st_nlink, st_ino=st.st_ino,
                                   st_dev=st.st_dev, st_ctime_ns=st.st_ctime_ns)
        self.enterContext(patch.object(Path, "lstat", as_root))

    def test_only_stale_managed_listener_is_retired(self):
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(str(self.path))
            self.path.chmod(0o666)
            https_socket.cleanup(self.private, lambda: True)
            self.assertTrue(self.path.is_socket())
            server.listen()
            https_socket.cleanup(self.private, lambda: True)
            self.assertTrue(self.path.is_socket())
        https_socket.cleanup(self.private, lambda: False)
        self.assertTrue(self.path.is_socket())
        self.web.chmod(0o777)
        https_socket.cleanup(self.private, lambda: True)
        self.assertTrue(self.path.is_socket())
        self.web.chmod(0o755)
        https_socket.cleanup(self.private, lambda: True)
        self.assertFalse(self.path.exists())

    def test_preserve_other_files_and_links(self):
        self.path.write_bytes(b"other")
        https_socket.cleanup(self.private, lambda: True)
        self.assertEqual(self.path.read_bytes(), b"other")
        self.path.unlink()
        target = self.web / "foreign.sock"
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(str(target))
        self.path.symlink_to(target)
        https_socket.cleanup(self.private, lambda: True)
        self.assertTrue(self.path.is_symlink())
        self.assertTrue(target.is_socket())

    def test_install_before_nginx_and_preserve_foreign_drop_in(self):
        self.assertIn("https_socket.py", m.FILES)
        self.assertTrue(https_socket.install(self.units, m.write))
        self.assertFalse(https_socket.install(self.units, m.write))
        drop = self.units / https_socket.DROP_IN
        self.assertIn(b"ExecStartPre=-/usr/bin/python3 -IB ", drop.read_bytes())
        drop.write_bytes(b"custom")
        with self.assertRaisesRegex(ValueError, "Чужой"):
            https_socket.install(self.units, m.write)
        self.assertEqual(drop.read_bytes(), b"custom")

    def test_boot_validates_legacy_site_and_pending_switch(self):
        c = dict(fixture(), base="https://sub.example:8443/az", tls_port=9443, port=443)
        states = {}
        real_read = Path.read_bytes
        def read(path):
            if path.parent == Path("/etc/antizapret-vless"):
                if path.name not in states:
                    raise FileNotFoundError
                return m.encode(states[path.name])
            return real_read(path)
        with (patch.object(https, "SITE", self.private / "site"), patch.object(https, "validate_page"),
              patch.object(options, "MANAGED", self.private / "marker"), patch.object(sys, "path", sys.path.copy()),
              patch.object(Path, "read_bytes", read)):
            options.MANAGED.write_text(c["base"])
            for mode in ("on", "only", "keep"):
                states["state.json"] = dict(c, shared_443=mode)
                site = https.config(states["state.json"], [8443], 9443)
                for body in (site, https.page_style.legacy_home(site)):
                    https.SITE.write_bytes(body)
                    self.assertTrue(https_socket.managed_site())
            states["state.json"] = c
            self.assertFalse(https_socket.managed_site())
            states["pending.json"] = dict(c, shared_443="on")
            self.assertTrue(https_socket.managed_site())
            https.SITE.write_bytes(site + b"# custom\n")
            self.assertFalse(https_socket.managed_site())


class XrayStartup(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.clock = patch.object(m, "time", SimpleNamespace(
            monotonic=lambda: self.now, sleep=self.advance))
        self.clock.start()
        self.addCleanup(self.clock.stop)

    def advance(self, seconds):
        self.now += seconds

    def test_slow_stats_api_never_restarts_a_running_service(self):
        def probe(args, *, timeout, **kwargs):
            if args[0] == "systemctl":
                self.assertEqual(args[1:], ["is-active", "--quiet", m.CORE])
                self.assertLessEqual(timeout, 1)
                return SimpleNamespace(returncode=int(self.now < 1))
            self.assertEqual(args[5:7], ("api", "statsquery"))
            self.assertLessEqual(timeout, 2)
            if self.now < 5:
                self.advance(timeout)
                raise subprocess.TimeoutExpired(args, timeout)
            if self.now < 9:
                return SimpleNamespace(returncode=1)
            return SimpleNamespace(returncode=0, stdout='{"stat":[{"name":"down","value":"7"}]}')

        with patch.object(m.subprocess, "run", side_effect=probe):
            self.assertEqual(m.ready(timeout=20), {"down": 7})
        self.assertEqual(self.now, 9)

    def test_deadline_includes_each_subprocess(self):
        def busy(args, *, timeout, **kwargs):
            if args[0] == "systemctl":
                self.advance(.25)
                return SimpleNamespace(returncode=0)
            self.advance(timeout)
            raise subprocess.TimeoutExpired(args, timeout)

        with patch.object(m.subprocess, "run", side_effect=busy) as run:
            with self.assertRaisesRegex(ValueError, "Stats API"):
                m.ready(timeout=3)
        self.assertEqual(run.call_args.kwargs["timeout"], .25)
        self.assertEqual(self.now, 3)

    def test_slow_systemctl_exhausts_budget_without_query(self):
        def busy(name, *, timeout):
            self.advance(timeout)
            raise subprocess.TimeoutExpired("systemctl", timeout)

        with patch.object(m, "live", side_effect=busy), patch.object(m, "counters") as query:
            with self.assertRaisesRegex(ValueError, "Stats API"):
                m.ready(timeout=2)
        self.assertEqual(self.now, 2)
        query.assert_not_called()

    def test_late_answer_cannot_confirm_startup(self):
        def late(*, timeout):
            self.advance(timeout + .1)
            return {}

        with patch.object(m, "live", return_value=True), patch.object(m, "counters", side_effect=late):
            with self.assertRaisesRegex(ValueError, "Stats API"):
                m.ready(timeout=1)
        self.assertAlmostEqual(self.now, 1.1)

    def test_activation_fails_before_publication(self):
        with (patch.object(m, "system") as system, patch.object(m, "configure_boot"),
              patch.object(m.net, "healthy", return_value=True),
              patch.object(m, "live", return_value=True),
              patch.object(m, "counters", side_effect=ValueError("not listening")),
              patch.object(m, "write") as publish):
            with self.assertRaisesRegex(ValueError, "Stats API"):
                m.activate({})
        self.assertEqual(self.now, 20)
        self.assertEqual([call.args for call in system.call_args_list],
                         [("daemon-reload",), ("restart", m.CORE)])
        publish.assert_not_called()


class ReleaseSync(unittest.TestCase):
    def test_queued_worker_stopped_after_switch_timer_kept(self):
        order = []
        with patch.object(m, "point", side_effect=lambda *a: order.append(a)), \
                patch.object(m, "installed", return_value=["az-vless-sync.service"]), \
                patch.object(m, "system", side_effect=lambda *a: order.append(a)):
            m.switch_release(Path("new"))
        self.assertEqual(order, [(m.CURRENT, Path("new")), ("stop", "az-vless-sync.service")])

    def test_sync_loaded_before_rollback_reopens_current_release(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "argv", [str(m.CTL), "sync"]), \
                patch.object(m, "CURRENT", Path(tmp)), patch.object(m, "sync") as sync, \
                patch.object(m.os, "execv", side_effect=SystemExit) as execute:
            with self.assertRaises(SystemExit):
                m.main(SimpleNamespace(cmd="sync"))
            execute.assert_called_once_with(m.CTL, [str(m.CTL), "sync"])
            sync.assert_not_called()
            with patch.object(m, "SRC", m.CURRENT.resolve()):
                m.main(SimpleNamespace(cmd="sync"))
            sync.assert_called_once_with()


class SingBoxStartup(unittest.TestCase):
    def test_only_readiness_probe_is_retried(self):
        lookup = Mock(side_effect=[TimeoutError(), ConnectionRefusedError(111, "starting"), "198.18.0.2"])
        with patch.object(vless_singbox.time, "sleep"):
            self.assertEqual(vless_singbox.wait_dns(lookup), 3)
        self.assertEqual([x.args for x in lookup.call_args_list], [("ready.test",)] * 3)

    def test_startup_has_a_limit_and_does_not_hide_bad_dns(self):
        for error, count in ((TimeoutError(), 4), (ValueError(), 1), (AssertionError(), 1), (PermissionError(), 1)):
            with self.subTest(error=error), patch.object(vless_singbox.time, "sleep"):
                lookup = Mock(side_effect=error)
                with self.assertRaises(type(error)):
                    vless_singbox.wait_dns(lookup)
                self.assertEqual(lookup.call_count, count)


class Profiles(unittest.TestCase):
    def setUp(self):
        self.c = fixture()
        self.u = self.c["users"]["alice"]

    def test_contract_missing_value_keeps_access(self):
        before = json.dumps(self.c, sort_keys=True)
        for action in ("renew", "quota", "transport", "page-policy"):
            with self.subTest(action=action), self.assertRaises(ValueError):
                m.change_access(self.c, "alice", action, None, 0)
        self.assertEqual(json.dumps(self.c, sort_keys=True), before)

    def test_new_install_requires_explicit_selective_build(self):
        argv = ["install", "--host", "edge.example", "--download"]
        standard = m.parser().parse_args(argv)
        self.assertNotIn("disconnect", vars(standard))  # Existing interrupted installs can resume.
        opt = m.parser().parse_args(argv + ["--disconnect"])
        self.assertNotEqual(m.install_request(standard), m.install_request(opt))
        bad = m.parser().parse_args(argv + ["--disconnect", "--xray", "other", "--sha256", "a"*64])
        with self.assertRaises(ValueError):
            m.management_plan.installation(bad)
        with (tempfile.TemporaryDirectory() as td,
              patch.multiple(m, CURRENT=Path(td)/"current", STATE=Path(td)/"state", ETC=Path(td)),
              patch.object(m.net, "discover", side_effect=lambda c, **kw: c.update(
                  {k: self.c[k] for k in ("az", "vpn", "transit", "fake")})),
              patch.object(m.options, "check_sni", return_value="ok"),
              patch.object(m.disconnect, "build_server", return_value=Path(td)/"pinned") as build,
              patch.object(setup_vless, "download") as stable,
              patch.object(m, "stage", side_effect=RuntimeError("stop before activation")) as stage,
              contextlib.redirect_stdout(io.StringIO()) as out):
            args = m.parser().parse_args(["install", "--host", "edge.example", "--disconnect", "--plan"])
            m.install(args)
            self.assertTrue(json.loads(out.getvalue())["selective_disconnect"])
            build.assert_not_called()
            stage.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "stop before activation"):
                m.install(opt)
            build.assert_called_once()
            stage.assert_called_once_with(Path(td)/"pinned", m.disconnect.BINARY)
            m.CURRENT.touch()
            with self.assertRaisesRegex(ValueError, "Уже есть"):
                m.install(m.parser().parse_args(argv + ["--disconnect"]))
            build.assert_called_once()
            stable.assert_not_called()

    def test_selective_build_unprivileged_and_checksum_required(self):
        d = m.disconnect
        account = SimpleNamespace(pw_uid=1001, pw_gid=1002)
        with (tempfile.TemporaryDirectory() as td, patch.object(d.platform, "system", return_value="Linux"),
              patch.object(d.platform, "machine", return_value="x86_64"),
              patch.object(d.pwd, "getpwnam", return_value=account) as lookup,
              patch.object(d.subprocess, "run") as run):
            run.side_effect = lambda *a, **kw: kw["stdout"].write(b"unexpected build")
            with self.assertRaisesRegex(SystemExit, "контрольная сумма"):
                d.build_server(Path(td))
            lookup.assert_called_once_with("nobody")
            kw = run.call_args.kwargs
            self.assertEqual((kw["user"], kw["group"], kw["extra_groups"]), (1001, 1002, []))
            self.assertTrue(kw["check"])

    def test_contract_installation_and_restore_plan(self):
        plan = m.management_plan
        args = m.parser().parse_args(["install", "--host", "edge.example", "--download",
            "--base", "https://sub.example/az/", "--primary", "tcp", "--update-hours", "12",
            "--xhttp-port", "23456", "--xhttp-tls-port", "9443", "--plan"])
        target = plan.installation(args)
        self.assertEqual((target["port"], target["base"]), (443, "https://sub.example/az"))
        report = {}
        plan.describe(dict(self.c, **target), args, report)
        self.assertEqual((report["update_hours"], report["tls_port"], report["xhttp_port"]), (12, 9443, 23456))
        self.assertNotIn("users", report)
        args.update_hours = 0
        with self.assertRaises(ValueError):
            plan.installation(args)
        with tempfile.TemporaryDirectory() as td:
            saved = Path(td)/"snapshot"
            saved.write_bytes(m.encode(self.c))
            args = m.parser().parse_args(["install", "--restore", str(saved), "--plan"])
            self.assertEqual(plan.installation(args), self.c)
            args.port = 12345
            with self.assertRaises(ValueError):
                plan.installation(args)

    def test_contract_restore_keeps_usage_and_rejects_access_expansion(self):
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stderr(io.StringIO()) as notices:
            path = Path(td)/"backup"
            args = m.parser().parse_args(["restore", str(path), "--active-only"])
            saved = copy.deepcopy(self.c)
            saved["users"]["bob"] = p.new_user()
            user = self.c["users"]["alice"]
            user["quota"] = m.meter("alice", 100, ("a"*32, {}))
            saved["users"]["alice"]["quota"] = dict(user["quota"])
            user["quota"]["up"] = 70
            path.write_bytes(m.encode(saved))
            filtered = m.prepare_snapshot(self.c, args)
            self.assertEqual(list(filtered["users"]), ["alice"])
            self.assertEqual(filtered["users"]["alice"]["quota"]["up"], 70)
            self.assertNotIn("warning", m.review_restore(self.c, filtered, args))
            args.active_only = False
            restored = m.prepare_snapshot(self.c, args)
            with self.assertRaisesRegex(ValueError, "plan"):
                m.review_restore(self.c, restored, args)
            args.plan = True
            self.assertEqual(m.review_restore(self.c, restored, args)["grant_or_restore"], ["bob"])
            self.assertNotIn(user["token"], notices.getvalue())
            self.assertNotIn(user["vpn"], notices.getvalue())

    def test_contract_settings_plan_keeps_previous_ports(self):
        plan = m.management_plan
        with (patch.object(plan.page_style, "check_shared"), patch.object(n, "discover", return_value=[]),
              patch.object(https, "plan", return_value=("https://sub.example:9443/az", None, None, [443,9443])),
              patch.object(options, "certificate", return_value="OK")):
            before = copy.deepcopy(self.c)
            build = Mock()
            def settings(*args):
                return plan.settings(self.c, m.parser().parse_args(["settings", *args]), m.XR, build)
            self.assertFalse(settings()[3])
            self.assertEqual(settings("--certificate","status")[2]["certificate"], "OK")
            target, port, report, changed = settings("--subscription-port","9443","--plan")
            self.assertTrue(changed)
            self.assertEqual(port, 9443)
            self.assertEqual(target["base"], "https://sub.example:9443/az")
            self.assertIn("443, 9443", report["notes"][0])
            self.assertEqual(self.c, before)
            build.assert_called_once()
            with self.assertRaises(ValueError):
                settings("--subscription-port", "9443", "--rotate-keys")

    def test_contract_registry_rejects_conflicting_rules(self):
        import hashlib
        u = self.c["users"]["alice"]
        ref = hashlib.sha256(json.dumps(["vless", [u["az"], u["vpn"]]], separators=(",", ":")).encode()).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            file = Path(td)/"registry"
            def sync(*groups):
                file.write_text(json.dumps(dict(version=1, groups=dict(enumerate(groups)))))
                m.project_access(self.c, file)
            group = dict(refs=[ref], budget=dict(limit=10, used=11))
            sync(group)
            self.assertTrue(u["hub_access"]["paused"])
            sync(dict(refs=[ref]), dict(refs=[ref]))
            self.assertTrue(u["hub_access"]["paused"])
            sync(dict(refs=[ref], access=dict(paused=False,until=-1)))
            self.assertTrue(u["hub_access"]["paused"])
            group["budget"]["throttle"] = 2
            sync(group)
            self.assertNotIn("hub_access", u)

    def test_managed_uuid_replacement_stops_before_writing_or_closing_access(self):
        c = self.c
        original = m.encode(c)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        path = root / "client-registry.json"
        ref = m.device_ref(c["users"]["alice"])
        self.assertEqual(ref, m.access.credential_ref(c["users"]["alice"]))
        path.write_text(json.dumps(dict(version=1, groups={"a": dict(refs=[ref])})))
        before = path.read_bytes()
        with (patch.object(m, "read", return_value=c), patch.object(m.delivery, "registry_path", return_value=path),
              patch.object(m, "write") as write, patch.object(m, "_apply") as apply,
              patch.object(m, "close_access") as close):
            for modes in (("az",), ("vpn",), ("az", "vpn")):
                changed = json.loads(original)
                for mode in modes:
                    changed["users"]["alice"][mode] = p.new_user()[mode]
                with self.assertRaisesRegex(ValueError, "подменить UUID"):
                    m.apply(changed)
            rotated = json.loads(original)
            rotated["users"]["alice"]["token"] = p.new_user()["token"]
            m.access.check_replacement(c, rotated, path)
            m.access.check_replacement(c, dict(c, users={}), path)
            write.assert_not_called()
            apply.assert_not_called()
            close.assert_not_called()
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(m.encode(c), original)
            path.write_text("{}")
            with self.assertRaisesRegex(ValueError, "реестр"):
                m.access.check_replacement(c, changed, path)

    def test_card_access_projection(self):
        import hashlib
        import tempfile
        import time
        user = self.u
        raw = json.dumps(["vless", [user["az"], user["vpn"]]], separators=(",", ":"))
        ref = hashlib.sha256(raw.encode()).hexdigest()
        def build():
            return m.build(self.c, [self.c["fake"]], None, verify=False)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"registry"
            group = dict(refs=[ref])
            def apply():
                path.write_text(json.dumps(dict(version=1, groups=dict(key=group))))
                m.project_access(self.c, path)
                return build()
            before = apply()
            end = int(time.time()) + 500
            group["access"] = dict(paused=False, until=end)
            self.assertEqual(json.loads(apply()[m.FEED])["/"+user["token"]]["expires"], end)
            group["access"]["paused"] = True
            held = apply()
            self.assertEqual(json.loads(held[m.FEED]), {})
            self.assertNotIn(user["vpn"].encode(), held[m.SERVER])
            path.unlink()
            m.project_access(self.c, path)
            self.assertFalse(p.active(user))
            group["access"] = dict(paused=False, until=1)
            apply()
            self.assertFalse(p.active(user))
            del group["access"]
            after = apply()
            self.assertEqual(before[m.SERVER], after[m.SERVER])
            self.assertEqual(before[m.FEED], after[m.FEED])
            user.update(expires=1, hub_access=dict(paused=False,until=end))
            self.assertFalse(p.active(user))
            user.update(expires=0, quota=dict(limit=5,up=5))
            self.assertFalse(p.active(user))

    def test_full_dns_stays_private_and_separate_from_fake_ip(self):
        services = units.units(self.c)
        dns = services[units.DNS]
        self.assertIn("NetworkNamespacePath=/run/netns/az-vless", dns)
        self.assertIn("PartOf=az-vless.service", dns)
        self.assertIn(units.DNS, services[m.CORE])
        for flag in ("--conf-file=/dev/null", "--no-resolv", "--no-hosts",
                     "--bind-interfaces", "--listen-address=127.0.0.1", "--filter-AAAA"):
            self.assertIn(flag, units.DNS_ARGS)
        host, inner, fence = n.guards(self.c)
        rule = 'oifname "lo" ip daddr 127.0.0.1 meta l4proto { tcp, udp } th dport 53 accept'
        self.assertIn(rule, inner)
        self.assertNotIn(rule, host + fence)
        self.assertEqual(p.server(self.c)["dns"], p.az_dns(p.addr(self.c, "az", 1)))

    def test_full_vpn_can_reach_only_the_configured_warp_mapping_pool(self):
        for pool in ("198.18.0.0/15", "10.77.0.0/16"):
            with self.subTest(pool=pool):
                c = dict(self.c, fake=pool)
                out = {o["tag"]: o for o in p.server(c)["outbounds"]}
                allow = dict(action="allow", ip=[pool])
                dns = dict(action="allow", ip=[p.addr(c, "az", 1) + "/32"], port=53)
                self.assertEqual(out["vpn"]["settings"]["finalRules"], [allow])
                self.assertEqual(out["vpn"]["sendThrough"], p.addr(c, "vpn"))
                self.assertNotIn("streamSettings", out["vpn"])
                self.assertEqual(out["az"]["settings"]["finalRules"], [dns, allow])
                self.assertEqual(out["az-dns"]["settings"]["finalRules"], [dns])
                host, _, fence = n.guards(c)
                for rules in (host, fence):
                    self.assertIn(f"ip daddr {pool} drop", rules)
                    self.assertIn(f"ip daddr {{ {n.PRIVATE} }} drop", rules)

    def test_dns_foreign_unit_is_preserved_before_package_changes(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, "UNIT", Path(tmp)), \
                patch.object(m.subprocess, "run") as run:
            path = Path(tmp) / units.DNS
            path.write_text("foreign")
            with self.assertRaises(ValueError):
                m.prepare_dns()
            self.assertEqual(path.read_text(), "foreign")
            run.assert_not_called()
            path.write_text(units.units(self.c)[units.DNS])
            m.check_dns_unit()

    def test_late_restore_refuses_loss_of_new_keys_and_restricted_policy(self):
        args = m.parser().parse_args(["restore", "old.json"])
        current = copy.deepcopy(self.c)
        current["users"]["new"] = p.new_user()
        current["users"]["alice"]["page_amnezia"] = True
        for saved in (self.c, dict(current, users={"alice": current["users"]["alice"]}),
                      dict(current, users=dict(self.c["users"], new=current["users"]["new"]))):
            with contextlib.redirect_stderr(io.StringIO()) as notices, self.assertRaises(ValueError):
                m.review_restore(current, saved, args)
            self.assertNotIn(current["users"]["new"]["token"], notices.getvalue())
            self.assertNotIn(self.u["az"], notices.getvalue())
        args.plan = True
        with contextlib.redirect_stderr(io.StringIO()):
            report = m.review_restore(current, self.c, args)
        self.assertIn("new", report["withdraw"])
        self.assertEqual(report["changed_clients"], ["alice"])
        self.assertIn("warning", report)

    def test_restore_review_compares_actual_access_without_secrets(self):
        c = self.c
        self.assertEqual(m.restore_report(c, copy.deepcopy(c))["grant_or_restore"], [])
        enabled = dict(c, users={"alice": dict(self.u, page_amnezia=True)})
        self.assertEqual(m.restore_report(c, enabled)["grant_or_restore"], ["alice"])
        self.assertEqual(m.restore_report(enabled, c)["grant_or_restore"], [])
        self.assertEqual(m.restore_report(None, c)["grant_or_restore"], ["alice"])
        for changes in (dict(private="x"*43), dict(old_sni=["old.example"]),
                        dict(old_ports=[14444]), dict(old_ids=["ab"*8]),
                        dict(subscription_key="01"*32)):
            report = m.restore_report(c, dict(c, **changes))
            self.assertEqual(report["grant_or_restore"], ["alice"])
            for secret in (c["private"], self.u["token"], self.u["az"], c["sid"]):
                self.assertNotIn(secret, json.dumps(report))
        for changes in (dict(token="e"*64), dict(expires=1), dict(vpn=p.new_user()["vpn"]),
                        dict(quota=dict(limit=5, up=4, down=1))):
            now = dict(c, users={"alice": dict(self.u, **changes)})
            self.assertEqual(m.restore_report(now, c)["grant_or_restore"], ["alice"])
        expired = dict(c, users={"alice": dict(self.u, expires=1)})
        self.assertEqual(m.restore_report(c, expired)["grant_or_restore"], [])

    def test_reality_probe_negotiates_and_checks_retained_names(self):
        with tempfile.TemporaryDirectory() as d:
            key, cert = Path(d)/"key", Path(d)/"cert"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-keyout", key, "-out", cert, "-subj", "/CN=target.test",
                            "-addext", "subjectAltName=DNS:target.test,DNS:valid-old.test"],
                           check=True, stderr=subprocess.DEVNULL)

            def check(name="target.test", old=(), *, alpn="h2", group="X25519", tls12=False, trust=True):
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
                ctx.set_alpn_protocols([alpn])
                ctx.set_ecdh_curve(group)
                if tls12:
                    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                with socket.socket() as listener:
                    listener.bind(("127.0.0.1", 0))
                    listener.listen()
                    listener.settimeout(3)

                    def serve():
                        for _ in range(1 + len(old)):
                            with listener.accept()[0] as raw, contextlib.suppress(ssl.SSLError):
                                ctx.wrap_socket(raw, server_side=True).close()

                    address = socket.getaddrinfo(*listener.getsockname(), socket.AF_INET, socket.SOCK_STREAM)
                    worker = threading.Thread(target=serve)
                    worker.start()
                    try:
                        with patch.dict(os.environ, SSL_CERT_FILE=str(cert if trust else key)), \
                                patch.object(socket, "getaddrinfo", return_value=address):
                            return options.check_sni(name, old)
                    finally:
                        worker.join(4)
                        self.assertFalse(worker.is_alive())

            report = check(old=["valid-old.test", "invalid-old.test"])
            self.assertEqual(report["alpn"], "h2")
            self.assertEqual(len(report["warnings"]), 1)
            self.assertIn("invalid-old.test", report["warnings"][0])
            for kwargs in (dict(name="wrong.test"), dict(trust=False), dict(tls12=True),
                           dict(group="prime256v1"), dict(alpn="http/1.1")):
                with self.subTest(**kwargs), self.assertRaises(ValueError):
                    check(**kwargs)

    def test_alt(self):
        c = self.c
        self.assertEqual(n.allocate(ipaddress.ip_network("172.29.0.0/16"), [ipaddress.ip_network(c["az"])], "az"), "172.29.239.0/24")

    @staticmethod
    def dns_dnat(cidr, dst="127.1.1.1"):
        return "".join(f"-A PREROUTING -s {cidr} -p {proto} -m {proto} --dport 53 "
                       f"-j DNAT --to-destination {dst}:53\n" for proto in ("tcp", "udp"))

    def test_pool_roles_and_conflicts(self):
        net = ipaddress.ip_network
        dns = self.dns_dnat
        def pools(nat):
            return upstream.client_pools(net("10.74.0.0/17"), net("172.22.0.0/20"), nat)
        az = dns("10.74.0.0/18")
        self.assertEqual(pools(az)["vpn"], net("10.74.64.0/18"))
        self.assertEqual(pools(az + dns("10.74.80.0/20", "127.2.2.2"))["vpn"], net("10.74.80.0/20"))
        for bad in ("", az.splitlines()[0], az.replace("-s ", "! -s "), az + dns("10.74.64.0/18"),
                    dns("10.74.0.0/20"), dns("10.77.0.0/18"), az + dns("10.74.0.0/20", "127.2.2.2"),
                    az + dns("0.0.0.0/0", "127.2.2.2")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                pools(bad)
        with self.assertRaises(ValueError):
            pools(az + dns("10.74.64.0/18", "127.2.2.2").replace("-s ", "-i eth0 -s "))
        reserved = n.awg_networks("AZ3_SUBNET=10.74.3\nVPN31_SUBNET=10.74.65", pools(az))
        self.assertEqual(list(reserved), [net("10.74.3.0/24"), net("10.74.65.0/24")])
        with self.assertRaises(ValueError):
            list(n.awg_networks("VPN_SUBNET=10.74.2", pools(az)))
        pool = net("10.74.0.0/22")
        self.assertEqual(n.allocate(pool, [net("10.74.3.1"), net("10.74.0.0/23")], "az"), "10.74.2.0/24")
        with self.assertRaises(ValueError):
            n.allocate(pool, [pool], "az")

    def test_vpn_dns_2_requires_one_unconditional_combined_nat(self):
        net = ipaddress.ip_network
        az = net("172.29.0.0/16")
        dns = self.dns_dnat(az)
        shared = "-A POSTROUTING -s 172.28.0.0/15 -o eth0.7 -j MASQUERADE\n"
        warp = "-A POSTROUTING -m mark --mark 0x4/0x6 -o warp-vpn -j MASQUERADE\n"

        def pools(nat, fake="198.18.0.0/15"):
            return upstream.client_pools(az, net(fake), dns + nat)

        self.assertEqual(pools(warp + shared), {"az": az, "vpn": net("172.28.0.0/16")})
        explicit = self.dns_dnat("172.28.64.0/18", "127.2.2.2")
        self.assertEqual(pools(shared + explicit)["vpn"], net("172.28.64.0/18"))
        for bad in ("", warp, shared * 2, shared.replace("/15", "/16"), shared.replace("/15", "/14"),
                    shared.replace("-o", "-p udp -o"), shared.replace("-o", "-m mark --mark 4 -o"),
                    shared.replace("eth0.7", "eth+"), shared.replace("MASQUERADE", "SNAT"),
                    shared.replace("MASQUERADE", "SNAT --to-source 192.0.2.1:53"),
                    shared.replace("MASQUERADE", "SNAT --to-source 127.0.0.1"),
                    shared + explicit.splitlines()[0]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                pools(bad)
        with self.assertRaises(ValueError):
            pools(shared, fake="172.28.0.0/16")

    def test_vpn_dns_2_update_keeps_configuration_and_routes(self):
        # Older iptables installations map Fake IP only for AZ. Full VPN has no DNS DNAT.
        self.c.update(az="10.29.240.0/24", vpn="10.28.240.0/24", fake="10.30.0.0/15")
        nat = (":ANTIZAPRET-MAPPING - [0:0]\n" + self.dns_dnat("10.29.0.0/16") +
               "-A PREROUTING -s 10.29.0.0/16 -d 10.30.0.0/15 -j ANTIZAPRET-MAPPING\n"
               "-A POSTROUTING -s 10.28.0.0/15 -o ens3 -j SNAT --to-source 192.0.2.7\n")
        base = dict(family="ip", table="nat")
        entry = dict(base, chain="PREROUTING", handle=1, expr=[
            {"match": {"left": upstream.field("saddr"), "op": "==", "right": "10.29.0.0/16"}},
            {"match": {"left": upstream.field("daddr"), "op": "==", "right": self.c["fake"]}},
            {"jump": {"target": upstream.CHAIN}}])
        items = [{"chain": dict(base, name="PREROUTING", type="nat", hook="prerouting", prio=-100)},
                 {"chain": dict(base, name=upstream.CHAIN)}, {"rule": entry}]
        replies = {("nft", "-j", "-n", "--terse", "list", "ruleset"): json.dumps({"nftables": items}),
                   ("iptables-save", "-t", "nat"): nat,
                   ("ip", "-j", "-4", "route", "show", "table", "all"): "[]",
                   ("ip", "-j", "-4", "rule", "show"): "[]"}
        discover = n.discover
        with self.rollback_fixture() as (root, _, _, _):
            before = {path: path.read_bytes() for path in (m.STATE, m.SERVER, m.FEED)}
            (root/"ips").write_text(self.c["fake"])
            (root/"services").write_text("AZ_SUBNET=10.29.9\nVPN_SUBNET=10.28.9\n")
            (root/"forward").write_text("1")
            with (patch.multiple(n, discover=discover, IPS=root/"ips", SERVICES=root/"services"),
                  patch.object(n, "Path", return_value=root/"forward"),
                  patch.object(n, "run", side_effect=lambda *args: replies[args])):
                report = {}
                self.assertEqual(discover(m.read(), report=report), [self.c["fake"]])
                self.assertEqual(report["source_pool"], "10.29.0.0/16")
                self.assertEqual(report["pools"], {"az": "10.29.0.0/16", "vpn": "10.28.0.0/16"})
                with patch.dict(replies, {("ip", "-j", "-4", "route", "show", "table", "all"):
                                          json.dumps([{"dst": self.c["vpn"], "dev": "vpn-awg"}])}):
                    with self.assertRaisesRegex(ValueError, "Конфликт сети VLESS vpn"):
                        m.apply(m.read(), root/"next")
                    self.assertEqual(m.CURRENT.readlink(), root/"release")
                    self.assertEqual(before, {path: path.read_bytes() for path in before})
                m.apply(m.read(), root/"next")
                self.assertEqual(m.CURRENT.readlink(), root/"next")
                self.assertEqual(before, {path: path.read_bytes() for path in before})

    def test_dynamic_mapping_validation(self):
        def match(field, value):
            return {"match": {"left": upstream.field(field), "op": "==", "right": value}}

        chain = upstream.CHAIN
        base = dict(family="ip", table="nat")
        entry = dict(base, chain="PREROUTING", handle=1, expr=[
            match("saddr", {"prefix": {"addr": "10.28.0.0", "len": 15}}),
            match("daddr", {"prefix": {"addr": "10.30.0.0", "len": 15}}),
            {"counter": {}}, {"jump": {"target": chain}}])
        row = dict(base, chain=chain, handle=2, expr=[
            match("daddr", "10.30.0.7"), {"counter": {}}, {"xt": {"type": "target", "name": "DNAT"}}])
        items = [{"chain": dict(base, name="PREROUTING", type="nat", hook="prerouting", prio=-100)},
                 {"chain": dict(base, name=chain)}, {"rule": entry}]
        nat = (":ANTIZAPRET-MAPPING - [0:0]\n"
               "-A PREROUTING -s 10.28.0.0/15 -d 10.30.0.0/15 -j ANTIZAPRET-MAPPING\n")
        self.assertEqual(upstream.detect(items, nat)[:3], ("iptables-chain", ipaddress.ip_network("10.28.0.0/15"), "10.30.0.0/15"))
        items.append({"rule": row})
        nat += "-A ANTIZAPRET-MAPPING -d 10.30.0.7/32 -j DNAT --to-destination 93.184.216.34"
        for action in ({"xt": {"type": "target", "name": "DNAT"}}, {"dnat": {"addr": "93.184.216.34"}}):
            row["expr"][-1] = action
            verified = upstream.detect(items, nat)[3]
            n.ports.check(None, 443, items, verified)
            with self.assertRaises(ValueError):
                upstream.detect(items, nat + ":443")
            with self.assertRaises(ValueError):
                upstream.detect(items + [{"rule": entry}], nat)
            with self.assertRaises(ValueError):
                upstream.detect(items, nat.replace("10.30.0.7", "10.32.0.7"))
        row["expr"][-1]["dnat"]["port"] = 443
        with self.assertRaises(ValueError):
            upstream.detect(items, nat)
        with self.assertRaises(ValueError):
            upstream.detect([], "")

    def test_warp_snat(self):
        nat = "-A POSTROUTING -m mark --mark 0x4/0x6 -o warp-vpn -j MASQUERADE"
        self.assertTrue(upstream.snat_present(nat, "warp-vpn", "10.28.240.2", "0x4"))
        self.assertFalse(upstream.snat_present(nat, "warp-vpn", "10.28.240.2", "0x2"))
        self.assertFalse(upstream.snat_present(nat, "outside", "10.28.240.2", "0x4"))
        self.assertFalse(upstream.snat_present(nat + " -p udp", "warp-vpn", "10.28.240.2", "0x4"))

    def test_warp_global_masked_rules(self):
        def check(table, mark, mode, dev):
            rule = dict(src="all", table=table, fwmark=hex(mark), fwmask="0x6")
            route = dict(table=table, dst="default", dev=dev)
            nat = f"-A POSTROUTING -s {self.c[mode]} -o {dev} -j MASQUERADE"

            def run(*args):
                if "rule" in args:
                    return json.dumps([rule])
                if "get" in args:
                    self.assertIn(hex(mark), args)
                    self.assertIn(upstream.addr(self.c, mode), args)
                return json.dumps([route])

            with self.subTest(mode=mode):
                report = upstream.warp(run, self.c, [], nat)
                self.assertEqual([p["mode"] for p in report["policies"]], [mode])
                upstream.check_routes(run, self.c, n.DEV, report, mode)
                with self.assertRaises(ValueError):
                    upstream.check_routes(run, self.c, n.DEV, upstream.warp(run, self.c, [], ""), mode)
                for other in ({"fwmark": hex(mark ^ 6)}, {"fwmask": "0x7"}, {"src": "10.0.0.0/8"}):
                    with patch.dict(rule, other):
                        self.assertFalse(upstream.warp(run, self.c, [], nat)["policies"])
                with patch.dict(route, dev="eth0"):
                    self.assertFalse(upstream.warp(run, self.c, [], nat.replace(dev, "eth0"))["policies"])

        check("1", 2, "az", "warp-antizapret")
        check("2", 4, "vpn", "warp-vpn")

    def test_wrong_warp_route_is_visible(self):
        report = {"policies": [dict(mode="az", table="13335", mark="0x2",
                                   default_devices=["warp-antizapret"], snat_devices=["warp-antizapret"])]}

        def lookup(*args):
            self.assertIn("172.29.240.2", args)
            self.assertIn("0x2", args)
            return json.dumps([{"dev": "eth0"}])

        upstream.check_routes(lookup, self.c, n.DEV, report)
        self.assertFalse(report["policies"][0]["route_and_nat"])
        with self.assertRaises(ValueError):
            upstream.check_routes(lookup, self.c, n.DEV, report, "az")

    def test_ports(self):
        for rule in ("-A PREROUTING -p tcp --dport 443 -j DNAT --to :50443",
                     "tcp dport { 80, 440-445 } redirect to :50443"):
            self.assertTrue(n.redirected(rule, 443))
            self.assertFalse(n.redirected(rule, 8443))
        self.assertFalse(n.redirected("udp dport 443 redirect to :50443", 443))
        self.assertIn("38443", units.units(self.c)[m.ENTRY])

    def test_reserve_awg_dnat_requires_exact_scope(self):
        location = ("ip", "azhub_recovery", "fallback")
        chain = dict(type="nat", hook="prerouting", prio=-48)
        mapping = {"map": {"family":"ip", "table":"azhub_recovery", "name":"cached",
                           "type":["ipv4_addr", "ipv4_addr"], "map":"ipv4_addr", "flags":["timeout"]}}
        iface = {"match": {"op":"==", "left":{"meta":{"key":"iifname"}}, "right":"antizapret-awg3"}}
        prefix = {"match":{"op":"==", "left":upstream.field("daddr"),
                           "right":{"prefix":{"addr":"10.30.0.0", "len":15}}}}
        dest = {"dnat":{"addr":{"map":{"key":{"concat":[upstream.field("saddr"), upstream.field("daddr")]},
                                      "data":"@cached"}}}}
        rule = dict(family="ip", table="azhub_recovery", chain="fallback", handle=7, expr=[iface, prefix, dest])
        def verify():
            return upstream.recovery_aliases([mapping], {location:chain}, [rule], ipaddress.ip_network("10.30.0.0/15"))
        n.ports.check(None, 443, [{"rule":rule}], verify())
        for field, key, wrong in ((iface["match"], "right", "eth0"), (prefix["match"], "op", "!="),
                                  (chain, "prio", -51), (dest["dnat"], "port", 443),
                                  (mapping["map"], "type", ["ipv4_addr"])):
            with patch.dict(field, {key: wrong}), self.assertRaises(ValueError):
                n.ports.check(None, 443, [{"rule":rule}], verify())

    def test_nat_scope_and_sets(self):
        rule = dict(family="ip", table="antizapret", chain="mapping_hook", handle=12, expr=[
            {"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}},
                       "op": "in", "right": "@incoming"}},
            {"redirect": {"port": 9443}}])
        chain = dict(family="ip", table="antizapret", name="mapping_hook", hook="prerouting")

        def nft(*args):
            rows = [{"chain": chain}, {"rule": rule}] if args[-1] == "ruleset" else [
                {"set": {"name": "incoming", "elem": [80, {"range": [8440, 8444]}]}}]
            return json.dumps({"nftables": rows})

        items = [{"chain": chain}, {"rule": rule}]
        with self.assertRaises(ValueError):
            n.ports.check(nft, 8443, items, set())
        n.ports.check(nft, 8445, items, set())
        chain["hook"] = "output"
        n.ports.check(nft, 8443, items, set())
        chain["hook"] = "prerouting"
        rule["expr"].pop(0)
        with self.assertRaises(ValueError):
            n.ports.check(nft, 8443, items, set())

    def test_deferred_nat_lookups_use_each_rules_family_and_table(self):
        expr = [{"match": {"left": {"payload": {"protocol": "tcp", "field": "dport"}},
                           "op": "in", "right": "@incoming"}}, {"redirect": {"port": 9443}}]
        sets = {("ip", "first", "incoming"): [8443], ("inet", "second", "incoming"): [8080]}
        items = [{"rule": dict(family=family, table=table, chain="in", handle=1, expr=expr)}
                 for family, table, _ in sets]

        def nft(*args):
            return json.dumps({"nftables": [{"set": {"name": "incoming", "elem": sets[args[-3:]]}}]})

        with patch.object(n.ports, "contains", return_value=False) as deferred:
            n.ports.check(nft, 8443, items, set())
        self.assertEqual([n.ports.contains(*call.args) for call in deferred.call_args_list], [True, False])

    def test_separation(self):
        c, u = self.c, self.u
        with patch.object(n, "discover", return_value=[c["fake"]]):
            result = m.export(c, "alice")
        self.assertNotIn(c["private"], str(result))
        self.assertNotIn(u["vpn"], str(result["az"]))
        self.assertNotIn(u["az"], str(result["vpn"]))
        self.assertIn("@vpn.example:38443?", result["link"])
        self.assertEqual(result["az"]["dns"]["servers"], [{"address": "172.29.240.1", "timeoutMs": 10000}])
        vpn = result["vpn"]
        self.assertTrue({"inbounds", "outbounds", "routing"} <= vpn.keys())
        self.assertEqual(vpn["remarks"], "VPN (full)")
        self.assertEqual(vpn["routing"]["rules"], [])
        self.assertEqual(vpn["outbounds"][0]["tag"], "proxy")
        self.assertNotIn("routing", p.client(c, u, "vpn", [c["fake"]]))
        self.assertEqual([o["sendThrough"] for o in p.server(c)["outbounds"][-2:]],
                         ["172.29.240.2", "172.28.240.2"])

    def test_android_is_opt_in(self):
        c = dict(self.c, fake="10.30.0.0/15", az="10.29.240.0/24")
        nets = [c["fake"], "93.184.216.34/32"]
        classic = p.client(c, self.u, "az", nets)
        original = copy.deepcopy(classic)
        for target in android.TARGETS:
            cfg = android.android(classic, target)
            self.assertEqual(cfg["remarks"], "AntiZapret")
            self.assertEqual(cfg["fakedns"][0]["ipPool"], "198.18.0.0/15")
            self.assertEqual(cfg["dns"]["servers"][1]["address"], "10.29.240.1")
            self.assertEqual(cfg["outbounds"][0], original["outbounds"][0])
            self.assertNotIn(self.u["vpn"], str(cfg))
            self.assertNotIn(c["private"], str(cfg))
            expected = {"happ": ["socks", "http"], "v2rayng": ["socks"], "v2rayng-tun": ["socks", "tun"]}
            self.assertEqual([i["protocol"] for i in cfg["inbounds"]], expected[target])
            for inbound in cfg["inbounds"]:
                self.assertIn("fakedns", inbound["sniffing"]["destOverride"])
            self.assertEqual(cfg["routing"]["rules"][0], original["routing"]["rules"][0])
            self.assertEqual(classic, original)
        with self.assertRaises(ValueError):
            android.android(p.client(c, self.u, "vpn", nets), "happ")
        with self.assertRaises(ValueError):
            android.android(cfg, "happ")
        with self.assertRaises(ValueError):
            android.local_pool(["198.18.0.0/15", "240.18.1.0/24"], c["host"])

    def test_android_offline(self):
        classic = p.client(self.c, self.u, "az", [self.c["fake"]])
        with tempfile.TemporaryDirectory() as folder:
            src, dst = (Path(folder) / n for n in ("classic.json", "phone.json"))
            src.write_text(json.dumps(classic), encoding="utf-8-sig")
            cmd = [sys.executable, android.__file__, src, "happ", dst]
            subprocess.run(cmd, check=True)
            self.assertEqual(json.loads(dst.read_bytes()), android.android(classic, "happ"))
            self.assertEqual(dst.stat().st_mode & 0o077, 0)
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
            vpn = Path(folder) / "vpn.json"
            vpn.write_text(json.dumps(p.client(self.c, self.u, "vpn", [])))
            pair = Path(folder) / "pair.json"
            subprocess.run(cmd[:-1] + [pair, "--vpn", vpn], check=True)
            az, full = json.loads(pair.read_bytes())
            self.assertEqual(az, json.loads(dst.read_bytes()))
            self.assertEqual(full["outbounds"], json.loads(vpn.read_bytes())["outbounds"])
            self.assertNotIn("fakedns", full)
            with patch.object(n, "discover", return_value=[self.c["fake"]]):
                exported = m.export(self.c, "alice")["vpn"]
            self.assertEqual(android.happ_pair(az, exported), [az, full])
            exported["routing"]["rules"].append({"outboundTag": "direct", "network": "tcp"})
            with self.assertRaises(ValueError):
                android.happ_pair(az, exported)
            flagged = Path(folder) / "flagged.json"
            subprocess.run(cmd[:-1] + [flagged, "--vpn", vpn, "--happ-flag", "CZ"], check=True)
            self.assertEqual(json.loads(flagged.read_bytes()),
                             [dict(az, remarks="🇨🇿 AntiZapret"), dict(full, remarks="🇨🇿 VPN (full)")])
            for cfg in (az, full):
                self.assertEqual([(i["listen"], i["port"]) for i in cfg["inbounds"]],
                                 [("127.0.0.1", 10808), ("127.0.0.1", 10809)])

    def test_phone_preview(self):
        az = android.android(p.client(self.c, self.u, "az", [self.c["fake"]]), "happ")
        profiles = android.happ_pair(az, p.client(self.c, self.u, "vpn", []))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "happ.json"
            path.write_text(json.dumps(profiles))
            cmd = [sys.executable, "-I", feed.__file__, "--preview", path]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True) as proc:
                try:
                    self.assertTrue(select.select([proc.stdout], [], [], 5)[0])
                    proc.stdout.readline()
                    url = urlsplit(proc.stdout.readline().strip())
                    self.assertEqual((url.scheme, url.hostname), ("http", "127.0.0.1"))
                    self.assertRegex(url.path, r"^/[0-9a-f]{64}$")
                    for method, route, status in (("HEAD", url.path, 200), ("GET", url.path, 200),
                                                  ("GET", "/happ.json", 404), ("GET", "/", 404)):
                        with contextlib.closing(http.client.HTTPConnection(url.hostname, url.port, timeout=3)) as conn:
                            conn.request(method, route)
                            response = conn.getresponse()
                            self.assertEqual(response.status, status)
                            body = response.read()
                            if status == 200:
                                self.assertIn("no-store", response.getheader("Cache-Control"))
                                self.assertEqual(response.getheader("dns-from-json-enable"), "true")
                                if method == "HEAD":
                                    self.assertEqual(body, b"")
                                else:
                                    self.assertEqual(json.loads(body), profiles)
                finally:
                    proc.terminate()

    def test_reject(self):
        for text in ("", "garbage", ", 198.18.0.0/15, 0.0.0.0/0"):
            with self.assertRaises(ValueError):
                p.routes(text, self.c["fake"])
        for changes in (dict(public="B"*43), dict(base="http://plain.example"), dict(port=70000), dict(sni="x\nbad"),
                        dict(users={"../x": self.u}), dict(users={"a": self.u, "b": self.u})):
            with self.assertRaises(ValueError):
                p.validate(dict(self.c, **changes))

    @patch.object(m, "check")
    def test_refresh_expiry(self, check):
        c = self.c
        old = m.build(c, [c["fake"]], None)
        new = m.build(c, [c["fake"], "1.2.3.0/24"], None)
        self.assertNotEqual(old[m.FEED], new[m.FEED])
        self.assertEqual(old[m.SERVER], new[m.SERVER])
        self.u["expires"] = 1
        expired = m.build(c, [c["fake"]], None)
        self.assertEqual(json.loads(expired[m.FEED]), {})
        self.assertNotIn(self.u["az"].encode(), expired[m.SERVER])

    def test_feed_boot_barrier(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = root / "active.json"
            pending = root / "pending.json"
            for data in ("{}", "invalid", "[]", '{"boot":"earlier"}'):
                marker.write_text(data)
                self.assertFalse(feed.wait_ready(root, timeout=0))
            with patch.object(m, "guarded_feed", return_value=True):
                marker.write_bytes(m.encode(m.config_generation(b"{}", "run", "release")))
            pending.touch()
            self.assertFalse(feed.wait_ready(root, timeout=0))
            with patch.object(feed.time, "sleep", side_effect=lambda _: pending.unlink()):
                self.assertTrue(feed.wait_ready(root))
            self.assertTrue(feed.wait_ready(root, timeout=0))
            # During a port switch, only the deliberately invalid probe gets
            # the expected 404. No real subscription can be served here.
            pending.touch()
            for token, status in (("0"*64, b"404"), ("1"*64, b"503")):
                a, b = socket.socketpair()
                with a, b, patch.object(feed, "ETC", root):
                    b.sendall(("GET /" + token + " HTTP/1.0\r\n\r\n").encode())
                    feed.Starting(a, ("127.0.0.1", 0), {"_boot_checked": True})
                    raw = b.recv(4096)
                    self.assertIn(status, raw.splitlines()[0])
                    if status == b"503":
                        self.assertIn(b"Retry-After: 3", raw)
                        self.assertIn(b"no-store", raw)
                        self.assertTrue(raw.endswith(b"\r\n\r\n"))

    def test_feed_rollback_does_not_enable_legacy_worker(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, "UNIT", Path(tmp)):
            fn = "az-vless-feed@.service"
            path = Path(tmp)/fn
            self.assertFalse(m.guarded_feed())
            worker = units.units(self.c)[fn]
            path.write_text(worker)
            self.assertTrue(m.guarded_feed())
            with patch.object(m, "system") as system:
                m.configure_boot(dict(self.c, base="https://feed.test/az"))
                self.assertEqual(system.call_args_list[0].args, ("enable", "--no-reload", m.SUB))
                self.assertNotIn(m.SUB, system.call_args.args)
                system.reset_mock()
                m.configure_boot(dict(self.c, base=""))
                system.assert_called_once_with("disable", "--no-reload", m.CORE, m.SUB)
                system.reset_mock()
                path.write_text(worker.replace(" --wait-ready", ""))
                m.configure_boot(dict(self.c, base="https://feed.test/az"))
                system.assert_called_once_with("disable", "--no-reload", m.CORE, m.SUB)
                self.assertNotIn("boot", m.config_generation(b"{}", "run", "release"))

    def test_feed(self):
        def get(path, until):
            a, b = socket.socketpair()
            with a, b:
                b.sendall(("GET /"+path+" HTTP/1.0\r\n\r\n").encode())
                template = p.client(self.c, {"az": ""}, "az", [self.c["fake"]])
                feed.Feed(a, ("127.0.0.1", 0), {"template": template, "/ok": dict(expires=until, uid=self.u["az"])})
                return b.recv(4096)
        self.assertIn(b"200 OK", get("ok", 0))
        self.assertIn(self.u["az"].encode(), get("ok", 0))
        self.assertNotIn(self.u["vpn"].encode(), get("ok", 0))
        self.assertIn(b"no-store", get("ok", 0))
        self.assertIn(b"404", get("old", 0))
        self.assertIn(b"404", get("ok", 1))

    def test_happ_experiments_are_per_subscription(self):
        c = self.c
        del c["users"]["alice"]["happ_fingerprint"]  # pre-upgrade account
        c["users"]["bob"] = p.new_user()
        data = json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        path = m.mobile_path(c, c["users"]["alice"], "happ")
        before = {k: feed.render(data, v) for k, v in data.items() if k.startswith("/")}
        links = json.dumps({"happ": "https://sub.example/az" + path})
        with tempfile.TemporaryDirectory() as tmp, patch.object(feed, "ETC", Path(tmp)), \
                patch("subprocess.check_output", return_value=links):
            folder = Path(tmp) / "happ-experiments"
            feed.toggle("alice", "on")
            feed.select_experiments(data, folder)
            baseline = feed.render(data, data[path])
            feed.toggle("alice", "on", tls=True)
            feed.select_experiments(data, folder)
            for k, original in before.items():
                got = feed.render(data, data[k])
                if k != path:
                    self.assertEqual(got, original)
                    continue
                self.assertEqual(got[:4], baseline)
                self.assertEqual(len(got), 8)
                for trial, source, fp in zip(got[4:], original * 2, ("firefox", "firefox", "safari", "safari")):
                    self.assertIn(fp.title(), trial["remarks"])
                    trial["remarks"] = source["remarks"]
                    reality = trial["outbounds"][0]["streamSettings"]["realitySettings"]
                    self.assertEqual(reality["fingerprint"], fp)
                    reality["fingerprint"] = "chrome"
                    self.assertEqual(trial, source)
            feed.toggle("alice", "firefox", tls=True)
            feed.select_experiments(data, folder)
            limited = feed.render(data, data[path])
            self.assertEqual(limited[:4], baseline)
            self.assertEqual([feed.reality(x)["fingerprint"] for x in limited[4:]], ["firefox"] * 2)
            self.assertEqual(len(limited), 6)
            feed.toggle("alice", "off", tls=True)
            feed.select_experiments(data, folder)
            self.assertEqual(feed.render(data, data[path]), baseline)
            for action in ("on", "on", "off", "off"):
                feed.toggle("alice", action)
                feed.select_experiments(data, folder)
                for k, original in before.items():
                    got = feed.render(data, data[k])
                    if action == "off" or k != path:
                        self.assertEqual(got, original)
                        continue
                    self.assertEqual(got[:2], original)
                    tcp, mobile = got[2:]
                    self.assertEqual(tcp.pop("remarks"), "AntiZapret TCP (test)")
                    self.assertEqual(tcp["routing"]["rules"].pop(0),
                                     p.rule("deny", network="udp", port=443))
                    self.assertEqual(tcp, {k: v for k, v in original[0].items() if k != "remarks"})
                    self.assertEqual(mobile.pop("remarks"), "VPN Mobile (test)")
                    dialer = mobile["outbounds"].pop()
                    self.assertEqual(dialer["settings"]["fragment"]["packets"], "tlshello")
                    self.assertEqual(mobile["outbounds"][0]["streamSettings"].pop("sockopt"),
                                     {"dialerProxy": dialer["tag"]})
                    self.assertEqual(mobile, {k: v for k, v in original[1].items() if k != "remarks"})

    def test_mobile_feed_permissions(self):
        c = self.c
        c["users"]["bob"] = p.new_user()
        data = json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        self.assertNotIn(c["private"], str(data))
        original = copy.deepcopy(data)
        for user in c["users"].values():
            classic = feed.render(data, data["/" + user["token"]])
            self.assertEqual(classic, p.client(c, user, "az", [c["fake"]]))
            for target in android.TARGETS:
                path = m.mobile_path(c, user, target)
                self.assertNotIn(user["token"], path)
                result = feed.render(data, data[path])
                az = result[0] if target == "happ" else result
                expected = android.android(classic, target)
                if target == "happ":
                    pair = android.happ_pair(expected, p.client(c, user, "vpn", []))
                    for profile in pair:
                        feed.reality(profile)["fingerprint"] = "firefox"
                    self.assertEqual(result, pair)
                    self.assertEqual(feed.tls_trials(*result, mode="firefox"), [])
                else:
                    self.assertEqual(az, expected)
                self.assertNotIn(user["vpn"], str(az))
                for other in c["users"].values():
                    if other != user:
                        self.assertNotIn(other["az"], str(result))
                        self.assertNotIn(other["vpn"], str(result))
        self.assertEqual(data, original)
        self.assertEqual(m.subscriptions(dict(c, base=""), "alice"), {})
        conflict = json.loads(m.build(c, [c["fake"], "240.18.0.0/15"], None, verify=False)[m.FEED])
        self.assertIn("template", conflict)
        self.assertNotIn("mobile", conflict)
        self.assertIn(m.mobile_path(c, self.u, "vpn"), conflict)

    def test_full_only_requires_explicit_request(self):
        c, u = self.c, self.u
        path = m.mobile_path(c, u, "vpn")
        data = json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        self.assertRegex(path, r"^/[0-9a-f]{64}$")
        self.assertNotEqual(path, "/" + u["token"])
        uri = feed.render(data, data[path])
        self.assertEqual(uri.split("#")[0], p.link(c, u, "alice").split("#")[0])
        self.assertNotIn(u["az"], uri)
        with tempfile.TemporaryDirectory() as td, patch.object(m, "FEED", Path(td, "feed.json")):
            m.FEED.write_text(json.dumps(data))
            self.assertNotIn("vpn", m.subscriptions(c, "alice"))
            self.assertEqual(m.subscriptions(c, "alice", vpn_only=True),
                             {"vpn": c["base"] + path + "#sub.example%20%C2%B7%20VPN"})
            del data[path]
            m.FEED.write_text(json.dumps(data))
            self.assertEqual(m.subscriptions(c, "alice", vpn_only=True), {})

    def test_pre_split_subscription_paths(self):
        # Fixed vectors from the previous manager, using only fixture identifiers.
        self.assertIn("subscription_links.py", m.FILES)
        config = {"private": "fixture-key"}
        user = {"token": "abc", "az": "id1", "vpn": "id2"}
        az = "/happ-20eb2c7acca9b8a1803ecf69476f49eceb07f81f6aa700b8430f64d798e7f52b"
        both = "/happ-a12d9bf39e91df3db76835d303c9821b028b4fd003cf8c5d6ade86d6d56cab2a"
        self.assertEqual(m.happ_az_path(config, user), az)
        self.assertEqual(m.mobile_path(config, user, "happ"), both)
        self.assertEqual(m.mobile_path(config, user, "page-az"),
                         "/138a48f3bb1b026297d6355723805a02a91e80b6732661a50488cd2c8a096145")
        config["subscription_key"] = "new-key"
        user["legacy_links"] = {"happ-az": az.removeprefix("/happ-")}
        self.assertEqual(m.happ_az_path(config, user), az)
        self.assertNotIn(m.mobile_path(config, user, "happ"), (az, both))

    def test_fresh_selective_install_keeps_separate_pinned_client_validator(self):
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            server, client = root/"server", root/"validator"
            server.write_bytes(b"server")
            client.write_bytes(b"client")
            sha = hashlib.sha256(server.read_bytes()).hexdigest()
            with (patch.multiple(m, CURRENT=root/"tools/current", XR=root/"missing"),
                  patch.multiple(m.disconnect, BINARY=sha, CLIENT=hashlib.sha256(client.read_bytes()).hexdigest()),
                  patch.object(m, "prepare_dns"), patch.object(m, "check_install_role"),
                  patch.object(m.net, "run") as run, patch.object(setup_vless, "download", return_value=client)):
                release = m.stage(server, sha)
                self.assertEqual((release/"xray").read_bytes(), b"server")
                self.assertEqual((release/"client-check").read_bytes(), b"client")
                self.assertEqual((release/"disconnect.sha256").read_text().strip(), sha)
                run.assert_called_once_with(release/"xray", "version")
                m.check(release/"xray", {"outbounds": [{"settings": {"vnext": []}}]})
                self.assertEqual(run.call_args.args[0], release/"client-check")
                client.write_bytes(b"unexpected")
                with self.assertRaisesRegex(ValueError, "валидатора"):
                    m.stage(server, sha)
                self.assertFalse(m.CURRENT.exists())

    def test_staged_manager_runs_without_source_checkout(self):
        import hashlib
        with tempfile.TemporaryDirectory() as temp:
            binary = Path(temp) / "stub"
            binary.write_bytes(b"offline")
            with patch.object(m, "CURRENT", Path(temp) / "tools/current"), \
                    patch.object(m, "prepare_dns"), patch.object(m, "check_install_role"), \
                    patch.object(m.net, "run") as run:
                release = m.stage(binary, hashlib.sha256(binary.read_bytes()).hexdigest())
                run.assert_called_once_with(release / "xray", "version")
            subprocess.run([sys.executable, "-IB", "-c", """
import sys
sys.path.insert(0, sys.argv[1])
import manage
assert manage.parser().parse_args(["list", "--all"]).all
assert manage.withdrawn({"users": {}}, {"users": {}}) == []
assert callable(manage.review_restore) and callable(manage.restore_report)
""", release], cwd=temp, check=True)

    def test_access_policy_ships_with_manager(self):
        self.assertIn("access_policy.py", m.FILES)
        self.assertEqual(m.parse_limit("1,5"), 1536 * 1024**2)
        with self.assertRaises(ValueError):
            m.parse_limit("5MB extra")

    def test_quota_baseline_restart_and_renewal(self):
        c, u = self.c, self.u
        self.assertEqual(m.parse_limit("0,5"), 512 * 1024**2)
        self.assertEqual(m.parse_limit("10MB"), 10 * 1024**2)
        for value in ("-1", "nan", "1e5", "1 2", "1%"):
            with self.assertRaises(ValueError):
                m.parse_limit(value)
        a = "user>>>alice@az>>>traffic>>>uplink"
        b = "user>>>alice@vpn>>>traffic>>>downlink"
        with patch.object(m, "quota_sample", return_value=("a"*32, {a: 100, b: 500})) as sample:
            m.change_access(c, "alice", "quota", "10B", 100)
            self.assertTrue(p.active(u))
            sample.return_value = ("a"*32, {a: 102, b: 504})
            m.collect_quotas(c)
            m.collect_quotas(c)
            self.assertEqual(m.usage(u["quota"]), dict(up=2, down=4, limit=10))
            sample.return_value = ("b"*32, {a: 3, b: 1})
            m.collect_quotas(c)
            self.assertFalse(p.active(u))
            m.change_access(c, "alice", "renew", "0", 100)
            self.assertFalse(p.active(u))
            m.change_access(c, "alice", "quota", "11B", 100)
            self.assertTrue(p.active(u))
            self.assertEqual(u["quota"]["down"], 5)
            m.change_access(c, "alice", "reset-quota", None, 100)
            self.assertEqual(m.usage(u["quota"]), dict(up=0, down=0, limit=11))
            m.change_access(c, "alice", "quota", "0", 100)
            self.assertNotIn("quota", u)
        u["expires"] = 50
        m.change_access(c, "alice", "renew", "2", 100)
        m.change_access(c, "alice", "renew", "3", 200)
        self.assertEqual(u["expires"], 100 + 5 * 86400)

    def test_per_client_transport(self):
        c, u = self.c, self.u
        c["users"]["bob"] = p.new_user()
        def rendered():
            data = json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
            return {k: feed.render(data, v) for k, v in data.items() if k.startswith("/")}
        before = rendered()
        for key, value in (("happ", "safari:on"), ("v2rayng", "firefox:on"),
                           ("singbox", "chrome:off"), ("vpn", "edge:off")):
            m.change_access(c, "alice", "transport", key+":"+value, 0)
        with self.assertRaises(ValueError):
            m.change_access(c, "alice", "transport", "vpn:safari:on", 0)
        after = rendered()
        changed = {m.mobile_path(c, u, k) for k in (*m.SUBSCRIPTIONS, "vpn", "happ-az")}
        self.assertEqual({k for k in before if before[k] != after[k]}, changed)
        sb = after[m.mobile_path(c, u, "singbox")]
        self.assertEqual(sb["outbounds"][0]["tls"]["utls"]["fingerprint"], "chrome")
        self.assertNotIn("tls_record_fragment", str(sb))
        self.assertIn("fp=edge", after[m.mobile_path(c, u, "vpn")])
        for key in list(u["transport"]):
            m.change_access(c, "alice", "transport", key+":default", 0)
        self.assertEqual(rendered(), before)

    def test_vless_pages_and_telegram_limits(self):
        users = {f"user{i:02}": dict(expires=0, expired=i == 20) for i in range(21)}
        text, keyboard = bot.vless_clients.vl_page(users, 0)
        self.assertIn("активны 20", text)
        self.assertEqual([b.callback_data for b in keyboard.inline_keyboard[-2]],
                         ["vl:page:2", "vl:page:0", "vl:page:1"])
        text, keyboard = bot.vless_clients.vl_page(users, 99)
        self.assertIn("21–21", text)
        self.assertIn("срок истёк", keyboard.inline_keyboard[-3][0].text)
        self.assertEqual(keyboard.inline_keyboard[-2][-1].callback_data, "vl:page:0")
        for key in bot.vless_clients.VL_FORMATS:
            _, keyboard = bot.vless_clients.vl_transport_menu("x"*32, dict(transport=p.transports(self.u), custom=[]), key)
            for row in keyboard.inline_keyboard:
                for button in row:
                    self.assertLessEqual(len(button.callback_data.encode()), 64)

    def test_disabled_card_and_transport_confirmation(self):
        chat = SimpleNamespace(type="private", id=42)
        cb = SimpleNamespace(message=SimpleNamespace(chat=chat), from_user=chat)
        user = dict(p.status(self.u), expired=True, transport=p.transports(self.u), custom=[])
        with (patch.object(bot, "vl_call", AsyncMock(side_effect=[{"alice": user}, {"alice": user}, "b"*32])) as call,
              patch.object(bot, "stats", return_value="traffic"), patch.object(bot, "show", AsyncMock()) as show):
            asyncio.run(bot.vl_menu(cb, AsyncMock(), "user:alice"))
            self.assertIn("срок истёк", show.await_args.args[1])
            actions = [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]
            self.assertIn("vl:renew:alice", actions)
            self.assertIn("vl:quota:alice", actions)
            self.assertIn("vl:tls:alice", actions)
            self.assertNotIn("vl:download:alice", actions)
            asyncio.run(bot.vl_menu(cb, AsyncMock(), "settls:alice:happ:safari:on"))
            call.assert_awaited_with("prepare", "transport", "alice", "42", "happ:safari:on")
            self.assertEqual(show.await_args.args[2].inline_keyboard[0][0].callback_data, "vl:confirm:" + "b"*32)

    def test_meter_does_not_invalidate_ticket_until_access_changes(self):
        self.c["policy_revision"] = "a"*32
        q = self.u["quota"] = m.meter("alice", 10, ("b"*32, {}))
        before = m.revision(self.c)
        q["up"] = 1
        self.assertEqual(before, m.revision(self.c))
        q["down"] = 9
        self.assertNotEqual(before, m.revision(self.c))

    def test_happ_default_never_grants_full(self):
        c, user = self.c, self.u
        data = json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        original = m.mobile_path(c, user, "happ")
        restricted = m.happ_az_path(c, user)
        self.assertNotEqual(restricted, original)
        self.assertRegex(restricted, r"^/happ-[a-f0-9]{64}$")
        self.assertNotIn("vpn", data[restricted])
        self.assertEqual(data[restricted]["expires"], user["expires"])
        pair = feed.render(data, data[original])
        self.assertEqual(len(pair), 2)
        for switches in ({}, {"experiments": True, "tls_trial": "on"}):
            result = feed.render(data, dict(data[restricted], **switches))
            self.assertEqual(result, pair[:1])
            self.assertNotIn(user["vpn"], json.dumps(result))
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, "FEED", Path(tmp) / "feed"):
            m.FEED.write_text(json.dumps(data))
            self.assertEqual(m.subscriptions(c, "alice")["happ"], c["base"] + restricted)
            self.assertEqual(m.subscriptions(c, "alice", "both")["happ"], c["base"] + original)
            del data[restricted]
            m.FEED.write_text(json.dumps(data))
            self.assertNotIn("happ", m.subscriptions(c, "alice"))

    def test_app_subscriptions(self):
        c = dict(self.c, port=443, base="https://sub.example:8443/az", tls_port=8443,
                 xhttp_port=24443, primary="tls", shared_443="on", update_hours=2,
                 title="Example", happ_az_flag="CZ", happ_vpn_flag="DE")
        u = self.u
        u["transport"] = {"happ": ["safari", True]}
        def build():
            return json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        data = build()
        def get(path):
            a,b = socket.socketpair()
            with a,b:
                b.sendall(f"GET {path} HTTP/1.0\r\n\r\n".encode())
                feed.Feed(a, ("127.0.0.1", 0), data)
                a.shutdown(socket.SHUT_WR)
                with b.makefile("rb") as response:
                    return response.read().split(b"\r\n\r\n", 1)
        self.assertEqual(len(data["groups"]), 6)
        for app in ("happ", "v2rayng"):
            for scope, modes in (("az", ["az"]), ("vpn", ["vpn"]), ("both", ["az","vpn"])):
                path = m.mobile_path(c,u,f"app-{app}-{scope}")
                url = m.app_link(c,u,data,app,scope)[app]
                self.assertEqual(url.split("#")[0], "https://sub.example/az"+path)
                headers, raw = get(path)
                self.assertIn(b"Profile-Update-Interval: 2",headers)
                self.assertIn(b"Profile-Title: ",headers)
                self.assertEqual(b"dns-from-json-enable" in headers,app=="happ")
                items = json.loads(raw)
                self.assertEqual(len(items),3*len(modes))
                self.assertEqual(len({x["remarks"] for x in items}),len(items))
                if scope != "both":
                    self.assertNotIn(u["vpn" if scope=="az" else "az"],str(items))
                page = data["pages"][m.mobile_path(c,u,"page-"+scope)]
                row, = [r for r in page["combined"] if r[:3]==[app,"all",scope]]
                self.assertEqual(row[3],url)
                self.assertEqual(len(row[4]),len(items))
                for profile,(kind,mode,token) in zip(items,row[4]):
                    self.assertEqual(json.loads(get("/"+token)[1]),profile)
                    self.assertIn(u[mode],str(profile))
                    self.assertTrue(profile["remarks"].endswith({"tcp":"TCP REALITY","tls":"XHTTP TLS","xhttp":"XHTTP REALITY"}[kind]))
                    stream=profile["outbounds"][0]["streamSettings"]
                    self.assertEqual(stream["security"],"tls" if kind=="tls" else "reality")
                    if app=="happ":
                        self.assertEqual(stream[stream["security"]+"Settings"]["fingerprint"],"safari")
                self.assertEqual(row[4][0][0],"tls")
        az = data["pages"][m.mobile_path(c,u,"page-az")]
        self.assertEqual({r[2] for r in az["combined"]},{"az"})
        self.assertNotIn(m.mobile_path(c,u,"app-happ-both"),str(az))
        self.assertEqual(m.app_link(c,u,data,"singbox","both"),{})
        stable = m.mobile_path(c,u,"app-happ-az")
        c.pop("xhttp_port")
        data = build()
        self.assertEqual(len(json.loads(get(stable)[1])),2)
        data["groups"][stable]["expires"]=1
        self.assertIn(b"404",get(stable)[0])
        u["token"]="d"*64
        data=build()
        self.assertIn(b"404",get(stable)[0])


    def test_selective_mode_access(self):
        c = dict(self.c, xhttp_port=24443, tls_port=8443)
        u = self.u
        bob = c["users"]["bob"] = p.new_user()
        def build():
            return json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        def path(key):
            return m.mobile_path(c, u, key)
        initial = build()
        before = copy.deepcopy(c)
        for mode, other in (("vpn", "az"), ("az", "vpn")):
            u["hub_access"] = dict(until=0, paused=False, disabled_modes=[mode])
            self.assertEqual(m.withdrawn(before, c), ["alice"])
            self.assertTrue(m.restores_client(c, before, "alice", before["users"]["alice"]))
            self.assertEqual(m.withdrawn(c, before), [])
            data = build()
            self.assertNotIn(u[mode], str(data))
            for inbound in p.server(c)["inbounds"]:
                self.assertEqual({row["id"] for row in inbound["settings"]["clients"]},
                                 {u[other], bob["az"], bob["vpn"]})
            page = data["pages"][path("page-both")]
            self.assertEqual({r[2] for r in page["choices"]+page["combined"]}, {other})
            self.assertNotIn(path("page-"+mode), data["pages"])
            self.assertEqual(data["pages"][path("page-"+other)], initial["pages"][path("page-"+other)])
            for key, grant in initial["downloads"].items():
                if grant["mode"] == mode and grant["page"] == path("page-both"):
                    self.assertNotIn(key, data["downloads"])
            for app in ("v2rayng", "happ"):
                self.assertNotIn(path("app-"+app+"-"+mode), data["groups"])
                group = data["groups"][path("app-"+app+"-both")]
                self.assertEqual(group["scope"], other)
                profiles = feed.render(data, group)
                self.assertEqual(len(profiles), 3)
                self.assertTrue(all(u[other] in str(profile) for profile in profiles))
            for key in ("happ","xhttp-happ","tls-happ","xhttp-v2rayng-both","tls-v2rayng-both"):
                result = feed.render(data, data[path(key)])
                self.assertIn(u[other], str(result))
                self.assertNotIn(u[mode], str(result))
            self.assertEqual("/"+u["token"] in data, other == "az")
            self.assertEqual(path("singbox") in data, other == "az")
            self.assertEqual(path("vpn") in data, other == "vpn")
            u["hub_access"]["disabled_modes"] = list(p.MODES)
            self.assertFalse(p.active(u))
            self.assertNotIn(path("page-both"), build()["pages"])
            with patch.object(n, "discover", return_value=[c["fake"]]):
                self.assertIn(u[mode], str(m.admin_file(c,"alice","happ","tls",mode)))
            u.pop("hub_access")
            self.assertEqual(before, c)
            self.assertEqual(initial, build())

    def test_mode_hwid(self):
        c, u = self.c, self.u
        u.update(device_binding=dict(nonce="a"*64), expires=2100000000,
                 quota=dict(up=5, down=6, raw=[0]*4, limit=999, run="b"*32))
        snapshot = copy.deepcopy(u)
        u["hub_access"] = dict(until=0, paused=False, disabled_modes=["vpn"])
        self.assertEqual(u,dict(snapshot,hub_access=u["hub_access"]))
        data = json.loads(m.build(c,[c["fake"]],None,verify=False)[m.FEED])
        self.assertNotIn(u["vpn"],str(data))
        group = m.mobile_path(c,u,"app-happ-both")
        self.assertEqual(data["_bindings"][group],u["device_binding"])
        self.assertNotIn("downloads",data)
        with self.assertRaises(ValueError):
            p.enabled_modes(dict(hub_access=dict(disabled_modes="vpn")))

    def test_managed_add_first_feed_and_xray_only_allow_authorized_modes(self):
        c = dict(self.c, users={})
        with (patch.object(m, "read", return_value=c), patch.object(m, "apply"),
              contextlib.redirect_stdout(io.StringIO())):
            for name, modes, args in (("direct", ("az",), []), ("normal", ("az",), []), ("full", ("az", "vpn"), ["--initial-mode", "both"]),
                                      ("vpnonly", ("vpn",), ["--initial-mode", "vpn"])):
                prefix = [] if name == "direct" else ["--device-key", "new"]
                m.main(m.parser().parse_args([*prefix, "add", name, *args]))
                user = c["users"][name]
                self.assertEqual(p.enabled_modes(user), modes)
                self.assertEqual(p.page_policy(user), (["happ"], False))
                self.assertFalse(p.allow_amnezia(user))
                feed = json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
                ids = {r["id"] for i in p.server(c)["inbounds"] for r in i["settings"]["clients"]}
                for mode in p.MODES:
                    self.assertEqual(user[mode] in ids, mode in modes)
                    if mode not in modes:
                        self.assertNotIn(user[mode], str(feed))

    def test_initial_template_policy_only_on_new_credentials(self):
        c = dict(self.c, users=dict(self.c["users"]))
        original = json.dumps(c["users"], sort_keys=True)
        with (patch.object(m, "read", return_value=c), patch.object(m, "apply") as apply,
              contextlib.redirect_stdout(io.StringIO()) as out):
            def create(name, policy, prefix=("--device-key", "new")):
                m.main(m.parser().parse_args([*prefix, "add", name, "--days", "0", "--initial-page-policy", policy]))
            create("mobile", "happ:off:amnezia=on")
            apply.assert_called_once()
            user = c["users"]["mobile"]
            self.assertIn("AZ_DEVICE_REF=" + m.device_ref(user), out.getvalue())
            self.assertEqual(p.page_policy(user), (["happ"], False))
            self.assertTrue(p.allow_amnezia(user))
            with self.assertRaises(ValueError):
                create("mobile", "happ:on")
            self.assertEqual(p.page_policy(user), (["happ"], False))
            del c["users"]["mobile"]
            self.assertEqual(json.dumps(c["users"], sort_keys=True), original)
            for name, policy, prefix in (("bad", "all:on", ("--device-key", "new")),
                                         ("no", "happ:on", ())):
                with self.assertRaises(ValueError):
                    create(name, policy, prefix)
            apply.assert_called_once()

    def test_add_defaults_to_happ_and_incy_without_client_json(self):
        c = dict(self.c, xhttp_port=24443, tls_port=8443)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(m, "ETC", root))
        self.enterContext(patch.object(m, "FEED", root / "feed.json"))
        self.enterContext(patch.object(m, "read", return_value=c))
        def apply(cfg):
            m.FEED.write_bytes(m.build(cfg, [cfg["fake"]], None, verify=False)[m.FEED])

        self.enterContext(patch.object(m, "apply", side_effect=apply))
        self.enterContext(patch.object(m, "quota_sample", return_value=("b"*32, {})))
        self.enterContext(patch.object(m.net, "discover", return_value=[c["fake"]]))

        def cli(*args):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                m.main(m.parser().parse_args(args))
            return json.loads(out.getvalue()) if out.getvalue() else None

        self.assertIsNone(cli("add", "limited"))
        for app in ("happ", "incy"):
            self.assertIn(app, cli("subscriptions", "limited", "--app", app, "--access", "az"))
            self.assertEqual(cli("subscriptions", "limited", "--app", app, "--access", "vpn"), {})
        self.assertNotIn(c["users"]["limited"]["vpn"], m.FEED.read_text())
        self.assertIsNone(cli("add", "labxt", "--days", "10", "--quota", "2", "--initial-mode", "both"))
        user = c["users"]["labxt"]
        self.assertEqual(p.page_policy(user), (["happ"], False))
        self.assertEqual(user["quota"]["limit"], 2 * 1024**3)
        self.assertEqual(cli("list", "--all")["labxt"]["page_policy"], [["happ"], False])
        for transport in ("--tcp", "--xhttp", "--xhttp-tls"):
            self.assertEqual(set(cli("subscriptions", "labxt", transport, "--happ", "both")), {"happ"})
        for scope in ("az", "vpn", "both"):
            happ = cli("subscriptions", "labxt", "--app", "happ", "--access", scope)["happ"]
            self.assertEqual(cli("subscriptions", "labxt", "--app", "incy", "--access", scope), {"incy": happ})
            self.assertEqual(cli("subscriptions", "labxt", "--app", "v2rayng", "--access", scope), {})
        self.assertEqual(cli("subscriptions", "labxt", "--app", "singbox"), {})
        self.assertIn("page", cli("subscriptions", "labxt", "--page", "both"))
        data = json.loads(m.FEED.read_bytes())
        group = data["groups"][m.mobile_path(c, user, "app-happ-both")]
        self.assertEqual(len(group["profiles"]), 6)
        page = data["pages"][m.mobile_path(c, user, "page-both")]
        self.assertFalse(page["files"])
        self.assertFalse(any(row[4] for row in page["combined"]))
        self.assertNotIn("/" + user["token"], data)
        self.assertIn(user["az"], str(cli("export", "labxt", "--file-app", "v2rayng", "--mode", "az")))
        self.assertEqual(cli("export", "labxt")["subscription"], "")
        self.assertEqual(json.loads(m.FEED.read_bytes()), data)
        self.assertEqual(cli("page-policy", "labxt"), {"apps": ["happ"], "json": False})
        page_url = cli("subscriptions", "labxt", "--page", "az")["page"]
        happ_url = cli("subscriptions", "labxt")["happ"]
        cli("page-policy", "labxt", "happ,v2rayng:on")
        self.assertEqual(cli("subscriptions", "labxt", "--page", "az")["page"], page_url)
        self.assertEqual(cli("subscriptions", "labxt")["happ"], happ_url)
        issued = json.loads(m.FEED.read_bytes())["pages"]
        self.assertIn("happ-tls-az", issued[m.mobile_path(c, user, "page-az")]["files"])
        self.assertIn("v2rayng-tls-both", issued[m.mobile_path(c, user, "page-both")]["files"])
        cli("page-policy", "labxt", "happ,v2rayng,singbox:on")
        self.assertTrue(cli("export", "labxt")["subscription"])
        user["device_binding"] = dict(nonce="a"*64)
        self.assertEqual(cli("subscriptions", "labxt", "--app", "incy"), {})

    def test_add_keeps_existing_links_and_rotate_keeps_existing_grants(self):
        c = self.c
        c["users"]["bob"] = dict(p.new_user(), page_apps=["singbox"], page_json=False)
        old = copy.deepcopy(c["users"])
        before = m.profile_delivery.render_feed(c, [c["fake"]])
        with patch.object(m, "read", return_value=c), patch.object(m, "apply"):
            m.main(m.parser().parse_args(["add", "new"]))
            with self.assertRaises(ValueError):
                m.main(m.parser().parse_args(["add", "BOB"]))
            after = m.profile_delivery.render_feed(c, [c["fake"]])
            self.assertNotIn("page_apps", self.u)
            self.assertEqual(p.page_policy(self.u), (list(p.PAGE_APPS), True))
            for name, saved in old.items():
                self.assertEqual(c["users"][name], saved)
                for scope in ("az", "vpn", "both"):
                    path = m.mobile_path(c, saved, "page-" + scope)
                    self.assertEqual(after["pages"][path], before["pages"][path])
                m.main(m.parser().parse_args(["rotate", name]))
                self.assertNotEqual(c["users"][name]["token"], saved["token"])
                self.assertEqual(p.page_policy(c["users"][name]), p.page_policy(saved))

    def test_page_policy_keeps_scopes_and_admin_files(self):
        c = dict(self.c, xhttp_port=24443, tls_port=8443)
        c["users"]["bob"] = p.new_user()
        def build():
            return json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        initial = build()
        u = self.u
        path = m.mobile_path(c, u, "page-az")
        bob = m.mobile_path(c, c["users"]["bob"], "page-az")
        original = initial["pages"][path]
        def status(data, method, path):
            a, b = socket.socketpair()
            with a, b:
                b.sendall(f"{method} {path} HTTP/1.0\r\n\r\n".encode())
                feed.Feed(a, ("127.0.0.1", 0), data)
                return b.recv(100).split()[1]
        file = "/" + original["files"]["happ-tcp-az"]["az"]
        combined = "/" + original["combined"][0][4][0][2]
        m.change_access(c, "alice", "page-policy", "happ,v2rayng,singbox:off", 0)
        no_files = build()
        self.assertEqual(no_files["pages"][path]["choices"], original["choices"])
        self.assertEqual(no_files["pages"][path]["files"], {})
        self.assertFalse(any(row[4] for row in no_files["pages"][path]["combined"]))
        for token in (file, combined):
            for method in ("GET", "HEAD"):
                self.assertEqual(status(no_files, method, token), b"404")
        self.assertEqual(no_files["pages"][bob], initial["pages"][bob])
        m.change_access(c, "alice", "page-policy", "happ:on", 0)
        limited = build()
        self.assertEqual({row[0] for row in limited["pages"][path]["choices"]}, {"happ"})
        for key in ("v2rayng", "v2rayng-tun", "singbox", "vpn", "tls-v2rayng-vpn", "app-v2rayng-both"):
            self.assertEqual(status(limited, "GET", m.mobile_path(c, u, key)), b"404")
        self.assertEqual(status(limited, "GET", "/"+u["token"]), b"404")
        self.assertEqual(status(limited, "HEAD", file), b"200")
        self.assertEqual(status(limited, "HEAD", m.mobile_path(c, u, "app-happ-vpn")), b"200")
        self.assertEqual(limited["pages"][bob], initial["pages"][bob])
        m.change_access(c, "alice", "page-policy", "singbox:off", 0)
        with patch.object(m.net, "discover", return_value=[c["fake"]]):
            for kind in ("tcp", "xhttp", "tls"):
                for app in ("v2rayng", "happ", "v2rayng-tun"):
                    for mode in (("az",) if app.endswith("-tun") else p.MODES):
                        profile = m.admin_file(c, "alice", app, kind, mode)
                        self.assertIn(u[mode], str(profile))
                        self.assertNotIn(u["vpn" if mode == "az" else "az"], str(profile))
            self.assertIn(u["az"], str(m.admin_file(c, "alice", "singbox", "tcp", "az")))
        u["device_binding"] = dict(nonce="a"*64)
        blocked = build()
        self.assertFalse(blocked["pages"][path]["choices"])
        self.assertFalse(blocked["pages"][path]["combined"])
        self.assertEqual(status(blocked, "HEAD", file), b"404")
        del u["device_binding"]
        m.change_access(c, "alice", "page-policy", "happ,v2rayng,singbox:on", 0)
        self.assertEqual(build(), initial)

    def test_mode_download_menu(self):
        admin = SimpleNamespace(type="private", id=42)
        msg = SimpleNamespace(chat=admin)
        cb = SimpleNamespace(message=msg, from_user=admin)
        info = dict(p.status(self.u), enabled_modes=["az","vpn"], pages=True, file_transports=["tcp","tls"])
        def cli(op, *args):
            if op == "list":
                return {"alice": info}
            if op == "settings":
                return dict(base="https://example.org", app_subscriptions=True, port=443)
            raise AssertionError(op)
        with (patch.object(bot, "vl_call", AsyncMock(side_effect=cli)),
              patch.object(bot, "stats", return_value="traffic"),
              patch.object(bot, "vl_addresses", AsyncMock(return_value="")),
              patch.object(bot, "show", AsyncMock()) as show):
            def click(action):
                asyncio.run(bot.vl_menu(cb, AsyncMock(), action))
                msg.reply_markup = show.await_args.args[2]
                buttons = [b.callback_data for row in msg.reply_markup.inline_keyboard for b in row]
                self.assertTrue(all(len(b.encode()) <= 64 for b in buttons))
                return buttons
            info["enabled_modes"] = ["az"]
            self.assertNotIn("vl:appfull:alice",click("download:alice"))
            self.assertIn("vl:files.tls.happ.vpn:alice",click("files.tls:alice"))
            self.assertNotIn("vl:tls-xboth:alice",click("files.tls:alice"))
            info["enabled_modes"] = ["vpn"]
            self.assertEqual(click("download:alice"),["vl:app-happ-vpn:alice","vl:app-v2rayng-vpn:alice",
                                                     "vl:files:alice","vl:user:alice"])
            info["enabled_modes"] = []
            self.assertEqual(click("download:alice"),["vl:files:alice","vl:user:alice"])

    def test_happ_only_tls_without_json_includes_incy_unless_bound(self):
        admin = SimpleNamespace(type="private", id=42)
        cb = SimpleNamespace(message=SimpleNamespace(chat=admin), from_user=admin)
        info = dict(native_apps=True, page_policy=[["happ"], False], hwid=False, enabled_modes=["az", "vpn"],
                    pages=True, file_transports=["tls"], primary="tls", tcp=False)
        settings = dict(base=True, app_subscriptions=True, port=0, tls_port=8443)

        def cli(op, *args):
            self.assertIn(op, ("list", "settings"))
            return {"sample": info} if op == "list" else settings

        with (patch.object(bot, "vl_call", AsyncMock(side_effect=cli)),
              patch.object(bot, "show", AsyncMock()) as show):
            def click(op):
                asyncio.run(bot.vl_menu(cb, AsyncMock(), op + ":sample"))
                return {b.text: b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row}
            self.assertEqual(click("policy")["✅ Happ и INCY"], "vl:policy-1-0:sample")
            self.assertIn("AmneziaVPN скрыт", show.await_args.args[1])
            self.assertIn("включите «Скачивание JSON»", show.await_args.args[1])
            click("policy-1-9")
            self.assertIn("AmneziaVPN · разрешён импорт по ключу", show.await_args.args[1])
            self.assertIn("vl:app-incy-az:sample", click("download").values())
            info["hwid"] = True
            self.assertIn("✅ Happ", click("policy"))
            self.assertIn("AmneziaVPN недоступен при привязке HWID", show.await_args.args[1])
            self.assertNotIn("vl:app-incy-az:sample", click("download").values())

    def test_native_apps_delivery_and_stale_buttons(self):
        admin = SimpleNamespace(type="private", id=42)
        msg = SimpleNamespace(chat=admin, answer=AsyncMock(), answer_photo=AsyncMock(), delete=AsyncMock())
        cb = SimpleNamespace(message=msg, from_user=admin)
        name = "n" * 32
        info = dict(native_apps=True, page_policy=[["happ"], True], hwid=False, enabled_modes=["az", "vpn"],
                    pages=True, file_transports=["tcp", "xhttp", "tls"])
        requests = []

        def cli(op, *args):
            if op == "list":
                return {name: info}
            if op == "settings":
                return dict(base=True, app_subscriptions=True, port=443)
            requests.append((op, *args))
            if op == "subscriptions":
                return {"incy": "https://example.test/only-vless", "_qr": {"incy": "YQ=="}}
            return {"amnezia": "vpn://sample"}

        with (patch.object(bot, "vl_call", AsyncMock(side_effect=cli)),
              patch.object(bot, "show", AsyncMock()) as show, patch.object(bot, "vl_home", AsyncMock()) as home):
            def click(action):
                asyncio.run(bot.vl_menu(cb, AsyncMock(), action + ":" + name))
                buttons = [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]
                self.assertTrue(all(len(b.encode()) <= 64 for b in buttons))
                return [b.removeprefix("vl:").removesuffix(":" + name) for b in buttons]

            menu = click("download")
            self.assertIn("app-incy-az", menu)
            self.assertIn("amnezia", menu)
            self.assertIn("app-incy-both", click("appfull"))
            self.assertIn("app-incy-vpn", click("appfull"))
            click("app-incy-both")
            self.assertEqual(requests.pop(), ("subscriptions", name, "--app", "incy", "--access", "both"))
            self.assertIn("https://example.test/only-vless", msg.answer.await_args.args[0])
            self.assertIn("AWG", msg.answer.await_args.args[0])
            msg.answer_photo.assert_awaited_once()
            with patch.object(bot, "vl_call", AsyncMock(return_value={"incy": "vless://invalid"})):
                click("app-incy-az")
                msg.answer.assert_awaited_once()
                msg.answer_photo.assert_awaited_once()
            keys = click("amnezia")
            self.assertEqual(keys[-1], "download")
            for kind, flag in (("tcp", "--tcp"), ("tls", "--xhttp-tls"), ("xhttp", "--xhttp")):
                for mode in ("az", "vpn"):
                    action = f"files.{kind}.amnezia.{mode}"
                    self.assertIn(action, keys)
                    click(action)
                    self.assertEqual(requests.pop(), ("export", name, flag, "--file-app", "amnezia", "--mode", mode))
                    self.assertIn("<code>vpn://sample</code>", msg.answer.await_args.args[0])
            self.assertEqual(home.await_count, 7)
            info["enabled_modes"] = ["az"]
            self.assertNotIn("files.tls.amnezia.vpn", click("amnezia"))
            click("files.tls.amnezia.vpn")
            click("app-incy-both")
            info["page_policy"] = [["happ"], False]
            self.assertIn("app-incy-az", click("download"))
            self.assertNotIn("amnezia", click("download"))
            click("files.tcp.amnezia.az")
            info["page_policy"] = [["happ"], True]
            for denied in (dict(hwid=True), dict(page_policy=[["v2rayng"], True]), dict(native_apps=False),
                           dict(paused=True), dict(expired=True), dict(exhausted=True)):
                with patch.dict(info, denied):
                    menu = click("download")
                    self.assertNotIn("app-incy-az", menu)
                    self.assertNotIn("amnezia", menu)
                    click("files.tcp.amnezia.az")
                    click("app-incy-az")
            self.assertEqual(requests, [])
            self.assertEqual(home.await_count, 7)

    def test_amnezia_large_key_stays_intact(self):
        from vless_delivery import send_amnezia
        uri = "vpn://" + "A" * 4100
        files = []

        async def receive(path, **kwargs):
            files.append(Path(path))
            self.assertEqual(Path(path).read_text(), uri)
            self.assertNotIn(uri, kwargs["caption"])

        msg = SimpleNamespace(answer_document=receive, answer=AsyncMock())
        with patch("vless_delivery.FSInputFile", side_effect=lambda path: path):
            asyncio.run(send_amnezia(msg, "alice", "tcp", "az", uri))
            self.assertEqual(len(files), 1)
            self.assertFalse(files[0].exists())
            for bad in (None, {}, {"amnezia": "vless://link"}, "vpn://abc\n<code>"):
                with self.assertRaises(ValueError):
                    asyncio.run(send_amnezia(msg, "alice", "tcp", "az", bad))
            msg.answer.assert_not_awaited()

    def test_admin_policy_menu_and_private_file_delivery(self):
        admin = SimpleNamespace(type="private", id=42)
        msg = SimpleNamespace(chat=admin, answer_document=AsyncMock(), answer=AsyncMock(), delete=AsyncMock())
        cb = SimpleNamespace(message=msg, from_user=admin)
        info = dict(page_policy=[["happ"], False], file_transports=["tcp","tls"])
        def cli(op, *args):
            if op == "list":
                return {"alice": info}
            if op == "settings":
                return dict(base="https://example.org", app_subscriptions=True, port=443)
            if op == "prepare":
                self.assertEqual(args, ("page-policy", "alice", "42", "happ,singbox:off"))
                return "a"*32
            self.assertEqual((op, *args), ("export","alice","--tcp","--file-app","v2rayng","--mode","az"))
            return {"remarks":"admin file"}
        with (patch.object(bot, "vl_call", AsyncMock(side_effect=cli)),
              patch.object(bot, "show", AsyncMock()) as show, patch.object(bot, "vl_home", AsyncMock()) as home):
            def click(action):
                asyncio.run(bot.vl_menu(cb, AsyncMock(), action))
                return [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]
            self.assertIn("vl:policy-1-5:alice", click("policy:alice"))
            self.assertIn("vl:savepolicy-1-5:alice", click("policy-1-5:alice"))
            self.assertIn("vl:confirm:"+"a"*32, click("savepolicy-1-5:alice"))
            self.assertEqual(click("download:alice").count("vl:files:alice"), 1)
            self.assertNotIn("vl:separate:alice", click("download:alice"))
            self.assertEqual(click("files:alice")[-1], "vl:download:alice")
            self.assertEqual(click("separate:alice"), click("files:alice"))
            self.assertIn("vl:files.tcp.v2rayng.az:alice", click("files.tcp:alice"))
            self.assertNotIn("vl:files.tls.singbox.az:alice", click("files.tls:alice"))
            click("files.tcp.v2rayng.az:alice")
            msg.answer_document.assert_awaited_once()
            self.assertFalse(msg.answer_document.await_args.kwargs["protect_content"])
            self.assertIn("alice", msg.answer_document.await_args.kwargs["caption"])
            msg.delete.assert_awaited_once()
            home.assert_awaited_once_with(msg)

    def test_page_policy_returns_to_origin_after_confirmation(self):
        admin = SimpleNamespace(type="private", id=42)
        cb = SimpleNamespace(message=SimpleNamespace(chat=admin), from_user=admin)
        key, nonce = "b" * 20, "a" * 32
        target = "hub:apps:" + key
        info = dict(page_policy=[["happ"], False], expires=0)
        show, applications = AsyncMock(), AsyncMock()
        def cli(op, *args):
            if op == "list":
                return {"alice": info}
            if op == "prepare":
                self.assertEqual(args, ("page-policy", "alice", "42", "happ,singbox:off"))
                return nonce
            self.assertEqual((op, *args), ("confirm", nonce, "42"))
        call = AsyncMock(side_effect=cli)
        clients = bot.vless_clients.Clients(
            call, show, None, bot.vless_delivery.Downloads(call, show, None),
            AsyncMock(return_value=""), Mock(return_value="traffic"), AsyncMock(), applications=applications)
        def click(action, origin=target):
            op, _, name = action.partition(":")
            return asyncio.run(clients.menu(cb, AsyncMock(), op, name, hub=True, target=origin,
                                            nav=bot.kb([bot.back(origin)])))
        def buttons():
            cb.message.reply_markup = show.await_args.args[2]
            return [b.callback_data for row in cb.message.reply_markup.inline_keyboard for b in row]
        for action in ("policy:alice", "policy-3-7:alice", "policy-1-5:alice", "savepolicy-1-5:alice"):
            click(action)
            self.assertEqual(buttons()[-1], target)
        self.assertIn("vl:confirm:" + nonce, buttons())
        applications.assert_not_awaited()
        click("confirm:" + nonce)
        call.assert_awaited_with("confirm", nonce, "42")
        applications.assert_awaited_once_with(cb, key, "✅ Изменения сохранены.")
        clients.stats.assert_not_called()
        # A regular profile must still reopen the VLESS card, even with a hub parent.
        origin = "hub:protocols:" + key
        click("savepolicy-1-5:alice", origin)
        self.assertEqual(buttons()[-1], "vl:user:alice")
        click("confirm:" + nonce, origin)
        self.assertEqual(buttons()[-1], origin)
        clients.stats.assert_called_once_with("client", "alice", "vless")
        applications.assert_awaited_once()

    def test_device_all_subscription_formats_and_first_request(self):
        from concurrent.futures import ThreadPoolExecutor
        c = dict(self.c, xhttp_port=24443, tls_port=8443)
        rule = self.u["device_binding"] = dict(nonce="a"*64)
        data = json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        paths = {k for k in data if k.startswith("/")} | set(data["groups"])
        self.assertEqual(set(data["_bindings"]), paths)
        self.assertFalse(data.get("downloads"))
        for page in data["pages"].values():
            self.assertFalse(page["files"])
            self.assertTrue(all(not row[4] for row in page["combined"]))
            self.assertNotIn(rule["nonce"],json.dumps(page))
        for path in paths:
            a,b = socket.socketpair()
            with a,b:
                b.sendall(f"GET {path} HTTP/1.0\r\n\r\n".encode())
                feed.Feed(a,("127.0.0.1",0),data)
                self.assertIn(b"404",b.recv(512))
        with tempfile.TemporaryDirectory() as tmp, patch.object(feed,"BINDINGS",Path(tmp)):
            barrier = threading.Barrier(8)
            def claim(i):
                barrier.wait()
                return feed.bind_once(rule,str(i)*64,True)
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(claim,range(8)))
            self.assertEqual(sum(results),1)
            digest = str(results.index(True))*64
            self.assertTrue(feed.bind_once(rule,digest,False))
            self.assertFalse(feed.bind_once(rule,"b"*64,True))
            saved = m.binding_snapshot(c,Path(tmp))
            restored = saved["users"]["alice"]["device_binding"]
            self.assertEqual(restored["digest"],digest)
            self.assertFalse(feed.bind_once(restored,"b"*64,True))

    def test_page_links_keep_user_and_transport(self):
        c = dict(self.c, xhttp_port=24443, tls_port=9443, primary="tls")
        c["users"]["bob"] = p.new_user()
        data = m.profile_delivery.render_feed(c, [c["fake"]])
        for name, user in c["users"].items():
            page = data["pages"][m.mobile_path(c, user, "page-az")]
            self.assertEqual(page["client"], name)
            self.assertEqual([(kind, link) for app, kind, _, link in page["choices"] if app == "happ"],
                             [(kind, c["base"] + m.mobile_path(c, user, key))
                              for kind, key in (("tls", "tls-happ-az"), ("tcp", "happ-az"), ("xhttp", "xhttp-happ-az"))])

    def test_private_connection_pages(self):
        c, user = self.c, self.u
        def build():
            return json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        data = build()
        paths = {s: m.mobile_path(c, user, "page-" + s) for s in ("az", "both", "vpn")}
        self.assertEqual(set(data["pages"]), set(paths.values()))
        for scope, path in paths.items():
            self.assertEqual(data["pages"][path]["client"], "alice")
            rows = data["pages"][path]["choices"]
            self.assertEqual({r[2] for r in rows}, {"az", "both", "vpn"} if scope == "both" else {scope})
            self.assertNotIn(user["vpn"], str(rows))
            self.assertNotIn(user["az"], str(rows))
        page = data["pages"][paths["az"]]
        self.assertEqual({r[0] for r in page["choices"]}, {"happ", "v2rayng", "singbox"})
        self.assertNotIn(m.mobile_path(c, user, "happ"), str(page))
        self.assertNotIn(m.mobile_path(c, user, "vpn"), str(page))
        page["title"] = "</script><b>unsafe"
        def fetch(method, path=paths["az"]):
            a, b = socket.socketpair()
            with a, b:
                b.sendall(f"{method} {path} HTTP/1.0\r\n\r\n".encode())
                feed.Feed(a, ("127.0.0.1", 0), data)
                a.shutdown(socket.SHUT_WR)
                with b.makefile("rb") as response:
                    return response.read()
        headers, body = fetch("GET").split(b"\r\n\r\n", 1)
        for expected in (b"200 OK", b"text/html", b"no-store", b"no-referrer", b"script-src 'nonce-"):
            self.assertIn(expected, headers)
        self.assertIn(b"qrLibrary", body)
        self.assertNotIn(b"</script><b>unsafe", body)
        self.assertNotIn(b"@NONCE@", body)
        self.assertEqual(fetch("HEAD").split(b"\r\n\r\n", 1)[1], b"")
        for scope, path in paths.items():
            for key, files in data["pages"][path]["files"].items():
                grant = key.split("-")[-1]
                self.assertEqual(set(files), {"az", "vpn"} if grant == "both" else {grant})
                for mode, token in files.items():
                    h, raw = fetch("GET", "/" + token).split(b"\r\n\r\n", 1)
                    self.assertIn(b"Content-Disposition: attachment", h)
                    self.assertIn(b"no-store", h)
                    self.assertIsInstance(json.loads(raw), dict)
                    self.assertIn(user[mode].encode(), raw)
                    self.assertNotIn(user["vpn" if mode == "az" else "az"].encode(), raw)
                    self.assertNotIn(b"_ref", raw)
                    if mode == "vpn":
                        self.assertNotIn(token.encode(), body)
        token = page["files"]["happ-tcp-az"]["az"]
        self.assertIn(b"404", fetch("GET", "/" + token + "?mode=vpn"))
        page["expires"] = 1
        self.assertIn(b"404", fetch("GET", "/" + token))
        self.assertIn(b"404", fetch("GET"))
        user["token"] = p.new_user()["token"]
        self.assertTrue(set(paths.values()).isdisjoint(build()["pages"]))

    def test_creation_only_sends_az(self):
        def check(links):
            msg = SimpleNamespace(chat=SimpleNamespace(type="private", id=42), from_user=SimpleNamespace(id=42),
                                  text="alice 7", answer=AsyncMock())
            replies = [None, links]
            with patch.object(bot, "vl_call", AsyncMock(side_effect=replies)) as call, \
                    patch.object(bot.vless_delivery, "send_link", AsyncMock()) as link, \
                    patch.object(bot.vless_delivery.Downloads, "export", AsyncMock()) as raw, patch.object(bot, "kb"), \
                    patch.object(bot, "menu_header", return_value="home"), \
                    patch.object(bot, "main_menu", return_value="keyboard"):
                events = []
                msg.answer.side_effect = lambda text, **kw: events.append(text)
                link.side_effect = raw.side_effect = lambda *a: events.append("sent")
                state = AsyncMock()
                asyncio.run(bot.vl_name(msg, state))
                state.clear.assert_awaited_once()
                self.assertEqual(events[-2:], ["sent", "home"])
                msg.answer.assert_awaited_with("home", parse_mode="HTML", reply_markup="keyboard")
                expected = [("add", "alice", "--days", "7"),
                            ("subscriptions", "alice", "--app", "happ", "--access", "az")]
                self.assertEqual([x.args for x in call.await_args_list], expected)
                if links:
                    self.assertEqual(link.await_args.args[-1], links["happ"])
                    raw.assert_not_awaited()
                else:
                    raw.assert_awaited_once_with(msg, "alice")
                    link.assert_not_awaited()

        check({"happ": "https://sub.example/az/limited"})
        check({})

    def test_delivery_error_returns_home(self):
        msg = SimpleNamespace(chat=SimpleNamespace(type="private", id=42), from_user=SimpleNamespace(id=42),
                              text="alice", answer=AsyncMock())
        with (patch.object(bot, "vl_call", AsyncMock()), patch.object(bot, "kb"),
              patch.object(bot.vless_delivery.Downloads, "default", AsyncMock(side_effect=RuntimeError)),
              patch.object(bot, "menu_header", return_value="home"),
              patch.object(bot, "main_menu", return_value="keyboard")):
            asyncio.run(bot.vl_name(msg, AsyncMock()))
            msg.answer.assert_awaited_with("home", parse_mode="HTML", reply_markup="keyboard")

    def test_happ_flags(self):
        for value in ("cz", "CZ", "🇨🇿"):
            self.assertEqual(p.happ_flag(value), "🇨🇿")
        for value in ("C", "CZ RU", "123", "🇨", "🇨🇿🇩🇪", "🚀", "CZ\nDE"):
            with self.assertRaises(ValueError):
                p.happ_flag(value)
        self.assertEqual(p.happ_flag("-"), "")
        args = m.parser().parse_args(["settings", "--happ-flag", "cz"])
        c = options.change(self.c, args, 1000)
        self.assertFalse(options.impact(self.c, c, args)["restart"])
        self.assertEqual(options.summary(c)["happ_flags"], {"az": "🇨🇿", "vpn": "🇨🇿"})
        self.assertEqual(p.titles(c), p.titles(self.c))
        def rendered(cfg):
            data = json.loads(m.build(cfg, [cfg["fake"]], None, verify=False)[m.FEED])
            return {k: feed.render(data, v) for k, v in data.items() if k.startswith("/")}
        original, flagged = rendered(self.c), rendered(c)
        for key, value in flagged.items():
            if isinstance(value, str):
                self.assertTrue(value.endswith("#%F0%9F%87%A8%F0%9F%87%BF%20VPN%20%28full%29"))
                flagged[key] = value.replace("#%F0%9F%87%A8%F0%9F%87%BF%20", "#")
            if isinstance(value, list):
                for profile in value:
                    self.assertIn(profile["remarks"], ("🇨🇿 AntiZapret", "🇨🇿 VPN (full)"))
                    profile["remarks"] = profile["remarks"][3:]
        self.assertEqual(original, flagged)
        args = m.parser().parse_args(["settings", "--happ-az-flag", "EE", "--happ-vpn-flag", "RU"])
        split = options.change(c, args, 1000)
        pair = rendered(split)[m.mobile_path(split, self.u, "happ")]
        self.assertEqual([x["remarks"] for x in pair], ["🇪🇪 AntiZapret", "🇷🇺 VPN (full)"])
        reset = options.change(split, m.parser().parse_args(["settings", "--happ-az-flag=-"]), 1000)
        self.assertEqual(options.flags(reset), {"az": "", "vpn": "🇷🇺"})
        self.assertEqual(p.titles(reset), p.titles(self.c))

    def test_singbox_remote_profile(self):
        c, u = self.c, self.u
        u.update(fingerprint="firefox", sniffing="off")
        c["users"]["bob"] = p.new_user()
        data = json.loads(m.build(c, [c["fake"], "203.0.113.0/24"], None, verify=False)[m.FEED])
        original = copy.deepcopy(data)
        path = m.mobile_path(c, u, "singbox")
        self.assertRegex(path, r"^/[a-f0-9]{64}$")
        profile = feed.render(data, data[path])
        self.assertEqual(data, original)
        self.assertNotIn("vpn", data[path])
        for secret in (u["vpn"], c["private"], c["users"]["bob"]["az"]):
            self.assertNotIn(secret, str(profile))
        proxy, direct, entry = profile["outbounds"]
        self.assertEqual(direct["type"], "direct")
        self.assertEqual(proxy["uuid"], u["az"])
        self.assertEqual(proxy["tls"]["utls"]["fingerprint"], "safari")
        self.assertTrue(proxy["tls"]["reality"]["enabled"])
        self.assertEqual(profile["inbounds"][1], dict(type="direct", tag="hello", network="tcp",
                                                    listen="127.0.0.1", listen_port=proxy["server_port"]))
        self.assertEqual(proxy["server"], "127.0.0.1")
        self.assertEqual(entry, dict(type="direct", tag="entry",
                                    domain_resolver=dict(server="bootstrap", strategy="ipv4_only")))
        self.assertEqual(profile["route"]["rules"][0], dict(
            inbound=["hello"], action="route", outbound="entry", tls_record_fragment=True,
            override_address=c["host"], override_port=c["port"]))
        self.assertEqual(proxy["domain_resolver"]["server"], "bootstrap")
        self.assertTrue(profile["inbounds"][0]["auto_route"])
        self.assertTrue(profile["experimental"]["cache_file"]["store_fakeip"])
        bootstrap, resolver, fake = profile["dns"]["servers"]
        self.assertEqual((resolver["server"], resolver["detour"]), ("172.29.240.1", proxy["tag"]))
        self.assertFalse(ipaddress.ip_network(fake["inet4_range"]).overlaps(ipaddress.ip_network(c["fake"])))
        rules = profile["route"]["rules"]
        self.assertNotIn("sniff", [r["action"] for r in rules])
        self.assertIn("203.0.113.0/24", next(r["ip_cidr"] for r in rules if r.get("outbound") == proxy["tag"]))
        other = feed.render(data, data[m.mobile_path(c, c["users"]["bob"], "singbox")])
        self.assertNotEqual(profile["experimental"], other["experimental"])
        self.assertIn("sniff", [r["action"] for r in other["route"]["rules"]])

    def test_singbox_fingerprint_is_scoped_to_this_format(self):
        c, u = self.c, self.u
        for fp in p.FINGERPRINTS:
            with self.subTest(fp=fp):
                u["fingerprint"] = fp
                data = json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
                sb = feed.render(data, data[m.mobile_path(c, u, "singbox")])
                actual = sb["outbounds"][0]["tls"]["utls"]["fingerprint"]
                self.assertEqual(actual, "safari")
                ng = feed.render(data, data[m.mobile_path(c, u, "v2rayng")])
                self.assertEqual(feed.reality(ng)["fingerprint"], fp)
                self.assertEqual(u["fingerprint"], fp)

    def test_singbox_bot_one_copyable_link_and_import_qr(self):
        msg = SimpleNamespace(answer=AsyncMock(), answer_photo=AsyncMock())
        value = "sing-box://import-remote-profile?url=https%3A%2F%2Fsub.example%2Faz%2Fabc#Test"
        with patch.object(bot.vless_delivery, "FSInputFile", Path), patch.dict(sys.modules, segno=unittest.mock.Mock()):
            asyncio.run(bot.vless_delivery.send_link(msg, "singbox", "sing-box", value))
        text = msg.answer.await_args_list[0].args[0]
        self.assertEqual(text, "sing-box\n<code>https://sub.example/az/abc</code>\n\n"
                         "Отсканируйте QR-код или добавьте подписку по ссылке.")
        self.assertFalse(msg.answer.await_args.kwargs["protect_content"])
        self.assertFalse(msg.answer_photo.await_args.kwargs["protect_content"])

    def test_retired_link_does_not_invalidate_rotated_clients(self):
        c, u = self.c, self.u
        u["legacy_links"] = {"nekobox": "a" * 64, "singbox": "b" * 64}
        data = json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        with tempfile.TemporaryDirectory() as td, patch.object(m, "FEED", Path(td, "feed.json")):
            m.FEED.write_text(json.dumps(data))
            links = m.subscriptions(c, "alice")
            self.assertNotIn("nekobox", links)
            self.assertIn("b" * 64, links["singbox"])
        self.assertNotIn("/" + "a" * 64, data)
        self.assertEqual(data["/" + "b" * 64]["target"], "singbox")

    def test_subscription_titles(self):
        self.assertEqual(p.titles(self.c), dict(az="sub.example", both="sub.example + VPN", vpn="sub.example · VPN"))
        args = m.parser().parse_args(["settings", "--title", "Моя подписка"])
        c = options.change(self.c, args, 1000)
        self.assertEqual(p.titles(c)["both"], "Моя подписка + VPN")
        self.assertIn("Happ и INCY", " ".join(options.impact(self.c, c, args)["notes"]))
        for value in ("", "-"):
            reset = m.parser().parse_args(["settings", "--title", value])
            self.assertEqual(p.titles(options.change(c, reset, 1000)), p.titles(self.c))
        self.assertEqual(len(p.titles(dict(c, title="x"*25))["both"]), 25)
        for bad in ("x"*26, "header\r\nInjected", "x\x00y"):
            args.title = bad
            with self.assertRaises(ValueError):
                options.change(self.c, args, 1000)

    def test_numbered_settings_and_flags(self):
        with patch("builtins.input", side_effect=["99", "2", "SAFARI", "", "invalid", "CZ"]):
            select = setup_vless.select_option
            self.assertEqual(select("uTLS", setup_vless.p.FINGERPRINTS, "chrome"), "firefox")
            self.assertEqual(select("Happ", setup_vless.p.FINGERPRINTS, "chrome"), "safari")
            self.assertEqual(select("Happ", setup_vless.p.FINGERPRINTS, "firefox"), "firefox")
            self.assertEqual(setup_vless.flag_input("flag"), "CZ")

    def test_simple_installer(self):
        with (patch("builtins.input", side_effect=["vpn.example", "", "нет", "нет"]),
              patch.object(sys.stdin, "isatty", return_value=False),
              patch.object(subprocess, "run") as run, contextlib.redirect_stdout(io.StringIO())):
            with patch.object(setup_vless.host_guard, "snapshot", return_value={"units": [], "ports": {}}):
                setup_vless.install()
            run.assert_called_once()
            args = run.call_args.args[0]
            self.assertEqual(args[-1], "--plan")
            self.assertIn("--download", args)
            self.assertNotIn("--disconnect", args)
            self.assertEqual(args[args.index("--port")+1], "443")
            self.assertEqual(args[args.index("--sni")+1], options.DEFAULT_SNI)

    def test_wizard_build_menu_defaults_to_stable_and_supports_cancel(self):
        ui = setup_vless.az_prompt
        with patch.object(ui, "interactive", return_value=True), patch.object(ui, "menu", side_effect=[1, 2, 0]) as menu:
            self.assertFalse(setup_vless.choose_xray())
            self.assertEqual(menu.call_args.kwargs["default"], 1)
            self.assertTrue(setup_vless.choose_xray())
            with self.assertRaises(ui.Cancelled):
                setup_vless.choose_xray()

    def test_wizard_selective_choice_matches_plan_and_install(self):
        with (patch("builtins.input", side_effect=["vpn.example", "", "нет", "да"]),
              patch.object(setup_vless, "choose_xray", return_value=True),
              patch.object(setup_vless.host_guard, "snapshot", return_value={"units": [], "ports": {}}),
              patch.object(subprocess, "run") as run, contextlib.redirect_stdout(io.StringIO())):
            setup_vless.install()
        plan = run.call_args_list[0].args[0]
        self.assertIn("--disconnect", plan)
        self.assertEqual(plan[-1], "--plan")
        self.assertIn(plan[:-1], [c.args[0] for c in run.call_args_list[1:]])

    def test_tls_installer_prepares_site_before_xray(self):
        answers = ["sub.example", "да", "", "", "", "", "4", "", "", "", "", "", "9443", "да"]
        with (patch("builtins.input", side_effect=answers), patch.object(subprocess, "run") as run,
              patch.object(subprocess, "check_output", return_value=b""), patch.object(Path, "exists", return_value=False),
              patch.dict(os.environ, AZ_VLESS_TOOLS_INSTALLED="1"), contextlib.redirect_stdout(io.StringIO())):
            with patch.object(setup_vless.host_guard, "snapshot", return_value={"units": [], "ports": {}}):
                setup_vless.install()
        commands = [call.args[0] for call in run.call_args_list]
        self.assertIn("--prepare-site", commands[2])
        args = m.parser().parse_args(commands[3][2:])
        self.assertEqual((args.port, args.xhttp_tls_port, args.base, args.primary),
                         (0, 443, "https://sub.example:9443/az", "tls"))

    def test_wizard_offers_tools_once(self):
        for combined in ("0", "1"):
            with (patch.dict(os.environ, AZ_VLESS_TOOLS_INSTALLED=combined),
                  patch("builtins.input", side_effect=["vpn.example", "", "нет", "да"]),
                  patch.object(subprocess, "run") as run, contextlib.redirect_stdout(io.StringIO())):
                with patch.object(setup_vless.host_guard, "snapshot", return_value={"units": [], "ports": {}}):
                    setup_vless.install()
                commands = [call.args[0] for call in run.call_args_list]
                self.assertEqual(commands[-1], ["az-vless", "doctor"])
                self.assertEqual(sum(str(setup_vless.ROOT/"management.py") in cmd for cmd in commands),
                                 int(combined == "0"))

    def test_pinned_download_rejects_bad_archive(self):
        with (tempfile.TemporaryDirectory() as d, patch.object(subprocess, "run"),
              patch("platform.system", return_value="Linux"), patch("platform.machine", return_value="x86_64")):
            (Path(d)/"xray.zip").write_bytes(b"invalid")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                setup_vless.download(Path(d))
            self.assertFalse((Path(d)/"xray").exists())

    def test_settings_preserve_profiles_and_urls(self):
        c, u = self.c, self.u
        def change(*args):
            return options.change(c, m.parser().parse_args(["settings", *args]), 1000)
        before = m.build(c, [c["fake"]], None, verify=False)
        updated = change("--fingerprint", "safari", "--happ-fingerprint", "chrome", "--sniffing", "off")
        after = m.build(updated, [c["fake"]], None, verify=False)
        self.assertEqual(before[m.FEED], after[m.FEED])
        self.assertEqual(before[m.SERVER], after[m.SERVER])
        self.assertEqual(c["users"], updated["users"])
        for mode in p.SNIFFING:
            updated = change("--fingerprint", "safari", "--happ-fingerprint", "chrome",
                             "--sniffing", mode, "--existing")
            user = updated["users"]["alice"]
            self.assertEqual(m.happ_az_path(c, u), m.happ_az_path(updated, user))
            data = json.loads(m.build(updated, [c["fake"]], None, verify=False)[m.FEED])
            classic = feed.render(data, data["/" + u["token"]])
            self.assertEqual(feed.reality(classic)["fingerprint"], "safari")
            self.assertEqual(classic["inbounds"][0].get("sniffing"), p.sniff(mode))
            self.assertIn("fp=chrome", p.link(updated, user, "alice"))
            pair = feed.render(data, data[m.mobile_path(c, u, "happ")])
            self.assertEqual(feed.render(data, data[m.happ_az_path(c, u)]), pair[:1])
            for profile in pair:
                self.assertEqual(feed.reality(profile)["fingerprint"], "chrome")
            for inbound in pair[0]["inbounds"]:
                self.assertEqual(inbound["sniffing"], p.sniff(mode, fake=True))
                self.assertIn("fakedns", inbound["sniffing"]["destOverride"])
            for inbound in pair[1]["inbounds"]:
                self.assertEqual(inbound.get("sniffing"), p.sniff(mode))
            android.happ_pair(android.android(classic, "happ"), p.client(updated, user, "vpn", []))
            for target in ("v2rayng", "v2rayng-tun"):
                self.assertEqual(feed.render(data, data[m.mobile_path(c, u, target)]),
                                 android.android(classic, target))

    def test_retained_endpoints_and_rotation(self):
        def change(c, *args):
            return options.change(c, m.parser().parse_args(["settings", *args]), 1000)
        c = change(self.c, "--port", "443", "--sni", "new.example", "--sid-days", "30")
        self.assertEqual(p.listeners(c), [443, 38443])
        self.assertEqual(units.units(c)[m.ENTRY].count("ListenStream="), 2)
        self.assertEqual(p.reality(c, True)["realitySettings"]["serverNames"], ["new.example", "tls.example"])
        self.assertNotIn(c["sid"], json.dumps(options.summary(c)))
        server = p.server(c)
        new = change(c, "--rotate-sid")
        self.assertEqual(server, p.server(new))
        self.assertNotEqual(c["sid"], new["sid"])
        self.assertIn(c["sid"], p.short_ids(new))
        self.assertEqual(new["sid_due"], 1000 + 30 * 86400)
        self.assertEqual(change(new, "--sid-days", "0")["sid_due"], 0)
        self.assertEqual(p.listeners(change(new, "--port", "38443")), [38443, 443])
        self.assertEqual(p.listeners(change(new, "--retire", "ports")), [443])
        self.assertNotIn(c["sid"], p.short_ids(change(new, "--retire", "ids")))
        self.assertNotIn("old_sni", change(new, "--retire", "sni"))
        for args in (("--port", "18089"), ("--sid-days", "-1"), ("--key-days", "-1"), ("--update-hours", "0"), ("--sni", "invalid/name"), ("--existing",)):
            with self.assertRaises(ValueError):
                change(c, *args)

    def test_settings_confirmation(self):
        with (tempfile.TemporaryDirectory() as d, patch.object(m, "STATE", Path(d)/"state"),
              patch.object(m, "CONFIRM", Path(d)/"tickets"), patch.object(n, "discover", return_value=[]),
              patch.object(m, "build"), patch.object(m, "apply") as apply):
            m.write(m.STATE, m.encode(self.c))
            def settings(*args):
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    m.settings(self.c, m.parser().parse_args(["settings", *args]))
                return json.loads(out.getvalue())
            self.assertTrue(settings("--port", "443", "--plan")["restart"])
            apply.assert_not_called()
            token = settings("--port", "443", "--prepare", "42")["nonce"]
            with self.assertRaises(ValueError):
                settings("--confirm", token, "--admin", "43")
            token = settings("--port", "443", "--prepare", "42")["nonce"]
            m.write(m.STATE, m.encode(self.c))
            with self.assertRaises(ValueError):
                settings("--confirm", token, "--admin", "42")
            token = settings("--port", "443", "--prepare", "42")["nonce"]
            apply.assert_not_called()
            settings("--confirm", token, "--admin", "42")
            self.assertEqual(apply.call_args.args[0]["port"], 443)
            with self.assertRaises(FileNotFoundError):
                settings("--confirm", token, "--admin", "42")

    def test_key_plan_and_schedule(self):
        args = m.parser().parse_args(["settings", "--rotate-keys", "--plan"])
        target = options.change(self.c, args, 1000)
        self.assertEqual(target, self.c)
        self.assertTrue(options.impact(self.c, target, args)["confirm"])
        self.assertNotIn(self.c["private"], json.dumps(options.summary(target)))
        options.key_schedule(target, 7, 1000)
        self.assertEqual(target["key_due"], 1000 + 7 * 86400)
        options.key_schedule(target, 0, 1000)
        self.assertEqual(target["key_due"], 0)
        with tempfile.TemporaryDirectory() as d, patch.object(options, "MANAGED", Path(d)/"base"):
            self.assertFalse(options.certificate(self.c)["managed"])

    def test_settings_bot_preview(self):
        msg = SimpleNamespace(chat=SimpleNamespace(type="private", id=42), answer=AsyncMock(), delete=AsyncMock())
        cb = SimpleNamespace(message=msg, from_user=SimpleNamespace(id=42))
        report = dict(options.summary(self.c), nonce="b"*32)
        with patch.object(bot, "vl_call", AsyncMock(return_value=report)) as call:
            asyncio.run(bot.vl_menu(cb, AsyncMock(), "future:sniffing:off"))
            call.assert_awaited_once_with("settings", "--sniffing", "off", "--prepare", "42")
            rows = msg.answer.await_args.kwargs["reply_markup"].inline_keyboard
            self.assertEqual([b.callback_data for row in rows for b in row], ["vl:save:" + "b"*32, "vl:settings"])
            self.assertNotIn(self.c["sid"], str(msg.answer.await_args))
            msg.chat.type = "group"
            asyncio.run(bot.vl_menu(cb, AsyncMock(), "save:" + "b"*32))
            self.assertEqual(call.await_count, 1)

    def test_bot_happ_flag(self):
        msg = SimpleNamespace(chat=SimpleNamespace(type="private", id=42), from_user=SimpleNamespace(id=42),
                              text="🇨🇿", answer=AsyncMock())
        state = AsyncMock()
        state.get_data.return_value = {"field": "happ-az-flag"}
        report = dict(options.summary(dict(self.c, happ_az_flag="🇨🇿")), nonce="b"*32)
        with patch.object(bot, "is_admin", return_value=True), patch.object(bot, "kb", lambda x: x), \
                patch.object(bot, "vl_call", AsyncMock(return_value=report)) as call:
            asyncio.run(bot.vl_setting_input(msg, state))
            call.assert_awaited_once_with("settings", "--happ-az-flag=🇨🇿", "--prepare", "42")
            self.assertIn("🇨🇿", msg.answer.await_args.args[0])

    def test_transport_wizard_and_plan(self):
        with patch("builtins.input", side_effect=["4", ""]):
            self.assertEqual(setup_vless.transports(), ["--port", "0", "--xhttp-port", "0", "--primary",
                                                         "tls", "--xhttp-tls-port", "443"])
        with patch("builtins.input", side_effect=["2", ""]):
            args = setup_vless.transports()
        self.assertEqual(args, ["--port", "0", "--xhttp-port", "443", "--primary", "xhttp"])
        change = m.parser().parse_args(["settings", *args])
        old = dict(self.c, port=443, old_ports=[38443])
        only = options.change(old, change, 1000)
        self.assertEqual(options.change(only, m.parser().parse_args(["settings"]), 1000), only)
        self.assertEqual(p.public_ports(only), [443])
        self.assertEqual(p.backends(only), {p.XHTTP: 14444})
        self.assertNotIn(m.ENTRY, units.units(only))
        self.assertTrue(options.impact(old, only, change)["confirm"])
        swap = m.parser().parse_args(["settings", "--port", "24443", "--xhttp-port", "443", "--primary", "xhttp"])
        both = options.change(old, swap, 1000)
        self.assertEqual(p.listeners(both), [24443, 38443])
        self.assertTrue(any("перейдёт от TCP" in s for s in options.impact(old, both, swap)["notes"]))
        self.assertEqual(options.change(dict(only, primary="xhttp"), m.parser().parse_args(["settings"]), 1), only)
        for invalid in (dict(only, xhttp_port=0), dict(only, primary="tcp"), dict(only, old_ports=[123])):
            with self.assertRaises(ValueError):
                p.validate(invalid)
        with patch("builtins.input", side_effect=["3", "xhttp", "", ""]):
            self.assertEqual(setup_vless.transports(), ["--port", "24443", "--xhttp-port", "443", "--primary", "xhttp"])

    def test_tls_only_no_reality_material_and_no_cross_transport_tokens(self):
        c = dict(self.c, port=0, tls_port=443)
        self.assertEqual(p.primary(c), "tls")
        self.assertEqual(p.backends(c), {p.TLS: 14445})
        self.assertNotIn("realitySettings", json.dumps(p.server(c)))
        self.assertNotIn(m.ENTRY, units.units(c))
        data = json.loads(m.build(c, [c["fake"]], None, verify=False)[m.FEED])
        self.assertNotIn("/" + self.u["token"], data)
        self.assertNotIn(m.mobile_path(c, self.u, "xhttp-happ"), data)
        item = data[m.mobile_path(c, self.u, "tls-happ-az")]
        profile, = feed.render(data, item)
        self.assertNotIn("realitySettings", json.dumps(profile))
        self.assertNotIn(self.u["vpn"], json.dumps(profile))
        stream = profile["outbounds"][0]["streamSettings"]
        self.assertEqual(stream["tlsSettings"], dict(serverName="sub.example", fingerprint="firefox", alpn=["h2"]))
        args = m.parser().parse_args(["settings", "--xhttp-tls-port", "9443"])
        self.assertTrue(options.impact(c, options.change(c, args, 1), args)["confirm"])

    def test_disable_reality_keeps_tls_and_credentials(self):
        args = m.parser().parse_args(["settings", "--disable-reality"])
        with self.assertRaises(ValueError):
            options.change(self.c, args, 1)
        for shared in ("off", "on", "keep", "only"):
            old = dict(self.c, port=443, old_ports=[28443], xhttp_port=24443, tls_port=8443,
                       base="https://sub.example:8443/az", shared_443=shared, primary="tcp")
            options.schedule(old, 3, 1)
            c = options.change(old, args, 1)
            self.assertTrue(options.impact(old, c, args)["confirm"])
            self.assertEqual(c["sid_days"], 0)
            self.assertEqual(c["private"], old["private"])
            self.assertEqual(c["users"], old["users"])
            self.assertEqual(p.inputs(c), {"tls": 8443})
            self.assertEqual(p.public_ports(c), [] if shared=="off" else [443])
            self.assertEqual(p.advertised(c)["base"], p.advertised(old)["base"])
            generated = units.units(c)
            self.assertNotIn(units.XSOCKET, generated)
            if shared == "off":
                self.assertNotIn(m.ENTRY, generated)
            else:
                self.assertIn("--https-only", generated[m.PROXY])
                self.assertNotIn("28443", generated[m.ENTRY])
            restore = m.parser().parse_args(["settings", "--port", "443", "--primary", "tcp"])
            restored = options.change(c, restore, 2)
            self.assertNotIn("--https-only", units.units(restored)[m.PROXY])
            self.assertIn("realitySettings", json.dumps(p.server(restored)))

    def test_shared_https_preserves_endpoints_and_rejects_sni_collisions(self):
        base = "https://sub.example:8443/az"
        c = dict(self.c, port=443, base=base, tls_port=9443)
        def switch(old, mode):
            args = m.parser().parse_args(["settings", "--shared-443", mode])
            new = options.change(old, args, 1)
            p.validate(new)
            self.assertTrue(options.impact(old, new, args)["confirm"])
            return new
        with self.assertRaises(ValueError):
            switch(c, "only")
        for overrides in (dict(port=24443), dict(sni="sub.example"),
                          dict(old_sni=["sub.example"])):
            with self.assertRaises(ValueError):
                switch(dict(c, **overrides), "on")
        shared = switch(c, "on")
        self.assertEqual((shared["base"], shared["tls_port"]), (base, 9443))
        self.assertEqual(p.advertised(shared)["base"], "https://sub.example/az")
        self.assertEqual(p.advertised(shared)["tls_port"], 443)
        self.assertEqual(p.server(shared), p.server(c))
        only = switch(shared, "only")
        keep = switch(only, "keep")
        self.assertEqual(p.advertised(keep)["base"], base)
        self.assertEqual(p.advertised(keep)["tls_port"], 9443)
        self.assertEqual(p.server(switch(keep, "off")), p.server(c))
        plain = https.render("sub.example", [8443, 10443], 9443, "127.0.0.1:14445")
        for mode in ("on", "only"):
            body = https.shared_config(plain, "sub.example", "127.0.0.1:14445", mode)
            self.assertEqual(https.unpack(body), (plain, mode))
            self.assertEqual(body.count(b"real_ip_header proxy_protocol;"), 1)
            self.assertNotIn(b"listen 443 ssl", body)

    def test_managed_https_preserves_links_and_rolls_back(self):
        c = dict(self.c, base="https://sub.example:8443/az", xhttp_port=24443)
        with (tempfile.TemporaryDirectory() as td, patch.object(options, "MANAGED", Path(td)/"base"),
              patch.object(https, "SITE", Path(td)/"site"), patch.object(n, "run", return_value="") as run,
              patch.object(https, "probe") as probe):
            options.MANAGED.write_text(c["base"] + "\n")
            original = https.TEMPLATE.read_text().replace("HOST_NAME", "sub.example").replace("HTTPS_PORT", "8443")
            https.SITE.write_text(original)
            for invalid in (0, 80, 18089, 65536, c["port"], c["xhttp_port"]):
                with self.assertRaises(ValueError):
                    https.plan(c, invalid)
            run.return_value = "busy"
            with self.assertRaises(ValueError):
                https.plan(c, 9443)
            run.return_value = ""
            probe.side_effect = ValueError("TLS")
            with self.assertRaisesRegex(ValueError, "TLS"):
                https.publish(c, 9443, m.write, lambda: self.fail("premature publication"))
            self.assertEqual(https.SITE.read_text(), original)
            self.assertEqual(options.MANAGED.read_text().strip(), c["base"])
            probe.side_effect = None
            https.publish(c, 9443, m.write, lambda: None)
            self.assertEqual([call.args[1] for call in probe.call_args_list[-2:]], [8443, 9443])
            c["base"] = options.MANAGED.read_text().strip()
            self.assertEqual(c["base"], "https://sub.example:9443/az")
            self.assertEqual(https.plan(c, 8443)[3], [8443, 9443])
            https.SITE.write_text(original + "# custom\n")
            with self.assertRaises(ValueError):
                https.plan(c, 9444)

    def test_xhttp_is_opt_in_and_preserves_tcp(self):
        base = self.c
        dual = dict(base, xhttp_port=24443)
        p.validate(dual)
        for port in (-1, 65536, True, "443", 18089, base["port"], 38444):
            with self.subTest(port=port), self.assertRaises(ValueError):
                p.validate(dict(dual, old_ports=[38444], xhttp_port=port))
        self.assertEqual(p.public_ports(dual), [base["port"], 24443])
        original, extra = units.units(base), units.units(dual)
        self.assertEqual({k: extra[k] for k in original}, original)
        self.assertIn(":24443", extra[units.XSOCKET])
        self.assertIn(":14444", extra[units.XPROXY])
        server = p.server(dual)
        self.assertEqual(server["inbounds"][0], p.server(base)["inbounds"][0])
        self.assertTrue(all(flow is None for _, flow in m.accounts(server, p.XHTTP).values()))
        self.assertEqual(m.restore_report(base, dual)["grant_or_restore"], ["alice"])
        def marker(state):
            return m.config_generation(m.encode(p.server(state)), "run", "release")["static"]
        self.assertNotEqual(marker(base), marker(dual))
        self.assertEqual(marker(dual), marker(dict(dual, users={})))

    def test_ng_xhttp_scopes(self):
        from urllib.parse import unquote
        c, u = dict(self.c, xhttp_port=24443, tls_port=8443, title="Прага", update_hours=1), self.u
        u["transport"] = {"v2rayng": ["chrome", True], "vpn": ["safari", False]}
        with patch.object(m, "quota_sample", return_value=("a"*32, {})):
            m.change_access(c, "alice", "quota", "10MB", 100)

        def build(routes=None):
            return json.loads(m.build(c, routes or [c["fake"]], None, verify=False)[m.FEED])

        data = build()
        paths = set()
        with tempfile.TemporaryDirectory() as td, patch.object(m, "FEED", Path(td)/"feed.json"):
            m.FEED.write_bytes(m.encode(data))
            with self.assertRaises(ValueError):
                m.subscriptions(c, "alice", xhttp=False, v2rayng="both")
            for tls in (False, True):
                profiles = {}
                for scope in ("az", "both", "vpn"):
                    links = m.subscriptions(c, "alice", xhttp=True, tls=tls, v2rayng=scope)
                    url = urlsplit(links["v2rayng"])
                    title = p.titles(c, xhttp=True, tls=tls)[scope]
                    self.assertEqual(unquote(url.fragment), title)
                    path = url.path.removeprefix("/az")
                    self.assertNotIn(path, paths)
                    paths.add(path)
                    item = data[path]
                    self.assertEqual(item["usage"], m.usage(u["quota"]))
                    profiles[scope] = feed.render(data, item)
                    a, b = socket.socketpair()
                    with a, b:
                        b.sendall(f"HEAD {path} HTTP/1.0\r\n\r\n".encode())
                        feed.Feed(a, ("127.0.0.1", 0), data)
                        headers = b.recv(4096)
                    self.assertIn(b"Profile-Title: base64:" + base64.b64encode(title.encode()), headers)
                    self.assertIn(b"Profile-Update-Interval: 1", headers)
                    self.assertIn(b"total=10485760", headers)
                az, vpn = profiles["both"]
                self.assertEqual(az, profiles["az"])
                self.assertEqual(vpn, profiles["vpn"])
                self.assertNotIn(u["vpn"], str(az))
                self.assertNotIn(u["az"], str(vpn))
                self.assertIn(u["vpn"], str(vpn))
                self.assertEqual(vpn["remarks"], "VPN (full)")
                self.assertEqual(vpn["routing"], {"rules": []})
                for profile, fp in ((az, "chrome"), (vpn, "safari")):
                    stream = profile["outbounds"][0]["streamSettings"]
                    self.assertEqual(stream["network"], "xhttp")
                    self.assertEqual(stream["tlsSettings" if tls else "realitySettings"]["fingerprint"], fp)
                self.assertNotIn("client-hello", str(vpn))
                self.assertIn("client-hello", str(az))
            conflict = build([c["fake"], "240.18.0.0/15"])
            self.assertIn(m.mobile_path(c, u, "tls-v2rayng-vpn"), conflict)
            self.assertNotIn(m.mobile_path(c, u, "tls-v2rayng-both"), conflict)
            with patch.object(m, "keypair", return_value=dict(private=c["private"], public=c["public"])):
                m.rotate_keys(c, 100)
            self.assertTrue(paths <= build().keys())
            u["quota"]["down"] = u["quota"]["limit"]
            self.assertFalse(paths.intersection(build()))

    def test_xhttp_separate_links_and_rotation(self):
        c = dict(self.c, xhttp_port=24443)
        def build(state):
            return json.loads(m.build(state, [state["fake"]], None, verify=False)[m.FEED])
        old, data = build(self.c), build(c)
        for path, item in old.items():
            if path.startswith("/"):
                self.assertEqual(feed.render(data, data[path]), feed.render(old, item))
        keys = {t: m.mobile_path(c, self.u, "xhttp-" + t) for t in p.XHTTP_TARGETS}
        for path in keys.values():
            self.assertRegex(path, "^/[a-f0-9]{64}$")
            self.assertNotIn(path, old)
        only = feed.render(data, data[keys["happ-az"]])
        pair = feed.render(data, data[keys["happ"]])
        self.assertEqual(only, pair[:1])
        self.assertNotIn(self.u["vpn"], json.dumps(only))
        for profile in [*pair, feed.render(data, data[keys["v2rayng"]])]:
            proxy = profile["outbounds"][0]
            self.assertEqual(proxy["streamSettings"]["network"], "xhttp")
            self.assertEqual(proxy["streamSettings"]["realitySettings"]["fingerprint"], "firefox")
            self.assertEqual(proxy["settings"]["vnext"][0]["port"], 24443)
            self.assertNotIn("flow", proxy["settings"]["vnext"][0]["users"][0])
        self.assertNotIn(c["private"], json.dumps(data))
        custom = copy.deepcopy(c)
        custom["title"] = "a" * 25
        custom["users"]["alice"]["transport"] = {"happ": ["safari", True]}
        changed = build(custom)
        self.assertLessEqual(len(changed["xhttp_titles"]["both"]), 25)
        self.assertTrue(changed["xhttp_titles"]["both"].endswith(" + VPN · XHTTP"))
        for profile in feed.render(changed, changed[keys["happ"]]):
            stream = profile["outbounds"][0]["streamSettings"]
            self.assertEqual(stream["realitySettings"]["fingerprint"], "safari")
            self.assertEqual(stream["sockopt"]["dialerProxy"], "client-hello")
            self.assertEqual(stream["network"], "xhttp")
        with tempfile.TemporaryDirectory() as td, patch.object(m, "FEED", Path(td) / "feed.json"):
            m.FEED.write_bytes(m.encode(data))
            links = m.subscriptions(c, "alice", xhttp=True)
            self.assertEqual(urlsplit(links["happ"]).path, "/az" + keys["happ-az"])
            self.assertNotIn("singbox", links)
            with self.assertRaises(ValueError):
                m.subscriptions(c, "alice", vpn_only=True, xhttp=True)
        with patch.object(m, "keypair", return_value=dict(private=c["private"], public=c["public"])):
            m.rotate_keys(c, 100)
        self.assertTrue(set(keys.values()) <= build(c).keys())
        self.u["expires"] = 1
        self.assertFalse(set(keys.values()) & build(c).keys())
        self.assertTrue(all(not i["settings"]["clients"] for i in p.server(c)["inbounds"]))

    def test_close_access_stops_owned_xhttp_only(self):
        with tempfile.TemporaryDirectory() as td, patch.object(m, "UNIT", Path(td)), patch.object(m, "system") as ctl:
            (m.UNIT / units.XSOCKET).write_text("foreign service")
            for name in (m.ENTRY, m.PROXY):
                (m.UNIT / name).write_text(units.units(self.c)[name])
            m.close_access()
            self.assertNotIn(units.XSOCKET, ctl.call_args.args)
            files = units.units(dict(self.c, xhttp_port=24443))
            for name in (units.XSOCKET, units.XPROXY):
                (m.UNIT / name).write_text(files[name])
            m.close_access()
            self.assertTrue({m.CORE, m.ENTRY, m.PROXY, units.XSOCKET, units.XPROXY} <= set(ctl.call_args.args))

    def test_dual_reconcile_withdraws_first_and_verifies_both(self):
        server = p.server(dict(self.c, xhttp_port=24443))
        tcp, xhttp = (m.accounts(server, i["tag"]) for i in server["inbounds"])
        stale = {"obsolete@az": ("old", None)}
        with (patch.object(m, "running_accounts", side_effect=[stale, stale, tcp, {}]),
              patch.object(m, "api") as api, self.assertRaisesRegex(ValueError, p.XHTTP)):
            m.reconcile(server)
        self.assertEqual([call.args[0] for call in api.call_args_list], ["rmu", "rmu", "adu", "adu"])
        self.assertEqual(api.call_args_list[1].args[1], "-tag=" + p.XHTTP)
        self.assertEqual(m.accounts(json.loads(api.call_args.kwargs["data"]), p.XHTTP), xhttp)

    def test_live_acl(self):
        server = p.server(self.c)
        empty = p.server(dict(self.c, users={}))
        self.assertEqual(server["routing"], empty["routing"])
        self.assertEqual(server["api"]["listen"], "127.0.0.1:10085")
        current = m.accounts(server)
        stale = dict(current, **{"alice@vpn": ("obsolete", p.FLOW), "-old@az": ("old", p.FLOW)})
        with (patch.object(m, "running_accounts", side_effect=[stale, current]),
              patch.object(m, "api") as api):
            m.reconcile(server)
            remove, add = api.call_args_list
            self.assertEqual(remove.args, ("rmu", "-tag=clients", "--", "alice@vpn", "-old@az"))
            self.assertEqual(add.args, ("adu", "stdin:"))
            self.assertEqual(m.accounts(json.loads(add.kwargs["data"])), {"alice@vpn": current["alice@vpn"]})
        with patch.object(m, "running_accounts", return_value=stale), patch.object(m, "api"):
            with self.assertRaisesRegex(ValueError, "не подтвердил"):
                m.reconcile(server)

    def test_failed_withdrawal_keeps_intent(self):
        target = dict(self.c, users={})
        with (tempfile.TemporaryDirectory() as td, patch.object(m, "ETC", Path(td)),
              patch.object(m, "read", return_value=self.c), patch.object(m, "close_access") as stop,
              patch.object(n, "discover", side_effect=ValueError("preflight"))):
            with self.assertRaisesRegex(ValueError, "preflight"):
                m.apply(target)
            stop.assert_called_once()
            self.assertEqual(json.loads((Path(td) / "pending.json").read_bytes()), target)

    def test_happ_bot_private(self):
        msg = SimpleNamespace(chat=SimpleNamespace(type="private", id=42), answer=AsyncMock(), delete=AsyncMock())
        cb = SimpleNamespace(message=msg, from_user=SimpleNamespace(id=42))
        link = "https://sub.example/az/happ-secret"
        with patch.object(bot, "vl_call", AsyncMock(side_effect=[{"alice": 0}, {"happ": link}])), \
                patch.object(bot.vless_delivery, "send_link", AsyncMock()) as send:
            asyncio.run(bot.vl_menu(cb, AsyncMock(), "happ:alice"))
            self.assertEqual(send.await_args.args[-1], link)
            msg.chat.type = "group"
            asyncio.run(bot.vl_menu(cb, AsyncMock(), "happ:alice"))
            send.assert_awaited_once()

    def test_full_requires_distinct_button(self):
        msg = SimpleNamespace(chat=SimpleNamespace(type="private", id=42), answer=AsyncMock(), delete=AsyncMock())
        cb = SimpleNamespace(message=msg, from_user=SimpleNamespace(id=42))
        for op, scope in (("happ", "az"), ("happfull", "both")):
            with patch.object(bot, "vl_call", AsyncMock(side_effect=[{"alice": 0}, {"happ": scope}])) as call, \
                    patch.object(bot.vless_delivery, "send_link", AsyncMock()) as send:
                asyncio.run(bot.vl_menu(cb, AsyncMock(), op + ":alice"))
                self.assertEqual(call.await_args.args, ("subscriptions", "alice", "--happ", scope))
                self.assertEqual(send.await_args.args[-1], scope)

    def test_bot_subscription_server_name(self):
        chat = SimpleNamespace(type="private", id=42)
        msg = SimpleNamespace(chat=chat, from_user=chat, answer=AsyncMock(), delete=AsyncMock())
        cb = SimpleNamespace(message=msg, from_user=chat)
        state = AsyncMock()
        info = options.summary(dict(self.c, title="Прага & NL"))
        with (patch.object(bot, "vl_call", AsyncMock(return_value=info)) as call,
              patch.object(bot, "show", AsyncMock()) as show, patch.object(bot, "is_admin", return_value=True)):
            asyncio.run(bot.vl_menu(cb, state, "settings"))
            self.assertIn("Happ и INCY · Прага &amp; NL · имя клиента", show.await_args.args[1])
            buttons = {b.callback_data: b.text for row in show.await_args.args[2].inline_keyboard for b in row}
            self.assertEqual(buttons["vl:field:title"], "Название сервера")
            asyncio.run(bot.vl_menu(cb, state, "field:title"))
            prompt = show.await_args.args[1]
            self.assertIn("25 символов", prompt)
            self.assertIn("Сейчас · <code>Прага &amp; NL</code>", prompt)
            self.assertIn("Happ и INCY · <code>Прага &amp; NL · alex</code>", prompt)
            self.assertNotIn("(авто)", prompt)
            call.return_value = options.summary(self.c)
            asyncio.run(bot.vl_menu(cb, state, "field:title"))
            self.assertIn("Сейчас · <code>sub.example</code> (авто)", show.await_args.args[1])
            self.assertIn("Happ и INCY · <code>sub.example · alex</code>", show.await_args.args[1])
            state.get_data.return_value = dict(field="title")
            for value, expected in (("А" * 25, "А" * 25), ("-", "")):
                msg.text = value
                asyncio.run(bot.vl_setting_input(msg, state))
                call.assert_awaited_with("settings", "--title=" + expected, "--prepare", "42")

    def test_subscription_title_console_prompt(self):
        import az_console_protocols as pr
        domain = "long-subscription-domain.example"
        for config, current in ((dict(self.c, title="NL 01"), "NL 01"),
                                (dict(self.c, base=f"https://{domain}/az"), domain + " (авто)"),
                                (dict(self.c, base=""), "vpn.example (авто)")):
            info = options.summary(config)
            with contextlib.redirect_stdout(io.StringIO()) as out, patch("builtins.input", return_value="-"):
                self.assertEqual(pr.arguments(info, "title", "Название сервера"), ["--title="])
            self.assertIn("Сейчас · " + current, out.getvalue())
            self.assertIn("Пример в Happ и INCY · " + p.titles(config, client="alex")["az"], out.getvalue())
        old = pr.subscription_hint(dict(titles=dict(az="server\x1b[0m\nname")))
        self.assertNotIn("\x1b", old)
        self.assertNotIn("\n", old)

    def test_subscription_title_setup_prompt(self):
        info = options.summary(self.c)
        with (patch.object(setup_vless.az_prompt, "interactive", return_value=True),
              patch.object(setup_vless.az_prompt, "menu", return_value=4),
              patch.object(setup_vless, "ask", return_value=""),
              patch.object(subprocess, "check_output", side_effect=[json.dumps(info), "{}"]) as call,
              contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO())):
            setup_vless.configure()
        self.assertIn("Сейчас · sub.example (авто)", err.getvalue())
        self.assertIn("Happ и INCY · sub.example · alex", err.getvalue())
        call.assert_called_with(["az-vless", "settings", "--title", "", "--plan"])

    def test_xhttp_bot_navigation_and_settings(self):
        chat = SimpleNamespace(type="private", id=42)
        msg = SimpleNamespace(chat=chat, from_user=chat, answer=AsyncMock(), delete=AsyncMock(), text="24443")
        cb = SimpleNamespace(message=msg, from_user=chat)
        state = AsyncMock()
        info = options.summary(dict(self.c, xhttp_port=24443))
        def cli(*args):
            return {"alice": dict(expires=0)} if args[0] == "list" else info
        with (patch.object(bot, "vl_call", AsyncMock(side_effect=cli)) as call,
              patch.object(bot, "show", AsyncMock()) as show):
            def menu(action):
                asyncio.run(bot.vl_menu(cb, state, action))
                return [button.callback_data for row in show.await_args.args[2].inline_keyboard for button in row]
            self.assertIn("vl:field:xhttp-port", menu("settings"))
            self.assertIn("XHTTP REALITY · TCP 24443", show.await_args.args[1])
            menu("field:xhttp-port")
            state.update_data.assert_awaited_with(field="xhttp-port")
            state.get_data.return_value = dict(field="xhttp-port")
            with patch.object(bot, "is_admin", return_value=True):
                for port in ("24443", "0"):
                    msg.text = port
                    asyncio.run(bot.vl_setting_input(msg, state))
                    call.assert_awaited_with("settings", "--xhttp-port=" + port, "--prepare", "42")
            self.assertEqual(menu("download:alice"), ["vl:app-happ-az:alice", "vl:app-v2rayng-az:alice",
                "vl:app-singbox-az:alice", "vl:appfull:alice", "vl:separate:alice", "vl:user:alice"])
            self.assertIn("vl:app-v2rayng-both:alice", menu("appfull:alice"))
            self.assertEqual(menu("separate:alice"), ["vl:tcp:alice", "vl:xhttp:alice", "vl:download:alice"])
            info.pop("app_subscriptions")  # Previous CLI keeps its original navigation.
            self.assertEqual(menu("download:alice"), ["vl:tcp:alice", "vl:xhttp:alice", "vl:user:alice"])
            self.assertIn("vl:field:subscription-port", menu("settings"))
            self.assertIn("vl:field:only-xhttp", menu("inputs"))
            info["tls_port"] = 8443
            self.assertIn("vl:primary:tls", menu("inputs"))
            self.assertIn("vl:inputs:disable-reality", menu("inputs"))
            asyncio.run(bot.vl_menu(cb, state, "inputs:disable-reality"))
            call.assert_awaited_with("settings", "--disable-reality", "--prepare", "42")
            self.assertIn("vl:tls-xhttp:alice", menu("download:alice"))
            self.assertIn("vl:tls-xhapp:alice", menu("tls-xhttp:alice"))
            info["tls_port"] = 0
            info.update(primary="xhttp")
            self.assertEqual(menu("download:alice")[0], "vl:xhttp:alice")
            saved_port = info["port"]
            info["port"] = 0
            self.assertIn("vl:xhapp:alice", menu("download:alice"))
            self.assertEqual(menu("download:alice")[-1], "vl:user:alice")
            with patch.object(bot, "is_admin", return_value=True):
                state.get_data.return_value = dict(field="only-xhttp")
                msg.text = "443"
                asyncio.run(bot.vl_setting_input(msg, state))
                call.assert_awaited_with("settings", "--port", "0", "--xhttp-port", "443",
                                         "--primary", "xhttp", "--prepare", "42")
            info.update(primary="tcp", port=saved_port)
            self.assertEqual(menu("tcp:alice")[-1], "vl:download:alice")
            actions = menu("xhttp:alice")
            self.assertIn("vl:xhapp:alice", actions)
            self.assertIn("vl:xboth:alice", actions)
            self.assertIn("vl:xngboth:alice", actions)
            self.assertIn("vl:xngvpn:alice", actions)
            self.assertNotIn("vl:singbox:alice", actions)
            info["base"] = ""
            self.assertEqual(menu("xhttp:alice"), ["vl:xfileh:alice", "vl:xfileng:alice",
                                                   "vl:xfilevpn:alice", "vl:download:alice"])
            info["xhttp_port"] = 0
            self.assertIn("vl:happ:alice", menu("download:alice"))
            self.assertIn("vl:field:xhttp-port", menu("settings"))
            self.assertEqual(menu("xboth:alice"), ["vl:download:alice"])
            msg.answer.reset_mock()
            del info["xhttp_port"]
            self.assertNotIn("vl:field:xhttp-port", menu("settings"))
            self.assertNotIn("vl:xhttp:alice", menu("download:alice"))
            chat.type = "group"
            call.reset_mock()
            asyncio.run(bot.vl_menu(cb, state, "xhapp:alice"))
            call.assert_not_awaited()

    def test_xhttp_delivery_scope_and_home(self):
        def check(op, target, scope):
            events = []
            chat = SimpleNamespace(type="private", id=42)
            msg = SimpleNamespace(chat=chat, delete=AsyncMock(side_effect=lambda: events.append("removed")))
            cb = SimpleNamespace(message=msg, from_user=chat)
            result = {target: "url"} if scope else ({"az": "private", "vpn": "file"} if target == "vpn" else "file")
            with (self.subTest(op=op), patch.object(bot, "vl_call", AsyncMock(side_effect=[
                    {"alice": {"expires": 0}}, {"xhttp_port": 24443}, result])) as call,
                  patch.object(bot.vless_delivery, "send_link", AsyncMock(side_effect=lambda *a: events.append(a[-1]))) as link,
                  patch.object(bot.vless_delivery, "send_document", AsyncMock(side_effect=lambda *a: events.append(a[2]))) as doc,
                  patch.object(bot, "vl_home", AsyncMock(side_effect=lambda *a: events.append("home")))):
                asyncio.run(bot.vl_menu(cb, AsyncMock(), op + ":alice"))
                if scope:
                    option = "--v2rayng" if op in ("xngboth", "xngvpn") else "--happ"
                    call.assert_awaited_with("subscriptions", "alice", "--xhttp", option, scope)
                    self.assertEqual(events, ["url", "removed", "home"])
                    self.assertIn("alice", link.await_args.args[2])
                else:
                    args = [] if target == "vpn" else ["--android", target]
                    call.assert_awaited_with("export", "alice", "--xhttp", *args)
                    self.assertEqual(events, ["file", "removed", "home"])
                    self.assertIn("alice", doc.await_args.args[3])

        for op, target, scope in (("xhapp", "happ", "az"), ("xboth", "happ", "both"),
                                  ("xng", "v2rayng", "az"), ("xtun", "v2rayng-tun", "az"),
                                  ("xngboth", "v2rayng", "both"), ("xngvpn", "v2rayng", "vpn"),
                                  ("xfileh", "happ", None), ("xfileng", "v2rayng", None),
                                  ("xfilevpn", "vpn", None)):
            check(op, target, scope)

    def test_client_addresses(self):
        import online
        def read(email):
            return {"alice@az": {"8.8.8.8": "15", "192.168.240.1": "20"},
                    "alice@vpn": {"8.8.8.8": 25, "1.1.1.1": 10}}[email]
        with patch.object(online, "locations", return_value={"8.8.8.8": {"isp": "A&B", "city": "<City>"}}) as lookup:
            result = online.client(read, "alice")
            lookup.assert_called_once_with(["8.8.8.8", "1.1.1.1"])
            self.assertEqual(result["total"], 2)
            self.assertEqual(result["addresses"][0]["modes"], ["az", "vpn"])
            self.assertEqual(result["addresses"][0]["last"], 25)
        with patch.object(bot, "vl_call", AsyncMock(return_value=result)):
            text = asyncio.run(bot.vl_addresses("alice"))
            self.assertIn("<code>8.8.8.8</code>", text)
            self.assertIn("A&amp;B · &lt;City&gt;", text)
            self.assertNotIn("192.168.", text)
        with patch.object(bot, "vl_call", AsyncMock(side_effect=RuntimeError)):
            self.assertIn("недоступны", asyncio.run(bot.vl_addresses("alice")))

    def test_addresses_inline_below_traffic(self):
        chat = SimpleNamespace(type="private", id=42)
        cb = SimpleNamespace(message=SimpleNamespace(chat=chat), from_user=chat)
        info = {"alice": dict(expires=0)}
        with (patch.object(bot, "vl_call", AsyncMock(side_effect=[info, dict(online=False, addresses=[], total=0)])) as call,
              patch.object(bot, "stats", return_value="traffic"),
              patch.object(bot, "show", AsyncMock()) as show):
            asyncio.run(bot.vl_menu(cb, AsyncMock(), "user:alice"))
            call.assert_awaited_with("online", "alice")
            text, keyboard = show.await_args.args[1:]
            self.assertLess(text.index("traffic"), text.index("Офлайн"))
            self.assertLess(text.index("Офлайн"), text.index("Доступ открыт"))
            self.assertFalse(any("online" in (b.callback_data or "")
                                 for row in keyboard.inline_keyboard for b in row))

    def test_access_confirmation_refreshes_profile_and_returns_to_its_owner(self):
        admin = SimpleNamespace(type="private", id=42)
        cards = {"clients": [
            dict(id="other", profiles=[dict(service="awg", name="alice")]),
            dict(id="merged", profiles=[dict(service="vless", name="alice")]),
        ]}
        nonce = "a"*32
        for op in ("renew", "quota"):
            msg = SimpleNamespace(chat=admin, from_user=admin, text="7", answer=AsyncMock())
            cb = SimpleNamespace(message=msg, from_user=admin)
            state = AsyncMock()
            old = {"alice": dict(expires=1, expired=True)}
            new = {"alice": dict(expires=1893456000, limit=7000000000, up=1, down=2)}
            with (self.subTest(op=op), patch.object(bot, "hub_script", return_value=Path(__file__)),
                  patch.object(bot, "hub_call", AsyncMock(return_value=cards)),
                  patch.object(bot, "vl_call", AsyncMock(side_effect=[old, nonce, None, new])) as call,
                  patch.object(bot, "stats", return_value="traffic"),
                  patch.object(bot, "vl_addresses", AsyncMock(return_value="offline")),
                  patch.object(bot, "show", AsyncMock()) as show):
                asyncio.run(bot.vl_menu(cb, state, op + ":alice"))
                state.get_data.return_value = state.update_data.await_args.kwargs
                asyncio.run(bot.vl_access_input(msg, state))
                msg.reply_markup = msg.answer.await_args.kwargs["reply_markup"]
                action = msg.reply_markup.inline_keyboard[0][0].callback_data
                self.assertEqual(action, "vl:confirm:" + nonce)
                asyncio.run(bot.vl_menu(cb, AsyncMock(), action[3:]))
                self.assertEqual(call.await_args_list[2].args, ("confirm", nonce, "42"))
                text, menu = show.await_args.args[1:]
                self.assertIn("Изменения сохранены", text)
                self.assertIn("📅 До 01.01.2030 00:00 UTC", text)
                self.assertIn("Расход лимита", text)
                self.assertEqual(menu.inline_keyboard[-1][0].callback_data, "hub:card:merged")
                self.assertIn("vl:download:alice", [b.callback_data for r in menu.inline_keyboard for b in r])

    def test_confirm_fallback_does_not_reopen_legacy_list_or_retry_changes(self):
        admin = SimpleNamespace(type="private", id=42)
        msg = SimpleNamespace(chat=admin, reply_markup=bot.kb([bot.back("vl:user:alice")]))
        cb = SimpleNamespace(message=msg, from_user=admin)
        for result in ({}, OSError("read failed")):
            with (self.subTest(result=result), patch.object(bot, "hub_script", return_value=Path(__file__)),
                  patch.object(bot, "vl_call", AsyncMock(side_effect=[None, result])) as call,
                  patch.object(bot, "show", AsyncMock()) as show):
                asyncio.run(bot.vl_menu(cb, AsyncMock(), "confirm:" + "b"*32))
                self.assertEqual(call.await_count, 2)
                text, menu = show.await_args.args[1:]
                self.assertIn("Изменения сохранены", text)
                self.assertEqual(menu.inline_keyboard[-1][0].callback_data, "clients:menu")

    def test_download_menu_only_lists_formats(self):
        chat = SimpleNamespace(type="private", id=42)
        cb = SimpleNamespace(message=SimpleNamespace(chat=chat), from_user=chat)
        with (patch.object(bot, "vl_call", AsyncMock(return_value={"alice": 0})) as call,
              patch.object(bot, "stats", return_value="traffic"),
              patch.object(bot, "show", AsyncMock()) as show):
            def buttons(action):
                asyncio.run(bot.vl_menu(cb, AsyncMock(), action + ":alice"))
                return [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]
            self.assertEqual(buttons("user"), ["vl:download:alice", "vl:rotate:alice", "vl:delete:alice", "vl:menu"])
            self.assertEqual(buttons("download"), ["vl:" + op + ":alice" for op in
                             ("happ", "happfull", "v2rayng", "v2rayng-tun", "singbox", "send",
                              "vpnsub", "vpnlink", "sendvpn", "user")])
            self.assertEqual([a.args for a in call.await_args_list], [("list", "--all")] * 2)

    def test_only_shared_card_can_issue_pages(self):
        admin = SimpleNamespace(type="private", id=42)
        cb = SimpleNamespace(message=SimpleNamespace(chat=admin), from_user=admin)
        cards = {"clients": [
            dict(id="other", profiles=[dict(service="awg", name="alice")]),
            dict(id="merged", profiles=[dict(service="vless", name="alice"), dict(service="awg", name="bob")]),
        ]}
        users = {"alice": dict(expires=0, pages=True, page_policy=[["happ"], True])}
        with (patch.object(bot, "hub_script", return_value=Path(__file__)),
              patch.object(bot, "hub_call", AsyncMock(return_value=cards)) as hub,
              patch.object(bot, "vl_call", AsyncMock(return_value=users)) as call,
              patch.object(bot, "vl_addresses", AsyncMock(return_value="")),
              patch.object(bot, "stats", return_value="traffic"),
              patch.object(bot.vless_delivery, "send_link", AsyncMock()) as send,
              patch.object(bot, "show", AsyncMock()) as show):
            for op in ("user", "connect", "connect-az", "connect-both", "connect-vpn"):
                asyncio.run(bot.vl_menu(cb, AsyncMock(), op + ":alice"))
                buttons = [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]
                self.assertIn("hub:card:merged", buttons)
                self.assertFalse(any(b.startswith("vl:connect") for b in buttons))
                if op == "user":
                    self.assertIn("vl:download:alice", buttons)
                    self.assertIn("vl:policy:alice", buttons)
            send.assert_not_awaited()
            self.assertTrue(all(c.args == ("list", "--all") for c in call.await_args_list))
            self.assertTrue(all(c.args == ("list",) for c in hub.await_args_list))

    def test_client_card_returns_home_after_each_delivery(self):
        def check(op):
            events = []
            msg = SimpleNamespace(chat=SimpleNamespace(type="private", id=42), delete=AsyncMock(side_effect=lambda: events.append("removed")),
                                  answer=AsyncMock(side_effect=lambda text, **kw: events.append(text)))
            cb = SimpleNamespace(message=msg, from_user=SimpleNamespace(id=42))
            send = AsyncMock(side_effect=lambda *args, **kw: events.append("sent"))
            with (self.subTest(op=op), patch.object(bot.vless_delivery.Downloads, "export", send),
                  patch.object(bot.vless_delivery, "send_link", send),
                  patch.object(bot, "vl_call", AsyncMock(side_effect=[
                      {"alice": 0}, {"happ": "url", op: "url", "vpn": "sub", "link": "uri", "page": "url"}])) as call,
                  patch.object(bot, "menu_header", return_value="home"),
                  patch.object(bot, "main_menu", return_value="keyboard")):
                state = AsyncMock()
                asyncio.run(bot.vl_menu(cb, state, op + ":alice"))
                state.clear.assert_awaited_once()
                self.assertEqual(events, ["sent", "removed", "home"])
                if op == "vpnsub":
                    self.assertEqual(call.await_args.args, ("subscriptions", "alice", "--vpn-only"))
                    self.assertEqual(send.await_args.args[-1], "sub")
                if op == "vpnlink":
                    self.assertEqual(send.await_args.args[-1], "uri")
                msg.answer.assert_awaited_once_with("home", parse_mode="HTML", reply_markup="keyboard")

        for op in ("send", "sendvpn", "happ", "happfull", "v2rayng", "v2rayng-tun", "singbox", "vpnsub", "vpnlink"):
            check(op)

    def test_bot_private_only(self):
        msg = SimpleNamespace(chat=SimpleNamespace(type="group", id=-1), answer=AsyncMock())
        with patch.object(bot, "vl_call", new_callable=AsyncMock) as call:
            asyncio.run(bot.vl_menu(SimpleNamespace(message=msg), None, "send:alice"))
            call.assert_not_called()

    def test_confirmation_is_bound_short_lived_and_single_use(self):
        with tempfile.TemporaryDirectory() as td, patch.object(m, "CONFIRM", Path(td)):
            def issue():
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    m.confirmation(self.c, SimpleNamespace(cmd="prepare", action="delete", name="alice", admin=42))
                return json.loads(buf.getvalue())

            def confirm(nonce, admin=42):
                args = SimpleNamespace(cmd="confirm", nonce=nonce, admin=admin)
                m.confirmation(self.c, args)
                self.assertEqual((args.cmd, args.name), ("delete", "alice"))

            nonce = issue()
            confirm(nonce)
            with self.assertRaises(FileNotFoundError):
                confirm(nonce)
            with self.assertRaises(ValueError):
                confirm(issue(), 43)
            nonce = issue()
            self.c["users"]["alice"] = p.new_user()
            with self.assertRaises(ValueError):
                confirm(nonce)
            nonce = issue()
            with patch.object(m.time, "time", return_value=9999999999), self.assertRaises(FileNotFoundError):
                confirm(nonce)

    @unittest.skipUnless(__import__("importlib.util").util.find_spec("segno") and shutil.which("zbarimg"), "QR tools unavailable")
    def test_bot_export_roundtrip(self):
        with patch.object(n, "discover", return_value=[self.c["fake"]]):
            data = m.export(self.c, "alice")
        seen = {}

        async def document(path, **kwargs):
            self.assertFalse(kwargs["protect_content"])
            seen[path.name] = json.loads(path.read_text())

        async def photo(path, **kwargs):
            self.assertFalse(kwargs["protect_content"])
            seen[path.name] = subprocess.check_output(
                ["zbarimg", "-q", "--raw", path], stderr=subprocess.DEVNULL, text=True).strip()

        msg = SimpleNamespace(answer=AsyncMock(), answer_document=document, answer_photo=photo)
        with patch.object(bot, "vl_call", AsyncMock(return_value=data)), patch.object(bot.vless_delivery, "FSInputFile", Path):
            asyncio.run(bot.vless_downloads().export(msg, "alice"))
            self.assertEqual(seen, {"az-alice.json": data["az"], "subscription.png": data["subscription"]})
            asyncio.run(bot.vless_downloads().export(msg, "alice", "vpn"))
            remote = "sing-box://import-remote-profile?url=https%3A%2F%2Fsub.example%2Faz%2Fabc#Test"
            asyncio.run(bot.vless_delivery.send_link(msg, "singbox", "sing-box", remote))
            self.assertEqual(seen.pop("singbox.png"), remote)
            vpn = "https://sub.example/az/" + "a"*64 + "#Prague%20%C2%B7%20VPN"
            asyncio.run(bot.vless_delivery.send_link(msg, "vpn", "Полный VPN", vpn))
            self.assertEqual(seen.pop("vpn.png"), vpn)
        self.assertEqual(seen, {"az-alice.json": data["az"], "vpn-alice.json": data["vpn"],
                                "link.png": data["link"], "subscription.png": data["subscription"]})

    def test_forward_and_copy_subscription(self):
        msg = SimpleNamespace(answer=AsyncMock(), answer_photo=AsyncMock())
        for value in ("https://sub.example/az/abc", "vless://example?type=tcp&spx=" + "a" * 300):
            with patch.object(bot.vless_delivery, "FSInputFile", Path):
                asyncio.run(bot.vless_delivery.send_link(msg, "happ", "Happ", value))
            self.assertEqual(msg.answer.await_args.args[0], "Happ\n<code>" + value.replace("&", "&amp;") + "</code>")
            kw = msg.answer.await_args_list[0].kwargs
            self.assertFalse(kw["protect_content"])
            self.assertTrue(kw["disable_web_page_preview"])
            self.assertEqual(kw["parse_mode"], "HTML")
            self.assertIsNone(kw.get("reply_markup"))
            msg.answer.reset_mock()

    def test_standalone_menu_and_later_awg(self):
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
                bot, STATS_PY=str(Path(tmp)/"awg_stats.py"), SERVICES_ENV=str(Path(tmp)/"services.env"),
                VLESS=sys.executable, kb=lambda rows: rows):
            (Path(tmp)/".vless-tools").touch()
            menu = str(bot.main_menu())
            self.assertIn("vl:menu", str(bot.component_inventory().buttons()))
            for action in ("component:list", "menu:service", "doctor:run"):
                self.assertIn(action, menu)
            self.assertNotIn("clients:menu", menu)
            Path(bot.SERVICES_ENV).touch()
            self.assertIn("clients:menu", str(bot.main_menu()))

    def test_bot_hidden_when_disabled(self):
        with patch.object(bot, "kb", side_effect=lambda rows: rows), patch.object(bot, "layers_available", return_value=(True, False)):
            with patch.object(bot, "VLESS", "/no/such/az-vless"):
                self.assertNotIn("vl:menu", str(bot.component_inventory().buttons()))
            with patch.object(bot, "VLESS", sys.executable):
                self.assertIn("vl:menu", str(bot.component_inventory().buttons()))

    def test_first_install_resume_after_killed_unit_writer(self):
        with tempfile.TemporaryDirectory() as td, contextlib.ExitStack() as stack:
            root = Path(td)
            release = root / "release-initial"
            release.mkdir()
            for name in m.FILES:
                shutil.copyfile(m.SRC / name, release / name)
            (release / "xray").write_bytes(b"fixture")
            unit = root / "units"
            unit.mkdir()
            stack.enter_context(patch.multiple(m, ETC=root, STATE=root/"state", SERVER=root/"server", FEED=root/"feed",
                                               CURRENT=root/"current", CTL=root/"ctl", UNIT=unit))
            for target, name in ((m, "check"), (m, "system"), (m, "reserve"), (m, "project_access"),
                                 (m, "checkpoint_traffic"), (https, "prepare_private"), (options, "check_sni")):
                stack.enter_context(patch.object(target, name))
            stack.enter_context(patch.object(https.page_style, "FRONT", root/"homepage.conf"))
            stack.enter_context(patch.object(https, "SITE", root/"subscriptions.conf"))
            stack.enter_context(patch.object(n, "discover", return_value=[self.c["fake"]]))
            stack.enter_context(patch.object(n, "present", return_value=(False,)*4))
            stack.enter_context(patch.object(m, "stage", return_value=release))
            initial = stack.enter_context(patch.object(m, "initial", return_value=dict(self.c, users={})))
            activate = stack.enter_context(patch.object(m, "activate"))
            args = ["install", "--host", "vpn.example", "--xray", "local", "--sha256", "fixture"]
            def install(*extra):
                m.install(m.parser().parse_args([*args, *extra]))
            writer = m.write
            def interrupt(path, *values):
                writer(path, *values)
                if path.parent == unit:
                    os._exit(91)
            child = os.fork()
            if not child:
                try:
                    with patch.object(m, "write", side_effect=interrupt):
                        install()
                finally:
                    os._exit(92)
            self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 91)
            pending = root / "pending.json"
            original = pending.read_bytes()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                install("--plan")
            self.assertTrue(json.loads(out.getvalue())["resume"])
            with self.assertRaises(ValueError):
                install("--port", "443")
            for name in ("client-check", "disconnect.sha256"):
                unexpected = release / name
                unexpected.write_bytes(b"edited")
                with self.assertRaises(ValueError):
                    install()
                self.assertEqual(unexpected.read_bytes(), b"edited")
                unexpected.unlink()
            for path in (pending, release / "xray", next(unit.iterdir()), m.STATE):
                saved = path.read_bytes()
                path.write_bytes(b"edited")
                with self.assertRaises(ValueError):
                    install()
                self.assertEqual(path.read_bytes(), b"edited")
                path.write_bytes(saved)
            activate.assert_not_called()
            install()
            initial.assert_not_called()
            activate.assert_called_once()
            self.assertEqual(m.STATE.read_bytes(), original)
            self.assertFalse(pending.exists())
            self.assertFalse((root / ".initial.json").exists())
            with self.assertRaises(ValueError):
                install()
            activate.assert_called_once()

    @contextlib.contextmanager
    def rollback_fixture(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = dict(ETC=root, STATE=root/"state", SERVER=root/"server", FEED=root/"feed",
                         CURRENT=root/"current", CTL=root/"ctl", UNIT=root/"units")
            paths["UNIT"].mkdir()
            with (patch.multiple(m, **paths), patch.object(m, "check"), patch.object(m, "system") as system,
                  # The network lab exercises real root-owned sockets. This rollback
                  # fixture must never inspect or create the host's nginx files.
                  patch.object(https, "prepare_private") as prepare,
                  patch.object(https.page_style, "FRONT", root/"homepage.conf"),
                  patch.object(https, "SITE", root/"subscriptions.conf"),
                  patch.object(m, "reserve"), patch.object(n, "down"),
                  patch.object(m, "checkpoint_traffic", return_value=None) as checkpoint,
                  patch.object(n, "discover", return_value=[self.c["fake"]]),
                  patch.object(n, "present", return_value=(False,)*3), patch.object(m, "activate") as activate):
                m.apply(self.c, root/"release", fresh=True)
                prepare.assert_called_once_with()
                checkpoint.reset_mock()
                yield root, system, activate, checkpoint

    def test_rollback(self):
        with self.rollback_fixture() as (root, system, activate, _):
            before = {f: f.read_bytes() for f in root.rglob("*") if f.is_file()}
            self.assertEqual(m.STATE.stat().st_mode & 0o777, 0o600)
            changed = copy.deepcopy(self.c)
            changed["users"]["bob"] = p.new_user()
            activate.side_effect = [ValueError("startup"), None]
            with self.assertRaisesRegex(ValueError, "startup"):
                m.apply(changed, root/"next")
            self.assertEqual(m.CURRENT.readlink(), root/"release")
            self.assertEqual(before, {f: f.read_bytes() for f in root.rglob("*") if f.is_file()})
            self.assertNotIn("awg", str(system.call_args_list))

    def test_failed_upgrade_keeps_alpha_key_urls_when_checkpointing_traffic(self):
        run = "a"*32
        self.u["quota"] = m.meter("alice", 100000, (run, {}))
        with self.rollback_fixture() as (root, _, activate, checkpoint):
            with patch.dict(self.u, page_amnezia=True):
                issued = m.profile_delivery.render_feed(self.c, [self.c["fake"]])
            self.assertTrue(any(g.get("amnezia") for g in issued["downloads"].values()))
            m.write(m.FEED, m.encode(issued))
            checkpoint.return_value = (run, {"user>>>alice@az>>>traffic>>>uplink": 111})
            activate.side_effect = [ValueError("startup"), None]
            with patch.object(m, "quota_sample", return_value=(run, {})), self.assertRaisesRegex(ValueError, "startup"):
                m.apply(m.read(), root/"next")
            restored = m.read()["users"]["alice"]
            self.assertEqual(restored["quota"]["up"], 111)
            self.assertEqual(json.loads(m.FEED.read_bytes())["downloads"], issued["downloads"])
            self.assertEqual(m.CURRENT.readlink(), root/"release")
            self.assertFalse((root/"pending.json").exists())

    def test_failed_xray_keeps_usage_with_original_credentials_and_limit(self):
        up = "user>>>alice@az>>>traffic>>>uplink"
        down = "user>>>alice@vpn>>>traffic>>>downlink"
        run = "a"*32
        self.u["quota"] = m.meter("alice", 100000, (run, {up: 100, down: 500}))
        self.u["quota"].update(up=7, down=11)
        first = (run, {up: 150, down: 600})
        final = (run, {up: 468, down: 34268})
        for action in ("upgrade", "reset", "remove", "raise"):
            with self.subTest(action=action), self.rollback_fixture() as (root, _, activate, checkpoint):
                changed = m.read()
                changed["users"]["bob"] = p.new_user()
                changed["users"]["alice"]["page_json"] = False
                user = changed["users"]["alice"]
                if action == "reset":
                    user["quota"] = m.meter("alice", 100000, first)
                elif action == "remove":
                    user.pop("quota")
                elif action == "raise":
                    user["quota"]["limit"] *= 2
                checkpoint.return_value = final
                activate.side_effect = [ValueError("startup"), None]
                with patch.object(m, "quota_sample", return_value=first), self.assertRaisesRegex(ValueError, "startup"):
                    m.apply(changed, root/"next")
                restored = m.read()
                expected = copy.deepcopy(self.c)
                q = expected["users"]["alice"]["quota"]
                q.update(up=375, down=33779, raw=[468, 0, 0, 34268])
                self.assertEqual(restored, expected)
                self.assertEqual(activate.call_args.args[0], expected)
                self.assertFalse((root/"pending.json").exists())
                feed = json.loads(m.FEED.read_bytes())
                self.assertEqual(feed[m.mobile_path(restored, self.u, "vpn")]["usage"], m.usage(q))
                with patch.object(m, "quota_sample", return_value=("b"*32, {up: 92, down: 8442})):
                    m.collect_quotas(restored)
                    m.collect_quotas(restored)
                self.assertEqual(m.usage(restored["users"]["alice"]["quota"]),
                                 dict(up=467, down=42221, limit=100000))

    def test_rollback_does_not_reopen_user_exhausted_during_failed_increase(self):
        key = "user>>>alice@vpn>>>traffic>>>downlink"
        self.u["quota"] = m.meter("alice", 10, ("a"*32, {}))
        self.c["users"]["bob"] = p.new_user()
        with self.rollback_fixture() as (root, _, activate, _):
            changed = m.read()
            changed["users"]["alice"]["quota"]["limit"] = 100
            activate.side_effect = [ValueError("timeout"), None]
            with patch.object(m, "quota_sample", return_value=("a"*32, {key: 10})), self.assertRaisesRegex(ValueError, "timeout"):
                m.apply(changed, root/"next")
            self.assertFalse(p.active(m.read()["users"]["alice"]))
            accounts = m.accounts(json.loads(m.SERVER.read_bytes()))
            self.assertEqual(set(accounts), {"bob@vpn", "bob@az"})
            self.assertNotIn("/"+self.u["token"], json.loads(m.FEED.read_bytes()))

    def test_bad_final_sample_does_not_discard_earlier_usage_or_prevent_rollback(self):
        key = "user>>>alice@vpn>>>traffic>>>downlink"
        self.u["quota"] = m.meter("alice", 100, ("a"*32, {}))
        with self.rollback_fixture() as (root, _, activate, checkpoint):
            checkpoint.return_value = ("a"*32, {key: -1})
            activate.side_effect = [ValueError("startup"), None]
            with (patch.object(m, "quota_sample", return_value=("a"*32, {key: 42})),
                  contextlib.redirect_stderr(io.StringIO()) as log, self.assertRaisesRegex(ValueError, "startup")):
                m.apply(m.read(), root/"next")
            self.assertIn("некорректный снимок", log.getvalue())
            self.assertEqual(m.read()["users"]["alice"]["quota"]["down"], 42)
            self.assertEqual(m.CURRENT.readlink(), root/"release")
            self.assertFalse((root/"pending.json").exists())

    def test_rollback_charges_late_traffic_once_even_if_reactivation_fails(self):
        key = "user>>>alice@vpn>>>traffic>>>downlink"
        self.u["quota"] = m.meter("alice", 1000, ("a"*32, {}))
        self.c["tls_port"] = 8443
        with patch.object(https, "transport", return_value=(None, b"start")), patch.object(https, "reload_site"), \
                patch.object(https, "check_tls") as tls, self.rollback_fixture() as (root, _, activate, checkpoint):
            checkpoint.side_effect = [("a"*32, {key: 100}), ("b"*32, {key: 70})]
            activate.side_effect = [None, ValueError("reactivation")]
            tls.side_effect = ValueError("bad TLS")
            with patch.object(https, "transport", return_value=(None, b"new")), \
                    patch.object(m, "quota_sample", return_value=("a"*32, {key: 100})), \
                    self.assertRaisesRegex(ValueError, "reactivation"):
                m.apply(m.read(), root/"next")
            pending = json.loads((root/"pending.json").read_bytes())
            self.assertEqual(pending, m.read())
            self.assertEqual(pending["users"]["alice"]["quota"]["down"], 170)

    @contextlib.contextmanager
    def request_unit_fixture(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            paths = dict(ETC=root, STATE=root/"state", SERVER=root/"server", FEED=root/"feed",
                         UNIT=root/"units", CURRENT=root/"current", CTL=root/"ctl")
            paths["CURRENT"].symlink_to(root/"release")
            paths["CTL"].symlink_to(paths["CURRENT"]/"manage.py")
            paths["UNIT"].mkdir()
            with (patch.multiple(m, **paths), patch.object(m, "system") as system,
                  patch.object(n, "discover", return_value=[self.c["fake"]]),
                  patch.object(n, "recover_speed"), patch.object(n, "healthy", return_value=True),
                  patch.object(m, "hot_generation", return_value={"invocation":"current"}),
                  patch.object(m, "check_listeners"), patch.object(n, "run", return_value=json.dumps(
                      {"dns": "udp+tcp", "mapping": "not-probed"})),
                  patch.object(m, "reconcile") as reconcile,
                  patch.object(m, "reserve", side_effect=AssertionError("unexpected cold apply")),
                  patch.object(m, "build", return_value={m.SERVER:b"{}", m.FEED:b"feed",m.STATE:b"state"})):
                for name, text in units.units(self.c).items():
                    (m.UNIT/name).write_text(text)
                m.SERVER.write_bytes(b"{}")
                m.FEED.write_bytes(b"feed")
                m.STATE.write_bytes(b"state")
                # Avoid touching any reserved network even in the hot path.
                (root/"reserved.json").write_bytes(m.encode([self.c["az"], self.c["vpn"]]))
                def apply(revoking=False):
                    m._apply(self.c,self.c,None,False,False,True,revoking,root/"pending.json")
                yield apply, system, reconcile

    def test_dns_probe_marks_only_resolver_outages(self):
        for tcp in (False, True):
            for exc in (TimeoutError(), ConnectionRefusedError(), ConnectionResetError(), probe.ServFail()):
                replies = [b"ok", exc] if tcp else [exc]
                with self.subTest(tcp=tcp, exc=exc), patch.object(probe, "lookup", side_effect=replies):
                    result = probe.check("src", "dns", self.c["fake"], "", "443")
                    self.assertEqual(result["code"], "dns_unavailable")
                    self.assertIn("TCP" if tcp else "UDP", result["error"])
        for name, exc in (("example.org", TimeoutError()), ("", PermissionError()),
                          ("", OSError("no route")), ("", ValueError("malformed"))):
            with self.subTest(name=name, exc=exc), patch.object(probe, "lookup", side_effect=exc):
                result = probe.check("src", "dns", self.c["fake"], name, "443")
                self.assertEqual(set(result), {"error"})

    def test_dns_servfail_requires_matching_transaction(self):
        with patch.object(probe.secrets, "token_bytes", return_value=b"AB"), patch.object(socket, "socket") as sock:
            recv = sock.return_value.__enter__.return_value.recv
            recv.return_value = b"AB\x81\x82" + bytes(8)
            self.assertEqual(probe.check("src", "dns", "", "", "")["code"], "dns_unavailable")
            for packet in (b"AB", b"BA\x81\x82", b"AB\x01\x82", b"AB\x81\x85"):
                recv.return_value = packet + bytes(8)
                self.assertEqual(set(probe.check("src", "dns", "", "", "")), {"error"})

    def test_dns_outage_keeps_drift_check_and_retries_without_restart(self):
        with self.request_unit_fixture() as (apply, system, reconcile), contextlib.redirect_stderr(io.StringIO()) as log:
            n.run.side_effect = [json.dumps({"code": "dns_unavailable", "error": "DNS UDP"}),
                                 json.dumps({"dns": "udp+tcp", "mapping": "not-probed"})]
            apply()
            apply()
            self.assertEqual(reconcile.call_count, 2)
            self.assertEqual(n.run.call_count, 2)
            self.assertEqual(log.getvalue().count("DNS UDP"), 1)
            system.assert_not_called()

    def test_dns_outage_does_not_delay_or_bypass_access_changes(self):
        build = m.build
        for action in ("expire", "quota", "delete"):
            with (self.subTest(action=action), self.request_unit_fixture() as (_, system, reconcile),
                  patch.object(m, "project_access"), patch.object(m, "build", build), patch.object(m, "speed_routes"),
                  patch.object(m, "check"), patch.object(m, "checkpoint_traffic"),
                  patch.object(m, "generation", return_value={"invocation":"current"}),
                  patch.object(m, "serving", return_value=True), patch.object(m, "close_access") as stop,
                  contextlib.redirect_stderr(io.StringIO()) as log):
                c = copy.deepcopy(self.c)
                c["users"]["other"] = p.new_user()
                if action == "quota":
                    c["users"]["alice"]["quota"] = m.meter("alice", 1024, ("a"*32, {}))
                for path, data in build(c, [c["fake"]], m.XR, verify=False).items():
                    path.write_bytes(data)
                if action == "expire":
                    c["users"]["alice"]["expires"] = 1
                    m.STATE.write_bytes(m.encode(c))
                def outage(*args, reconcile=reconcile):
                    reconcile.assert_called_once()
                    self.assertFalse((m.ETC/"pending.json").exists())
                    return json.dumps({"code": "dns_unavailable", "error": "DNS TCP"})
                n.run.side_effect = outage
                if action == "delete":
                    del c["users"]["alice"]
                    m.apply(c)
                else:
                    sample = ("a"*32, {"user>>>alice@az>>>traffic>>>downlink": 1024})
                    with patch.object(m, "quota_sample", return_value=sample):
                        m.sync()
                server = reconcile.call_args.args[0]
                for inbound in server["inbounds"]:
                    self.assertEqual(set(m.accounts(server, inbound["tag"])), {"other@az", "other@vpn"})
                self.assertIn("DNS TCP", log.getvalue())
                stop.assert_not_called()
                system.assert_not_called()

    def test_dns_outage_stays_fatal_for_startup_diagnostics_and_new_grants(self):
        failure = json.dumps({"error": "DNS UDP", "code": "dns_unavailable"})
        with self.request_unit_fixture() as (_, _, reconcile):
            n.run.return_value = failure
            with self.assertRaisesRegex(ValueError, "DNS UDP"):
                m.path_check(self.c)
            with self.assertRaisesRegex(ValueError, "DNS UDP"):
                m.path_check(self.c, "example.org")
            with self.assertRaisesRegex(ValueError, "DNS UDP"):
                m._apply(self.c, self.c, None, False, False, False, False, m.ETC/"pending.json")
            reconcile.assert_not_called()

    def test_dns_outage_never_masks_failed_reconciliation(self):
        with (self.request_unit_fixture() as (_, _, reconcile), patch.object(m, "read", return_value=self.c),
              patch.object(m, "project_access"), patch.object(m, "close_access") as stop):
            n.run.return_value = json.dumps({"error": "DNS UDP", "code": "dns_unavailable"})
            reconcile.side_effect = ValueError("ACL failed")
            with self.assertRaisesRegex(ValueError, "ACL failed"):
                m.sync()
            n.run.assert_not_called()
            stop.assert_called_once()

    def test_dns_sync_still_closes_on_unsafe_path_or_invalid_probe(self):
        for fault in ("listener", "unclassified", "incomplete", "invalid-json", "probe-command"):
            with (self.subTest(fault=fault), self.request_unit_fixture() as (_, _, reconcile),
                  patch.object(m, "read", return_value=self.c), patch.object(m, "project_access"),
                  patch.object(m, "close_access") as stop):
                if fault == "listener":
                    m.check_listeners.side_effect = ValueError("unreachable")
                elif fault == "probe-command":
                    n.run.side_effect = ValueError("probe failed")
                else:
                    n.run.return_value = {"unclassified": '{"error":"DNS UDP"}',
                                          "incomplete": '{"dns":"udp+tcp"}', "invalid-json": "?"}[fault]
                with self.assertRaises(ValueError):
                    m.sync()
                if fault == "listener":
                    reconcile.assert_not_called()
                    n.run.assert_not_called()
                stop.assert_called_once()

    def test_network_mount_has_only_fixed_host_commands(self):
        with patch.object(n, "run") as run, patch.dict(os.environ, {"AZ_HUB_HOST_NETNS": "1"}):
            for action in ("add", "del"):
                n.namespace_mount(action)
                argv = run.call_args.args
                self.assertEqual(argv[0], "/usr/bin/systemd-run")
                self.assertEqual(argv[-5:], ("--", "/usr/sbin/ip", "netns", action, "az-vless"))
                self.assertIn("--property=NoNewPrivileges=yes", argv)
            with self.assertRaises(ValueError):
                n.namespace_mount("exec")
            self.assertEqual(run.call_count, 2)
        with patch.object(n, "run") as run, patch.dict(os.environ, {"AZ_HUB_HOST_NETNS": ""}):
            n.namespace_mount("add")
            run.assert_called_once_with("ip", "netns", "add", "az-vless")

    def test_proxy_policy_upgrade_preserves_live_connections(self):
        self.c["xhttp_port"] = 24443
        with self.request_unit_fixture() as (apply, system, reconcile):
            expected = units.units(self.c)
            self.assertIn(units.NETWORK_POLICY, expected[m.NETWORK])
            (m.UNIT / m.NETWORK).write_text(expected[m.NETWORK].replace(units.NETWORK_POLICY, ""))
            for name in (m.PROXY, units.XPROXY, "az-vless-sync.service"):
                policy = ("ReadOnlyPaths=-/opt/antizapret-awg" if name == "az-vless-sync.service"
                          else "ProtectSystem=strict")
                self.assertIn(policy, expected[name].splitlines())
                (m.UNIT / name).write_text(expected[name].replace(policy + "\n", ""))
            with patch.object(https, "prepare_private", side_effect=AssertionError):
                apply()
                apply()
            self.assertEqual(reconcile.call_count, 2)
            system.assert_called_once_with("daemon-reload")
            for name in (m.PROXY, units.XPROXY, "az-vless-sync.service", m.NETWORK):
                self.assertEqual((m.UNIT / name).read_text(), expected[name])

    def test_proxy_policy_does_not_hide_other_service_changes(self):
        self.c["xhttp_port"] = 24443
        with self.request_unit_fixture() as (apply, system, _):
            for name in (m.PROXY, units.XPROXY):
                path = m.UNIT / name
                current = path.read_text()
                path.write_text(current.replace("ProtectSystem=strict\n", "").replace("65536", "32768"))
                with (self.subTest(name=name), patch.object(https, "prepare_private"),
                      self.assertRaisesRegex(AssertionError, "cold apply")):
                    apply()
                path.write_text(current)
            system.assert_not_called()

    def test_request_unit_drift_and_retry_without_restarting_xray(self):
        with self.request_unit_fixture() as (apply, system, reconcile):
            marker = m.ETC/".request-units-reload"
            names = ("az-vless-feed@.service","az-vless-sync.service")
            for name in names:
                (m.UNIT/name).write_bytes(b"outdated")
            system.side_effect = [ValueError("reload"), None]
            with contextlib.redirect_stderr(io.StringIO()) as log:
                apply()
            self.assertIn("следующей синхронизации",log.getvalue())
            self.assertTrue(marker.exists())
            for name in names:
                self.assertEqual((m.UNIT/name).read_text(),units.units(self.c)[name])
            apply()
            self.assertFalse(marker.exists())
            apply()
            self.assertEqual(reconcile.call_count,3)
            self.assertEqual([x.args for x in system.call_args_list],[("daemon-reload",)]*2)

    def test_request_unit_partial_write_retries_without_restart(self):
        with self.request_unit_fixture() as (apply, system, _):
            names = ("az-vless-feed@.service", "az-vless-sync.service")
            for name in names:
                (m.UNIT/name).write_bytes(b"old")
            write = m.write
            touched = []
            def fail_second(path, *args):
                if path.parent == m.UNIT:
                    touched.append(path)
                    if len(touched) == 2:
                        raise OSError("disk full")
                write(path, *args)
            with patch.object(m, "write", side_effect=fail_second), contextlib.redirect_stderr(io.StringIO()):
                apply()
            system.assert_not_called()
            self.assertEqual(len(touched), 2)
            self.assertEqual(touched[1].read_bytes(), b"old")
            apply()
            for name in names:
                self.assertEqual((m.UNIT/name).read_text(), units.units(self.c)[name])
            system.assert_called_once_with("daemon-reload")

    def test_request_unit_with_membership_change_publishes_first(self):
        def exercise(fail):
            with self.subTest(fail=fail), self.request_unit_fixture() as (apply, system, reconcile):
                path = m.UNIT/"az-vless-feed@.service"
                path.write_bytes(b"old")
                m.SERVER.write_bytes(b'{"changed":true}')
                def verify_order(server):
                    system.assert_not_called()
                    self.assertEqual(path.read_bytes(), b"old")
                    if fail:
                        raise ValueError("ACL failed")
                reconcile.side_effect = verify_order
                with (patch.object(m, "check") as check, patch.object(m, "checkpoint_traffic"),
                      patch.object(m, "generation", return_value={"invocation":"current"}),
                      patch.object(m, "serving", return_value=True)):
                    if fail:
                        with self.assertRaisesRegex(ValueError, "ACL failed"):
                            apply(revoking=True)
                        system.assert_not_called()
                    else:
                        apply(revoking=True)
                        system.assert_called_once_with("daemon-reload")
                    check.assert_called_once()
                    reconcile.assert_called_once_with({})
                    self.assertEqual((m.ETC/"pending.json").exists(), fail)

        exercise(True)
        exercise(False)

    def test_request_unit_never_masks_core_or_network_changes(self):
        with self.request_unit_fixture() as (apply, system, _):
            (m.UNIT/"az-vless-feed@.service").write_bytes(b"old")
            for name in ("az-vless.service","az-vless-net.service",units.DNS,"az-vless-feed.socket"):
                path = m.UNIT/name
                old = path.read_bytes()
                path.write_bytes(old+b"\n# changed\n")
                with self.subTest(name=name), self.assertRaisesRegex(AssertionError,"cold apply"):
                    apply()
                path.write_bytes(old)
            system.assert_not_called()

    def test_failed_sync_stops_only_module(self):
        with (patch.object(m, "read", side_effect=ValueError("drift")), patch.object(m, "system") as system,
              patch.object(m, "installed", side_effect=lambda *names: names)):
            with self.assertRaises(ValueError):
                m.sync()
            system.assert_called_once_with("stop", m.ENTRY, m.SUB, m.PROXY, m.CORE)


if __name__ == "__main__":
    unittest.main()
