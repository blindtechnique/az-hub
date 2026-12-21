"""Installation decisions, compatibility and rollback without a live VPN."""
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"vless"))
import page_setup as p


class SocketRequest(unittest.TestCase):
    """Run the real fork and fd layout without systemd or installed client data."""
    SCRIPT = """
import sys, os
sys.path.insert(0,sys.argv[1])
import feed, page_style
os.setgroups = os.setgid = os.setuid = lambda *_: None
page_style.for_request = lambda: {}
mode = sys.argv[2]
if mode == "fail":
    def fail(self):
        raise BrokenPipeError("private worker detail")
    feed.Feed.do_GET = fail
elif mode == "body":
    def body(self):
        self.send_profile({"body": "x"*1000000}, None, 0)
    feed.Feed.do_GET = body
sys.exit(feed.serve({}, sys.argv[3]=="shared", standalone=True))
"""

    def request(self, mode, shared=True, separate=False):
        client, server = socket.socketpair()
        with client, server:
            client.settimeout(6)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            client.sendall(b"GET /unknown HTTP/1.0\r\n\r\n")
            if mode == "early":
                client.close()
            with subprocess.Popen([sys.executable, "-IB", "-c", self.SCRIPT, str(p.SRC),
                                   mode, "shared" if shared else "direct"],
                                  stdin=server, stdout=server,
                                  stderr=subprocess.PIPE if separate else server) as proc:
                server.close()
                response = b""
                if mode == "body":
                    response = client.recv(4096)
                    client.close()
                elif mode != "early":
                    while chunk := client.recv(4096):
                        response += chunk
                _, error = proc.communicate(timeout=8)
                return proc.returncode, response, error

    def test_disconnect_before_headers_and_during_body(self):
        for shared in (True, False):
            self.assertEqual(self.request("early", shared)[0], 0)
            code, data, _ = self.request("body", shared)
            self.assertIn(b"200 OK", data)
            self.assertEqual(code, 0)
        code, data, _ = self.request("normal")
        self.assertEqual(code, 0)
        self.assertIn(b"404 Not Found", data)
        self.assertIn(b"X-AZ-Page: 1", data)

    def test_internal_error_still_fails_without_exposing_traceback(self):
        for separate in (True, False):
            code, response, error = self.request("fail", separate=separate)
            self.assertEqual(code, 1)
            self.assertEqual(response, b"")
            if separate:
                self.assertIn(b"private worker detail", error)


class PageSetup(unittest.TestCase):
    def test_explicit_home_refresh_keeps_selection_and_private_files(self):
        with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
            root = Path(folder)
            public = root / "public.html"
            template = root / "home-stars.html"
            config = root / "appearance.json"
            config.write_text(json.dumps(dict(public=True, site=template.name, heading="Private")))
            old_config = config.read_bytes()
            stack.enter_context(patch.object(p, "APP", root))
            stack.enter_context(patch.multiple(p.page_style, HOME=public, CONFIG=config))
            stack.enter_context(patch.object(p.os, "geteuid", return_value=0))
            stack.enter_context(patch.object(p.page_style, "home_policy", return_value={"base":"https://test.example/connect"}))
            stack.enter_context(patch.object(p.page_style, "action", return_value={"root":"https://test.example/"}))
            command = stack.enter_context(patch.object(p.page_style, "command"))
            template.write_bytes(b"old")
            public.write_bytes(b"old")
            p.home_main(["--on", "--plan"])
            self.assertEqual(public.read_bytes(), b"old")
            replace = p.management.replace

            def fail_publish(path, data, mode):
                if path == public:
                    raise OSError("read-only")
                replace(path, data, mode)

            with patch.object(p.management, "replace", fail_publish), self.assertRaises(OSError):
                p.home_main(["--on"])
            self.assertEqual(template.read_bytes(), b"old")
            self.assertEqual(public.read_bytes(), b"old")
            self.assertFalse(list(root.glob("public-*")))
            p.home_main(["--on"])
            self.assertTrue((root / "public-orion.html").is_file())
            self.assertFalse((root / "public-lipa.html").exists())
            self.assertEqual(public.read_bytes(), (p.SRC / template.name).read_bytes())
            self.assertEqual(template.read_bytes(), public.read_bytes())
            self.assertNotIn(b"Private", public.read_bytes())
            public.write_bytes(b"custom")
            p.home_main(["--on"])
            self.assertEqual(public.read_bytes(), b"custom")
            public.unlink()
            public.symlink_to(config)
            with self.assertRaises(ValueError):
                p.home_main(["--on"])
            self.assertEqual(config.read_bytes(), old_config)
            command.assert_not_called()

    def test_guide_upgrade_rollback_and_independent_install(self):
        with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
            root = Path(folder)
            app = root / "app"
            app.mkdir()
            location = root / "az-hub.conf"
            site = root / "tls.conf"
            policy = dict(base="https://test.example:8443/connect", managed=True)
            stack.enter_context(patch.multiple(p, APP=app, LOCATION=location))
            stack.enter_context(patch.object(p.https, "SITE", site))
            stack.enter_context(patch.object(p.page_style, "front_plan", return_value=(None, None)))
            stack.enter_context(patch.object(p.page_style, "HOME", app/"public.html"))
            legacy = p.page_style.legacy_home((p.SRC/"home-nginx.conf").read_bytes())
            (app/"home-nginx.conf").write_bytes(legacy)
            location.write_bytes(legacy)
            site.write_bytes(p.https.render("test.example", [8443]))
            assets = p.managed_guide(policy)
            self.assertEqual(assets[app/"nginx.conf"], p.GUIDE_INCLUDE)
            self.assertNotIn(b"/connect/", assets[location])
            with patch.object(p, "run", side_effect=[ValueError("test failed"), None, None]), \
                    self.assertRaisesRegex(ValueError, "test failed"):
                p.install_guide(assets, lambda: self.fail("unexpected publication"))
            self.assertEqual(location.read_bytes(), legacy)
            self.assertEqual(list(app.iterdir()), [app/"home-nginx.conf"])
            page = (p.SRC/"page-nginx.conf").read_bytes()
            (app/"nginx.conf").write_bytes(page)
            location.write_bytes(page+b"\n"+legacy)
            with patch.object(p, "run") as run:
                p.install_guide(p.managed_guide(policy), lambda: None)
                self.assertEqual(run.call_count, 2)
                p.install_guide(p.managed_guide(policy), lambda: None)
                self.assertEqual(run.call_count, 2)
            self.assertTrue(location.read_bytes().startswith(page))
            self.assertTrue((app/"nginx.conf").read_bytes().startswith(page))
            foreign = app/"public-lipa.html"
            foreign.write_bytes(b"custom")
            with self.assertRaisesRegex(ValueError, "public-lipa"):
                p.page_style.publish({}, "test.example", p.page_style.DEFAULT,
                                     dict(p.page_style.DEFAULT, public=True, site="home.html"))
            self.assertFalse((app/"public.html").exists())
            self.assertFalse((app/"public-icon.svg").exists())
            self.assertEqual(foreign.read_bytes(), b"custom")

    def test_public_home_is_separate_and_checks_before_apply(self):
        for managed, enabled, wanted in ((True, False, True), (True, True, False), (False, False, False)):
            current = dict(settings=dict(public=enabled), revision="r", managed=managed, root="https://test.example/")
            with patch.object(p.page_style, "action", return_value=current) as action, \
                    patch.object(p, "yes", return_value=wanted) as answer:
                p.public_home(first=not enabled)
                self.assertEqual(answer.call_args.args[1], managed)
                self.assertEqual(action.call_count, 3 if wanted != enabled else 1)
                if wanted != enabled:
                    self.assertEqual(action.call_args.args[0], dict(key="public", value=wanted, apply=True, revision="r"))

    def test_home_conflict_does_not_apply_or_reinstall(self):
        current = dict(settings=dict(public=False), revision="r", managed=True, root="https://test.example/")
        with patch.object(p.page_style, "action", side_effect=ValueError("occupied")) as action, \
                patch.object(p, "yes", return_value=True), patch.object(p.os,"geteuid",return_value=0), \
                patch.object(p.page_style, "home_policy", return_value=dict(base="https://test.example/connect",managed=True)), patch.object(p.page_style, "read", return_value=dict(public=False,site="home.html")), \
                patch.object(sys, "argv", ["page", "--home"]), patch.object(p,"deploy") as deploy:
            with self.assertRaisesRegex(ValueError, "occupied"):
                p.main()
            deploy.assert_not_called()
            self.assertEqual(action.call_count, 1)

    def test_acme_site_migration_requires_exact_legacy_template(self):
        with tempfile.TemporaryDirectory() as td, patch.object(p.https, "SITE", Path(td)/"az-tls.conf"):
            path = Path(td)/"az-http.conf"
            base = "https://test.example:443/connect"
            new, old = p.http_sites("test.example")
            self.assertNotEqual(new, old)
            for data in (old + b"# custom", new, old.replace(b"test.example", b"other.example")):
                path.write_bytes(data)
                self.assertEqual(p.managed_http(base), {})
            path.write_bytes(old)
            self.assertEqual(p.managed_http(base), {path: new})
            self.assertEqual(path.read_bytes(), old)

    def test_managed_upgrade_preserves_xhttp_and_custom_sites(self):
        for tls in (0,8443,9443):
            current = p.https.render("test.example",[8443,7443],tls,"10.20.0.2:14445")
            legacy = p.https.without_page_includes(current)
            base = "https://test.example:8443/connect"
            self.assertEqual(p.managed_site(base,legacy),current)
            self.assertEqual(p.managed_site(base,current),current)
            if tls:
                shared = p.https.shared_config(current, "test.example", "10.20.0.2:14445", "keep")
                prior = p.page_style.legacy_home(shared)
                self.assertNotEqual(prior, shared)
                self.assertEqual(p.managed_site(base, prior), prior)
                self.assertEqual(p.managed_site(base, shared), shared)
                with self.assertRaises(ValueError):
                    p.managed_site(base, prior + b"# manual\n")
            with self.assertRaises(ValueError):
                p.managed_site(base,legacy+b"# manual\n")

    def test_disable_home_preserves_vless_443_and_subscription_site(self):
        style = p.page_style
        host = "test.example"

        def check(mode):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                front = root/"az-hub-public.conf"
                site = root/"az-tls.conf"
                home = root/"public.html"
                config = root/"appearance.json"
                state = root/"state.json"
                marker = root/"page.json"
                marker.write_text(json.dumps(dict(base="https://test.example:8443/connect", managed=True)))
                (root/"page_style.py").touch()
                gateway = "on" if mode == "tls-only" else mode
                state.write_text(json.dumps(dict(port=0 if mode=="tls-only" else 443,
                                                 shared_443=gateway, tls_port=8443, sni="other.test")))
                original = p.https.render(host, [8443], 8443, "10.20.0.2:14445")
                published = p.https.shared_config(original, host, "10.20.0.2:14445", gateway)
                site.write_bytes(published)
                inode = site.stat().st_ino
                front.write_bytes(style.shared_site(host))
                home.write_bytes(b"index")
                old = dict(style.DEFAULT, public=True, site="home.html")
                config.write_bytes(style.encode(old))

                def open_lock(path, flags):
                    self.assertEqual((path, flags), ("/run/az-vless.lock", "a"))
                    return (root/"az-vless.lock").open(flags)

                with patch.multiple(style, CONFIG=config, VLESS=state, HOME=home, SITE=site, FRONT=front), \
                        patch.object(style, "open", open_lock, create=True), \
                        patch.object(style, "command") as command:
                    result = style.action(dict(key="public",value=False,apply=True,revision=style.revision(old)))
                self.assertTrue((root/"az-vless.lock").is_file())
                self.assertFalse(result["settings"]["public"])
                self.assertFalse(home.exists())
                self.assertFalse(front.exists())
                self.assertEqual(site.read_bytes(),published)
                self.assertEqual(site.stat().st_ino,inode)
                self.assertEqual([x.args for x in command.call_args_list],
                                 [("nginx","-t"),("systemctl","reload","nginx")])

        for mode in ("off", "on", "keep", "only", "tls-only"):
            check(mode)

    def standalone_install(self, stack, root):
        # Exercise the real lock and state migration without using the host's
        # installation. Only the CLI entry check should see a simulated root.
        stack.enter_context(patch.multiple(p, POLICY=root/"page.json", BASE=root/"base",
                                           TOOLS=root/"opt/antizapret-awg", UNITS=root/"units"))
        stack.enter_context(patch.multiple(p.management, LOCK=root/"awg.lock", AWG=root/"services.env"))
        stack.enter_context(patch.object(p.page_style, "CONFIG", root/"appearance.json"))
        stack.enter_context(patch.object(p.https, "SITE", root/"site.conf"))
        stack.enter_context(patch.object(p, "os", wraps=p.os)).geteuid.return_value = 0
        stack.enter_context(patch.object(p.sp, "run")).return_value.returncode = 0
        p.BASE.write_text("https://test.example:8443/az")
        return stack.enter_context(patch.object(p, "deploy"))

    def test_first_default_and_decline_are_persistent(self):
        with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
            root = Path(folder)
            deploy = self.standalone_install(stack, root)
            stack.enter_context(patch.object(sys,"argv",["page","--first"]))
            with patch("builtins.input",return_value=""), patch.object(p,"public_home",side_effect=ValueError("occupied")) as home:
                p.main()
                home.assert_called_once()
            self.assertTrue((root/"awg.lock").is_file())
            self.assertEqual(p.az_paths.data(p.TOOLS), root/"var/lib/az-hub/state")
            deploy.assert_called_once_with(dict(enabled=True,managed=True,base="https://test.example:8443/connect"))
            with patch("builtins.input",return_value="нет"):
                p.main()
            self.assertFalse(json.loads(p.POLICY.read_bytes())["enabled"])
            p.main()
            self.assertEqual(deploy.call_count,1)

    def test_automatic_home_default_opt_out_and_upgrade(self):
        for skip, existing in [(False, False), (True, False), (False, True)]:
            with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
                root = Path(folder)
                self.standalone_install(stack, root)
                if existing:
                    p.POLICY.write_text(json.dumps(dict(enabled=True, managed=True, base="https://test.example:8443/connect")))
                stack.enter_context(patch.object(sys, "argv", ["page", "--yes"] + (["--no-home"] if skip else [])))
                home = stack.enter_context(patch.object(p, "set_home"))
                p.main()
                self.assertEqual(p.az_paths.data(p.TOOLS), root/"var/lib/az-hub/state")
                if skip or existing:
                    home.assert_not_called()
                else:
                    home.assert_called_once_with(True)

    def test_probe_failure_rolls_back(self):
        with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
            root = Path(folder)
            site = root/"site"
            site.write_bytes(b"old")
            site.chmod(0o600)
            policy = root/"policy"
            stack.enter_context(patch.multiple(p,POLICY=policy,APP=root/"app"))
            stack.enter_context(patch.object(p,"files",return_value={
                site:(b"new",0o644),root/"added":(b"temporary",0o644)}))
            stack.enter_context(patch.object(p.tempfile,"mkdtemp",return_value=str(root/"backup")))
            stack.enter_context(patch.object(p.host_guard,"snapshot",return_value={"units": [], "ports": {}}))
            stack.enter_context(patch.object(p.sp,"run"))
            stack.enter_context(patch.object(p,"run"))
            stack.enter_context(patch.object(p,"check",side_effect=ValueError("probe")))
            with self.assertRaisesRegex(ValueError,"probe"):
                p.deploy(dict(managed=True,base="https://test.example/connect"))
            self.assertEqual(site.read_bytes(),b"old")
            self.assertEqual(site.stat().st_mode & 0o777,0o600)
            self.assertFalse((root/"added").exists() or policy.exists())


if __name__=="__main__":
    unittest.main()
