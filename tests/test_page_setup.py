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

    def test_managed_upgrade_preserves_xhttp_and_custom_sites(self):
        for tls in (0,8443,9443):
            current = p.https.render("test.example",[8443,7443],tls,"10.20.0.2:14445")
            legacy = p.https.without_page_includes(current)
            base = "https://test.example:8443/connect"
            self.assertEqual(p.managed_site(base,legacy),current)
            self.assertEqual(p.managed_site(base,current),current)
            with self.assertRaises(ValueError):
                p.managed_site(base,legacy+b"# manual\n")

    def test_first_default_and_decline_are_persistent(self):
        with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
            policy = Path(folder)/"page.json"
            marker = Path(folder)/"base"
            marker.write_text("https://test.example:8443/az")
            stack.enter_context(patch.multiple(p,POLICY=policy,BASE=marker))
            stack.enter_context(patch.object(p.os,"geteuid",return_value=0))
            stack.enter_context(patch.object(sys,"argv",["page","--first"]))
            stack.enter_context(patch.object(p.sp,"run",return_value=type("Result",(),{"returncode":0})()))
            deploy = stack.enter_context(patch.object(p,"deploy"))
            with patch("builtins.input",return_value=""), patch.object(p,"public_home",side_effect=ValueError("occupied")) as home:
                p.main()
                home.assert_called_once()
            deploy.assert_called_once_with(dict(enabled=True,managed=True,base="https://test.example:8443/connect"))
            with patch("builtins.input",return_value="нет"):
                p.main()
            self.assertFalse(json.loads(policy.read_bytes())["enabled"])
            p.main()
            self.assertEqual(deploy.call_count,1)

    def test_automatic_home_default_opt_out_and_upgrade(self):
        for skip, existing in [(False, False), (True, False), (False, True)]:
            with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
                root = Path(folder)
                base = root / "base"
                base.write_text("https://test.example:8443/az")
                page = root / "page.json"
                if existing:
                    page.write_text(json.dumps(dict(enabled=True, managed=True, base="https://test.example:8443/connect")))
                stack.enter_context(patch.multiple(p, POLICY=page, BASE=base))
                stack.enter_context(patch.object(p.page_style, "CONFIG", root / "appearance.json"))
                stack.enter_context(patch.object(p.os, "geteuid", return_value=0))
                stack.enter_context(patch.object(sys, "argv", ["page", "--yes"] + (["--no-home"] if skip else [])))
                stack.enter_context(patch.object(p.sp, "run"))
                stack.enter_context(patch.object(p, "deploy"))
                home = stack.enter_context(patch.object(p, "set_home"))
                p.main()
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
