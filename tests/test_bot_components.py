import asyncio
import json
import os
import re
import runpy
import subprocess as sp
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("vless", "bot", "overlay/bin")]
import aiogram_stub
import component_awg as a
import component_bundle
import page_style
import components as c

aiogram_stub.install()
os.environ.update(AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42,43")
import awg_bot as bot


class Components(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = r = Path(tmp.name)
        self.bundle = r / "components.pyz"
        self.bundle.write_bytes(b"local")
        for d in ("etc", "wg", "base", "units", "dest", "bin"):
            (r / d).mkdir()
        for p in (
            patch.multiple(
                c,
                STORE=r / "jobs",
                LOCK=r / "lock",
                WEB_LOCK=r / "web-lock",
                BASE=r / "base-url",
                PAGE=r / "page",
                STATE=r / "state",
            ),
            patch.multiple(a, WG=r / "wg", BASE=r / "base"),
            patch.object(a.az_kmod, "hooks", return_value=a.az_kmod.hooks(r / "etc")),
            patch.multiple(
                a.aw,
                ETC=r / "etc",
                DEST=r / "dest",
                BIN=r / "bin",
                UNITS=r / "units",
                LOCK=r / "awg.lock",
                VLESS_RESERVATION=r / "reservation",
                run=self.command,
            ),
            patch.object(a.host_guard, "check_targets"),
            patch.object(a.host_guard, "snapshot", return_value={"units": [], "ports": {}}),
            patch.object(a.aw, "stage_engine"),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.active = set()
        self.inject_failure = False
        (a.aw.DEST / ".hub-channel").write_text("main\n")
        (a.aw.DEST / ".hub-rev").write_text("f" * 40 + "\n")
        for i, name in enumerate(("antizapret", "vpn")):
            (a.WG / (name + ".conf")).write_text(
                f"Address = 10.{60 + i}.8.1/24\n[Peer]\nPublicKey = old\n"
            )
        (a.WG / "ips").write_text(", 198.18.0.0/15")
        (a.BASE / "setup").write_text("VPN_DNS=2\n")
        (a.WG / "templates").mkdir()
        (a.WG / "templates/vpn-client-wg.conf").write_text("DNS = 1.1.1.1, 1.0.0.1\n")

    def command(self, *args, **kw):
        rc, out = 0, ""
        if args[0] == "systemctl":
            unit = args[-1]
            self.assertFalse(str(unit).startswith(("antizapret.", "wg-quick", "kresd")))
            if args[1] == "enable":
                if self.inject_failure and "@vpn" in unit:
                    raise RuntimeError("second unit failed")
                self.active.add(unit)
            elif args[1] == "disable":
                self.active.discard(unit)
            elif args[1].startswith("is-"):
                rc = int(unit not in self.active)
        elif args[0] == "ip":
            out = "[]"
            if "addr" in args:
                text = (a.aw.ETC / (args[-1] + ".conf")).read_text()
                ip = text.split("Address = ")[1].split("/")[0]
                out = json.dumps([dict(addr_info=[dict(local=ip, prefixlen=24)])])
        elif args[0] == "awg":
            out = "sample"
            if args[1] == "show":
                out = (
                    (a.aw.ETC / (args[2] + ".conf"))
                    .read_text()
                    .split("ListenPort = ")[1]
                    .splitlines()[0]
                )
        if rc and kw.get("check", True):
            raise RuntimeError(args)
        return sp.CompletedProcess(args, rc, out)

    def test_add_31_after_2(self):
        self.add_both("awg2", "awg31")

    def test_add_2_after_31(self):
        self.add_both("awg31", "awg2")

    def add_both(self, first, second):
        with patch.object(a.sp, "run"):
            before = {p: p.read_bytes() for p in a.WG.rglob("*") if p.is_file()}
            one = c.plan(self.bundle, first, "vpn.example.org 25001 25002")
            self.assertIn("1.1.1.1,1.0.0.1", one["text"])
            self.assertIn("10.60.8.1", one["text"])
            a.install(one["awg"])
            for name in (".layer-branch", ".layer-rev"):
                p = a.aw.DEST / name
                before[p] = p.read_bytes()
            self.assertEqual(before[a.aw.DEST / ".layer-branch"], b"main\n")
            self.assertEqual(before[a.aw.DEST / ".layer-rev"], b"f" * 40 + b"\n")
            for hook in a.az_kmod.hooks():
                self.assertEqual(hook.is_file(), first == "awg2")
            for p in a.aw.ETC.glob("*.conf"):
                with p.open("a") as f:
                    f.write("[Peer]\nPublicKey = retained\n")
                before[p] = p.read_bytes()
            two = c.plan(self.bundle, second, "other.example.org")
            self.assertEqual(two["digest"], c.plan(self.bundle, second, two["value"])["digest"])
            a.install(two["awg"])
            for hook in a.az_kmod.hooks():
                self.assertEqual(hook.read_bytes(), a.az_kmod.hook_spec(hook)[0])
            self.assertTrue(all(p.read_bytes() == v for p, v in before.items()))
            state = a.aw.read_state(a.aw.ETC / "services.env")
            self.assertEqual((state["LAYER2"], state["LAYER3"]), ("1", "1"))
            self.assertNotEqual(state["AZ3_SUBNET"], state["AZ_SUBNET"])
            with self.assertRaises(ValueError):
                c.plan(self.bundle, first, "vpn.example.org")

    def test_first_component_without_bot_uses_private_state(self):
        dest = self.root / "opt/antizapret-awg"
        with (patch.object(a.aw, "DEST", dest), patch.object(a.sp, "run"),
              patch.object(a.component_bundle, "revision", return_value=None), patch.object(a.host_guard, "verify")):
            plan = c.plan(self.bundle, "awg2", "vpn.example.org")["awg"]
            self.assertFalse(dest.exists())
            a.install(plan)
            private = self.root / "var/lib/az-hub/state"
            self.assertEqual(a.az_paths.data(dest), private)
            self.assertIn("AWG_VER=2", (private / "install-state.env").read_text())
            self.assertFalse((dest / "install-state.env").exists())
            self.assertTrue((dest / "az_paths.py").is_file())
            self.assertTrue((dest / ".layer-branch").is_file())

    def test_external_panel_inventory_across_move_and_rollback(self):
        adapter = runpy.run_path(str(ROOT / "tests/netlab/adminpanel_paths.py"))
        profiles = adapter["profiles31"]
        code = self.root / "opt/antizapret-awg"
        code.mkdir(mode=0o700, parents=True)
        state = self.root / "var/lib/az-hub/state"
        protected = [self.root / p for p in ("root/antizapret/client.sh", "opt/AdminPanelAZ/adapter.py",
                                              "etc/amnezia/amneziawg/services.env")]
        for p in protected:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"untouched")
        services = ("antizapret3", "vpn3", "antizapret31", "vpn31")
        for svc in services:
            folder = code / "clients" / svc
            folder.mkdir(parents=True)
            conf = folder / f"{svc}-same-am.conf"
            conf.write_bytes(svc.encode())
            conf.chmod(0o600)
        (code / "expiry.tsv").write_bytes(b"old expiry")
        for base in (code, state, code):
            if base == state:
                a.az_paths.activate(code)
            elif a.az_paths.data(code) == state:
                a.az_paths.revert(code)
            self.assertEqual(adapter["data"](self.root), base)
            self.assertEqual((base / "expiry.tsv").read_bytes(), b"old expiry")
            for svc in services:
                expected = base / "clients" / svc / f"{svc}-same-am.conf"
                self.assertEqual(profiles(self.root, svc), [expected])
                self.assertEqual(expected.read_bytes(), svc.encode())
                self.assertEqual(expected.stat().st_mode & 0o777, 0o600)
            self.assertTrue(all(p.read_bytes() == b"untouched" for p in protected))
            self.assertFalse((code / "clients").is_symlink())
        with self.assertRaises(ValueError):
            profiles(self.root, "../vpn3")
        pending = code / ".state-transfer-v1"
        pending.touch()
        with self.assertRaises(ValueError):
            profiles(self.root, "vpn3")
        pending.unlink()
        (code / "clients/vpn3/vpn3-link-am.conf").symlink_to(protected[0])
        with self.assertRaises(ValueError):
            profiles(self.root, "vpn3")
        (code / ".state-v1").symlink_to(protected[0])
        with self.assertRaises(ValueError):
            profiles(self.root, "antizapret3")

    def test_lost_listener_undoes_new_component(self):
        plan = c.plan(self.bundle, "awg2", "vpn.example.org")["awg"]
        with patch.object(a.sp, "run"), patch.object(a.host_guard, "verify", side_effect=ValueError("ssh.socket")):
            with self.assertRaisesRegex(ValueError, "ssh.socket"):
                a.install(plan)
        self.assertFalse(self.active)
        self.assertFalse((a.aw.ETC / "services.env").exists())
        self.assertFalse((a.aw.DEST / ".layer-branch").exists())
        self.assertFalse((a.aw.DEST / ".layer-rev").exists())
        self.assertEqual((a.aw.DEST / ".hub-channel").read_text(), "main\n")
        self.assertFalse(list(a.aw.ETC.glob("*.conf")))

    def test_rollback_and_placeholders(self):
        path = a.aw.ETC / "services.env"
        original = "MODE=parallel\nLAYER2=0\nLAYER3=1\nAZ_IFACE=antizapret-awg\nVPN_IFACE=vpn-awg\n"
        path.write_text(original)
        (a.aw.ETC / "obfuscation3.env").write_text("AWG_RandomTrailers=on\n")
        self.inject_failure = True
        with patch.object(a.sp, "run"), self.assertRaisesRegex(RuntimeError, "second unit"):
            a.install(c.plan(self.bundle, "awg2", "vpn.example.org")["awg"])
        self.assertEqual(path.read_text(), original)
        self.assertFalse(any(hook.exists() for hook in a.az_kmod.hooks()))
        self.assertFalse(self.active)
        self.assertFalse(list(a.aw.ETC.glob("*.conf")))
        self.assertFalse((a.aw.ETC / "obfuscation.env").exists())

    def test_bundle_and_web_plans(self):
        self.bundle.write_bytes(component_bundle.build(ROOT))
        data = sp.check_output([sys.executable, "-IB", self.bundle], input=b'{"op":"status"}')
        self.assertIn("state", json.loads(data))
        c.BASE.write_text("https://example.org:8443/az")
        with (
            patch.object(c, "run", return_value='{"az":"a","vpn":"b","transit":"c","fake":"d"}') as cmd,
            patch.object(c, "free_tcp"),
            patch.object(c.shutil, "which", return_value=None),
            patch.object(c.platform, "machine", return_value="x86_64"),
        ):
            page = c.plan(self.bundle, "page", "")
            self.assertIn("--yes", page["commands"][0])
            self.assertIn("--plan", cmd.call_args.args[0])
            vl = c.plan(self.bundle, "vless", "entry.example.org 443")
            self.assertIn("https://example.org:8443/az", vl["commands"][0])
            self.assertNotIn("--plan", vl["commands"][0])
            opt = c.plan(self.bundle, "vless", "entry.example.org 443 --disconnect")
            self.assertEqual(opt["value"], "entry.example.org 443 --disconnect")
            self.assertEqual(opt["commands"][0].count("--disconnect"), 1)
            self.assertIn("--disconnect", cmd.call_args.args[0])
            self.assertNotIn("--disconnect", vl["commands"][0])
            self.assertNotEqual(opt["digest"], vl["digest"])
            self.assertIn("Предварительная", opt["text"])
            self.assertEqual(c.plan(self.bundle, "vless", opt["value"]), opt)
            for value in ("--disconnect", "entry.example.org --disconnect --disconnect"):
                with self.assertRaises(ValueError):
                    c.plan(self.bundle, "vless", value)
            c.STATE.touch()
            with self.assertRaises(ValueError):
                c.plan(self.bundle, "vless", opt["value"])
            with self.assertRaises(ValueError):
                c.plan(self.bundle, "vless", "entry.example.org")
            with self.assertRaises(ValueError):
                c.plan(self.bundle, "page", "attacker.example.org")
            with self.assertRaises(ValueError):
                c.plan(self.bundle, "awg2", "--help 22 23")

    def test_vless_console_build_choice_is_explicit(self):
        import az_console_components as cli
        for choice, planned in ((0, None), (1, "edge.example"), (2, "edge.example --disconnect")):
            with (self.subTest(choice=choice), patch("builtins.input", return_value="edge.example"),
                  patch.object(cli.ui, "choose", return_value=choice),
                  patch.object(cli.ui, "approve", return_value=False),
                  patch.object(cli, "call", return_value={"text": "preview"}) as call):
                cli.install(self.root, "vless", True)
                if planned:
                    call.assert_called_once_with(self.root, "plan", kind="vless", value=planned)
                else:
                    call.assert_not_called()
        with (patch("builtins.input", return_value="edge.example --DISCONNECT"),
              patch.object(cli.ui, "choose", return_value=1),
              patch.object(cli, "call") as call, self.assertRaises(ValueError)):
            cli.install(self.root, "vless", True)
        call.assert_not_called()

    def test_legacy_background_job_keeps_code_read_only(self):
        with patch.object(bot, "unit_active", return_value=False), patch.object(bot, "run") as run:
            bot.start_bg_unit("az-doall", ["bash", "doall.sh"], self.root / "job.log")
        command = run.call_args.args[0]
        self.assertIn("--property=ReadOnlyPaths=/opt/antizapret-awg", command)
        self.assertEqual(command[-3:], ["--", "bash", "doall.sh"])

    def test_component_units_have_bounded_rights(self):
        for kind in ("page", "home", "vless", "awg31", "awg2"):
            with self.subTest(kind=kind), patch.object(c, "active", return_value=False), patch.object(c.sp, "run") as run:
                c.STORE.mkdir(parents=True, exist_ok=True)
                c.start(self.bundle, dict(kind=kind, issued=int(time.time())))
                args = run.call_args.args[0]
                self.assertIn("--property=NoNewPrivileges=yes", args)
                self.assertIn("--property=PrivateTmp=yes", args)
                self.assertIn("--property=UMask=0077", args)
                caps, = [a.split("=", 2)[2].split() for a in args if a.startswith("--property=CapabilityBoundingSet=")]
                self.assertEqual("CAP_SYS_MODULE" in caps, kind == "awg2")
                self.assertEqual("CAP_SYS_ADMIN" in caps, kind not in ("page", "home"))
                self.assertNotIn("CAP_SYS_PTRACE", caps)
                self.assertNotIn("CAP_SYS_BOOT", caps)
                self.assertEqual("--property=ProtectKernelModules=yes" in args, kind != "awg2")
        with patch.object(c.sp, "run") as run:
            for kind in ("update", "base", "restore", "--property=CAP_SYS_ADMIN"):
                with self.assertRaises(ValueError):
                    c.start(self.bundle, dict(kind=kind, issued=int(time.time())))
            run.assert_not_called()

    def test_stale_and_concurrent(self):
        plan = c.request(self.bundle, dict(op="plan", kind="awg2", value="vpn.example.org"))
        request = dict(plan, issued=int(time.time()), op="start")
        with patch.object(c, "active", return_value=True), self.assertRaises(ValueError):
            c.request(self.bundle, request)
        with patch.object(c, "active", return_value=False), patch.object(c.sp, "run") as run:
            with self.assertRaises(ValueError):
                c.request(self.bundle, dict(request, issued=0))
            run.assert_not_called()
            job = c.request(self.bundle, request)["job"]
            self.assertIn("--collect", run.call_args.args[0])
        self.bundle.write_bytes(b"changed")
        with (
            patch.object(a, "install") as install,
            patch("traceback.print_exc"),
            self.assertRaises(ValueError),
        ):
            c.worker(self.bundle, job)
        install.assert_not_called()
        self.assertEqual(c.request(self.bundle, dict(op="status"))["state"], "error")

    def test_existing_page_switch_checks_revision_and_preserves_every_other_field(self):
        data = dict(enabled=True, managed=True, base="https://example.org/connect", extra=123)
        c.PAGE.write_text(json.dumps(data))
        def switch(**args):
            return c.request(self.bundle,dict(op="issuance",**args))
        old = switch()
        with patch.object(c,"active",return_value=False), patch.object(c,"run") as run:
            switch(enabled=False,revision=old["revision"])
            run.assert_not_called()
            self.assertEqual(json.loads(c.PAGE.read_bytes()),dict(data,enabled=False))
            with self.assertRaises(c.Refused):
                switch(enabled=True,revision=old["revision"])
            current=switch()
            with patch.object(c,"active",return_value=True), self.assertRaises(c.Refused):
                switch(enabled=True,revision=current["revision"])
            run.side_effect = c.Refused("Нет службы")
            with self.assertRaises(c.Refused):
                switch(enabled=True,revision=current["revision"])
            self.assertFalse(switch()["enabled"])
            run.side_effect = None
            switch(enabled=True,revision=current["revision"])
            self.assertEqual(json.loads(c.PAGE.read_bytes()),data)

    def test_appearance(self):
        cfg = self.root / "appearance.json"
        home = self.root / "public.html"
        (self.root / "page_style.py").touch()
        (self.root / "page.json").write_text('{"managed":true,"base":"https://example.org/connect"}')
        with patch.multiple(page_style, CONFIG=cfg, HOME=home):

            def change(**kw):
                return c.request(self.bundle, dict(op="appearance", **kw))

            rev = change()["revision"]
            for bad in ("<svg/>", "javascript:alert(1)", "a"*100001, "YWJj"):
                with self.assertRaises(ValueError):
                    change(key="icon", value=bad, apply=True, revision=rev)
            self.assertFalse(change()["settings"]["icon"])
            self.assertFalse(change()["settings"]["public"])
            with self.assertRaises(ValueError):
                change(key="accent", value="#abc;url(x)")
            change(key="heading", value="private", revision=rev, apply=True)
            with self.assertRaises(ValueError):
                change(key="public", value=True, revision=rev, apply=True)
            self.assertFalse(home.exists())
            unlink = type(home).unlink

            def refuse_home(path, *args, **kwargs):
                if path == home:
                    raise OSError("read-only public directory")
                return unlink(path, *args, **kwargs)

            with patch.object(type(home), "unlink", refuse_home):
                change(key="heading", value="changed", revision=change()["revision"], apply=True)
            self.assertEqual(change()["settings"]["heading"], "changed")
            rendered = page_style.decorate(
                "<title>Old</title>", {}, dict(page_style.read(), tab="</title><script>@NONCE@")
            )
            self.assertNotIn("<script>", rendered)
            self.assertNotIn("@NONCE@", rendered)
            cfg.write_text("broken")
            self.assertEqual(page_style.for_request(), page_style.DEFAULT)

    def test_public_sites(self):
        cfg = self.root / "appearance.json"
        home = self.root / "public.html"
        (self.root / "page_style.py").touch()
        (self.root / "page.json").write_text('{"managed":false,"base":"https://example.org/connect"}')
        with patch.multiple(page_style, CONFIG=cfg, HOME=home):
            def apply(key, value):
                return page_style.action(dict(key=key, value=value, apply=True,
                                              revision=page_style.revision(page_style.read())))

            for key in ("site", "welcome", "message"):
                with self.assertRaises(ValueError):
                    apply(key, "home.html")
            seen = set()
            for site in page_style.SITES:
                cfg.unlink(missing_ok=True)
                with patch.object(page_style.secrets, "choice", return_value=site) as choose:
                    page_style.action(dict(key="public", value=True))
                    choose.assert_not_called()
                    apply("public", True)
                    content = home.read_bytes()
                    seen.add(content)
                    self.assertEqual(content.count(b"<details>"), 3)
                    self.assertIn(b'width=device-width', content)
                    self.assertIn(b":focus-visible", content)
                    # Local SVG paint servers (url(#sky1)) are part of the document.
                    self.assertNotRegex(content.lower(), rb"<(?:script|iframe|form|object|embed)\b|\bsrc\s*=|@import")
                    self.assertNotRegex(content.lower(), rb"/(?:connect|az)/|vless://|vpn://|tg://")
                    links = re.findall(rb"""\bhref\s*=\s*["']([^"']*)["']""", content, re.I)
                    self.assertIn(b"/favicon.svg", links)
                    icon = self.root / "public-icon.svg"
                    self.assertTrue(icon.read_bytes().startswith(b"<svg "))
                    articles = {link for link in links if link.startswith(b"/read/")}
                    self.assertEqual(len(articles), 3)
                    pages = list(self.root.glob("public-*.html"))
                    self.assertEqual(len(pages), 4)
                    for link in articles | {b"/read/404"}:
                        doc = (self.root / ("public-" + link.decode().split("/")[-1] + ".html")).read_bytes()
                        self.assertIn(b'<a href="/">', doc)
                        self.assertIn(b'role="img"', doc)
                        self.assertNotRegex(doc.lower(), rb"<(?:script|iframe|form|object|embed)\b|\bsrc\s*=|@import")
                        refs = set(re.findall(rb'href="([^"]+)"', doc))
                        self.assertEqual(refs, (articles - {link}) | {b"/", b"#top", b"/favicon.svg"})
                    anchors = [l for l in links if l not in articles and l != b"/favicon.svg"]
                    for anchor in anchors + re.findall(rb'url\s*\(([^)]*)\)', content, re.I):
                        self.assertTrue(anchor.startswith(b"#"))
                        self.assertIn(b'id="' + anchor[1:] + b'"', content)
                    apply("accent", "#abc123")
                    apply("heading", "Private")
                    apply("reset", False)
                    self.assertEqual(home.read_bytes(), content)
                    with patch.object(type(home), "unlink", side_effect=OSError("read-only")), self.assertRaises(OSError):
                        apply("public", False)
                    self.assertTrue(page_style.read()["public"])
                    self.assertEqual(home.read_bytes(), content)
                    apply("public", False)
                    self.assertFalse(home.exists())
                    self.assertFalse(any(page.exists() for page in [icon, *pages]))
                    apply("public", True)
                    self.assertEqual(home.read_bytes(), content)
                    choose.assert_called_once_with(page_style.SITES)
            self.assertEqual(len(seen), len(page_style.SITES))
            cfg.write_text('{"heading":"Old","public":true,"welcome":"Old title","message":"Old text"}')
            self.assertEqual(page_style.read()["heading"], "Old")
            self.assertEqual(page_style.read()["site"], "home.html")

    def test_icon_owner_preview_before_write(self):
        async def exercise():
            user = SimpleNamespace(id=42, type="private")
            photo = SimpleNamespace(file_id="file", file_size=10)
            msg = SimpleNamespace(chat=user, from_user=user, photo=[photo], document=None,
                                  answer=AsyncMock(), answer_photo=AsyncMock())
            state = AsyncMock()
            state.get_data.return_value = dict(style_field="icon")
            async def download(file_id, destination, timeout):
                destination.write(b"image")
            with patch.object(bot.bot, "download", create=True, new=AsyncMock(side_effect=download)) as fetch, \
                 patch.object(bot, "component_call", AsyncMock(return_value=dict(icon="cG5n"))) as call, \
                 patch.object(bot.page_appearance.Appearance, "plan", AsyncMock()) as plan:
                msg.from_user = SimpleNamespace(id=43)
                await bot.style_icon(msg, state)
                fetch.assert_not_called()
                msg.from_user = user
                photo.file_size = 6000000
                await bot.style_icon(msg, state)
                fetch.assert_not_called()
                photo.file_size = 10
                for msg.photo, msg.document in (([photo], None), (None, photo)):
                    await bot.style_icon(msg, state)
                    call.assert_awaited_with("icon", value="aW1hZ2U=")
                    plan.assert_awaited_with(msg, state, "icon", "cG5n")
                self.assertEqual(msg.answer_photo.await_count, 2)
        asyncio.run(exercise())

    def test_back_during_icon_processing_preserves_next_prompt(self):
        async def exercise():
            owner = SimpleNamespace(id=42, type="private")
            msg = SimpleNamespace(chat=owner, from_user=owner, photo=None,
                                  document=SimpleNamespace(file_id="file", file_size=5),
                                  answer=AsyncMock(), answer_photo=AsyncMock())
            cb = SimpleNamespace(message=msg, from_user=owner, answer=AsyncMock())
            state = AsyncMock()
            data = {}
            state.clear.side_effect = data.clear
            state.get_data.side_effect = data.copy
            state.update_data.side_effect = lambda **kw: data.update(kw)
            started, release = asyncio.Event(), asyncio.Event()

            async def component(op, **params):
                if op == "icon":
                    started.set()
                    await release.wait()
                    return dict(icon="cG5n")
                self.assertEqual((op, params), ("appearance", {}))
                return dict(settings=page_style.DEFAULT)

            with (patch.object(bot, "component_call", side_effect=component),
                  patch.object(bot.bot, "download", create=True, new=AsyncMock()),
                  patch.object(bot, "show", AsyncMock()) as display):
                cb.data = "style:icon"
                await bot.on_cb(cb, state)
                first = data["upload"]
                upload = asyncio.create_task(bot.style_icon(msg, state))
                try:
                    await asyncio.wait_for(started.wait(), 2)
                    cb.data = display.await_args.args[2].inline_keyboard[-1][0].callback_data
                    self.assertEqual(cb.data, "style:menu")
                    await bot.on_cb(cb, state)
                    cb.data = "style:icon"
                    await bot.on_cb(cb, state)
                    self.assertNotEqual(data["upload"], first)
                finally:
                    release.set()
                    await upload
                msg.answer_photo.assert_not_awaited()
                msg.answer.assert_not_awaited()
                self.assertEqual(data["style_field"], "icon")
                self.assertNotIn("style_pending", data)
        asyncio.run(exercise())

    def test_stock_lists_edits_are_serialized_and_read_errors_keep_file(self):
        async def exercise():
            az = bot.antizapret_settings
            path = self.root / "include-hosts.txt"
            path.write_text("first\nold\n")
            with (patch.object(az, "CONFIG", self.root),
                  patch.object(bot, "show", AsyncMock()) as show,
                  patch.object(bot, "standalone_vless", return_value=False),
                  patch.object(bot, "_azcfg_edit", {}),
                  patch.object(bot, "start_bg_unit") as start):
                async def click(uid, action):
                    user = SimpleNamespace(id=uid, type="private")
                    msg = SimpleNamespace(chat=user, from_user=user, answer=AsyncMock())
                    cb = SimpleNamespace(message=msg, from_user=user, data=action, answer=AsyncMock())
                    await bot.on_cb(cb, AsyncMock())
                    return msg

                async def add(uid, text):
                    msg = await click(uid, "azcfg:add:include-hosts")
                    msg.text = text
                    await bot.on_azcfg_input(msg, AsyncMock())
                    return msg.answer.await_args.args[0]

                await asyncio.gather(add(42, "alpha\n-old"), add(43, "beta\nfirst"))
                self.assertCountEqual(path.read_text().splitlines(), ["first", "alpha", "beta"])
                before = path.read_bytes()
                with patch.object(Path, "read_text", side_effect=PermissionError("read failed")):
                    self.assertIn("Не удалось записать", await add(42, "new"))
                self.assertEqual(path.read_bytes(), before)
                await click(42, "azcfg:add:include-hosts")
                await click(42, "azcfg:menu")
                self.assertNotIn(42, bot._azcfg_edit)
                self.assertEqual(show.await_args.args[2].inline_keyboard[-1][0].callback_data, "component:list")
                await click(42, "azcfg:clear:unknown")
                self.assertFalse((self.root / "unknown.txt").exists())
                await click(42, "azcfg:edit:include-hosts")
                self.assertIn("alpha", show.await_args.args[1])
                async def prompt():
                    await click(42, "azcfg:clear:include-hosts")
                    self.assertIn("include-hosts.txt", show.await_args.args[1])
                    self.assertIn(str(len(path.read_bytes().splitlines())), show.await_args.args[1])
                    return show.await_args.args[2].inline_keyboard[0][0].callback_data

                key = await prompt()
                self.assertEqual(path.read_bytes(), before)
                self.assertFalse(bot.requires_manager(key))
                await click(43, key)
                self.assertEqual(path.read_bytes(), before)
                await click(42, "azcfg:edit:include-hosts")
                await click(42, key)
                self.assertEqual(path.read_bytes(), before)
                key = await prompt()
                await add(43, "other")
                changed = path.read_bytes()
                await click(42, key)
                self.assertEqual(path.read_bytes(), changed)
                key = await prompt()
                with patch.object(az.time, "monotonic", return_value=time.monotonic() + 121):
                    await click(42, key)
                self.assertEqual(path.read_bytes(), changed)
                key = await prompt()
                with patch.object(az.os, "replace", side_effect=OSError("disk full")):
                    await click(42, key)
                self.assertEqual(path.read_bytes(), changed)
                self.assertFalse(list(self.root.glob(".az-list-*")))
                key = await prompt()
                with patch.object(bot, "is_admin", side_effect=[True, True, False]):
                    await click(42, key)
                self.assertEqual(path.read_bytes(), changed)
                path.chmod(0o640)
                key = await prompt()
                await click(42, key)
                self.assertEqual(path.read_bytes(), b"")
                self.assertEqual(path.stat().st_mode & 0o777, 0o640)
                path.write_bytes(changed)
                await click(42, key)
                self.assertEqual(path.read_bytes(), changed)
                start.assert_not_called()
        asyncio.run(exercise())

    def test_openvpn_component_navigation_and_stale_buttons(self):
        async def exercise():
            user = SimpleNamespace(id=43, type="private")
            cb = SimpleNamespace(message=SimpleNamespace(chat=user), from_user=user, answer=AsyncMock())
            state = AsyncMock()

            async def click(action):
                cb.data = action
                show.reset_mock()
                await bot.on_cb(cb, state)
                return [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]

            with (patch.object(bot, "show", AsyncMock()) as show,
                  patch.object(bot, "standalone_vless", return_value=False) as standalone,
                  patch.object(bot, "has_openvpn", return_value=True) as installed,
                  patch.object(bot, "start_bg_unit", return_value=(0, "", "")) as start,
                  patch.object(bot, "unit_active", return_value=False),
                  patch.object(bot, "log_tail", return_value="")):
                self.assertEqual(await click("component:list"), ["azcfg:menu","menu:main"])
                for key in ("include-warp-hosts", "exclude-warp-hosts"):
                    with patch("antizapret_settings.CONFIG", self.root):
                        self.assertEqual(await click("azcfg:edit:"+key),
                                         ["azcfg:add:"+key,"azcfg:clear:"+key,"azcfg:menu"])
                self.assertEqual(await click("azcfg:doall"), ["azcfg:menu"])
                start.reset_mock()
                for action in ("azcfg:openvpn", "azcfg:patchset:0", "azcfg:dcoset:y", "upd:doall"):
                    cb.data = action
                    show.reset_mock()
                    await bot.on_cb(cb, state)
                    show.assert_not_awaited()
                start.assert_not_called()
                user.id = 42
                self.assertIn("azcfg:openvpn", await click("component:list"))
                self.assertEqual(await click("azcfg:menu"), [
                    "azcfg:edit:include-hosts", "azcfg:edit:exclude-hosts",
                    "azcfg:edit:include-ips", "azcfg:edit:include-warp-hosts",
                    "azcfg:edit:exclude-warp-hosts", "azcfg:doall", "component:list"])
                self.assertEqual(await click("azcfg:openvpn"), [
                    "azcfg:patch", "azcfg:dco", "component:list"])
                for action, parent in (("azcfg:doall", "azcfg:menu"), ("upd:doall", "upd:menu")):
                    for code in (0, 1):
                        start.return_value = (code, "", "error")
                        self.assertEqual(await click(action), [parent])
                        self.assertEqual(start.call_args.args[:2], ("az-doall", ["bash", bot.DOALL_SH]))
                for op, value in (("patch", "1"), ("dco", "y")):
                    actions = await click("azcfg:" + op)
                    self.assertEqual(actions[-1], "azcfg:openvpn")
                    action = f"azcfg:{op}set:{value}"
                    self.assertIn(action, actions)
                    start.return_value = (0, "", "")
                    self.assertEqual(await click(action), ["azcfg:openvpn"])
                    start.return_value = (1, "", "error")
                    self.assertEqual(await click(action), ["azcfg:openvpn"])
                installed.return_value = False
                start.reset_mock()
                self.assertNotIn("azcfg:openvpn", await click("component:list"))
                for stale in ("azcfg:openvpn", "azcfg:patchset:0", "azcfg:dcoset:n"):
                    self.assertEqual(await click(stale), ["component:list"])
                start.assert_not_called()
                installed.return_value = True
                standalone.return_value = True
                self.assertNotIn("azcfg:openvpn", await click("component:list"))

        asyncio.run(exercise())

    def test_owner_confirm_once_and_navigation(self):
        async def exercise():
            owner = SimpleNamespace(id=42, type="private")
            cb = SimpleNamespace(
                message=SimpleNamespace(chat=owner), from_user=owner, answer=AsyncMock()
            )
            async def click(action):
                cb.data = action
                return await bot.on_cb(cb, state)

            state = AsyncMock()
            data = {}
            state.clear.side_effect = data.clear
            state.get_data.side_effect = lambda: dict(data)
            state.update_data.side_effect = lambda **kw: data.update(kw)
            with (
                patch.object(bot, "show", AsyncMock()) as show,
                patch.object(bot, "component_bundle", return_value=self.bundle),
                patch.object(bot, "VLESS", str(self.root / "missing-vless")),
                patch.object(bot, "component_call", AsyncMock()) as call,
                patch.object(bot, "standalone_vless", return_value=False),
                patch.object(bot, "run", return_value=(0, "ok", "")),
            ):
                call.return_value = dict(
                    settings=page_style.DEFAULT, revision="old", managed=True, root="/"
                )
                cb.message.answer = AsyncMock()
                with patch.object(bot.bot_components, "home_installed", return_value=False):
                    self.assertIn("home", bot.component_inventory().missing())
                with patch.object(bot.bot_components, "home_installed", return_value=True):
                    self.assertNotIn("home", bot.component_inventory().missing())
                    self.assertIn(("🏠 Заглушка", "component:home"), bot.component_inventory().buttons())
                for enabled, target in [(False, "style:on"), (True, "style:off")]:
                    call.return_value["settings"] = dict(page_style.DEFAULT, public=enabled)
                    with patch.object(bot.bot_components, "home_installed", return_value=True):
                        await click("component:home")
                    buttons = show.await_args.args[2].inline_keyboard
                    self.assertEqual(buttons[0][0].callback_data, target)
                    self.assertEqual(buttons[-1][0].callback_data, "component:list")
                call.return_value["settings"] = page_style.DEFAULT
                call.reset_mock()
                await bot.appearance_panel().action(cb, state, "on")
                self.assertFalse(call.await_args.kwargs.get("apply"))
                key = "save:" + data["style_pending"][0]
                cb.from_user = SimpleNamespace(id=43)
                await bot.appearance_panel().action(cb, state, key)
                self.assertEqual(call.await_count, 1)
                cb.from_user = owner
                await bot.appearance_panel().action(cb, state, key)
                call.assert_any_await(
                    "appearance", key="public", value=True, revision="old", apply=True
                )
                self.assertEqual(call.await_count, 2)
                await bot.appearance_panel().action(cb, state, key)
                self.assertEqual(call.await_count, 2)
                call.reset_mock()
                call.side_effect = [
                    dict(kind="vless", value="example.org --disconnect", digest="sha", text="plan"),
                    dict(job="id"),
                    dict(state="running", message="running"),
                    dict(state="ok", message="ok"),
                ]
                await click("component:list")
                buttons = [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]
                self.assertIn("component:add:vless", buttons)
                self.assertIn("component:status", buttons)
                await click("component:add:vless")
                buttons = [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]
                self.assertEqual(buttons, ["component:xray:stable", "component:xray:selective", "component:list"])
                await click("component:xray:stable")
                self.assertFalse(data["component_selective"])
                self.assertEqual(show.await_args.args[2].inline_keyboard[-1][0].callback_data, "component:add:vless")
                cb.message.from_user = owner
                cb.message.text = "example.org --DISCONNECT"
                await bot.component_input(cb.message, state)
                call.assert_not_awaited()
                await click("component:add:vless")
                await click("component:xray:selective")
                state.set_state.assert_awaited_with(bot.Flow.component_input)
                cb.message.text = "example.org"
                await bot.component_input(cb.message, state)
                call.assert_awaited_once_with("plan", kind="vless", value="example.org --disconnect")
                action = "component:apply:" + data["component_pending"][0]
                cb.from_user = cb.message.chat = SimpleNamespace(id=43, type="private")
                await click(action)
                self.assertEqual(call.await_count, 1)
                cb.from_user = cb.message.chat = owner
                await click(action)
                buttons = [x for row in show.await_args.args[2].inline_keyboard for x in row]
                self.assertEqual([x.callback_data for x in buttons if "Назад" in x.text], ["component:list"])
                self.assertIn("running", show.await_args.args[1])
                await click(next(x.callback_data for x in buttons if x.callback_data == "component:status"))
                self.assertIn("✅ ok", show.await_args.args[1])
                back_row = show.await_args.args[2].inline_keyboard[-1]
                await click(back_row[0].callback_data)
                self.assertIn("Компоненты", show.await_args.args[1])
                self.assertEqual(show.await_args.args[2].inline_keyboard[-1][0].callback_data, "menu:main")
                await click(action)
                self.assertIn("устарело", show.await_args.args[1])
                self.assertEqual([x.args[0] for x in call.await_args_list], ["plan", "start", "status", "status"])
                for key, home in (
                    ("obf:show", "component:2"),
                    ("obf:show:3", "component:3"),
                    ("reconf:preset:2", "component:2"),
                    ("reconf3:preset", "component:3"),
                ):
                    cb.data = key
                    await bot.on_cb(cb, state)
                    self.assertEqual(show.await_args.args[2].inline_keyboard[-1][0].callback_data, home)

        asyncio.run(exercise())


class MTProxyL(unittest.IsolatedAsyncioTestCase):
    target = "component:mtproxyl"
    plan = target + ":plan"
    ticket = "ab" * 32

    async def test_selfmask_blocked_preview_can_only_refresh_or_go_back(self):
        site = self.target + ":site"
        self.exchange.return_value = dict(text="Переключение недоступно", mode="", button="Обновить статус")
        for _ in range(2):
            buttons = await self.click(site)
            self.assertEqual(buttons, {"Обновить статус":site, "⬅️ Назад":self.target})
            self.assertEqual(self.exchange.call_args.args[1],dict(op="mt_selfmask",actor=42,mode="",confirm=""))

    async def test_selfmask_single_switch_preview_apply_and_return(self):
        site = self.target + ":site"
        self.exchange.return_value = dict(text="Docker", state="managed", can_adopt=False)
        self.assertIn(site, (await self.click(self.target)).values())
        for mode, label in (("on", "Включить Selfmask"), ("off", "Выключить Selfmask")):
            self.exchange.return_value = dict(text="Selfmask", mode=mode, button=label)
            buttons = await self.click(site)
            self.assertEqual(buttons, {"⬅️ Назад": self.target, label: site + ":" + mode})
            self.exchange.return_value = dict(text="Сменится домен", confirm=self.ticket)
            plan = await self.click(buttons[label])
            self.assertEqual(plan["Отмена"], site)
            self.assertFalse(await self.click(plan["Подтвердить"], 43))
            self.assertLessEqual(len(plan["Подтвердить"].encode()), 64)
            self.exchange.return_value = dict(text="Готово")
            done = await self.click(plan["Подтвердить"])
            self.assertEqual(done["⬅️ Назад"], self.target)
            self.assertEqual(self.exchange.call_args.args[1], dict(op="mt_selfmask", actor=42,
                             mode=mode, confirm=self.ticket))
            self.exchange.reset_mock()
            await self.click(plan["Подтвердить"])
            self.exchange.assert_not_called()
            self.assertIn("устарело", self.text)
        await self.click(site + ":home-stars")
        self.exchange.assert_not_called()
        self.assertIn("устарела", self.text)

    def setUp(self):
        self.features = dict(standalone=False, awg2=False, third_version="", parallel31=False, vless=False,
                             hub=True, page=False, page_configured=False, home=False, wireguard=False, openvpn=False,
                             bundle=True, role_owner=42, delegates=[44], mtproxyl=True)
        self.enterContext(patch.dict(os.environ, AZ_HUB_BOT_ISOLATED="1"))
        self.show = AsyncMock()
        self.enterContext(patch.multiple(bot, ADMINS={42, 43, 44}, OWNER=42, show=self.show))
        self.enterContext(patch.object(bot.registry_reader, "features", return_value=self.features))
        self.actor = self.enterContext(patch.object(bot.bot_admins, "request_actor", return_value=42))
        self.exchange = self.enterContext(patch.object(bot.registry_reader, "exchange"))
        self.state, self.data = AsyncMock(), {}
        self.state.get_data.side_effect = self.data.copy
        self.state.update_data.side_effect = lambda **kw: self.data.update(kw)
        self.state.clear.side_effect = self.data.clear

    async def click(self, action, uid=42, chat_type="private"):
        user = SimpleNamespace(id=uid, type=chat_type)
        cb = SimpleNamespace(message=SimpleNamespace(chat=user), from_user=user, answer=AsyncMock(), data=action)
        self.actor.return_value = uid
        self.show.reset_mock()
        await bot.on_cb(cb, self.state)
        if not self.show.await_count:
            return {}
        _, self.text, markup = self.show.await_args.args
        return {b.text: b.callback_data for row in markup.inline_keyboard for b in row}

    async def preview(self):
        self.exchange.return_value = dict(text="План <проверить>", confirm=self.ticket, approval="12" * 8)
        buttons = await self.click(self.plan)
        self.assertIn("План &lt;проверить&gt;", self.text)
        self.assertIn("az-hub --approval " + "12" * 8, self.text)
        self.assertNotIn("12" * 8, str(buttons))
        self.assertNotIn(self.ticket, self.text + str(buttons))
        self.assertEqual(buttons["Отмена"], self.target)
        self.assertLessEqual(len(buttons["Подтвердить"].encode()), 64)
        return buttons["Подтвердить"]

    async def test_ingress_owner_preview_and_expired_keyboard(self):
        target = "component:ingress"
        self.assertEqual((await self.click("component:list"))["🛡 Ретранслятор и антисканер"], target)
        for uid in (43, 44):
            self.assertNotIn(target, str(await self.click("component:list", uid)))
            self.assertFalse(await self.click(target, uid))
        self.exchange.return_value = dict(lines=["Антисканер"], choices=[["watch","Включить"]])
        buttons = await self.click(target)
        self.exchange.return_value = dict(lines=["План <проверить>"], confirm="c"*64)
        preview = await self.click(buttons["Включить"])
        self.assertNotIn("c"*64, str(preview))
        self.assertIn("План &lt;проверить&gt;", self.text)
        self.exchange.return_value = dict(lines=["Готово"])
        await self.click(preview["Подтвердить"])
        self.assertIn("Готово", self.text)
        self.exchange.reset_mock()
        await self.click(preview["Подтвердить"])
        self.exchange.assert_not_called()
        self.assertIn("устарел", self.text)

    async def test_ingress_ports_are_a_read_only_screen(self):
        target = "component:ingress"
        self.exchange.return_value = dict(lines=["Параметры nginx-stream", "--ports 'udp:51443'"], choices=[])
        buttons = await self.click(target + ":ports")
        self.assertEqual(buttons, {"⬅️ Назад":target})
        self.assertIn("udp:51443", self.text)
        self.assertNotIn("Подтвердить", self.text)

    async def test_ingress_typed_relay_cancel_keeps_ticket_out_of_telegram(self):
        target = "component:ingress"
        await self.click(target + ":relay")
        user = SimpleNamespace(id=42, type="private")
        message = SimpleNamespace(chat=user, from_user=user, text="192.0.2.33", answer=AsyncMock())
        self.exchange.return_value = dict(lines=["Порты"], confirm="c"*64)
        await bot.component_input(message, self.state)
        self.assertIn("Порты", message.answer.await_args.args[0])
        buttons = message.answer.await_args.kwargs["reply_markup"].inline_keyboard
        apply = buttons[0][0].callback_data
        self.assertNotIn("192.0.2.33", apply)
        self.assertNotIn("c"*64, apply)
        self.exchange.return_value = dict(lines=["Настройки"], choices=[])
        await self.click(buttons[1][0].callback_data)
        self.exchange.reset_mock()
        await self.click(apply)
        self.exchange.assert_not_called()
        self.assertIn("устарел", self.text)

    async def test_roles_inventory_and_legacy_bot(self):
        for uid in (42, 44):
            self.assertEqual((await self.click("component:list", uid))["✈️ MTProxyL"], self.target)
        self.assertNotIn(self.target, (await self.click("component:list", 43)).values())
        for action in (self.target, self.plan, self.target + ":apply:old"):
            self.assertFalse(await self.click(action, 43))
            self.assertFalse(await self.click(action, 42, "group"))
        self.features.pop("mtproxyl")
        self.assertNotIn("MTProxyL", str(await self.click("component:list")))
        self.assertEqual((await self.click(self.target))["⬅️ Назад"], "component:list")
        with patch.dict(os.environ, AZ_HUB_BOT_ISOLATED="0"), patch.object(bot.bot_components, "call_installer") as local:
            self.assertFalse(await self.click(self.target))
            with self.assertRaises(bot.registry_reader.Restricted):
                await bot.component_call("adopt_mtproxyl", confirm="")
            local.assert_not_called()
        self.exchange.assert_not_called()

    async def test_status_and_confirm_once(self):
        for mode in ("absent", "blocked", "changed", "managed", "external"):
            allowed = mode in ("external", "changed")
            self.exchange.return_value = dict(state=mode, text="Прокси & Telegram", can_adopt=allowed)
            buttons = await self.click(self.target, 44)
            self.assertEqual(self.exchange.call_args.args[:2],
                             (bot.registry_reader.COMPONENT_SOCKET, dict(actor=44, op="mtproxyl")))
            self.assertIn("Прокси &amp; Telegram", self.text)
            self.assertEqual(self.plan in buttons.values(), allowed)
            self.assertEqual(buttons["⬅️ Назад"], "component:list")
            self.assertEqual(buttons["🔄 Обновить статус"], self.target)
            self.assertFalse(any("Установить" in label for label in buttons))
        self.assertEqual(buttons["Подключить к AZ Hub"], self.plan)
        action = await self.preview()
        self.assertEqual(self.exchange.call_args.args[1], dict(actor=42, op="adopt_mtproxyl", confirm=""))
        self.exchange.reset_mock()
        self.assertFalse(await self.click(action, 43))
        self.exchange.return_value = dict(state="managed", text="Подключён", can_adopt=False)
        self.assertNotIn(self.plan, (await self.click(action)).values())
        self.assertIn("Подключён", self.text)
        await self.click(action)
        self.assertIn("устарело", self.text)
        self.assertEqual(self.exchange.call_count, 1)
        self.assertEqual(self.exchange.call_args.args[1], dict(actor=42, op="adopt_mtproxyl", confirm=self.ticket))

    async def test_back_expiry_and_stale_preview(self):
        for destination in (self.target, "component:list"):
            action = await self.preview()
            self.exchange.return_value = dict(state="external", text="Прокси", can_adopt=True)
            await self.click(destination)
            self.exchange.reset_mock()
            await self.click(action)
            self.exchange.assert_not_called()
        action = await self.preview()
        self.exchange.reset_mock()
        with patch.object(bot.bot_components.time, "monotonic", return_value=time.monotonic() + 121):
            await self.click(action)
        self.exchange.assert_not_called()

        async def late_preview(*args, **kwargs):
            await self.click("component:list")
            return dict(text="План", confirm=self.ticket)

        with patch.object(bot, "component_call", side_effect=late_preview):
            await self.click(self.plan)
        self.assertIn("Компоненты", self.text)
        self.assertNotIn("mtproxyl_pending", self.data)

    async def test_double_click_while_worker_is_busy(self):
        action = await self.preview()

        async def apply(op, **params):
            self.assertFalse(await self.click(action))
            return dict(text="Подключён", state="managed", can_adopt=False)

        with patch.object(bot, "component_call", side_effect=apply) as call:
            await self.click(action)
        call.assert_awaited_once_with("adopt_mtproxyl", confirm=self.ticket)
        self.assertIn("Подключён", self.text)
        self.assertNotIn(self.ticket, str(self.data))

    async def test_invalid_ticket_and_worker_failure(self):
        self.exchange.return_value = dict(text="План", confirm="")
        self.assertNotIn("Подтвердить", await self.click(self.plan))
        self.assertNotIn("mtproxyl_pending", self.data)
        self.exchange.return_value = dict(error="validation", message="Изменился <порт>")
        self.assertNotIn("Подтвердить", await self.click(self.plan))
        self.assertIn("Изменился &lt;порт&gt;", self.text)
        self.exchange.side_effect = OSError("private")
        with patch.object(bot.bot_components, "call_installer") as local:
            self.assertEqual((await self.click(self.target))["🔄 Обновить статус"], self.target)
            self.assertNotIn("private", self.text)
            local.assert_not_called()


if __name__ == "__main__":
    unittest.main()
