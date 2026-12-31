"""Exercise the public contact through the page, management bundle, bot worker and CLI."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import test_bot_components as fixture
import az_bot_delivery as delivery
import az_console_components as cli
import page_appearance
import page_style


class Support(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.root / "etc/az-hub/appearance.json"
        self.config.parent.mkdir(mode=0o700, parents=True)
        self.support = self.config.with_name("support-url")
        self.page = self.config.with_name("page.json")
        self.page.write_text('{"base":"https://example.org/connect","enabled":true}')
        self.config.write_text('{"heading":"Private"}')
        self.home = self.root / "public.html"
        self.home.write_text("unchanged")
        (self.root / "page_style.py").touch()
        self.enterContext(patch.multiple(page_style, CONFIG=self.config, HOME=self.home))
        self.untouched = {p:p.read_bytes() for p in (self.config, self.home, self.page)}
        (self.root / "run").mkdir()
        base = self.root / delivery.CODE
        base.mkdir(parents=True)
        for name, value in (("bot.env", "AWG_BOT_ADMINS=42,43,44\n"),
                            (".bot-superadmins.json", '{"owner":42,"ids":[44]}')):
            (base / name).write_text(value)
            (base / name).chmod(0o600)
        self.bundle = base / "components.pyz"
        self.bundle.touch()

    def tearDown(self):
        for path, content in self.untouched.items():
            self.assertEqual(path.read_bytes(), content)

    def call(self, value="", **params):
        return fixture.c.request(self.bundle, dict(op="appearance", key="support", value=value, **params))

    def test_existing_link_and_edit_conflict(self):
        self.support.write_text("https://old.example.org/help\n")
        self.assertEqual(page_style.for_request()["support"], self.call()["support"])
        plan = self.call("@helpdesk")
        self.assertEqual(plan["support"], "https://t.me/helpdesk")
        self.assertEqual(plan["previous"], self.call()["support"])
        self.support.write_text("https://new.example.org/\n")
        with self.assertRaisesRegex(ValueError, "изменились"):
            self.call("@helpdesk", revision=plan["revision"], apply=True)
        self.assertEqual(page_style.for_request()["support"], "https://new.example.org/")
        self.call("-", revision=self.call("-")["revision"], apply=True)
        self.assertNotIn("support", page_style.for_request())
        self.assertFalse(self.support.exists())

    def test_invalid_or_private_links_and_foreign_paths(self):
        for value in ("@../x", "https://t.me/+Invite", "https://t.me/proxy?secret=1234",
                      "https://t.me/example_bot?start=foo", "javascript:alert(1)", "http://example.org",
                      "https://secret@example.org/", "https://localhost/", "https://example.org:invalid/",
                      "https://example.org/?token=test", "https://example.org/az/" + "a"*64,
                      "https://example.org/\nadmin", "https://example.org\\@test.invalid/", "@"+"a"*33):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.call(value)
        self.support.symlink_to(self.config)
        self.assertNotIn("support", page_style.for_request())
        with self.assertRaises(ValueError):
            self.call("-")
        self.assertTrue(self.support.is_symlink())

    def worker(self, actor, value="", ticket=""):
        def run(cmd, **kw):
            self.assertEqual(Path(cmd[-1]), self.bundle)
            data = fixture.c.request(self.bundle, json.loads(kw["input"]))
            return SimpleNamespace(stdout=json.dumps(data).encode())
        raw = json.dumps(dict(op="appearance", key="support", actor=actor, arg=value, confirm=ticket)).encode()
        with patch.object(delivery.subprocess, "run", side_effect=run):
            return delivery.public_reply(self.root, raw)

    def test_isolated_worker_rechecks_manager_and_consumes_confirmation(self):
        with self.assertRaises(PermissionError):
            self.worker(43, "@forbidden")
        plan = self.worker(44, "@helpdesk")
        self.assertFalse(self.support.exists())
        self.worker(44, "@helpdesk", plan["revision"])
        self.assertEqual(self.support.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.worker(42)["support"], "https://t.me/helpdesk")
        with self.assertRaises(FileNotFoundError):
            self.worker(44, "@helpdesk", plan["revision"])
        plan = self.worker(42, "-")
        self.support.write_text("https://changed.example.org/")
        self.assertEqual(self.worker(42, "-", plan["revision"])["error"], "validation")
        self.assertEqual(page_style.for_request()["support"], "https://changed.example.org/")

    def test_console_page_cancel_and_remove(self):
        def call(root, op, **args):
            if op == "issuance":
                self.assertFalse(args)
                return dict(enabled=True)
            self.assertEqual(op, "appearance")
            return fixture.c.request(self.bundle, dict(op=op, **args))
        output = io.StringIO()
        inputs = ["2", "1", "@helpdesk", "1", "2", "0", "0", "0"]
        with (redirect_stdout(output), patch.object(cli, "call", side_effect=call),
              patch.object(cli.ui, "terminal", return_value=False)):
            with patch("builtins.input", side_effect=inputs):
                cli.page(self.root)
            self.assertEqual(page_style.for_request()["support"], "https://t.me/helpdesk")
            with patch("builtins.input", side_effect=["2", "2", "1", "0", "0"]):
                cli.page(self.root)
        self.assertNotIn("support", page_style.for_request())
        self.assertIn("https://t.me/helpdesk", output.getvalue())

    async def test_bot_edit_confirm_cancel_and_return(self):
        class State:
            data = {}
            async def clear(self):
                self.data = {}
            async def update_data(self, **kw):
                self.data.update(kw)
            async def get_data(self):
                return self.data
            async def set_state(self, value):
                self.flow = value

        state, show = State(), AsyncMock()
        async def call(op, key, value, **kw):
            self.assertEqual((op, key), ("appearance", "support"))
            return self.worker(42, value, kw.get("revision", ""))
        panel = page_appearance.Appearance(None, 42, lambda event: True, call, show, "input")
        actor = SimpleNamespace(id=42)
        message = SimpleNamespace(answer=AsyncMock(), from_user=actor, text="https://help.example.org/?a=1&b=2")
        c = SimpleNamespace(message=message, from_user=actor)
        self.enterContext(patch("bot_updates.managers", return_value={42, 44}))
        await panel.action(c, state, "support")
        self.assertEqual(show.await_args.args[2].inline_keyboard[-1][0].callback_data, "component:page")
        await panel.action(c, state, "support-edit")
        await panel.text(message, state)
        self.assertIn("a=1&amp;b=2", message.answer.await_args.args[0])
        self.assertFalse(self.support.exists())
        await panel.action(c, state, "save:" + state.data["style_pending"][0])
        self.assertEqual(page_style.for_request()["support"], message.text)
        self.assertIn("Сохранено", show.await_args.args[1])
        await panel.action(c, state, "support-edit")
        self.assertIn("a=1&amp;b=2", show.await_args.args[1])
        await panel.action(c, state, "support-remove")
        pending = state.data["style_pending"][0]
        await panel.action(c, state, "support")
        await panel.action(c, state, "save:" + pending)
        self.assertIn("устарело", show.await_args.args[1])
        self.assertEqual(page_style.for_request()["support"], message.text)
        await panel.action(c, state, "support-remove")
        await panel.action(c, state, "save:" + state.data["style_pending"][0])
        self.assertNotIn("support", page_style.for_request())


if __name__ == "__main__":
    unittest.main()
