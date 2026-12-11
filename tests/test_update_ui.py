"""Offline tests of update callbacks, restart-independent reporting and terminal menus."""
import asyncio
import os
from pathlib import Path
import pty
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import aiogram_stub

ROOT = Path(__file__).resolve().parents[1]
AZ = (ROOT / "overlay").is_dir()
aiogram_stub.install()
sys.path.insert(0, str(ROOT / "bot"))
os.environ.update(AWG_BOT_TOKEN="test-secret", AWG_BOT_ADMINS="11,22")
import awg_bot as b


class UpdateUI(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cli = self.root / "update"
        self.log = self.root / "job.log"
        self.status = self.root / "status"
        (self.root / "bot.env").touch()
        self.sent = AsyncMock()
        for mock in (patch.multiple(b, UPDATE_ROOT=self.root, UPDATE_CLI=str(self.cli),
                                    UPDATE_LOG=str(self.log), UPDATE_STATUS=str(self.status),
                                    INSTALL_SH_URL=b.OFFICIAL + "main/install.sh"),
                     patch.object(b.bot, "send_message", self.sent)):
            mock.start()
            self.addCleanup(mock.stop)
        (self.root / (".layer-branch" if AZ else ".branch")).write_text("beta\n")

    def test_owner_admin_changes(self):
        env = self.root / "bot.env"
        env.write_text("AWG_BOT_TOKEN=keep\nAWG_BOT_ADMINS=11,22\n")
        fallback = self.root / "install-state.env"
        fallback.write_text("AWG_BOT_ADMINS='11,22'\n")
        chat = SimpleNamespace(id=33, type="private")
        event = SimpleNamespace(message=SimpleNamespace(chat=chat), from_user=SimpleNamespace(id=33))
        with patch.object(b, "ADMINS", {11, 22}), patch.dict(os.environ):
            for args in [(22, 33, True), (11, 11, False), (11, -1, True)]:
                with self.assertRaises(ValueError):
                    b.save_admins(*args)
            self.assertFalse(b.private_admin(event))
            b.save_admins(11, 33, True)
            self.assertTrue(b.private_admin(event))
            chat.type = "group"
            self.assertFalse(b.private_admin(event))
            chat.type = "private"
            event.from_user.id = 22
            self.assertFalse(b.private_admin(event))
            event.from_user.id = 33
            self.assertEqual(env.stat().st_mode & 0o777, 0o600)
            self.assertEqual(fallback.read_text(), "AWG_BOT_ADMINS='11,22,33'\n")
            b.save_admins(11, 33, False)
            self.assertFalse(b.private_admin(event))
            self.assertEqual(env.read_text(), "AWG_BOT_TOKEN=keep\nAWG_BOT_ADMINS=11,22\n")
            env.write_text("AWG_BOT_ADMINS=11\n")
            with self.assertRaises(ValueError):
                b.save_admins(11, 44, True)
            self.assertEqual(fallback.read_text(), "AWG_BOT_ADMINS='11,22'\n")

    def test_admin_change_with_empty_installer_fallback(self):
        config = self.root / "bot.env"
        fallback = self.root / "install-state.env"
        for empty in ("''", '""', ""):
            with self.subTest(empty=empty), patch.object(b, "ADMINS", {11, 22}), patch.dict(os.environ):
                config.write_text("AWG_BOT_ADMINS=11,22\n")
                fallback.write_text(f"AWG_BOT_ADMINS={empty}\n")
                b.save_admins(11, 33, True)
                self.assertEqual(config.read_text(), "AWG_BOT_ADMINS=11,22,33\n")
                self.assertIn("11,22,33", fallback.read_text())
                self.assertTrue(b.is_admin(33))

        with patch.object(b, "ADMINS", {11, 22}):
            for active, saved in [("", "''"), ("11,22", "'11,44'")]:
                config.write_text(f"AWG_BOT_ADMINS={active}\n")
                fallback.write_text(f"AWG_BOT_ADMINS={saved}\n")
                with self.assertRaises(ValueError):
                    b.save_admins(11, 33, True)
                self.assertFalse(b.is_admin(33))
                self.assertEqual(fallback.read_text(), f"AWG_BOT_ADMINS={saved}\n")

    def test_version_markers_and_child_environment(self):
        (self.root / ".layer-rev").write_text("a"*40)
        os.utime(self.root / ".layer-rev", (1704067200, 1704067200))
        with patch.object(b, "VLESS", str(self.root / "az-vless")), patch.object(b.os, "access", return_value=True), patch.object(b, "run", return_value=(0, "Xray 26.11.9 (Xray)", "")):
            self.assertIn("AZ-Hub · 202401010000", b.versions())
            self.assertIn("Xray · 26.11.9", b.versions())
        self.assertEqual(b.run(["sh", "-c", 'test -z "$AWG_BOT_TOKEN$AWG_BOT_ADMINS"'])[0], 0)

    def test_admin_labels_do_not_change_permissions(self):
        owner = SimpleNamespace(id=11, type="private", username="the_owner")
        cb = SimpleNamespace(message=SimpleNamespace(chat=owner), from_user=owner)
        chats = [SimpleNamespace(username="sasha"), SimpleNamespace(first_name="Дима"),
                 b.TelegramBadRequest("chat not found")]
        with patch.object(b,"ADMINS",{11,22,33,44}), patch.object(b.bot,"get_chat",AsyncMock(side_effect=chats)), patch.object(b,"show",AsyncMock()) as show:
            asyncio.run(b.admins_menu(cb, AsyncMock(), "admins:list"))
            _, text, markup = show.await_args.args
            self.assertIn("@the_owner",text)
            buttons = {k.text:k.callback_data for row in markup.inline_keyboard for k in row}
            self.assertEqual(buttons["Убрать @sasha"],"admins:remove:22")
            self.assertEqual(buttons["Убрать Дима · без @имени"],"admins:remove:33")
            self.assertEqual(buttons["Убрать Telegram ID 44"],"admins:remove:44")

    def test_admin_confirmation_requires_owner_and_fresh_nonce(self):
        chat = SimpleNamespace(id=11, type="private")
        cb = SimpleNamespace(message=SimpleNamespace(chat=chat), from_user=chat)
        state = AsyncMock()
        state.get_data.return_value = {"admin_change": ("nonce", 33, True, 120)}
        with (patch.object(b, "save_admins") as save, patch.object(b, "show", AsyncMock()),
              patch.object(b.time, "monotonic", return_value=121) as clock):
            asyncio.run(b.admins_menu(cb, state, "admins:apply:nonce"))
            clock.return_value = 119
            asyncio.run(b.admins_menu(cb, state, "admins:apply:wrong"))
            chat.id = 22
            asyncio.run(b.admins_menu(cb, state, "admins:apply:nonce"))
            save.assert_not_called()
            chat.id = 11
            asyncio.run(b.admins_menu(cb, state, "admins:apply:nonce"))
            save.assert_called_once_with(11, 33, True)

    def script(self, text):
        self.cli.write_text("#!/bin/bash\n" + text)
        self.cli.chmod(0o700)

    def test_outcomes_survive_restart(self):
        for phase, rc in b.FINAL_CODES.items():
            self.sent.reset_mock()
            self.script('[[ $1 == beta && -z $AWG_BOT_TOKEN ]] || exit 88\n'
                        'echo \'{"phase":"' + phase + '","backup":"/root/a&b.enc"}\' > "$AWG_UPDATE_RESULT"\n'
                        f'exit {rc}\n')
            self.assertEqual(asyncio.run(b.update_worker()), rc)
            self.assertEqual(b.read_update()["phase"], phase)
            self.assertEqual(self.status.stat().st_mode & 0o777, 0o600)
            self.assertEqual({c.args[0] for c in self.sent.await_args_list}, {11, 22})
            self.assertIn("/root/a&amp;b.enc", self.sent.await_args.args[1])

    def test_no_false_success_or_rollback(self):
        for rc in (0, 2, 3):
            b.save_update({"phase": "ok"})
            self.script(f"exit {rc}\n")
            self.assertEqual(asyncio.run(b.update_worker()), 1)
            self.assertEqual(b.read_update()["phase"], "unknown")

    def test_legacy_update_source_cannot_install_old_project(self):
        with patch.object(b, "INSTALL_SH_URL", b.OFFICIAL.replace("az-hub/", "az-awg2/")+"alpha/install.sh"):
            with self.assertRaises(ValueError):
                b.run_update()
        self.cli.write_text("git clone https://github.com/blindtechnique/az-awg2.git")
        with self.assertRaises(ValueError):
            b.run_update()

    def test_unsupported_mirror_and_download_error(self):
        def download(args, **kw):
            Path(args[args.index("-o") + 1]).write_text("# --safe-update without rollback support\nexit 0")
            return SimpleNamespace(returncode=0)
        with patch.object(b, "INSTALL_SH_URL", "https://example.invalid/custom"):
            with patch.object(b.subprocess, "run", side_effect=download) as cmd:
                self.assertEqual(b.run_update(), 1)
                self.assertEqual(cmd.call_count, 1)
            with patch.object(b.subprocess, "run", return_value=SimpleNamespace(returncode=22)):
                self.assertEqual(b.run_update(), 1)

    def test_compatible_mirror_uses_safe_mode(self):
        def download(args, **kw):
            if args[0] == "curl":
                Path(args[args.index("-o") + 1]).write_text("# AWG_SAFE_UPDATE_API=1\n")
            return SimpleNamespace(returncode=0)
        with patch.object(b, "INSTALL_SH_URL", "https://example.invalid/custom"):
            with patch.object(b.subprocess, "run", side_effect=download) as cmd:
                self.assertEqual(b.run_update(), 0)
                self.assertEqual(cmd.call_args.args[0][-1], "--safe-update")

    def test_retry_only_missing_admin(self):
        seen = []
        async def deliver(admin, *args, **kwargs):
            seen.append(admin)
            if admin == 22 and seen.count(22) == 1:
                raise OSError("offline")
        self.sent.side_effect = deliver
        with patch.object(b.asyncio, "sleep", AsyncMock()):
            asyncio.run(b.notify_update("done"))
        self.assertEqual(sorted(seen), [11, 22, 22])

    def test_detached_job_and_duplicate(self):
        with patch.object(b, "unit_active", return_value=False), patch.object(b, "run", return_value=(0, "", "")) as run:
            b.start_update()
            args = run.call_args.args[0]
            self.assertEqual(args[0], "systemd-run")
            self.assertIn(f"EnvironmentFile={self.root}/bot.env", args)
            self.assertEqual(args[-1], "--update-worker")
            self.assertNotIn("test-secret", str(args))
            self.assertEqual(self.log.stat().st_mode & 0o777, 0o600)
        with patch.object(b, "unit_active", return_value=True), patch.object(b, "run") as run:
            self.assertIn("уже", b.start_update())
            run.assert_not_called()

    def test_admin_and_confirmation(self):
        self.script("exit 0")
        c = SimpleNamespace(data="updawg:safe", answer=AsyncMock(),
                            message=SimpleNamespace(chat=SimpleNamespace(id=999)))
        with patch.object(b, "show", AsyncMock()) as show, patch.object(b, "start_update", return_value="started") as start:
            asyncio.run(b.on_cb(c, None))
            start.assert_not_called()
            c.message.chat.id = 11
            for c.data in ("upd:awg", "updawg:go"):
                asyncio.run(b.on_cb(c, None))
                self.assertEqual(show.await_args.args[2].inline_keyboard[0][0].callback_data, "updawg:safe")
                start.assert_not_called()
            c.data = "updawg:safe"
            asyncio.run(b.on_cb(c, None))
            start.assert_called_once()

    def test_legacy_layer_without_safe_updater(self):
        c = SimpleNamespace(data="updawg:safe", answer=AsyncMock(),
                            message=SimpleNamespace(chat=SimpleNamespace(id=11)))
        with patch.object(b, "show", AsyncMock()) as show, patch.object(b, "start_update") as start:
            asyncio.run(b.on_cb(c, None))
            start.assert_not_called()
            self.assertIn("нет команды безопасного обновления", show.await_args.args[1])

    def test_installer_menu_propagates_rollback(self):
        name = "menu_existing" if AZ else "menu_installed"
        text = (ROOT / "install.sh").read_text()
        fn = text[text.index(name + "() {"):].split("\n}", 1)[0] + "\n}"
        (self.root / "update.sh").write_text('[[ $1 == beta ]] && exit 2\nexit 99\n')
        master, slave = pty.openpty()
        try:
            os.write(master, b"4\n")
            cmd = 'ask_pick() { c=1; }\n' + fn + "\n" + name
            result = subprocess.run(["bash", "-c", cmd], stdin=slave, timeout=5, capture_output=True,
                                    env=dict(os.environ, REPO_DIR=str(self.root), REPO_BRANCH="beta"))
            self.assertEqual(result.returncode, 2, result.stderr)
        finally:
            os.close(master)
            os.close(slave)


if __name__ == "__main__":
    unittest.main()
