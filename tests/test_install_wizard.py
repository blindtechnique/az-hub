"""Real PTY for the shell + Python handoff, with every deploy step stubbed."""
import base64
from contextlib import redirect_stdout
import io
import errno
import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
from pathlib import Path
import time
import unittest
from unittest.mock import patch

import test_install_components as fixture

ROOT = fixture.ROOT
sys.path[:0] = [str(ROOT / "overlay/bin"), str(ROOT / "vless")]
import az_first_install as first
import az_install_report as report
import az_install as form
import az_prompt as ui
import page_setup as page
import setup_vless as setup


class InstallReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.out = io.StringIO()
        for ctx in (patch.object(report, "DIRECTORY", self.directory),
                    patch.dict(os.environ, {report.RUN: "", "NO_COLOR": "1", "AWG_BOT_TOKEN": "private-token"}),
                    redirect_stdout(self.out)):
            ctx.__enter__()
            self.addCleanup(ctx.__exit__, None, None, None)

    def test_nested_report(self):
        with report.session(True):
            path = report.log_path()
            report.mark("both")
            report.mark("both", "ok")
            report.mark("bot", "skip")
            with report.session(True):
                report.mark("vless", "ok")
                report.mark("page", "ok")
                report.mark("home", "warn")
                self.assertEqual(self.out.getvalue(), "")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        screen = self.out.getvalue()
        self.assertEqual(screen.count("Журнал этапов"), 1)
        self.assertEqual(screen.count("AmneziaWG"), 1)
        for label in (str(path), "Пропущено", "Нужна проверка", "VLESS", "bash install.sh --home"):
            self.assertIn(label, screen)
        self.assertNotIn("private-token", screen + path.read_text())
        self.assertNotIn("\033", screen)
        self.assertNotIn(report.RUN, os.environ)

    def test_failure_does_not_log_command_or_exception(self):
        with self.assertRaises(RuntimeError), report.session(True):
            path = report.log_path()
            report.mark("vless", "ok")
            report.mark("https")
            raise RuntimeError("private URL")
        self.assertIn("https fail", path.read_text())
        self.assertIn("vless ok", path.read_text())
        self.assertNotIn("private URL", path.read_text())
        self.assertIn("прервана", self.out.getvalue())

    def test_optional_list_warning_does_not_hide_reboot(self):
        with report.session(True):
            report.mark("base", "ok")
            report.mark("lists", "warn")
        self.assertIn("Повторите обновление списков", self.out.getvalue())
        self.assertIn("перезагрузите", self.out.getvalue())

    def test_cancel_after_awg(self):
        with report.session(True):
            report.mark("awg3", "ok")
            report.mark("vless")
        self.assertIn("Часть этапов отменена", self.out.getvalue())
        self.assertIn("bash install.sh --vless", self.out.getvalue())

    def test_no_journal_or_output_in_headless_session(self):
        with report.session(False):
            report.mark("stock", "found")
        self.assertFalse(list(self.directory.iterdir()))
        self.assertEqual(self.out.getvalue(), "")

    def test_invalid_filename_and_symlink(self):
        os.environ[report.RUN] = "../other"
        with self.assertRaises(ValueError):
            report.log_path()
        target = self.directory / "other"
        target.write_text("unchanged")
        os.environ[report.RUN] = "install-20261215-100000-abcd.log"
        report.log_path().symlink_to(target)
        with self.assertRaises(OSError):
            report.finish(0)
        self.assertEqual(target.read_text(), "unchanged")


class InterruptedAWG(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.draft, self.target = root / "draft", root / "choices"
        self.services = root / "services.env"
        self.candidate = root / "services.new"
        self.checkpoint = root / ".az-hub-first.json"
        self.profile = root / "antizapret-awg3.conf"
        values = dict(VER="3", BOT_INSTALL="0", MTU="1320", PRESET="high", TEMPLATE="web")
        self.state = "".join(f"AWG_{k}='{values.get(k, '')}'\n" for k in first.FIELDS)
        self.draft.write_text(self.state)
        self.candidate.write_text("MODE=parallel\nLAYER2=0\nLAYER3=1\nAZ3_IFACE=antizapret-awg3\n"
                                  "AZ3_PORT=42131\nVPN3_IFACE=vpn-awg3\nVPN3_PORT=42132\n")
        for p in (patch.multiple(first, ETC=root, DEST=root, SERVICES=self.services, CHECKPOINT=self.checkpoint),
                  patch.object(first.host_guard, "check_dropins"), patch.object(first.host_guard, "listeners", return_value={}),
                  patch.object(ui, "interactive", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def interrupt(self):
        first.save(self.draft, self.candidate, "on", "1", dict(units=[], ports={}, dns=[]))
        self.candidate.rename(self.services)
        self.key = base64.b64encode(bytes(range(32))).decode()
        self.profile.write_text(f"[Interface]\nListenPort = 42131\nPrivateKey = {self.key}\n__AWG3_OBFUSCATION__\n")

    def test_cancel_then_resume(self):
        self.interrupt()
        self.assertEqual(self.checkpoint.stat().st_mode & 0o777, 0o600)
        with patch.object(ui, "review", side_effect=[False, True]) as review, patch("builtins.print") as out:
            self.assertEqual(first.resume(self.target), 3)
            self.assertFalse(self.target.exists())
            self.assertTrue(self.checkpoint.exists())
            self.assertEqual(first.resume(self.target), 0)
            out.assert_called_once_with("on:1")
        self.assertNotIn(self.key, str(review.call_args))
        self.assertEqual(self.state, self.target.read_text())

    def test_invalid_state_never_written(self):
        for token in ("secret", "$(id)"):
            self.draft.write_text(self.state.replace("BOT_TOKEN=''", f"BOT_TOKEN='{token}'"))
            with self.assertRaises(ValueError):
                self.interrupt()
            self.assertFalse(self.checkpoint.exists())

    def test_changed_ports_and_permissions(self):
        self.interrupt()
        self.checkpoint.chmod(0o644)
        with self.assertRaises(ValueError):
            first.read()
        self.checkpoint.chmod(0o600)
        self.services.write_text(self.services.read_text().replace("42131", "41234"))
        with self.assertRaises(ValueError):
            first.read()

    def test_conflicts_before_prompt(self):
        self.interrupt()
        with patch.object(first.host_guard, "listeners", return_value={"udp [::]:42132": []}):
            with self.assertRaises(ValueError):
                first.check(first.read())
        text = self.profile.read_text()
        for bad in (text + "[Peer]\n", text.replace(self.key, "bad"), text.replace("__AWG3_OBFUSCATION__", "")):
            self.profile.write_text(bad)
            with self.assertRaises(ValueError):
                first.check(first.read())
        self.assertFalse(self.target.exists())


class Wizard(unittest.TestCase):
    def setUp(self):
        fixture.Components.setUp(self, wizard=True)
        self.state = self.root / "opt/antizapret-awg/install-state.env"

    def terminal(self, keys, *args, token=None, size=(32, 96), expected=0):
        trace = self.root / "trace"
        trace.write_text("")
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", *size, 0, 0))
        env = dict(os.environ, TERM="xterm", NO_COLOR="1", TRACE=str(trace),
                   AWG_REPO_BRANCH="alpha", REAL_CHOICES="1")
        proc = subprocess.Popen(["bash", "install.sh", *args], cwd=self.root, env=env,
                                stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
        os.close(slave)
        out = bytearray()
        try:
            os.write(master, keys.encode())
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if not select.select([master], [], [], .1)[0]:
                    continue
                try:
                    chunk = os.read(master, 8192)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                out.extend(chunk)
                if token and "@BotFather".encode() in out:
                    os.write(master, (token + "\n42\n").encode())
                    token = None
            text = out.decode(errors="replace")
            self.assertLess(time.monotonic(), deadline, text[-800:])
            self.assertEqual(proc.wait(timeout=1), expected, text[-800:])
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        return text, trace.read_text().splitlines()

    def test_resume_retry_from_terminal(self):
        # Use the actual dispatcher, lock, resume helper, argv and state publication.
        # Only the privileged actions and host probes are fixtures.
        etc = self.root / "etc/amnezia/amneziawg"
        etc.mkdir(parents=True)
        self.state.parent.mkdir(parents=True)
        (self.root / "awg").touch()
        checkpoint = etc / ".az-hub-first.json"
        services = etc / "services.env"
        services.write_text("MODE=parallel\nLAYER2=0\nLAYER3=1\nAZ3_IFACE=fixture3\n"
                            "AZ3_PORT=42131\nVPN3_IFACE=fixturevpn3\nVPN3_PORT=42132\n"
                            "AZ3_NET=10.48.5.0/24\nVPN3_DNS=10.48.5.5\n")
        profile = etc / "fixture3.conf"
        key = base64.b64encode(bytes(range(32))).decode()
        profile.write_text(f"[Interface]\nListenPort = 42131\nPrivateKey = {key}\n__AWG3_OBFUSCATION__\n")
        original = {p: p.read_bytes() for p in (services, profile)}
        draft = self.root / "previous"
        draft.write_text(fixture.checks.render_state("medium", "web", "high", "dns", "firefox",
                                                   "1", "42", "1280", "local.example", "3"))
        with patch.multiple(first, ETC=etc, CHECKPOINT=checkpoint, SERVICES=etc / "not-yet"):
            first.save(draft, services, "off", "1", {})
        before = checkpoint.read_bytes()
        (self.root / "first.py").write_text("""
import sys
from pathlib import Path
root = Path(__file__).parent
sys.path.insert(0, str(root / "overlay/bin"))
import az_first_install as first
first.ETC = root / "etc/amnezia/amneziawg"
first.SERVICES = first.ETC / "services.env"
first.CHECKPOINT = first.ETC / ".az-hub-first.json"
first.DEST = root
first.host_guard.check_dropins = lambda: None
first.host_guard.listeners = lambda: {}
if sys.argv[1] == "verify":
    assert first.read()["before"] == {}
else:
    assert sys.argv[1] == "resume-plan"
    sys.exit(first.resume(Path(sys.argv[2]), sys.argv[3] == "1"))
""")
        script = self.root / "install.sh"
        src = script.read_text().split('\nawg_layer() { publish_choices;')[0]
        src = src.replace("$REPO_DIR/overlay/bin/az_first_install.py", "$REPO_DIR/first.py")
        script.write_text(src + """
report_stage() { :; }
report_start() { :; }
configure_endpoints() { :; }
setup_stats() {
    # Keep the actual data switch, but do not touch packages or systemd.
    DATA_DIR="$(python3 -B -c 'import sys; from pathlib import Path
sys.path.insert(0,sys.argv[1])
import az_paths
print(az_paths.activate(Path(sys.argv[2])))' "$REPO_DIR/overlay/bin" "$DEST")"
    STATE="$DATA_DIR/install-state.env"
}
setup_bot() { test -n "$CLI_BOT_TOKEN" || test -n "$(bot_prev AWG_BOT_TOKEN)"; }
after_first_awg() { echo "next $1" >> "$TRACE"; }
main
""")
        integration = self.root / "patches/antizapret-awg-integration.sh"
        integration.write_text('echo "$AZ_RESUMING $*" >> "$TRACE"\nexit 17\n')
        token = "123456:example_only"
        out, first_trace = self.terminal("1\n", token=token, expected=17)
        self.assertIn("@BotFather", out)
        self.assertNotIn(token, out)
        self.assertNotIn(key, out)
        self.assertFalse(self.state.exists())
        saved = self.root / "var/lib/az-hub/state/install-state.env"
        self.assertFalse(saved.exists())
        self.assertEqual(checkpoint.read_bytes(), before)
        self.assertEqual(first_trace, ["1 --awg 3 --disable-cookies off --preset medium --template web "
                                       "--fp firefox --mtu 1280 --host local.example --preset3 high --template3 dns"])
        (self.state.parent / "bot.env").write_text("AWG_BOT_TOKEN=" + token + "\n")
        (self.state.parent / "az_ovpn_speed.py").write_text("pass\n")
        integration.write_text('echo "$AZ_RESUMING $*" >> "$TRACE"\n')
        out, trace = self.terminal("1\n")
        self.assertNotIn("@BotFather", out)
        self.assertEqual(trace, first_trace + ["next 1"])
        self.assertFalse(self.state.exists())
        self.assertEqual(saved.read_bytes(), draft.read_bytes())
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.assertFalse(checkpoint.exists())
        self.assertEqual(original, {p: p.read_bytes() for p in original})

    def test_view_base_then_return_without_installing(self):
        out, trace = self.terminal("8\n0\n0\n")
        self.assertIn("Параметры AntiZapret",out)
        self.assertIn("Fake IP",out)
        self.assertIn("WARP · AntiZapret",out)
        self.assertIn("Установка поверх AntiZapret",out.split("Fake IP")[-1])
        self.assertEqual(trace,[])
        self.assertFalse(self.state.exists())

    def test_edit_after_review_and_apply_once(self):
        # Arrow up from both → 3.1. Deselect bot and VLESS, return to edit preset.
        out, trace = self.terminal("\033[A\n8 9 10\n0\n1\n4\n10\n1\n")
        self.assertIn("Проверка параметров AWG", out)
        self.assertIn("Страница подключения работает со всеми установленными протоколами.", out)
        self.assertNotIn("Страница подключения для WireGuard", out)
        self.assertIn("Проверить сервер", out)
        self.assertIn("Некоторые операторы ограничивают UDP", out)
        self.assertIn("Профиль 3.1 · high", out)
        self.assertEqual(trace, ["choose 3", "awg"])
        for value in ("AWG_VER='3'", "AWG_PRESET3='high'", "AWG_BOT_INSTALL='0'"):
            self.assertIn(value, self.state.read_text())

    def test_default_review_edits_then_cancel_to_components(self):
        out, trace = self.terminal("3\n14\n\n0\n0\n")
        self.assertIn("Изменить параметры", out)
        self.assertIn("Установка поверх AntiZapret", out.split("Изменить параметры")[-1])
        self.assertEqual(trace, ["choose both"])
        self.assertFalse(self.state.exists())
        self.assertFalse(list(self.root.glob("az-hub-install.*")))

    def test_first_interactive_bot_offers_approval_but_cli_credentials_do_not(self):
        # Exercise the actual parser and _deploy_bot after the wizard has
        # populated CLI_BOT_TOKEN. Replace both privileged entry points.
        script = self.root / "install.sh"
        src = script.read_text().removesuffix("\nmain\n")
        services = self.root / "overlay/bin/az_install_services.sh"
        body = services.read_text()
        for name in ("az_approval", "bot_upgrade"):
            original = f'"$REPO_DIR/overlay/bin/{name}.py"'
            self.assertIn(original, body)
            body = body.replace(original, f'"$REPO_DIR/{name}.py"')
        services.write_text(body)
        (self.root / "etc").mkdir(exist_ok=True)
        (self.root / "az_approval.py").write_text(
            "from pathlib import Path\nimport sys\n"
            "assert sys.argv[1:] == ['--offer']\n"
            "sys.path.insert(0, str(Path.cwd() / 'overlay/bin'))\n"
            "import az_approval\naz_approval.offer(Path.cwd())\n")
        (self.root / "bot_upgrade.py").write_text(
            "import sys\nassert sys.argv[1]=='--install'\n"
            "assert sys.stdin.read() == '123456:example_only\\n42\\n'\n")
        script.write_text(src + '\nCLI_BOT_TOKEN=123456:example_only\n_deploy_bot "$CLI_BOT_TOKEN" 42\n')
        policy = self.root / "etc/az-hub-approvals"
        out, _ = self.terminal("", "--install-bot", "123456:example_only", "42")
        self.assertNotIn("Подтверждение действий из Telegram", out)
        self.assertFalse(policy.exists())
        out, _ = self.terminal("2\n")
        self.assertIn("Подтверждение действий из Telegram", out)
        self.assertNotIn("123456:example_only", out)
        self.assertRegex(policy.read_text(), "^v2-11111-[a-f0-9]{32}$")
        self.assertEqual(policy.stat().st_mode & 0o777, 0o600)
        saved = policy.read_bytes()
        out, _ = self.terminal("")
        self.assertNotIn("Подтверждение действий из Telegram", out)
        self.assertEqual(saved, policy.read_bytes())

    def test_explicit_version_and_no_bot(self):
        out, trace = self.terminal("8\n1\n", "--awg", "3.1", "--no-bot")
        self.assertNotIn("Токен", out)
        self.assertNotIn("Профиль 2.0", out)
        self.assertEqual(trace, ["choose 3", "awg"])

    def test_role_node_skips_second_bot(self):
        out, trace = self.terminal("3\n2\n8 9\n1\n", "--role")
        self.assertIn("Подключаемый сервер", out)
        self.assertNotIn("@BotFather", out)
        self.assertNotIn("Telegram-бот ·", out)
        self.assertEqual(trace, ["choose 3", "awg"])
        self.assertIn("AWG_BOT_INSTALL='0'", self.state.read_text())

    def test_role_default_and_mixed_options(self):
        out, trace = self.terminal("0\n", "--role", "single")
        self.assertNotIn("Выберите роль", out)
        self.assertIn("Установка поверх AntiZapret", out)
        self.assertEqual(trace, [])
        out, trace = self.terminal("", "--role", "node", "--install-bot", expected=2)
        self.assertIn("Запустите --role отдельно", out)
        self.assertEqual(trace, [])

    def test_cli_options_are_visible_and_preserved(self):
        out, trace = self.terminal("4\n1\n", "--awg", "3.1", "--no-bot", "--preset3", "high",
                                   "--template3", "web", "--fp", "firefox", "--awg31", "--awg3-mtu", "1280")
        self.assertIn("MTU 3.1 · 1280 · из CLI", out)
        self.assertIn("Шаблон 3.1 · web · из CLI", out)
        self.assertIn("RandomTrailers · on", out)
        self.assertEqual(trace, ["choose 3", "awg"])
        for value in ("AWG_PRESET3='high'", "AWG_TEMPLATE3='web'", "AWG_FP='firefox'"):
            self.assertIn(value, self.state.read_text())

    def test_narrow_terminal_and_secret_entry(self):
        token = "123456:example_only"
        out, trace = self.terminal("2\n10\n]1\n", token=token, size=(12, 42))
        self.assertIn("PgUp PgDn", out)
        self.assertIn("@BotFather", out)
        self.assertNotIn(token, out)
        self.assertEqual(trace, ["choose 3", "awg", "install"])
        saved = self.state.read_text()
        self.assertNotIn(token, saved)
        self.assertIn("AWG_BOT_ADMINS='42'", saved)

    def test_mtu3_independent_from_mtu2(self):
        with patch.object(ui, "menu", side_effect=[6, 3, 14, 1]):
            draft = dict(zip(form.KEYS, form.wizard("both", "", "0", "offer", "offer", "", "", "", "", "")))
        self.assertEqual((draft["mtu"], draft["mtu3"]), ("1320", "1280"))
        with patch.object(ui, "menu", side_effect=[4, 4, 8, 1]), \
             patch.object(ui, "field", side_effect=["1279", "1421", "bad", "1340"]):
            draft = dict(zip(form.KEYS, form.wizard("3", "", "0", "skip", "skip", "", "", "", "", "")))
        self.assertEqual(draft["mtu3"], "1340")

    def test_port_validation(self):
        with patch.object(form.subprocess, "check_output", side_effect=[b"busy", b""]) as check:
            for value in ("0", "99999", "123", "22", "1;2", "1000"):
                self.assertFalse(form.udp(value, {"123"}, {"22"}))
            self.assertTrue(form.udp("1001", set(), set()))
            self.assertEqual(check.call_count, 2)

    def test_port_validators_keep_other_fields_at_edit_time(self):
        # Edit AZ, then VPN. The first port must remain available to its own field.
        with patch.object(ui, "menu", side_effect=[6, 7, 8]), patch.object(ui, "review", return_value=True), \
                patch.object(form, "edit_field", side_effect=["41111", "41112"]) as edit:
            form.wizard("2", "", "0", "skip", "skip", "22 443", "", "", "", "")
        az, vpn = [call.args[2] for call in edit.call_args_list]
        with patch.object(form.subprocess, "check_output", return_value=b"") as check:
            self.assertTrue(az("41111"))
            self.assertFalse(vpn("41111"))
            self.assertFalse(az("443"))
            check.assert_called_once()

    def test_decline_vless_runs_only_plan(self):
        with patch.object(ui, "interactive", return_value=True), \
             patch.object(ui, "field", return_value="203.0.113.1"), \
             patch.object(ui, "select_value", return_value=False), \
             patch.object(setup, "yes", return_value=False), \
             patch.object(ui, "review", return_value=False) as review, \
             patch.object(setup.subprocess, "run") as run, patch.object(setup.host_guard, "snapshot") as guard:
            setup.install()
            review.assert_called_once()
            self.assertIn("TCP REALITY · 443", review.call_args.args[1])
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0][-1], "--plan")
            guard.assert_not_called()

    def test_vless_settings_show_impact_without_raw_report(self):
        with patch.object(ui, "interactive", return_value=True), patch.object(ui, "menu", return_value=14), \
             patch.object(ui, "review", return_value=False) as review, patch.object(setup.subprocess, "run") as run, \
             patch.object(setup.subprocess, "check_output", side_effect=[
                 b'{"host":"example.org"}',
                 b'{"confirm":true,"restart":true,"notes":["refresh"],"public_key":"not-for-screen"}']):
            setup.configure()
            details = " ".join(review.call_args.args[1])
            self.assertIn("refresh", details)
            self.assertIn("перезапустится", details)
            self.assertNotIn("not-for-screen", details)
            run.assert_not_called()

    def test_cancel_home_disable_and_explicit_off(self):
        with patch.object(page.page_style, "home_policy", return_value={}), \
             patch.object(page.page_style, "read", return_value=dict(public=True, site="fixture")), \
             patch.object(page.os, "geteuid", return_value=0), patch.object(ui, "interactive", return_value=True), \
             patch.object(ui, "select_value", return_value=False) as choose, \
             patch.object(ui, "review", return_value=False) as review, patch.object(page, "set_home") as apply:
            page.home_main([])
            apply.assert_not_called()
            page.home_main(["--off"])
            apply.assert_called_once_with(False)
            review.assert_called_once()
            choose.assert_called_once()

    def test_cancel_page_before_https_and_site(self):
        with patch.object(sys, "argv", ["page_setup.py", "--host", "fixture.example", "--port", "8443"]), \
             patch.object(page, "BASE", self.root / "base"), patch.object(page.https, "SITE", self.root / "site"), \
             patch.object(page.page_style, "CONFIG", self.root / "style"), patch.object(page, "config", return_value={}), \
             patch.object(page.os, "geteuid", return_value=0), patch.object(ui, "interactive", return_value=True), \
             patch.object(ui, "select_value", return_value=True), patch.object(ui, "review", return_value=False) as review, \
             patch.object(page, "run") as run, patch.object(page, "deploy") as deploy, \
             patch.object(page.management, "replace") as write, patch.object(page.sp, "run") as packages:
            page.main()
            self.assertIn("Заглушка · включить на 443", review.call_args.args[1])
            run.assert_called_once()
            self.assertEqual(run.call_args.args[-1], "--plan")
            deploy.assert_not_called()
            write.assert_not_called()
            packages.assert_not_called()


if __name__ == "__main__":
    unittest.main()
