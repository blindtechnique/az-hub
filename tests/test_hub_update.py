"""Unified bot updates. Local Git, real page files, no external services."""
import asyncio
import fcntl
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import aiogram_stub

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bot"), str(ROOT / "vless")]
aiogram_stub.install()
import bot_updates as ui
import hub_update as hub
import update_install as tx
import update_recovery as recovery
import update_preflight as dns2
import page_setup as page
import manage


class Unified(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        self.dest = root / "tools"
        self.dest.mkdir()
        (self.dest / "bot.env").write_text("AWG_BOT_ADMINS=11,22\n")
        self.branch = self.dest / ".layer-branch"
        self.branch.write_text("alpha")
        (self.dest / ".layer-rev").write_text("a"*12)
        self.app = root / "page"
        self.app.mkdir()
        self.sha = "b"*40
        self.release = ("v1.1.1", self.sha)
        self.refs = ("a"*40 + "\trefs/tags/v1.0.1^{}\n" + "c"*40 + "\trefs/tags/v1.0.1\n" +
                     self.sha + "\trefs/heads/main\n" + self.sha + "\trefs/tags/v1.1.1\n" +
                     "d"*40 + "\trefs/heads/alpha\n")
        for p in (patch.multiple(hub, DEST=self.dest, APP=self.app, STATE=root/"state", AWG=root/"services.env",
                                 PAGE=root/"page.json", STYLE=root/"style.json", CURRENT=root/"current"),
                  patch.multiple(ui, UPDATE_ROOT=self.dest, INSTALL_SH_URL=ui.OFFICIAL+"alpha/install.sh",
                                 UPDATE_CLI=str(root/"cli"), UPDATE_LOG=str(root/"log")),
                  patch.multiple(tx, BOT_UNIT=root/"unit", BACKUPS=root/"backups", LOCK=root/"lock"),
                  patch.multiple(page, APP=self.app, TOOLS=self.dest, POLICY=root/"page.json",
                                 UNITS=root/"units", run=lambda *a: None),
                  patch.multiple(page.page_style, HOME=self.app/"public.html", CONFIG=root/"style.json",
                                 FRONT=root/"front.conf"),
                  patch.object(page.https, "SITE", root/"site.conf"),
                  patch.object(page, "LOCATION", root/"location"),
                  patch.object(page.host_guard, "snapshot", return_value={}),
                  patch.object(page.host_guard, "verify"),
                  patch.object(
                      page, "sp", SimpleNamespace(run=lambda *a, **k: SimpleNamespace(returncode=0))),
                  patch.object(page.tempfile, "mkdtemp", side_effect=self.backup_dir)):
            p.start()
            self.addCleanup(p.stop)
        tx.BOT_UNIT.touch()
        hub.AWG.write_text("LAYER2=1\nLAYER31=1\n")
        hub.PAGE.write_text('{"base":"https://test.invalid:8443/connect","managed":false,"enabled":false}')
        (self.app/"page_server.py").write_text("old")
        hub.STATE.write_text("{}")
        (root/"release-old").mkdir()
        hub.CURRENT.symlink_to(root/"release-old")
        self.show = AsyncMock()
        ui._plans.clear()
        hub.commit_stamp.cache_clear()
        self.addCleanup(hub.commit_stamp.cache_clear)
        offline = patch.object(hub, "github_json", side_effect=TimeoutError())
        offline.start()
        self.addCleanup(offline.stop)

    def backup_dir(self, **kw):
        folder = self.root / str(time.monotonic_ns())
        folder.mkdir()
        return str(folder)

    def test_checkout_payload_ignores_cached_pre_split_paths(self):
        # Both CLI and Telegram import the old az_paths before update_install
        # prepends the new vless directory in the same interpreter.
        (self.root / "az_paths.py").write_text("PROGRAM = 'old'\n")
        probe = """
import sys
from pathlib import Path
repo = Path(sys.argv[1])
sys.path.insert(0, str(Path.cwd()))
import az_paths as old
sys.path.insert(0, str(repo / "vless"))
import manage, page_setup, management, bot_upgrade
paths = management.az_paths
helpers = set(paths.REGISTRY_MODULES + paths.STATS_MODULES + paths.DOCTOR_MODULES)
helpers.update(paths.MTPROXYL_MODULES)
helpers.update(paths.CALL_MODULES)
helpers.update(paths.MOVE_MODULES)
assert helpers <= set(management.SCRIPTS)
page_setup.APP = Path.cwd() / "isolated-page"
page_setup.TOOLS = Path.cwd() / "isolated-tools"
page = page_setup.files({"managed": False})
for name in (*paths.REGISTRY_MODULES, *paths.MT_DELIVERY_MODULES):
    assert page_setup.APP / name in page and page_setup.TOOLS / name in page
import subprocess
for target in (page_setup.APP, page_setup.TOOLS):
    target.mkdir()
    for path, (data, _) in page.items():
        if path.parent == target and path.suffix == ".py":
            path.write_bytes(data)
    subprocess.run([sys.executable, "-IB", "-c",
                    "import sys; sys.path.insert(0, sys.argv[1]); import az_share, az_mt_delivery",
                    str(target)], check=True)
edits = bot_upgrade.bot_files(repo, page_setup.TOOLS)
assert helpers <= {path.name for path, _, _ in edits}
assert page_setup.TOOLS / "bot/mt_card.py" in {path for path, _, _ in edits}
for name in ("az_console_common.py", "az_console_connections.py", "az_connections.py"):
    assert name in management.SCRIPTS
    assert page_setup.TOOLS / name in {path for path, _, _ in edits}
for name in ("client_connections.py", "client_confirm.py", "client_workflow.py", "bot_workers.py"):
    assert page_setup.TOOLS / "bot" / name in {path for path, _, _ in edits}
assert sys.modules["az_paths"] is old and old.PROGRAM == "old"
"""
        result = subprocess.run([sys.executable, "-IB", "-c", probe, ROOT], cwd=self.root,
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def plan(self):
        return dict(actor=11, target="main", branch="alpha", sha=self.sha,
                    fingerprint=hub.inventory(self.dest, "alpha")["fingerprint"])

    def call(self, action, actor=11):
        cb = SimpleNamespace(message=SimpleNamespace(chat=SimpleNamespace(id=actor)))
        with patch.object(hub, "latest_main_release", return_value=self.release):
            asyncio.run(ui.menu(cb, action, show=self.show, owner=11, run=lambda *a, **k:(0,self.refs,""),
                                unit_active=lambda u:False, start_bg_unit=None, watch_unit=None, python=None,
                                runner=None, doall=None, is_admin=lambda x: x in (11,22)))
        _, text, markup = self.show.await_args.args
        return text, [b.callback_data for row in markup.inline_keyboard for b in row]

    def test_boot_rollback_has_its_own_limits(self):
        units = self.root / "watch-units"
        (units/"timers.target.wants").mkdir(parents=True)
        with patch.object(recovery, "UNITS", units), patch.object(recovery, "run"):
            recovery.install_watch()
        text = (units / (recovery.WATCH+".service")).read_text()
        self.assertIn("NoNewPrivileges=yes", text)
        self.assertIn("RestrictNamespaces=mnt net", text)
        self.assertIn("CapabilityBoundingSet=", text)
        self.assertNotIn("CAP_SYS_MODULE", text)
        self.assertNotIn("CAP_SYS_PTRACE", text)
        order = "After=antizapret.service nginx.service az-vless-sync.service az-hub-page.socket awg-bot.service"
        self.assertIn(order, text.splitlines())
        self.assertIn("After=network-online.target az-awg2-recover.service", text.splitlines())
        self.assertEqual([s for s in text.splitlines() if s.startswith(("Requires=", "Wants="))],
                         ["Wants=network-online.target"])
        self.assertNotIn("az-vless.service", text)
        self.assertNotIn(order, (units / (recovery.WATCH+".timer")).read_text())

    def test_stop_watch_persists_removal_with_or_without_wants_directory(self):
        units = self.root / "watch-units"
        wants = units / "timers.target.wants"
        units.mkdir()
        for present in (False, True):
            if present:
                wants.mkdir()
            with patch.object(recovery, "UNITS", units), patch.object(recovery, "run") as run, \
                    patch.object(recovery, "sync", wraps=recovery.sync) as synced:
                recovery.stop_watch()
                run.assert_called_once_with("systemctl", "disable", "--now", recovery.WATCH + ".timer")
                self.assertEqual([c.args[0] for c in synced.call_args_list], [wants, units])

    def test_legacy_recovery_order_only_for_matching_forward_update(self):
        units = self.root / "watch-units"
        (units/"timers.target.wants").mkdir(parents=True)
        with patch.object(recovery, "UNITS", units), patch.object(recovery, "run"):
            recovery.install_watch()
        unit = units / (recovery.WATCH+".service")
        current = unit.read_bytes()
        legacy = b"".join(line for line in current.splitlines(True) if not line.startswith(b"After=antizapret"))
        unit.write_bytes(legacy)
        pending = self.root / "pending.json"
        frozen = pending.with_name("recover.py")
        frozen.write_bytes(b"old coordinator")

        def upgrade():
            return manage.service_files.order_legacy_recovery(units, manage.SRC, pending)

        def arm(step, sha):
            pending.write_text(json.dumps(dict(step=step, vless=dict(new={"manage.py": sha}))))

        self.assertFalse(upgrade())
        digest = hashlib.sha256((manage.SRC/"manage.py").read_bytes()).hexdigest()
        for step, sha in (("web", digest), ("vless", "0"*64)):
            arm(step, sha)
            self.assertFalse(upgrade())
            self.assertEqual(unit.read_bytes(), legacy)
        arm("vless", digest)
        record = pending.read_bytes()
        unit.write_bytes(legacy + b"# local changes\n")
        self.assertFalse(upgrade())
        self.assertEqual(unit.read_bytes(), legacy + b"# local changes\n")
        other = self.root / "foreign"
        other.write_bytes(legacy)
        unit.unlink()
        unit.symlink_to(other)
        self.assertFalse(upgrade())
        self.assertEqual(other.read_bytes(), legacy)
        unit.unlink()
        unit.write_bytes(legacy)
        unit.chmod(0o666)
        with self.assertRaises(ValueError):
            upgrade()
        self.assertEqual(unit.read_bytes(), legacy)
        unit.chmod(0o644)
        self.assertTrue(upgrade())
        self.assertEqual(unit.read_bytes(), current)
        self.assertFalse(upgrade())
        self.assertEqual(pending.read_bytes(), record)
        self.assertEqual(frozen.read_bytes(), b"old coordinator")

    def test_upstream_only_queries_antizapret(self):
        cb = SimpleNamespace(message=SimpleNamespace(chat=SimpleNamespace(id=11)))
        payload = dict(antizapret=dict(known=True, remote="abcdef"), layer=dict(branch="alpha"))
        run = Mock(return_value=(0, json.dumps(payload), ""))
        with patch.object(ui, "discover", side_effect=AssertionError):
            asyncio.run(ui.menu(cb, "upd:upstream", show=self.show, owner=11, run=run,
                                unit_active=None, start_bg_unit=None, watch_unit=None, python="python",
                                runner="helper", doall=None, is_admin=lambda _: True))
        run.assert_called_once_with(["python","helper","check-updates","--antizapret-only"], timeout=90)
        _, text, markup = self.show.await_args.args
        self.assertIn("AntiZapret", text)
        self.assertNotIn("AZ-Hub", text)
        self.assertNotIn("alpha", text)
        self.assertEqual(markup.inline_keyboard[-1][0].callback_data, "upd:menu")

    def test_main_release_only(self):
        release = dict(draft=False, prerelease=False, tag_name="v1.1.1", published_at="2026-12-12",
                       target_commitish=self.sha)
        diff = dict(status="ahead", base_commit={"sha": self.sha})
        for changes in (dict(draft=True), dict(prerelease=True), dict(tag_name="v1.2.0-rc"),
                        dict(target_commitish="alpha"), dict(published_at=None)):
            with patch.object(hub, "github_json", return_value={**release, **changes}) as api:
                self.assertIsNone(hub.latest_main_release())
                api.assert_called_once_with("releases/latest")
        for status in ("ahead", "identical", "diverged", "behind"):
            with patch.object(hub, "github_json", side_effect=[release, dict(diff, status=status)]) as api:
                expected = ("v1.1.1", self.sha) if status in ("ahead", "identical") else None
                self.assertEqual(hub.latest_main_release(), expected)
                self.assertEqual(api.call_args.args[0], "compare/v1.1.1...main?per_page=1")

    def test_alert_settings(self):
        for actor in (11, 22):
            self.assertNotIn("reconf:preset", self.call("upd:menu", actor)[1])
        self.assertIn("upd:alerts:off", self.call("upd:menu")[1])
        self.assertNotIn("upd:alerts:off", self.call("upd:menu", 22)[1])
        self.call("upd:alerts:off", 22)
        self.assertTrue(ui.alerts(11)["enabled"])
        self.call("upd:alerts:off")
        self.call("upd:alerts:off")
        self.assertIn("upd:alerts:on", self.call("upd:menu")[1])
        self.assertEqual((self.dest/".release-alerts.json").stat().st_mode & 0o777, 0o600)
        with patch.object(hub, "latest_main_release") as api:
            asyncio.run(ui.check_release(AsyncMock(), {11,22}, 11))
            api.assert_not_called()
        self.call("upd:alerts:on")
        self.assertTrue(ui.alerts(11)["enabled"])

    def test_alert_once_after_success(self):
        bot = AsyncMock()
        def check():
            asyncio.run(ui.check_release(bot, {11,22}, 11))
        with patch.object(hub, "latest_main_release", return_value=("v1.1.1", self.sha)) as api:
            check()
            check()
            bot.send_message.assert_not_awaited()
            api.return_value = ("v1.2.0", self.sha)
            bot.send_message.side_effect = TimeoutError()
            with self.assertRaises(TimeoutError):
                check()
            bot.send_message.side_effect = None
            check()
            check()
            api.return_value = ("v1.1.9", self.sha)
            check()
            api.return_value = ("v1.10.0", "a"*40)
            check()
            self.assertEqual(ui.alerts(11)["last"], "v1.10.0")
            self.assertEqual(bot.send_message.await_count, 2)
            self.assertEqual(bot.send_message.await_args.args[0], 11)
            self.assertIn("v1.2.0", bot.send_message.await_args.args[1])
            self.assertEqual(bot.send_message.await_args.kwargs["reply_markup"].inline_keyboard[1][0].callback_data,
                             "upd:menu")

    def test_alert_rechecks_owner_and_opt_out(self):
        bot = AsyncMock()
        path = self.dest/".release-alerts.json"
        ui.write_json(path, dict(owner=11, enabled=True, last="v1.0.0"))
        for change in (lambda: ui.write_json(path, dict(owner=11, enabled=False)),
                       lambda: (self.dest/"bot.env").write_text("AWG_BOT_ADMINS=22,11\n")):
            self.call("upd:alerts:on")
            ui.write_json(path, dict(owner=11, enabled=True, last="v1.0.0"))
            def lookup(change=change):
                change()
                return "v2.0.0", self.sha
            with patch.object(hub, "latest_main_release", side_effect=lookup):
                asyncio.run(ui.check_release(bot, {11,22}, 11))
            bot.send_message.assert_not_awaited()

    def test_information_matches_installed_revision_after_partial_upgrade(self):
        (self.dest / "bot").mkdir()
        (self.dest / "bot/awg_bot.py").write_text("newer bot")
        (self.dest / ".hub-rev").write_text("d"*12)
        response = dict(sha="a"*40, commit=dict(committer=dict(date="2026-12-12T19:26:42Z")))
        with patch.object(hub, "github_json", return_value=response):
            label = hub.installed_version(self.dest, None)
            self.assertEqual(label,"202612121926 UTC")
            self.assertIn("Установлено · " + label, self.call("upd:menu")[0])
        self.branch.write_text("main")
        self.assertEqual(hub.installed_version(self.dest, lambda *a, **k: (0,self.refs,"")), "1.0.1")
        self.assertEqual(hub.installed_version(self.dest, lambda *a, **k: (1,"","")), "a"*12)
        self.branch.unlink()
        hub.AWG.unlink()
        (self.dest / ".hub-channel").write_text("alpha")
        with patch.object(hub, "github_json", side_effect=TimeoutError()):
            self.assertEqual(hub.installed_version(self.dest, None), "d"*12)

    def test_alpha_commit_time_shown_and_hash_kept_for_install(self):
        def lookup(endpoint, **kwargs):
            revision = endpoint.split("/")[-1]
            return dict(sha=revision.ljust(40, revision[0]),
                        commit=dict(committer=dict(date="2026-12-12T22:58:20+03:00")))
        with patch.object(hub, "github_json", side_effect=lookup):
            text, actions = self.call("upd:menu")
            self.assertIn("Установлено · 202612121958 UTC · aaaaaaa", text)
            self.assertIn("Доступно · 202612121958 UTC · ddddddd · alpha", text)
            self.assertNotIn("актуальна", text)
            text, confirm = self.call(actions[0])
            self.assertIn("202612121958 UTC", text)
            with patch.object(ui, "start_update", return_value="OK") as start:
                self.call(confirm[0])
                self.assertEqual(start.call_args.args[2]["sha"], "d"*40)
                report = dict(start.call_args.args[2], phase="ok")
                self.assertIn("202612121958 UTC", ui.update_text(report, lambda _: False))

    def test_alpha_date_fallback_and_same_version(self):
        (self.dest / ".layer-rev").write_text("d"*12)
        self.assertIn("Доступно · " + "d"*12, self.call("upd:menu")[0])
        with patch.object(hub, "github_json", return_value=dict(sha="c"*40)):
            self.assertIn("Доступно · " + "d"*12, self.call("upd:menu")[0])
        response = dict(sha="d"*40, commit=dict(committer=dict(date="2026-12-12T19:58:20Z")))
        with patch.object(hub, "github_json", return_value=response) as api:
            text = self.call("upd:menu")[0]
            self.assertEqual(text.count("202612121958 UTC"), 2)
            self.assertIn("актуальна", text)
            self.assertEqual(api.call_count, 1)
            self.assertEqual(hub.display_version("d"*40, {"d"*40: "1.1.1"}, "main"), "1.1.1")

    def test_main_only_advances_to_published_release(self):
        self.branch.write_text("main")
        self.refs = self.refs.replace(self.sha + "\trefs/heads/main", "e"*40 + "\trefs/heads/main")
        rev = self.dest / ".layer-rev"
        rev.write_text(self.sha[:12])
        text, actions = self.call("upd:check")
        self.assertIn("Последний релиз · 1.1.1", text)
        self.assertIn("актуальна", text)
        self.assertFalse(any((a or "").startswith("upd:review:") for a in actions))
        for status in ("ahead", "behind", "diverged"):
            rev.write_text("e"*12)
            diff = dict(status=status, base_commit=dict(sha="e"*40))
            with patch.object(hub, "github_json", return_value=diff):
                text, actions = self.call("upd:check")
            self.assertEqual(any((a or "").startswith("upd:review:") for a in actions), status=="ahead")
            if status == "ahead":
                self.assertEqual(ui._plans[11][2]["sha"], self.sha)
            if status == "behind":
                self.assertIn("новее релиза", text)
        self.release = None
        text, actions = self.call("upd:menu")
        self.assertIn("недоступно", text)
        self.assertFalse(any((a or "").startswith("upd:review:") for a in actions))

    @unittest.skipUnless(shutil.which("git"), "git required")
    def test_stable_cli_uses_release_and_preserves_channel(self):
        repo = self.root / "upstream"
        repo.mkdir()
        def git(*args):
            return subprocess.check_output(["git", "-C", repo, "-c", "user.email=t@example.org",
                                            "-c", "user.name=Test", *args], text=True).strip()
        git("init", "-b", "main")
        tools = repo / "overlay/bin"
        tools.mkdir(parents=True)
        for name in ("safe_update.py", "awg_rollback.py"):
            (tools / name).touch()
        receipt = self.root / "seen"
        installer = repo / "install.sh"
        installer.write_text(f'echo "$AWG_REPO_BRANCH $1" > "{receipt}"\n')
        git("add", ".")
        git("commit", "-m", "stable")
        git("tag", "-a", "v1.1.1", "-m", "release")
        sha = git("rev-parse", "HEAD")
        installer.write_text("exit 91\n")
        git("commit", "-am", "unreleased")
        script = self.root / "update.sh"
        script.write_text((ROOT / "update.sh").read_text().replace("EUID == 0", "1")
                          .replace("/opt/antizapret-awg", str(self.dest))
                          .replace(hub.REPO, repo.as_uri()))
        self.branch.write_text("main")
        resolver = self.dest / "hub_update.py"
        def execute(response):
            resolver.write_text(response)
            return subprocess.run(["bash", script], capture_output=True, text=True)
        self.assertEqual(execute('print("current")').returncode, 0)
        self.assertNotEqual(execute("raise SystemExit(1)").returncode, 0)
        self.assertNotEqual(execute('print("v1.1.1 " + "c"*40)').returncode, 0)
        self.assertFalse(receipt.exists())
        self.assertNotEqual(execute(f'print("v1.1.1 {sha}")').returncode, 0)
        self.assertFalse(receipt.exists())
        result = execute(f'import sys; print("verified" if sys.argv[1]=="verify" else "v1.1.1 {sha}")')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(receipt.read_text().strip(), "main --safe-update")

    def test_legacy_switch_must_preserve_roles_and_recheck_after_preview(self):
        text, actions = self.call("upd:plan:main")
        self.assertIn("разделение прав", text)
        self.assertFalse(any((a or "").startswith("upd:review:") for a in actions))
        self.assertNotIn(11, ui._plans)
        (self.dest / "bot.env").write_text("AWG_BOT_ADMINS=11\n")
        _, actions = self.call("upd:plan:main")
        self.assertTrue(actions[0].startswith("upd:review:"))
        plan = self.plan()
        with patch.object(tx, "command", side_effect=["", self.sha, "", "main"]), \
                patch.object(hub, "latest_main_release", return_value=self.release):
            with patch.object(hub, "verify_release") as verify:
                tx.checkout(self.root / "download", plan)
                verify.assert_called_once()
        (self.dest / "client-registry.json").write_text('{"groups":{"c":{"speed":{"down":1,"up":1}}}}')
        with self.assertRaisesRegex(ValueError, "скорости"):
            tx.verify_plan(plan)
        self.assertEqual(self.branch.read_text(), "alpha")

    def test_separated_state_never_allows_legacy_channel_or_marker_removal(self):
        marker = self.dest / ".state-v1"
        marker.write_text("test state")
        for tag in ("v1.5.1", "v1.5.0"):
            reason = hub.switch_blocker(self.dest, tag)
            self.assertIn("снимок ВМ", reason)
            self.assertIn("Не удаляйте .state-v1", reason)
        self.assertFalse(hub.switch_blocker(self.dest, "v1.8.0"))
        self.assertEqual(marker.read_text(), "test state")

    def test_switch_does_not_drop_matrix_on_legacy_layout(self):
        registry = self.dest / "client-registry.json"
        registry.write_text('{"groups":{"c":{"connections":{"wg":{"vpn":false}}}}}')
        self.assertIn("права подключений", hub.switch_blocker(self.dest, "v1.5.1"))
        self.assertFalse(hub.switch_blocker(self.dest, "v1.7.0"))
        registry.write_text('{"groups":{}}')
        self.assertFalse(hub.switch_blocker(self.dest, "v1.5.1"))

    def test_channel_preview_backtracks_and_expires_previous_confirmation(self):
        self.release = ("v1.2.0", self.sha)
        with patch.object(ui, "start_update") as start:
            for target in ("main", "alpha"):
                with self.subTest(target=target):
                    _, channels = self.call("upd:channels")
                    self.assertEqual(channels[-1], "upd:menu")
                    selected = "upd:plan:" + target
                    self.assertIn(selected, channels)
                    _, plan = self.call(selected)
                    self.assertEqual(plan[-1], "upd:channels")
                    _, review = self.call(plan[0])
                    self.assertEqual(review[-1], selected)
                    _, reopened = self.call(review[-1])
                    self.assertNotEqual(reopened[0], plan[0])
                    self.assertEqual(reopened[-1], "upd:channels")
                    self.assertIn("устарело", self.call(review[0])[0])
                    self.assertEqual(self.call(reopened[-1])[1], channels)
                    self.assertNotIn(11, ui._plans)
                    self.assertIn("устарело", self.call(reopened[0])[0])
            start.assert_not_called()

    def test_isolated_channel_preview_back_on_failed_refresh_is_safe(self):
        actor = SimpleNamespace(id=11)
        cb = SimpleNamespace(message=SimpleNamespace(chat=actor), from_user=actor)
        info = dict(branch="alpha", rev="a"*12, installed="1.0", available="1.2",
                    parts=[], fingerprint="fingerprint")
        remote = dict(branch="alpha", alerts=False, confirm="one", data=(info, {"main": self.sha}, {}))

        def click(action):
            asyncio.run(ui.isolated_menu(cb, action, show=self.show, is_admin=lambda _: True, standalone=False))
            return [b.callback_data for row in self.show.await_args.args[2].inline_keyboard for b in row]

        with patch.object(ui, "remote_call", side_effect=[remote, OSError()]) as worker:
            plan = click("upd:plan:main")
            review = click(plan[0])
            self.assertEqual(review[-1], "upd:plan:main")
            self.assertEqual(click(review[-1])[-1], "upd:channels")
            self.assertNotIn(11, ui._plans)
            click(review[0])
            self.assertIn("устарело", self.show.await_args.args[1])
            self.assertEqual([call.args for call in worker.await_args_list], [(11, "menu", "main")] * 2)

    def test_preview_rights_and_one_shot(self):
        self.release = ("v1.2.0", self.sha)
        text, actions = self.call("upd:plan:main")
        for title in ("1.0.1", "1.2.0", "AmneziaWG 2.0", "AmneziaWG 3.1", "VLESS",
                      "выдача выключена", "Telegram"):
            self.assertIn(title, text)
        url = self.show.await_args.args[2].inline_keyboard[1][0].url
        self.assertTrue(url.endswith("/" + self.sha + "/CHANGELOG.md"))
        self.assertNotIn("Публичная главная", text)
        with patch.object(ui, "start_update", return_value="OK") as start:
            self.call(actions[0], 22)
            self.call("upd:plan:main", 22)
            start.assert_not_called()
            _, confirmation = self.call(actions[0])
            start.assert_not_called()
            self.call(confirmation[0])
            self.call(confirmation[0])
            start.assert_called_once()
            self.assertEqual(dict(self.plan(), display="1.2.0"), start.call_args.args[2])
            self.assertNotIn("upd:channels", self.call("upd:menu", 22)[1])

    def test_missing_page_socket_fails_before_backup_and_vless(self):
        for mode in ("is-active", "is-enabled"):
            def unavailable(*args, mode=mode):
                if args == ("systemctl", mode, "--quiet", recovery.SOCKET):
                    raise subprocess.CalledProcessError(3, args)

            with self.subTest(mode=mode), patch.object(tx, "command", side_effect=unavailable), \
                    patch.object(tx, "backup") as backup, patch.object(tx, "update_vless") as update:
                report = Mock()
                self.assertEqual(tx.transaction(None, None, self.plan(), report, None, None), 1)
                report.assert_called_with("aborted", None, "page_check")
                self.assertIn("az-hub-page.socket", ui.update_text(dict(phase="aborted", step="page_check"), Mock()))
                backup.assert_not_called()
                update.assert_not_called()

    def test_channel_switch_and_revocation(self):
        plan = self.plan()
        with patch.object(tx, "command"):
            tx.verify_plan(plan)
            with self.assertRaises(ValueError):
                tx.verify_plan(dict(plan, actor=22))
            hub.AWG.unlink()
            with self.assertRaises(ValueError):
                tx.verify_plan(plan)
            self.branch.unlink()
            new = dict(self.plan(), actor=22, target="alpha")
            with self.assertRaises(ValueError):
                tx.verify_plan(new)
            ui.write_json(hub.DEST / ".bot-superadmins.json", dict(owner=11, ids=[22]))
            tx.verify_plan(new)
            (hub.DEST/"bot.env").write_text("AWG_BOT_ADMINS=11\n")
            with self.assertRaises(ValueError):
                tx.verify_plan(new)

    def test_speed_warning_is_separate_from_update_failure(self):
        def command(*cmd, env):
            Path(env["AWG_UPDATE_RESULT"]).write_text(json.dumps({"phase": "ok", "step": "speed"}))
        with patch.object(tx, "command", side_effect=command):
            self.assertEqual(tx.management(ROOT, self.plan(), self.root), "speed")
        self.assertIn("--ovpn-speed status", ui.update_text(dict(phase="ok", step="speed"), Mock()))

    def test_standalone(self):
        hub.AWG.unlink()
        self.branch.unlink()
        (self.dest/".hub-channel").write_text("main")
        (self.dest/".hub-rev").write_text(self.sha)
        text, _ = self.call("upd:menu")
        self.assertIn("актуальна", text)
        self.assertNotIn("AmneziaWG", text)
        with patch.object(tx, "command") as command:
            tx.management(ROOT, self.plan(), self.root)
            command.assert_called_once_with("bash", ROOT/"install.sh", "--page-tools", "--yes")

    def test_bundle_integrity(self):
        folder = tx.BACKUPS/"set-1"
        folder.mkdir(parents=True)
        guide = ""
        for kind, name in (("hub", "hub-test.tar.gz.enc"), ("stock", "backup-test.tar.gz.enc")):
            data = b"AWG-ENC-1\n" + name.encode()
            (folder/name).write_bytes(data)
            guide += f"AZH1 {kind} {hashlib.sha256(data).hexdigest()} 1 {name}\n"
        (folder/"restore.txt").write_text(guide)
        with patch.object(tx, "command", return_value="done\n"+str(folder)) as command:
            self.assertEqual(tx.backup(ROOT), folder)
            self.assertIn("--for-update", command.call_args.args)
            (folder/"backup-test.tar.gz.enc").write_text("broken")
            with self.assertRaises(ValueError):
                tx.backup(ROOT)

    def exercise(self, fail=None, status=None):
        events = []
        def vless(mod, undo):
            events.append("apply vless")
            undo.append(lambda: events.append("restore vless"))
        def tools(*args):
            events.append("tools")
            self.assertEqual((self.app/"page_server.py").read_bytes(), (ROOT/"vless/page_server.py").read_bytes())
            self.assertFalse(page.config()["enabled"])
            if fail:
                raise fail("fixture")
        with patch.object(tx, "command"), patch.object(tx, "backup", return_value=self.root), \
                patch.object(tx, "update_vless", side_effect=vless), patch.object(tx, "management", side_effect=tools):
            rc = tx.transaction(ROOT, self.root, self.plan(), lambda phase,*a:events.append(phase), manage, page, status)
        return rc, events

    def test_management_failure_reverts_real_page_and_vless_in_reverse(self):
        old = hub.PAGE.read_bytes()
        rc, events = self.exercise(ValueError)
        self.assertEqual(rc, 2)
        self.assertEqual(events[-3:], ["recovering", "restore vless", "rolled_back"])
        self.assertEqual(hub.PAGE.read_bytes(), old)
        self.assertEqual((self.app/"page_server.py").read_text(), "old")
        self.assertFalse((self.app/"lean-qr.js").exists())

    def test_failed_rollback_never_reports_success(self):
        self.assertEqual(self.exercise(tx.RecoveryError)[0], 3)

    def test_owner_removed_while_updating(self):
        restored = Mock()
        def revoke(module, undo):
            # A real VLESS change registers its undo before returning.
            undo.append(restored)
            (hub.DEST/"bot.env").write_text("AWG_BOT_ADMINS=22\n")

        with (patch.object(tx, "command"), patch.object(tx, "backup", return_value=self.root),
              patch.object(tx, "update_vless", side_effect=revoke), patch.object(tx, "update_web") as web,
              patch.object(tx, "management") as tools):
            rc = tx.transaction(ROOT, self.root, self.plan(), lambda *a: None, manage, page)
            self.assertEqual(rc, 2)
            restored.assert_called_once_with()
            web.assert_not_called()
            self.assertEqual((self.app/"page_server.py").read_text(), "old")
            tools.assert_not_called()

    def test_awg_native_rollback_result(self):
        receipt = self.root/"awg.json"
        def fail(*args, env):
            self.assertEqual(env["AWG_REPO_BRANCH"], "main")
            self.assertEqual(env["AWG_UPDATE_RESULT"], str(receipt))
            self.assertEqual(args[-1], "--safe-update")
            raise subprocess.CalledProcessError(2, args)
        with patch.object(tx, "command", side_effect=fail):
            receipt.write_text('{"phase":"rolled_back"}')
            with self.assertRaises(ValueError):
                tx.management(ROOT, self.plan(), self.root)
            receipt.write_text('{"phase":"recovering"}')
            with self.assertRaises(tx.RecoveryError):
                tx.management(ROOT, self.plan(), self.root)

    def test_cleanup_only_after_outer_commit(self):
        marker = self.dest / "bot-envs/.verified.json"
        marker.parent.mkdir()
        marker.touch()
        journal = Mock(data={"awg": False})
        calls = []

        def cleaner(args, **kwargs):
            self.assertEqual(args[-1], ROOT / "overlay/bin/az_bot_envs.py")
            self.assertTrue(journal.finish.called)
            journal.save.assert_called_with(committed=True)
            calls.append("clean")
            raise OSError("collector unavailable")

        with patch.object(recovery.Journal, "arm", return_value=journal), patch.object(tx.sp, "run", cleaner):
            rc, _ = self.exercise(ValueError, self.root / "status")
            self.assertEqual(rc, 2)
            self.assertFalse(calls)
            journal.reset_mock()
            rc, _ = self.exercise(status=self.root / "status")
            self.assertEqual(rc, 0)
            self.assertEqual(calls, ["clean"])

    def test_success_and_disabled_issuer(self):
        rc, events = self.exercise()
        self.assertEqual(rc, 0)
        self.assertEqual(events[-1], "ok")
        self.assertFalse(page.config()["enabled"])
        self.assertFalse(page.page_style.HOME.exists())

    def test_home_and_custom_index(self):
        hub.STYLE.write_text('{"public":true, "site":"home.html"}')
        template = self.app/"home.html"
        template.write_text("before")
        page.page_style.HOME.write_text("before")
        with patch.object(page.page_style, "home_policy", return_value=page.config()):
            self.assertEqual(self.exercise(ValueError)[0], 2)
            self.assertEqual(page.page_style.HOME.read_text(), "before")
            self.assertEqual(template.read_text(), "before")
            self.assertEqual(self.exercise()[0], 0)
            self.assertEqual(page.page_style.HOME.read_bytes(), (ROOT/"vless/home.html").read_bytes())
            page.page_style.HOME.write_text("custom")
            self.assertEqual(self.exercise()[0], 0)
            self.assertEqual(page.page_style.HOME.read_text(), "custom")

    def test_doctor_retries_only_unconfirmed_generation(self):
        error = "Не подтверждено поколение Xray\n"
        def failed(message):
            return subprocess.CalledProcessError(1, ["doctor"], stderr=message)
        with patch.object(recovery.time, "sleep") as sleep:
            worker = Mock(side_effect=[failed(error), failed(error.encode()), None])
            recovery.check_vless(worker)
            self.assertEqual(worker.call_count, 3)
            self.assertEqual(sleep.call_count, 2)
            for failure, count in ((failed(error), 6), (failed("nginx"), 1),
                                   (failed(error + "nginx"), 1),
                                   (subprocess.CalledProcessError(-9, ["doctor"], stderr=error), 1),
                                   (subprocess.TimeoutExpired("doctor", 120), 1)):
                worker = Mock(side_effect=failure)
                with self.assertRaises(type(failure)) as caught:
                    recovery.check_vless(worker)
                self.assertIs(caught.exception, failure)
                self.assertEqual(worker.call_count, count)
                self.assertTrue(all(call.args[-1] == "doctor" for call in worker.call_args_list))

    def test_doctor_waits_for_one_sync_cycle_without_repeating_update(self):
        error = subprocess.CalledProcessError(1, ["doctor"], stderr="Не подтверждено поколение Xray")
        worker = Mock(side_effect=[error] * 5 + [None])
        with patch.object(recovery.time, "sleep") as sleep, patch.object(tx, "command", worker):
            tx.check_vless()
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [1, 2, 4, 6, 8])
        self.assertEqual(worker.call_count, 6)
        self.assertTrue(all(call.args == ("/usr/local/bin/az-vless", "doctor")
                            for call in worker.call_args_list))

    def test_dns2_rechecks_installed_doctor_and_never_ignores_other_failures(self):
        def error(text, status=1):
            return subprocess.CalledProcessError(status, ["az-vless", "doctor"], stderr=text)
        worker = Mock()
        for failure in (error("nginx"), error(dns2.REASON + "\nnginx"), error(dns2.REASON, 2),
                        subprocess.TimeoutExpired("doctor", 120)):
            with self.assertRaises(type(failure)):
                dns2.preflight(Mock(side_effect=failure), worker, self.root)
        dns2.preflight(Mock(return_value=None), worker, self.root)
        worker.assert_not_called()
        doctor = Mock(side_effect=[error((dns2.REASON + "\n").encode()), error("nginx")])
        with self.assertRaises(subprocess.CalledProcessError) as caught:
            dns2.preflight(doctor, worker, self.root)
        self.assertEqual(caught.exception.stderr, "nginx")
        self.assertEqual(doctor.call_count, 2)
        worker.assert_called_once()
        self.assertEqual(worker.call_args.args[-1], self.root)

    def test_dns2_legacy_adapter_is_one_shot_and_only_for_pinned_workers(self):
        source = b"installed installer"
        with patch.object(dns2, "OLD_INSTALLER", recovery.digest(source)):
            for name in ("update_install", "__main__"):
                check = Mock()
                loader = Mock()
                worker = SimpleNamespace(lock_fd=None, __file__="bot/update_install.py",
                                         __loader__=loader, check_vless=check, command=Mock(), hub=hub)
                with patch.dict(sys.modules, {name: worker}):
                    dns2.attach_180()
                    self.assertIs(worker.check_vless, check)
                    worker.lock_fd = 7
                    loader.get_data.return_value = b"unknown"
                    dns2.attach_180()
                    self.assertIs(worker.check_vless, check)
                    loader.get_data.return_value = source
                    dns2.attach_180()
                    check.assert_not_called()
                    self.assertIsNot(worker.check_vless, check)
                    worker.check_vless()
                    check.assert_called_once()
                    self.assertIs(worker.check_vless, check)
                    worker.command.assert_not_called()

    def test_dns2_pins_both_detectors_and_refuses_drift_or_pending(self):
        old = hub.CURRENT.resolve(strict=True)
        target = old / "upstream.py"
        target.write_bytes(b"old")
        target.chmod(0o644)
        journal = self.root / "journal"
        pending = self.root / "pending"
        with (patch.multiple(dns2, CURRENT=hub.CURRENT, JOURNAL=journal, PENDING=pending,
                             OLD_DETECTOR=recovery.digest(b"old")),
              patch.object(dns2, "OWNER", target.stat().st_uid)):
            journal.write_text('{"step":"backup"}')
            with self.assertRaises(ValueError):
                dns2.validate(old)
            journal.write_text('{"step":"vless","has_vless":true}')
            fixed = (manage.SRC / "upstream.py").read_bytes()
            self.assertEqual(dns2.validate(old), (target, fixed))
            pending.touch()
            with self.assertRaises(ValueError):
                dns2.validate(old)
            pending.unlink()
            target.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                dns2.validate(old)
            self.assertEqual(target.read_bytes(), b"changed")

    def test_dns2_closed_core_requires_failed_sync_and_intact_configuration(self):
        runtime = Mock(CORE="xray", TIMER="timer")
        runtime.live.side_effect = lambda name: name == runtime.TIMER
        runtime.system.return_value = "success"
        with self.assertRaises(ValueError):
            dns2.reconcile_closed(runtime)
        runtime.system.side_effect = lambda *a: "exit-code" if "Result" in a else "1"
        runtime.net.discover.side_effect = lambda c, report: report.update(warp=None)
        runtime.net.healthy.return_value = True
        config = self.root / "server.json"
        config.write_bytes(b"live")
        runtime.build.return_value = {config: b"other"}
        with self.assertRaises(ValueError):
            dns2.reconcile_closed(runtime)
        runtime.sync.assert_not_called()
        runtime.build.return_value = {config: b"live"}
        dns2.reconcile_closed(runtime)
        runtime.sync.assert_called_once_with()
        runtime.live.side_effect = None
        runtime.live.return_value = True
        dns2.reconcile_closed(runtime)
        runtime.sync.assert_called_once_with()

    def test_vless_shared_nginx_rollback_before_old_renderer(self):
        old = hub.CURRENT.resolve()
        (old / "xray").write_bytes(b"fixture")
        sha = recovery.digest(b"fixture")
        new = self.root / "release-new"
        new.mkdir()
        for name in manage.FILES:
            shutil.copyfile(manage.SRC / name, new / name)
        shutil.copyfile(old / "xray", new / "xray")
        site = self.root / "az-tls.conf"
        hub.STATE.write_text('{"tls_port":8443,"shared_443":"on"}')
        undo = tx.Undo()
        undo.journal = recovery.Journal(dict(files={}, managed=False))

        def apply(src, *args):
            if src == old:
                self.assertEqual(recovery.read(site), (b"legacy", 0o640))
            else:
                self.assertIn(str(site), undo.journal.data["files"])
                recovery.atomic(site, b"current", 0o644)
            hub.CURRENT.unlink()
            hub.CURRENT.symlink_to(old if src == old else new)

        with patch.object(tx, "check_vless"), patch.object(tx, "vless_code", side_effect=apply), \
                patch.object(manage.disconnect, "BINARY", sha), patch.object(recovery, "run"), \
                patch.object(recovery, "ROOT", self.root), \
                patch.multiple(manage.subscription_port, SITE=site, transport=lambda c: (b"legacy", b"current")):
            recovery.atomic(site, b"legacy", 0o640)
            tx.update_vless(manage, undo)
            self.assertTrue(undo.journal.data["managed"])
            (new / "xray").write_bytes(b"unrelated")
            with self.assertRaisesRegex(ValueError, "VLESS"):
                undo[-1]()
            self.assertEqual(site.read_bytes(), b"current")
            self.assertEqual(hub.CURRENT.resolve(), new)
            recovery.run.assert_not_called()
            shutil.copyfile(old / "xray", new / "xray")
            site.write_bytes(b"local edit")
            with self.assertRaises(ValueError):
                undo[-1]()
            self.assertEqual(site.read_bytes(), b"local edit")
            self.assertEqual(hub.CURRENT.resolve(), new)
            site.write_bytes(b"current")
            undo.pop()()
            self.assertEqual(hub.CURRENT.resolve(), old)
            recovery.run.assert_any_call("nginx", "-t")
            recovery.run.assert_any_call("systemctl", "reload", "nginx")
            site.unlink()
            site.symlink_to(old / "xray")
            with self.assertRaises(ValueError):
                tx.vless_site_change(manage)

    def test_vless_interruption_before_release_switch_recovers_pending(self):
        old = hub.CURRENT.resolve()
        (old / "xray").write_bytes(b"fixture")
        pending = hub.STATE.with_name("pending.json")
        undo = tx.Undo()
        desired = b'{"revoked":true,"usage":123}'

        def apply(src, binary, digest):
            if src == manage.SRC:
                pending.write_bytes(desired)
                raise subprocess.CalledProcessError(-9, ["manage.py"])
            self.assertEqual((src, binary), (old, old / "xray"))
            self.assertEqual(pending.read_bytes(), desired)
            pending.replace(hub.STATE)

        with patch.object(tx, "check_vless"), patch.object(tx, "vless_code", side_effect=apply) as code, \
                patch.object(manage.disconnect, "BINARY", recovery.digest(b"fixture")):
            with self.assertRaises(subprocess.CalledProcessError):
                tx.update_vless(manage, undo)
            self.assertEqual(hub.CURRENT.resolve(), old)
            undo[-1]()
            undo[-1]()
            self.assertFalse(pending.exists())
            self.assertEqual(hub.STATE.read_bytes(), desired)
            self.assertEqual(code.call_count, 2)

    def test_vless_unchanged_skip_and_revert_against_current_state(self):
        old = hub.CURRENT.resolve()
        binary = old/"xray"
        binary.write_bytes(b"fixture")
        sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        new = self.root/"release-new"
        new.mkdir()
        for name in manage.FILES:
            shutil.copyfile(manage.SRC / name, new / name)
        shutil.copyfile(binary, new / "xray")
        undo = []
        commands = []

        def apply(src, xray, digest):
            self.assertEqual((xray, digest), (binary, sha))
            commands.append(src)
            hub.CURRENT.unlink()
            hub.CURRENT.symlink_to(old if src == old else new)

        with patch.object(tx, "check_vless"), patch.object(tx, "vless_code", side_effect=apply):
            with self.assertRaises(ValueError):
                tx.update_vless(manage, undo)
            with patch.object(manage.disconnect, "BINARY", sha):
                for name in manage.FILES:
                    shutil.copyfile(manage.SRC/name, old/name)
                tx.update_vless(manage, undo)
                self.assertEqual(undo, [])
                (old/"feed.py").write_text("previous")
                tx.update_vless(manage, undo)
                hub.STATE.write_text('{"usage":123, "revoked":true}')
                undo.pop()()
                self.assertEqual(commands, [manage.SRC, old])
                self.assertEqual(hub.CURRENT.resolve(), old)
                self.assertTrue(json.loads(hub.STATE.read_bytes())["revoked"])

    def test_old_confirmation_and_changed_channel(self):
        self.release = ("v1.2.0", self.sha)
        with patch.object(ui, "start_update") as start:
            _, actions = self.call("upd:plan:main")
            with patch.object(ui.time, "monotonic", return_value=time.monotonic()+181):
                self.call(actions[0])
            self.call("updawg:safe")
            start.assert_not_called()

    def test_standalone_worker_plan_and_sanitized_env(self):
        plan = self.plan()
        with patch.object(ui.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run, \
                patch.dict(ui.os.environ, AWG_BOT_TOKEN="secret", AWG_BOT_ADMINS="11,22"):
            service = []
            def start(args, **kw):
                service.extend(args)
                return 0,"",""
            ui.start_update(start, lambda unit:False, plan)
            encoded = next(a.split("=", 2)[2] for a in service if a.startswith("--setenv=AZ_HUB_UPDATE_PLAN="))
            ui.os.environ["AZ_HUB_UPDATE_PLAN"] = encoded
            ui.run_update()
            self.assertEqual(json.loads(run.call_args.args[0][-2]), plan)
            env = run.call_args.kwargs["env"]
            self.assertFalse({"AWG_BOT_TOKEN", "AWG_BOT_ADMINS", "AZ_HUB_UPDATE_PLAN"} & env.keys())

    def test_damaged_backup_stops_before_upgrade(self):
        with patch.object(tx, "command"), patch.object(tx, "backup", side_effect=ValueError), \
                patch.object(tx, "update_vless") as vless, patch.object(tx, "management") as tools:
            self.assertEqual(tx.transaction(ROOT, self.root, self.plan(), lambda *a:None, manage, page),1)
            vless.assert_not_called()
            tools.assert_not_called()

    @unittest.skipUnless(shutil.which("git"), "git required")
    def test_verify_release_checks_git_and_checksum_before_installation(self):
        import gzip
        import io
        repo = self.root/"release"
        repo.mkdir()
        def git(*args):
            return subprocess.check_output(["git","-C",repo,*args])
        git("init","-b","main")
        git("-c","user.email=t@example.org","-c","user.name=Test","commit","--allow-empty","-m","test")
        data = gzip.compress(git("archive","--format=tar","--prefix=az-hub-1.2.1/","HEAD"))
        def test(body, digest):
            def get(url, timeout):
                response = io.BytesIO((digest+"  az-hub-1.2.1.tar.gz\n").encode() if url.endswith("/SHA256SUMS") else body)
                response.geturl = lambda: url
                return response
            verifier = hub.release_verifier()
            verifier.LEGACY = {"v1.2.1": git("rev-parse", "HEAD").decode().strip()}
            with patch.object(hub.urllib.request, "urlopen", side_effect=get), \
                    patch.object(hub, "release_verifier", return_value=verifier):
                hub.verify_release(repo,"v1.2.1")
        test(data, hashlib.sha256(data).hexdigest())
        with self.assertRaisesRegex(ValueError,"SHA-256"):
            test(data, "0"*64)
        foreign = gzip.compress(b"not the selected checkout")
        with self.assertRaisesRegex(ValueError,"ревизией"):
            test(foreign, hashlib.sha256(foreign).hexdigest())

    @unittest.skipUnless(shutil.which("git"), "git required")
    def test_branch_moved_after_confirmation(self):
        repo = self.root/"source"
        def git(*args):
            return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()
        repo.mkdir()
        git("init", "-b", "main")
        git("-c", "user.email=test@example.invalid", "-c", "user.name=Test", "commit", "--allow-empty", "-m", "ok")
        commit = git("rev-parse","HEAD")
        git("-c", "user.email=test@example.invalid", "-c", "user.name=Test", "tag", "-a", "v1.1.1", "-m", "stable")
        git("-c", "user.email=test@example.invalid", "-c", "user.name=Test", "commit", "--allow-empty", "-m", "docs")
        with patch.object(hub, "REPO", str(repo)), patch.object(hub, "latest_main_release", return_value=("v1.1.1", commit)):
            with patch.object(hub, "verify_release") as verify:
                tx.checkout(self.root/"first", dict(self.plan(), sha=commit))
                verify.assert_called_once_with(self.root/"first","v1.1.1")
            self.assertEqual(git("-C", str(self.root/"first"), "rev-parse", "HEAD"), commit)
            with self.assertRaises(ValueError):
                tx.checkout(self.root/"second", self.plan())
            git("branch", "alpha")
            with self.assertRaises(ValueError):
                tx.checkout(self.root/"third", dict(self.plan(), sha=commit,target="alpha"))


class InterruptedUpdate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = self.root = Path(tmp.name)
        self.status = root / "status"
        self.path = root / "page"
        self.path.write_bytes(b"old")
        self.path.chmod(0o640)
        for context in (
            patch.multiple(recovery, ROOT=root / "journal", LOCK=root / "lock",
                           CURRENT=root / "current", VLESS_PENDING=root / "vless-pending",
                           AWG=root / "awg"),
            patch.object(recovery, "install_watch"), patch.object(recovery, "stop_watch"),
            patch.object(recovery, "run"), patch.object(ui, "RECOVERY", root / "journal"),
        ):
            context.start()
            self.addCleanup(context.stop)
        recovery.AWG.mkdir()
        self.journal = recovery.Journal.arm(dict(target="alpha", sha="a"*40), self.status, root, True)
        self.journal.stage_files({self.path: (b"new", 0o644)}, step="web")
        recovery.atomic(self.path, b"new", 0o644)

    def phase(self):
        return json.loads(self.status.read_bytes())["phase"]

    def prepare_legacy_layout(self):
        code = self.root / "opt/antizapret-awg"
        code.mkdir(mode=0o700, parents=True)
        override = patch.object(recovery, "PROGRAM", code)
        override.start()
        self.addCleanup(override.stop)
        self.journal.save(awg=False, step="tools")
        for name, value in (("stats.db", b"first sample"), ("bot.env", b"owner=42"),
                            (".hub-channel", b"main"), ("client-registry.json", b"private")):
            recovery.atomic(code / name, value)
        paths = page.management.az_paths
        self.assertNotEqual(paths.PROGRAM, code)
        return code, paths

    def test_standalone_layout_recovers_from_frozen_code_twice(self):
        code, paths = self.prepare_legacy_layout()
        script = recovery.ROOT / "recover.py"
        # The legacy updater replaces pending.json at the next deploy step.
        old = b"old watchdog"
        recovery.atomic(script, old)
        with patch.object(recovery, "LEGACY_WATCHDOGS", {recovery.digest(old)}), \
                patch.object(paths, "_active", return_value={"awg-bot.service", "awg-stats.timer"}):
            recovery.prepare_layout(paths)
        state = paths.activate(code)
        original = code / "az_paths.py"
        recovery.atomic(original, b"old tool")
        changes = {original: (b"raise AssertionError('untrusted')", 0o755),
                   state / ".hub-channel": (b"alpha", 0o600)}
        self.journal.stage_files(changes, standalone=True, timer=["enabled", "active"], links={})
        for path, target in changes.items():
            recovery.atomic(path, *target)
        recovery.atomic(state / "stats.db", b"more traffic")
        recovery.atomic(state / "stats.db-wal", b"latest traffic")
        recovery.atomic(state / "az_paths.py", b"raise AssertionError('untrusted')")
        # Use the actual frozen file. No modules from the installation and no
        # commands targeting host services are needed, even for the second cut.
        main = runpy.run_path(str(script))["main"]
        service = Mock(side_effect=KeyboardInterrupt)
        with patch.dict(main.__globals__, PROGRAM=code, ROOT=recovery.ROOT, LOCK=recovery.LOCK,
                        run=service, stop_watch=Mock()):
            with self.assertRaises(KeyboardInterrupt):
                main(True)
            self.assertEqual(service.call_args.args, ("systemctl", "daemon-reload"))
            self.assertTrue(recovery.pending())
            self.assertEqual(paths.data(code), code)
            service.side_effect = None
            main(True)
        starts = [c.args for c in service.call_args_list if c.args[1] in ("start", "restart")]
        self.assertEqual(starts, [("systemctl", "start", "awg-bot.service", "awg-stats.timer")])
        self.assertEqual(self.phase(), "rolled_back")
        self.assertFalse(recovery.pending())
        self.assertEqual(original.read_bytes(), b"old tool")
        self.assertEqual((code / ".hub-channel").read_bytes(), b"main")
        self.assertEqual((code / "bot.env").read_bytes(), b"owner=42")
        self.assertEqual((code / "client-registry.json").read_bytes(), b"private")
        self.assertEqual((code / "stats.db").read_bytes(), b"more traffic")
        self.assertEqual((code / "stats.db-wal").read_bytes(), b"latest traffic")
        self.assertEqual([p.name for p in state.iterdir()], ["az_paths.py"])

    def test_standalone_partial_layout_transfer_before_deploy(self):
        code, paths = self.prepare_legacy_layout()
        self.journal.save(status=str(code / ".console-update.json"))
        recovery.prepare_layout(paths)
        move = paths._move

        def cut(source, target):
            move(source, target)
            raise KeyboardInterrupt

        with patch.object(paths, "_move", side_effect=cut), self.assertRaises(KeyboardInterrupt):
            paths.activate(code)
        self.assertTrue((code / paths.TRANSFER).is_file())
        recovery.main(True)
        self.assertFalse((code / paths.TRANSFER).exists())
        self.assertEqual(paths.data(code), code)
        self.assertEqual((code / "stats.db").read_bytes(), b"first sample")
        self.assertEqual((code / ".hub-channel").read_bytes(), b"main")
        self.assertEqual(json.loads((code / ".console-update.json").read_bytes())["phase"], "rolled_back")

    def test_committed_standalone_migration_keeps_status_with_live_data(self):
        code, paths = self.prepare_legacy_layout()
        self.journal.save(status=str(code / ".console-update.json"))
        recovery.prepare_layout(paths)
        state = paths.activate(code)
        self.journal.save(committed=True)
        recovery.main(True)
        self.assertFalse(recovery.pending())
        self.assertEqual(paths.data(code), state)
        self.assertEqual((state / "bot.env").read_bytes(), b"owner=42")
        self.assertFalse((code / ".console-update.json").exists())
        self.assertEqual(json.loads((state / ".console-update.json").read_bytes())["phase"], "ok")

    def test_standalone_refuses_unknown_watchdog_and_tampered_helper(self):
        code, paths = self.prepare_legacy_layout()
        script = recovery.ROOT / "recover.py"
        original = script.read_bytes()
        recovery.atomic(script, b"user script")
        with self.assertRaises(ValueError):
            recovery.prepare_layout(paths)
        self.assertEqual(script.read_bytes(), b"user script")
        recovery.atomic(script, original)
        recovery.prepare_layout(paths)
        state = paths.activate(code)
        frozen, = recovery.ROOT.glob("paths-*.py")
        recovery.atomic(frozen, b"raise AssertionError('untrusted')")
        with self.assertRaises(ValueError):
            recovery.main(True)
        self.assertEqual(paths.data(code), state)
        self.assertEqual(self.path.read_bytes(), b"new")
        self.assertEqual(self.phase(), "recovery_failed")

    def test_rollback_without_bot_does_not_start_or_require_it(self):
        self.journal.save(standalone=True, timer=["enabled", "active"], links={}, bot=False)
        recovery.main(True)
        self.assertEqual(self.phase(), "rolled_back")
        self.assertEqual(self.path.read_bytes(), b"old")
        self.assertFalse(any("awg-bot" in call.args for call in recovery.run.call_args_list))

    def test_wait_for_locks_and_awg_then_restore_once(self):
        with recovery.LOCK.open("a") as locked:
            fcntl.flock(locked, fcntl.LOCK_EX)
            recovery.main(True)
        awg = recovery.AWG / "pending.json"
        awg.touch()
        recovery.main(True)
        self.assertEqual(self.path.read_bytes(), b"new")
        self.assertFalse(self.status.exists())
        awg.unlink()
        recovery.main(True)
        self.assertEqual(self.phase(), "rolled_back")
        self.assertEqual(recovery.read(self.path), (b"old", 0o640))
        self.path.write_bytes(b"later edit")
        recovery.main(True)
        self.assertEqual(self.path.read_bytes(), b"later edit")

    def test_manual_edit_stops_replay_before_any_write(self):
        other = self.root / "created"
        self.journal.stage_files({other: (b"generated", 0o600)})
        recovery.atomic(other, b"generated")
        self.path.write_bytes(b"edited")
        with self.assertRaises(ValueError):
            recovery.main(True)
        self.assertEqual(self.phase(), "recovery_failed")
        self.assertTrue(other.exists())
        self.assertEqual(self.path.read_bytes(), b"edited")
        recovery.atomic(self.path, b"new", 0o644)
        recovery.main(True)
        self.assertTrue(recovery.pending())
        recovery.main(False)
        self.assertFalse(other.exists())
        self.assertEqual(self.phase(), "rolled_back")

    def test_second_interruption_mid_restore(self):
        other = self.root / "deleted"
        other.write_bytes(b"old file")
        self.journal.stage_files({other: None}, managed=True)
        other.unlink()
        original = recovery.atomic

        def interrupt(path, *args):
            original(path, *args)
            if path == other:
                raise KeyboardInterrupt

        with patch.object(recovery, "atomic", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
            recovery.main(True)
        self.assertEqual(other.read_bytes(), b"old file")
        self.assertTrue(recovery.pending())
        recovery.main(True)
        self.assertEqual(self.path.read_bytes(), b"old")
        recovery.run.assert_any_call("nginx", "-t")
        self.assertEqual(self.phase(), "rolled_back")

    def test_commit_marker_prevents_rollback_before_receipt(self):
        self.journal.save(step="tools")
        marker = recovery.AWG / "completed.json"
        marker.write_text(json.dumps(dict(result=self.journal.data["receipt"])))
        recovery.main(True)
        self.assertEqual(self.path.read_bytes(), b"new")
        self.assertEqual(self.phase(), "ok")

    def test_old_awg_marker_does_not_confirm_current_update(self):
        self.journal.save(step="tools")
        (recovery.AWG / "completed.json").write_text('{"result":"old-job"}')
        recovery.main(True)
        self.assertEqual(self.phase(), "rolled_back")

    def test_rebuilt_release_may_omit_setup_helpers_only(self):
        old, live = self.root / "previous", self.root / "rebuilt"
        for path in (old, live):
            path.mkdir()
            for name in ("manage.py", "feed.py", "xray"):
                (path / name).write_bytes(b"old")
        (old / "components.py").write_bytes(b"installer")
        recovery.CURRENT.symlink_to(live)
        item = dict(old=str(old), files=recovery.release(old), new={"manage.py": "different"})
        recovery.restore_vless(item)
        recovery.run.assert_not_called()
        (live / "feed.py").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            recovery.restore_vless(item)
        (live / "feed.py").unlink()
        with self.assertRaises(ValueError):
            recovery.restore_vless(item)
        recovery.run.assert_not_called()

    def test_damaged_vless_source_cannot_replace_live_site(self):
        old, new = self.root / "previous", self.root / "new"
        for path in (old, new):
            path.mkdir()
            (path / "xray").write_bytes(b"binary")
            (path / "manage.py").write_text(path.name)
        recovery.CURRENT.symlink_to(new)
        self.journal.save(vless=dict(old=str(old), files=recovery.release(old), new=recovery.release(new)),
                          managed=True, has_vless=True)
        (old / "manage.py").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "VLESS"):
            recovery.main(True)
        self.assertEqual(self.phase(), "recovery_failed")
        self.assertEqual(self.path.read_bytes(), b"new")
        self.assertTrue(recovery.pending())
        recovery.main(True)
        recovery.run.assert_not_called()
        (old / "manage.py").write_text(old.name)
        recovery.main(False)
        self.assertEqual(self.phase(), "rolled_back")
        self.assertEqual(self.path.read_bytes(), b"old")

    def test_rebuild_old_vless_code_from_live_state(self):
        old, new = self.root / "previous", self.root / "new"
        for path in (old, new):
            path.mkdir()
            (path / "xray").write_bytes(b"binary")
            (path / "manage.py").write_text(path.name)
        recovery.CURRENT.symlink_to(new)
        self.journal.save(vless=dict(old=str(old), files=recovery.release(old), new=recovery.release(new)),
                          has_vless=True)
        state = self.root / "state.json"
        state.write_bytes(b'{"usage":777,"revoked":true}')
        recovery.main(True)
        recovery.run.assert_any_call("/usr/bin/python3", "-B", old / "manage.py", "update",
                                     "--xray", old / "xray", "--sha256", recovery.digest(b"binary"))
        self.assertEqual(state.read_bytes(), b'{"usage":777,"revoked":true}')
        self.assertEqual(self.phase(), "rolled_back")

    def test_calls_journal_prevents_update_before_checkout(self):
        path = self.root / "components/whatsapp-pending.json"
        path.parent.mkdir()
        path.write_text("{}")
        with patch.object(recovery, "ROOT", self.root / "update"), self.assertRaisesRegex(ValueError, "Звонки WhatsApp"):
            tx.verify_plan({})

    def test_prevent_new_update_during_recovery(self):
        with patch.object(ui, "UPDATE_ROOT", self.root):
            (self.root / "bot.env").touch()
            msg = ui.start_update(None, lambda _: False)
            self.assertIn("Результат обновления", msg)
            active = Mock(return_value=False)
            self.assertIn("Возвращаю", ui.update_text(dict(phase="web"), active))
            active.assert_called_once_with(ui.UPDATE_UNIT)

    def test_interrupted_standalone_tools_keep_counters_and_existing_links(self):
        tools = page.management
        binary = self.root / "az_schedule.py"
        binary.write_bytes(b"old tool")
        link = self.root / "az-hub"
        doctor = self.root / "awg-doctor"
        doctor.symlink_to(self.root / "awg-doctor.sh")
        db = self.root / "stats.db"
        db.write_bytes(b"initial")

        def install(args):
            self.assertTrue(args.yes and args.page_tools)
            tools.deploy({binary: (b"new tool", 0o755)}, False, True)

        def deploy(files, start, existing):
            recovery.atomic(binary, *files[binary])
            link.symlink_to(binary)
            db.write_bytes(b"new counters")
            raise KeyboardInterrupt

        with patch.object(hub, "AWG", self.root / "no-awg"), patch.multiple(
                tools, BIN=self.root, DEST=self.root, install=install, deploy=deploy,
                state=lambda unit: ("enabled", "active")):
            with self.assertRaises(KeyboardInterrupt):
                tx.management(ROOT, {}, self.root, self.journal, page)
            self.assertIs(tools.deploy, deploy)
        recovery.main(True)
        self.assertEqual(binary.read_bytes(), b"old tool")
        self.assertEqual(db.read_bytes(), b"new counters")
        self.assertFalse(link.is_symlink())
        self.assertTrue(doctor.is_symlink())
        recovery.run.assert_any_call("systemctl", "restart", "awg-bot")

    def test_known_bad_awg_recovery_requires_manual_repair(self):
        (recovery.AWG / "pending.json").touch()
        (recovery.AWG / "manual").touch()
        with self.assertRaises(ValueError):
            recovery.main(True)
        self.assertEqual(self.phase(), "recovery_failed")
        self.assertEqual(self.path.read_bytes(), b"new")
        self.assertTrue(recovery.pending())


if __name__ == "__main__":
    unittest.main()
