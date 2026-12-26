"""MTProxyL adoption on a synthetic root. Never run or source anything under /opt."""
import fcntl
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "overlay/bin"), str(ROOT / "bot")]
import az_approval
import az_audit
import az_bot_components as worker
import az_bot_reader
import az_mtproxyl as proxy
import az_schedule

SECRET = "00001111222233334444555566667777"
SETTINGS = """MTPROXYL_MODE='manager'
ENGINE_BACKEND='binary'
ENGINE_KIND='telemt'
ENGINE_SERVICE_NAMING='random'
ENGINE_SERVICE_NAME='coreguardd'
PROXY_MODE='mtproto'
PROXY_PORT='4443'
WEB_ENABLED='false'
SELFMASK_ENABLED='false'
PROXY_DOMAIN='private.test'
UNUSED=$(exit 42)
"""
CONFIG = """[general.modes]
tls = true
[server]
port = 4443
metrics_listen = "127.0.0.1:9090"
[server.api]
enabled = true
listen = "127.0.0.1:9091"
[access.users]
private_client = "%s"
""" % SECRET


class Adoption(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root / proxy.BASE
        self.marker = self.root / proxy.MARKER
        self.settings = self.base / "settings.conf"
        self.config = self.root / proxy.CONFIG
        self.roles = self.root / worker.BASE / ".bot-superadmins.json"
        self.put(self.roles, '{"owner":42,"ids":[44]}', 0o600)
        self.put(self.roles.parent / "bot.env", "AWG_BOT_ADMINS=42,43,44\n", 0o600)
        (self.root / "run").mkdir()
        self.show = {}
        self.sockets = ""
        with patch.object(proxy.subprocess, "run") as run:
            self.assertFalse(proxy.present(self.root))
            self.assertEqual(proxy.status(self.root)["state"], "absent")
            run.assert_not_called()
        self.put(self.settings, SETTINGS)
        self.put(self.config, CONFIG)
        self.config.parent.chmod(0o700)
        self.put(self.base / "version", "1.8.32\n")
        self.put(self.base / "engine/.version", "v3.5.17")
        self.setup_unit("coreguardd")
        self.query = patch.object(proxy, "_query", side_effect=self.probe)
        self.query.start()
        self.addCleanup(self.query.stop)

    def put(self, path, text, mode=0o644):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(mode)

    def setup_unit(self, name):
        group = f"/system.slice/{name}.service"
        fragment = f"/etc/systemd/system/{name}.service"
        self.show = dict(ActiveState="active", MainPID="789", ControlGroup=group, FragmentPath=fragment,
                         DropInPaths="", NeedDaemonReload="no", InvocationID="1" * 32)
        self.sockets = "LISTEN 0 128 *:4443 *:* cgroup:" + group + "\n"
        self.binary = self.base / "engine" / name
        self.put(self.binary, "dummy", 0o755)
        command = f"/opt/mtproxyl/engine/{name} run /opt/mtproxyl/mtproxy/telemt.toml"
        self.unit = self.root / fragment.lstrip("/")
        self.put(self.unit, "[Service]\nExecStart=" + command + "\n")
        self.put(self.root / "proc/789/cmdline", command.replace(" ", "\0") + "\0")
        self.put(self.root / "proc/789/cgroup", "0::" + group + "\n")

    def probe(self, root, cmd, *args):
        self.assertEqual(root, self.root)
        if cmd == "/usr/bin/systemctl":
            self.assertEqual(args[0], "show")
            if args[1] == "--property=Id,LoadState,ActiveState":
                return "\n".join(f"Id={unit}\nLoadState=not-found\nActiveState=inactive\n" for unit in args[2:])
            self.assertEqual(args[-1], self.unit.name)
            return "".join(f"{key}={value}\n" for key, value in self.show.items())
        self.assertEqual((cmd, *args), ("/usr/bin/ss", "-Hltn", "--cgroup", "sport = :4443"))
        return self.sockets

    def snapshot(self):
        return {p.relative_to(self.root): (p.read_bytes(), p.stat().st_mode, p.stat().st_ctime_ns)
                for parent in (self.base, self.unit.parent)
                for p in parent.rglob("*") if p.is_file()}

    def call(self, actor, token=None):
        data = dict(actor=actor, op="mtproxyl")
        if token is not None:
            data.update(op="adopt_mtproxyl", confirm=token)
        return worker.respond(self.root, json.dumps(data).encode())

    def no_private(self, data):
        for value in (SECRET, "private_client", "private.test", "UNUSED", "tg://"):
            self.assertNotIn(value, str(data))

    def test_cli_inspect_confirm_replay_and_external_change(self):
        before = self.snapshot()
        self.assertTrue(az_bot_reader.features(self.root)["mtproxyl"])
        current = proxy.status(self.root)
        self.assertEqual(current["state"], "external")
        preview, stamp = proxy.plan(self.root)
        self.assertTrue(current["can_adopt"])
        self.assertFalse(self.marker.exists())
        for part in ("coreguardd", "4443", "1.8.32", "3.5.17", "Записей доступа · 1", "settings.conf"):
            self.assertIn(part, preview["text"])
        result = proxy.adopt(self.root, stamp)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(result["state"], "managed")
        self.assertFalse(result["can_adopt"])
        self.assertEqual(result, proxy.status(self.root))
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        saved = self.marker.read_bytes()
        self.no_private([saved, preview, result, az_audit.page(self.root, 0)])
        self.assertEqual(az_audit.page(self.root, 0)["rows"][0][1:3], [0, "Подключение MTProxyL"])
        with self.assertRaises(proxy.Refused):
            proxy.adopt(self.root, stamp)
        with self.assertRaises(proxy.Refused):
            proxy.plan(self.root)
        self.config.write_text(CONFIG.replace(SECRET, "a" * 32))
        self.assertEqual(proxy.status(self.root)["state"], "changed")
        self.assertEqual(self.marker.read_bytes(), saved)
        self.assertEqual(proxy.adopt(self.root, proxy.plan(self.root)[1])["state"], "managed")

    def test_default_name_selfmask_override_and_explicit_listener(self):
        self.settings.write_text(SETTINGS.replace("'random'", '"standard"'))
        self.setup_unit("mtproxyl-telemt")
        self.put(self.base / "selfmask-manager.conf", "SELFMASK_ENABLED='true'\n")
        self.config.write_text(CONFIG + '\n[[server.listeners]]\nport=4443\ntransport="mtproxy"\n')
        self.assertIn("Selfmask · включён", proxy.plan(self.root)[0]["text"])
        self.config.write_text(self.config.read_text().replace("port=4443", "port=14443"))
        self.blocked()

    def test_command_line_without_bot_requires_tty_and_explicit_confirmation(self):
        (self.roles.parent / "bot.env").unlink()
        def cli(action):
            az_schedule.main(["--mtproxyl", action], root=self.root)
        with patch("builtins.print") as output, patch.object(sys.stdin, "isatty", return_value=False):
            cli("status")
            cli("plan")
            self.no_private(output.call_args_list)
            with self.assertRaisesRegex(proxy.Refused, "терминал"):
                cli("adopt")
        with patch("builtins.print"), patch.object(sys.stdin, "isatty", return_value=True):
            with patch("builtins.input", return_value=""), self.assertRaisesRegex(proxy.Refused, "Отменено"):
                cli("adopt")
            with patch("builtins.input", return_value="ПРИНЯТЬ"), patch("time.monotonic", side_effect=[2, 122]):
                with self.assertRaises(proxy.Refused):
                    cli("adopt")
            self.assertFalse(self.marker.exists())
            with patch("builtins.input", return_value="ПРИНЯТЬ"):
                cli("adopt")
        self.assertEqual(proxy.status(self.root)["state"], "managed")

    def test_random_service_and_missing_or_new_version_labels(self):
        (self.base / "version").unlink()
        (self.base / "engine/.version").unlink()
        self.assertEqual(proxy.status(self.root)["state"], "external")
        self.put(self.base / "version", "v2.10.0-rc.7")
        self.put(self.base / "engine/.version", "build-" + SECRET)
        data = self.call(42)
        self.assertEqual(data["state"], "external")
        self.assertIn("2.10.0-rc.7", data["text"])
        self.assertIn("coreguardd", data["text"])
        self.no_private(data)
        proxy.adopt(self.root, proxy.plan(self.root)[1])
        self.assertEqual(proxy.status(self.root)["state"], "managed")

    def test_port_specific_addons_and_shared_component_view(self):
        state = {"mtproxyl-zapret2.service":"active", "mtproxyl-syn-limit.service":"inactive"}
        self.put(self.base / "nft-rules.conf",
                 "ZAPRET2_PORT='8543'\nZAPRET2_PROFILE='v3.1'\nZAPRET2_SERVICE_ENABLED='true'\n"
                 "NFT_MODE='smart'\nNFT_ENABLED='true'\nNFT_PORT='8543'\nNFT_EXTRA_COUNT='1'\n"
                 "NFT_EXTRA_1_PORT='4443'\nIOS_FIX_ENABLED='true'\nMEKO_OPT_APPLIED='true'\n"
                 "NFT_SERVER_IP='private.test'\n")
        with patch("az_mt_status._units", return_value=state):
            current = proxy.status(self.root)
            self.assertIn("другого порта", current["text"])
            self.assertNotIn("v3.1", current["text"])
            self.assertIn("SYN-лимитер · включён в настройках · служба не работает · Smart", current["text"])
            self.assertIn("iOS v1, MEKO", current["text"])
            with (self.base / "nft-rules.conf").open("a") as out:
                out.write("ZAPRET2_EXTRA_PORTS='4400-4450,8443'\n")
            state["mtproxyl-syn-limit.service"] = "active"
            current = proxy.status(self.root)
            self.assertIn("Zapret2 · служба активна · v3.1", current["text"])
            self.assertIn("SYN-лимитер · служба активна · Smart", current["text"])
            self.assertEqual(self.call(42),current)
            self.no_private(current)
            self.put(self.root / "etc/mtproxyl-zapret2/instances/4443/profile","v6\n")
            state["mtproxyl-zapret2@4443.service"] = "active"
            self.assertIn("Zapret2 · служба активна · v6", self.call(42)["text"])
            self.assertNotIn("v3.1", proxy.status(self.root)["text"])

    def test_optional_details_are_read_only_and_isolated_from_admission(self):
        proxy.adopt(self.root, proxy.plan(self.root)[1])
        before = self.marker.read_bytes()
        sentinel = self.root / "never"
        nft = self.base / "nft-rules.conf"
        self.put(nft, f"ZAPRET2_PROFILE='$(touch {sentinel})'\n")
        self.assertIn("Zapret2 · не удалось проверить", self.call(42)["text"])
        self.assertFalse(sentinel.exists())
        nft.unlink()
        nft.symlink_to(self.base / "settings.conf")
        current = proxy.status(self.root)
        self.assertEqual(current["state"], "managed")
        self.no_private(current)
        self.assertIn("не удалось проверить", current["text"])
        self.assertEqual(self.marker.read_bytes(), before)

    def test_selfmask_certificate_mode_is_a_setting_not_a_live_tls_verdict(self):
        self.put(self.base / "selfmask-manager.conf", "SELFMASK_ENABLED='true'\n"
                 "SELFMASK_CERT_MODE='selfsigned'\nSELFMASK_DOMAIN='private.test'\n")
        data = self.call(42)
        self.assertIn("Selfmask · включён", data["text"])
        self.assertIn("самоподписанный", data["text"])
        self.assertNotIn("PQ TLS", data["text"])
        self.no_private(data)

    def test_no_write_on_pending_update_or_change_during_probe(self):
        stamp = proxy.plan(self.root)[1]
        pending = self.root / "var/lib/az-hub/update/pending.json"
        self.put(pending, "{}")
        with self.assertRaisesRegex(proxy.Refused, "восстановление"):
            proxy.adopt(self.root, stamp)
        pending.unlink()
        def change_during_probe(root, cmd, *args):
            if cmd == "/usr/bin/ss":
                self.config.write_text(CONFIG + "# new revision\n")
            return self.probe(root, cmd, *args)
        with patch.object(proxy, "_query", side_effect=change_during_probe), self.assertRaises(proxy.Refused):
            proxy.adopt(self.root, stamp)
        self.assertFalse(self.marker.exists())

    def blocked(self):
        result = proxy.status(self.root)
        self.assertEqual(result["state"], "blocked")
        self.assertFalse(result["can_adopt"])
        self.no_private(result)
        with self.assertRaises(proxy.Refused):
            proxy.plan(self.root)

    def test_unsafe_installations_and_no_execution(self):
        with patch.object(proxy, "_query", side_effect=AssertionError):
            for old, new in (("binary", "docker"), ("telemt", "mtdd"), ("manager", "other"),
                             ("coreguardd", "../bad"), ("4443", "8443"), ("4443", "1;id"),
                             ("mtproto", "combined"), ("4443", "4443'\nPROXY_PORT='4443")):
                with self.subTest(change=new):
                    self.settings.write_text(SETTINGS.replace(old, new))
                    self.blocked()
            self.settings.write_text(SETTINGS)
            self.settings.chmod(0o666)
            self.blocked()
            self.settings.chmod(0o644)
            self.config.write_text(CONFIG + "\n" + SECRET + " = [")
            self.blocked()
            self.config.unlink()
            self.config.symlink_to(self.settings)
            self.blocked()
            self.config.unlink()
            self.blocked()
            self.put(self.config, CONFIG)
            self.unit.write_text("[Service]\nExecStart=/bin/true\n")
            self.blocked()
        self.assertFalse(self.marker.exists())

    def test_unverified_process_or_listener(self):
        for key, value in (("MainPID", "0"), ("ActiveState", "inactive"), ("NeedDaemonReload", "yes"),
                           ("DropInPaths", "/tmp/other.conf"), ("FragmentPath", "/other.service"),
                           ("ControlGroup", "/system.slice/alien.service")):
            with self.subTest(key=key), patch.dict(self.show, {key: value}):
                self.blocked()
        for sockets in ("", "LISTEN *:4443 *:*\n", self.sockets + "LISTEN *:4443 *:* cgroup:/other\n"):
            with patch.object(self, "sockets", sockets):
                self.blocked()
        with patch.object(proxy, "_query", side_effect=subprocess.TimeoutExpired(SECRET, 5)):
            self.blocked()
        (self.root / "proc/789/cmdline").write_bytes(b"other\0")
        self.blocked()

    def test_bot_roles_confirmation_revocation_and_no_second_execution(self):
        before = self.snapshot()
        for actor in (43, 45):
            for confirm in (None, "", "a" * 64):
                with self.assertRaises(PermissionError):
                    self.call(actor, confirm)
        for extra in (dict(path="/tmp"), dict(confirm=True), dict(confirm="0"), dict(port=4443)):
            with self.assertRaises(ValueError):
                worker.decode(json.dumps(dict(actor=42, op="adopt_mtproxyl", **extra)).encode())
        self.assertTrue(self.call(42)["can_adopt"])
        plan = self.call(44, "")
        self.roles.write_text("{}")
        with self.assertRaises(PermissionError):
            self.call(44, plan["confirm"])
        self.roles.write_text('{"owner":42,"ids":[44]}')
        with self.assertRaises(ValueError):
            self.call(44, plan["confirm"])
        self.assertFalse(self.marker.exists())
        az_approval.configure(self.root, "components:on")
        plan = self.call(44, "")
        with self.assertRaises(PermissionError):
            self.call(44, plan["confirm"])
        with patch("builtins.input", return_value=plan["approval"]), patch("builtins.print") as output:
            az_approval.cli(self.root, plan["approval"])
        self.assertIn("подключить MTProxyL", str(output.call_args_list))
        self.assertIn("4443", str(output.call_args_list))
        with self.assertRaises((ValueError, FileNotFoundError)):
            self.call(42, plan["confirm"])
        result = self.call(44, plan["confirm"])
        self.assertEqual(result["state"], "managed")
        with self.assertRaises(FileNotFoundError):
            self.call(44, plan["confirm"])
        self.no_private([result, output.call_args_list, plan, self.marker.read_text()])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(az_audit.page(self.root, 0)["rows"][0][1:3], [44, "Подключение MTProxyL"])

    def test_drift_busy_expired_and_concurrent_confirmation(self):
        for change in ("settings", "secret", "restart"):
            ticket = self.call(42, "")["confirm"]
            if change == "settings":
                self.settings.write_text(SETTINGS + "# changed\n")
            elif change == "secret":
                self.config.write_text(CONFIG.replace(SECRET, "b" * 32))
            else:
                self.show["InvocationID"] = "2" * 32
            with self.assertRaisesRegex(proxy.Refused, "изменилось"):
                self.call(42, ticket)
        ticket = self.call(42, "")["confirm"]
        with patch("az_bot_limits.time.monotonic", return_value=10**14), self.assertRaises(PermissionError):
            self.call(42, ticket)
        with (self.root / "run/az-hub-components.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(proxy.Refused, "Дождитесь"):
                proxy.adopt(self.root, proxy.plan(self.root)[1])
        self.assertFalse(self.marker.exists())
        first, second = self.call(42, ""), self.call(44, "")
        self.call(42, first["confirm"])
        with self.assertRaises(proxy.Refused):
            self.call(44, second["confirm"])

    def test_corrupt_marker_never_grants_control(self):
        self.put(self.marker, "{}", 0o600)
        self.blocked()
        self.marker.unlink()
        self.marker.symlink_to(self.config)
        self.blocked()
        self.assertEqual(self.config.read_text(), CONFIG)

    def test_denied_just_before_write_and_failed_atomic_replacement(self):
        def revoked():
            raise PermissionError
        with self.assertRaises(PermissionError):
            proxy.adopt(self.root, proxy.plan(self.root)[1], revoked)
        self.assertFalse(self.marker.exists())
        proxy.adopt(self.root, proxy.plan(self.root)[1])
        first = self.marker.read_bytes()
        self.settings.write_text(SETTINGS + "# changed\n")
        before = self.snapshot()
        with patch.object(az_approval.os, "replace", side_effect=OSError), self.assertRaises(OSError):
            proxy.adopt(self.root, proxy.plan(self.root)[1])
        self.assertEqual(first, self.marker.read_bytes())
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(proxy.status(self.root)["state"], "changed")


if __name__ == "__main__":
    unittest.main()
