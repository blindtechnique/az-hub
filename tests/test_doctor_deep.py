# SPDX-License-Identifier: GPL-3.0-or-later
"""No root/network needed: execute the actual probe with an isolated fake OS."""
import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("deep", ROOT / "overlay/bin/awg-doctor-deep.py")
deep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(deep)

CONF = """[Interface]
PrivateKey = secret-do-not-print
Address = 10.28.9.2/32
DNS = 10.29.8.1
MTU = 1320
Jc = 5
H1 = 10-20
I1 = <b0x001122>
[Peer]
PublicKey = peer-public
PresharedKey = preshared-do-not-print
Endpoint = vpn.example.test:36196
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 15
"""


class FakeOS:
    def __init__(self, probe, conf=CONF):
        self.probe = probe
        self.conf = conf
        self.calls = []
        self.routes = []
        self.fail = None
        self.stop_after = None
        self.handshake = "peer-public\t1234\n"
        self.port = "36196"
        self.configured = None

    def run(self, args, **_kwargs):
        a = list(args)
        self.calls.append(a)
        if len(a) > 3 and a[:3] == ["ip", "netns", "exec"]:
            a = a[4:]
        out, rc = "", 0
        if a[:2] == [str(self.probe.dest / "client-awg.sh"), "add"]:
            self.probe.client.parent.mkdir(parents=True, exist_ok=True)
            self.probe.client.write_text(self.conf)
        elif a[:2] == [str(self.probe.dest / "client-awg.sh"), "del"]:
            self.exported = self.probe.client.read_text()
            self.probe.client.unlink()
        elif a[:5] == ["ip", "-j", "-4", "route", "show"]:
            out = json.dumps(self.routes)
        elif a[:2] == ["awg", "setconf"]:
            self.configured = Path(a[3]).read_text()
        elif a == ["awg", "show", self.probe.iface, "listen-port"]:
            out = self.port + "\n"
        elif a[:2] == ["awg", "show"]:
            out = self.handshake
        if self.fail and self.fail(a):
            rc = 2
        if self.stop_after and self.stop_after(a):
            self.probe.stopping = True
        return subprocess.CompletedProcess(args, rc, out, "secret-do-not-print")


class VlessReport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.doctor = root / "awg-doctor.sh"
        self.output = root / "output"
        scripts = ROOT / "overlay/bin"
        src = (scripts / self.doctor.name).read_text()
        src = src.replace("/usr/local/bin/az-vless", str(root / "ctl"))
        src = src.replace("/etc/antizapret-vless/state.json", str(root / "state.json"))
        self.doctor.write_text(src)
        (root / "state.json").write_text("{}")
        helper = "awg-doctor-vless.py"
        (root / helper).write_bytes((scripts / helper).read_bytes())
        ctl = root / "ctl"
        ctl.write_text('#!/bin/sh\n[ "$*" = "doctor --domain example.org" ] || exit 1\n'
                       'cat "$(dirname "$0")/output"\n')
        ctl.chmod(0o700)

    def invoke(self, rc):
        result = subprocess.run(["bash", str(self.doctor), "--json", "--strict", "--vless-only",
                                 "--vless-domain", "example.org"], capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, rc, result.stderr)
        self.assertNotIn("do-not-print", result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_timeout_and_service_fallback(self):
        spec = importlib.util.spec_from_file_location("vless_report", self.doctor.with_name("awg-doctor-vless.py"))
        probe = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(probe)
        probe.STATE = self.doctor.with_name("state.json")
        probe.STATE.write_text('{"port":0,"xhttp_port":8443}')
        with patch.object(probe.subprocess, "check_output") as run, \
                patch.object(probe.subprocess, "run") as systemctl, patch("builtins.print") as output:
            run.side_effect = subprocess.TimeoutExpired("ctl", 35)
            probe.check("ctl", "")
            output.assert_called_once_with("FAIL|Нет ответа за 35 секунд. Повторите az-vless doctor")
            systemctl.assert_not_called()
            run.side_effect = subprocess.CalledProcessError(1, "ctl", stderr=b"do-not-print")
            systemctl.return_value.returncode = 0
            probe.check("ctl", "example.org")
            units = [call.args[0][-1] for call in systemctl.call_args_list]
            self.assertIn("az-vless-xhttp.socket", units)
            self.assertNotIn("az-vless-entry.socket", units)
            self.assertTrue(output.call_args.args[0].startswith("FAIL|Проверка с доменом"))
            self.assertNotIn("do-not-print", str(output.call_args_list))

    def test_domain_and_warp(self):
        self.output.write_text(json.dumps(dict(port=443, az="10.0.1.0/24", vpn="10.0.2.0/24",
                                               fake="198.18.0.0/15", dns="udp+tcp", mapping="tcp-ok",
                                               token="do-not-print", xhttp_port=8443,
                                               warp=dict(policies=[dict(mode="az", route_and_nat=True)]))))
        result = self.invoke(0)
        self.assertEqual(result["problems"], 0)
        messages = [row["text"] for row in result["checks"] if row["status"] == "OK"]
        self.assertIn("TCP через Fake IP проверен", messages)
        self.assertIn("Маршрут и NAT WARP подтверждены · AntiZapret", messages)
        self.assertTrue(any("8443" in text for text in messages))

    def test_malformed_report_never_leaks_output(self):
        self.output.write_text('{"port":443,"token":"do-not-print"}')
        result = self.invoke(1)
        self.assertEqual(result["problems"], 1)
        self.assertTrue(result["checks"][-1]["text"].startswith("Не удалось прочитать диагностику VLESS"))


class DeepTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.p = deep.Probe("vpn", "vpn-awg", "10.28.9.1",
                            self.root / "awg", self.root / "dest", self.root / "run")
        self.os = FakeOS(self.p)

    def run_probe(self):
        with patch.object(deep.subprocess, "run", side_effect=self.os.run), \
             patch.object(deep.time, "sleep"):
            return self.p.run()

    def test_restored_hostname_stays_in_export_but_probe_uses_only_veth(self):
        report = self.run_probe()
        self.assertTrue(any("handshake проходит" in r["text"] for r in report))
        self.assertFalse(any(r["status"] == "FAIL" for r in report), report)
        self.assertIn("Endpoint = 10.199.0.1:36196", self.os.configured)
        self.assertNotIn("DNS =", self.os.configured)
        self.assertNotIn("Address =", self.os.configured)
        self.assertNotIn("MTU =", self.os.configured)
        self.assertIn("PrivateKey = secret-do-not-print", self.os.configured)
        self.assertIn("H1 = 10-20", self.os.configured)
        self.assertEqual(self.os.exported, CONF)
        self.assertNotIn("vpn.example.test", self.os.configured)
        self.assertTrue(any("внешний адрес" in r["text"] for r in report))
        self.assertNotIn("secret-do-not-print", str(report))
        self.assertFalse(self.p.client.exists())
        self.assertEqual(list(self.p.run_dir.glob("awgdoc-*")), [])
        self.assertTrue(any(c[:3] == ["ip", "netns", "del"] for c in self.os.calls))
        self.assertFalse(any(c[0] in ("iptables", "getent") or "default" in c or "via" in c
                             for c in self.os.calls))
        self.assertIn(["awg", "show", self.p.iface, "listen-port"], self.os.calls)

    def test_stale_ip_and_v6_are_not_routed_or_resolved(self):
        for host in ("198.51.100.8", "[2001:db8::1]", "restored.invalid."):
            with self.subTest(host=host):
                self.os.conf = CONF.replace("vpn.example.test", host)
                self.os.routes = [{"dst": "10.199.0.0/30"}]
                report = self.run_probe()
                self.assertFalse(any(r["status"] == "FAIL" for r in report), report)
                self.assertIn("Endpoint = 10.199.0.5:36196", self.os.configured)
                self.assertEqual(self.os.exported, self.os.conf)
                self.assertNotIn(host, str(self.os.calls))
                self.assertFalse(any("via" in c or "getent" in c for c in self.os.calls))

    def test_mismatched_live_port_fails_before_network_and_removes_peer(self):
        self.os.port = "40123"
        report = self.run_probe()
        self.assertTrue(any("порт Endpoint" in r["text"] for r in report if r["status"] == "FAIL"))
        self.assertFalse(any(c[:3] == ["ip", "netns", "add"] for c in self.os.calls))
        self.assertFalse(self.p.client.exists())
        self.assertNotIn("secret-do-not-print", str(report))

    def test_each_setup_failure_is_distinct_and_owned_peer_is_removed(self):
        cases = [
            lambda a: a[:2] == [str(self.p.dest / "client-awg.sh"), "add"],
            lambda a: a[:3] == ["ip", "netns", "add"],
            lambda a: a[:3] == ["ip", "link", "add"],
            lambda a: a[:3] == ["ip", "addr", "add"],
            lambda a: a[:3] == ["ip", "route", "add"],
            lambda a: a[-1] == "listen-port",
            lambda a: a[:2] == ["awg", "setconf"],
        ]
        for fail in cases:
            with self.subTest(case=cases.index(fail)):
                self.os.calls.clear()
                self.p.reports.clear()
                self.p.namespace_owned = self.p.veth_owned = self.p.client_owned = False
                self.p.cleaning = False
                self.os.fail = fail
                report = self.run_probe()
                self.assertTrue(any(r["status"] == "FAIL" for r in report), report)
                self.assertFalse(any("handshake проходит" in r["text"] for r in report))
                self.assertNotIn("secret-do-not-print", str(report))
                self.assertFalse(self.p.client.exists())

    def test_timeout_after_successful_start_is_not_a_setup_error(self):
        self.os.handshake = "peer-public\t0\n"
        report = self.run_probe()
        self.assertTrue(any("временный клиент AWG2 запущен" in r["text"] for r in report))
        self.assertTrue(any("не получен за 30 с" in r["text"] for r in report))
        self.assertFalse(self.p.client.exists())

    def test_empty_or_invalid_handshake_response_never_means_success(self):
        for value in ["", "peer-public\tnan\n", "peer1\t1\npeer2\t2\n"]:
            self.os.handshake = value
            self.p.reports.clear()
            report = self.run_probe()
            self.assertTrue(any("не вернул состояние" in r["text"] for r in report))
            self.assertFalse(any("handshake проходит" in r["text"] for r in report))

    def test_no_subnet_overlap(self):
        self.os.routes = [{"dst": "10.199.0.0/30"}, {"dst": "default"}]
        self.run_probe()
        self.assertTrue(any("10.199.0.5/30" in c for c in self.os.calls))

    def test_exhausted_subnet_does_not_create_a_client(self):
        self.os.routes = [{"dst": "10.199.0.0/24"}]
        report = self.run_probe()
        self.assertTrue(any("нет свободной /30" in r["text"] for r in report))
        self.assertFalse(self.p.client.exists())
        self.assertFalse(any("add" in c for c in self.os.calls))

    def test_stop_after_link_add_still_removes_veth_and_peer(self):
        self.os.stop_after = lambda a: a[:3] == ["ip", "link", "add"]
        report = self.run_probe()
        self.assertTrue(any("прерван" in r["text"] for r in report))
        self.assertTrue(any(c[:3] == ["ip", "link", "del"] for c in self.os.calls))
        self.assertFalse(self.p.client.exists())

    def test_cleanup_failure_does_not_skip_remaining_cleanup(self):
        self.os.fail = lambda a: a[:3] == ["ip", "netns", "del"]
        report = self.run_probe()
        self.assertTrue(any("очистить" in r["text"] for r in report))
        self.assertTrue(any(c[:3] == ["ip", "netns", "del"] for c in self.os.calls))
        self.assertFalse(self.p.client.exists())

    def test_veth_disappearing_during_namespace_teardown_is_not_failure(self):
        real_run = self.os.run
        gone = False

        def racing_run(args, **kwargs):
            nonlocal gone
            result = real_run(args, **kwargs)
            if args[:3] == ["ip", "link", "del"]:
                gone = True
                result.returncode = 1
            if args[:3] == ["ip", "link", "show"] and gone:
                result.returncode = 1
            return result

        self.os.run = racing_run
        report = self.run_probe()
        self.assertFalse(any(r["status"] == "FAIL" for r in report), report)
        self.assertFalse(self.p.client.exists())

    def test_busy_lock_does_not_touch_network(self):
        with patch.object(deep.fcntl, "flock", side_effect=BlockingIOError):
            report = self.run_probe()
        self.assertEqual(report[0]["status"], "WARN")
        self.assertEqual(self.os.calls, [])

    def test_v3_forces_userspace_and_sends_header_protection_via_uapi(self):
        self.p.service, self.p.layer = "vpn3", 3
        self.os.conf = CONF.replace("Jc = 5", "HeaderProtectionKey = "
                                    + base64.b64encode(bytes(32)).decode()
                                    + "\nContentPaddingAddition = 44-127"
                                    + "\nRekeyAfterTime = 117-140"
                                    + "\nRekeyTimeout = 5-8"
                                    + "\nRejectAfterTime = 167-206"
                                    + "\nKeepaliveTimeout = 9-16"
                                    + "\nRandomTrailers = on\nDisableCookies = off\nMaxHandshakeAttempts = 17-19\nJc = 5")
        daemon = MagicMock()
        def after_base(_pairs):
            self.assertIsNotNone(self.os.configured,
                                 "header protection must follow the base config")

        with patch.object(deep.subprocess, "Popen", return_value=daemon) as popen, \
             patch.object(self.p, "wait_v3"), \
             patch.object(self.p, "apply_v3", side_effect=after_base) as uapi:
            report = self.run_probe()
        self.assertTrue(any("handshake проходит" in r["text"] for r in report), report)
        self.assertEqual(popen.call_args.args[0][-3:], ["amneziawg-go", "-f", self.p.name])
        self.assertIn("Endpoint = 10.199.0.1:36196", self.os.configured)
        self.assertIn("random_trailers=1", uapi.call_args.args[0])
        self.assertIn("disable_cookies=0", uapi.call_args.args[0])
        self.assertIn("header_protection_key=" + "00" * 32, uapi.call_args.args[0])
        for pair in ["content_padding_addition=44-127", "rekey_after_time=117-140",
                     "rekey_timeout=5-8", "reject_after_time=167-206",
                     "keepalive_timeout=9-16", "max_handshake_attempts=17-19"]:
            self.assertIn(pair, uapi.call_args.args[0])
        self.assertNotIn("HeaderProtectionKey", self.os.configured)
        self.assertNotIn("ContentPaddingAddition", self.os.configured)
        self.assertFalse(any("amneziawg" in c for c in self.os.calls))
        daemon.terminate.assert_called_once()

    def test_v3_scalar_supported_and_malformed_ranges_rejected(self):
        source, target = self.root / "source.conf", self.root / "probe.conf"
        source.write_text(CONF.replace("Jc = 5", "ContentPaddingAddition = 17"))
        self.assertEqual(deep.prepare_config(source, target, 3, "10.199.0.1")[3],
                         ["content_padding_addition=17"])
        for value in ["127-44", "-1", "1-2-3", "1.2", "1 - 2", "secret"]:
            source.write_text(CONF.replace("Jc = 5", "RekeyTimeout = " + value))
            with self.subTest(value=value), self.assertRaises(deep.ProbeError) as error:
                deep.prepare_config(source, target, 3, "10.199.0.1")
            self.assertNotIn("secret", str(error.exception))

    def test_uapi_requires_complete_positive_ack(self):
        path = self.p.run_dir / "amneziawg" / f"{self.p.name}.sock"
        path.parent.mkdir(parents=True)
        path.touch()
        for response in [b"", b"errno=0\n", b"errno=22\n\n", b"junk\n\n"]:
            fake = MagicMock()
            fake.__enter__.return_value = fake
            fake.recv.side_effect = [response, b""]
            with patch.object(deep.socket, "socket", return_value=fake):
                with self.assertRaises(deep.ProbeError):
                    self.p.apply_v3(["header_protection_key=" + "00" * 32])
        fake = MagicMock()
        fake.__enter__.return_value = fake
        fake.recv.return_value = b"errno=0\n\n"
        with patch.object(deep.socket, "socket", return_value=fake):
            self.p.apply_v3(["content_padding_addition=17"])

    def test_installer_ships_helper_and_doctor_calls_it(self):
        install = (ROOT / "patches/antizapret-awg-integration.sh").read_text()
        doctor = (ROOT / "overlay/bin/awg-doctor.sh").read_text()
        self.assertIn('"$OVERLAY/bin/awg-doctor-deep.py"', install)
        self.assertIn('"$OVERLAY/bin/awg-doctor-vless.py"', install)
        self.assertIn('python3 "$deep_impl" "$DOC_SVC"', doctor)
        for service in ('vpn', 'vpn3', 'vpn31', 'antizapret', 'antizapret3', 'antizapret31'):
            self.assertIn(f'probe_tunnel {service} ', doctor)

    def test_local_probe_does_not_hide_invalid_endpoints(self):
        source, target = self.root / "source.conf", self.root / "probe.conf"
        for value in ("", "no-port", ":1", "host:0", "999.1.1.1:1", "bad host:1", "e..org:1",
                      "example.org:65536", "[xyz]:443", "host:1\nEndpoint = other:1"):
            source.write_text(CONF.replace("vpn.example.test:36196", value))
            with self.subTest(value=value), self.assertRaises(deep.ProbeError):
                deep.prepare_config(source, target, 3, "10.199.0.1")
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
