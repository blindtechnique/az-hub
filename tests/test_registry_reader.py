"""Only synthetic credentials. Exercise the service with a separate Linux UID."""
import asyncio
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"overlay/bin"), str(ROOT/"bot")]
import aiogram_stub
aiogram_stub.install()
import az_bot_reader as service
import az_clients
import az_metrics
import az_bot_presence as live
import registry_reader as reader


def xray(name):
    assert name == "alex"
    return dict(online=True, total=1, addresses=[dict(ip="8.8.8.8", modes=["az", "vpn", "private-test"])])


class RegistryReader(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.root = self.work/"private"
        self.root.mkdir(mode=0o700)
        self.acl = self.root / "opt/antizapret-awg/bot.env"
        self.acl.parent.mkdir(parents=True)
        self.acl.write_text("AWG_BOT_ADMINS=42,43,44\n")
        self.acl.chmod(0o600)
        conf = self.root/"etc/wireguard/antizapret.conf"
        conf.parent.mkdir(parents=True)
        conf.write_text("[Interface]\nPrivateKey = private-test\n# Client = alex\n[Peer]\nPublicKey = public-test\n")
        state = self.root/"etc/antizapret-vless/state.json"
        state.parent.mkdir()
        state.write_text(json.dumps({"users":{"alex":{"az":"key-1","vpn":"key-2","expires":0}}}))
        a, b = az_clients.request(self.root, "list")["clients"]
        self.key = a["id"]
        for op, arg in [("merge",b["id"]), ("describe","<phone> & office")]:
            plan = az_clients.request(self.root,op,self.key,arg)
            az_clients.request(self.root,op,self.key,arg,plan["confirm"])

    def merged(self):
        pki = self.root / "etc/openvpn/easyrsa3/pki"
        pki.mkdir(parents=True)
        (pki/"ca.crt").write_text("private-test")
        (pki/"index.txt").write_text("V\t361231235959Z\t\t0ABC\tunknown\t/CN=alex\n")
        other, = [c["id"] for c in az_clients.request(self.root, "list")["clients"] if c["id"] != self.key]
        plan = az_clients.request(self.root, "merge", self.key, other)
        az_clients.request(self.root, "merge", self.key, other, plan["confirm"])
        return az_clients.request(self.root, "show", self.key)

    @staticmethod
    def openvpn():
        row = dict(cn="alex", ip="1.1.1.1", tunnel="vpn-udp", tx=2048, rx=256, since="1750000000")
        return [row] * 10 + [dict(row, cn="someone", ip="8.8.4.4")], False

    def test_list_dot_uses_credential_snapshot_without_probing_per_user(self):
        import sqlite3
        from client_list import hub_list
        card = self.merged()
        uid = next(p["traffic_id"] for p in card["profiles"] if p["source"] == "vless")
        ref = next(p["ref"] for p in card["profiles"] if p["source"] == "openvpn")
        now = int(time.time())
        db = sqlite3.connect(self.root / az_clients.STORE.parent / "stats.db")
        self.addCleanup(db.close)
        db.executescript("""
            CREATE TABLE totals(pubkey TEXT,last_handshake INT);
            CREATE TABLE ovpn_owner(pubkey TEXT,ref TEXT);
            CREATE TABLE vless_last(identity TEXT,seen INT,checked INT);
            CREATE TABLE vless_daily(identity TEXT,day TEXT,activity INT);
        """)

        def verify(active):
            db.commit()
            with patch.object(live, "probe", side_effect=AssertionError):
                data = service.view(self.root, "list", "")
            self.assertNotIn(uid, json.dumps(data))
            self.assertNotIn("public-test", json.dumps(data))
            for query in ("", "alex"):
                _, keyboard = hub_list(data, query=query)
                button, = [b for row in keyboard.inline_keyboard for b in row
                           if b.callback_data == "hub:card:" + self.key]
                self.assertEqual(button.text.startswith("🟢 "), active)
                self.assertFalse(getattr(button, "style", None))

        db.execute("INSERT INTO totals VALUES (?,?)", ("public-test", now-300))
        db.execute("INSERT INTO vless_last VALUES (?,?,?)", (uid, now-5, now))
        verify(False)
        db.execute("UPDATE vless_last SET seen=checked")
        verify(True)
        db.execute("UPDATE vless_last SET seen=?,checked=?", (now-120, now-120))
        verify(False)
        db.execute("INSERT INTO vless_daily VALUES (?,?,?)", (uid, time.strftime("%Y-%m-%d", time.gmtime(now)), now))
        verify(True)
        db.execute("UPDATE vless_last SET checked=?", (now,))
        verify(False)
        db.execute("UPDATE totals SET last_handshake=?", (now,))
        verify(True)
        db.execute("DELETE FROM totals")
        db.execute("INSERT INTO totals VALUES ('session',?)", (now,))
        db.execute("INSERT INTO ovpn_owner VALUES ('session','other')")
        verify(False)
        db.execute("UPDATE ovpn_owner SET ref=?", (ref,))
        verify(True)

    def test_report_and_server_use_distinct_read_only_requests(self):
        def route(path, payload, *args, **kwargs):
            return service.read_view(self.root, json.dumps(payload).encode())

        with patch.object(reader, "exchange", side_effect=route), patch.object(service, "report") as report:
            with reader.reading_as(42):
                for command, traffic in (("traffic", True), ("server", False)):
                    report.return_value = {"text":command}
                    self.assertEqual(reader.report(command), command)
                    report.assert_called_with(self.root, "", traffic=traffic)
            report.reset_mock()
            with reader.reading_as(99), self.assertRaises(PermissionError):
                reader.report("traffic")
            report.assert_not_called()

    def test_only_read_retries_one_connection_reset(self):
        import errno
        reset = ConnectionResetError(errno.ECONNRESET, "busy")
        with reader.reading_as(42), patch.object(reader, "exchange", side_effect=[reset, {"clients":[]}]) as call:
            self.assertEqual(reader.fetch("list"), {"clients":[]})
            self.assertEqual(call.call_count, 2)
            self.assertEqual(call.call_args.args[1], {"op":"list", "actor":42})
        with reader.reading_as(42), patch.object(reader, "exchange", side_effect=PermissionError) as call:
            with self.assertRaises(PermissionError):
                reader.fetch("list")
            call.assert_called_once()
        with reader.reading_as(42), patch.object(reader, "exchange", side_effect=reset) as call:
            with self.assertRaises(ConnectionResetError):
                reader.fetch("list")
            self.assertEqual(call.call_count, 2)

    def test_quota_time_is_visible_without_private_counters(self):
        import client_card
        full = self.merged()
        full.update(quota_checked=1704067205, access_checked=1704067290,
                    budget=dict(limit=2048, used=1024, marks={"private-test": 99}))
        card = service.card_view(full)
        self.assertNotIn("access_checked", card)
        self.assertNotIn("marks", card["budget"])
        text, _ = client_card.render_card(card, [(False, [])] * len(card["profiles"]), page_available=False)
        self.assertIn("Сверка квоты · 01.01.2024 00:00:05 UTC", text)
        self.assertNotIn("Сверка квоты", client_card.budget_text({"limit": 0}, 1704067205))

    def test_online_mixed_and_legacy_details(self):
        full = self.merged()
        self.assertIsNone(live.live_sources(self.root))
        import profile_status
        def read(op, key=""):
            req = dict(op=op, actor=42)
            if key:
                req["key"] = key
            return service.read_view(self.root, json.dumps(req).encode())
        with patch.dict(os.environ, AZ_HUB_BOT_READER="1"), patch.object(reader, "fetch", side_effect=read), \
                patch.object(live, "live_sources", return_value=(self.openvpn, xray)), \
                patch.object(profile_status, "ovpn_snapshot", side_effect=AssertionError):
            data = read("show", self.key)
            self.assertNotIn("private-test", json.dumps(data))
            self.assertNotIn("8.8.4.4", json.dumps(data))
            details = asyncio.run(reader.vless_online("alex"))
            self.assertEqual(details["addresses"][0]["modes"], ["az", "vpn"])
            ovpn = asyncio.run(profile_status.ovpn_status("alex"))
            self.assertIn("8 из 10", ovpn)
            self.assertIn("20 КБ", ovpn)
            self.assertIn("2,5 КБ", ovpn)
            statuses = asyncio.run(profile_status.card_statuses(full, None, 1))
            self.assertEqual(sum(bool(s[0]) for s in statuses), 2)
            with self.assertRaises(ValueError):
                asyncio.run(reader.profile("ovpn", "unknown"))

    def test_vless_response_after_old_deadline_and_fast_openvpn(self):
        full = self.merged()
        ref = next(p["ref"] for p in full["profiles"] if p["service"] == "vless")
        ovpn = next(p["ref"] for p in full["profiles"] if p["service"] == "ovpn")
        def delayed(name):
            time.sleep(1.1)
            return xray(name)
        def delayed_openvpn():
            time.sleep(.8)
            return self.openvpn()
        with patch.object(live, "live_sources", return_value=(delayed_openvpn, delayed)):
            data = live.attach(self.root, full, service.card_view(full))
        self.assertTrue(data["traffic"][ref[:20]]["online"])
        self.assertTrue(data["traffic"][ovpn[:20]]["online"])
        self.assertNotIn("client_id", data)
        self.assertGreater(reader.CARD_READ_TIMEOUT, live.PROBE_BUDGET)
        with patch.object(live, "live_sources", return_value=(self.openvpn, xray)):
            start = time.monotonic()
            data = live.attach(self.root, full, service.card_view(full))
            self.assertLess(time.monotonic()-start, 1)
        self.assertTrue(data["traffic"][ref[:20]]["online"])

    def test_checking_only_while_pending_and_never_overrides_online(self):
        import bot_jobs
        data = service.card_view(az_clients.request(self.root, "show", self.key))
        async def draw():
            return (await reader.card(self.key))[0]
        async def visit():
            first, second = data["traffic"].values()
            first["online"], second["online"] = False, None
            with patch.object(reader, "fetch", return_value=data):
                async with bot_jobs.navigation(42):
                    self.assertIn("⚪️ <i>Проверка</i>", await draw())
                    first["online"] = True
                    self.assertIn("🟢 Онлайн", await draw())
                    first["online"] = second["online"] = False
                    self.assertIn("⚪ Офлайн", await draw())
                    second["online"] = None
                    bot_jobs._visits[42].checking_until = 0
                    self.assertIn("Активность неизвестна", await draw())
                    self.assertNotIn("Проверка", await draw())
                self.assertNotIn("Офлайн", await draw())
                data.update(missing=1, missing_labels=["AWG 2.0 · AntiZapret"])
                self.assertIn("⚠️ Профиль не найден · AWG 2.0 · AntiZapret", await draw())
                data["missing_labels"] = []
                self.assertIn("⚠️ На сервере не найден 1 профиль", await draw())
        asyncio.run(visit())

    def test_probe_timeout_keeps_history_and_other_protocol(self):
        full = self.merged()
        ref = next(p["ref"] for p in full["profiles"] if p["service"] == "vless")
        full["traffic"][ref] = dict(online=True, recent=[dict(ip="8.8.4.4", location="saved", seen=1, live=True)])
        stop = threading.Event()
        started = threading.Event()
        def slow(name):
            started.set()
            stop.wait(3)
            return xray(name)
        try:
            with patch.object(live, "live_sources", return_value=(self.openvpn, slow)), \
                    patch.object(live, "PROBE_BUDGET", 0.1):
                begin = time.monotonic()
                data = live.attach(self.root, full, service.card_view(full))
                self.assertLess(time.monotonic() - begin, 1)
                self.assertTrue(started.is_set())
                info = data["traffic"][ref[:20]]
                self.assertIsNone(info["online"])
                self.assertEqual(info["recent"], [dict(ip="8.8.4.4", location="saved", seen=1)])
                self.assertTrue(any(i["online"] for i in data["traffic"].values()))
        finally:
            stop.set()

    def test_failed_shared_probe_reports_once_and_keeps_other_protocol(self):
        profiles = [dict(service="ovpn", ref="private-a", name="first"),
                    dict(service="ovpn", ref="private-b", name="second"),
                    dict(service="vless", ref="private-c", name="alex")]
        unavailable = Mock(side_effect=RuntimeError("private first second"))
        with (patch.object(live, "live_sources", return_value=(unavailable, xray)),
              patch.object(live, "check_bindings", return_value={p["ref"] for p in profiles}),
              self.assertLogs("az_bot_presence", "WARNING") as logs):
            result = live.probe(self.root, profiles)
        unavailable.assert_called_once_with()
        self.assertEqual(set(result), {"private-c"})
        self.assertTrue(result["private-c"]["online"])
        line, = logs.output
        self.assertIn("OpenVPN", line)
        self.assertIn("RuntimeError", line)
        self.assertNotRegex(line, "private|first|second|alex")

    def test_invalid_presence_response_keeps_other_protocol(self):
        full = self.merged()
        broken = Mock(return_value={"online": "invalid"})
        with (patch.object(live, "live_sources", return_value=(self.openvpn, broken)),
              self.assertNoLogs("az_bot_presence", "WARNING")):
            view = live.attach(self.root, full, service.card_view(full))
        status = {p["service"]: view["traffic"][p["ref"][:20]]["online"] for p in full["profiles"]}
        self.assertIsNone(status["vless"])
        self.assertTrue(status["ovpn"])

    def test_wg_age_and_missing_observation(self):
        full = az_clients.request(self.root, "show", self.key)
        row = next(p for p in full["profiles"] if p["service"] != "vless")
        for service_name in ("antizapret", "vpn31"):
            row["service"] = service_name
            for hs, expected in ((821, True), (820, False), (1001, False), (0, False), (None, None)):
                full["traffic"][row["ref"]] = dict(handshake=hs, recent=[dict(ip="1.1.1.1", seen=hs)])
                with patch.object(live.time, "time", return_value=1000):
                    view = live.attach(self.root, full, service.card_view(full))
                info = view["traffic"][row["ref"][:20]]
                self.assertIs(info["online"], expected)
                self.assertEqual(bool(info["recent"][0].get("live")), expected is True)

    def test_fresh_binding_and_incomplete_openvpn(self):
        full = self.merged()
        self.assertIsNone(live.openvpn_result(([], False), "alex")["online"])
        self.assertIs(live.openvpn_result(([], True), "alex")["online"], False)
        def rotate(name):
            path = self.root/"etc/antizapret-vless/state.json"
            path.write_text(path.read_text().replace("key-1", "key-3"))
            return xray(name)
        with patch.object(live, "live_sources", return_value=(self.openvpn, rotate)):
            view = live.attach(self.root, full, service.card_view(full))
        self.assertNotIn("8.8.8.8", json.dumps(view))
        self.assertIn("1.1.1.1", json.dumps(view))
        for p in full["profiles"]:
            if p["service"] == "ovpn":
                p["certificate_record"] = "R"
        with patch.object(live, "live_sources", return_value=(self.openvpn, xray)):
            view = live.attach(self.root, full, service.card_view(full))
        self.assertNotIn("1.1.1.1", json.dumps(view))

    def test_absent_loader_and_unexpected_activity_result(self):
        with patch.object(live.importlib.util, "spec_from_file_location", return_value=None):
            with self.assertRaises(ValueError):
                live.online_module(self.root/"missing.py")
        with patch.object(live.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = b'[]'
            with self.assertRaises(ValueError):
                live.xray_online("alex@az")

    def test_vless_reader_reports_key_grant_separately_for_old_links(self):
        release = self.root/"opt/antizapret-vless/current"
        release.mkdir(parents=True)
        shutil.copyfile(ROOT/"vless/profiles.py", release/"profiles.py")
        (release/"amnezia.py").touch()
        old = dict(expires=0, page_apps=["happ"], page_json=True)
        users = {"old": old, "denied": dict(old, page_amnezia=False),
                 "allowed": dict(old, page_amnezia=True)}
        state = self.root/"etc/antizapret-vless/state.json"
        state.write_text(json.dumps(dict(port=443, base="https://example.test", users=users)))
        view = service.read_view(self.root, json.dumps(dict(actor=42, op="vless")).encode())
        self.assertTrue(all(info["native_apps"] for info in view.values()))
        self.assertEqual({name: info["page_amnezia"] for name, info in view.items()},
                         {"old":False, "denied":False, "allowed":True})

    def test_vless_reader_filters_modes_and_excludes_private_data(self):
        raw = json.dumps(dict(actor=42, op="vless")).encode()
        state = self.root/"etc/antizapret-vless/state.json"
        state.write_text(json.dumps(dict(port=443, base="https://example.test",
            users={"alex":dict(hub_access=dict(disabled_modes=["vpn"]), device_binding="private-test")})))
        with patch.object(live, "online_module") as loader:
            profile = loader.return_value
            profile.status.return_value = {"enabled":True}
            profile.transports.return_value = ["tcp"]
            profile.inputs.return_value = ["tcp"]
            profile.primary.return_value = "tcp"
            profile.page_policy.return_value = {}
            view = service.read_view(self.root, raw)
            self.assertFalse(view["alex"]["native_apps"])
            native = self.root/"opt/antizapret-vless/current/amnezia.py"
            native.parent.mkdir(parents=True, exist_ok=True)
            native.write_text("raise AssertionError('do not run the exporter in the reader')")
            self.assertTrue(service.read_view(self.root, raw)["alex"]["native_apps"])
        self.assertEqual(view["alex"]["enabled_modes"], ["az"])
        self.assertTrue(view["alex"]["hwid"])
        self.assertNotIn("private-test", json.dumps(view))

    def test_versions_never_run_a_binary_from_an_offline_root(self):
        marker = self.acl.parent/".hub-rev"
        marker.write_text("test build")
        os.utime(marker,(1704067200,1704067200))
        binary = self.root/"opt/antizapret-vless/current/xray"
        binary.parent.mkdir(parents=True)
        binary.touch()
        with patch.object(subprocess, "run") as run:
            view = service.read_view(self.root,b'{"actor":42,"op":"versions"}')
            self.assertIn("202401010000 UTC",view["text"])
            run.assert_not_called()

    def test_source_parsers_without_network(self):
        with patch.dict(os.environ, AWG_DIR=str(self.work / "awg")):
            import awg_stats
        log = self.work/"vpn-udp-status.log"
        log.write_text("OpenVPN CLIENT LIST\nalex,1.1.1.1:234,30,40,1750000000\nEND\n")
        with patch.object(awg_stats, "OVPN_RUN", self.work/"missing"), \
                patch.object(awg_stats, "OVPN_STATUS_DIR", self.work):
            result = live.openvpn_result(live.openvpn_current(), "alex")
            self.assertEqual(result["sessions"], [["vpn-udp", "1.1.1.1", "1750000000", 40, 30]])
        module = live.online_module(ROOT/"vless/online.py")
        calls = []
        def query(command, **kwargs):
            email = command[-1].removeprefix("-email=")
            calls.append(email)
            self.assertIn("--description=AZ Hub VLESS activity", command)
            self.assertIn("--property=NetworkNamespacePath=/run/netns/az-vless", command)
            self.assertIn("--property=CapabilityBoundingSet=", command)
            self.assertIn("--property=RestrictNamespaces=yes", command)
            self.assertIn("--property=IPAddressAllow=localhost", command)
            self.assertNotIn("ip", command)
            self.assertEqual(command[command.index("--")+1:], [
                "/opt/antizapret-vless/current/xray", "api", "statsonlineiplist",
                "--server=127.0.0.1:10085", "-email=" + email])
            ips = {"10.0.0.1": 2}
            if len(calls) <= 2:
                ips["::ffff:8.8.8.8"] = 1
            reply = {"name": f"user>>>{email}>>>online", "ips": ips}
            return subprocess.CompletedProcess(command, 0, json.dumps(reply).encode(), b"")
        policy = b'{"policy":{"levels":{"0":{"statsUserOnline":true}}}}'
        with (patch.object(live, "online_module", return_value=module),
              patch.object(Path, "read_bytes", return_value=policy),
              patch.object(live.subprocess, "run", query)):
            data = live.vless_result(live.vless_current("alex"))
            self.assertEqual(calls, ["alex@az", "alex@vpn"])
            self.assertEqual(data["live"], [dict(ip="8.8.8.8", live=True, modes=["az","vpn"])])
            self.assertTrue(live.vless_current("alex")["online"])
            self.assertFalse(live.vless_current("alex")["addresses"])

    def test_xray_job_fails_closed(self):
        with patch.object(live.subprocess, "run") as run:
            for bad in ("user@other", "alex@az\n", "--property=User=root", "x"*33+"@vpn"):
                with self.assertRaises(ValueError):
                    live.xray_online(bad)
            run.assert_not_called()
            for code, out, error in ((1, b"", b"failed to dial"), (0, b'{"name":"other"}', b""),
                                     (0, b'{"name":"user>>>alex@az>>>online","ips":[]}', b"")):
                run.return_value = subprocess.CompletedProcess([], code, out, error)
                with self.assertRaises(ValueError):
                    live.xray_online("alex@az")
            run.return_value = subprocess.CompletedProcess([], 1, b"", b"rpc error: code = NotFound")
            self.assertEqual(live.xray_online("alex@az"), {})

    def test_simultaneous_callbacks_and_socket_failure(self):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        full = self.merged()
        calls = []
        def read(op, key=""):
            calls.append((op, key))
            req = dict(op=op, actor=42)
            if key:
                req["key"] = key
            return service.read_view(self.root, json.dumps(req).encode())
        def slow(name):
            time.sleep(.35)
            return xray(name)
        async def exercise(bot):
            message = SimpleNamespace(chat=SimpleNamespace(type="private", id=42), message_id=1)
            async def visit(op):
                state = AsyncMock()
                state.get_data.return_value = {}
                event = SimpleNamespace(from_user=SimpleNamespace(id=42), message=message)
                return await bot.hub_menu(event, state, op)
            outputs = []
            async def show(_, text, markup):
                outputs.append(text)
            with patch.object(bot, "show", show), patch.object(bot, "hub_call", side_effect=AssertionError), \
                    patch.object(bot, "run", side_effect=AssertionError), patch.object(bot, "page_enabled", return_value=True), \
                    patch.object(bot.profile_status, "ovpn_snapshot", side_effect=AssertionError), \
                    patch.object(reader, "fetch", side_effect=read), patch.object(live, "PROBE_BUDGET", .1), \
                    patch.object(live, "live_sources", return_value=(self.openvpn, slow)):
                await asyncio.gather(*(visit(op+":"+self.key) for op in ("card","card","protocols","stats")),
                                     visit("page:0"))
                self.assertEqual(len(outputs), 5)
                self.assertTrue(any("🟢 Онлайн" in t for t in outputs))
                self.assertCountEqual(calls, [("show", self.key), ("list", "")])
                with patch.object(reader, "fetch", side_effect=OSError):
                    text, _ = await bot.hub_card(full)
                    self.assertNotIn("Офлайн", text)
                    self.assertIn("Активность неизвестна", text)
                    self.assertNotIn("не для всех", text)
                    self.assertIn("недоступен", await bot.profile_status.ovpn_status("alex"))
                    with self.assertRaises(OSError):
                        await bot.vl_call("online", "alex")
        with patch.dict(os.environ, AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42", AZ_HUB_BOT_READER="1"):
            import awg_bot as bot
            asyncio.run(exercise(bot))

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid()==0 and shutil.which("systemd-socket-activate"),
                         "needs root and systemd-socket-activate")
    def test_activated_service_sends_before_slow_worker_exits(self):
        # Accept=yes with StandardInput=socket. No persistent user, daemon or system unit.
        import signal
        self.work.chmod(0o711)
        path = str(self.work/"activated.sock")
        script = """
import socket, sys, time
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import az_bot_reader as service
def slow(name):
    time.sleep(4)
    raise TimeoutError
service.az_bot_presence.live_sources = lambda root: (None,slow)
with socket.socket(fileno=0) as conn:
    service.serve(conn,65534,Path(sys.argv[2]))
"""
        client = """
import json,socket,sys
with socket.socket(socket.AF_UNIX) as conn:
    conn.settimeout(2.5)
    conn.connect(sys.argv[1])
    conn.sendall(json.dumps({"op":"show","key":sys.argv[2],"actor":42}).encode())
    conn.shutdown(socket.SHUT_WR)
    data = json.loads(conn.makefile("rb").read())
    assert data["id"] == sys.argv[2]
    assert all(i["online"] is None for i in data["traffic"].values())
"""
        with subprocess.Popen(["systemd-socket-activate", "--accept", "--inetd", "--listen="+path,
                               sys.executable, "-IB", "-c", script, str(ROOT/"overlay/bin"), str(self.root)],
                              start_new_session=True, stderr=subprocess.PIPE, text=True) as server:
            try:
                for _ in range(100):
                    if Path(path).exists() or server.poll() is not None:
                        break
                    time.sleep(.02)
                if server.poll() is not None:
                    self.fail(server.stderr.read())
                os.chown(path, 0, 65534)
                os.chmod(path, 0o660)
                result = subprocess.run([sys.executable, "-IB", "-c", client, path, self.key],
                                        user=65534, group=65534, extra_groups=[], cwd="/", capture_output=True,
                                        text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
            finally:
                if server.poll() is None:
                    os.killpg(server.pid, signal.SIGTERM)
                server.wait(timeout=3)

    def test_isolated_device_and_unknown_vless(self):
        from unittest.mock import AsyncMock
        full = self.merged()
        profile = next(p for p in full["profiles"] if p["service"] == "vless")
        profile.update(device="phone", hwid="bound")
        full["devices"] = {"phone":dict(label="Phone", refs=[profile["ref"]], pending={"token":"sensitive"})}
        full["traffic"][profile["ref"]] = dict(recent=[dict(ip="8.8.8.8", location="ISP · City", seen=1750000000)])
        data = live.attach(self.root, full, service.card_view(full))
        self.assertNotIn("sensitive", json.dumps(data))
        self.assertNotIn(profile["ref"], json.dumps(data))
        with patch.dict(os.environ, AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42", AZ_HUB_BOT_READER="1"):
            import awg_bot as bot
            with patch.object(reader, "fetch", return_value=data) as fetch, \
                    patch.object(bot, "hub_call", side_effect=AssertionError), patch.object(bot, "show", new_callable=AsyncMock) as show:
                state = AsyncMock()
                state.get_data.return_value = {}
                asyncio.run(bot.hub_menu(None, state, "phone:"+self.key+":phone"))
                fetch.assert_called_once_with("show", self.key)
                text = show.await_args.args[1]
                for part in ("Привязка устройства (HWID) · включена","8.8.8.8","Активность неизвестна","Выпуск был прерван"):
                    self.assertIn(part, text)
                self.assertNotIn("сейчас", text)
                with patch.object(reader, "profile", return_value=data["traffic"][profile["ref"][:20]]):
                    text = asyncio.run(bot.vl_addresses("alex"))
                    self.assertIn("Активность неизвестна", text)
                    self.assertIn("8.8.8.8", text)
                    self.assertNotIn("Офлайн", text)

    def test_isolated_header_uses_only_public_hosts(self):
        setup = self.root / "root/antizapret/setup"
        setup.parent.mkdir(parents=True, exist_ok=True)
        setup.write_text("WIREGUARD_HOST='nl.example.org'\nOTHER=secret\n")
        layer = self.root / "etc/amnezia/amneziawg/services.env"
        layer.parent.mkdir(parents=True, exist_ok=True)
        layer.write_text("LAYER2=1\nLAYER3=1\nAWG_ENDPOINT2=https://bad.invalid/secret\n")
        with patch.dict(os.environ, AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42", AZ_HUB_BOT_ISOLATED="1"):
            import awg_bot as bot
            data = service.features(self.root)
            self.assertEqual(data["endpoints"], {"default":"nl.example.org"})
            with patch.object(reader, "features", return_value=data), patch.object(bot, "server_host", side_effect=AssertionError):
                self.assertIn("<code>nl.example.org</code>", bot.menu_header())
                layer.write_text("LAYER2=1\nLAYER3=1\nAWG_ENDPOINT3=custom.example.org\n")
                data.update(service.features(self.root))
                self.assertIn("AWG 3.0 · <code>custom.example.org</code>", bot.menu_header())
                self.assertIn("AWG 2.0 · <code>nl.example.org</code>", bot.menu_header())

    def test_features_do_not_disclose_secrets_or_grant_unsafe_delegation(self):
        for file, value in {
            "etc/az-hub/page.json": {"base":"https://sensitive.invalid", "enabled":True},
            "etc/antizapret-vless/state.json": {"base":"sensitive","private":"sensitive","port":443},
            "opt/antizapret-awg/.bot-superadmins.json": {"owner":42,"ids":[44,"sensitive",True]},
        }.items():
            path = self.root/file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(value))
        path.chmod(0o644)
        self.assertEqual(service.features(self.root)["delegates"], [])
        path.chmod(0o600)
        archive = self.root/"var/backups/az-hub/.resume-44.tar.gz"
        archive.parent.mkdir(parents=True)
        archive.write_text("sensitive")
        data = service.read_view(self.root, b'{"op":"features","actor":42}')
        self.assertEqual(data["delegates"], [44])
        self.assertEqual(data["resumable"], [44])
        self.assertTrue(data["page"])
        self.assertIs(data["inputs"]["port"], True)
        self.assertNotIn("sensitive", json.dumps(data))

    def test_active_wal_and_sealed_database(self):
        import az_share
        import sqlite3
        from unittest.mock import MagicMock
        path = self.root/"demo.db"
        writer = sqlite3.connect(path)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("CREATE TABLE counter(value INTEGER)")
        writer.execute("CREATE TABLE vless_daily(identity TEXT, up INTEGER, down INTEGER)")
        writer.execute("INSERT INTO vless_daily VALUES('test', 21, 20)")
        writer.execute("CREATE TABLE peers(name TEXT, pubkey TEXT)")
        writer.execute("INSERT INTO peers VALUES('alex','historical')")
        writer.execute("INSERT INTO counter VALUES(41)")
        writer.commit()
        self.assertTrue(Path(str(path)+"-wal").exists())
        def check():
            with az_clients.stats_reader(path) as db:
                self.assertEqual(db.execute("SELECT value FROM counter").fetchone()[0], 41)
                with self.assertRaises(sqlite3.OperationalError):
                    db.execute("DELETE FROM counter")
        real = sqlite3.connect
        unavailable = MagicMock()
        error = sqlite3.OperationalError("sealed mount")
        error.sqlite_errorcode = sqlite3.SQLITE_CANTOPEN
        unavailable.execute.side_effect = error
        def sealed(url, **kwargs):
            return real(url, **kwargs) if "immutable=1" in url else unavailable
        try:
            check()
            with patch.object(sqlite3,"connect",side_effect=sealed), self.assertRaises(sqlite3.OperationalError):
                check()
        finally:
            writer.close()
        with patch.object(sqlite3, "connect", side_effect=sealed):
            check()
            target = self.root / az_clients.STORE.parent / "stats.db"
            shutil.copyfile(path, target)
            card = dict(names=["alex"], profiles=[])
            group = dict(refs=[az_clients.fingerprint("awg2/antizapret", "historical")])
            self.assertEqual(az_clients.missing_peer_labels(self.root, card, group), ["AWG 2.0 · AntiZapret"])
            page = dict(refs=["vl"])
            inventory = dict(records=[dict(source="vless", ref="vl", traffic_id="test")], peer_keys={})
            self.assertEqual(az_share.account_summary(self.root, page, inventory)["used"], 41)
            with self.assertRaises(ValueError):
                az_clients.quota_module().totals(
                    self.root, {"card": dict(page, budget=dict(vless={}))}, inventory)
            Path(str(target)+"-wal").touch()
            self.assertNotIn("used", az_share.account_summary(self.root, page, inventory))
            limited = dict(page, budget=dict(limit=50, used=11))
            self.assertEqual(az_share.account_summary(self.root, limited, inventory)["used"], 11)
            self.assertEqual(az_clients.missing_peer_labels(self.root, card, group), [])
            with self.assertRaises(sqlite3.OperationalError), az_clients.stats_reader(path):
                Path(str(path)+"-wal").touch()

    def test_isolated_no_direct_commands_or_mutation(self):
        with patch.dict(os.environ, AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42", AZ_HUB_BOT_ISOLATED="1"):
            import awg_bot as bot
            with patch.object(subprocess, "run", side_effect=AssertionError), patch.object(reader, "fetch") as call:
                with self.assertRaises(reader.Restricted):
                    asyncio.run(bot.hub_call("access", self.key, "pause", "token"))
                with self.assertRaises(reader.Restricted):
                    asyncio.run(bot.vl_call("add", "new"))
                with self.assertRaises(reader.Restricted):
                    bot.run(["true"])
                call.assert_not_called()

    def test_reader_requires_current_grant_before_and_after_read(self):
        with patch.object(service, "view") as view:
            for actor in (None, True, 0, "42", 2**52):
                with self.assertRaises(ValueError):
                    service.read_view(self.root, json.dumps(dict(actor=actor, op="list")).encode())
            with self.assertRaises(PermissionError):
                service.read_view(self.root, b'{"actor":45,"op":"list"}')
            view.assert_not_called()

            def change(root, op, key):
                # Same IDs after revoke/re-grant still invalidate in-flight results.
                replacement = self.acl.with_suffix(".replacement")
                replacement.write_bytes(self.acl.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(self.acl)
                return {"clients": ["private"]}

            view.side_effect = change
            with self.assertRaises(PermissionError):
                service.read_view(self.root, b'{"actor":42,"op":"list"}')
            view.assert_called_once()

    def test_overlapping_reads_separate_administrators(self):
        async def exercise():
            async def visit(uid):
                with reader.reading_as(uid):
                    return await reader.snapshot("list")
            async def thread(fn, *args):
                await asyncio.sleep(.01)
                return fn(*args)
            def serve(path, request, timeout):
                return request["actor"]
            with patch.object(reader, "exchange", side_effect=serve) as call, \
                    patch.object(asyncio, "to_thread", side_effect=thread):
                self.assertEqual(await asyncio.gather(visit(42), visit(43), visit(42)), [42, 43, 42])
                self.assertEqual(call.call_count, 2)
                with self.assertRaises(PermissionError):
                    await reader.snapshot("list")
                self.assertEqual(call.call_count, 2)
        asyncio.run(exercise())

    def test_strict_operations(self):
        bad = [b'{"op":"features","uid":42}', b'{"op":"profile","key":"../../file"}',
               b'{"op":"overview","cmd":"list"}', b'{}',b'[]',b'{"op":"merge"}',b'{"op":"list","uid":1}',
               b'{"op":"list","op":"list"}',b'{"op":"show","key":"../file"}',
               b'{"op":"list"}\n{"op":"list"}',b'{"op":"list","confirm":""}',
               b'{"op":"list","root":"/"}',b'{"op":"list"}'+b" "*256,
               b'{"op":"show","key":"12345678901234567890","arg":"test"}']
        with patch.object(az_clients, "request") as call:
            for raw in bad + [x.replace(b'{"op"', b'{"actor":42,"op"', 1) for x in bad]:
                with self.assertRaises(ValueError):
                    service.read_view(self.root, raw)
            call.assert_not_called()
        with self.assertRaises(ValueError):
            reader.fetch("delete", self.key)

    def test_minimal_fields_and_traffic(self):
        full = az_clients.request(self.root,"show",self.key)
        row = full["profiles"][0]
        row.update(unknown="sensitive", private_key="sensitive")
        full.update(share="sensitive", access_warning="sensitive",
                    budget={"limit":4096,"used":512,"nested":"sensitive"})
        full["traffic"][row["ref"]] = dict(total=2048, down=1536, up=512, unknown="sensitive",
            recent=[dict(ip="192.0.2.1",seen=100,location="City",unknown="sensitive")])
        full["connections"]["rows"][0]["extra"] = "sensitive"
        data = service.card_view(full)
        self.assertNotIn("revision", data)
        self.assertRegex(data["connections"]["revision"], "^[0-9a-f]{24}$")
        for value in ("sensitive","traffic_id",full["revision"],"private-test","public-test","key-1","key-2",row["ref"]):
            self.assertNotIn(value,json.dumps(data))
        with patch.object(reader,"fetch",return_value=data):
            text, _ = asyncio.run(reader.card(self.key))
        for value in ("1,5 КБ","512 Б","192.0.2.1","4 КБ","&lt;phone&gt; &amp; office"):
            self.assertIn(value,text)

    def test_card_refreshes_automatically_with_original_grant_and_new_traffic(self):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, MagicMock

        full = self.merged()
        ref = full["profiles"][0]["ref"]
        reads = []

        def fetch(op, key):
            reads.append((op, key, reader._actor.get(), bot.bot_admins.request_actor()))
            n = 1024 if len(reads) <= 2 else 2048
            full["traffic"][ref] = dict(total=n, down=n, up=0, online=None if len(reads) <= 2 else True,
                                        recent=[dict(ip="192.0.2.9", seen=100, location="ISP · Город")])
            return service.card_view(full)

        async def exercise(bot):
            jobs = bot.bot_jobs
            dp = MagicMock()
            bot.bot_admins.install_guards(dp, MagicMock(), bot.is_admin)
            receive = dp.callback_query.middleware.call_args.args[0]
            m = SimpleNamespace(chat=SimpleNamespace(type="private", id=42),
                                edit_text=AsyncMock(), answer=AsyncMock())
            event = SimpleNamespace(from_user=SimpleNamespace(id=42), message=m)
            state = AsyncMock()
            state.get_data.return_value = {}
            changed = asyncio.Event()

            async def edit(text, **kwargs):
                if len(reads) >= 3:
                    changed.set()

            async def open_card(c, _):
                await bot.hub_menu(c, state, "card:" + self.key)

            m.edit_text.side_effect = edit
            with patch.object(reader, "fetch", side_effect=fetch), patch.object(jobs, "CARD_INTERVAL", .01), \
                    patch.object(bot, "page_enabled", return_value=True), patch.object(bot, "hub_call", side_effect=AssertionError):
                try:
                    await receive(open_card, event, {})
                    await asyncio.wait_for(changed.wait(), 2)
                    await receive(AsyncMock(), event, {})
                    self.assertNotIn(42, jobs._visits)
                    self.assertEqual(reads, [("show", self.key, 42, 42)] * 3)
                    first, last = m.edit_text.await_args_list
                    self.assertIn("⚪️ <i>Проверка</i>", first.args[0])
                    self.assertNotIn("Проверка", last.args[0])
                    self.assertIn("🟢 Онлайн", last.args[0])
                    self.assertIn("1 КБ", first.args[0])
                    self.assertIn("2 КБ", last.args[0])
                    for view in (first, last):
                        for label in ("Описание", "&lt;phone&gt; &amp; office", "Только для администратора",
                                      "192.0.2.9", "ISP · Город"):
                            self.assertIn(label, view.args[0])
                        self.assertNotIn("<phone>", view.args[0])
                    self.assertIn("reply_markup", last.kwargs)
                    m.answer.assert_not_awaited()
                    state.clear.assert_awaited_once()
                finally:
                    await jobs.stop_cards()

        with patch.dict(os.environ, AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42", AZ_HUB_BOT_READER="1"):
            import awg_bot as bot
            asyncio.run(exercise(bot))

    def test_wrong_uid_never_reaches_registry(self):
        a,b = socket.socketpair()
        with a, b, patch.object(az_clients,"request") as call:
            b.sendall(b'{"op":"list"}')
            b.shutdown(socket.SHUT_WR)
            service.serve(a,os.geteuid()+1,self.root)
            call.assert_not_called()
            self.assertEqual(a.recv(256), b'{"op":"list"}')

    def test_size_bound_before_dispatch(self):
        from unittest.mock import MagicMock
        import struct
        conn = MagicMock(family=socket.AF_UNIX)
        conn.getsockopt.return_value = struct.pack("3i", 1, 2001, 2001)
        conn.recv.side_effect = [b"12345", b""]
        handler = MagicMock(return_value={})
        service.serve_request(conn, 2001, self.root, handler, 4)
        handler.assert_not_called()
        conn.sendall.assert_called_once_with(b'{"error":"unavailable"}')

    def test_service_outage_has_no_fallback(self):
        with reader.reading_as(42), patch.object(reader, "SOCKET", str(self.work/"absent")), patch.object(az_clients, "request") as call:
            with self.assertRaises(OSError):
                asyncio.run(reader.browse())
            call.assert_not_called()

    def test_untrusted_server_gets_no_request(self):
        from unittest.mock import MagicMock
        import struct
        conn = MagicMock()
        conn.getsockopt.return_value = struct.pack("3i", 1, 12345, 12345)
        with reader.reading_as(42), patch.object(reader.socket, "socket") as create:
            create.return_value.__enter__.return_value = conn
            with self.assertRaises(PermissionError):
                reader.fetch("show", self.key)
        conn.sendall.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid()==0, "needs Linux root to drop process credentials")
    def test_separate_user(self):
        # The renderer has no access to the registry, VPN files or the server modules.
        ui = self.work/"ui"
        ui.mkdir()
        for filename in ("registry_reader.py","bot_jobs.py","client_card.py","client_connections.py","client_list.py","message_format.py","bot_keyboard.py"):
            shutil.copyfile(ROOT/"bot"/filename,ui/filename)
        shutil.copyfile(ROOT/"tests/aiogram_stub.py",ui/"aiogram_stub.py")
        for file in ui.iterdir():
            file.chmod(0o644)
        ui.chmod(0o755)
        self.work.chmod(0o711)
        path = str(self.work/"reader.sock")
        def contents():
            return {p:(p.stat().st_mtime_ns,p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}
        before = contents()
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(path)
            os.chown(path,0,65534)
            os.chmod(path,0o660)
            server.listen(2)
            server.settimeout(4)
            with subprocess.Popen([sys.executable,"-IB","-c",CHILD,str(ui),path,self.key], user=65534,
                                  group=65534, extra_groups=[], cwd=ui, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, env={"PATH":"/usr/bin:/bin"}) as child:
                try:
                    for index in range(6):
                        conn,_ = server.accept()
                        with conn:
                            if index == 5:
                                with patch.object(az_clients, "request", side_effect=ValueError("private-test")):
                                    service.serve(conn,65534,self.root)
                            else:
                                with patch.object(live, "live_sources", return_value=(None, xray)):
                                    service.serve(conn,65534,self.root)
                    output, err = child.communicate(timeout=5)
                except (TimeoutError, subprocess.TimeoutExpired):
                    child.kill()
                    self.fail(child.communicate()[1])
                self.assertEqual(child.returncode,0,err)
                self.assertEqual(output.strip(),"ok")
        # The privileged reader records aggregate latency for card reads. The
        # renderer must not see the samples or modify any of the server files.
        after = contents()
        metrics = self.root / az_metrics.DIRECTORY / "local.db"
        self.assertEqual(metrics.parent.stat().st_mode & 0o077, 0)
        self.assertEqual(set(az_metrics.totals(self.root)), {"card"})
        _, samples = after.pop(metrics)
        for value in (self.key.encode(), b"alex", b"private-test", b"public-test", b"office"):
            self.assertNotIn(value, samples)
        self.assertEqual(before, after)


CHILD = r"""
import asyncio,os,socket,sys
from pathlib import Path
sys.path.insert(0,sys.argv[1])
import aiogram_stub
aiogram_stub.install()
import registry_reader as reader
reader.SOCKET = sys.argv[2]
reader._actor.set(42)
key = sys.argv[3]
assert os.geteuid() == 65534 and os.getgroups()==[]
try:
    (Path.cwd().parent/"private/etc/wireguard/antizapret.conf").read_bytes()
except PermissionError:
    pass
else:
    raise AssertionError("fixture visible")
text, markup = asyncio.run(reader.browse(query="office"))
assert "Результаты поиска" in text and any(b.callback_data=="hub:card:"+key for row in markup.inline_keyboard for b in row)
text, rows = asyncio.run(reader.card(key))
assert "alex" in text and "&lt;phone&gt;" in text
assert "🟢 Онлайн" in text and "8.8.8.8" in text and "сейчас" in text
assert not set(sys.modules).intersection({"az_clients", "az_bot_presence", "awg_stats"})
text, rows = asyncio.run(reader.card(key,view="protocols"))
assert "Профили и ключи" in text
assert len(rows)==3 and rows[-1]==[("⬅️ Назад","hub:extra:"+key)]
assert all(len(row)==1 and row[0][1].startswith("hub:open:"+key+":") for row in rows[:-1])
assert any("WireGuard / AWG 1.5" in button for row in rows for button,_ in row)
assert any("🟢 VLESS" in button for row in rows for button,_ in row)
for data in [b'{"op":"merge","actor":42}', b'{"op":"show","key":"00000000000000000000","actor":42}',b'{"op":"list","actor":42}']:
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(reader.SOCKET)
        client.sendall(data)
        client.shutdown(socket.SHUT_WR)
        assert client.recv(256)==b'{"error":"unavailable"}'
print("ok")
"""

class CardLifecycle(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from types import SimpleNamespace
        from unittest.mock import AsyncMock
        import bot_jobs
        self.jobs = bot_jobs
        self.default_interval = bot_jobs.CARD_INTERVAL
        self.enterContext(patch.object(bot_jobs, "CARD_INTERVAL", .002))
        self.addAsyncCleanup(bot_jobs.stop_cards)
        self.message = SimpleNamespace(chat=SimpleNamespace(id=42), edit_text=AsyncMock(), answer=AsyncMock())
        self.allowed = {42, 43}
        self.read = AsyncMock(return_value=("changed", []))

    async def start(self):
        async with self.jobs.navigation(42):
            self.jobs.watch_card(self.message, "initial", self.read, self.allowed.__contains__)
        return self.jobs._visits[42].task

    async def test_poll_interval_and_unchanged_snapshots(self):
        # One new snapshot across three polls should cause just one Telegram edit.
        from unittest.mock import call
        self.read.side_effect = [("initial", []), ("changed", []), ("changed", [])]
        with patch.object(self.jobs, "CARD_INTERVAL", self.default_interval), \
                patch.object(self.jobs.asyncio, "sleep", side_effect=[None, None, None, TimeoutError]) as wait:
            await asyncio.wait_for(await self.start(), 1)
        self.assertEqual(wait.await_args_list, [call(3.0)] * 4)
        self.assertEqual(self.read.await_count, 3)
        self.message.edit_text.assert_awaited_once()
        self.assertEqual(self.message.edit_text.await_args.args[0], "changed")
        self.message.answer.assert_not_awaited()

    async def test_back_during_slow_read_and_other_admin(self):
        entered = asyncio.Event()

        async def slow():
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                return "late", []

        self.read.side_effect = slow
        task = await self.start()
        await asyncio.wait_for(entered.wait(), 1)
        async with self.jobs.navigation(43):
            self.assertFalse(task.done())
        async with self.jobs.navigation(42):
            self.assertTrue(task.done())
        self.message.edit_text.assert_not_awaited()

    async def test_revoked_during_read(self):
        async def revoke():
            self.allowed.remove(42)
            return "sensitive", []
        self.read.side_effect = revoke
        await asyncio.wait_for(await self.start(), 1)
        self.message.edit_text.assert_not_awaited()

    async def test_expiry_and_failed_edits_never_send_new_messages(self):
        with patch.object(self.jobs, "CARD_WINDOW", .01), patch.object(self.jobs, "CARD_INTERVAL", 5):
            await asyncio.wait_for(await self.start(), 1)
        self.read.assert_not_awaited()
        self.message.edit_text.side_effect = self.jobs.TelegramAPIError("gone")
        await asyncio.wait_for(await self.start(), 1)
        self.message.edit_text.assert_awaited_once()
        self.message.answer.assert_not_awaited()
        self.assertNotIn(42, self.jobs._visits)


if __name__=="__main__":
    unittest.main()
