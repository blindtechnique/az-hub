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
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"overlay/bin"), str(ROOT/"bot")]
import aiogram_stub
aiogram_stub.install()
import az_bot_reader as service
import az_clients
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
        def query(ns, binary, email):
            calls.append(email)
            return {"::ffff:8.8.8.8":1, "10.0.0.1":2}
        module.query = query
        policy = b'{"policy":{"levels":{"0":{"statsUserOnline":true}}}}'
        with patch.object(live, "online_module", return_value=module), patch.object(Path, "read_bytes", return_value=policy):
            data = live.vless_result(live.vless_current("alex"))
            self.assertEqual(calls, ["alex@az", "alex@vpn"])
            self.assertEqual(data["live"], [dict(ip="8.8.8.8", live=True, modes=["az","vpn"])])
            module.query = lambda *a: {"10.0.0.1":1}
            self.assertTrue(live.vless_current("alex")["online"])
            self.assertFalse(live.vless_current("alex")["addresses"])

    def test_simultaneous_callbacks_and_socket_failure(self):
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
            async def visit(op):
                state = AsyncMock()
                state.get_data.return_value = {}
                return await bot.hub_menu(None, state, op)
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
                    self.assertIn("не для всех", text)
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
                for part in ("HWID · привязан","8.8.8.8","Активность неизвестна","Выпуск был прерван"):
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
        import sqlite3
        from unittest.mock import MagicMock
        path = self.root/"demo.db"
        writer = sqlite3.connect(path)
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("CREATE TABLE counter(value INTEGER)")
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
        data = service.card_view(full)
        for value in ("sensitive","traffic_id","revision","private-test","public-test","key-1","key-2",row["ref"]):
            self.assertNotIn(value,json.dumps(data))
        with patch.object(reader,"fetch",return_value=data):
            text, _ = asyncio.run(reader.card(self.key))
        for value in ("1,5 КБ","512 Б","192.0.2.1","4 КБ","&lt;phone&gt; &amp; office"):
            self.assertIn(value,text)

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
        for filename in ("registry_reader.py","bot_jobs.py","client_card.py","client_list.py","message_format.py","bot_keyboard.py"):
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
        self.assertEqual(before,contents())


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
assert len(rows)==4 and "Протоколы" in text
assert any("🟢 VLESS" in button for row in rows for button,_ in row)
for data in [b'{"op":"merge","actor":42}', b'{"op":"show","key":"00000000000000000000","actor":42}',b'{"op":"list","actor":42}']:
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(reader.SOCKET)
        client.sendall(data)
        client.shutdown(socket.SHUT_WR)
        assert client.recv(256)==b'{"error":"unavailable"}'
print("ok")
"""

if __name__=="__main__":
    unittest.main()
