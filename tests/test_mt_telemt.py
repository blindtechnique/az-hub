"""Replay Telemt control responses through the HTTP parser. Never contact a running proxy."""
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_mt_telemt as api
import az_mtproxyl as proxy

KEY = "abcdef0123456789" * 2
DOMAIN = "mirror.example"
TLS = "ee" + KEY + DOMAIN.encode().hex()
CONFIG = f"""
[general.modes]
tls = true
classic = false
secure = false
[general.links]
public_host = "nl.example"
public_port = 24443
[server]
port = 4443
[server.api]
enabled = true
listen = "127.0.0.1:9091"
[censorship]
tls_domain = "{DOMAIN}"
[access.users]
alice = "{KEY}"
""".encode()
ROW = dict(username="alice", enabled=True, in_runtime=True, current_connections=3,
           active_unique_ips_list=["192.0.2.2"], links={"tls": [
               "tg://proxy?server=nl.example&port=24443&secret=" + TLS]})
LISTENER = "LISTEN 0 128 127.0.0.1:9091 0.0.0.0:* cgroup:/system.slice/coreguardd.service"
INFO = proxy.Snapshot("coreguardd", 4443, "0" * 64, "", "a" * 32)


class Wire:
    def __init__(self):
        self.payload = dict(ok=True, data=[deepcopy(ROW)], revision="0" * 64)
        self.status = 200
        self.content_type = "application/json; charset=utf-8"
        self.sent = b""
        self.closed = False

    def setsockopt(self, *args):
        pass

    def sendall(self, data):
        self.sent += data

    def makefile(self, mode):
        data = self.payload if isinstance(self.payload, bytes) else json.dumps(self.payload).encode()
        return io.BytesIO((f"HTTP/1.1 {self.status} test\r\nContent-Type: {self.content_type}\r\n"
                           f"Content-Length: {len(data)}\r\n\r\n").encode() + data)

    def close(self):
        self.closed = True


class LocalTelemt(unittest.TestCase):
    def setUp(self):
        self.cfg = tomllib.loads(CONFIG.decode())
        self.wire = Wire()
        self.connect = self.enterContext(patch.object(socket, "create_connection", return_value=self.wire))
        self.runtime = self.enterContext(patch.object(proxy, "_runtime", return_value=INFO.invocation))
        self.query = self.enterContext(patch.object(proxy, "_query", return_value=LISTENER))
        self.disk = self.enterContext(patch.object(proxy, "_read", return_value=CONFIG))

    def users(self):
        return api.users(Path("/"), INFO, self.cfg)

    def refused(self):
        with self.assertRaises(proxy.Refused) as exc:
            self.users()
        self.assertNotIn(KEY, str(exc.exception))
        self.assertNotIn(DOMAIN, str(exc.exception))

    def test_only_link_and_count_leave_adapter(self):
        self.assertEqual(self.users(), dict(alice=dict(connections=3,
            link="https://t.me/proxy?server=nl.example&port=24443&secret=" + TLS)))
        self.assertEqual(self.connect.call_args.args[0], ("127.0.0.1", 9091))
        self.assertEqual(self.wire.sent.splitlines()[0], b"GET /v1/users HTTP/1.1")
        for field in (KEY, "alice", "nl.example", DOMAIN, "Authorization"):
            self.assertNotIn(field.encode(), self.wire.sent)
        self.assertTrue(self.wire.closed)
        self.assertEqual(self.runtime.call_count, 2)
        self.assertEqual(self.query.call_count, 2)

    def test_address_discovery_and_other_enabled_modes(self):
        del self.cfg["general"]["links"]
        row = self.wire.payload["data"][0]
        for mode, payload in (("tls", TLS), ("secure", "dd" + KEY), ("classic", KEY)):
            self.cfg["general"]["modes"] = dict(tls=mode == "tls", secure=mode == "secure", classic=mode == "classic")
            row["links"] = {mode: [f"tg://proxy?server={address}&port=4443&secret={payload}"
                                   for address in ("0.0.0.0", "UNKNOWN", "203.0.113.8")]}
            self.assertTrue(self.users()["alice"]["link"].endswith("203.0.113.8&port=4443&secret=" + payload))
        self.cfg["server"]["listeners"] = [dict(ip="203.0.113.7")]
        self.refused()
        self.cfg["server"]["listeners"][0]["announce_ip"] = "203.0.113.8"
        self.assertIn("203.0.113.8", self.users()["alice"]["link"])
        self.cfg["general"]["modes"]["classic"] = False
        self.refused()

    def test_api_socket_identity_and_restart(self):
        for output in ("", "LISTEN", LISTENER.replace("127.0.0.1", "0.0.0.0"),
                       LISTENER.replace("coreguardd", "other"), LISTENER + "\n" + LISTENER):
            self.query.return_value = output
            self.refused()
        self.connect.assert_not_called()
        self.query.return_value = LISTENER
        self.runtime.side_effect = [INFO.invocation, "b" * 32]
        self.refused()
        self.assertTrue(self.wire.closed)
        self.runtime.side_effect = subprocess.TimeoutExpired([KEY], 1)
        self.refused()

    def test_only_exact_loopback_and_never_auth(self):
        with self.assertRaises(proxy.Refused):
            api.users(Path("/offline"), INFO, self.cfg)
        for changes in (dict(auth_header=KEY), dict(enabled=1), dict(enabled=False),
                        dict(listen="localhost:9091"), dict(listen="127.0.0.1:99999"),
                        dict(listen="0.0.0.0:9091"), dict(listen="127.0.0.1:4443"),
                        dict(listen="127.0.0.1:9091@host")):
            self.cfg["server"]["api"] = dict(dict(enabled=True, listen="127.0.0.1:9091"), **changes)
            self.refused()
        self.connect.assert_not_called()
        self.cfg["server"]["api"]["listen"] = "[::1]:9091"
        self.query.return_value = LISTENER.replace("127.0.0.1", "[::1]")
        self.users()
        self.assertEqual(self.connect.call_args.args[0], ("::1", 9091))

    def test_malformed_or_ambiguous_envelopes(self):
        for payload in ({"ok": False}, {"ok": 1}, {"ok": True, "data": {}},
                        b'{"ok":true,"ok":true}', b'{"invalid":', b"\xff", b" " * (api._LIMIT + 1)):
            self.wire.payload = payload
            self.refused()
        self.wire.payload = dict(ok=True, data=[ROW])
        self.wire.status = 302
        self.refused()
        self.wire.status = 200
        self.wire.content_type = "text/html"
        self.refused()
        self.connect.side_effect = TimeoutError(KEY)
        self.refused()

    def test_stale_disabled_or_duplicate_users(self):
        for changes in (dict(current_connections=-1), dict(current_connections=True),
                        dict(current_connections=2**64), dict(in_runtime=False), dict(enabled=False),
                        dict(enabled=1), dict(username="bob")):
            self.wire.payload["data"] = [dict(ROW, **changes)]
            self.refused()
        self.wire.payload["data"] = []
        self.refused()
        self.wire.payload["data"] = [ROW, ROW]
        self.cfg["access"]["users"]["bob"] = "2" * 32
        self.refused()
        self.cfg["access"]["users"]["bob"] = KEY.upper()
        self.refused()

    def test_bad_link_must_not_fall_back_to_another_protocol(self):
        row = self.wire.payload["data"][0]
        valid = ROW["links"]["tls"][0]
        for source in (valid + "&other=1", valid.replace("tg://", "https://"),
                       valid.replace("nl.example", "foreign.example"), valid.replace("nl.example", "127.0.0.1"),
                       valid.replace("24443", "4443"), valid.replace(KEY, "3" * 32), valid[:-2], valid + "#other"):
            row["links"] = {"tls": [source], "secure": [valid.replace(TLS, "dd" + KEY)]}
            self.refused()
        row["links"] = {}
        self.refused()
        row["links"] = ROW["links"]
        self.cfg["censorship"]["tls_domain"] = "changed.example"
        self.refused()
        self.cfg["censorship"]["tls_domain"] = "bad.domain&port=443"
        self.refused()

    def test_only_missing_state_endpoint_selects_alternate_verification(self):
        for code in (401, 403, 404, 500):
            with self.subTest(code=code):
                self.wire.status = code
                with self.assertRaises(proxy.Refused) as exc:
                    api._request(Path("/"), INFO, self.cfg, "/v1/config/state?sections=access")
                self.assertEqual(isinstance(exc.exception, api._NoState), code == 404)
        self.wire.status = 404
        with self.assertRaises(proxy.Refused) as exc:
            self.users()
        self.assertNotIsInstance(exc.exception, api._NoState)

    def test_access_publication_matches_exact_file(self):
        raw_path = b"/opt/mtproxyl/mtproxy/telemt.toml"
        revision = hashlib.sha256(b"telemt-config-manifest-v1\0" + struct.pack("<Q", len(raw_path)) +
                                  raw_path + struct.pack("<Q", len(CONFIG)) + CONFIG).hexdigest()
        data = dict(sections=["access"], desired_status="valid", desired_revision=revision,
                    runtime_sample_current=True, comparison=dict(status="published_match"))
        self.wire.payload = dict(ok=True, data=data, revision=revision)
        self.assertTrue(api.applied(Path("/"), INFO, self.cfg))
        self.assertIn(b"GET /v1/config/state?sections=access ", self.wire.sent)
        for change in (dict(sections=["general"]), dict(desired_status="busy"), dict(desired_revision="b" * 64),
                       dict(runtime_sample_current=False), dict(comparison=dict(status="pending_publication"))):
            self.wire.payload["data"] = dict(data, **change)
            self.assertFalse(api.applied(Path("/"), INFO, self.cfg))
        self.wire.payload["data"] = data
        self.disk.return_value = CONFIG + b"\n"
        self.assertFalse(api.applied(Path("/"), INFO, self.cfg))
        self.disk.return_value = CONFIG
        self.cfg["access"]["users"].clear()
        self.assertFalse(api.applied(Path("/"), INFO, self.cfg))
        self.connect.side_effect = TimeoutError(KEY)
        with self.assertRaises(proxy.Refused):
            api.applied(Path("/"), INFO, self.cfg)
        self.wire.status = 401
        self.connect.side_effect = None
        with self.assertRaises(proxy.Refused):
            api.applied(Path("/"), INFO, self.cfg)


if __name__ == "__main__":
    unittest.main()
