"""Byte preservation, segmented TLS and reserved REALITY names."""
import asyncio
import ssl
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vless"))
import entry
import page_style


def hello(name):
    output = ssl.MemoryBIO()
    tls = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), output, server_hostname=name)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        return output.read()


class Entry(unittest.IsolatedAsyncioTestCase):
    async def test_fragmented(self):
        raw = hello("Public.Test")
        payload = raw[5:]
        parts = [payload[:1], payload[1:73], payload[73:]]
        split = b"".join(raw[:3] + len(p).to_bytes(2, "big") + p for p in parts)
        for data, expected in [(raw, b"public.test"), (split, b"public.test"),
                               (hello(None), None), (raw[:-2], None),
                               (b"PROXY TCP4 forged", None), (b"\x16\x03\x03\xff\xff", None)]:
            reader = asyncio.StreamReader()
            saved = bytearray()
            task = asyncio.create_task(entry.inspect_hello(reader, saved))
            for byte in data:
                reader.feed_data(bytes([byte]))
                await asyncio.sleep(0)
            reader.feed_eof()
            self.assertEqual(await task, expected)
            self.assertEqual(bytes(saved) + await reader.read(), data)

    async def test_forward(self):
        for name in ("public.test", "old.test", None):
            raw = hello(name) + b"extra"
            reader = asyncio.StreamReader()
            reader.feed_data(raw)
            reader.feed_eof()
            with patch.object(entry, "public_name", return_value=b"public.test"), tempfile.TemporaryDirectory() as d:
                async def echo(r, w):
                    w.write(await r.read())
                    await w.drain()
                    w.close()

                path = d + "/site"
                async with await asyncio.start_server(echo, "127.0.0.1", 0) as tcp, await asyncio.start_unix_server(echo, path) as web:
                    target = tcp.sockets[0].getsockname()
                    class Client:
                        data = b""
                        def get_extra_info(self, key):
                            return ("192.0.2.1", 5000) if key == "peername" else ("203.0.113.1", 443)
                        def write(self, chunk):
                            self.data += chunk
                        async def drain(self): pass
                        def write_eof(self): pass
                        def close(self): pass
                    client = Client()
                    with patch.object(entry, "WEB", path):
                        await asyncio.wait_for(entry.relay(reader, client, target), 3)
                    header = b"" if name == "public.test" else b"PROXY TCP4 192.0.2.1 203.0.113.1 5000 443\r\n"
                    self.assertEqual(client.data, header + raw)

    def test_conflicts(self):
        with tempfile.TemporaryDirectory() as d, patch.object(page_style, "FRONT", Path(d)/"site"):
            page_style.FRONT.write_bytes(page_style.shared_site("public.test"))
            for ports in (dict(port=443), dict(xhttp_port=443), dict(old_ports=[443])):
                page_style.check_shared(dict(ports, sni="other.test"))
                for names in (dict(sni="PUBLIC.test"), dict(sni="other.test", old_sni=["public.test"])):
                    with self.assertRaises(ValueError):
                        page_style.check_shared(dict(ports, **names))
            with self.assertRaises(ValueError):
                page_style.check_shared(dict(port=24443, sni="other.test"))


if __name__ == "__main__":
    unittest.main()
