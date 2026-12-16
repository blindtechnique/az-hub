"""Real nginx on high loopback ports. No system configuration or reload."""
from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import shutil
import socket
import socketserver
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
import unittest

SRC = Path(__file__).resolve().parents[1] / "vless"
sys.path.insert(0, str(SRC))
import home_site


class Backend(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        token = self.path[1:]
        self.send_response({"1"*64: 200, "2"*64: 503, "3"*64: 403}.get(token, 404))
        self.send_header("X-AZ-Page", "1")
        self.end_headers()
        self.wfile.write(b"upstream")


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(shutil.which("nginx") and shutil.which("openssl"), "requires nginx and openssl")
class PublicErrors(unittest.TestCase):
    def test_sites(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            root.chmod(0o755)
            sp.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", "key", "-out", "cert", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=IP:127.0.0.1"], cwd=root, check=True, capture_output=True)
            ctx = ssl.create_default_context(cafile=str(root/"cert"))
            with socketserver.UnixStreamServer(str(root/"backend"), Backend) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    self.check_server(root, ctx)
                finally:
                    server.shutdown()
                    thread.join()

    def check_server(self, root, ctx):
        http, tls = port(), port()
        while http == tls:
            tls = port()
        (root/"reading.conf").write_bytes(home_site.routes().replace(b"/opt/az-hub-page", bytes(root)))
        acme = (SRC/"subscription-http.conf.in").read_text().replace("listen 80", f"listen 127.0.0.1:{http}")
        acme = acme.replace("/opt/az-hub-page", str(root)).replace("/var/www/az-acme", str(root))
        page = (SRC/"page-nginx.conf").read_text().replace("/run/az-hub-page.sock", str(root/"backend"))
        conf = (SRC/"subscription-tls.conf.in").read_text().replace("listen HTTPS_PORT", f"listen 127.0.0.1:{tls}")
        conf = conf.replace("/etc/letsencrypt/live/HOST_NAME/fullchain.pem", "cert").replace(
            "/etc/letsencrypt/live/HOST_NAME/privkey.pem", "key").replace("HOST_NAME", "127.0.0.1")
        conf = conf.replace("include /etc/az-subscription/pages/*.conf;", page + home_site.routes(private=True).decode())
        conf = conf.replace("/opt/az-hub-page", str(root)).replace("include /etc/az-subscription/guard/*.conf;", "")
        conf = conf.replace("http://127.0.0.1:18089/", f"http://unix:{root}/backend:/")
        (root/"test.conf").write_text("daemon off; master_process off; pid test.pid; error_log stderr; events {} "
                                      "http { access_log off; client_body_temp_path body; proxy_temp_path proxy; "
                                      "fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi; "
                                      + acme + conf + "}")
        def fetch(path, plain=False):
            conn = HTTPConnection("127.0.0.1", http, timeout=3) if plain else HTTPSConnection(
                "127.0.0.1", tls, context=ctx, timeout=3)
            with closing(conn):
                conn.request("GET", path)
                reply = conn.getresponse()
                return reply.status, reply.headers, reply.read()
        with sp.Popen(["nginx", "-e", "stderr", "-p", str(root), "-c", str(root/"test.conf")],
                      cwd=root, stderr=sp.PIPE) as proc:
            try:
                for _ in range(60):
                    if proc.poll() is not None:
                        self.fail(proc.stderr.read().decode())
                    try:
                        fetch("/ready", True)
                        break
                    except ConnectionRefusedError:
                        time.sleep(.05)
                probe = "/connect/"+"0"*64
                templates = sorted(SRC.glob("home*.html"))
                self.assertGreaterEqual(len(templates), 4)
                for template in templates:
                    expected = home_site.render(template.read_bytes())["public-404.html"]
                    (root/"public-404.html").write_bytes(expected)
                    cases = [("/wrong", True), ("/read/unknown", False), ("/unknown.css", False)]
                    if template == templates[0]:
                        cases.extend([("/?token=hidden", False), ("/connect/no", False), (probe, False),
                                      ("/az/"+"0"*64, False), ("/404.html", False)])
                    for path, plain in cases:
                        with self.subTest(template=template.name, path=path):
                            status, headers, body = fetch(path, plain)
                            self.assertEqual(status, 404)
                            self.assertEqual(headers.get_content_type(), "text/html")
                            self.assertEqual(headers["Cache-Control"], "no-store")
                            self.assertEqual(headers["Referrer-Policy"], "no-referrer")
                            self.assertEqual(body, expected)
                            if path == probe:
                                self.assertEqual(headers["X-AZ-Page"], "1")
                challenge = root/".well-known/acme-challenge/test"
                challenge.parent.mkdir(parents=True)
                challenge.write_bytes(b"challenge")
                self.assertEqual(fetch("/.well-known/acme-challenge/test", True)[2], b"challenge")
                for key, code in (("1", 200), ("2", 503), ("3", 403)):
                    status, _, body = fetch("/connect/" + key*64)
                    self.assertEqual((status, body), (code, b"upstream"))
                (root/"public-404.html").unlink()
                status, headers, body = fetch(probe)
                self.assertEqual((status, headers["X-AZ-Page"]), (404, "1"))
                self.assertNotIn(b"static-guide", body)
                for path, plain in (("/wrong", True), ("/wrong", False), ("/az/" + "0"*64, False)):
                    status, _, body = fetch(path, plain)
                    self.assertEqual(status, 404)
                    self.assertNotIn(b"static-guide", body)
                self.assertEqual(fetch("/connect/" + "1"*64)[0], 200)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(5)


if __name__ == "__main__":
    unittest.main()
