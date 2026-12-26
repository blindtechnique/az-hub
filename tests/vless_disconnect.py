"""Loopback integration test. Pass the server binary and the stable client."""
import contextlib
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vless"))
import manage as m
import profiles as p


HOST = "127.0.0.1"


def port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def exact(sock, count):
    data = b""
    while len(data) < count:
        piece = sock.recv(count-len(data))
        if not piece:
            raise EOFError
        data += piece
    return data


def connect(proxy, target):
    sock = socket.create_connection((HOST, proxy), timeout=12)
    try:
        sock.sendall(b"\5\1\0")
        assert exact(sock, 2) == b"\5\0"
        sock.sendall(b"\5\1\0\1"+socket.inet_aton(HOST)+target.to_bytes(2, "big"))
        assert exact(sock, 10)[:2] == b"\5\0"
        return sock
    except BaseException:
        sock.close()
        raise


def ping(sock):
    data = os.urandom(48)
    sock.sendall(data)
    assert exact(sock, len(data)) == data


def disconnected(sock):
    try:
        ping(sock)
    except (EOFError, ConnectionError, ssl.SSLEOFError):
        return
    raise AssertionError("revoked stream still carried data")


def main(tmp, stack):
    server = str(Path(sys.argv[1]).resolve())
    client = str(Path(sys.argv[2]).resolve()) if len(sys.argv)>2 else str(Path(server).with_name("client-check"))
    if not Path(client).is_file():
        raise SystemExit("Pass the stable Xray 26.11.9 client binary as the second argument")
    cert, key = str(tmp/"cert.pem"), str(tmp/"key.pem")
    ca = str(tmp/"ca.crt")
    env = dict(os.environ, SSL_CERT_FILE=ca)
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=tmp, check=True, stderr=subprocess.DEVNULL)
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=Lab CA", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", ca)
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=lab.test",
            "-keyout", key, "-out", "leaf.csr")
    (tmp/"ext").write_text("subjectAltName=DNS:lab.test\nbasicConstraints=CA:FALSE\n")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", ca, "-CAkey", "ca.key",
            "-CAcreateserial", "-extfile", "ext", "-days", "1", "-out", cert)

    def start(args, listener):
        proc = stack.enter_context(subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                                                   stdout=subprocess.DEVNULL))
        stack.callback(proc.kill)
        for _ in range(150):
            assert proc.poll() is None, args[0]
            try:
                with socket.create_connection((HOST, listener), timeout=.2):
                    return proc
            except OSError:
                time.sleep(.02)
        raise AssertionError("listener timed out")

    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.load_cert_chain(cert, key)
    tls_context.set_alpn_protocols(["h2"])

    class Target(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError), tls_context.wrap_socket(self.request, server_side=True) as conn:
                conn.recv(4096)

    site = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), Target))
    site.daemon_threads = True
    threading.Thread(target=site.serve_forever, daemon=True).start()
    stack.callback(site.shutdown)
    target = site.server_address[1]
    class SecureEcho(Echo):
        def handle(self):
            with contextlib.suppress(OSError), tls_context.wrap_socket(self.request, server_side=True) as conn:
                self.request = conn
                super().handle()

    echo = stack.enter_context(socketserver.ThreadingTCPServer((HOST, 0), SecureEcho))
    echo.daemon_threads = True
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    stack.callback(echo.shutdown)
    dst = echo.server_address[1]

    class Datagram(socketserver.BaseRequestHandler):
        def handle(self):
            data, channel = self.request
            channel.sendto(data, self.client_address)

    udp = stack.enter_context(socketserver.UDPServer((HOST, 0), Datagram))
    threading.Thread(target=udp.serve_forever, daemon=True).start()
    stack.callback(udp.shutdown)

    def datagram(proxy):
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        control = stack.enter_context(socket.create_connection((HOST, proxy), timeout=5))
        control.sendall(b"\5\1\0")
        assert exact(control,2) == b"\5\0"
        control.sendall(bytes([5,3,0,1])+bytes(6))
        reply = exact(control,10)
        assert reply[:2] == b"\5\0"
        sock.connect((HOST, int.from_bytes(reply[-2:],"big")))
        return sock

    def send(sock):
        header = bytes(3)+bytes([1])+socket.inet_aton(HOST)+udp.server_address[1].to_bytes(2, "big")
        nonce = os.urandom(24)
        sock.send(header+nonce)
        return nonce

    def received(sock):
        sock.settimeout(8)
        nonce = send(sock)
        assert sock.recv(256).endswith(nonce)
    api_port = port()

    def api(command, *args, data=None):
        return subprocess.check_output([server, "api", command, f"--server={HOST}:{api_port}", *args],
                                       input=data, text=True, timeout=6)

    m.api = api
    a, b = p.new_user(), p.new_user()
    c = dict(host=HOST, sni="lab.test", sid="12345678", port=443, xhttp_port=24443,
             tls_port=8443, base="https://localhost:8443/az", users=dict(alice=a, bob=b),
             az="10.1.1.0/24", vpn="10.1.2.0/24", transit="10.1.3.0/24", fake="198.18.0.0/15",
             **m.keypair(server))
    cfg = p.server(c)
    # Exercise the real staging and validation path before switching any service.
    import hashlib
    digest = hashlib.sha256(Path(server).read_bytes()).hexdigest()
    if digest == m.disconnect.BINARY:
        with patch.object(m, "CURRENT", tmp/"releases"/"current"), patch.object(m, "XR", Path(client)), patch.object(m, "prepare_dns"):
            release = m.stage(server, digest)
            m.check(release/"xray", cfg)
            for mode in p.MODES:
                for kind in ("tcp", "xhttp", "tls"):
                    profile = p.client(c, a, mode, [c["fake"]])
                    if kind != "tcp":
                        p.xhttp_profile(profile, 443, "lab.test" if kind == "tls" else None)
                    m.check(release/"xray", profile)
            print("Staged server and six unchanged client formats OK", flush=True)
    cfg["api"]["listen"] = f"{HOST}:{api_port}"
    # Local echo replaces internet egress. Terminate TLS here instead of nginx.
    cfg.pop("dns")
    cfg.pop("routing")
    cfg["outbounds"] = [dict(protocol="freedom", settings=dict(finalRules=[
        dict(action="allow", ip=[HOST+"/32"])]))]
    ports = {}
    for inbound in cfg["inbounds"]:
        tag = inbound["tag"]
        inbound["listen"] = HOST
        inbound["port"] = ports[tag] = port()
        stream = inbound["streamSettings"]
        stream.pop("sockopt")
        if tag == p.TLS:
            stream.update(security="tls", tlsSettings=dict(alpn=["h2"], certificates=[
                dict(certificateFile=cert, keyFile=key)]))
        else:
            stream["realitySettings"]["target"] = f"{HOST}:{target}"

    def launch(binary, config, listener):
        path = tmp/f"{listener}.json"
        path.write_text(json.dumps(config))
        return start([binary, "run", "-c", str(path)], listener)

    core = launch(server, cfg, api_port)
    proxies = {}
    for name, u in c["users"].items():
        for tag, listener in ports.items():
            for mode in p.MODES:
                # Both identities use direct SOCKS to isolate authorization from split DNS.
                profile = p.client(c, dict(u, vpn=u[mode]), "vpn", [])
                local = profile["inbounds"][0]["port"] = port()
                if tag != p.INBOUND:
                    p.xhttp_profile(profile, listener, "lab.test" if tag == p.TLS else None)
                if tag == p.TLS:
                    tls = profile["outbounds"][0]["streamSettings"]["tlsSettings"]
                    tls["certificates"] = [dict(usage="verify", certificateFile=ca)]
                profile["outbounds"][0]["settings"]["vnext"][0].update(address=HOST, port=listener)
                launch(client, profile, local)
                proxies[name, tag, mode] = local
    assert len(proxies) == 12

    def change():
        desired = p.server(c)
        for inbound in desired["inbounds"]:
            inbound["port"] = ports[inbound["tag"]]
        m.reconcile(desired)
        assert core.poll() is None

    trust = ssl.create_default_context(cafile=ca)

    def opened(proxy):
        return trust.wrap_socket(connect(proxy, dst), server_hostname="lab.test")

    keep = [stack.enter_context(opened(v)) for k,v in proxies.items() if k[0]=="bob"]
    for sock in keep:
        ping(sock)
    legacy = os.getenv("AZ_TEST_LEGACY") == "1"
    channels = {k:datagram(v) for k,v in proxies.items()}
    for reason in (("profile",) if legacy else ("vpn", "az", "pause", "deadline", "profile", "quota", "delete")):
        def denied(k, reason=reason):
            return k[0] == "alice" and (reason not in p.MODES or k[2] == reason)

        with contextlib.ExitStack() as held:
            old = {k: held.enter_context(opened(v)) for k,v in proxies.items() if k[0]=="alice"}
            for sock in old.values():
                ping(sock)
            for channel in channels.values():
                received(channel)
            expired = int(time.time())-1
            if reason in p.MODES:
                a["hub_access"] = dict(until=0, paused=False, disabled_modes=[reason])
            elif reason == "pause":
                a["hub_access"] = dict(paused=True)
            elif reason == "deadline":
                a["hub_access"] = dict(until=expired)
            elif reason == "profile":
                a["expires"] = expired
            elif reason == "delete":
                del c["users"]["alice"]
            else:
                a["quota"] = dict(limit=1, up=1)
            change()
            for k, sock in old.items():
                try:
                    if not denied(k):
                        ping(sock)
                        with opened(proxies[k]) as fresh:
                            ping(fresh)
                        continue
                    if legacy:
                        ping(sock)
                    else:
                        disconnected(sock)
                    try:
                        with opened(proxies[k]) as fresh:
                            ping(fresh)
                    except (EOFError, ConnectionError, ssl.SSLError):
                        pass
                    else:
                        raise AssertionError("fresh TLS stream accepted after revocation")
                except Exception as exc:
                    raise AssertionError((reason,k)) from exc
            for sock in keep:
                ping(sock)
            for k, channel in channels.items():
                if not denied(k):
                    received(channel)
                elif not legacy:
                    send(channel)
            if not legacy:
                import select
                ready, _, _ = select.select([v for k,v in channels.items() if denied(k)], [], [], 1)
                assert not ready, "revoked UDP still passed traffic"
            a.update(hub_access={}, expires=0, quota={})
            if reason == "delete":
                c["users"]["alice"] = a
            change()
            for k, sock in old.items():
                if not denied(k):
                    ping(sock)
            for k in old:
                with opened(proxies[k]) as fresh:
                    ping(fresh)
            for sock in keep:
                ping(sock)
            if legacy:
                print("Legacy control: six established TLS streams survived, six new streams rejected")
            else:
                print(reason, "OK, TCP and UDP denied, six control streams uninterrupted, keys reusable", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
        main(Path(folder), stack)
