"""Disposable Linux container only. Real nginx, Unix socket and HTTPS, local test CA."""

import base64
import json
import os
import re
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vless"))
import page_setup as p


def run(*args):
    return sp.check_output(args)


def put(path, body, mode=0o644):
    path = Path(path)
    assert not path.exists(), path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    path.chmod(mode)
    return path


def exercise():
    assert Path("/.dockerenv").exists() and not Path("/etc/antizapret-vless").exists()
    tmp = Path(tempfile.mkdtemp())
    original = shutil.which("nginx")
    conf = put(
        tmp / "nginx.conf",
        "user www-data; pid /run/az-page-lab.pid; events {} http { include /etc/nginx-page-lab/conf.d/*.conf; }",
    )
    put(tmp / "nginx", f'#!/bin/sh\nexec {original} -c {conf} "$@"\n', 0o755)
    put(tmp / "getent", "#!/bin/sh\necho 127.0.0.1\n", 0o755)
    cert = Path("/etc/letsencrypt/live/page.test")
    cert.mkdir(parents=True)
    put(
        tmp / "certbot",
        f"""#!/bin/sh
exec openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj /CN=page.test -addext subjectAltName=DNS:page.test -keyout {cert}/privkey.pem -out {cert}/fullchain.pem 2>/dev/null
""",
        0o755,
    )
    put(
        tmp / "systemctl",
        """#!/bin/sh
case "$*" in
  "enable --now nginx") nginx ;;
  "reload nginx") nginx -s reload && sleep .3 ;;
  "is-active --quiet az-hub-page.socket") test -f /etc/systemd/system/az-hub-page.socket ;;
  is-enabled*|is-active*) exit 1 ;;
esac
""",
        0o755,
    )
    os.environ.update(
        PATH=str(tmp) + ":" + os.environ["PATH"], CURL_CA_BUNDLE=str(cert / "fullchain.pem")
    )
    # Keep the container's packaged nginx tree untouched.
    source = tmp / "src/vless"
    shutil.copytree(ROOT / "vless", source)
    shutil.copytree(ROOT / "overlay/bin", source.parent / "overlay/bin")
    for folder in ("patches", "bot", "overlay/systemd", "overlay/obfuscation"):
        shutil.copytree(ROOT / folder, source.parent / folder)
    for name in ("install.sh", "update.sh"):
        shutil.copy(ROOT / name, source.parent / name)
    for name in ("https.sh", "page_setup.py", "subscription_port.py", "components.py", "page_style.py", "entry.py"):
        f = source / name
        f.write_text(f.read_text().replace("/etc/nginx", "/etc/nginx-page-lab"))
    cmd = ["python3", "-B", source / "page_setup.py"]
    sock = Path("/run/az-hub-page.sock")
    worker = sp.Popen(
        [
            "systemd-socket-activate",
            "-a",
            "--inetd",
            "-l",
            sock,
            "python3",
            "-IB",
            p.APP / "page_server.py",
        ],
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    )
    try:
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.02)
        shutil.chown(sock, group="www-data")
        sock.chmod(0o660)
        if os.getenv("AZ_HOME_ONLY") != "1":
            run(*cmd, "--off")
        assert not p.APP.exists() and not p.BASE.exists()
        # Exercise the deployed bundle across separate extractions, including the stale-plan guard.
        bundle = tmp / "components.pyz"
        run("python3", source.parent / "overlay/bin/component_bundle.py", bundle)
        put(
            tmp / "systemd-run",
            '#!/bin/sh\nwhile [ "$1" != /usr/bin/python3 ]; do shift || exit 1; done\nexec "$@"\n',
            0o755,
        )

        def component(op, **kw):
            payload = json.dumps(dict(op=op, **kw)).encode()
            data = json.loads(sp.check_output(["python3", "-IB", bundle], input=payload))
            assert "error" not in data, data
            return data

        if os.getenv("AZ_HOME_ONLY") == "1":
            cli = ["bash", source.parent/"install.sh", "--home"]
            plan = component("plan", kind="home", value="page.test")
            assert not p.APP.exists() and not p.BASE.exists()
            component("start", issued=int(time.time()), **plan)
            assert component("status")["state"] == "ok", component("status")
            assert not p.POLICY.exists() and not (p.UNITS/p.SOCKET).exists()
            assert not (p.APP/"page_server.py").exists() and not Path("/usr/local/bin/az-vless").exists()
            def get(path="/"):
                return sp.check_output(["curl","-qsS","--resolve","page.test:443:127.0.0.1",
                                        "-w","%{http_code}","https://page.test"+path])
            original = get()
            assert original.endswith(b"200")
            missing = (p.APP/"public-404.html").read_bytes() + b"404"
            for url in ("/connect/invalid", "/missing", "/read/unknown", "/?invalid"):
                assert get(url) == missing, url
            run(*cli,"--off")
            assert get().endswith(b"404") and get("/missing") != missing
            run(*cli,"--on")
            assert get() == original
            run(*cmd,"--yes")
            assert get() == original and p.POLICY.exists()
            current = component("appearance")
            component("appearance",key="public",value=False,apply=True,revision=current["revision"])
            assert get().endswith(b"404")
            run(*cmd,"--yes")
            assert get().endswith(b"404")  # Reinstalling the page preserves the explicit opt-out.
            p.check("https://page.test:443/connect")
            run(*cli,"--on")
            run(*cmd,"--off")
            assert get() == original
            print("Standalone home, bot install, CLI toggle, page addition and independent disable OK")
            return

        order = os.getenv("AZ_PANEL_ORDER") if os.getenv("AZ_PANEL_LAB") == "1" else None
        panel = ROOT / "tests/netlab/adminpanel.sh"
        sites = Path("/etc/nginx-page-lab/conf.d")

        def panel_health():
            run(
                "curl",
                "-qfsS",
                "--noproxy",
                "*",
                "--cacert",
                "/tmp/panel.crt",
                "--resolve",
                "panel.test:443:127.0.0.1",
                "https://panel.test/api/health",
            )

        def add_panel():
            run("bash", panel, "install")
            run("bash", panel, "site")
            (tmp / "snippets").symlink_to("/etc/nginx/snippets")
            shutil.copyfile(
                "/etc/nginx/conf.d/adminpanelaz-cloudflare-origin.conf", sites / "01-origin.conf"
            )
            run("nginx", "-t")
            run("nginx", *(["-s", "reload"] if order == "after" else []))
            time.sleep(0.6)
            panel_health()
            return (sites / "panel.conf").read_bytes()

        if order == "before":
            original_site = add_panel()
            refused = json.loads(
                sp.check_output(
                    ["python3", "-IB", bundle],
                    input=json.dumps(dict(op="plan", kind="page", value="page.test 19443")).encode(),
                )
            )
            assert "nginx" in refused["error"]
            run("certbot")
            run(*cmd, "--external-base", "https://page.test:19443/connect", "--yes")
            put(
                sites / "hub.conf",
                f"""limit_req_zone $binary_remote_addr zone=az_sub:1m rate=30r/m;
server {{
    listen 19443 ssl;
    listen 443 ssl http2;
    server_name page.test;
    ssl_certificate {cert}/fullchain.pem;
    ssl_certificate_key {cert}/privkey.pem;
    include /opt/az-hub-page/nginx.conf;
    include /opt/az-hub-page/home-nginx.conf;
    location / {{ return 404; }}
}}
""",
            )
            run("nginx", "-t")
            run("nginx", "-s", "reload")
        else:
            plan = component("plan", kind="page", value="page.test 19443")
            assert not p.APP.exists() and not p.BASE.exists()
            component("start", issued=int(time.time()), **plan)
            assert component("status")["state"] == "ok"
        assert not Path("/usr/local/bin/az-vless").exists()
        cli = ["python3", "-IB", p.TOOLS / "az_clients.py"]
        der = run("openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER")
        pub = sp.check_output(
            ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=der
        )
        put(
            "/etc/wireguard/antizapret.conf",
            "# Client = alex\n[Peer]\nPublicKey = " + base64.b64encode(pub[-32:]).decode() + "\n",
        )
        wg = put(
            "/root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf",
            "[Interface]\nPrivateKey = "
            + base64.b64encode(der[-32:]).decode()
            + "\nAddress = 10.29.0.2/32\nI1 = <r 16>\n[Peer]\nEndpoint = vpn.example:443\nPublicKey = "
            + base64.b64encode(pub[-32:]).decode()
            + "\nAllowedIPs = 10.29.0.0/16\n",
            0o600,
        )
        original_bytes = wg.read_bytes()
        key = json.loads(run(*cli, "list"))["clients"][0]["id"]
        opts = json.loads(run(*cli, "options", key))["options"]
        assert "1.5" in next(iter(opts.values()))

        def apply(op, *args):
            call = [*cli, op, key, *args]
            return json.loads(run(*call, "--confirm", json.loads(run(*call))["confirm"]))

        url = apply("share", next(iter(opts)))["url"]

        def fetch(url, missing=False):
            time.sleep(1)
            flags = ["-o", "/dev/null", "-w", "%{http_code}"] if missing else ["-f"]
            return run(
                "curl",
                "-q",
                "-sS",
                "--noproxy",
                "*",
                "--resolve",
                "page.test:19443:127.0.0.1",
                "--resolve",
                "page.test:443:127.0.0.1",
                *flags,
                url,
            )

        page = json.JSONDecoder().raw_decode(fetch(url).decode().split("const page=", 1)[1])[0]
        file = url.rsplit("/", 1)[0] + "/" + page["bundles"][0]["file"]
        import zlib

        app = url.rsplit("/", 1)[0] + "/" + page["bundles"][0]["amnezia"][""]
        uri = fetch(app)
        assert uri.startswith(b"vpn://")
        packed = base64.urlsafe_b64decode(uri[6:] + b"===")
        awg = json.loads(zlib.decompress(packed[4:]))["containers"][0]["awg"]
        assert awg["protocol_version"] == "1.5"
        assert json.loads(awg["last_config"])["config"].encode() == original_bytes
        assert fetch(file) == original_bytes
        root = url.split("/connect/")[0] + "/"
        assert fetch(root, True) == b"404"

        def style(key, value):
            change = dict(key=key, value=value)
            before = component("appearance", **change)
            component("appearance", **change, apply=True, revision=before["revision"])

        style("heading", "Private heading")
        style("tab", "Tab & name")
        style("accent", "#087354")
        import io
        from PIL import Image, PngImagePlugin
        image = Image.new("RGBA", (400, 180), "red")
        image.paste((0, 128, 255, 170), (110, 0, 290, 180))
        meta = PngImagePlugin.PngInfo()
        meta.add_text("Comment", "private metadata")
        buf = io.BytesIO()
        image.save(buf, "PNG", pnginfo=meta)
        icon = component("icon", value=base64.b64encode(buf.getvalue()).decode())["icon"]
        raw = base64.b64decode(icon)
        assert b"private metadata" not in raw
        with Image.open(io.BytesIO(raw)) as decoded:
            assert decoded.size == (128,128) and decoded.getpixel((0,0))[3] == 0
            assert decoded.getpixel((64,64))[3] == 170 and decoded.getpixel((8,64))[0] == 0
        style("icon", icon)
        assert icon in fetch(url).decode()
        style("icon", "-")
        assert icon not in fetch(url).decode()
        style("icon", icon)
        if order != "before":
            import socket

            reserved = put("/etc/antizapret-vless/state.json", '{"port":28443,"old_ports":[443]}')
            refusal = json.loads(
                sp.check_output(
                    ["python3", "-IB", bundle],
                    input=json.dumps(dict(op="appearance", key="public", value=True)).encode(),
                )
            )
            assert "REALITY" in refusal["error"]
            reserved.unlink()
            with socket.socket() as busy:
                busy.bind(("0.0.0.0", 443))
                busy.listen()
                refused = json.loads(
                    sp.check_output(
                        ["python3", "-IB", bundle],
                        input=json.dumps(dict(op="appearance", key="public", value=True)).encode(),
                    )
                )
                assert "443" in refused["error"]
                assert not component("appearance")["settings"]["public"]
        if not order:
            # An unprivileged entry must see the managed marker and reach the private socket.
            state = put("/etc/antizapret-vless/state.json", '{"port":443,"sni":"other.test"}')
            script = put("/tmp/shared-entry.py", (source / "entry.py").read_text())
            entry = sp.Popen(["systemd-socket-activate", "-l", "127.0.0.1:443",
                              "setpriv", "--reuid=nobody", "--regid=nogroup", "--clear-groups",
                              "python3", "-I", script, "127.0.0.1:1"])
            try:
                style("public", True)
                shared = fetch("https://page.test/")
                assert fetch(root, True) == b"404"
                assert fetch("https://page.test/az/wrong", True) == b"404"
                assert fetch(file) == original_bytes
                style("public", False)
                assert not (sites / "az-hub-public.conf").exists()
                print("Shared 443 enable, private socket, unprivileged entry and disable OK")
            finally:
                entry.terminate()
                entry.wait(timeout=5)
                state.unlink()
        style("public", True)
        if not order:
            assert fetch("https://page.test/") == shared
        assert fetch(root, True) == b"404"
        landing = fetch("https://page.test/")
        assert landing in [path.read_bytes() for path in Path("/opt/az-hub-page").glob("home*.html")]
        assert b"#087354" not in landing
        articles = [a.decode() for a in re.findall(rb'href="(/read/[a-z-]+)"', landing)]
        assert len(articles) == 3
        for path in articles:
            doc = fetch("https://page.test" + path)
            assert b"<aside>" in doc and b'role="img"' in doc
            assert fetch(root + path[1:], True) == b"404"
        assert fetch("https://page.test/favicon.svg").startswith(b"<svg")
        assert fetch("https://page.test/read/missing", True) == b"404"
        style("public", False)
        assert not Path("/opt/az-hub-page/public.html").exists()
        if order != "before":
            # nginx releases a removed listener asynchronously after reload.
            for _ in range(30):
                if not sp.check_output(["ss", "-Hlnt", "sport = :443"]).strip():
                    break
                time.sleep(0.1)
        style("public", True)
        assert fetch("https://page.test/") == landing
        if order == "after":
            original_site = add_panel()
        if order:
            panel_health()
            assert fetch("https://page.test/") == landing
        assert all(
            x not in landing for x in (b"Private heading", b"alex", b"/connect/", b"/az/", b"vpn://")
        )
        for path in ("unknown", "public.html", "connect/" + "0" * 64, "az/wrong"):
            assert fetch(root + path, True) == b"404", path
        styled = fetch(url).decode()
        assert icon not in landing.decode() and styled.count(icon) == 2
        assert 'class="page-icon"' in styled and 'rel="icon"' in styled
        assert "<title>Tab &amp; name</title>" in styled and "--button:#087354" in styled
        assert json.JSONDecoder().raw_decode(styled.split("const page=", 1)[1])[0] == dict(
            page, title="Private heading"
        )
        assert fetch(file) == original_bytes and fetch(app) == uri
        run(*cmd, "--yes")
        assert fetch("https://page.test/") == landing
        style("reset", False)
        assert icon not in fetch(url).decode()
        assert fetch("https://page.test/") == landing
        style("public", False)
        if order == "after":
            # The panel is now the sole owner of 443. Refuse automatic takeover.
            refusal = json.loads(sp.check_output(["python3", "-IB", bundle],
                input=json.dumps(dict(op="appearance", key="public", value=True)).encode()))
            assert "443" in refusal["error"]
            panel_health()
        assert fetch(root, True) == b"404"
        assert json.JSONDecoder().raw_decode(fetch(url).decode().split("const page=", 1)[1])[0] == page
        assert fetch(file.replace("/connect/", "/az/"), True) == b"404"
        run(*cmd, "--off")
        assert fetch(file) == original_bytes
        assert sp.run([*cli, "share", key, next(iter(opts))], capture_output=True).returncode
        run(*cmd, "--yes")
        assert fetch(file) == original_bytes
        apply("unshare")
        assert fetch(url, True) == fetch(file, True) == fetch(app, True) == b"404"
        if order:
            panel_health()
            assert original_site == (sites / "panel.conf").read_bytes()
            print("Panel HTTPS", order, "page, separate domains, unchanged panel site OK")
        assert wg.read_bytes() == original_bytes
        print("Independent HTTPS, AWG 1.5, opt-out, reinstallation and revocation OK")
    finally:
        worker.terminate()
        worker.wait(timeout=5)
        if Path("/run/az-page-lab.pid").exists():
            run("nginx", "-s", "quit")


if __name__ == "__main__":
    exercise()
