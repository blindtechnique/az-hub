"""Offline migration matrix using the installed CLI, real entry, nginx, Xray and AWG."""
import contextlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import time

import entry
import manage as m
import options
import page_setup
import page_style
import profiles
import subscription_port as https
from vless_xhttp import hold, exchange


def exercise(tmp, install, args, ctl, run, fails, sessions, app_dns):
    assert os.environ["AZ_DISPOSABLE_LAB"] == "1"
    host = "direct.test"
    base = "https://direct.test:19443/az"
    cert = Path("/etc/letsencrypt/live") / host
    cert.mkdir(parents=True)
    run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=direct.test",
        "-addext", "subjectAltName=DNS:direct.test", "-keyout", cert/"privkey.pem", "-out", tmp/"web.csr")
    run("openssl", "x509", "-req", "-in", tmp/"web.csr", "-CA", tmp/"cert", "-CAkey", tmp/"key",
        "-CAcreateserial", "-copy_extensions", "copy", "-days", "1", "-out", cert/"fullchain.pem")
    os.environ["CURL_CA_BUNDLE"] = str(tmp/"cert")
    os.environ["SSL_CERT_FILE"] = str(tmp/"cert")
    with open("/etc/hosts", "a") as hosts:
        hosts.write("\n127.0.0.1 direct.test\n")
    options.MANAGED.parent.mkdir(parents=True, exist_ok=True)
    options.MANAGED.write_text(base+"\n")
    https.SITE.parent.mkdir(parents=True, exist_ok=True)
    https.SITE.write_bytes(https.render(host, [19443]))
    conf = tmp/"shared-test.conf"
    conf.write_text(f"user www-data; pid {tmp}/nginx.pid; events {{}} http {{ include /etc/nginx/conf.d/az-*.conf; }}")
    wrapper = tmp/"nginx"
    wrapper.write_text(f'#!/bin/sh\nif test -f {tmp}/fail; then unlink {tmp}/fail; exit 1; fi\nexec {shutil.which("nginx")} -c {conf} "$@"\n')
    wrapper.chmod(0o755)
    run("nginx")
    with contextlib.ExitStack() as stack:
        stack.callback(run, "nginx", "-s", "quit")
        def start(*cmd):
            out = stack.enter_context(open(tmp/"shared-process.log", "a"))
            proc = sp.Popen(cmd, stdout=out, stderr=out, stdin=sp.DEVNULL)
            stack.callback(proc.wait, 5)
            stack.callback(proc.terminate)
            return proc

        start("systemd-socket-activate", "-a", "--inetd", "-l", "127.0.0.1:18089",
              "python3", "-I", m.CURRENT/"feed.py")
        run(*install, "--host", "vpn.example", "--sni", "lab.test", "--port", "443",
            "--base", base, "--xhttp-tls-port", "19444", *args)
        # Keep live full-tunnel streams across the HTTPS move. The separate
        # shared page below must still grant AntiZapret only.
        run(ctl, "add", "secure", "--initial-mode", "both")
        # This scenario explicitly downloads Happ JSON and exercises both clients.
        run(ctl, "page-policy", "secure", "happ,v2rayng:on")
        c = m.read()
        backend = profiles.addr(c, "transit")+":14443"
        entry.MOUNT.mkdir(exist_ok=True)
        # Exercise the same read-only private bind mount as the systemd unit.
        front = start("systemd-socket-activate", "-l", "127.0.0.1:443", "unshare", "--mount",
              "sh", "-ec", f"mount --bind {entry.SOCKET_DIR} {entry.MOUNT}; "
              f"mount -o remount,bind,ro {entry.MOUNT}; exec setpriv --reuid=nobody --regid=nogroup "
              f"--clear-groups python3 -I {m.CURRENT}/entry.py {backend}")
        page_socket = Path("/run/az-hub-page.sock")
        start("systemd-socket-activate", "-a", "--inetd", "-l", page_socket,
              "python3", "-IB", page_setup.APP/"page_server.py")
        time.sleep(.3)
        shutil.chown(page_socket, group="www-data")
        page_socket.chmod(0o660)
        page_setup.deploy(dict(enabled=True, managed=True, base=base[:-3]+"/connect"))

        def public(enabled):
            page_style.action(dict(key="public", value=enabled, apply=True,
                                   revision=page_style.revision(page_style.read())))

        def switch(mode):
            run(ctl, "settings", "--shared-443", mode, "--yes")
            time.sleep(.35)

        def link(*flags):
            return next(iter(json.loads(run(ctl, "subscriptions", "secure", *flags)).values()))

        def get(url, status=False):
            time.sleep(2.15 if "/az/" in url or "/connect/" in url else .1)
            return run("curl", "-qsS", "--noproxy", "*", "--max-time", "6",
                       *(["-o", "/dev/null", "-w", "%{http_code}"] if status else ["-f"]), url)

        def export(*flags):
            return json.loads(run(ctl, "export", "secure", *flags))["vpn"]

        def connect(client, port, mode="vpn"):
            client = json.loads(json.dumps(client))
            client["inbounds"][0]["port"] = port
            out = client["outbounds"][0]
            client["log"] = dict(loglevel="info")
            out["settings"]["vnext"][0]["address"] = "127.0.0.1"
            if out["streamSettings"]["security"] == "tls":
                out["streamSettings"]["tlsSettings"]["certificates"] = [
                    dict(usage="verify", certificateFile=str(tmp/"cert"))]
            if port == 10835:
                out["sendThrough"] = "127.0.0.2"
                out["streamSettings"]["xhttpSettings"]["extra"]["headers"] = {
                    "X-Forwarded-For": "8.8.8.8", "X-Real-IP": "8.8.8.8"}
            path = tmp/f"probe-{port}.json"
            path.write_text(json.dumps(client))
            proc = start("xray", "run", "-c", path)
            time.sleep(.5)
            assert proc.poll() is None
            if mode == "vpn":
                return hold(stack, port, profiles.addr(c, mode))

        cli = ["python3", "-B", page_setup.TOOLS/"az_clients.py"]
        card, = json.loads(run(*cli, "list"))["clients"]
        ident = card["id"]
        opts = json.loads(run(*cli, "options", ident))["options"]
        key, = [k for k,v in opts.items() if v.endswith(" · AntiZapret")]
        def edit(op, value=""):
            cmd = [*cli, op, ident, value]
            token = json.loads(run(*cmd))["confirm"]
            return json.loads(run(*cmd, "--confirm", token))
        personal = edit("share", key)["url"]
        assert "/connect/" in personal and "const page=" in get(personal)
        old_group = link("--app", "happ")
        old = link("--xhttp-tls")
        old_page = link("--page", "az")
        old_tls = export("--xhttp-tls")
        old_tcp = export("--tcp")
        public(True)
        site = get("https://direct.test/")
        assert get("https://direct.test:19443/", True) == "404"
        live = [connect(old_tcp, 10831), connect(old_tls, 10832)]
        invocation = Path("/tmp/vl-units/invocation").read_text()
        original = https.SITE.read_bytes()
        fails(ctl, "settings", "--shared-443", "on")
        (tmp/"fail").touch()
        fails(ctl, "settings", "--shared-443", "on", "--yes")
        assert https.SITE.read_bytes() == original and link("--xhttp-tls") == old
        ticket = json.loads(run(ctl, "settings", "--shared-443", "on", "--prepare", "42"))
        assert not ticket["restart"]
        run(ctl, "settings", "--confirm", ticket["nonce"], "--admin", "42")
        new = link("--xhttp-tls")
        assert new == old.replace(":19443/", "/")
        updated = json.loads(run(*cli, "link", ident))["url"]
        assert updated == personal.replace(":19443/", "/")
        assert new in get(personal)
        html = get(updated)
        page = json.JSONDecoder().raw_decode(html.split("const page=", 1)[1])[0]
        bundle, = page["bundles"]
        assert all(choice[2] == "az" for choice in bundle["choices"])
        token = bundle["files"]["happ-tls-az"]["az"]
        assert token.startswith("https://direct.test/az/")
        split = json.loads(get(token))
        assert split["outbounds"][0]["settings"]["vnext"][0]["port"] == 443
        connect(split, 10836, "az")
        for name, source in (("blocked.test", profiles.addr(c, "az")), ("direct.test", "93.184.216.1")):
            address, = app_dns(name, port=10836)
            result = run("curl", "-qfsS", "--max-time", "6", "--socks5-hostname",
                         "127.0.0.1:10836", f"http://{address}:8080/")
            assert result == source, (name, result)
        print("Downloaded AntiZapret JSON on shared TLS: proxied and direct routes OK")
        grouped = link("--app", "happ")
        assert grouped == old_group.replace(":19443/", "/")
        assert get(grouped) == get(old_group)
        limited = json.loads(get(grouped))
        assert len(limited) == 2 and all("AntiZapret" in x["remarks"] for x in limited)
        assert all("VPN (full)" not in x["remarks"] for x in limited)
        row, = [r for r in bundle["combined"] if r[0]=="happ"]
        assert row[3] == grouped and row[2] == "az"
        assert json.loads(get(row[4][0][2])) == limited[0]
        for i,app in enumerate(("happ", "v2rayng")):
            url = link("--app", app, "--access", "both")
            configs = json.loads(get(url.split("#")[0]))
            assert len(configs) == 4
            for j,profile in enumerate(configs):
                m.check(m.XR, profile)
                if j >= 2:
                    connect(profile, 10850+i*2+j)
        print("App feeds, independent page downloads, old URLs and both full transports OK")
        assert get(old) == get(new)
        assert new.split("#")[0] in get(old_page)
        assert new.split("#")[0] in get(link("--page", "az"))
        assert export("--tcp") == old_tcp
        assert export("--xhttp-tls")["outbounds"][0]["settings"]["vnext"][0]["port"] == 443
        assert get("https://direct.test/") == site
        for i, cfg in enumerate((old_tcp, old_tls, export("--xhttp-tls"))):
            live.append(connect(cfg, 10833+i))
        import online, network
        seen = online.query(network.NS, str(m.XR), "secure@vpn")
        assert "127.0.0.2" in seen and "8.8.8.8" not in seen, seen
        print("Original IP preserved and forged HTTP forwarding headers ignored")
        for sock in live:
            exchange(sock, profiles.addr(c, "vpn"))
        for check in sessions:
            check()
        print("Shared 443, old and new TLS, live TCP REALITY, website and AWG OK")
        # Test both continuing streams and fresh connections to the same 443 entry.
        # A working subscription alone does not establish that the tunnels survived.
        public(False)
        assert get("https://direct.test/", True) == "404"
        for stream, port in ((live[-3], 10833), (live[-1], 10835)):
            exchange(stream, profiles.addr(c, "vpn"))
            with contextlib.ExitStack() as fresh:
                hold(fresh, port, profiles.addr(c, "vpn"))
        assert get(new) == get(old)
        public(True)
        for stream in (live[-3], live[-1]):
            exchange(stream, profiles.addr(c, "vpn"))
        fails(ctl, "settings", "--sni", host, "--yes")
        switch("only")
        assert get(new)
        with socket.socket() as sock:
            assert sock.connect_ex(("127.0.0.1", 19443)) != 0
        with socket.socket() as sock:
            assert sock.connect_ex(("127.0.0.1", 19444)) != 0
        run(ctl, "doctor")
        assert page_setup.managed_site(base, https.SITE.read_bytes()) == https.SITE.read_bytes()
        page_setup.deploy(dict(enabled=True, managed=True, base=base[:-3]+"/connect"))
        assert get(updated)
        edit("unshare")
        assert get(updated, True) == "404"
        with socket.socket() as busy:
            busy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            busy.bind(("127.0.0.1", 19443))
            busy.listen()
            fails(ctl, "settings", "--shared-443", "keep", "--yes")
            assert get(new)
        switch("keep")
        assert link("--xhttp-tls") == old and get(new) == get(old)
        connect(old_tls, 10841)
        switch("off")
        assert get("https://direct.test/") == site
        assert get(new, True) == "404" and get(old)
        assert invocation == Path("/tmp/vl-units/invocation").read_text()
        run(ctl, "doctor")
        for check in sessions:
            check()
        run(ctl, "settings", "--xhttp-tls-port", "0", "--yes")
        switch("on")
        connect(export("--xhttp-tls"), 10842)
        assert export("--tcp") == old_tcp
        run(ctl, "doctor")
        print("Only 443, split with aliases, explicit retirement, rollback and unchanged Xray OK")

        tls_url = link("--xhttp-tls")
        grouped = link("--app", "happ")
        page_url = link("--page", "az")
        run(ctl, "settings", "--xhttp-port", "25443", "--yes")
        disable = [ctl, "settings", "--disable-reality"]
        fails(*disable)
        assert json.loads(run(*disable, "--plan"))["confirm"]
        assert set(profiles.inputs(m.read())) == {"tcp", "xhttp", "tls"}
        # This fixture emulates systemd. Restart the actual entry process with
        # the target selected by the generated service, preserving port 443.
        run(*disable, "--yes")
        unit = Path("/etc/systemd/system/az-vless-entry.service").read_text()
        target = unit.split("/entry.py ", 1)[1].splitlines()[0]
        assert target == "--https-only"
        front.terminate()
        front.wait(5)
        start("systemd-socket-activate", "-l", "127.0.0.1:443",
              "python3", "-I", m.CURRENT/"entry.py", target)
        time.sleep(.4)
        assert set(profiles.inputs(m.read())) == {"tls"}
        assert not Path("/etc/systemd/system/az-vless-xhttp.socket").exists()
        assert "realitySettings" not in m.SERVER.read_text()
        assert get("https://direct.test/") == site
        assert get(page_url) and get(tls_url)
        assert link("--app", "happ") == grouped
        profile, = json.loads(get(grouped))
        assert "realitySettings" not in json.dumps(profile)
        assert get(grouped) == get(grouped.replace("direct.test/", "direct.test:19443/"))
        fails(ctl, "export", "secure", "--tcp")
        tls_stream = connect(export("--xhttp-tls"), 10843)
        # A request with the old foreign SNI must not obtain the REALITY target certificate.
        import ssl
        ctx = ssl.create_default_context(cafile=str(tmp/"cert"))
        ctx.check_hostname = False
        with socket.create_connection(("127.0.0.1", 443), 5) as raw:
            with ctx.wrap_socket(raw, server_hostname="lab.test") as sock:
                assert ("DNS", host) in sock.getpeercert()["subjectAltName"]
        public(False)
        assert get("https://direct.test/", True) == "404"
        exchange(tls_stream, profiles.addr(c, "vpn"))
        with contextlib.ExitStack() as fresh:
            hold(fresh, 10843, profiles.addr(c, "vpn"))
        public(True)
        exchange(tls_stream, profiles.addr(c, "vpn"))
        run(ctl, "doctor")
        for check in sessions:
            check()
        print("REALITY disabled, own certificate, HTTPS aliases, XHTTP TLS and AWG OK")
