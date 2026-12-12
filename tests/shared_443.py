"""Exercise the installed TCP entry and nginx together in the isolated VLESS lab."""
from contextlib import ExitStack
from pathlib import Path
import os
import subprocess as sp
import time

import page_style as style
from vless_xhttp import hold, exchange


def exercise(tmp, state, source, fetch, sessions):
    assert os.environ.get("AZ_DISPOSABLE_LAB") == "1"
    cert = Path("/etc/letsencrypt/live/public.test")
    cert.mkdir(parents=True, exist_ok=True)
    sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", cert/"privkey.pem", "-out", cert/"fullchain.pem",
            "-subj", "/CN=public.test", "-addext", "subjectAltName=DNS:public.test",
            "-days", "1"], check=True, stderr=sp.DEVNULL)
    cfg = tmp/"shared.conf"
    cfg.write_text(f"pid {tmp}/shared.pid; events {{}} http {{ include /etc/nginx/conf.d/az-hub-*.conf; }}")
    style.FRONT.parent.mkdir(parents=True, exist_ok=True)
    style.HOME.parent.mkdir(parents=True, exist_ok=True)
    body = style.landing(style.DEFAULT)
    style.HOME.write_bytes(body)
    style.HOME.chmod(0o644)
    nginx = ["nginx", "-c", str(cfg)]
    sp.run(nginx, check=True)
    try:
        with ExitStack() as stack:
            sock = hold(stack, 10808, source)
            style.check_shared(state, "public.test")
            style.FRONT.write_bytes(style.shared_site("public.test"))
            style.FRONT.chmod(0o644)
            sp.run([*nginx, "-s", "reload"], check=True)
            time.sleep(.4)
            curl = ["curl", "-qsS", "--max-time", "5", "--noproxy", "*",
                    "--resolve", "public.test:443:127.0.0.1", "--cacert", cert/"fullchain.pem"]
            for site in style.SITES:
                body = style.landing(dict(style.DEFAULT, site=site))
                style.HOME.write_bytes(body)
                assert sp.check_output([*curl, "https://public.test/"]) == body
                exchange(sock, source)
            for path in ("az/token", "connect/token", "public.html", "az-stream/"):
                assert sp.check_output([*curl, "-o", "/dev/null", "-w", "%{http_code}",
                                        "https://public.test/"+path]) == b"404"
            exchange(sock, source)
            assert fetch("93.184.216.34") == source
            for check in sessions:
                check()
            style.FRONT.unlink()
            sp.run([*nginx, "-s", "reload"], check=True)
            time.sleep(.4)
            exchange(sock, source)
            assert fetch("93.184.216.34") == source
            print("Shared 443: HTTPS, restricted paths, existing REALITY stream, new sessions and AWG OK")
    finally:
        style.FRONT.unlink(missing_ok=True)
        style.HOME.unlink(missing_ok=True)
        sp.run([*nginx, "-s", "quit"], check=True)
