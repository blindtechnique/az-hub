"""Optional offline checks with pinned web panels. No external traffic or real accounts."""
import hashlib
import json
from pathlib import Path
import secrets
import subprocess as sp
import time
import urllib.request

PANELS = (("xui.tar.gz", "1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2"),
          ("mt.tar.gz", "f882b9372233000cf5f1ffd808e8bc8c815ac4b076938d5677a8abac898a2ef1"))
URLS = {"x-ui": "http://127.0.0.1:2053/lab/", "mtproxyl-panel": "http://127.0.0.1:18080/"}


def run(*args):
    return sp.check_output(args, timeout=30, text=True).strip()


def status():
    result = {}
    for unit, url in URLS.items():
        pid = run("systemctl", "show", "-p", "MainPID", "--value", unit)
        assert int(pid) > 0
        with urllib.request.urlopen(url, timeout=3) as response:
            assert response.status == 200 and b"<html" in response.read().lower()
        result[unit] = pid
    return result


def start():
    assert Path("/.dockerenv").exists() and Path("/proc/1/comm").read_text().strip() == "systemd"
    for filename, digest in PANELS:
        path = Path("/fixtures", filename)
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
        run("tar", "-xf", path, "-C", "/usr/local")
    x = "/usr/local/x-ui/x-ui"
    run(x, "setting", "-port", "2053", "-listenIP", "127.0.0.1", "-webBasePath", "/lab/",
        "-username", "fixture", "-password", secrets.token_hex(18))
    run("systemd-run", "--unit=x-ui", "--working-directory=/usr/local/x-ui", x)
    cfg = Path("/tmp/mt.toml")
    cfg.write_text(f'''listen = "127.0.0.1:18080"
[telemt]
url = "http://127.0.0.1:9091"
auth_header = "{secrets.token_hex(24)}"
[auth]
username = "fixture"
password_hash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
jwt_secret = "{secrets.token_hex(32)}"
''')
    run("systemd-run", "--unit=mtproxyl-panel", "--working-directory=/tmp",
        "/usr/local/mtproxyl-panel-x86_64-linux", "-config", cfg)
    for i in range(30):
        try:
            Path("/tmp/panel-pids").write_text(json.dumps(status()))
            print("Both panel frontends respond")
            return
        except (OSError, AssertionError):
            if i == 29:
                raise
            time.sleep(.5)


def verify():
    assert status() == json.loads(Path("/tmp/panel-pids").read_text())
    print("Both panel frontends still respond with the same service PIDs")
