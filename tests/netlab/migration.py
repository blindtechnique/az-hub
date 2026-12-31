"""Offline migration test. Run only inside two disposable systemd containers."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import time
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "vless"), str(ROOT / "tests"), str(ROOT / "overlay/bin")]
import panel_fixtures
import component_awg
import profiles
import manage
import az_clients
import az_paths
from vless_warp import TLS_SITE

D = Path("/opt/antizapret-awg")
V = Path("/etc/antizapret-vless/state.json")
X = Path("/usr/local/bin/xray")
DATA = Path("/tmp/transfer")
WAN = ["ip", "netns", "exec", "wan"]


def run(*cmd, data=None):
    return sp.check_output(cmd, text=True, input=data, timeout=100).strip()


def put(name, value):
    path = Path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value)


def background(*cmd):
    with open("/tmp/lab.log", "a") as log:
        proc = sp.Popen(cmd, stdin=sp.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    time.sleep(.2)
    assert proc.poll() is None


def stock():
    assert not V.exists() and not D.exists()
    assert {r["ifname"] for r in json.loads(run("ip", "-j", "link"))} == {"lo"}
    with zipfile.ZipFile("/segno.whl") as wheel:
        wheel.extractall("/usr/local/lib/python3.12/dist-packages")
    run("ip", "netns", "add", "wan")
    run("ip", "link", "add", "outside", "type", "veth", "peer", "name", "web", "netns", "wan")
    run("ip", "addr", "add", "93.184.216.1/24", "dev", "outside")
    run("ip", "link", "set", "outside", "up")
    for dev in ("lo", "web"):
        run(*WAN, "ip", "link", "set", dev, "up")
    run(*WAN, "ip", "addr", "add", "93.184.216.34/24", "dev", "web")
    run(*WAN, "ip", "route", "add", "default", "via", "93.184.216.1")
    run("ip", "route", "add", "default", "via", "93.184.216.34")
    run("nft", "-f", "-", data="""
table ip antizapret {
 map mapping { type ipv4_addr : ipv4_addr; elements = { 198.18.0.7 : 93.184.216.34 }; }
 chain mapping_hook {
  type nat hook prerouting priority -50; policy accept;
  ip saddr 10.28.0.0/15 ip daddr 198.18.0.0/15 dnat to ip daddr map @mapping
 }
}
""")
    for proto in ("tcp", "udp"):
        run("iptables", "-A", "INPUT", "-s", "10.28.0.0/15", "-p", proto, "!", "--dport", "53", "-j", "DROP")
        run("iptables", "-t", "nat", "-A", "PREROUTING", "-s", "10.29.0.0/16", "-p", proto,
            "--dport", "53", "-j", "DNAT", "--to-destination", "127.1.1.1")
    for mode, net in (("antizapret", 29), ("vpn", 28)):
        put(f"/etc/wireguard/{mode}.conf", f"Address = 10.{net}.8.1/24\n")
    put("/etc/wireguard/ips", ", 198.18.0.0/15, 93.184.216.34/32\n")
    put("/etc/wireguard/templates/vpn-client-wg.conf", "DNS = 1.1.1.1, 1.0.0.1\n")
    put("/root/antizapret/client.sh", "#!/bin/sh\nexit 1\n")
    put("/root/antizapret/setup", "VPN_DNS=2\n")
    put("/etc/knot-resolver/kresd.conf", "stock sentinel\n")
    with open("/etc/hosts", "a") as f:
        f.write("\n93.184.216.34 lab.test\n")
    sites()


def sites():
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", "key",
        "-out", "cert", "-subj", "/CN=lab.test", "-addext", "subjectAltName=DNS:lab.test")
    background(*WAN, "python3", "-c", TLS_SITE)
    put("web/proof", "via tunnel")
    background(*WAN, "python3", "-m", "http.server", "8080", "--directory", "web")
    background("dnsmasq", "-k", "--no-resolv", "--no-hosts", "--bind-interfaces",
               "--listen-address=127.1.1.1", "--address=/localhost/127.0.0.1", "--address=/blocked.test/198.18.0.7")
    put("/etc/systemd/system/awg-quick@.service", """[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/awg-quick up %i
ExecStop=/usr/local/bin/awg-quick down %i
[Install]
WantedBy=multi-user.target
""")
    put("/tmp/baseline", baseline())


def baseline():
    files = {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
             for folder in ("/root/antizapret", "/etc/wireguard", "/etc/knot-resolver")
             for p in Path(folder).rglob("*") if p.is_file()}
    return json.dumps([files, run("nft", "list", "table", "ip", "antizapret")], sort_keys=True)


def start_panels():
    panel_fixtures.start()


def verify_panels():
    panel_fixtures.verify()


def conflicts():
    cmd = ["bash", ROOT / "install.sh", "--awg", "2", "--preset", "medium", "--no-bot",
           "--awg-ports", "25101,25102"]
    before = baseline()
    assert "25101" in run(*cmd, "--plan")

    def refused(expected):
        for extra in (["--plan"], []):
            result = sp.run(cmd+extra, stdin=sp.DEVNULL, text=True, capture_output=True, timeout=15)
            assert result.returncode and expected in result.stdout+result.stderr, result
            assert not D.exists() and not Path("/etc/amnezia/amneziawg/services.env").exists()

    run("ip", "link", "add", "antizapret-awg", "type", "dummy")
    refused("antizapret-awg")
    run("ip", "link", "del", "antizapret-awg")
    run("ip", "route", "add", "10.29.9.128/25", "dev", "outside")
    refused("10.29.9.0/24")
    run("ip", "route", "del", "10.29.9.128/25", "dev", "outside")
    run("nft", "-f", "-", data="""table ip foreign {
 chain inbound {
  type nat hook prerouting priority -90; policy accept;
  udp dport 25100-25110 redirect to :50101
 }
}
""")
    refused("NAT")
    assert "50101" in run("nft", "list", "table", "ip", "foreign")
    run("nft", "delete", "table", "ip", "foreign")
    assert before == baseline()
    print("CLI refused interface, subnet and NAT collisions before installing")


def awg(kind):
    # Keep the migration fixture on alpha even when /work is a tagged checkout.
    os.environ["AWG_REPO_BRANCH"] = "alpha"
    ports = "25001,25002" if kind == "awg31" else "25101,25102"
    if kind == "awg2":
        # No kernel modules on Docker Desktop. awg-quick falls back to the installed Go engine.
        component_awg.DEPS = Path("/dev/null")
    component_awg.install(component_awg.inspect(kind, "93.184.216.1", ports))
    assert (D / ".layer-branch").read_text().strip() == "alpha"
    run("python3", ROOT / "overlay/bin/component_bundle.py", D / "components.pyz")


def vless():
    os.environ["SSL_CERT_FILE"] = "/tmp/cert"
    run("bash", ROOT / "install.sh", "--vless", "--xray", X, "--sha256",
        hashlib.sha256(X.read_bytes()).hexdigest(), "--host", "127.0.0.1", "--sni", "lab.test",
        "--port", "443", "--xhttp-port", "4443", "--base", "https://hub.test:8443/az")



def page():
    run("bash", ROOT / "install.sh", "--page", "--yes", "--external-base", "https://hub.test:8443/connect")
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", "hub.key", "-out", "hub.crt", "-subj", "/CN=hub.test",
        "-addext", "subjectAltName=DNS:hub.test")
    put("/etc/nginx/conf.d/lab.conf", """limit_req_zone $binary_remote_addr zone=az_sub:1m rate=30r/m;
server {
 listen 8443 ssl;
 server_name hub.test;
 ssl_certificate /tmp/hub.crt;
 ssl_certificate_key /tmp/hub.key;
 access_log off;
 include /opt/az-hub-page/nginx.conf;
 location /az/ {
  include /etc/az-subscription/guard/*.conf;
  proxy_pass_request_headers off;
  proxy_pass http://127.0.0.1:18089/;
 }
}""")
    run("systemctl", "restart", "nginx")
    # Exercise the managed include in the isolated TLS fixture.
    from unittest.mock import patch
    Path("/etc/az-subscription").mkdir(mode=0o700, exist_ok=True)
    site = Path("/etc/nginx/conf.d/lab.conf")
    with patch.object(manage.options,"MANAGED",site), patch.object(manage.subscription_port,"SITE",site):
        manage.forward_hwid()
        manage.forward_hwid()
    run("python3", D / "awg_stats.py", "init")
    put("/etc/az-hub/no-geo", "")


def clients():
    for svc in ("antizapret", "vpn", "antizapret3", "vpn3"):
        run("awg-client", "add", "alice", svc, "--ttl", "7d")
    run("az-vless", "add", "alice", "--initial-mode", "both", "--days", "7", "--quota", "2")


def bundle(*args):
    return run("python3", "-IB", D / "components.pyz", "hub-backup", *args)


def issue():
    DATA.mkdir(mode=0o700, exist_ok=True)
    records = az_clients.inspect("/")["records"]
    refs = [r["ref"] for r in records if r["name"] == "alice"]
    assert len(refs) == 5
    key = refs[0][:20]
    az_clients.save(Path("/") / az_clients.STORE, {key:dict(refs=refs, description="private-note", public=[])})
    request = az_clients.request
    choices = request("/", "options", key)["options"]
    selection = ",".join(k for k, label in choices.items() if "VLESS" not in label or "+" in label)
    plan = request("/", "share", key, selection)
    url = request("/", "share", key, selection, plan["confirm"])["url"]
    put(DATA / "page", url)
    put("/etc/az-hub/appearance.json", '{"heading":"Migration lab","accent":"#221144"}')
    c = manage.read()
    user = c["users"]["alice"]
    put(DATA / "sub", c["base"] + manage.mobile_path(c, user, "happ-az"))
    for mode in profiles.MODES:
        cfg = profiles.client(c, user, mode, [c["fake"]])
        for kind in ("tcp", "xhttp"):
            outbound = cfg["outbounds"][0] if kind == "tcp" else profiles.xhttp_profile(cfg, c["xhttp_port"])["outbounds"][0]
            put(DATA / (kind + "-" + mode + ".json"), json.dumps(dict(inbounds=[
                dict(protocol="socks", listen="127.0.0.1", port=10833)], outbounds=[outbound])))
    for path in (az_paths.data(D) / "clients").glob("*/*-am.conf"):
        shutil.copyfile(path, DATA / path.name)
    assert len(list(DATA.glob("*-am.conf"))) == 4
    print("issued", len(selection.split(",")), "page options")


def pages():
    for name in ("sub", "page"):
        url = (DATA / name).read_text()
        result = sp.run(["curl", "-fsS", "--cacert", "hub.crt", "--resolve", "hub.test:8443:127.0.0.1",
                         "--max-time", "8", url], capture_output=True)
        assert not result.returncode and b"private-note" not in result.stdout, (name, result.returncode)
        if name == "sub":
            assert b"vless" in result.stdout
        else:
            assert b"Migration lab" in result.stdout
        print(name, "HTTPS OK")


def traffic():
    import base64
    import socket
    import awg3_obfuscate as gen

    def raw(value):
        return base64.b64decode(value).hex()

    for i, path in enumerate(sorted(DATA.glob("*-am.conf"))):
        values = {k.strip().lower(): v.strip() for line in path.read_text().splitlines()
                  for k, sep, v in [line.partition("=")] if sep}
        ns, iface, link = f"phone{i}", f"p{i}", f"edge{i}"
        addr = f"172.21.{i}."
        target = "198.18.0.7" if path.name.startswith("antizapret") else "93.184.216.34"
        if not Path("/run/netns", ns).exists():
            run("ip", "netns", "add", ns)
            run("ip", "link", "add", link, "type", "veth", "peer", "name", "eth0", "netns", ns)
            run("ip", "addr", "add", addr+"1/30", "dev", link)
            run("ip", "link", "set", link, "up")
            for cmd in ("link set lo up", "link set eth0 up", "addr add "+addr+"2/30 dev eth0",
                        "route add 93.184.216.1/32 via "+addr+"1"):
                run("ip", "-n", ns, *cmd.split())
            background("ip", "netns", "exec", ns, "amneziawg-go", "-f", iface)
            run("ip", "-n", ns, "addr", "add", values["address"], "dev", iface)
            run("ip", "-n", ns, "link", "set", iface, "up")
            run("ip", "-n", ns, "route", "add", target+"/32", "dev", iface)
            params = {k: values[k.lower()] for k in gen.IFACE_KEYS if k.lower() in values}
            if "headerprotectionkey" in values:
                params["_HeaderProtectionKeyHex"] = raw(values["headerprotectionkey"])
            fields = ["set=1", "private_key="+raw(values["privatekey"]), gen.to_uapi(params),
                      "public_key="+raw(values["publickey"]), "preshared_key="+raw(values["presharedkey"]),
                      "endpoint="+values["endpoint"], "allowed_ip="+target+"/32", "", ""]
            with socket.socket(socket.AF_UNIX) as sock:
                sock.connect("/run/amneziawg/"+iface+".sock")
                sock.sendall("\n".join(fields).encode())
                assert b"errno=0" in sock.recv(128)
        # A running peer can still have session keys from before the server restart.
        # Leave it connected and measure recovery without rewriting its config.
        started = time.monotonic()
        while True:
            result = sp.run(["ip", "netns", "exec", ns, "curl", "-fsS", "--max-time", "8",
                             "http://"+target+":8080/proof"], capture_output=True)
            if result.returncode == 0:
                assert result.stdout == b"via tunnel"
                break
            if time.monotonic() - started > 160:
                raise RuntimeError(f"No response after rekey: {path.name}")
            time.sleep(1)
        print(f"Response after {time.monotonic()-started:.1f}s", flush=True)
        print(path.name, "HTTP OK", flush=True)
    for path in sorted(DATA.glob("*.json")):
        target = "198.18.0.7" if path.stem.endswith("-az") else "93.184.216.34"
        with open("/tmp/client.log", "a") as log:
            proc = sp.Popen([X, "run", "-c", path], stdout=log, stderr=log)
            try:
                time.sleep(.35)
                assert proc.poll() is None
                assert run("curl", "-fsS", "--max-time", "8", "--socks5", "127.0.0.1:10833",
                           "http://"+target+":8080/proof") == "via tunnel"
                print(path.name, "HTTP OK", flush=True)
            finally:
                proc.terminate()
                proc.wait(timeout=5)


def totals():
    import sqlite3
    with sqlite3.connect(az_paths.data(D) / "stats.db") as db:
        return [db.execute("SELECT coalesce(sum(rx_life+tx_life),0) FROM totals").fetchone()[0],
                db.execute("SELECT coalesce(sum(up+down),0) FROM vless_daily").fetchone()[0]]


def poll():
    run("python3", D / "awg_stats.py", "poll")
    manage.record_traffic(manage.read())
    print("Traffic totals AWG/VLESS", totals())


def save():
    key, = az_clients.load(Path("/") / az_clients.STORE)
    def change(op,arg):
        token = az_clients.request("/",op,key,arg)["confirm"]
        return az_clients.request("/",op,key,arg,token)
    did = change("device-add","Before migration")["device"]
    change("device-issue",did+" vless 7 default")
    change("device-hwid",did+" bind")
    cfg = manage.read()
    path = manage.mobile_path(cfg,cfg["users"]["azd"+did],"app-happ-az")
    put(DATA / "bound",cfg["base"]+path)
    assert bound_status("original") == "200"
    assert bound_status("other") == "404"
    poll()
    assert min(totals()) > 0
    put(DATA / "totals", json.dumps(totals()))
    put(DATA / "expiry", (az_paths.data(D) / "expiry.tsv").read_text())
    put(DATA / "sha", bundle("backup", "/tmp/hub.tar.gz", "--encrypt").splitlines()[0].split()[1])
    shutil.move("/tmp/hub.tar.gz.enc", DATA / "archive.enc")


def bound_status(hwid):
    return run("curl","-sS","--cacert","hub.crt","--resolve","hub.test:8443:127.0.0.1",
               "--max-time","8","-o","/dev/null","-w","%{http_code}","-H","X-HWID: "+hwid,
               (DATA / "bound").read_text())


def restore():
    args = ["restore", DATA / "archive.enc", "--migrate", "--sha256", os.environ["SOURCE_SHA"], "--keep-links"]
    old = V.read_bytes()
    bundle(*args, "--plan")
    assert old == V.read_bytes()
    bundle(*args, "--apply", "--accept-clients")


def verify():
    assert baseline() == Path("/tmp/baseline").read_text()
    assert (az_paths.data(D) / "expiry.tsv").read_text() == (DATA / "expiry").read_text()
    groups = az_clients.load(Path("/") / az_clients.STORE)
    card, = groups.values()
    if card.get("devices"):
        assert bound_status("other") == "404" and bound_status("original") == "200"
    assert len(card["refs"]) == 5+len(card.get("devices",{})) and not card["public"] and card["description"] == "private-note"
    report = json.loads(run("az-vless", "doctor", "--domain", "blocked.test", "--probe-port", "8080"))
    assert report["mapping"] == "tcp-ok"
    print("Stock files, nft map, expiry, private card and VLESS doctor OK")
    before = json.loads((DATA / "totals").read_text())
    assert all(x >= y for x, y in zip(totals(), before))
    pages()
    traffic()
    poll()
    assert all(x > y for x, y in zip(totals(), before))



def devices():
    key, = az_clients.load(Path("/") / az_clients.STORE)
    def call(op, arg="", token=""):
        return json.loads(run("python3", "-IB", D/"az_clients.py", "request",
                              data=json.dumps(dict(op=op, key=key, arg=arg, confirm=token))))
    def change(op, arg):
        return call(op, arg, call(op, arg)["confirm"])

    previous, = call("show")["devices"]
    change("device-revoke", previous)
    assert bound_status("original") == "404"
    change("device-limit", "1")
    did = change("device-add", "Phone")["device"]
    for svc in ("antizapret", "vpn3", "vless"):
        change("device-issue", did+" "+svc+" "+("1" if svc == "vless" else "1d")+" default")
    assert len(call("show")["profiles"]) == 8
    client = json.loads(V.read_bytes())
    user = client["users"]["azd"+did]
    path = manage.mobile_path(client, user, "app-happ-az")

    def status(hwid="", head=False, target=path):
        args = ["curl", "-sS", "--cacert", "hub.crt", "--resolve", "hub.test:8443:127.0.0.1",
                "--max-time", "8", "-o", "/dev/null", "-w", "%{http_code}"]
        if hwid:
            args.extend(["-H","X-HWID: "+hwid])
        if head:
            args.append("-I")
        return run(*args, client["base"]+target)

    assert status() == "200"
    for cmd in (["az-vless","delete","azd"+did], ["awg-client","del","azd"+did,"vpn3"]):
        refused = sp.run([cmd[0],"--device-key","0"*64,*cmd[1:]],capture_output=True)
        assert refused.returncode
    assert len(call("show")["profiles"]) == 8
    change("device-hwid", did+" bind")
    assert status() == status("other", True) == "404"
    assert status("phone") == status("phone", True) == "200"
    assert status("other") == "404"
    assert status("other", target="/"+user["token"]) == "404"
    assert manage.binding_snapshot(manage.read())["users"]["azd"+did]["device_binding"]["digest"]
    pages()
    change("device-hwid", did+" reset")
    assert status("other") == "200" and status("phone") == "404"
    change("device-hwid", did+" off")
    assert status() == "200"
    change("device-revoke", did)
    assert status("other") == "404"
    assert not call("show")["devices"]
    assert len(call("show")["profiles"]) == 5
    verify()
    print("Independent AWG and VLESS keys, HWID, reset, revocation and original tunnels OK")


def restart():
    for unit in ("awg-quick@antizapret-awg", "awg-quick@vpn-awg", "awg3@antizapret-awg3", "awg3@vpn-awg3"):
        run("systemctl", "restart", unit)
    run("systemctl", "restart", "az-vless.service")
    run("az-vless", "sync")
    run("systemctl", "restart", "nginx")


def first_poll():
    import sqlite3
    with sqlite3.connect(az_paths.data(D) / "stats.db") as db:
        initial = dict((k, (rx, tx)) for k, rx, tx in db.execute("SELECT pubkey,rx_life,tx_life FROM totals"))
    verify()
    with sqlite3.connect(az_paths.data(D) / "stats.db") as db:
        rows = db.execute("SELECT pubkey,rx_life,tx_life,last_rx,last_tx FROM totals").fetchall()
        assert len(rows) == 4
        for key, rx, tx, raw_rx, raw_tx in rows:
            assert (rx - raw_rx, tx - raw_tx) == initial[key]
    print("First AWG sample accounted exactly for all four peers")


if __name__ == "__main__":
    if not (Path("/.dockerenv").exists() and Path("/proc/1/comm").read_text().strip() == "systemd"
            and os.getenv("AZ_MOVE_LAB") == "1"):
        sys.exit("Requires a disposable offline systemd container")
    os.chdir("/tmp")
    actions = {fn.__name__: fn for fn in (stock, start_panels, verify_panels, conflicts, vless, page, clients, issue, pages, traffic, save, restore, first_poll, restart, verify, devices)}
    for action in sys.argv[1:]:
        print(action, flush=True)
        if action in ("awg31", "awg2"):
            awg(action)
        else:
            actions[action]()
