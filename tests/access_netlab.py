"""Run as root under unshare -n on Linux. Only ephemeral keys, interfaces and sockets."""
import contextlib
import json
from unittest.mock import patch
import uuid
import struct
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"overlay/bin"))
import az_access as access
import az_clients as hub


def run(*cmd, data=None):
    try:
        return sp.check_output(cmd, input=data, text=True, stderr=sp.PIPE).strip()
    except sp.CalledProcessError as exc:
        raise RuntimeError(exc.stderr + (root/"log").read_text()[-450:]) from exc


def put(name, data):
    path = root/name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)
    return path


def set_access(key, action):
    plan = hub.request(root, "access", key, action)
    hub.request(root, "access", key, action, plan["confirm"])
    report = access.sync(root, run)
    assert not report["errors"], report


def process(*cmd):
    proc = sp.Popen(cmd, cwd=root, stdout=log, stderr=log)
    cleanup.callback(proc.wait, 5)
    cleanup.callback(proc.kill)
    return proc


def wait(fn):
    for _ in range(120):
        if fn():
            return
        time.sleep(.1)
    raise AssertionError((root/"log").read_text()[-1200:])


def wg():
    # Start a separate namespace and move the client interface after socket creation.
    peer = process("unshare", "-n", "sleep", "180")
    ns = ["nsenter", "-t", str(peer.pid), "-n"]
    run("ip","link","add","antizapret","type","wireguard")
    run("ip","link","add","client","type","wireguard")
    keys = [run("wg","genkey") for _ in range(2)]
    pubs = [run("wg","pubkey",data=k+"\n") for k in keys]
    for i, dev in enumerate(("antizapret","client")):
        extra = ["listen-port","41001"] if not i else []
        end = [] if not i else ["endpoint","127.0.0.1:41001"]
        run("wg","set",dev,"private-key",str(put(dev,keys[i]+"\n")),*extra,"peer",pubs[1-i],
            "allowed-ips","10.96.0.0/24",*end)
    run("ip","link","set","client","netns",str(peer.pid))
    for prefix, dev, ip in (([], "antizapret","1"),(ns,"client","2")):
        run(*prefix,"ip","addr","add","10.96.0."+ip+"/24","dev",dev)
        run(*prefix,"ip","link","set",dev,"up")
    conf = put("etc/wireguard/antizapret.conf","# Client = one\n[Peer]\nPublicKey = "+pubs[1]+"\nAllowedIPs = 10.96.0.2/32\n")
    before = conf.read_bytes()
    key = next(c["id"] for c in hub.request(root,"list")["clients"] if c["name"]=="one")
    def ping():
        return sp.run([*ns,"ping","-c1","-W1","10.96.0.1"],stdout=sp.DEVNULL).returncode == 0
    assert ping()
    set_access(key,"mode-vpn-off")
    assert ping()
    set_access(key,"mode-az-off")
    assert not ping()
    set_access(key,"mode-az-on")
    assert ping()
    set_access(key,"mode-vpn-on")
    set_access(key,"pause")
    assert not ping()
    assert run("wg","show","antizapret","peers") == pubs[1]
    set_access(key,"resume")
    assert ping() and conf.read_bytes() == before
    set_access(key,"1")
    deadline = hub.load(root/hub.STORE)[key]["access"]["until"]
    with patch("time.time",return_value=deadline):
        assert not access.sync(root,run)["errors"]
        assert not ping()
        set_access(key,"7")
        assert ping()
    set_access(key,"unlimited")
    assert access.TABLE not in run("nft","list","tables")
    print("WireGuard traffic paused and resumed with unchanged peer")


def awg(binary):
    # The userspace drivers keep control sockets in /run. Require a private mount.
    assert os.stat("/proc/self/ns/mnt").st_ino != os.stat("/proc/1/ns/mnt").st_ino
    run("mount","--make-rprivate","/")
    run("mount","-t","tmpfs","tmpfs","/run")
    peer = process("unshare","-n","sleep","180")
    ns = ["nsenter","-t",str(peer.pid),"-n"]
    run("ip","link","add","uplink","type","veth","peer","name","remote")
    run("ip","link","set","remote","netns",str(peer.pid))
    keys = [run("wg","genkey") for _ in range(2)]
    pubs = [run("wg","pubkey",data=k+"\n") for k in keys]
    for i, (prefix, wan, dev) in enumerate((([],"uplink","az-awg31"),(ns,"remote","phone"))):
        run(*prefix,"ip","addr","add",f"192.0.2.{i+1}/24","dev",wan)
        run(*prefix,"ip","link","set",wan,"up")
        process(*prefix,binary,"-f",dev)
        import base64
        path = Path("/run/amneziawg")/(dev+".sock")
        wait(path.exists)
        with socket.socket(socket.AF_UNIX) as ctl:
            ctl.settimeout(4)
            ctl.connect(str(path))
            fields = ["set=1","private_key="+base64.b64decode(keys[i]).hex(),"listen_port=41444",
                      "jc=3","jmin=10","jmax=30","public_key="+base64.b64decode(pubs[1-i]).hex(),
                      f"allowed_ip=10.98.0.{2-i}/32"]
            if i:
                fields.append("endpoint=192.0.2.1:41444")
            ctl.sendall(("\n".join(fields)+"\n\n").encode())
            reply = ctl.recv(1024)
            assert b"errno=0" in reply, reply
        run(*prefix,"ip","addr","add",f"10.98.0.{i+1}/24","dev",dev)
        run(*prefix,"ip","link","set",dev,"up")
    conf = put("etc/amnezia/amneziawg/az-awg31.conf","[Peer]\n# phone\nPublicKey = "+pubs[1]+"\nAllowedIPs = 10.98.0.2/32\n")
    before = conf.read_bytes()
    key = next(c["id"] for c in hub.request(root,"list")["clients"] if c["name"]=="phone")
    def ping():
        return sp.run([*ns,"ping","-c1","-W1","10.98.0.1"],stdout=sp.DEVNULL).returncode==0
    assert ping()
    set_access(key,"mode-vpn-off")
    assert ping()
    set_access(key,"mode-az-off")
    assert not ping()
    set_access(key,"mode-az-on")
    assert ping()
    set_access(key,"mode-vpn-on")
    set_access(key,"pause")
    assert not ping()
    set_access(key,"resume")
    assert ping() and conf.read_bytes()==before
    print("AmneziaWG userspace traffic paused and resumed with unchanged key")


def ovpn():
    base = root/"etc/openvpn/server"
    for folder in ("ccd","ccd2"):
        (base/folder).mkdir(parents=True)
    fallback = put("etc/openvpn/server/ccd/DEFAULT", 'push "route 192.0.2.0 255.255.255.0"\n')
    before = fallback.read_bytes()
    sock = root/"run/openvpn-server/antizapret-tcp.sock"
    sock.parent.mkdir(parents=True)
    put("etc/openvpn/server/antizapret-tcp.conf",
        "cd /etc/openvpn/server\nclient-config-dir ccd\nmanagement /run/openvpn-server/antizapret-tcp.sock unix\n")
    pki = "etc/openvpn/easyrsa3/pki/"
    put(pki+"index.txt","V\t390101000000Z\t\t01\tunknown\t/CN=alice\n")
    def ssl(*args):
        run("openssl",*args)
    ca = str(root/pki/"ca.crt")
    ssl("req","-newkey","rsa:2048","-nodes","-x509","-days","1","-subj","/CN=CA",
        "-keyout","ca.key","-out",ca)
    for name in ("server","alice","control"):
        ssl("req","-newkey","rsa:2048","-nodes","-keyout",name+".key","-subj","/CN="+name,"-out","csr")
        ssl("x509","-req","-in","csr","-CA",ca,"-CAkey","ca.key","-CAcreateserial","-days","1","-out",name+".crt")
    def start(name,*args):
        return process("openvpn","--dev","tun","--disable-dco","--ca",ca,"--cert",name+".crt",
                       "--key",name+".key","--verb","3",*args)
    start("server","--proto","tcp-server","--port","41443","--server","10.97.0.0","255.255.255.0",
          "--dh","none","--client-config-dir",str(base/"ccd"),"--management",str(sock),"unix")
    wait(sock.exists)
    full = sock.with_name("vpn-tcp.sock")
    put("etc/openvpn/server/vpn-tcp.conf",
        "cd /etc/openvpn/server\nclient-config-dir ccd2\nmanagement /run/openvpn-server/vpn-tcp.sock unix\n")
    start("server","--proto","tcp-server","--port","41444","--server","10.99.0.0","255.255.255.0",
          "--dh","none","--client-config-dir",str(base/"ccd2"),"--management",str(full),"unix")
    wait(full.exists)
    def client(name,port="41443"):
        return start(name,"--client","--proto","tcp-client","--remote","127.0.0.1",port,"--nobind",
                     "--route-noexec","--ifconfig-noexec","--connect-retry","1","1")
    def online(path=sock):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(3)
            s.connect(str(path))
            s.sendall(b"status 3\n")
            names = set()
            for line in s.makefile("rb"):
                if line.strip() == b"END":
                    return names
                if line.startswith(b"CLIENT_LIST\t"):
                    names.add(line.split(b"\t")[1])
    client("alice")
    client("control")
    wait(lambda: online()=={b"alice",b"control"})
    key = next(c["id"] for c in hub.request(root,"list")["clients"] if c["name"]=="alice")
    client("alice","41444")
    client("control","41444")
    wait(lambda: online(full)=={b"alice",b"control"})
    set_access(key,"mode-vpn-off")
    wait(lambda: online(full)=={b"control"})
    assert online()=={b"alice",b"control"}
    assert not (base/"ccd/alice").exists() and access.owned(base/"ccd2/alice")
    set_access(key,"mode-vpn-on")
    client("alice","41444")
    wait(lambda: online(full)=={b"alice",b"control"})
    print("OpenVPN VPN-only disconnect, AZ untouched, same certificate reconnected")
    set_access(key,"pause")
    wait(lambda: online()=={b"control"})
    client("alice")
    wait(lambda: "AUTH_FAILED" in (root/"log").read_text())
    wait(lambda: online()=={b"control"})
    import awg_stats as stats
    stats.DB_PATH = str(root/hub.STORE.parent/"stats.db")
    stats.OVPN_RUN = str(sock.parent)
    stats.OVPN_PKI = str(root/pki)
    stats.OVPN_STATUS_DIR = str(root/"logs")
    stats.IFACES = []
    stats.init_db()
    def budget(value):
        args = (root,"budget",key,value)
        hub.request(*args,hub.request(*args)["confirm"])
        assert not access.sync(root,run)["errors"]
    budget("0.000000001")
    set_access(key,"resume")
    client("alice")
    wait(lambda: online()=={b"alice",b"control"})
    with patch.object(stats,"load_names",return_value={}):
        stats.poll(fast=True)
    assert not access.sync(root,run)["errors"]
    card = hub.request(root,"show",key)
    assert card["budget"]["exhausted"] and card["budget"]["used"]>0
    wait(lambda: online()=={b"control"})
    budget("+1")
    print("Live OpenVPN management counters exhausted the card quota, control stayed connected")
    client("alice")
    wait(lambda: online()=={b"alice",b"control"})
    assert fallback.read_bytes() == before
    print("OpenVPN disconnected only alice, denied reconnect, accepted same certificate after resume")


def xray(binary):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"vless"))
    import manage as m
    import profiles as p
    users = {name:p.new_user() for name in ("target","other")}
    state = dict(users=users)
    put("etc/antizapret-vless/state.json",json.dumps(state))
    key = next(c["id"] for c in hub.request(root,"list")["clients"] if c["name"]=="target")
    def server():
        clients = [dict(id=u[mode],email=name+"@"+mode) for name,u in users.items()
                   for mode in p.enabled_modes(u) if p.active(u)]
        return dict(inbounds=[dict(tag="lab",listen="127.0.0.1",port=41234,protocol="vless",
                                   settings=dict(decryption="none",clients=clients))],
                    outbounds=[dict(protocol="freedom")],
                    api=dict(tag="api",listen="127.0.0.1:10085",services=["HandlerService"]))
    proc = process(binary,"run","-c",str(put("server.json",json.dumps(server()))))
    def api(cmd,*args,data=None):
        return run(binary,"api",cmd,"--server=127.0.0.1:10085",*args,data=data)
    m.api = api
    def ready():
        try:
            return len(m.running_accounts("lab"))==4
        except sp.CalledProcessError:
            return False
    wait(ready)
    with socket.socket() as dest:
        run("ip","addr","add","93.184.216.34/32","dev","lo")
        dest.bind(("93.184.216.34",0))
        dest.listen()
        dest.settimeout(1)
        def allowed(uid):
            with socket.create_connection(("127.0.0.1",41234),2) as client:
                header = (bytes(1)+uuid.UUID(uid).bytes+bytes([0,1])+struct.pack("!H",dest.getsockname()[1])
                          +bytes([1,93,184,216,34]))
                client.sendall(header+b"ok")
                try:
                    peer,_ = dest.accept()
                except TimeoutError:
                    return False
                with peer:
                    return peer.recv(2)==b"ok"
        for action, expected in (("30",p.MODES),("mode-vpn-off",("az",)),("pause",()),("7",()),
                                 ("resume",("az",)),("mode-vpn-on",p.MODES)):
            token = hub.request(root,"access",key,action)["confirm"]
            hub.request(root,"access",key,action,token)
            m.project_access(state,root/hub.STORE)
            m.reconcile(server())
            for mode in ("az","vpn"):
                assert allowed(users["target"][mode]) == (mode in expected), (action, mode, (root/"log").read_text()[-700:])
                assert allowed(users["other"][mode])
            assert proc.poll() is None
    print("Xray hot ACL checked on both UUIDs, control client remained available")


if __name__ == "__main__":
    if os.getuid() or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise SystemExit("Run under unshare -n as root")
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as cleanup:
        root = Path(tmp)
        os.chdir(root)
        log = cleanup.enter_context((root/"log").open("w"))
        run("ip","link","set","lo","up")
        if len(sys.argv) > 2:
            awg(sys.argv[2])
        wg()
        ovpn()
        if len(sys.argv) > 1:
            xray(sys.argv[1])
