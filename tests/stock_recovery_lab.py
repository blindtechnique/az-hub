"""Disposable Linux lab. Pass the pinned client.sh and optionally set AZ_LAB_SETUP to setup.sh."""
from pathlib import Path
import hashlib
import os
import shutil
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PIN = "36ffa9695057a26cfab52a09499afed4c5cc9ed5308e2f8526beac960f4c8c03"


def put(root, name, text):
    p = root/name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def lab(root, script):
    for folder in ("usr", "proc", "tmp", "run", "etc/knot-resolver"):
        (root/folder).mkdir(parents=True)
    for name in ("bin", "sbin", "lib", "lib64"):
        (root/name).symlink_to("usr/"+name)
    put(root,"dev/null","")
    put(root,"etc/mtab","")
    put(root,"root/antizapret/setup","DEFAULT_IP=192.0.2.1\n")
    put(root,"root/antizapret/client.sh",script)
    put(root,"root/antizapret/doall.sh","#!/bin/bash\necho doall >> /events\n").chmod(0o700)
    fixtures = ["etc/openvpn/easyrsa3/pki/ca.crt","etc/openvpn/easyrsa3/pki/private/ca.key",
                "etc/openvpn/easyrsa3/pki/issued/antizapret-server.crt",
                "etc/openvpn/easyrsa3/pki/private/antizapret-server.key",
                "etc/openvpn/easyrsa3/pki/issued/alice.crt",
                "etc/wireguard/antizapret.conf","etc/wireguard/vpn.conf","etc/wireguard/key",
                "etc/knot-resolver/custom.lua","root/antizapret/config/allow.txt","root/antizapret/custom.sh"]
    protected = ["root/antizapret/backup/keep","root/antizapret/backup-192.0.2.1.tar.gz",
                 "etc/amnezia/amneziawg/antizapret-awg.conf","etc/antizapret-vless/state.json"]
    for name in fixtures+protected:
        put(root,name,"original")
    ca = "etc/openvpn/easyrsa3/pki/ca.crt"
    (root/ca).chmod(0o600)
    sp.run([sys.executable,ROOT/"overlay/bin/component_bundle.py",root/"components.pyz"],check=True)

    def invoke(*args, fail=False):
        result = sp.run(["chroot",root,"/usr/bin/python3","-IB","/components.pyz","stock-backup",*args],
                        capture_output=True,text=True,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "BACKUP_PASS":"native-lab-password"})
        assert bool(result.returncode)==fail, (result.stderr,result.stdout)
        return result.stdout.strip()

    # All mounts live in a child namespace. Unmount before TemporaryDirectory cleanup.
    mounts = []
    def mount(*args):
        sp.run(["mount",*args],check=True)
        mounts.append(args[-1])
    try:
        mount("--bind",root,root)
        mount("--bind","/usr",root/"usr")
        sp.run(["mount","-o","remount,bind,ro",root/"usr"],check=True)
        mount("-t","proc","proc",root/"proc")
        mount("--bind","/dev/null",root/"dev/null")
        checksum,path = invoke().splitlines()
        sys.path.insert(0,str(ROOT/"overlay/bin"))
        import az_recover
        import az_stock
        assert path.endswith(".tar.gz.enc")
        sealed = root/path.lstrip("/")
        assert checksum.split()[1] == az_stock.checksum(sealed)
        with tempfile.TemporaryDirectory() as private:
            plain = az_stock.open_stock(sealed, Path(private), "native-lab-password")
            assert az_recover.stock_keys(plain) == az_recover.info.hashes(root)
            digest = az_stock.checksum(plain)
        assert invoke("check",path)==digest
        assert invoke("stage",path)==digest
        put(root,"tmp/foreign","invalid")
        invoke("stage","/tmp/foreign",fail=True)
        collision = put(root,"root/backup-existing.tar.gz","keep")
        invoke("restore",digest,fail=True)
        assert collision.read_text()=="keep"
        collision.unlink()
        if os.environ.get("AZ_LAB_SETUP"):
            setup = Path(os.environ["AZ_LAB_SETUP"]).read_bytes()
            assert hashlib.sha256(setup).hexdigest()=="89c570cbe1e6c4a1b1f8221e28184d7ab896b7f4026a56eed79bb194d1d87563"
            # Exercise the actual patched installer, including its final permission pass.
            (root/"setup.sh").write_bytes(setup)
            sp.run(["git","apply",ROOT/"patches/base-install.patch"],cwd=root,check=True)
            lines = (root/"setup.sh").read_text().splitlines()
            start = next(i for i,s in enumerate(lines) if "AZ_BASE_IMPORT" in s)
            perms = next(i for i,s in enumerate(lines) if s.startswith("find ") and "chmod 644" in s)
            stage = root/"tmp/source/stage/setup"
            (stage/"etc/openvpn/server/scripts").mkdir(parents=True)
            for name in fixtures:
                (stage/name).parent.mkdir(parents=True,exist_ok=True)
            received = root/"root/backup-lab.tar.gz"
            with tempfile.TemporaryDirectory() as private:
                plain = az_stock.open_stock(sealed, Path(private), "native-lab-password")
                az_recover.private_copy(plain,received)
            for name in ("overlay/bin", "vless"):
                shutil.copytree(ROOT/name, root/"project"/name, ignore=shutil.ignore_patterns("__pycache__", ".venv"))
            script_part = [lines[start]]+lines[perms:lines.index("unset stage_etc")+1]
            sp.run(["chroot",root,"/bin/bash","-ec","cd /root\nAZ_BASE_SOURCE=/tmp/source\n"
                    "AZ_BASE_IMPORT=/project/overlay/bin/az_base_install.py\n"
                    'AZ_BASE_ARCHIVE=$(python3 -B "$AZ_BASE_IMPORT" preview)\n'+
                    "\n".join(script_part)],check=True)
            assert az_stock.checksum(received)==digest
            received.unlink()
            assert all((stage/name).read_text()=="original" for name in fixtures)
            assert (stage/ca).stat().st_mode & 0o7777 == 0o600
            with tempfile.TemporaryDirectory() as private:
                plain = az_stock.open_stock(sealed, Path(private), "native-lab-password")
                assert az_recover.info.hashes(stage)==az_recover.stock_keys(plain)
                az_recover.verify_peers(stage,plain)
            for name in fixtures:
                if "/wireguard/" in name or "/private/" in name:
                    assert (stage/name).stat().st_mode & 0o077 == 0
            print("Pinned clean installer archive import OK")
        for name in fixtures:
            put(root,name,"modified")
        # Exercise the actual stock extraction. Replace network setup and reboot
        # with markers inside the chroot, never touch host services.
        commands = ("initWireGuard","initOpenVPN","recreate","reboot")
        for cmd in commands:
            script = script.replace("\n\t"+cmd+"\n","\n\techo "+cmd+" >> /events\n")
        assert "\n\treboot\n" not in script
        put(root,"root/antizapret/client.sh",script)
        invoke("restore",digest)
        assert (root/"events").read_text().split()==["doall",*commands]
        assert all((root/name).read_text()=="original" for name in fixtures+protected)
        assert (root/ca).stat().st_mode & 0o7777 == 0o600
        assert len(list((root/"var/backups/az-hub").glob("backup-*.tar.gz.enc")))==2
        print("Stock export, trust check, collision refusal, safety copy and restore OK")
    finally:
        for target in reversed(mounts):
            sp.run(["umount",target],check=True)


if __name__=="__main__":
    src = Path(sys.argv[1]).resolve()
    if not __debug__ or hashlib.sha256(src.read_bytes()).hexdigest()!=PIN:
        raise SystemExit("Use the pinned client.sh and enable Python assertions")
    if len(sys.argv)==2:
        with tempfile.TemporaryDirectory() as tmp:
            sp.run(["unshare","--mount","--propagation","private","--pid","--fork","--net",
                    sys.executable,"-B",__file__,src,tmp],check=True)
    else:
        root = Path(sys.argv[2]).resolve()
        if os.getpid()!=1 or root.parent!=Path("/tmp") or any(root.iterdir()):
            raise SystemExit("Run the lab with one argument in a fresh namespace")
        lab(root,src.read_text())
