"""Offline matrix. Pass the directory with <full commit>.tar.gz from codeload."""
import itertools
from pathlib import Path
import sys
import tarfile
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_base_update as base


def load(directory, sha, names):
    files = {}
    with tarfile.open(directory / (sha + ".tar.gz")) as archive:
        for name in names:
            member = archive.getmember("AntiZapret-VPN-" + sha + "/setup/" + name)
            assert member.isfile() and member.size <= base.LIMIT
            files[name] = archive.extractfile(member).read()
    return files


def run(root, client, fake, warp, old, new, revoke=False):
    def put(name, data):
        file = root/name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        file.chmod(0o600)

    prefix = "172" if client == "y" else "10"
    for name, raw in old.items():
        if name == base.DNS and client == "y":
            raw = raw.replace(b"10.", b"172.")
        if name.endswith("/proxy.py") and fake == "n":
            raw = raw.replace(b"198.18.0.0/15", (prefix+".30.0.0/15").encode())
        put(name, raw)
    for name, pins in base.PINS.items():
        for data in (old.get(name), new[name]):
            if data:
                assert base.digest(data) in pins
                put("var/cache/az-hub-base/"+base.digest(data), data)
    mtu = 1360 if warp else 1280
    put(base.AZ+"setup", (f"ALTERNATIVE_CLIENT_IP={client}\nALTERNATIVE_FAKE_IP={fake}\n"
                          f"WARP_MTU={mtu}\nWARP={'y' if warp else 'n'}\n").encode())
    if warp:
        put("etc/wireguard/warp.conf", f"MTU = {mtu}\nListenPort = 39241\n".encode())
    addr = prefix+".29.8.1"
    put("etc/wireguard/antizapret.conf", f"Address = {addr}/21\n".encode())
    for name in ("wireguard", "amneziawg"):
        put(base.AZ+f"client/{name}/test/client.conf", f"DNS = {addr}\nAllowedIPs = {addr}/32\n".encode())
    put("etc/openvpn/server/antizapret-udp.conf",
        f'server {prefix}.29.0.0 255.255.248.0\npush "dhcp-option DNS {prefix}.29.0.1"\n'.encode())
    (root/"run").mkdir()
    (root/"var/lib").mkdir()
    (root/"etc/systemd/system").mkdir(parents=True, exist_ok=True)
    before = base.inspect(root)
    assert before[0] and len(before[4]) >= 6
    with patch.object(base, "backup", return_value="lab"), patch.object(base, "idle"), \
            patch.object(base, "reload_units"), patch.object(base, "guard"), \
            patch.object(base.sp, "check_output", side_effect=AssertionError("unexpected network")), \
            patch.object(base, "epoch", side_effect=lambda *_: "lost" if revoke and (root/base.WATCHDOG).exists() else "valid"):
        try:
            base.worker(root, ["--run",before[0],"42","valid",str(int(time.time()))])
        except base.Stop as exc:
            assert revoke and "Права" in str(exc), exc
        else:
            assert not revoke
    after = base.inspect(root)
    assert before[4] == after[4] and not (root/base.STATE/"pending.json").exists()
    assert after[0] == (before[0] if revoke else None)
    print("ok", client, fake, "warp", warp, "revoke", revoke)


if __name__ == "__main__":
    cache = Path(sys.argv[1])
    old = load(cache, base.OLD, [n for n in base.PINS if n != base.WATCHDOG] +
               [base.AZ+n for n in (*base.COMMON, "proxy.py")])
    new = load(cache, base.NEW, base.PINS)
    for flags in itertools.product("ny", "ny", (False, True)):
        with tempfile.TemporaryDirectory() as work:
            run(Path(work), *flags, old, new)
    with tempfile.TemporaryDirectory() as work:
        run(Path(work), "y", "y", True, old, new, revoke=True)
