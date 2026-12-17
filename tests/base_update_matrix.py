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
        if name == base.DNS:
            if client == "y":
                raw = raw.replace(b"10.", b"172.")
            if fake == "y":
                raw = raw.replace(b"local antizapret_dns = 1", b"local antizapret_dns = 3")
                raw = raw.replace(b"local vpn_dns = 2", b"local vpn_dns = 4")
        if name.endswith("/proxy.py") and fake == "n":
            raw = raw.replace(b"198.18.0.0/15", (prefix+".30.0.0/15").encode())
        put(name, raw)
    for name, pins in base.PINS.items():
        for data in (old.get(name), new[name]):
            if data:
                assert base.digest(data) in pins
                put("var/cache/az-hub-base/"+base.digest(data), data)
    mtu = 1360 if warp else 1280
    mode = (3 if fake == "y" else 2) if warp else 1
    put(base.AZ+"setup", (f"ALTERNATIVE_CLIENT_IP={client}\nALTERNATIVE_FAKE_IP={fake}\n"
                          f"WARP_MTU={mtu}\nANTIZAPRET_WARP={mode}\nVPN_WARP={mode}\n").encode())
    if warp:
        for i, name in enumerate(("antizapret", "vpn"), start=1):
            put(f"etc/wireguard/warp-{name}.conf",
                f"Address = 172.16.{i}.2/32\nMTU = {mtu}\nTable = {i}\n".encode())
    addr = prefix+".29.8.1"
    put("etc/wireguard/antizapret.conf", f"Address = {addr}/21\n".encode())
    for name in ("wireguard", "amneziawg"):
        put(base.AZ+f"client/{name}/test/client.conf", f"DNS = {addr}\nAllowedIPs = {addr}/32\n".encode())
    put("opt/antizapret-awg/clients/antizapret3/test.conf",
        f"DNS = {addr}, {addr}\nAllowedIPs = {prefix}.29.10.0/24, {addr}/32\n".encode())
    put(base.AZ+"client/wireguard/vpn/full.conf", b"DNS = 1.1.1.1, 1.0.0.1\nAllowedIPs = 0.0.0.0/0\n")
    put("etc/openvpn/server/antizapret-udp.conf",
        f'server {prefix}.29.0.0 255.255.248.0\npush "dhcp-option DNS {prefix}.29.0.1"\n'.encode())
    (root/"run").mkdir()
    (root/"var/lib").mkdir()
    (root/"etc/systemd/system").mkdir(parents=True, exist_ok=True)
    stamp, lines = base.plan(root)
    assert stamp is None and "adopt" in lines[0]
    if revoke and base.os.geteuid() == 0:
        with patch.object(sys.stdin, "isatty", return_value=True):
            with patch("builtins.input", return_value="ПРИНЯТЬ"), patch("builtins.print"):
                base.cli(root, "adopt")
        assert (root/base.RECEIPT).read_bytes().endswith(b"adopt\n")
    else:
        base.register(root, "install")
    before = base.inspect(root)
    assert before[0] and len(before[4]) >= 6
    assert "opt/antizapret-awg/clients/antizapret3/test.conf" in before[4]
    assert base.AZ+"client/wireguard/vpn/full.conf" in before[4]
    for name in ("antizapret", "vpn"):
        assert (f"etc/wireguard/warp-{name}.conf" in before[4]) == warp
    real_backup = base.backup
    with patch.object(base, "backup", return_value="lab"), patch.object(base, "idle"), \
            patch.object(base, "reload_units"), patch.object(base, "guard"), \
            patch.object(base.sp, "check_output", side_effect=AssertionError("unexpected network")), \
            patch.object(base, "epoch", side_effect=lambda *_: "lost" if revoke and (root/base.WATCHDOG).exists() else "valid"):
        # A concurrent backup can prevent the encrypted pair from being prepared.
        # Neither the source files nor the plan may change on that early exit.
        if client == fake == "y" and warp and not revoke:
            with patch.object(base, "backup", side_effect=base.sp.CalledProcessError(1, ["backup"])):
                try:
                    base.worker(root, ["--run",before[0],"42","valid",str(int(time.time()))])
                except base.sp.CalledProcessError:
                    pass
                else:
                    raise AssertionError("applied without backup")
            assert base.inspect(root) == before and not (root/base.STATE/"pending.json").exists()
            assert "Проверьте журнал" in base.status(root)
            busy = base.sp.CalledProcessError(base.os.EX_TEMPFAIL, ["backup"], stderr="do-not-forward")
            with patch.object(base, "backup", real_backup), patch.object(base.sp,"check_output",side_effect=busy):
                try:
                    base.worker(root, ["--run",before[0],"42","valid",str(int(time.time()))])
                except base.Stop:
                    pass
                else:
                    raise AssertionError("applied during backup lock contention")
            base.worker(root, ["--recover"])
            text = base.status(root)
            assert all(x in text for x in ("База не изменена", "резервную копию", "блокировку",
                                           "откройте план заново", "повторите обновление"))
            assert "do-not-forward" not in text and "Проверьте журнал" not in text
            assert base.inspect(root) == before and not (root/base.STATE/"pending.json").exists()
            with (root/"run/antizapret-client.lock").open("a") as guard:
                base.fcntl.flock(guard,base.fcntl.LOCK_EX)
                try:
                    base.worker(root, ["--run",before[0],"42","valid",str(int(time.time()))])
                except base.Stop:
                    pass
                else:
                    raise AssertionError("applied during client lock contention")
                assert "Файлы клиентов" in base.status(root) and "Резервная копия · lab" in base.status(root)
            assert base.inspect(root) == before and not (root/base.STATE/"pending.json").exists()
        try:
            base.worker(root, ["--run",before[0],"42","valid",str(int(time.time()))])
        except base.Stop as exc:
            assert revoke and "Права" in str(exc), exc
        else:
            assert not revoke
    after = base.inspect(root)
    assert base.dns_bindings(before[2][base.DNS]) == base.dns_bindings(after[2][base.DNS])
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
