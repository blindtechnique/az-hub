"""Offline matrix. Supply OLD and NEW codeload archives, plus PREVIOUS for the parser transition."""
import itertools
from pathlib import Path
import sys
import tarfile
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_base_update as base
import az_setup_runner as review


def load(directory, sha, names):
    files = {}
    with tarfile.open(directory / (sha + ".tar.gz")) as archive:
        for name in names:
            member = archive.getmember("AntiZapret-VPN-" + sha + "/setup/" + name)
            assert member.isfile() and member.size <= base.LIMIT
            files[name] = archive.extractfile(member).read()
    return files


def check_parsers(root, previous, current):
    """Run after the full transition, with real scripts and no DNS cache or network."""
    path = root/base.PARSE
    path.chmod(0o750)
    expected = base.inspect(root)
    assert expected[0] is None
    assert base.digest(previous) == base.PREVIOUS_PARSE
    protected = previous.replace(b"sed -i 's/^WARP_MTU=.*/WARP_MTU=1280/' /root/antizapret/setup\n", b"")
    assert base.digest(protected) == base.PREVIOUS_LOCAL_PARSE
    for stock, local in ((previous, protected), (current, path.read_bytes())):
        assert review.PROTECTED_PARSERS[base.digest(local)] == review._blob_id(stock)
    for key in base.PINS[base.DNS]:
        (root/"var/cache/az-hub-base"/key).unlink()
    for variant, data in (("previous stock", previous), ("previous managed", protected), ("current stock", current)):
        path.write_bytes(data)
        assert review._local(root)["protected_mtu"] == (data == protected)
        stamp, lines = base.plan(root)
        assert stamp and "Файлы · parse.sh" in lines and "перезагрузка не нужна" in " ".join(lines)
        if data == protected:
            before = base.inspect(root)

            def revoke_after_replace(*_):
                return "lost" if path.read_bytes() == expected[2][base.PARSE] else "valid"

            with patch.object(base, "epoch", side_effect=revoke_after_replace):
                try:
                    base.worker(root, ["--run", stamp, "42", "valid", str(int(time.time()))])
                except base.Stop as exc:
                    assert "Права" in str(exc), exc
                else:
                    raise AssertionError("applied after revocation")
            assert base.inspect(root) == before and not (root/base.STATE/"pending.json").exists()
            assert "Откат выполнен" in base.status(root)
            print("ok parser rollback after replacement")
        with patch.object(base, "fetch", wraps=base.fetch) as fetch:
            base.worker(root, ["--run", stamp, "42", "valid", str(int(time.time()))])
            if data == current:
                fetch.assert_not_called()
            else:
                fetch.assert_called_once_with(root, base.PARSE, 1)
        assert base.inspect(root) == expected
        assert review._local(root)["protected_mtu"] and "перезагрузка не нужна" in base.status(root)
        print("ok parser only", variant)
    # A local edit must block the plan even when the script is otherwise the right version.
    path.write_bytes(expected[2][base.PARSE] + b"\n")
    stamp, lines = base.plan(root)
    assert stamp is None and "локальная правка parse.sh" in lines[0]
    assert not review._local(root)["protected_mtu"]
    path.write_bytes(expected[2][base.PARSE])


def run(root, client, fake, warp, old, new, revoke=False, previous=None):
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
    if previous:
        # A stock nightly refresh may already have moved just parse.sh forward.
        put(base.PARSE, previous)
        assert base.inspect(root)[0]
        put(base.PARSE, new[base.PARSE])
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
        if previous:
            check_parsers(root, previous, new[base.PARSE])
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
    previous = None
    if (cache/(base.PREVIOUS+".tar.gz")).is_file():
        prior = load(cache, base.PREVIOUS, base.PINS)
        assert {k for k in prior if prior[k] != new[k]} == {base.PARSE}
        previous = prior[base.PARSE]
    else:
        print("PREVIOUS archive absent, skipping parser-only transition")
    for flags in itertools.product("ny", "ny", (False, True)):
        with tempfile.TemporaryDirectory() as work:
            run(Path(work), *flags, old, new, previous=previous if flags == ("y", "n", True) else None)
    with tempfile.TemporaryDirectory() as work:
        run(Path(work), "y", "y", True, old, new, revoke=True)
