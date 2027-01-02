"""Offline matrix. Supply OLD and NEW archives, optionally IPV6_REV, REDIRECT_REV, PREVIOUS and EARLIER."""
import itertools
from pathlib import Path
import subprocess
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
    expected_local = {base.PREVIOUS_PARSE: base.PREVIOUS_LOCAL_PARSE,
                      base.EARLIER_PARSE: base.EARLIER_LOCAL_PARSE}[base.digest(previous)]
    protected = previous.replace(b"sed -i 's/^WARP_MTU=.*/WARP_MTU=1280/' /root/antizapret/setup\n", b"")
    assert base.digest(protected) == expected_local
    for stock, local in ((previous, protected), (current, path.read_bytes())):
        assert review.PROTECTED_PARSERS[base.digest(local)] == review._blob_id(stock)
    for key in base.PINS[base.DNS]:
        (root/"var/cache/az-hub-base"/key).unlink(missing_ok=True)
    existing = current.replace(b"sed -i 's/^WARP_MTU=.*/WARP_MTU=1280/' /root/antizapret/setup\n", b"")
    assert base.digest(existing) == base.LOCAL[base.PARSE]
    for variant, data in (("previous stock", previous), ("previous managed", protected),
                          ("current stock", current), ("current without DNS guard", existing)):
        path.write_bytes(data)
        assert review._local(root)["protected_mtu"] == (data in (protected, existing))
        stamp, lines = base.plan(root)
        assert stamp and "Файлы · parse.sh" in lines and "перезагрузка не нужна" in " ".join(lines)
        assert "Защита DNS" in " ".join(lines)
        if data in (protected, existing):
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
            if data in (current, existing):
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


def check_guard_upgrade(root, ordinary):
    """Adding only the guard to an already current base must support rollback."""
    expected = base.inspect(root)
    path = root / base.UPDATE
    path.write_bytes(ordinary)
    before = base.inspect(root)
    assert before[0] and "Файлы · update.sh" in before[1]
    assert any("Защита списков" in line for line in before[1])
    args = ["--run", before[0], "42", "valid", str(int(time.time()))]

    def revoke(*_):
        return "valid" if path.read_bytes() == ordinary else "lost"

    with patch.object(base, "fetch", side_effect=AssertionError("unexpected network")):
        with patch.object(base, "epoch", side_effect=revoke):
            try:
                base.worker(root, args)
            except base.Stop as exc:
                assert "Права" in str(exc), exc
            else:
                raise AssertionError("applied after revocation")
        assert base.inspect(root) == before and not (root/base.STATE/"pending.json").exists()
        assert "Откат выполнен" in base.status(root)
        base.worker(root, args)
    assert base.inspect(root) == expected
    print("ok guard-only plan, rollback on lost role, reapply and empty final plan")


def check_warp(root, parsers):
    """Run only the pinned WARP block. Commands are shell stubs with an empty PATH."""
    import az_warp

    home = root / base.AZ
    before = (home / "setup").read_bytes()
    (root / "run").mkdir()
    wireguard = home / "wireguard"
    wireguard.mkdir()
    names = ("warp-antizapret", "warp-vpn", "warp-dns")
    for name in names:
        (wireguard / (name + ".conf")).write_text("fixture")
    probes = []
    for parser in parsers:
        assert base.digest(parser) in (*base.PINS[base.PARSE], base.PREVIOUS_PARSE, base.EARLIER_PARSE,
                                       base.GUARDED_INITIAL_PARSE, base.GUARDED_PARSE)
        block = parser[parser.index(b'if [[ "$RECONNECT_WARP"'):parser.index(b"./custom-parse.sh")]
        block = block.replace(b"/etc/wireguard/", b"./wireguard/").replace(b"/proc/uptime", b"./uptime")
        probes.append(b'source ./setup\nwg-quick() { echo "$*" >> trace; }\ncut() { echo "$AGE"; }\n' + block)
    trace = home / "trace"
    with patch.object(az_warp, "idle"):
        for value in ("n", "y"):
            az_warp.apply(root, value, az_warp.plan(root, value), lambda: None)
            for probe in probes:
                for age in ("60", "61"):
                    trace.write_bytes(b"")
                    subprocess.run(["/bin/bash", "-e"], cwd=home, input=probe, env=dict(PATH="", AGE=age),
                                   capture_output=True, check=True, timeout=5)
                    expected = [f"{op} {name}" for name in names for op in ("down", "up")]
                    assert trace.read_text().splitlines() == (expected if value == "y" and age == "61" else [])
    assert (home / "setup").read_bytes() == before
    assert all(f.read_text() == "fixture" for f in wireguard.iterdir())
    # Both the upstream and guarded parser should log reconnect only on
    # success. Failed down must not be followed by up in the periodic parser.
    for parser, probe in zip(parsers, probes, strict=True):
        if base.digest(parser) not in (base.PINS[base.PARSE][1], base.GUARDED_PARSE):
            continue
        probe = probe.replace(b'echo "$*" >> trace;', b'echo "$*" >> trace; [[ $1 != "$FAIL" ]];')
        for fail in ("down", "up", ""):
            trace.write_bytes(b"")
            run = subprocess.run(["/bin/bash"], cwd=home, input=probe + b"\nexit 0\n",
                                 env=dict(PATH="", AGE="61", FAIL=fail), capture_output=True, check=True, timeout=5)
            actions = ("down",) if fail == "down" else ("down", "up")
            assert trace.read_text().splitlines() == [f"{op} {name}" for name in names for op in actions]
            assert run.stdout.count(b"Reconnect ") == (0 if fail else 3)
    print("ok WARP on/off and uptime guard, three mock tunnels,", len(probes), "parser versions")


def check_watchdog(script):
    """Only exercise a single failed-ping iteration, with no network or background job."""
    assert base.digest(script) == base.PINS[base.WATCHDOG][1]
    block = script[script.index(b"if ! ping "):script.index(b"\n\t\t\tsleep ")]
    handlers = (b'WARP_INTERFACE=warp-test\nping() { return "$PING"; }\n'
                b'wg-quick() { echo "$*"; [[ "$1" != "$FAIL" ]]; }\n')
    for fail in ("down", "up", ""):
        for ping in ("0", "1"):
            result = subprocess.run(["/bin/bash"], input=handlers + block, env=dict(PATH="", FAIL=fail, PING=ping),
                                    capture_output=True, timeout=3, check=True)
            calls = [line for line in result.stdout.splitlines() if not line.startswith(b"Reconnect ")]
            assert calls == ([b"down warp-test", b"up warp-test"] if ping == "1" else [])
    print("ok watchdog retries up even after failed down, no action for healthy tunnel")


def check_downloads(root, new, doall, parsers):
    """Run the actual reviewed update script with entirely offline source responses."""
    import az_base_install
    import az_warp
    base_dir = root / base.AZ
    base_dir.mkdir(parents=True)
    (root / base.CLIENT).write_bytes(b"client")
    (base_dir / "setup").write_bytes(b"RECONNECT_WARP=y\nDISCORD_INCLUDE=y\n")
    (root / base.UPDATE).write_bytes(b"unrecognized")
    for action in (lambda: az_base_install.stage(root, "none", root), lambda: az_base_install.finish(root, "none")):
        try:
            action()
        except ValueError:
            assert not (root / base.RECEIPT).exists()
        else:
            raise AssertionError("accepted unrecognized updater")
    (root / base.UPDATE).write_bytes(new[base.UPDATE])
    (root / base.PARSE).write_bytes(parsers[0])
    az_base_install.stage(root, "none", root)
    ordinary = (root / base.UPDATE).read_bytes()
    assert base.digest(ordinary) == base.LOCAL[base.UPDATE]
    base.register(root, "adopt")
    assert base.prepare(root, {base.UPDATE: ordinary}, root)[base.UPDATE] == ordinary
    (root / base.RECEIPT).unlink()
    az_base_install.finish(root, "none")
    protected = (root / base.UPDATE).read_bytes()
    assert protected == base.guarded_update(new[base.UPDATE])
    assert base.digest(protected) == base.GUARDED_UPDATE
    guarded = (root / base.PARSE).read_bytes()
    assert base.digest(guarded) == base.GUARDED_INITIAL_PARSE
    assert review.PROTECTED_PARSERS[base.digest(guarded)] == review._blob_id(parsers[0])
    current = base.prepare(root, {base.PARSE: new[base.PARSE]}, root)[base.PARSE]
    assert base.digest(current) == base.GUARDED_PARSE
    for data in (guarded, current):
        assert b"sleep 5" not in data and b"|| echo 0" not in data
        assert b"AZ_DNS_GUARD" in data and b"worker.coroutine" in data
        assert b"systemctl restart" not in data
    assert az_warp.status(root) == {"protected": True, "reconnect": "y"}
    check_warp(root, [*parsers, guarded, current])
    assert b"download $UPDATE_PATH" not in protected and b"rm -rf download" not in protected
    fake = root / "fake-curl"
    fake.write_text("""#!/bin/bash
set -eu
while [[ "$1" != -o ]]; do shift; done
name=$(basename "$2")
echo "$name" >> calls
if [[ "$name" == "$FAIL" ]]; then printf partial > "$2"; exit 28; fi
if [[ "$name" == *-ips.txt ]]; then printf '192.0.2.0/24\\n'; else printf 'input.example\\n'; fi > "$2"
printf 200
""")
    fake.chmod(0o700)
    # Replace the only two absolute deployment paths before executing anything.
    script = protected.replace(b"/usr/bin/curl", str(fake).encode()).replace(
        b"cd /root/antizapret", b"cd " + str(base_dir).encode())
    assert b"/usr/bin/curl" not in script and b"cd /root/" not in script
    assert b"cd " + str(base_dir).encode() + b"\n" in script
    (base_dir/"custom-update.sh").write_text("#!/bin/bash\necho ok >> hook\n")
    (base_dir/"custom-update.sh").chmod(0o700)

    # Keep upstream set -e, reload check, pipeline and hook order. Stub out
    # unrelated log maintenance and the real resolver, firewall and WARP.
    assert base.digest(doall) == base.COMMON["doall.sh"]
    body = doall[doall.index(b"cd /root/antizapret"):]
    local = b"set -e\n" + body.replace(b"cd /root/antizapret", b"cd " + str(base_dir).encode())
    assert b"/etc/" not in local and b"cd /root/" not in local
    (root / base.UPDATE).write_bytes(script)
    for name in ("parse.sh", "custom-doall.sh"):
        mock = base_dir / name
        mock.write_text("#!/bin/bash\necho " + name + " >> run.log\n")
        mock.chmod(0o700)

    def run_script(fail, *args):
        return subprocess.run(["/bin/bash", "-s", "--", *args], input=local, capture_output=True,
                              env=dict(PATH="/usr/bin:/bin", FAIL=fail), timeout=15, cwd=base_dir)

    first = run_script("")
    assert not first.returncode, first.stderr
    dl = base_dir / "download"
    saved = dl / "antifilter-download-domain.txt"
    assert saved.is_file() and (dl / "discord-ips.txt").is_file()
    assert (dl / "adguard.txt").read_bytes() == b""
    saved.write_bytes(b"keep.example\n")
    rc = run_script(saved.name, "hosts")
    assert rc.returncode == 0 and b"AZ_LIST_CACHED:" in rc.stdout
    assert saved.read_bytes() == b"keep.example\n" and (dl / "discord-ips.txt").is_file()
    before = {p.name: p.read_bytes() for p in dl.iterdir()}
    rc = run_script("include-hosts.txt")
    assert rc.returncode and b"AZ_LIST_FAILED:" in rc.stderr
    assert before == {p.name: p.read_bytes() for p in dl.iterdir()}
    assert (base_dir / "hook").read_text().splitlines() == ["ok", "ok"]
    assert (base_dir / "run.log").read_text().splitlines() == ["parse.sh", "custom-doall.sh"] * 2
    saved.unlink()
    rc = run_script(saved.name)
    assert rc.returncode and b"AZ_LIST_FAILED:" in rc.stderr
    assert (base_dir / "run.log").read_text().splitlines() == ["parse.sh", "custom-doall.sh"] * 2
    assert not run_script("").returncode and saved.is_file()
    assert (base_dir / "run.log").read_text().splitlines() == ["parse.sh", "custom-doall.sh"] * 3
    assert all(n.endswith(".txt") for n in (base_dir/"calls").read_text().splitlines())
    print("ok protected install, adopted base, doall host/IP choices, fallback, stop before parse and recovery")
    return ordinary


def check_spam_filter(root, parser):
    """Run the actual CLEAR_HOSTS branch in isolation without rebuilding system lists."""
    tmp = root/"temp"
    tmp.mkdir()
    start = parser.index(b'if [[ "$CLEAR_HOSTS"')
    block = parser[start:parser.index(b'\n\tfi', start)] + b"\nfi\n"
    inputs = b"vodka.example.org\nvodka1.example.org\nvodka-test.example.org\nnormal.example.org\n"
    (tmp/"include-hosts.txt").write_bytes(inputs)
    for clear in ("y", "n"):
        subprocess.run(["bash"], cwd=root, input=block, env=dict(base.ENV, CLEAR_HOSTS=clear), check=True)
        found = (tmp/"include-hosts2.txt").read_bytes().splitlines()
        assert found == (sorted(inputs.splitlines()) if clear == "n" else [b"normal.example.org", b"vodka.example.org"])
    print("ok CLEAR_HOSTS on/off using the new parse.sh")


def check_openvpn(root, old, new):
    """Run the pinned hook against old and new daemons, including OpenVPN 2.4."""
    for key in base.PINS:
        if not key.startswith(base.OVPN):
            continue
        assert base.ovpn_generation(key, old[key]) == "old"
        assert base.ovpn_generation(key, new[key]) == "stock"
        assert not base.needs_update(key, new[key])
        assert not base.needs_update(key, None)
        assert base.needs_update(key, old[key])
        for variant in (old[key], new[key], base.ovpn_upgrade(key, old[key], new[key])):
            try:
                base.ovpn_generation(key, variant + b"\n# modified\n")
            except base.Stop:
                pass
            else:
                raise AssertionError("accepted unknown OpenVPN template")
        if key.endswith(".conf"):
            assert old[key].endswith(base.OVPN_CIPHERS) and new[key].endswith(base.OVPN_CIPHERS)
            for tail in (base.OVPN_DCO_ON, base.OVPN_DCO_OFF):
                original = old[key].removesuffix(base.OVPN_CIPHERS) + tail
                local = original.replace(b"tun-mtu 1420", b"tun-mtu 1416").replace(b"duplicate-cn", b"#duplicate-cn")
                updated = base.ovpn_upgrade(key, local, new[key])
                assert base.ovpn_generation(key, updated) == "managed"
                assert base.ovpn_settings(updated) == base.ovpn_settings(local)
                assert updated.endswith(tail)
    scripts = root/"scripts"
    scripts.mkdir()
    custom = scripts/"custom-client-connect.sh"
    custom.write_text('#!/bin/bash\necho custom >> "$1"\n')
    custom.chmod(0o755)
    hook = scripts/"client-connect.sh"
    hook.write_bytes(base.ovpn_upgrade(base.CONNECT, old[base.CONNECT], new[base.CONNECT]))
    assert review.STOCK_CONNECT_BLOB == review._blob_id(new[base.CONNECT])
    output = root/"push"
    for daemon, platform, version in itertools.product(("old", "new"), ("linux", "android"), ("2.4.12", "2.7.10")):
        output.write_bytes(b"")
        env = dict(base.ENV, IV_VER=version, IV_PLAT=platform)
        if daemon == "new":
            env["AZ_HUB_IPV6_PUSH"] = "1"
        subprocess.run(["bash", hook, output], cwd=root, env=env, check=True)
        pushed = output.read_text().splitlines()
        assert pushed[-1:] == ["custom"] and pushed.count("custom") == 1
        if daemon == "old":
            assert ("ifconfig-ipv6" in output.read_text()) == (platform != "linux")
            assert ("block-ipv6" in output.read_text()) == (platform != "linux")
        else:
            assert pushed == (["custom"] if version.startswith("2.4.") else ['push "block-ipv6"', "custom"])
    print("ok OpenVPN hook before/after daemon reload, custom hook and 2.4 exception")


def check_redirect_upgrade(root, prior, new):
    """Recreate both forms of 9e3a626 with the installer options already applied."""
    expected = base.inspect(root)
    assert {k for k in prior if prior[k] != new[k]} == {*base.AZ_SERVERS, base.DNS, base.WATCHDOG, base.PARSE}
    for key in base.AZ_SERVERS:
        assert prior[key].replace(base.IPV6_ONLY, base.IPV6_ROUTES) == new[key]
    first, second = base.AZ_SERVERS
    path = root/first
    real_replace = base.replace

    def fail_second(directory, key, meta, raw):
        if key == second:
            assert base.IPV6_ROUTES in path.read_bytes()
            raise OSError("second configuration")
        return real_replace(directory, key, meta, raw)

    for managed in (True, False):
        for key in base.PINS:
            if not key.startswith(base.OVPN):
                continue
            data = expected[2][key]
            if not managed:
                data = prior[key] if key == base.CONNECT else data.replace(base.IPV6_MARKER, b"")
            if key in base.AZ_SERVERS:
                data = data.replace(base.IPV6_ROUTES, base.IPV6_ONLY)
                assert base.ovpn_template(key, data) == prior[key]
            (root/key).write_bytes(data)
        before = base.inspect(root)
        assert before[0] and "Файлы · antizapret-tcp.conf, antizapret-udp.conf" in before[1]
        assert "при следующем запуске OpenVPN" in " ".join(before[1])
        path.write_bytes(before[2][first].replace(base.IPV6_ONLY, base.IPV6_ROUTES))
        token, lines = base.plan(root)
        assert token is None and "разные версии" in lines[0]
        path.write_bytes(before[2][first])
        args = ["--run", before[0], "42", "valid", str(int(time.time()))]
        with patch.object(base, "replace", side_effect=fail_second):
            try:
                base.worker(root, args)
            except OSError as exc:
                assert str(exc) == "second configuration"
            else:
                raise AssertionError("ignored failure of second configuration")
        assert base.inspect(root) == before and not (root/base.STATE/"pending.json").exists()
        assert "Откат выполнен" in base.status(root)
        base.worker(root, args)
        final = base.inspect(root)
        assert final[0] is None and final[4] == expected[4]
        for key, raw in before[2].items():
            target = raw.replace(base.IPV6_ONLY, base.IPV6_ROUTES) if key in base.AZ_SERVERS else raw
            assert final[2][key] == target and final[3][key][1:] == before[3][key][1:]
        print("ok 9e3a626 routes, mixed files rejected, rollback, retry, managed", managed)
    for key in base.PINS:
        if key.startswith(base.OVPN):
            (root/key).write_bytes(expected[2][key])
    assert base.inspect(root) == expected


def check_resolver_upgrade(root, prior, new, alternate):
    """52666ec with real installer substitutions and the previous DNS guard."""
    expected = base.inspect(root)
    parse, dns, watchdog = base.PARSE, base.DNS, base.WATCHDOG
    assert {k for k in prior if prior[k] != new[k]} == {parse, dns, watchdog}
    old_dns = prior[dns].replace(b"local antizapret_dns = 1", b"local antizapret_dns = 6")
    if alternate:
        old_dns = old_dns.replace(b"10.", b"172.")
    custom = b"\n-- local rule\nview:addr('172.29.90.0/24', policy.all(policy.PASS))\n"
    (root/dns).write_bytes(old_dns + custom)
    (root/watchdog).write_bytes(prior[watchdog])
    start = b'if [[ "$RECONNECT_WARP"'
    script = expected[2][parse]
    script = script[:script.index(start)] + prior[parse][prior[parse].index(start):]
    assert base.digest(script) == base.IPV6_GUARDED_PARSE
    (root/parse).write_bytes(script)
    hosts = root / base.AZ / "download/include-hosts.txt"
    hosts.parent.mkdir(exist_ok=True)
    hosts.write_bytes(b"fixture.example\n")
    before = base.inspect(root)
    assert "Файлы · watchdog.sh, parse.sh, kresd.conf" in before[1]
    assert ("76.76.172.0" in " ".join(before[1])) == alternate
    args = ["--run", before[0], "42", "valid", str(int(time.time()))]

    def revoke(*_):
        return "valid" if (root/dns).read_bytes() == before[2][dns] else "lost"

    with patch.object(base, "epoch", side_effect=revoke):
        try:
            base.worker(root, args)
        except base.Stop as exc:
            assert "Права" in str(exc), exc
        else:
            raise AssertionError("role loss after DNS publication was ignored")
    assert base.inspect(root) == before and not (root/base.STATE/"pending.json").exists()
    base.worker(root, args)
    final = base.inspect(root)
    assert final[0] is None and final[4] == expected[4]
    assert final[2][dns] == old_dns.replace(base.resolver_block(old_dns), base.resolver_block(new[dns])).replace(
        b"local alternative_dns = 7", b"local alternative_dns = 8") + custom
    assert final[2][parse] == expected[2][parse] and final[2][watchdog] == new[watchdog]
    assert b"76.76.10.0" in final[2][dns] and b"76.76.172.0" not in final[2][dns]
    assert all(final[2][k] == before[2][k] for k in base.PINS if k not in (dns, parse, watchdog))
    assert all(final[3][k][1:] == before[3][k][1:] for k in base.PINS)
    assert hosts.read_bytes() == b"fixture.example\n"
    (root/dns).write_bytes(expected[2][dns])
    assert base.inspect(root) == expected
    print("ok 52666ec DNS, WARP, previous guard, rollback, retry, alternate", alternate)


def run(root, client, fake, warp, old, new, revoke=False, previous=(), ordinary=None, redirect=None, ipv6=None):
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
    (root/base.CONNECT).chmod(0o755)
    for key in base.PINS:
        if key.startswith(base.OVPN) and key.endswith(".conf"):
            config = old[key].replace(b"10.", (prefix+".").encode())
            config = config.replace(b"tun-mtu 1420", b"tun-mtu 1360").replace(b"port 50", b"port 52")
            if revoke or warp:
                tail = base.OVPN_DCO_ON if revoke or client == "n" else base.OVPN_DCO_OFF
                config = config.removesuffix(base.OVPN_CIPHERS) + tail
            put(key, config.replace(b"duplicate-cn", b"#duplicate-cn").replace(b"#status", b"status"))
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
        adopted = base.prepare(root, {base.PARSE: new[base.PARSE]}, root)[base.PARSE]
        assert base.digest(adopted) == base.LOCAL[base.PARSE] and b"AZ_DNS_GUARD" not in adopted
        assert "Защита DNS" not in " ".join(base.plan(root)[1])
    else:
        base.register(root, "install")
    if previous:
        # A stock nightly refresh may already have moved just parse.sh forward.
        put(base.PARSE, previous[0])
        assert base.inspect(root)[0]
        put(base.PARSE, new[base.PARSE])
    before = base.inspect(root)
    assert before[0] and len(before[4]) >= 6
    if previous:
        hook = root/base.CONNECT
        for partial in (new[base.CONNECT], None):
            if partial:
                hook.write_bytes(partial)
            else:
                hook.unlink()
            stamp, lines = base.plan(root)
            assert stamp is None and "OpenVPN" in lines[0]
        hook.write_bytes(old[base.CONNECT])
        hook.chmod(0o755)
        assert base.inspect(root) == before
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
        for parser in previous:
            check_parsers(root, parser, new[base.PARSE])
        if ordinary:
            check_guard_upgrade(root, ordinary)
        if redirect:
            check_redirect_upgrade(root, redirect, new)
        if ipv6:
            check_resolver_upgrade(root, ipv6, new, client == "y")
    after = base.inspect(root)
    if not revoke:
        assert "IPv6" in " ".join(before[1])
        for name in base.PINS:
            if name.startswith(base.OVPN):
                assert base.ovpn_generation(name, after[2][name]) == "managed"
                assert after[3][name][1:] == before[3][name][1:]
                if name.endswith(".conf"):
                    assert base.ovpn_settings(after[2][name]) == base.ovpn_settings(before[2][name])
    expected_dns = before[2][base.DNS]
    if not revoke:
        expected_dns = expected_dns.replace(b"local alternative_dns = 7", b"local alternative_dns = 8")
    assert base.dns_bindings(expected_dns) == base.dns_bindings(after[2][base.DNS])
    assert before[4] == after[4] and not (root/base.STATE/"pending.json").exists()
    assert after[0] == (before[0] if revoke else None)
    print("ok", client, fake, "warp", warp, "revoke", revoke)


if __name__ == "__main__":
    cache = Path(sys.argv[1])
    old = load(cache, base.OLD, [n for n in base.PINS if n != base.WATCHDOG] +
               [base.AZ+n for n in (*base.COMMON, "proxy.py")])
    new = load(cache, base.NEW, base.PINS)
    ipv6 = load(cache, base.IPV6_REV, base.PINS) if (cache/(base.IPV6_REV+".tar.gz")).is_file() else None
    redirect = None
    if (cache/(base.REDIRECT_REV+".tar.gz")).is_file():
        redirect = load(cache, base.REDIRECT_REV, base.PINS)
    else:
        print(base.REDIRECT_REV[:12], "archive absent, skipping IPv6-only transition")
    with tempfile.TemporaryDirectory() as work:
        check_openvpn(Path(work), old, new)
        check_watchdog(new[base.WATCHDOG])
        check_spam_filter(Path(work), new[base.PARSE])
    previous = []
    for rev in (base.PREVIOUS, base.EARLIER):
        if (cache/(rev+".tar.gz")).is_file():
            prior = load(cache, rev, base.PINS)
            assert {k for k in prior if prior[k] != new[k]} == {
                k for k in base.PINS if k in (base.PARSE, base.DNS, base.WATCHDOG) or k.startswith(base.OVPN)}
            previous.append(prior[base.PARSE])
        else:
            print(rev[:12], "archive absent, skipping parser-only transition")
    with tempfile.TemporaryDirectory() as work:
        parsers = [old[base.PARSE], *previous, new[base.PARSE]]
        ordinary = check_downloads(Path(work), new, old[base.AZ+"doall.sh"], parsers)
    for flags in itertools.product("ny", "ny", (False, True)):
        with tempfile.TemporaryDirectory() as work:
            run(Path(work), *flags, old, new, previous=previous if flags == ("y", "n", True) else (),
                ordinary=ordinary if flags == ("n", "y", True) else None,
                ipv6=ipv6 if flags[1:] == ("n", False) else None,
                redirect=redirect if flags[1:] == ("y", True) else None)
    with tempfile.TemporaryDirectory() as work:
        run(Path(work), "y", "y", True, old, new, revoke=True)
