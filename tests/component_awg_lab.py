"""Run only in an empty disposable Linux container with TUN, awg and amneziawg-go."""

import json
import os
import runpy
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def put(path, text, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as f:
        f.write(text)
    path.chmod(mode)


def run(*args):
    return sp.check_output(args, text=True)


def exercise():
    assert Path("/.dockerenv").exists()
    assert not Path("/etc/amnezia").exists() and not Path("/opt/antizapret-awg").exists()
    tmp = Path(tempfile.mkdtemp())
    os.environ["PATH"] = str(tmp) + ":" + os.environ["PATH"]
    run("ip", "link", "add", "wan0", "type", "dummy")
    run("ip", "link", "set", "wan0", "up")
    run("ip", "addr", "add", "192.0.2.1/24", "dev", "wan0")
    run("ip", "route", "add", "default", "dev", "wan0")
    put(
        tmp / "systemd-run",
        '#!/bin/sh\nwhile [ "$1" != /usr/bin/python3 ]; do shift || exit 1; done\nexec "$@"\n',
        0o755,
    )
    put(
        tmp / "systemctl",
        """#!/bin/bash
set -eu
unit=${!#}
iface=${unit#*@}
tool=/opt/antizapret-awg/awg3-datapath.sh
case "$1:$unit" in
  list-units:*|daemon-reload:*|reset-failed:*) ;;
  enable:awg-expire.timer) [[ $2 == --now ]] && touch /tmp/az-lab-expire-active ;;
  is-enabled:awg-expire.timer|is-active:awg-expire.timer) test -f /tmp/az-lab-expire-active ;;
  disable:awg-expire.timer) rm -f /tmp/az-lab-expire-active ;;
  is-active:awg-quick@*) ip link show "$iface" >/dev/null 2>&1 ;;
  enable:awg-quick@*)
    amneziawg-go "$iface" >/tmp/"$iface".log 2>&1
    awg setconf "$iface" <(awg-quick strip "$iface")
    ip addr add "$(awk '/^Address/ {print $3}' /etc/amnezia/amneziawg/$iface.conf)" dev "$iface"
    ip link set "$iface" up ;;
  is-active:awg3@*) ip link show "$iface" >/dev/null 2>&1 ;;
  is-enabled:*|is-active:*) exit 1 ;;
  enable:awg3@*) "$tool" run "$iface" >/tmp/"$iface".log 2>&1 &
                 "$tool" configure "$iface" >&2 ;;
  disable:awg3@*) ip link del "$iface" || true ;;
  *) exit 92 ;;
esac
""",
        0o755,
    )
    put("/root/antizapret/setup", "VPN_DNS=2\n")
    put("/etc/wireguard/templates/vpn-client-wg.conf", "DNS = 1.1.1.1, 1.0.0.1\n")
    put("/etc/wireguard/ips", ", 198.18.0.0/15\n")
    for n, name in enumerate(("antizapret", "vpn")):
        put("/etc/wireguard/" + name + ".conf", f"Address = 10.{60 + n}.8.1/24\n")
    if not Path("/etc/knot-resolver/kresd.conf").exists():
        put("/etc/knot-resolver/kresd.conf", "stock sentinel\n")
    stock = Path("/root/antizapret/client.sh")
    if os.getenv("AZ_PANEL_LAB") == "1":
        import shutil

        for name in ("modinfo", "modprobe"):
            put(tmp / name, "#!/bin/sh\nexit 0\n", 0o755)
        for template in Path("/stock/templates").glob("*-client-*.conf"):
            shutil.copyfile(template, Path("/etc/wireguard/templates") / template.name)
        for proto in ("wireguard", "amneziawg"):
            for mode in ("antizapret", "vpn"):
                (stock.parent / "client" / proto / mode).mkdir(parents=True, exist_ok=True)
        put(
            "/etc/wireguard/key",
            "PUBLIC_KEY=" + sp.check_output(["wg", "pubkey"], input=run("wg", "genkey"), text=True),
        )
        with (stock.parent / "setup").open("a") as f:
            f.write("DEFAULT_IP=192.0.2.1\n")
        run("bash", stock, "4", "original")
        assert "original" in run("bash", stock, "6")
    files = [
        p
        for folder in ("/etc/wireguard", "/etc/knot-resolver", "/root/antizapret")
        for p in Path(folder).rglob("*")
        if p.is_file()
    ]
    before = {p: p.read_bytes() for p in files}
    bundle = tmp / "components.pyz"
    run("python3", ROOT / "overlay/bin/component_bundle.py", bundle)

    def call(op, **kw):
        data = json.loads(
            sp.check_output(["python3", "-IB", bundle], input=json.dumps(dict(op=op, **kw)).encode())
        )
        assert "error" not in data, data
        return data

    panel = ROOT / "tests/netlab/adminpanel.sh"
    order = os.getenv("AZ_PANEL_ORDER") if os.getenv("AZ_PANEL_LAB") == "1" else None
    if order == "before":
        run("bash", panel, "install")
    plan = call("plan", kind="awg31", value="vpn.example.org 25001 25002")
    call("start", issued=int(time.time()), **plan)
    assert call("status")["state"] == "ok"
    for n, svc in enumerate(("antizapret3", "vpn3")):
        run("awg-client", "add", "sample", svc, "--ttl", "7d")
        iface = ("antizapret-awg3", "vpn-awg3")[n]
        assert run("awg", "show", iface, "peers").strip()
        assert run("awg", "show", iface, "listen-port").strip() == str(25001 + n)
    if order:
        sys.path.insert(0, str(ROOT / "overlay/bin"))
        import az_paths
        panel_paths = runpy.run_path(str(ROOT / "tests/netlab/adminpanel_paths.py"))
        code = Path("/opt/antizapret-awg")
        state = Path("/var/lib/az-hub/state")

        def verify(base):
            assert panel_paths["data"]() == base
            for service in ("antizapret3", "vpn3"):
                assert "sample" in run("awg-client", "list", service)
                name = base / "clients" / service / f"{service}-sample-am.conf"
                assert panel_paths["profiles31"](Path("/"), service) == [name]
            assert (base / "expiry.tsv").is_file()
            return {p.relative_to(base): (p.read_bytes(), p.stat().st_mode & 0o777)
                    for p in [base / "expiry.tsv", *(base / "clients").rglob("*")] if p.is_file()}

        original_profiles = verify(state)
        peers = run("awg", "show", "all", "dump")
        if order == "after":
            run("bash", panel, "install")
        run("bash", panel, "check")
        # Disposable fixture only. Exercise a legacy tree with live peers,
        # followed by the same data migration used during an upgrade.
        az_paths.revert(code)
        assert verify(code) == original_profiles
        print(run("bash", panel, "inspect"))
        az_paths.activate(code)
        assert verify(state) == original_profiles
        assert not (code / "clients").exists() and not (code / "clients").is_symlink()
        print(run("bash", panel, "inspect"))
        assert "original" in run("bash", stock, "6")
        assert peers == run("awg", "show", "all", "dump")
        plan = call("plan", kind="awg2", value="vpn.example.org 25101 25102")
        call("start", issued=int(time.time()), **plan)
        assert call("status")["state"] == "ok"
        run("awg-client", "add", "existing", "antizapret")
        print(run("bash", panel, "roundtrip"))
        assert "original" in run("bash", stock, "6")
        retained = verify(state)
        assert all(retained[p] == content for p, content in original_profiles.items() if p.parts[0] == "clients")
        for iface in ("antizapret-awg3", "vpn-awg3"):
            assert run("awg", "show", iface, "peers").strip()
    assert all(p.read_bytes() == v for p, v in before.items())
    print("AWG 3.1 interfaces, UAPI, client creation and stock files OK")


if __name__ == "__main__":
    exercise()
