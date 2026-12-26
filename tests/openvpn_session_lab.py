"""Short OpenVPN sessions. Run inside a fresh unshare -Urn network namespace."""
import contextlib
import json
import os
from pathlib import Path
import socket
import shutil
import subprocess as sp
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import awg_stats as stats
import az_clients as hub
import az_quota as quota
import az_ovpn_events as events


TIMERS = "--timers" in sys.argv
SYSTEMD = "--systemd" in sys.argv or TIMERS


def wait(check):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if result := check():
            return result
        time.sleep(.05)
    raise RuntimeError("OpenVPN fixture timed out")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=5)


def timer_tick(root, job):
    """Run the real collector and quota code against only the disposable registry."""
    reg = root / hub.STORE
    stats.DB_PATH = stats.OVPN_EVENTS_DB = str(reg.parent / "stats.db")
    stats.AWG_LOCK = str(root / "stats.lock")
    stats.IFACES, stats.load_names = [], lambda: {}
    stats.OVPN_RUN = str(root / "run/openvpn-server")
    stats.OVPN_STATUS_DIR = str(root / "logs")
    stats.OVPN_PKI = str(root / "etc/openvpn/easyrsa3/pki")
    stats.VLESS = str(root / "no-xray")
    stats.geoip = lambda *_: {}
    events.STATE = root / "private"
    sys.argv = ["awg_stats.py", job]
    stats.main()
    if job == "quota-poll":
        assert not quota.refresh(root, reg)
    with (root / job).open("a") as out:
        print("tick", file=out)


@contextlib.contextmanager
def timer(root, job):
    # Shortened intervals and unique units. Never stop the host's own timers.
    unit = f"az-hub-lab-{os.getpid()}-{job}-{time.monotonic_ns()}"
    sp.run(["systemd-run", "--quiet", "--collect", "--unit=" + unit,
            "--on-active=100ms", "--on-unit-active=1s", "--timer-property=AccuracySec=50ms",
            "-p", "Type=oneshot", "-p", "TimeoutStartSec=10s", sys.executable, "-B",
            str(Path(__file__).resolve()), "--tick", str(root), job], check=True)
    try:
        yield
    finally:
        sp.run(["systemctl", "stop", unit + ".timer"], check=True)
        wait(lambda: sp.run(["systemctl", "is-active", "--quiet", unit + ".service"]).returncode != 0)


def exercise(root, stack, tunnel):
    proto = tunnel.split("-")[-1]
    pki = root / "etc/openvpn/easyrsa3/pki"
    pki.mkdir(parents=True)
    sock = root / "run/openvpn-server" / (tunnel + ".sock")
    sock.parent.mkdir(parents=True)
    reg = root / hub.STORE
    reg.parent.mkdir(parents=True)
    ca = str(pki / "ca.crt")
    (pki / "index.txt").write_text("V\t390101000000Z\t\t02\tunknown\t/CN=alice\n")
    log = stack.enter_context((root / "log").open("w"))

    def ssl(*args):
        sp.run(["openssl", *args], cwd=root, check=True, stdout=log, stderr=log)

    ssl("req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1", "-subj", "/CN=CA",
        "-keyout", "ca.key", "-out", ca)
    for i, name in enumerate(("server", "alice"), 1):
        ssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", name+".key", "-subj", "/CN="+name, "-out", "csr")
        ssl("x509", "-req", "-in", "csr", "-CA", ca, "-CAkey", "ca.key", "-set_serial", str(i),
            "-days", "1", "-out", name+".crt")
    # Only this disposable server emits reference counters. Leave stock scripts alone.
    scripts = root / "scripts"
    scripts.mkdir()
    hook = scripts / "client-disconnect.sh"
    hook.write_text('#!/bin/bash\n./scripts/custom-client-disconnect.sh "$@"\n')
    hook.chmod(0o755)
    hook = scripts / "custom-client-disconnect.sh"
    hook.write_text("""#!/usr/bin/python3
import json, os
keys = 'dev common_name trusted_ip trusted_port time_unix time_duration bytes_received bytes_sent tls_serial_hex_0'
with open('finished', 'a') as f:
    print(json.dumps({k: os.getenv(k) for k in keys.split()}), file=f)
""")
    hook.chmod(0o755)
    if SYSTEMD:
        # A separate, independent reference from a simulated panel. Only the
        # private mount of the real hook may enqueue data for the collector.
        root.chmod(0o755)
        # A restrictive caller umask must not block traversal after dropping privileges.
        scripts.chmod(0o755)
        (root / "finished").touch(mode=0o600)
        os.chown(root / "finished", 65534, -1)
        stack.enter_context(patch.multiple(events, STATE=root/"private", SERVER=root, SYSTEM=root/"units"))
        events.SYSTEM.mkdir()
        (root / (tunnel + ".conf")).write_text(
            f"cd {root}\nuser nobody\ndev {tunnel}\nclient-disconnect scripts/client-disconnect.sh\n")
        assert events.configure(True) == [tunnel]
        assert events.configure(True) == [tunnel]
        stack.enter_context(patch.object(stats, "OVPN_EVENTS_DB", str(reg.parent/"stats.db")))

    def start(name, dev, *args):
        prefix = []
        if SYSTEMD and name == "server":
            unit = f"az-hub-test-{os.getpid()}-{dev}.service"
            prefix = ["systemd-run", "--quiet", "--pipe", "--wait", "--collect",
                      "--unit=" + unit, "-p", "RuntimeMaxSec=90",
                      "--working-directory=" + str(root),
                      "-p", f"NetworkNamespacePath=/proc/{os.getpid()}/ns/net"]
            for line in events.dropin(tunnel).read_text().splitlines():
                if line.startswith("Bind"):
                    prefix.extend(["-p", line])
            args = (*args, "--user", "nobody")
        proc = sp.Popen([*prefix, shutil.which("openvpn"), "--dev", dev, "--dev-type", "tun", "--disable-dco",
                         "--ca", ca, "--cert", name+".crt", "--key", name+".key",
                         "--verb", "3", *args], cwd=root, stdout=log, stderr=log)
        stack.callback(stop, proc)
        if prefix:
            stack.callback(sp.run, ["systemctl", "stop", unit], check=False)
        return proc

    server = start("server", tunnel, "--proto", "tcp-server" if proto == "tcp" else "udp4",
                   "--local", "127.0.0.1", "--port", "41443", "--topology", "subnet",
                   "--server", "10.97.0.0", "255.255.255.0", "--dh", "none", "--management", str(sock),
                   "unix", "--script-security", "2", "--duplicate-cn",
                   "--client-disconnect", "scripts/client-disconnect.sh")
    wait(lambda: sock.exists() or server.poll() is not None)
    assert server.poll() is None
    stack.enter_context(patch.multiple(stats, DB_PATH=str(reg.parent / "stats.db"), IFACES=[],
                                       OVPN_PKI=str(pki), OVPN_STATUS_DIR=str(root / "logs"),
                                       OVPN_RUN=str(sock.parent), load_names=lambda: {}))
    stats.init_db()
    key = hub.request(root, "list")["clients"][0]["id"]
    args = (root, "budget", key, "1")
    hub.request(*args, hub.request(*args)["confirm"])

    def totals():
        card = hub.request(root, "show", key)
        total = sum(v["total"] for v in card["traffic"].values())
        return total, card["budget"]["used"]

    def sample():
        assert not stats.poll(fast=True)
        assert not quota.refresh(root, reg)
        total, used = totals()
        assert total == used
        return total

    def rows():
        return stats.parse_openvpn_status()

    def final(n):
        path = root / "finished"
        lines = path.read_text().splitlines() if path.exists() else []
        if len(lines) >= n:
            return json.loads(lines[n-1])

    def connect(dev):
        return start("alice", dev, "--client", "--proto", "tcp-client" if proto == "tcp" else "udp4",
                       "--remote", "127.0.0.1", "41443", "--nobind", "--route-noexec", "--ifconfig-noexec",
                       *(["--explicit-exit-notify", "1"] if proto == "udp" else []))

    assert sample() == 0
    if TIMERS:
        clients = [connect("fixture1"), connect("fixture2")]
        wait(lambda: len(rows()) == 2 and (root/"log").read_text().count("Initialization Sequence Completed") >= 3)
        assert len({r["remote"] for r in rows()}) == 2
        with timer(root, "poll"), timer(root, "quota-poll"):
            wait(lambda: (root / "poll").exists() and totals()[1] > 0)
        before = totals()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            for dest in ("10.97.0.2", "10.97.0.3"):
                for _ in range(12):
                    sender.sendto(b"x"*900, (dest, 9000))
        time.sleep(.25)
        for client in clients:
            client.terminate()
        for client in clients:
            client.wait(timeout=8)
        wait(lambda: final(2))
        expected = sum(int(final(i)[key]) for i in (1, 2) for key in ("bytes_received", "bytes_sent"))
        assert not rows() and len(list(events.pending())) == 2
        assert totals() == before and expected > max(before)
        with patch.object(stats, "AWG_LOCK", str(root / "stats.lock")):
            with timer(root, "poll"):
                ticks = (root / "poll").stat().st_size
                with stats.snapshot_lock(1):
                    wait(lambda: (root / "poll").stat().st_size > ticks)
                    assert len(list(events.pending())) == 2 and totals() == before
                wait(lambda: totals() == (expected, before[1]))
        assert not list(events.pending())
        with timer(root, "quota-poll"):
            wait(lambda: totals() == (expected, expected))
            ticks = (root / "quota-poll").stat().st_size
            wait(lambda: (root / "quota-poll").stat().st_size > ticks)
        assert totals() == (expected, expected)
        print(tunnel, "two simultaneous clients, stopped timers, busy tick, recovery",
              before, "->", totals(), "OpenVPN", expected, flush=True)
        events.configure(False)
        return

    def run_session(i):
        before = sample()
        client = connect("fixture")
        live = wait(lambda: next((r for r in rows() if r["cn"] == "alice"), None))
        wait(lambda: (root / "log").read_text().count("Initialization Sequence Completed") >= i + 1)
        if i == 2:
            assert sample() > before
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            for _ in range(10):
                sender.sendto(b"x"*900, ("10.97.0.2", 9000))
        time.sleep(.25)
        stop(client)
        event = wait(lambda: final(i))
        assert not rows()
        after = sample()
        expected = int(event["bytes_received"]) + int(event["bytes_sent"])
        assert live["ip"] == event["trusted_ip"] == "127.0.0.1"
        if SYSTEMD:
            assert after-before == expected, (after-before, expected)
            assert not list(events.pending())
        else:
            assert expected > after-before
            assert i != 1 or after == before
        def replay():
            return sp.check_output([sys.executable, "-B", "-c",
                "import awg_stats as s,sys; s.OVPN_PKI=sys.argv.pop(); s.main()",
                "ingest-ovpn", str(pki)], input=json.dumps(event), text=True, cwd=root,
                env=dict(os.environ, AWG_STATS_DB=stats.DB_PATH, AWG_LOCK=str(root/"stats.lock"),
                         PYTHONPATH=str(Path(stats.__file__).parent))).strip()
        print(tunnel, "session", i, "total", expected, "automatic" if SYSTEMD else "polled", after-before,
              "start", live["since"], event["time_unix"], flush=True)
        assert replay() == f"saved {expected-(after-before)}"
        assert replay() == "saved 0"
        assert sample() == before + expected
        print("Card and quota match disconnect, replay added 0 bytes", flush=True)

    for i in (1, 2):
        run_session(i)
    if SYSTEMD:
        assert events.configure(False) == [tunnel]
        assert not events.dropin(tunnel).exists()


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--tick":
        timer_tick(Path(sys.argv[2]), sys.argv[3])
        sys.exit(0)
    if socket.if_nameindex() != [(1, "lo")] or "UP" in json.loads(sp.check_output(["ip", "-j", "link"]))[0]["flags"]:
        raise SystemExit("Use a fresh unshare -Urn network namespace")
    sp.run(["ip", "link", "set", "lo", "up"], check=True)
    for tunnel in ("vpn-tcp", "vpn-udp", "antizapret-tcp", "antizapret-udp"):
        with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as stack:
            try:
                exercise(Path(work), stack, tunnel)
            except Exception:
                print((Path(work) / "log").read_text()[-1400:])
                raise
