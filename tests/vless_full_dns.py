"""Run with unshare -n. Reproduce the upstream AAAA :: answer without Internet."""
from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vless"))
import probe
import units


def main():
    # /sys can refer to the parent namespace after unshare.
    links = subprocess.check_output(["ip", "-o", "link"], text=True).splitlines()
    if len(links) != 1 or ": lo:" not in links[0]:
        raise RuntimeError("Run in a fresh network namespace")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with ExitStack() as stack:
        def start(*args):
            proc = stack.enter_context(subprocess.Popen(["/usr/sbin/dnsmasq", *args]))
            stack.callback(proc.terminate)
            return proc

        upstream = start("-k", "--conf-file=/dev/null", "--pid-file=", "--no-resolv",
                         "--no-hosts", "--bind-interfaces", "--listen-address=127.0.0.2",
                         "--host-record=dual.test,93.184.216.34,::")
        flags = [x for x in units.DNS_ARGS if not x.startswith("--server=")]
        local = start(*flags, "--server=127.0.0.2")
        probe.local_dns()
        for attempt in range(20):
            if upstream.poll() is not None or local.poll() is not None:
                raise RuntimeError("DNS fixture exited")
            try:
                probe.lookup("127.0.0.1", "127.0.0.2", "dual.test", True)
                break
            except OSError:
                if attempt == 19:
                    raise
                time.sleep(.05)
        for tcp in (False, True):
            for dns, count in (("127.0.0.2", 1), ("127.0.0.1", 0)):
                a = probe.lookup("127.0.0.1", dns, "dual.test", tcp)
                assert list(map(str, probe.addresses(a))) == ["93.184.216.34"]
                aaaa = probe.lookup("127.0.0.1", dns, "dual.test", tcp, 28)
                assert aaaa[3] & 15 == 0 and int.from_bytes(aaaa[6:8], "big") == count
                if count:
                    assert aaaa.endswith(bytes(16))
    print("Full VPN DNS preserves A and filters AAAA :: over UDP and TCP")


if __name__ == "__main__":
    main()
