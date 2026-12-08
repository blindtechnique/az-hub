"""Launch two disposable, network-isolated Ubuntu systemd hosts using Docker."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import secrets
import subprocess as sp

ROOT = Path(__file__).resolve().parents[2]
LAB = "/work/tests/netlab/migration.py"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="Local Ubuntu 24.04 image with systemd, AWG tools and Xray")
    parser.add_argument("--segno", required=True, type=Path, help="Local segno wheel")
    parser.add_argument("--panels", type=Path, help="Directory with the two pinned web panel archives")
    args = parser.parse_args()
    mounts = []
    if args.panels:
        for name in ("xui.tar.gz", "mt.tar.gz"):
            mounts.extend(["-v", str((args.panels/name).resolve(strict=True))+":/fixtures/"+name+":ro"])
    env = dict(os.environ, BACKUP_PASS=secrets.token_urlsafe(32), AZ_MOVE_LAB="1")

    def docker(*cmd, **kw):
        return sp.run(["docker", *cmd], check=True, timeout=300, env=env, **kw)

    def exercise(host, *actions):
        docker("exec", "-e", "AZ_MOVE_LAB", "-e", "BACKUP_PASS", "-e", "SOURCE_SHA",
               host, "python3", "-B", LAB, *actions)

    with ExitStack() as stack:
        def boot():
            # Only the container's own cgroup namespace and mount tree may be changed.
            start = ("mount -o remount,rw /sys/fs/cgroup; mount --make-rprivate /; mount --make-rshared /; "
                     "exec /lib/systemd/systemd --unit=multi-user.target")
            host = docker("run", "-d", "--pull=never", "--network=none", "--cgroupns=private",
                          "--cap-add=SYS_ADMIN", "--cap-add=NET_ADMIN", "--device=/dev/net/tun",
                          "--tmpfs=/run", "--tmpfs=/run/lock", "--tmpfs=/tmp:exec", "-e", "container=docker",
                          "--stop-signal=SIGRTMIN+3", "--sysctl=net.ipv4.conf.default.route_localnet=1",
                          "--sysctl=net.ipv4.ip_forward=1", "-v", str(ROOT)+":/work:ro",
                          "-v", str(args.segno.resolve(strict=True))+":/segno.whl:ro",
                          *mounts, "-w", "/tmp", args.image, "bash", "-ec", start, capture_output=True, text=True).stdout.strip()
            stack.callback(docker, "rm", "-f", host)
            # Docker can accept exec before PID 1 has opened its private bus.
            docker("exec", host, "bash", "-ec",
                   "for i in {1..100}; do test ! -S /run/systemd/private || "
                   "exec systemctl is-system-running --wait; sleep .2; done; "
                   "echo 'systemd bus did not start' >&2; exit 1")
            exercise(host, "stock")
            if args.panels:
                exercise(host, "start_panels")
            exercise(host, "conflicts", "awg31", "awg2", "vless", "page")
            if args.panels:
                exercise(host, "verify_panels")
            return host

        source = boot()
        exercise(source, "clients", "issue", "pages", "traffic", "save")
        env["SOURCE_SHA"] = docker("exec", source, "cat", "/tmp/transfer/sha",
                                   capture_output=True, text=True).stdout.strip()
        target = boot()
        # Transfer only the synthetic archive and the original client fixtures.
        data = docker("exec", source, "tar", "-C", "/tmp", "-cf", "-", "transfer", stdout=sp.PIPE).stdout
        docker("exec", "-i", target, "tar", "-C", "/tmp", "-xf", "-", input=data)
        exercise(target, "restore", "first_poll", "restart", "verify", "devices")
        if args.panels:
            exercise(source, "verify_panels")
            exercise(target, "verify_panels")
        print("Migration and service restart passed")


if __name__ == "__main__":
    main()
