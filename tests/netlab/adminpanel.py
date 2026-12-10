"""Run from a trusted AZ-Hub checkout. Only disposable Docker containers see capabilities."""

import argparse
import io
from pathlib import Path
import subprocess as sp
import tarfile

ROOT = Path(__file__).resolve().parents[2]
PANEL = "d6ccd0098b04463471332c244364ffbe05a3d156"
STOCK = "db7091ca224ee63f02eed9a467fe993c6626a9be"
IMAGE = "az-admin-lab:local"


def archive(repo, commit, *paths):
    return sp.check_output(["git", "-C", repo, "archive", commit, "--", *paths])


def add(tar, name, data, mode=0o644):
    entry = tarfile.TarInfo(name)
    entry.size = len(data)
    entry.mode = mode
    tar.addfile(entry, io.BytesIO(data))


def build(args):
    context = io.BytesIO(archive(args.panel, PANEL, "."))
    with tarfile.open(fileobj=context, mode="a") as tar:
        add(tar, "LabDockerfile", Path(__file__).with_name("AdminPanel.Dockerfile").read_bytes())
    sp.run(
        [
            "docker",
            "build",
            "-f",
            "LabDockerfile",
            "--build-arg",
            "AWG_IMAGE=" + args.awg_image,
            "--build-arg",
            "NET_IMAGE=" + args.net_image,
            "-t",
            args.image,
            "-",
        ],
        input=context.getvalue(),
        check=True,
    )


def sources(repo):
    # Include local edits without exporting .git, env files, live client data or keys.
    buf = io.BytesIO()
    names = sp.check_output(
        [
            "git",
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "install.sh",
            "update.sh",
            "vless",
            "bot",
            "tests",
            "overlay",
            "patches",
        ],
        cwd=ROOT,
    )
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in names.decode().split("\0"):
            path = ROOT / name
            if (
                not path.is_file()
                or path.is_symlink()
                or path.suffix
                not in (
                    ".py",
                    ".sh",
                    ".in",
                    ".service",
                    ".timer",
                    ".html",
                    ".js",
                    ".conf",
                    ".txt",
                    ".patch",
                )
            ):
                continue
            add(
                tar,
                name,
                path.read_bytes().replace(b"\r\n", b"\n"),
                0o755 if path.suffix in (".py", ".sh") else 0o644,
            )
        stock = archive(repo, STOCK, "setup/root/antizapret/client.sh", "setup/etc/wireguard/templates")
        with tarfile.open(fileobj=io.BytesIO(stock)) as src:
            for entry in src:
                if not entry.isfile():
                    continue
                name = Path(entry.name).name
                if name == "client.sh" or "-client-" in name:
                    add(
                        tar,
                        "stock/" + ("client.sh" if name == "client.sh" else "templates/" + name),
                        src.extractfile(entry).read(),
                        0o755,
                    )
    return buf.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("panel", type=Path)
    parser.add_argument("stock", type=Path)
    parser.add_argument("--net-image", default="az-local-ng-check:current")
    parser.add_argument("--awg-image", default="az-install-dec06:local")
    parser.add_argument("--reuse-image", action="store_true")
    parser.add_argument("--image", default=IMAGE)
    tests = {"awg": "component_awg_lab.py", "https": "page_lab.py", "vless": "vless_lab.py"}
    parser.add_argument("--case", choices=tests)
    parser.add_argument("--order", choices=("before", "after"))
    args = parser.parse_args()
    if not args.reuse_image:
        build(args)
    payload = sources(args.stock)
    for case in [args.case] if args.case else tests:
        for order in [args.order] if args.order else ("before", "after"):
            print("AdminPanelAZ", order, "AZ-Hub", case, flush=True)
            sp.run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "-i",
                    "--network=none",
                    "--dns=127.0.0.1",
                    "--dns-search=.",
                    "--cap-add=NET_ADMIN",
                    "--cap-add=SYS_ADMIN",
                    "--security-opt=apparmor=unconfined",
                    "--device=/dev/net/tun",
                    "--sysctl=net.ipv4.conf.default.route_localnet=1",
                    "-e",
                    "AZ_TEST_COMPONENT=1",
                    "-e",
                    "AZ_PANEL_LAB=1",
                    "-e",
                    "AZ_PANEL_ORDER=" + order,
                    args.image,
                    "sh",
                    "-ec",
                    "mkdir /suite; cd /suite; tar xzf -; cp -r stock /stock; "
                    "mkdir -p /root/antizapret; cp stock/client.sh /root/antizapret/; "
                    "sha256sum /root/antizapret/client.sh >/tmp/stock.sha; "
                    "python3 -Bu tests/" + tests[case] + "; bash tests/netlab/adminpanel.sh check",
                ],
                input=payload,
                check=True,
            )


if __name__ == "__main__":
    main()
