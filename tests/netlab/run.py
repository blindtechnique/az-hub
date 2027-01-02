"""Build from the checked-out commit. Only disposable containers run network fixtures."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LEGACY = "e032ef6b0ab5688e63691d4e7938d4906e7b5983"
AWG = "08fe3d33bbb116be09a6183d02609311b8b0c9e8"
XRAY = "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
SING = {
    "standard": ("1.14.7", "f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a"),
    "custom": ("1.14.8", "6e8f1df4be5a483351e55a2e6ab24e21b7a2c804d2d787a7899c7a969ee9f9b7"),
}


def run(*args, cwd=ROOT, **kw):
    sp.run(args, cwd=cwd, check=True, **kw)


def download(tmp, url, digest, *, limit=None):
    path = tmp / url.rsplit("/", 1)[1]
    bounds = ("--max-filesize", str(limit)) if limit is not None else ()
    run("curl", "-q", "-fsSL", "--proto", "=https", "--retry", "3", "--max-time", "180", *bounds, "-o", path, url)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"Unexpected SHA-256 for {path.name}")
    return path


def calls_engine(tmp, context):
    """Only the verified server binary enters the offline network lab."""
    sys.path.insert(0, str(ROOT / "overlay/bin"))
    import az_calls_delivery as package
    import az_release

    def metadata(name, limit):
        url = package.URL.rsplit("/", 1)[0] + "/" + name
        return sp.check_output(["curl", "-q", "-fsSL", "--proto", "=https", "--retry", "3",
                                "--max-time", "30", "--max-filesize", str(limit), url])

    if az_release.signed_digest(package.TAG, metadata) != package.SHA256:
        raise ValueError("Unexpected calls release")
    folder = tmp / "calls"
    folder.mkdir()
    with download(tmp, package.URL, package.SHA256, limit=package.SIZE).open("rb") as stream:
        package.unpack(stream, folder)
    shutil.copyfile(folder / "xray", context / "xray-calls")
    with (context / "Dockerfile").open("a", encoding="utf-8") as dockerfile:
        dockerfile.write("\nCOPY --chmod=755 xray-calls /usr/local/bin/xray-calls\n")


def build(tmp, case, *, xhttp=False):
    context = tmp / "image"
    context.mkdir()
    for name in ("Dockerfile", "requirements.txt"):
        shutil.copyfile(HERE / name, context / name)
    # Never send the checkout, .git, private conf/ or local backups to Docker.
    run("git", "archive", "-o", context / "source.tar", "HEAD", "--",
        "install.sh", "vless", "tests", "overlay", "bot", "hub", "patches", "update.sh")
    if xhttp:
        # Test local generator changes without copying secrets or unrelated files.
        with (context / "Dockerfile").open("a", encoding="utf-8") as dockerfile:
            for directory, names in {
                "tests": ("vless_lab.py", "vless_xhttp.py", "shared_443.py"),
                "vless": ("profiles.py", "manage.py", "https_socket.py", "management_cli.py", "management_plan.py",
                          "management_confirm.py", "profile_delivery.py", "speed_routes.py", "xray_runtime.py",
                          "service_files.py", "restore_policy.py", "access_policy.py", "subscription_links.py", "subscription_points.py", "amnezia.py", "disconnect.py", "options.py", "online.py", "entry.py", "feed.py", "network.py", "units.py",
                          "subscription_port.py", "subscription-tls.conf.in", "connect.html", "lean-qr.js", "page_style.py", "home_site.py", "home-nginx.conf", "home.html", "home-stars.html", "home-clouds.html", "home-coffee.html"),
            }.items():
                for name in names:
                    shutil.copyfile(ROOT / directory / name, context / name)
                dockerfile.write(f"\nCOPY {' '.join(names)} /src/{directory}/\n")
    run("git", "archive", "-o", context / "legacy.tar", LEGACY, "--", "install.sh", "vless")
    url = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"
    with zipfile.ZipFile(download(tmp, url, XRAY)) as archive:
        (context / "xray").write_bytes(archive.read("xray"))
    if case == "standard" and not xhttp:
        calls_engine(tmp, context)
    ver, digest = SING[case]
    name = f"sing-box-{ver}-linux-amd64"
    url = f"https://github.com/SagerNet/sing-box/releases/download/v{ver}/{name}.tar.gz"
    with tarfile.open(download(tmp, url, digest)) as archive:
        (context / "sing-box").write_bytes(archive.extractfile(name + "/sing-box").read())

    go = tmp / "awg"
    run("git", "init", "-q", go)
    run("git", "fetch", "-q", "--depth=1", "https://github.com/amnezia-vpn/amneziawg-go.git", AWG, cwd=go)
    run("git", "checkout", "-q", "--detach", AWG, cwd=go)
    run("go", "build", "-mod=readonly", "-o", context / "peer", ROOT / "tests/interop/peer.go",
        cwd=go, env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64", GOWORK="off"))
    iid = tmp / "image-id"
    run("docker", "build", "--iidfile", iid, context)
    return iid.read_text().strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=SING)
    parser.add_argument("--xhttp", action="store_true", help="Run the XHTTP Reality and own-domain TLS scenarios")
    args = parser.parse_args()
    case = args.case
    with tempfile.TemporaryDirectory(prefix="az-lab-") as tmp:
        image = build(Path(tmp), case, xhttp=args.xhttp)
    # No host mounts, Docker socket, published ports, credentials or external network.
    # Do not inherit the runner's unreachable DNS in the offline namespaces.
    docker = ["docker", "run", "--rm", "--network=none", "--dns=127.0.0.1", "--dns-search=.", "--cap-add=NET_ADMIN",
              "--cap-add=SYS_ADMIN", "--security-opt=apparmor=unconfined", "--device=/dev/net/tun",
              "--sysctl=net.ipv4.conf.default.route_localnet=1"]
    if args.xhttp:
        docker.extend(["-e", "AZ_TEST_XHTTP=1", "-e", "AZ_TEST_XHTTP_TLS=1"])
    if case == "standard" and not args.xhttp:
        run(*docker, image, "python3", "-IB", "tests/vless_calls.py",
            "/usr/local/bin/xray", "/usr/local/bin/xray-calls")
        run(*docker, "-e", "AZ_TEST_SHARED_HTTPS=1", image, "python3", "-B", "tests/vless_lab.py")
        run(*docker, image, "python3", "-B", "tests/page_lab.py")
        run(*docker, "-e", "AZ_HOME_ONLY=1", image, "python3", "-B", "tests/page_lab.py")
        run(*docker, image, "python3", "-B", "tests/vless_https_port.py")
        run(*docker, image, "python3", "-B", "tests/vless_forward.py")
        docker.extend(["-e", "AZ_TEST_MANAGED_TLS=1"])
    if case != "standard":
        docker.extend(["-e", "AZ_TEST_CUSTOM_POOLS=1"])
    run(*docker, image, "python3", "-B", "tests/vless_lab.py")
    if not args.xhttp:
        # Reuse the pinned image, with a clean namespace for the parallel listeners.
        run(*docker, "-e", "AZ_TEST_XHTTP=1", "-e", "AZ_TEST_XHTTP_TLS=1", image, "python3", "-B", "tests/vless_lab.py")
    if case == "standard":
        run(*docker, "-e", "AZ_TEST_XHTTP=1", "-e", "AZ_TEST_XHTTP_TLS=", "-e", "AZ_TEST_XHTTP_ONLY=1",
            image, "python3", "-B", "tests/vless_lab.py")


if __name__ == "__main__":
    try:
        main()
    except sp.CalledProcessError as exc:
        sys.exit(str(exc))
