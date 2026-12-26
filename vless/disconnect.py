"""Build the pinned upstream Xray revision outside the privileged installer."""
import hashlib
import os
from pathlib import Path
import platform
import pwd
import shutil
import subprocess
import sys
import tempfile

REV = "760df396ed580adedde39b63721a9506c79414a4"
SOURCE = "e75d910d48e051f598f615f727d3779e3cdbc6393f26a64008d1550d21ca2d18"
GO = "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
CLIENT = "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"
BINARY = "284ed5338bea642ebe1c0dec787f64d174abac6cd037a66085729c3b120e8002"


def verify(path, expected):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise SystemExit("Не совпала контрольная сумма " + path.name)


def build():
    if os.geteuid() == 0:
        raise SystemExit("Сборка требует непривилегированного пользователя")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for url, digest in [
            ("https://go.dev/dl/go1.27.5.linux-amd64.tar.gz", GO),
            ("https://codeload.github.com/XTLS/Xray-core/tar.gz/"+REV, SOURCE),
        ]:
            archive = root/"archive.tar.gz"
            subprocess.run(["curl", "-fsSL", "--proto", "=https", "--retry", "3", "--max-time", "300",
                            "-o", archive, url], check=True)
            verify(archive, digest)
            subprocess.run(["tar", "-xzf", archive, "-C", root], check=True)
        # curl can retry the large archive when a Go HTTPS transfer resets.
        # Go still authenticates this module against the pinned source go.sum.
        proxy = root/"proxy"
        name = "github.com/klauspost/compress/@v/v1.20.4"
        (proxy/name).parent.mkdir(parents=True)
        for suffix in (".info", ".mod", ".zip"):
            subprocess.run(["curl", "-fsSL", "--proto", "=https", "--retry", "3", "--max-time", "300",
                            "-o", proxy/(name+suffix), "https://proxy.golang.org/"+name+suffix], check=True)
        env = dict(GOPROXY=proxy.as_uri()+",https://proxy.golang.org",
                   PATH=str(root/"go/bin")+":/usr/bin:/bin", HOME=work, CGO_ENABLED="0",
                   GOENV="off", GOTOOLCHAIN="local", GOAMD64="v1", GOMAXPROCS="2")
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                        "-ldflags=-s -w -buildid= -X github.com/xtls/xray-core/core.build="+REV[:7],
                        "-o", root/"xray", "./main"], cwd=root/("Xray-core-"+REV), env=env,
                       stdout=sys.stderr, check=True, timeout=1800)
        verify(root/"xray", BINARY)
        with (root/"xray").open("rb") as stream:
            shutil.copyfileobj(stream, sys.stdout.buffer)


def build_server(folder: Path) -> Path:
    """Build as nobody. Only the parent owns the destination and checks the result."""
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("Адресная сборка доступна на Linux amd64")
    account = pwd.getpwnam("nobody")
    binary = folder / "xray"
    with binary.open("xb") as out:
        subprocess.run([sys.executable, "-I", "-", "--build"], input=Path(__file__).read_bytes(),
                       cwd="/", env={"PATH":"/usr/bin:/bin"}, stdout=out, check=True,
                       user=account.pw_uid, group=account.pw_gid, extra_groups=[], umask=0o077)
    verify(binary, BINARY)
    return binary


def update(args):
    if os.geteuid() or platform.system() != "Linux" or platform.machine() != "x86_64":
        raise SystemExit("Обновление доступно от root на Linux amd64")
    if len(args) > 1:
        raise SystemExit("Использование: bash install.sh --vless-update --disconnect [файл Xray]")
    current = Path("/opt/antizapret-vless/current/xray")
    if not current.is_file():
        raise SystemExit("Сначала установите VLESS")
    with tempfile.TemporaryDirectory() as folder:
        if args:
            binary = Path(args[0]).resolve()
        elif hashlib.sha256(current.read_bytes()).hexdigest() == BINARY:
            binary = current
        else:
            print("Собираю Xray для адресного отключения. Действующий сервер продолжает работать.", flush=True)
            binary = build_server(Path(folder))
        verify(binary, BINARY)
        print("Обновление один раз переподключит VLESS.", flush=True)
        result = subprocess.run([sys.executable, str(Path(__file__).with_name("manage.py")), "update",
                                 "--xray", str(binary), "--sha256", BINARY])
        raise SystemExit(result.returncode)


if __name__ == "__main__":
    if sys.argv[1:] == ["--build"]:
        build()
    else:
        update(sys.argv[1:])
