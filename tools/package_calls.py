"""Build the separate, pinned release asset. No network and no server files."""
import argparse
from pathlib import Path
import sys
import tarfile
import tempfile

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "overlay/bin"))
sys.path.insert(0, str(REPO / "tools"))
import release_sbom
import az_calls_assets as assets
import az_calls_delivery as delivery


def build(source, target):
    assets.verify(source, trusted=False, bundle=True)
    if not (source / "udp21").is_dir():
        raise ValueError("Для публикации нужны оба модуля UDP /21.")
    with tarfile.open(target, "x:xz", format=tarfile.USTAR_FORMAT, preset=3) as archive:
        for name in sorted(delivery.manifest()):
            path = source / name
            info = tarfile.TarInfo(name)
            info.size = path.stat().st_size
            with path.open("rb") as stream:
                archive.addfile(info, stream)


def package(source, dest):
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / delivery.FILENAME
    if dest.is_symlink() or any(dest.iterdir()):
        raise ValueError("Выберите отдельный пустой каталог выпуска.")
    with tempfile.TemporaryDirectory(dir=dest) as work:
        payload = Path(work) / delivery.FILENAME
        build(source, payload)
        size, digest = payload.stat().st_size, assets.sha(payload)
        if (size, digest) != (delivery.SIZE, delivery.SHA256):
            raise ValueError(f"Архив не совпадает с закреплённым. Размер {size}, SHA-256 {digest}")
        # Exercise the actual installer, including every individual file pin.
        check = Path(work) / "check"
        check.mkdir()
        with payload.open("rb") as stream:
            delivery.unpack(stream, check)
        payload.rename(target)
    release_sbom.write_manifest(target, delivery.TAG)
    print(f"{target}  {size}  {digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    package(REPO / "calls-linux-amd64", args.destination)
