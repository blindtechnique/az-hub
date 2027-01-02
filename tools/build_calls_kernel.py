"""Offline build of the four additional OpenVPN drivers from signed calls-4 sources."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_calls_source as source
import az_calls_kernels as kernels
import dco
from inputs import locked, require, sha

HWE = "7.0.0-56-generic"
SYMVERS = "23e0d3fc73d5c6bc0520170d90bfd2bdb076a0d3c6a38eb12cd765113c1b6aea"
DEBS = {
    "linux-headers-7.0.0-56-generic_7.0.0-56.56~24.04.1_amd64.deb":
        "bee0e758aa6ecc13e0e7624b39ddce8549aee9e2f3263d4616a92717f1dcd430",
    "linux-hwe-7.0-headers-7.0.0-56_7.0.0-56.56~24.04.1_all.deb":
        "16c2073372a8161fb62e0ae829b7113f0e504e1e08a060dfd81a9603804944a4",
    "linux-image-7.0.0-56-generic_7.0.0-56.56~24.04.1_amd64.deb":
        "2f64e1201f1ce53e5f1a86bf746330104d04269eab78a025fdd219680723c473",
    "linux-modules-7.0.0-56-generic_7.0.0-56.56~24.04.1_amd64.deb":
        "b98b76fb9763a54fd8937b364852dd04e283baf3ee12f8d42be7a27a9487db4b",
}


def build(sources: Path, cache: Path, dest: Path):
    require(os.geteuid() and shutil.rmtree.avoids_symlink_attacks, "Use an unprivileged Linux user")
    require(not os.path.lexists(dest), "Use a new output directory")
    pins = kernels.EXTRA[HWE]
    target = dco.Target(HWE, SYMVERS, pins.image, pins.stock)
    deps = dict(DEBS)
    for digest, path in locked():
        name = Path(path).name
        if name.endswith(".deb") and not name.startswith("linux-"):
            deps[name] = digest
    with tempfile.TemporaryDirectory() as work:
        base = Path(work)
        for name in (source.ARCHIVE, source.SUMS, source.SUMS + ".sig"):
            shutil.copyfile(sources / name, base / name)
        source.verify(base)
        with tarfile.open(base / source.ARCHIVE, "r:xz") as tar:
            paths = tuple(source.NAME + "/" + s for s in ("patches/", "upstream/linux/"))
            tar.extractall(base, members=(f for f in tar if f.name.startswith(paths) and f.isfile()),
                           filter="data")
        for name, digest in deps.items():
            shutil.copyfile(cache / name, base / name)
            require(sha(base / name) == digest, "Check " + name)
        output = base / "out"
        output.mkdir()
        # Some kernel assembler strings keep the absolute HWE header path.
        paths = {p: Path("/tmp") / f"az-hub-{HWE}-{p}" for p in (21, 22)}
        for prefix in paths:
            with dco.directory(prefix, paths=paths) as stage:
                tree = stage / "build"
                tree.mkdir()
                dco.build_pair(prefix, stage, tree, [base / f for f in deps], output,
                               pins.files, target=target, root=base / source.NAME)
        for name, digest in pins.notes.items():
            note = base / "note"
            subprocess.run(["objcopy", "-O", "binary", "-j", ".note.gnu.build-id",
                            output / name, note], check=True)
            require(sha(note) == digest, "Unexpected driver ID: " + name)
        shutil.copytree(output, dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("sources", "cache", "destination"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    build(args.sources, args.cache, args.destination)
