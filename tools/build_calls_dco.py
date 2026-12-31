"""Build the optional /21 DCO pair in a prepared, non-root Ubuntu HWE workspace.

The build directory must contain original/ (drivers/net/ovpn), hwe/ (Ubuntu
headers, kernel and GCC 13) and stock.ko from the same package as the VM.
No network I/O, installation, module loading or changes to the /22 sources.
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile

KERNEL = "7.0.0-44-generic"
SOURCE = "8c93f137574fb4398ca905f99d03cf6adb4a34eb7b314d9a4e7ac4f5ad337829"
PINS = {
    "module.py": "06d1cfc60293cad022cef072855ecf88cddd584b4d3c61929f8eb3729f2f1d60",
    "relay.c": "4f171f80156b2f78a5012393579a765a7ea045d1b10c91bdbe71f1049f2d6b73",
    "relay.h": "bd1ab818dbb719956719b22877b27d1c6ab9363a8bf4a1f75ccb513a88ebda67",
    "bindings.h": "c0f7bbba0163af67af958ece7752b73b73f5a37e4aa76dede65c962d2d5a24a2",
    "fixture.json": "d9ded102b6d58cd5cfcd8b33e5334ce9c1b1872331327a9ef5691182efb333ed",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def symbols(ko):
    return sorted(sp.check_output(["modprobe", "--show-modversions", ko], text=True).splitlines())


def note(ko, output):
    sp.run(["objcopy", "-O", "binary", "-j", ".note.gnu.build-id", ko, output], check=True)
    return sha(output)


def build(lab, base, out):
    if not os.geteuid() or not __debug__:
        raise SystemExit("Run as a regular user with assertions enabled.")
    headers = base / "hwe/usr/src" / ("linux-headers-" + KERNEL)
    os.environ.update(UK=str(headers), PATH=str(base / "hwe/usr/bin") + ":" + os.environ["PATH"])
    assert sha(headers / "Module.symvers") == "de7d0e3907744a7be3412ae7b16b8f8357dbc9616b3ab9111e032fae912bc3d9"
    assert sha(base / "hwe/boot" / ("vmlinuz-" + KERNEL)) == "b9bf9d1463a63a53512e473f3589e66097eb6d40981d6059af231b6ef251a3b9"
    stock = base / "stock.ko"
    abi = {r.split()[1]: r.split()[0] for r in (headers / "Module.symvers").read_text().splitlines()}
    with tempfile.TemporaryDirectory(dir=base, prefix="az-wa22.") as tmp:
        work = Path(tmp)
        # ld computes the build ID before the final strip. Keep the temporary
        # pathname out of that input as well as out of the shipped module.
        flags = f"KCFLAGS=-g0 -ffile-prefix-map={work}=/build/ovpn -ffile-prefix-map={base}=/build/hwe"
        assert note(stock, work / "stock.note") == "3626993d73e8360908f1dbfdf4c6e7913fde50c449063070b40cd01de1a02c25"
        originals = work / "original"
        originals.mkdir()
        sources = [base / "original/Makefile", *sorted((base / "original").glob("*.[hc]"))]
        manifest = ""
        for src in sources:
            if src.name.endswith(".mod.c") or src.name.startswith("."):
                continue
            dst = originals / src.name
            shutil.copyfile(src, dst)
            manifest += f"{sha(dst)}  original/{dst.name}\n"
        assert hashlib.sha256(manifest.encode()).hexdigest() == SOURCE
        for name, pin in PINS.items():
            shutil.copyfile(lab / "stage22" / name, work / name)
            assert sha(work / name) == pin, name
        patch = Path(__file__).with_name("ovpn_udp21.patch").resolve()
        sp.run(["patch", "--batch", "--fuzz=0", "-p1", "-i", patch], cwd=work, check=True)
        sp.run(["make", "-s", "-j3", "-C", headers, "M=" + str(originals),
                "CC=x86_64-linux-gnu-gcc-13", "modules"], check=True)
        assert symbols(originals / "ovpn.ko") == symbols(stock)
        (originals / "ovpn.mod.c").unlink(missing_ok=True)
        script = (work / "module.py").read_text().replace("x86_64-linux-gnu-gcc-15", "x86_64-linux-gnu-gcc-13")
        script = script.replace("'modules']", f"{flags!r},'LDFLAGS_MODULE=-S','modules']")
        for count in (14, 13):
            recipe = script.replace("Path('candidate')", f"Path('pool-{count}')")
            if count == 13:
                recipe = recipe.replace("expr=' ||", "ranges.remove(ipaddress.IPv4Network('103.4.8.0/22'))\nexpr=' ||")
            (work / "build.py").write_text(recipe)
            sp.run([sys.executable, "-IB", "build.py"], cwd=work, check=True)
            ko = work / f"pool-{count}" / "ovpn.ko"
            sp.run(["strip", "--strip-debug", ko], check=True)
            imports = symbols(ko)
            assert len(imports) > 120 and all(abi.get(r.split()[1]) == r.split()[0] for r in imports)
            for field in ("name", "vermagic", "depends"):
                assert sp.check_output(["modinfo", "-F", field, ko]) == sp.check_output(["modinfo", "-F", field, stock])
            build_id = note(ko, work / "candidate.note")
            name = f"ovpn-{count}-udp21.ko"
            out.mkdir(parents=True, exist_ok=True)
            target = out / name
            if target.exists():
                if sha(target) != sha(ko):
                    raise SystemExit(f"Refusing to overwrite a different build in {target}")
            else:
                shutil.copyfile(ko, target)
            print(name, sha(ko), build_id, len(imports), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", type=Path)
    parser.add_argument("workspace", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    build(args.lab.resolve(), args.workspace.resolve(), args.out or args.lab / ".cache/udp21")
