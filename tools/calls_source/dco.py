"""Rebuild both DCO policies against the original Ubuntu HWE external-module ABI."""
from contextlib import contextmanager
import hashlib
import ipaddress
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
from typing import NamedTuple

from engines import check_binary, patch
from inputs import ROOT, require, sha

KERNEL = "7.0.0-44-generic"


class Target(NamedTuple):
    release: str
    symvers: str
    image: str
    stock: str


ORIGINAL = Target(KERNEL,
                  'de7d0e3907744a7be3412ae7b16b8f8357dbc9616b3ab9111e032fae912bc3d9',
                  'b9bf9d1463a63a53512e473f3589e66097eb6d40981d6059af231b6ef251a3b9',
                  '3626993d73e8360908f1dbfdf4c6e7913fde50c449063070b40cd01de1a02c25')
SOURCE = '8c93f137574fb4398ca905f99d03cf6adb4a34eb7b314d9a4e7ac4f5ad337829'
# The original ELF files contain absolute __FILE__ strings from the HWE headers.
# Never reuse an existing path, including a symlink or another concurrent build.
HEADERS_ROOT = {21: Path('/tmp/az-wa22.tf8iaoz3'), 22: Path('/var/tmp/az-wa22.ZfHiMFvv')}


@contextmanager
def directory(prefix, *, paths=HEADERS_ROOT):
    base = paths[prefix]
    try:
        base.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise FileExistsError(f"Build path occupied. Use a clean sandbox: {base}") from exc
    identity = base.stat()
    try:
        yield base
    finally:
        if os.path.samestat(identity, base.lstat()):
            shutil.rmtree(base)


def destinations(out, count, root=ROOT):
    ranges = [ipaddress.IPv4Network(line) for line in (root / 'patches/ranges.txt').read_text().splitlines()]
    require(len(set(ranges)) == len(ranges) == 14 and all(n.prefixlen >= 14 and n.is_global for n in ranges),
            'Check the destination list')
    if count == 13:
        ranges.remove(ipaddress.IPv4Network('103.4.8.0/22'))
    expr = ' ||\n\t       '.join(
        f'(remote & 0x{int(n.netmask):08x}U) == 0x{int(n.network_address):08x}U' for n in ranges)
    (out / 'destinations.h').write_text('/* SPDX-License-Identifier: GPL-2.0 */\n'
             'static inline bool az_destination(u32 remote)\n{\n\treturn ' + expr + ';\n}\n')


def symbols(ko):
    return sorted(sp.check_output(['modprobe', '--show-modversions', ko], text=True).splitlines())


def field(name, ko):
    return sp.check_output(['modinfo', '-F', name, ko], text=True).strip()


def prepare(base, deps, prefix, target=ORIGINAL):
    hwe = base / 'hwe'
    host = base / 'tree'
    for deb in deps:
        if deb.suffix != '.deb':
            continue
        compiler = deb.name.startswith(('gcc-13-', 'cpp-13-', 'libgcc-13-'))
        if compiler and ('~24.04.1_' in deb.name) != (prefix == 21):
            continue
        root = hwe if compiler or deb.name.startswith('linux-') else host
        sp.run(['dpkg-deb', '-x', deb, root], check=True)

    hdr = hwe / 'usr/src' / ('linux-headers-' + target.release)
    require(sha(hdr / 'Module.symvers') == target.symvers
            and sha(hwe / 'boot' / ('vmlinuz-' + target.release)) == target.image, 'Wrong HWE kernel')
    env = dict(PATH=f'{hwe}/usr/bin:{host}/usr/bin:/usr/sbin:/usr/bin:/sbin:/bin',
               LD_LIBRARY_PATH=str(host / 'usr/lib/x86_64-linux-gnu'),
               HOME=str(base), TMPDIR=str(base), LANG='C', TZ='UTC',
               KBUILD_BUILD_TIMESTAMP='2026-12-29 00:00:00 UTC')
    stock = base / 'stock.ko'
    zst, = list(hwe.glob('**/drivers/net/ovpn/ovpn.ko.zst'))
    with stock.open('xb') as f:
        sp.run(['zstd', '-dqc', zst], env=env, stdout=f, check=True)
    note = base / 'stock.note'
    sp.run(['objcopy', '-O', 'binary', '-j', '.note.gnu.build-id', stock, note], check=True)
    require(sha(note) == target.stock
            and field('srcversion', stock) == '0136D146086CE59186CD64A', 'Wrong stock module')
    return hdr, stock, env


def build_pair(prefix, base, work, deps, dest, pins, *, target=ORIGINAL, root=ROOT):
    hdr, stock, env = prepare(base, deps, prefix, target)
    abi = {r.split()[1]: r.split()[0] for r in (hdr / 'Module.symvers').read_text().splitlines()}
    source = root / 'upstream/linux/drivers/net/ovpn'
    manifest = ''.join(f'{sha(f)}  original/{f.name}\n' for f in sorted(source.iterdir()))
    require(hashlib.sha256(manifest.encode()).hexdigest() == SOURCE, "Wrong Linux driver")

    def make(directory, *args):
        sp.run(['make', '-s', '-j3', '-C', hdr, 'M=' + str(directory),
                'CC=x86_64-linux-gnu-gcc-13', *args, 'modules'], env=env, check=True)
        return directory / 'ovpn.ko'

    original = work / 'original'
    shutil.copytree(source, original)
    require(symbols(make(original)) == symbols(stock), 'Unmodified module and stock ABI differ')
    for count in (14, 13):
        suffix = 'sdd' if count == 14 else 'inf'
        folder = work / (f'pool-{count}' if prefix == 21 else 'candidate-' + suffix)
        shutil.copytree(source, folder)
        patch(folder, 'ovpn', root=root)
        flags = []
        if prefix == 21:
            patch(folder, 'ovpn-udp21', root=root)
        if prefix == 21 or target != ORIGINAL:
            flags = [f'KCFLAGS=-g0 -ffile-prefix-map={work}=/build/ovpn -ffile-prefix-map={base}=/build/hwe',
                     'LDFLAGS_MODULE=-S']
        destinations(folder, count, root)
        ko = make(folder, *flags)
        sp.run(['strip', '--strip-debug', ko], check=True)
        imported = symbols(ko)
        require(len(imported) > 120 and all(abi.get(r.split()[1]) == r.split()[0] for r in imported)
                and all(field(k, ko) == field(k, stock) for k in ('name', 'vermagic', 'depends')),
                'Patched module ABI mismatch')
        rel = f'udp21/ovpn-{count}-udp21.ko' if prefix == 21 else f'ovpn-{count}.ko'
        output = dest / (rel if target == ORIGINAL else Path(rel).name)
        output.parent.mkdir(exist_ok=True)
        shutil.copyfile(ko, output)
        check_binary(output, pins)


def build(deps, dest, pins):
    require(os.geteuid() and shutil.rmtree.avoids_symlink_attacks, 'Use an unprivileged Linux user')
    for prefix in (21, 22):
        with directory(prefix) as base:
            if prefix == 21:
                with tempfile.TemporaryDirectory(dir=base, prefix='az-wa22.') as temp:
                    build_pair(prefix, base, Path(temp), deps, dest, pins)
            else:
                build_pair(prefix, base, base, deps, dest, pins)
