"""Create or authenticate the companion source archive of the pinned calls package."""
import argparse
import io
from pathlib import Path
import sys
import tarfile
import tempfile

REPO = Path(__file__).resolve().parents[1]
TOOLS = REPO / 'tools/calls_source'
sys.path[:0] = [str(TOOLS), str(REPO / 'overlay/bin')]
import az_calls_delivery as delivery
import az_release
import kit
from inputs import require, sha

NAME = f'az-hub-{delivery.TAG}-source'
ARCHIVE = NAME + '.tar.xz'
SUMS = 'SOURCE-SHA256SUMS'
BUILD_FILES = ('README.md', 'inputs.py', 'tools.lock', 'kernel.lock', 'kit.py',
               'rebuild.py', 'engines.py', 'dco.py')
RELEASE_FILES = ('overlay/bin/az_release.py', 'overlay/bin/az_calls_assets.py',
                 'overlay/bin/az_calls_delivery.py', 'tools/package_calls.py', 'tools/release_sbom.py')


def checksum(path):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 256 * 1024**2,
            'Invalid source archive')
    return f'{sha(path)}  {ARCHIVE}\n'.encode('ascii')


def verify(directory):
    sums = directory / SUMS
    signature = directory / (SUMS + '.sig')
    for file, cap in ((sums, 256), (signature, az_release.SIGNATURE_SIZE)):
        require(file.is_file() and not file.is_symlink() and file.stat().st_size <= cap, file.name)
    raw = sums.read_bytes()
    az_release.verify_signature(raw, signature.read_bytes())
    require(raw == checksum(directory / ARCHIVE), 'Wrong source name or SHA256')
    print('Verified source signature and SHA256:', directory / ARCHIVE)


def package(source, release, output):
    require(delivery.TAG == 'calls-4', 'Review the source recipe for the next tag')
    az_release.verify_directory(release, delivery.TAG)
    require(sha(release / delivery.FILENAME) == delivery.SHA256, 'Unexpected reference archive')
    paths = kit.sources(source)
    require(sha(paths['patches/xray-vless.patch']) == sha(TOOLS / 'xray-vless.patch'),
            'The Xray transport patch differs from the reviewed copy')
    paths.update({name: TOOLS / name for name in BUILD_FILES})
    paths.update({'release/' + name: REPO / name for name in RELEASE_FILES})
    paths['LICENSE'] = REPO / 'LICENSE'
    for name in ('SHA256SUMS', 'SHA256SUMS.sig', delivery.FILENAME + '.cdx.json'):
        paths['reference/' + name] = release / name

    require(not output.exists() and not output.is_symlink(), 'Choose a new output directory')
    require(not output.resolve().is_relative_to(source.resolve()), 'Keep the output separate from the inputs')
    index = kit.manifest(paths)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        result = Path(tmp) / 'bundle'
        result.mkdir()
        target = result / ARCHIVE
        with tarfile.open(target, 'x:xz', format=tarfile.PAX_FORMAT, preset=1) as archive:
            for name in sorted([*paths, kit.INVENTORY]):
                if name == kit.INVENTORY:
                    content = index
                else:
                    file = paths[name]
                    require(file.is_file() and not file.is_symlink(), f'Unexpected entry: {name}')
                    content = file.read_bytes()
                info = tarfile.TarInfo(NAME + '/' + name)
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
        require(index == kit.manifest(paths), 'The inputs changed during packaging')
        (result / SUMS).write_bytes(checksum(target))
        result.rename(output)
    print(f'{len(paths)} source files and inventory in {output / ARCHIVE}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    pack = commands.add_parser('pack', help='Use the frozen source tree and signed binary release')
    pack.add_argument('source', type=Path)
    pack.add_argument('release', type=Path)
    pack.add_argument('output', type=Path)
    check = commands.add_parser('verify', help='Authenticate before unpacking or running any script')
    check.add_argument('folder', type=Path)
    args = parser.parse_args()
    if args.action == 'pack':
        package(args.source, args.release, args.output)
    else:
        verify(args.folder)
