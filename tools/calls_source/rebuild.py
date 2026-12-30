"""Reproduce the calls-3 archive and SBOM from the unpacked sources, offline."""
import argparse
import os
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import inputs
import kit


def build(cache, output):
    if sys.platform != 'linux' or os.uname().machine != 'x86_64' or not os.geteuid():
        raise SystemExit('Use a regular user on x86-64 Linux')
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise SystemExit('Run python3 -IB rebuild.py CACHE OUTPUT')
    os.umask(0o077)
    count = kit.verify_tree(ROOT)
    tools = list(inputs.verified(cache))
    print(f'Checked {count} files in the source kit and {len(tools)} build inputs.', flush=True)
    inputs.require(not output.exists() and not output.is_symlink(), 'Choose a new output directory')
    inputs.require(not output.resolve().is_relative_to(ROOT), 'Write output outside the source kit')
    for folder, gib in (('/tmp', 1), ('/var/tmp', 3)):
        inputs.require(shutil.disk_usage(folder).free >= gib * 1024**3, f'Need {gib} GiB free in {folder}')
    sys.path.insert(0, str(ROOT / 'release/tools'))
    import package_calls
    import dco
    import engines
    import az_release
    import az_calls_delivery as delivery

    reference = ROOT / 'reference'
    inputs.require(az_release.signed_digest(delivery.TAG, lambda name, _: (reference / name).read_bytes())
                   == delivery.SHA256, 'Wrong signed reference')
    # Never run the cross-built programs, insert modules or install system packages.
    pins = delivery.manifest()
    with tempfile.TemporaryDirectory(dir='/var/tmp', prefix='calls-build-') as tmp:
        work = Path(tmp)
        stage = work / 'files'
        stage.mkdir()
        for filename in ('wg.py', 'wg-vpn.py', 'awg2.py', 'xray_start.py', 'NOTICES.txt'):
            shutil.copyfile(ROOT / 'controllers' / filename, stage / filename)
        for name in ('awg', 'xray'):
            shutil.copyfile(ROOT / 'upstream' / name / 'LICENSE', stage / ('LICENSE.' + name))
        engines.build(tools, work, stage, pins)
        dco.build(tools, stage, pins)
        with tempfile.TemporaryDirectory(dir=output.parent, prefix='.calls-release-') as scratch:
            release = Path(scratch) / 'release'
            package_calls.package(stage, release)
            for name in ('SHA256SUMS', delivery.FILENAME + '.cdx.json'):
                inputs.require((release / name).read_bytes() == (reference / name).read_bytes(),
                               'Rebuilt metadata differs: ' + name)
            # RSA-PSS is randomized. Verify and reuse only the existing public signature.
            shutil.copyfile(reference / 'SHA256SUMS.sig', release / 'SHA256SUMS.sig')
            az_release.verify_directory(release, delivery.TAG)
            inputs.require(not output.exists() and not output.is_symlink(), 'Output already exists')
            release.rename(output)
    print(f'Verified {len(pins)} payload files, archive, SBOM, checksums and signature in {output}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cache', type=Path, help='Checked SDK and Ubuntu package directory')
    parser.add_argument('output', type=Path, help='New directory for the four binary release files')
    args = parser.parse_args()
    build(args.cache, args.output.absolute())
