"""Verify the frozen sources separately from scripts and release metadata."""
import hashlib
from pathlib import Path

from inputs import require, sha

CONTENT = ('controllers', 'modules', 'patches', 'upstream')
CONTENT_DIGEST = '6759adf0fa854105463f16b2654ce15b7b718fbaf89de85363b891b40d9fd38d'
INVENTORY = 'FILES.sha256'


def regular(folder):
    require(folder.is_dir() and not folder.is_symlink(), f'Invalid folder: {folder}')
    for path in folder.rglob('*'):
        require(not path.is_symlink(), f'Unexpected link: {path}')
        if path.is_dir():
            continue
        require(path.is_file() and all(ord(c) >= 32 and c != '\\' for c in path.name),
                f'Invalid input: {path}')
        yield path


def manifest(entries):
    return ''.join(f'{sha(path)}  {name}\n' for name, path in sorted(entries.items())).encode('utf-8')


def sources(root):
    paths = {p.relative_to(root).as_posix(): p for name in CONTENT for p in regular(root / name)}
    table = root / 'modules.txt'
    require(not table.is_symlink() and table.is_file(), 'Missing Go module list')
    paths['modules.txt'] = table
    require(hashlib.sha256(manifest(paths)).hexdigest() == CONTENT_DIGEST,
            'The calls-4 source set changed. Check the upstream code, patches, modules and controllers.')
    return paths


def verify_tree(root: Path):
    paths = {p.relative_to(root).as_posix(): p for p in regular(root)}
    index = paths.pop(INVENTORY, None)
    require(index and index.read_bytes() == manifest(paths), 'The source bundle is incomplete or modified')
    sources(root)
    return len(paths)
