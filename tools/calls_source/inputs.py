"""Tools are fetched only by an explicit command. Builds never fetch inputs."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(test, message):
    if not test:
        raise ValueError(message)


def locked():
    for line in (ROOT / 'tools.lock').read_text('ascii').splitlines():
        digest, name = line.split('  ')
        require(re.fullmatch(r'[a-f0-9]{64}', digest) and
                re.fullmatch(r'(?:pool/main/[\w./+~-]+\.deb|go[\d.]+linux-amd64\.tar\.gz)', name)
                and '..' not in name, "Invalid tools.lock")
        yield digest, name


def verified(cache, *, fetch=False):
    for digest, name in locked():
        path = cache / Path(name).name
        if not path.exists() and fetch and not path.is_symlink():
            mirrors = (['https://archive.ubuntu.com/ubuntu/', 'https://security.ubuntu.com/ubuntu/']
                       if name.startswith('pool/') else ['https://go.dev/dl/', 'https://dl.google.com/go/'])
            if name.startswith('pool/'):
                # Noble GCC 13 .1 was superseded on the active mirrors.
                snapshot = ('20261001T000000Z' if '/gcc-13/' in name and '~24.04.1_' in name
                            else '20261229T000000Z')
                mirrors.insert(0 if snapshot.startswith('202610') else len(mirrors),
                               f'https://snapshot.ubuntu.com/ubuntu/{snapshot}/')
            with tempfile.TemporaryDirectory(dir=cache) as tmp:
                part = Path(tmp) / 'download'
                for base in mirrors:
                    cmd = ['curl', '-q', '--proto', '=https', '--proto-redir', '=https',
                           '-fsSL', '--retry', '2', '--connect-timeout', '15',
                           '--max-time', '400', '--max-filesize', '268435456', '-o', part, base + name]
                    if subprocess.run(cmd).returncode == 0 and sha(part) == digest:
                        with part.open('rb') as src, path.open('xb') as dst:
                            shutil.copyfileobj(src, dst)
                        break
        require(path.is_file() and not path.is_symlink() and sha(path) == digest,
                f"Missing or changed build input: {path.name} (expected SHA256 {digest})")
        yield path


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('cache', type=Path)
    parser.add_argument('--download', action='store_true', help="Download missing upstream tools via HTTPS")
    opts = parser.parse_args()
    opts.cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    for item in verified(opts.cache, fetch=opts.download):
        print('OK', item.name, flush=True)
