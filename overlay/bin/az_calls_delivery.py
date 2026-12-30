"""Fixed, independently versioned WhatsApp payload. The downloader never installs code."""
from contextlib import contextmanager
import hashlib
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

import az_calls_assets as assets
import az_release

TAG = "calls-4"
FILENAME = f"az-hub-{TAG}-linux-amd64.tar.xz"
URL = f"https://github.com/blindtechnique/az-hub/releases/download/{TAG}/{FILENAME}"
SIZE = 12581916
SHA256 = "025b9eeddb1b4290cb459c6c48428282f48442d152b12f4d054df36afd24ff29"
MAX_PAYLOAD = 48 * 1024 * 1024


def manifest():
    return {**assets.HASHES, **{"udp21/" + name: value for name, value in assets.UDP21_HASHES.items()}}


def inventory(root):
    """Only allow missing directories or explicitly pinned predecessors."""
    assets.trusted_path(root / "opt", True)
    base = root / assets.PACK
    wide = root / assets.UDP21_PACK
    if os.path.lexists(base.parent):
        assets.trusted_path(base.parent, True)
    missing = []
    if os.path.lexists(base):
        missing.extend(assets.verify(base, allow_previous=True))
    else:
        missing.append("v1")
    if os.path.lexists(wide):
        assets.verify(wide, hashes=assets.UDP21_HASHES)
    else:
        missing.append("udp21")
    return sorted(missing)


def download(out):
    def asset(name, limit):
        with tempfile.TemporaryFile() as metadata:
            _fetch(metadata, URL.rsplit("/", 1)[0] + "/" + name, limit, 20)
            metadata.seek(0)
            raw = metadata.read(limit + 1)
            if not 0 < len(raw) <= limit:
                raise ValueError("metadata")
            return raw

    if az_release.signed_digest(TAG, asset) != SHA256:
        raise ValueError("Пакет звонков не совпадает с закреплённой сборкой")
    _fetch(out, URL, SIZE, 80)


def _fetch(out, url, limit, seconds):
    # A disposable uid receives only the output fd. No access to operator paths,
    # credentials, component tickets or the destination directory.
    rules = [
        "DynamicUser=yes", "ProtectSystem=strict", "PrivateTmp=yes", "PrivateDevices=yes",
        "ProtectHome=yes", "ProtectKernelModules=yes", "NoNewPrivileges=yes", "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "RestrictNamespaces=yes",
        "InaccessiblePaths=-/opt -/var/lib/az-hub -/run/az-hub", "LimitCORE=0",
        f"RuntimeMaxSec={seconds+10}s", "MemoryMax=96M", f"LimitFSIZE={limit}",
    ]
    subprocess.run(
        ["/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--pipe",
         *("--property=" + rule for rule in rules), "--",
         "/usr/bin/curl", "-q", "--fail", "--silent", "--location", "--max-redirs", "3",
         "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "12",
         "--max-time", str(seconds), "--max-filesize", str(limit), url],
        env={"PATH": "/usr/sbin:/usr/bin"}, stdin=subprocess.DEVNULL,
        stdout=out, stderr=subprocess.DEVNULL, timeout=seconds+15, check=True)


def unpack(stream, folder):
    if stream.seek(0, os.SEEK_END) != SIZE:
        raise ValueError("size")
    stream.seek(0)
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
    if digest.hexdigest() != SHA256:
        raise ValueError("digest")
    stream.seek(0)
    remaining = manifest()
    budget = MAX_PAYLOAD
    (folder / "udp21").mkdir()
    # Do not extract paths, links, owners, modes or timestamps from the archive.
    with tarfile.open(fileobj=stream, mode="r:xz") as archive:
        for member in archive:
            if (member.name not in remaining or member.type != tarfile.REGTYPE or member.pax_headers
                    or not 0 < member.size <= budget):
                raise ValueError("entry")
            budget -= member.size
            path = folder / member.name
            with archive.extractfile(member) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            if path.stat().st_size != member.size or assets.sha(path) != remaining.pop(member.name):
                raise ValueError("payload")
    if remaining:
        raise ValueError("incomplete")


@contextmanager
def fetched():
    with tempfile.TemporaryFile() as out, tempfile.TemporaryDirectory() as work:
        download(out)
        try:
            unpack(out, Path(work))
        except (tarfile.TarError, lzma.LZMAError, EOFError) as exc:
            raise ValueError("archive") from exc
        yield Path(work)
