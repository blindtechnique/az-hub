"""Permit a managed site to return only to the same unchanged local nginx."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

STORE = Path("/var/backups/az-hub")
BASE = "etc/az-subscription/base"
SITE = "etc/nginx/conf.d/az-tls.conf"


def signature():
    # Ignore neither user includes nor the order of the server blocks.
    result = subprocess.run(["nginx", "-T"], capture_output=True, timeout=15, check=True)
    if not result.stdout:
        raise ValueError("Нет конфигурации nginx")
    return hashlib.sha256(result.stdout).hexdigest()


def allowed(base, store=STORE):
    if not store.is_dir() or store.resolve() != store or store.stat().st_mode & 0o077:
        return False
    for folder in sorted(store.glob("uninstall-*"), key=lambda p: p.lstat().st_mtime_ns, reverse=True):
        journal = folder / "journal.json"
        if folder.is_symlink() or journal.is_symlink() or not journal.is_file():
            continue
        data = json.loads(journal.read_bytes())
        if not data.get("web"):
            continue
        for path in (SITE, BASE):
            saved = folder / "files" / path
            if (saved.resolve() != saved or not saved.is_file() or
                    hashlib.sha256(saved.read_bytes()).hexdigest() != data["files"].get("/" + path)):
                return False
        return ((folder / "files" / BASE).read_text().strip() == base
                and data.get("nginx_after") == signature())
    return False


if __name__ == "__main__":
    try:
        sys.exit(0 if STORE.stat().st_uid == 0 and allowed(sys.argv[1]) else 1)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        sys.exit(1)
