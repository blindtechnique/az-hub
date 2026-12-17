#!/usr/bin/python3 -I
"""Scoped curl helper for the initial doall.sh of a verified base checkout."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

CURL = "/usr/bin/curl"
PREFIX = "https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/"
LISTS = "setup/root/antizapret/download/"


def download(args: list[str], checkout: Path, *, curl: str | Path = CURL) -> int:
    # Only the stock installer’s local, temporary text lists qualify. Never
    # substitute downloaded scripts, external providers or arbitrary filenames.
    name = Path(args[-1]).name.removesuffix(".tmp") if args else ""
    if (not re.fullmatch(r"[a-z0-9][a-z0-9_-]*\.txt", name)
            or args[-3:] != [PREFIX + LISTS + name, "-o", "download/" + name + ".tmp"]):
        return subprocess.call([curl, *args])
    target = Path(args[-1])
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        part = Path(tmp) / name
        rc = subprocess.call([curl, "--speed-limit", "1024", "--speed-time", "30",
                              "--retry", "1", "--retry-delay", "2", *args[:-1], str(part)])
        if rc < 0:
            return 128 - rc
        if rc or not part.is_file() or not part.stat().st_size:
            # The installer checked both HEAD and its tree before running setup.
            # Use the immutable blob, never the existing client's routing files.
            with part.open("wb") as stream:
                code = subprocess.call(["git", "-C", checkout, "cat-file", "blob",
                                        "HEAD:" + LISTS + name], stdout=stream, stderr=subprocess.DEVNULL)
            if code or not part.stat().st_size:
                print(f"Не удалось получить полный список {name}. Проверьте сеть.", file=sys.stderr)
                return rc or 1
            print(f"⚠️ Список {name} взят из проверенной поставки AntiZapret. "
                  "После восстановления сети обновите списки.", file=sys.stderr)
        os.replace(part, target)
    return 0


if __name__ == "__main__":
    sys.exit(download(sys.argv[1:], Path(__file__).resolve().parents[1]))
