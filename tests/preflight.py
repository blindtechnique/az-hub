"""Fail clearly before mandatory checks, report optional local omissions."""
import importlib
import os
import pty
import shutil
import subprocess
import sys


def main():
    missing = []
    for module, package in (("segno", "python3-segno"), ("qrcode", "python3-qrcode"),
                            ("jsonschema", "python3-jsonschema"), ("PIL.PngImagePlugin", "python3-pil"), ("cryptography", "python3-cryptography")):
        try:
            importlib.import_module(module)
        except (ImportError, OSError):
            missing.append(package)
    for binary, package in (("qrencode", "qrencode"), ("zbarimg", "zbar-tools")):
        if not shutil.which(binary):
            missing.append(package)
    try:
        for fd in pty.openpty():
            os.close(fd)
    except OSError:
        missing.append("PTY (/dev/pts)")
    if missing:
        print("Для полной проверки нужны " + ", ".join(missing), file=sys.stderr)
        return 1
    if not shutil.which("node") or subprocess.call(
            ["node", "-e", 'process.exit(+process.versions.node.split(".")[0] < 18 ? 1 : 0)']):
        print("Для двух проверок страницы и QR нужен Node.js 18+.", file=sys.stderr)
        if os.getenv("GITHUB_ACTIONS") or os.getenv("CI") == "true":
            return 1
        print("Пропускаю две проверки Node.js в локальном прогоне.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
