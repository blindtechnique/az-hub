"""Package the reviewed installers with the bot, including local unpublished edits."""

import io
import os
import sys
import tempfile
import zipfile
from pathlib import Path

ENTRY = """import os, sys, tempfile, zipfile, subprocess
from pathlib import Path
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix="az-components-") as tmp:
    root = Path(tmp)
    with zipfile.ZipFile(sys.argv[0]) as archive:
        archive.extractall(root)
        for name in archive.namelist():
            if name.endswith((".py", ".sh")):
                (root/name).chmod(0o700)
    if sys.argv[1:2] in (["hub-backup"], ["stock-backup"]):
        script = "az_backup.py" if sys.argv[1] == "hub-backup" else "az_stock.py"
        sys.exit(subprocess.call(["/usr/bin/python3", "-B", str(root/"overlay/bin"/script), *sys.argv[2:]]))
    sys.exit(subprocess.call(["/usr/bin/python3", "-B", str(root/"vless/components.py"),
                              str(Path(sys.argv[0]).resolve()), *sys.argv[1:]], cwd=root))
"""


def build(root):
    paths = [
        root / name
        for name in (
            "install.sh",
            "update.sh",
            "patches/antizapret-awg-integration.sh",
            "patches/kmod-udp-tunnel-sig.py",
            "bot/awg-expire.service",
            "bot/awg-expire.timer",
        )
    ]
    for pattern in (
        "overlay/bin/*.py",
        "overlay/bin/*.sh",
        "overlay/obfuscation/*.py",
        "overlay/systemd/*.service",
        "vless/*.py",
        "vless/*.sh",
        "vless/*.conf",
        "vless/*.in",
        "vless/*.js",
        "vless/*.html",
    ):
        paths.extend(root.glob(pattern))
    files = {p.relative_to(root).as_posix(): p.read_bytes() for p in paths}
    for name in (
        "vless/components.py",
        "vless/manage.py",
        "vless/page_setup.py",
        "overlay/bin/parallel31.py",
        "overlay/systemd/awg3@.service",
    ):
        if name not in files:
            raise ValueError("Неполная копия установщика AZ-Hub")
    files["__main__.py"] = ENTRY.encode()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name in sorted(files):
            archive.writestr(zipfile.ZipInfo(name), files[name], compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


if __name__ == "__main__":
    dest = Path(sys.argv[1])
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as f:
        f.write(build(Path(__file__).resolve().parents[2]))
    os.replace(f.name, dest)
