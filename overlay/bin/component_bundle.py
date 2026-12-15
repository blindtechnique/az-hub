"""Package the reviewed installers with the bot, including local unpublished edits."""

import io
import os
import re
import subprocess
import time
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
    if sys.argv[1:2] == ["telegram-role"]:
        sys.path[:0] = [str(root/"overlay/bin"), str(root/"bot")]
        import az_console_telegram
        sys.exit(az_console_telegram.worker())
    if sys.argv[1:2] == ["maintenance"]:
        # Keep the running menu and updater independent of files replaced by the checkout.
        sys.path[:0] = [str(root/"overlay/bin"), str(root/"bot")]
        import az_console_maintenance
        sys.exit(az_console_maintenance.main(sys.argv[2:]))
    if sys.argv[1:2] == ["uninstall"]:
        os.chdir(root)
        sys.exit(subprocess.call(["/usr/bin/python3", "-IB", str(root/"overlay/bin/az_uninstall.py"), *sys.argv[2:]]))
    if sys.argv[1:2] in (["hub-backup"], ["stock-backup"]):
        script = "az_backup.py" if sys.argv[1] == "hub-backup" else "az_stock.py"
        sys.exit(subprocess.call(["/usr/bin/python3", "-B", str(root/"overlay/bin"/script), *sys.argv[2:]]))
    sys.exit(subprocess.call(["/usr/bin/python3", "-B", str(root/"vless/components.py"),
                              str(Path(sys.argv[0]).resolve()), *sys.argv[1:]], cwd=root))
"""


def revision(root, ref="HEAD"):
    """Keep local version display independent of GitHub. Never copy arbitrary ref names."""
    if not (root / ".git").exists() or (ref != "HEAD" and not re.fullmatch("[0-9a-f]{7,40}", ref)):
        return None
    try:
        log = subprocess.run(["git", "log", "-1", "--decorate=short", "--format=%H%n%ct%n%D", ref, "--"],
                             cwd=root, capture_output=True, check=True, timeout=3, text=True)
        sha, ts, refs = log.stdout.split("\n", 2)
        if re.fullmatch("[a-f0-9]{40}", sha):
            stamp = time.strftime("%Y%m%d%H%M", time.gmtime(int(ts)))
            tags = re.findall(r"(?:^|, )tag: (v[0-9]+\.[0-9]+\.[0-9]+)(?=,|$)", refs.strip())
            tag = tags[0] if len(tags) == 1 else "-"
            return f"{sha}\n{stamp}\n{tag}\n".encode("ascii")
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        pass
    return None


def build(root, installed=""):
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
        "overlay/systemd/*.socket",
        "overlay/systemd/*.service.d/*.conf",
        "bot/hub_update.py",
        "bot/telegram_store.py",
        "bot/update_install.py",
        "bot/update_recovery.py",
        "bot/awg-*.service",
        "bot/awg-*.timer",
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
    label = revision(root)
    if label:
        files["revision.txt"] = label
    # A bot-only update can ship a newer CLI while the installed layer stays put.
    if installed and not (label or b"").startswith(installed.encode()):
        previous = revision(root, installed)
        if previous:
            files["installed-revision.txt"] = previous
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
