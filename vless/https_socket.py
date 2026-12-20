"""nginx pre-start check for the protected shared HTTPS listener."""
import errno
import json
import os
from pathlib import Path
import socket
import stat
import sys

PRIVATE = Path("/etc/az-hub-private")
HELPER = PRIVATE / "https_socket.py"
DROP_IN = Path("nginx.service.d/az-hub-https.conf")
CONFIG = b"[Service]\nExecStartPre=-/usr/bin/python3 -IB /etc/az-hub-private/https_socket.py\n"


def artifacts(units):
    return ((HELPER, Path(__file__).read_bytes(), 0o600), (units / DROP_IN, CONFIG, 0o644))


def matches(path, data):
    st = path.lstat()
    return (stat.S_ISREG(st.st_mode) and not st.st_uid and not st.st_mode & 0o022
            and path.parent.resolve() == path.parent and path.read_bytes() == data)


def install(units, write):
    """Keep the pre-start helper available across a switch to an older release."""
    drop = units / DROP_IN
    drop.parent.mkdir(mode=0o755, exist_ok=True)
    owner = drop.parent.lstat()
    if not stat.S_ISDIR(owner.st_mode) or owner.st_uid or owner.st_mode & 0o022:
        raise ValueError("Проверьте каталог настроек nginx")
    files = artifacts(units)
    for path, data, _ in files:
        if os.path.lexists(path) and not matches(path, data):
            raise ValueError("Чужой файл " + str(path))
    changed = False
    for path, data, mode in files:
        if not path.exists():
            write(path, data, mode)
            changed = True
    return changed


def cleanup(private, managed):
    folder = private / "web"
    path = folder / "https.sock"
    for parent, mode in ((private, 0o700), (folder, 0o755)):
        st = parent.lstat()
        if st.st_uid or not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != mode:
            return
    original = path.lstat()
    if original.st_uid or not stat.S_ISSOCK(original.st_mode) or original.st_nlink != 1 or not managed():
        return
    # A bound socket may not yet be listening. Never compete with a live bind.
    for row in Path("/proc/net/unix").read_text().splitlines():
        fields = row.split(maxsplit=7)
        if len(fields) == 8 and fields[-1] == str(path):
            return
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.setblocking(False)
        if probe.connect_ex(str(path)) != errno.ECONNREFUSED:
            return
    current = path.lstat()
    if os.path.samestat(original, current) and current.st_ctime_ns == original.st_ctime_ns:
        path.unlink()


def managed_site():
    # Validate the complete site with the installed renderer, including legacy templates.
    sys.path.insert(0, "/opt/antizapret-vless/current")
    import subscription_port as site
    # A power loss can leave the site published before state.json is committed.
    for name in ("state.json", "pending.json"):
        try:
            c = json.loads((Path("/etc/antizapret-vless") / name).read_bytes())
            mode = c.get("shared_443")
            if mode in ("on", "only", "keep"):
                _, body, _, _ = site.current(c)
                if site.unpack(body)[1] == ("on" if mode == "keep" else mode):
                    return True
        except (FileNotFoundError, ValueError, KeyError):
            continue
    return False


if __name__ == "__main__":
    if sys.argv[1:] == ["--pending"] and not Path(__file__).with_name("pending.json").is_file():
        sys.exit(0)
    try:
        cleanup(PRIVATE, managed_site)
    except FileNotFoundError:
        pass
