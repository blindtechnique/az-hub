"""Fixed systemd profiles for privileged protocol jobs and expired cards."""

import hashlib
import json
import os
from pathlib import Path


class Revoked(PermissionError):
    """Stop at a safe boundary without killing package managers or rollback."""


def delegation(actor: int, epoch: list[int]) -> str:
    """Bind a detached job to the exact ACL generation approved by the socket."""
    return f"{actor}:" + hashlib.sha256(json.dumps(epoch).encode()).hexdigest()


def check_manager(root: Path = Path("/")) -> None:
    """Direct root CLI jobs have no delegation. Never accept a malformed one."""
    ticket = os.environ.get("AZ_HUB_JOB_ROLE")
    if ticket is None:
        return
    from az_bot_components import manager
    try:
        actor = int(ticket.partition(":")[0])
        if 0 < actor < 2**52 and ticket == delegation(actor, manager(root, actor)):
            return
    except (OSError, ValueError):
        pass
    raise Revoked("Права изменились. Запросите новый план.")


# Names relative to CAP_. No request data is interpolated into a property.
_FILES = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID")
_NETWORK = (*_FILES, "NET_ADMIN", "NET_RAW", "SETUID", "SETGID", "KILL")
_PROFILES = {
    # doall updates routes and sets, and can restart installed services.
    "refresh": _NETWORK,
    "awg": _NETWORK,
    "dco": _FILES,
    # The stock OpenVPN patch builds and installs packages via apt/dpkg.
    "patch": (*_FILES, "SETUID", "SETGID", "SETFCAP", "SETPCAP", "KILL",
              "SYS_CHROOT", "MKNOD", "AUDIT_WRITE", "SYS_RESOURCE"),
    # VLESS operations may enter the Xray network namespace.
    "vless": (*_NETWORK, "SYS_ADMIN", "NET_BIND_SERVICE"),
    "prune": (*_NETWORK, "SYS_ADMIN"),
}


def properties(operation: str) -> list[str]:
    if operation not in _PROFILES:
        raise ValueError("Unknown privileged operation")
    caps = _PROFILES[operation]
    settings = [
        "UMask=0077", "NoNewPrivileges=yes", "PrivateTmp=yes", "LimitCORE=0",
        "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectClock=yes",
        "LockPersonality=yes", "InaccessiblePaths=-/root/.ssh -/root/.gnupg -/root/.aws",
        "CapabilityBoundingSet=" + " ".join("CAP_" + c for c in caps),
        "RestrictNamespaces=" + ("mnt net" if "SYS_ADMIN" in caps else "yes"),
    ]
    if operation in ("dco", "refresh", "awg"):
        settings.extend(("RestrictSUIDSGID=yes", "ProtectControlGroups=yes"))
    if operation == "dco":
        settings.extend(("ProtectSystem=strict", "ReadWritePaths=/etc/openvpn/server",
                         "LogsDirectory=az-hub-dco", "LogsDirectoryMode=0700",
                         "ProtectKernelTunables=yes"))
    return ["--property=" + p for p in settings]


def refresh_lists(root: Path = Path("/")) -> None:
    """Called under the component lock. Match the stock doall service umask."""
    import stat
    base = root / "root/antizapret"
    target = root / "etc/knot-resolver"
    # cp preserves restrictive source modes. Repair only known generated
    # files left 0600 by old jobs. Never touch links, other zones or secrets.
    for stem in ("deny", "deny2", "deny3", "proxy", "warp", "warp2"):
        result = base / "result" / (stem + ".rpz")
        if result.parent.is_symlink() or target.is_symlink():
            continue
        try:
            src = os.open(result, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        except FileNotFoundError:
            continue
        with os.fdopen(src, "rb") as generated:
            info = os.fstat(src)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                continue
            if stat.S_IMODE(info.st_mode) == 0o600:
                os.fchmod(src, 0o644)
            try:
                fd = os.open(target / result.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            except FileNotFoundError:
                continue
            with os.fdopen(fd, "rb") as zone:
                st = os.fstat(fd)
                if (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
                        and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size == info.st_size
                        and all(zone.read(len(chunk)) == chunk for chunk in iter(lambda: generated.read(65536), b""))):
                    os.fchmod(fd, 0o644)
    os.umask(0o022)
    os.execv("/bin/bash", ["bash", str(base / "doall.sh")])


def patch_script(source: str, choice: str) -> tuple[str, str]:
    """Map persistent menu IDs to the installed AntiZapret UDP patch interface."""
    if choice not in ("0", "1", "2"):
        raise ValueError("Invalid OpenVPN patch selection")
    # Keep old Telegram callbacks meaningful. Never send an unknown number
    # to a non-interactive bash script (some versions loop forever at EOF).
    if '^[1-4]$' in source and '1) None' in source and '3) Strong' in source and '4) Error-Free' in source:
        number = {"0": "1", "1": "3", "2": "4"}[choice]
    elif '^[0-2]$' in source:
        number = choice
    else:
        raise ValueError("Неизвестная версия скрипта патча OpenVPN. Проверьте AntiZapret.")

    # Use a private copy. System-wide maintenance can remove kernel headers
    # and break dpkg under ProtectKernelModules. Keep only the dependency
    # transaction, and refuse unexpected package commands.
    skip = {
        "dpkg --configure -a --force-confdef --force-confold",
        "apt-get install -f -y",
        "apt-get dist-upgrade -y --fix-missing -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold",
        "apt-get autoremove --purge -y",
        "apt-get clean",
    }
    lines = []
    for line in source.splitlines():
        command = line.strip()
        if command in skip:
            line = ":"
        elif command.startswith("apt-get install -y openvpn"):
            line = line.replace("apt-get install", "apt-get --no-remove install", 1)
        elif command.startswith(("apt-get ", "apt ", "dpkg ")) and command != "apt-get update":
            raise ValueError("Неизвестная операция с пакетами в патче OpenVPN.")
        lines.append(line)
    return "\n".join(lines) + "\n", number


def run_patch(choice: str) -> int:
    import subprocess
    import tempfile
    path = Path("/root/antizapret/patch-openvpn.sh")
    script, number = patch_script(path.read_text(), choice)
    with tempfile.TemporaryDirectory(prefix="az-openvpn-") as directory:
        copy = Path(directory) / path.name
        copy.write_text(script)
        return subprocess.run(["/bin/bash", str(copy), number], stdin=subprocess.DEVNULL).returncode


if __name__ == "__main__":
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    check_manager()
    if sys.argv[1:] == ["--refresh-lists"]:
        refresh_lists()
    if len(sys.argv) == 3 and sys.argv[1] == "--openvpn-patch":
        sys.exit(run_patch(sys.argv[2]))
