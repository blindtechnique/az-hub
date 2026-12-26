"""Fixed systemd profiles for privileged protocol jobs and expired cards."""

import hashlib
import json
import os
import re
from pathlib import Path


def code_paths() -> str:
    return "ReadOnlyPaths=/opt/antizapret-awg"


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
    "warp-reconnect": (),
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
    if operation == "warp-reconnect":
        # Atomic replacement needs the parent directory. Bind the installed
        # scripts and provenance file read-only, even for this short root job.
        fixed = (".az-hub-managed", "setup.sh", "config", "client", "download", "result",
                 "doall.sh", "parse.sh", "update.sh", "client.sh", "proxy.py", "watchdog.sh",
                 "up.sh", "down.sh", "custom-update.sh", "custom-parse.sh", "custom-doall.sh",
                 "custom-up.sh", "custom-down.sh")
        settings.extend(("RestrictSUIDSGID=yes", "ProtectControlGroups=yes", "ProtectSystem=strict",
                         "ReadWritePaths=/root/antizapret /run/az-hub-components.lock",
                         "RestrictAddressFamilies=AF_UNIX",
                         "IPAddressDeny=any", "ProtectKernelTunables=yes", "PrivateDevices=yes",
                         "RuntimeMaxSec=35", "ReadOnlyPaths=" + " ".join("-/root/antizapret/" + k for k in fixed)))
    elif operation == "dco":
        settings.extend(("ProtectSystem=strict", "ReadWritePaths=/etc/openvpn/server",
                         "LogsDirectory=az-hub-dco", "LogsDirectoryMode=0700",
                         "ProtectKernelTunables=yes"))
    else:
        settings.append(code_paths())
    return ["--property=" + p for p in settings]


# The socket readers must not be able to enter a namespace themselves. Only
# the fixed CLI subprocess gets the permissions needed by ip netns exec.
_JOB_CAPS = {
    # OpenVPN creates 0600 records inside nobody's 0700 queue. Do not
    # grant a persistent DAC bypass to stats, access or the bot workers.
    "ovpn-finals": ("DAC_OVERRIDE",),
    "counters": ("SYS_ADMIN",),
    "speed": ("SYS_ADMIN", "NET_ADMIN"),
    "vless-edit": ("SYS_ADMIN", "NET_ADMIN", "NET_RAW"),
    "diagnose": ("SYS_ADMIN", "NET_ADMIN", "NET_RAW", "DAC_READ_SEARCH"),
    "restore": (*_FILES, "SETUID", "SETGID", "NET_ADMIN", "NET_RAW", "SYS_ADMIN"),
}
_JOB_WRITE = {
    "ovpn-finals": "/var/lib/az-hub/state /var/lib/az-hub-ovpn",
    "counters": "/var/lib/az-hub/state -/run/az-vless.lock",
    "speed": "/run",
    "vless-edit": "/var/lib/az-hub/state /run -/etc/antizapret-vless -/var/lib/az-hub-hwid",
    "diagnose": "/run -/etc/amnezia/amneziawg -/root/antizapret/client -/var/lib/az-hub/state",
    "restore": "/var/lib/az-hub/state /run /var/backups -/etc/az-hub -/etc/antizapret-vless "
               "-/etc/amnezia/amneziawg -/etc/openvpn -/root/antizapret/client -/var/lib/az-hub-hwid",
}


def _needs_hwid_header() -> bool:
    directory = Path("/etc/az-subscription/guard")
    if not (directory.parent / "base").is_file() or (directory / "hub-device.conf").is_file():
        return False
    if directory.resolve() != directory:
        raise ValueError("Проверьте каталог настроек подписки")
    return True


def _isolated(job: str, timeout: int, *, hwid: bool = False) -> list[str]:
    caps = _JOB_CAPS[job]
    spool = job == "ovpn-finals"
    header = hwid and _needs_hwid_header()
    if header:
        caps = (*caps, "NET_BIND_SERVICE")
    settings = [
        "Type=exec", "NoNewPrivileges=yes", "PrivateTmp=yes", "LimitCORE=0", "UMask=0077",
        "CapabilityBoundingSet=" + " ".join("CAP_" + c for c in caps),
        "RestrictNamespaces=yes" if spool else "RestrictNamespaces=mnt net",
        "RestrictAddressFamilies=AF_UNIX" if spool else "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6",
        "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
        "ProtectClock=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes",
        "ProtectHome=yes" if spool else "ProtectHome=read-only", "ProtectSystem=strict", "ReadWritePaths=" + _JOB_WRITE[job],
        "ReadOnlyPaths=/run/systemd -/run/udev -/run/dbus",
        "InaccessiblePaths=-/root/.ssh -/root/.gnupg -/root/.aws -/etc/shadow -/etc/gshadow -/run/credentials"
        + (" -/var/lib/az-hub/state/bot.env -/etc/az-hub" if spool else ""),
        "SystemCallFilter=~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap"
        + (" @mount" if spool else ""),
        "SystemCallErrorNumber=EPERM", "TasksMax=96", "MemoryMax=512M", f"RuntimeMaxSec={timeout}",
    ]
    if header:
        # The first HWID binding adds one nginx include. nginx -t opens logs
        # and tests port 443. Give the check private logs, not DAC_OVERRIDE.
        # ConfigurationDirectory can reset the mode of an existing directory.
        if Path("/etc/az-subscription/guard").is_dir():
            settings.append("ReadWritePaths=/etc/az-subscription/guard")
        else:
            settings.extend(("ConfigurationDirectory=az-subscription/guard", "ConfigurationDirectoryMode=0700"))
        settings.append("TemporaryFileSystem=/var/log/nginx:rw,size=4M,mode=0755")
    if job == "diagnose":
        settings.extend(("ProtectKernelTunables=yes",
                         "BindReadOnlyPaths=-/usr/lib/modules:/run/az-hub-bot-ipc/kmod/lib/modules"))
    if job != "speed":
        settings.append(code_paths())
    if spool:
        settings.extend(("ProtectKernelTunables=yes", "PrivateDevices=yes", "IPAddressDeny=any"))
    if job in ("counters", "speed"):
        settings.extend(("ProtectKernelTunables=yes", "IPAddressDeny=any", "IPAddressAllow=localhost"))
    return ["/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--pipe",
            "--description=AZ Hub " + job, *("--property=" + p for p in settings)]


def ovpn_finals_command(*, checkpoint: bool) -> list[str]:
    """Fixed one-shot under the caller's snapshot lock. No user paths or event data."""
    code = ("import sys; sys.path.insert(0, '/opt/antizapret-awg'); import awg_stats; "
            "print(awg_stats.collect_ovpn_finals(checkpoint=len(sys.argv)>1))")
    return [*_isolated("ovpn-finals", 7), "--", "/usr/bin/python3", "-IBc", code,
            *(["--checkpoint"] if checkpoint else [])]


def vless_addresses() -> list[str]:
    """PID 1 joins the fixed namespace. The read-only query needs no capabilities."""
    query = ["-j", "-4", "addr", "show", "dev", "azvl-peer"]
    if not os.environ.get("AZ_HUB_RESTRICTED_WORKER"):
        return ["ip", "-n", "az-vless", *query]
    settings = (
        "NetworkNamespacePath=/run/netns/az-vless", "User=nobody", "CapabilityBoundingSet=",
        "NoNewPrivileges=yes", "RestrictNamespaces=yes", "ProtectSystem=strict", "ProtectHome=yes",
        "PrivateDevices=yes", "PrivateTmp=yes", "ProtectKernelModules=yes", "ProtectKernelTunables=yes",
        "ProtectControlGroups=yes", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET",
        "IPAddressDeny=any", "RuntimeMaxSec=2", "TasksMax=8", "MemoryMax=32M", "LimitCORE=0",
    )
    return ["/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--pipe",
            "--description=AZ Hub VLESS addresses", *("--property=" + p for p in settings),
            "--", "/usr/sbin/ip", *query]


def vless_command(args: list[str], *, quota: bool = False) -> list[str]:
    """Keep local CLI calls unchanged. Never interpolate operation data into systemd properties."""
    command = ["/usr/local/bin/az-vless", *args]
    if not os.environ.get("AZ_HUB_RESTRICTED_WORKER"):
        return command
    if args in (["stats", "--record"], ["observe"]):
        prefix = _isolated("counters", 10)
        if quota:
            prefix.append("--setenv=AZ_QUOTA_SNAPSHOT=1")
    elif args[:1] == ["speed-prepare"]:
        if not 1 <= len(args[1:]) <= 252 or not all(re.fullmatch("[0-9a-f]{64}", ref) for ref in args[1:]):
            raise ValueError("Invalid VLESS speed profiles")
        prefix = _isolated("speed", 16)
    elif args[:1] == ["--device-key"] and args[2:3] in (["add"], ["delete"], ["device-binding"]):
        prefix = _isolated("vless-edit", 95, hwid=args[2] == "device-binding" and args[-1] in ("bind", "reset"))
    elif args[:1] == ["confirm"] or args[:2] in (["prepare", "quota"], ["prepare", "reset-quota"]):
        prefix = _isolated("vless-edit", 55)
    else:
        return command
    return [*prefix, "--", *command]


def doctor_command(args: list[str]) -> list[str]:
    if args[:1] != ["/usr/local/bin/awg-doctor"]:
        raise ValueError("Invalid diagnostics command")
    return [*_isolated("diagnose", 235), "--setenv=AZ_DOCTOR_ISOLATED=1", "--", *args]


def restore_command(path: Path) -> list[str]:
    # No uploaded path or password from Telegram is used to select the program.
    pattern = (r"/run/az-hub/az-recovery-[a-z0-9_]+/(?:open-hub/plain|hub\.tar\.gz)"
               r"|/var/backups/az-hub/\.resume-[1-9][0-9]*\.tar\.gz")
    if not re.fullmatch(pattern, str(path)) or path.resolve() != path:
        raise ValueError("Invalid recovery path")
    return [*_isolated("restore", 895, hwid=True), "--setenv=AZ_HUB_JOB_ROLE", "--",
            "/usr/bin/python3", "-IB", "/opt/antizapret-awg/components.pyz",
            "hub-backup", "restore", str(path), "--apply"]


def list_outcome(code: int, output: bytes) -> dict[str, bool]:
    # Do not expose command output, source URLs or file contents through IPC.
    result = {"ok": code == 0}
    if code == 0 and b"AZ_LIST_CACHED:" in output:
        result["cached"] = True
    if code and b"AZ_LIST_FAILED:" in output:
        result["download_failed"] = True
    if code and b"AZ_RPZ_FAILED:" in output:
        result["dns_failed"] = True
        if "AZ_RPZ: проверьте откат ".encode() in output:
            result["dns_rollback_failed"] = True
    return result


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
