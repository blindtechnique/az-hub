"""Install and validate access services, drop-ins and the two quota timers."""
from collections.abc import Callable
import hashlib
import os
from pathlib import Path
import re
import tempfile

UNIT = "az-hub-access"


def timer_units() -> dict[str, str]:
    return {
        "boot.service": """[Unit]
Description=AZ Hub temporary WG speed guard
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target az-hub-access.service
Wants=network-pre.target
ConditionPathExists=/opt/antizapret-awg/client-registry.json
ConditionPathExists=/etc/systemd/system/timers.target.wants/az-hub-access.timer
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB /opt/antizapret-awg/az_clients.py speed-boot
UMask=0077
TimeoutStartSec=10
[Install]
WantedBy=multi-user.target
""",
        "service": """[Unit]
Description=AZ Hub client access
After=local-fs.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB /opt/antizapret-awg/az_clients.py access-sync
UMask=0077
TimeoutStartSec=90
""",
        "timer": """[Unit]
Description=AZ Hub client access checks
[Timer]
OnBootSec=2s
OnUnitInactiveSec=10s
AccuracySec=1s
[Install]
WantedBy=timers.target
""",
        "quota.timer": """[Unit]
Description=AZ Hub single early quota check
Requisite=az-hub-access.timer
After=az-hub-access.timer
PartOf=az-hub-access.timer
[Timer]
Unit=az-hub-access.service
OnActiveSec=5s
AccuracySec=100ms
RemainAfterElapse=no
"""}


def code_policy(paths: bytes, *, boot: bool = False) -> bytes:
    # The script manifest can change between releases. Detect local edits
    # before replacing an older generated policy, including edits to the list.
    digest = hashlib.sha256(paths).hexdigest().encode()
    # Let the existing isolated helpers collect VLESS and OpenVPN counters.
    # Direct namespace entry no longer works without CAP_SYS_ADMIN.
    return (b"# Managed by AZ Hub access " + digest
            + b"\n[Service]\nCapabilityBoundingSet=~CAP_SYS_ADMIN\n"
            + b"Environment=AZ_HUB_RESTRICTED_WORKER=access\n" + paths + b"\n"
            + (b"[Unit]\nConditionPathExists=\nConditionPathExists=/var/lib/az-hub/state/client-registry.json\n"
               b"ConditionPathExists=/etc/systemd/system/timers.target.wants/az-hub-access.timer\n"
               if boot else b""))


def existing_policy(path: Path) -> bytes | None:
    if not path.is_symlink():
        if not path.exists():
            return None
        if path.is_file():
            data = path.read_bytes()
            lines = data.splitlines()
            script = rb"-/opt/antizapret-awg/\w[\w.-]*"
            if data == code_policy(b"ReadOnlyPaths=/opt/antizapret-awg", boot=".boot." in path.parent.name):
                return data
            if (len(lines) == 5 and data == code_policy(lines[-1])
                    and re.fullmatch(rb"ReadOnlyPaths=" + script + rb"(?: " + script + rb")*", lines[-1])):
                return data
    raise ValueError("Конфликт настройки службы " + str(path))


def code_dropins(directory: Path) -> dict[Path, bytes]:
    # Older releases compare the unit bodies byte for byte, including during
    # recovery. Keep the new mount policy separate from those definitions.
    import az_job_limits
    paths = az_job_limits.code_paths().encode()
    result = {}
    for ext in ("service", "boot.service"):
        folder = directory / f"{UNIT}.{ext}.d"
        if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
            raise ValueError("Конфликт каталога службы " + folder.name)
        result[folder / "50-az-hub-code.conf"] = code_policy(paths, boot=ext == "boot.service" and paths == b"ReadOnlyPaths=/opt/antizapret-awg")
    return result


def timer_edits(directory: Path) -> list[tuple[Path, bytes, int]]:
    edits = [(path, body, 0o644) for path, body in code_dropins(directory).items()
             if existing_policy(path) != body]
    for ext, body in timer_units().items():
        path = directory / f"{UNIT}.{ext}"
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.read_bytes() != body.encode())):
            raise ValueError("Конфликт службы " + str(path))
        if not path.exists():
            edits.append((path, body.encode(), 0o644))
    # Validate both services before creating anything. The unprivileged
    # /etc view of the limits worker must not require even a mkdir on retry.
    for path, _, _ in edits:
        if path.parent != directory and not path.parent.exists():
            path.parent.mkdir(mode=0o755, exist_ok=True)
    return edits


def install_timer(directory: Path, run: Callable[..., str]) -> None:
    edits = timer_edits(directory)
    for path, data, mode in edits:
        # Publish only complete definitions without replacing foreign files.
        with tempfile.TemporaryDirectory(dir=path.parent, prefix=".az-hub-access-") as tmp:
            source = Path(tmp) / "new"
            source.write_bytes(data)
            source.chmod(mode)
            if path.parent != directory and existing_policy(path) is not None:
                os.replace(source, path)
            else:
                os.link(source, path)
    if not edits:
        try:
            run("systemctl", "is-enabled", UNIT + ".boot.service")
            run("systemctl", "is-enabled", UNIT + ".timer")
            run("systemctl", "is-active", UNIT + ".timer")
            return
        except ValueError:
            pass
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", UNIT + ".boot.service")
    run("systemctl", "enable", "--now", UNIT + ".timer")
