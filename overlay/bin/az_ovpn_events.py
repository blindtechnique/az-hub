#!/usr/bin/env python3
"""Opt-in OpenVPN disconnect accounting. No edits to AntiZapret or its hooks."""
import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time


STATE = Path("/var/lib/az-hub-ovpn")
SYSTEM = Path("/etc/systemd/system")
SERVER = Path("/etc/openvpn/server")
TUNNELS = ("antizapret-tcp", "antizapret-udp", "vpn-tcp", "vpn-udp")
FIELDS = ("dev", "common_name", "tls_serial_hex_0", "trusted_ip", "trusted_ip6", "trusted_port",
          "time_unix", "time_duration", "bytes_received", "bytes_sent")
ALIAS = "/run/az-hub-ovpn-original"
OUT = "/run/az-hub-ovpn-out"


def wrapper():
    # OpenVPN waits for this hook. No database access, locks, network or Python here.
    args = " ".join('"${' + key + ':-}"' for key in FIELDS)
    return f"""#!/bin/bash
(
    umask 077
    cd {OUT} || exit 1
    [[ -w . ]] || exit 0
    pending=(.new.*)
    (( ${{#pending[@]}} < 4096 )) || exit 1
    tmp=$(/usr/bin/mktemp .new.XXXXXXXXXXXX) || exit 1
    printf '%s\\0' {args} > "$tmp" && /usr/bin/mv -T -- "$tmp" "$tmp.done"
) || echo "AZ Hub: OpenVPN disconnect not queued" >&2
exec {ALIAS}/client-disconnect.sh "$@"
"""


def settings(tunnel):
    # A non-recursive alias sees the real scripts directory, not the overlaid file.
    return f"""# Managed by AZ Hub. Applies at the next start of this instance.
[Service]
BindReadOnlyPaths={SERVER}/scripts:{ALIAS}:norbind
BindPaths=-{STATE}/{tunnel}:{OUT}
BindReadOnlyPaths=-{STATE}/disconnect:{SERVER}/scripts/client-disconnect.sh
"""


def dropin(tunnel):
    return SYSTEM / f"openvpn-server@{tunnel}.service.d" / "90-az-hub-events.conf"


def supported(tunnel):
    conf = SERVER / (tunnel + ".conf")
    script = SERVER / "scripts/client-disconnect.sh"
    if (not conf.is_file() or script.parent.is_symlink() or script.is_symlink()
            or not script.is_file() or not os.access(script, os.X_OK)):
        return False
    directives = {}
    for line in conf.read_text().splitlines():
        parts = line.split()
        if parts:
            directives.setdefault(parts[0], []).append(parts[1:])
    return (not directives.keys() & {"config", "chroot"}
            and all(directives.get(key) == [[value]] for key, value in {
                "dev": tunnel, "cd": str(SERVER), "user": "nobody",
                "client-disconnect": "scripts/client-disconnect.sh"}.items()))


def configure(enable):
    import pwd
    if STATE.is_symlink() or (STATE.exists() and (
            not STATE.is_dir() or STATE.stat().st_uid != 0 or STATE.stat().st_mode & 0o077)):
        raise ValueError(f"Проверьте владельца и права {STATE}")
    targets = []
    for tunnel in TUNNELS:
        path = dropin(tunnel)
        if path.parent.is_symlink() or path.is_symlink() or (
                path.exists() and path.read_text() != settings(tunnel)):
            raise ValueError(f"Чужая настройка {path}")
        if enable and supported(tunnel):
            targets.append(tunnel)
        elif enable and path.exists():
            raise ValueError(f"Изменилась конфигурация {tunnel}. Сначала отключите сбор событий.")
        elif not enable and path.exists():
            targets.append(tunnel)
    if not enable:
        for tunnel in targets:
            # A running service keeps its mount until it stops. Close that queue now.
            folder = STATE / tunnel
            if not folder.is_symlink() and folder.is_dir():
                folder.chmod(0o500)
            dropin(tunnel).unlink()
        return targets
    if not targets:
        raise ValueError("Нет совместимых конфигураций OpenVPN AntiZapret")
    STATE.mkdir(mode=0o700, exist_ok=True)
    hook = STATE / "disconnect"
    if hook.is_symlink() or (hook.exists() and hook.read_text() != wrapper()):
        raise ValueError(f"Чужой обработчик {hook}")
    if not hook.exists():
        with tempfile.NamedTemporaryFile(dir=STATE, delete=False) as tmp:
            tmp.write(wrapper().encode())
            os.fchmod(tmp.fileno(), 0o755)
        os.replace(tmp.name, hook)
    if not os.access(hook, os.X_OK):
        raise ValueError(f"Запуск из {STATE} запрещён")
    uid = pwd.getpwnam("nobody").pw_uid
    created = []
    try:
        for tunnel in targets:
            folder = STATE / tunnel
            if not folder.exists():
                folder.mkdir(mode=0o700)
                os.chown(folder, uid, -1)
            if folder.is_symlink() or not folder.is_dir() or folder.stat().st_uid != uid or folder.stat().st_mode & 0o077:
                raise ValueError(f"Проверьте каталог {folder}")
            folder.chmod(0o700)
            path = dropin(tunnel)
            if not path.exists():
                path.parent.mkdir(exist_ok=True)
                with path.open("x") as f:
                    created.append(path)
                    f.write(settings(tunnel))
    except Exception:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    return targets


def pending(*, audit=False):
    """Audit the whole spool without cleanup, or drain one bounded batch per tunnel."""
    for tunnel in TUNNELS:
        folder = STATE / tunnel
        if audit and (folder.is_symlink() or (folder.exists() and not folder.is_dir())):
            raise ValueError("Проверьте каталог событий OpenVPN")
        if not folder.is_dir() or folder.is_symlink():
            continue
        count = 0
        with os.scandir(folder) as files:
            for item in files:
                if not re.fullmatch(r"\.new\.[a-zA-Z0-9]{12}(?:\.done)?", item.name):
                    continue
                path = Path(item.path)
                try:
                    info = item.stat(follow_symlinks=False)
                    if not item.name.endswith(".done"):
                        if audit:
                            raise ValueError("Не завершена запись события OpenVPN")
                        if info.st_mtime < time.time() - 86400:
                            path.unlink(missing_ok=True)
                        continue
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 8192:
                        raise ValueError
                    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as f:
                        if not os.path.samestat(info, os.fstat(f.fileno())):
                            continue
                        data = f.read(8193)
                    if not data.endswith(b"\0") or len(data) > 8192:
                        raise ValueError
                    event = dict(zip(FIELDS, data[:-1].decode("ascii").split("\0"), strict=True))
                    if event["dev"] != tunnel:
                        raise ValueError
                except FileNotFoundError:
                    continue
                except ValueError:
                    if audit:
                        raise
                    print(f"AZ Hub: invalid disconnect record for {tunnel}", file=sys.stderr)
                    if not item.is_dir(follow_symlinks=False):
                        path.unlink(missing_ok=True)
                    continue
                yield path, event
                count += 1
                if not audit and count >= 128:
                    break


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("enable", "disable", "status"))
    action = parser.parse_args(argv).action
    if action != "status":
        if os.geteuid():
            parser.error("Нужны права root")
        try:
            configure(action == "enable")
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        print("Настройки вступят в силу при следующем запуске OpenVPN. Службы не перезапускались.")
    for tunnel in TUNNELS:
        path = dropin(tunnel)
        configured = path.is_file() and path.read_text() == settings(tunnel)
        pid = subprocess.check_output(["systemctl", "show", f"openvpn-server@{tunnel}.service",
                                       "-p", "MainPID", "--value"], text=True).strip()
        try:
            active = pid != "0" and (Path("/proc") / pid / "root" / str(SERVER).lstrip("/")
                                      / "scripts/client-disconnect.sh").samefile(STATE / "disconnect")
        except OSError:
            active = False
        status = "обработчик активен" if active and configured else "сбор не запущен"
        print(tunnel, "настроено" if configured else "выключено", "·", status)


if __name__ == "__main__":
    main()
