"""Read-only status for the four AntiZapret OpenVPN instances."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import az_calls_linux as linux

UNKNOWN = "не подтверждён"
ERRORS = (OSError, ValueError, subprocess.SubprocessError, KeyError, ImportError)
MODES = {"0": "Strong", "1": "Error-Free", "random()&1": "Random"}


def regular(path: Path, limit: int) -> bool:
    return path.is_file() and path.resolve() == path and 0 < path.stat().st_size <= limit


def patch_mode(root: Path, program: str) -> str:
    """A saved setup choice or a leftover build directory is not runtime evidence."""
    if program not in ("/usr/local/sbin/openvpn", "/usr/sbin/openvpn"):
        return UNKNOWN
    binary = root / program[1:]
    if not regular(binary, 32 << 20):
        return UNKNOWN
    if program == "/usr/sbin/openvpn":
        # Debian's package inventory distinguishes stock from a replaced binary.
        sums = root / "var/lib/dpkg/info/openvpn.md5sums"
        if regular(sums, 2 << 20):
            expected = re.findall(r"^([0-9a-f]{32}) +usr/sbin/openvpn$", sums.read_text(), re.M)
            if expected == [hashlib.md5(binary.read_bytes(), usedforsecurity=False).hexdigest()]:
                return "выкл."
        return UNKNOWN
    source = root / "usr/local/src/openvpn/src/openvpn"
    header = source / "socket.h"
    if not regular(header, 1 << 20):
        return UNKNOWN
    choices = re.findall(r"^\s*_Bool\s+error_free\s*=\s*([^;\n]+);", header.read_text(), re.M)
    if len(choices) != 1:
        return UNKNOWN
    mode = MODES.get("".join(choices[0].split()), UNKNOWN)
    for build in (source / "openvpn", source / ".libs/openvpn"):
        if (regular(build, 32 << 20) and header.stat().st_mtime_ns <= build.stat().st_mtime_ns
                and build.stat().st_size == binary.stat().st_size and build.read_bytes() == binary.read_bytes()):
            return mode
    return UNKNOWN


def instance(root: Path, dev: str, modes: dict[str, str]) -> str:
    udp = dev.endswith("-udp")
    dco = patch = UNKNOWN
    if root == Path("/"):
        try:
            state = linux.properties(linux.UNITS[dev][1])
            if state["ActiveState"] in ("inactive", "failed"):
                return "остановлен" if state["ActiveState"] == "inactive" else "ошибка службы"
            if state["ActiveState"] != "active" or int(state["MainPID"]) <= 1:
                return "служба меняет состояние"
            pid = state["MainPID"]
            try:
                enabled, _ = linux.dco_status(dev)
                dco = "вкл." if enabled else "выкл."
            except ERRORS:
                dco = UNKNOWN
            if udp:
                try:
                    path = linux.executable(pid, stock_openvpn=dev)
                    if path not in modes:
                        modes[path] = patch_mode(root, path)
                    patch = modes[path]
                except ERRORS:
                    patch = UNKNOWN
            latest = linux.properties(linux.UNITS[dev][1])
            if latest["MainPID"] != pid or latest["ActiveState"] != "active":
                return "служба меняет состояние"
        except ERRORS:
            return "состояние службы не подтверждено"
    return f"DCO {dco} · патч " + (patch if udp else "не применяется")


def snapshot(root: Path) -> dict[str, str | bool]:
    rows = []
    modes: dict[str, str] = {}
    for proto in ("udp", "tcp"):
        for prefix, label in (("antizapret", "AntiZapret"), ("vpn", "VPN")):
            dev = prefix + "-" + proto
            if ((root / "etc/openvpn/server" / (dev + ".conf")).is_file()
                    or (root / "run/openvpn-server" / (dev + ".sock")).is_socket()):
                rows.append(f"{label} {proto.upper()} · {instance(root, dev, modes)}")
    if not rows:
        rows.append("Состояние OpenVPN не подтверждено.")
    managed = linux.dco_managed(root)
    if managed:
        rows.append("Ручная смена DCO заблокирована. Проверьте «Звонки WhatsApp».")
    return dict(text="\n".join(rows), calls_guard=managed)


if __name__ == "__main__":
    print(json.dumps(snapshot(Path("/")), ensure_ascii=False))
