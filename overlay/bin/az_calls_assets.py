"""Pinned optional linux-amd64 assets. Never accept a path or a digest over IPC."""
import hashlib
import os
from pathlib import Path
import stat
import tempfile

PACK = "opt/az-hub-whatsapp/v1"
UDP21_PACK = "opt/az-hub-whatsapp/udp21"
UDP21_HASHES = {
    "ovpn-14-udp21.ko": "499f26395ed923470a06a23c01f41161a1bfa092bc0b84c1186b2b83960c1cb0",
    "ovpn-13-udp21.ko": "50d8015d1f0e522920f7d5258f32853e28cc6415ee96420b1d2050925117659e",
}
XRAY = "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"
HASHES = {
    "xray_start.py": "e7dcbda2d1984b954ecccac062dcc53dd5878c3cb04c0407aca01c20490dc318",
    "wg": "0295f525d36981bf8ff63eb6a7fb210b800565abaac5278444e20ab89fc5b7ea",
    "wg-vpn": "2480a8e31e5c1765e803aa75ada0b8d8d37d5206fe1208993e35b19e50dedadf",
    "amneziawg-go": "af33a5b82eb1458082d1c0a6e4b2cf26816e4fee4e7a5a6da8187aea9d8ebefc",
    "xray": "770fb688804caa6d741e8fa9a7330b4c45c6c4698e5bbd6aff3a0b7681c4837f",
    "ovpn-14.ko": "df121ef1b669fce80c6e307fece30d53857ac14027e9838f571a11e71ba246d5",
    "ovpn-13.ko": "95469cca88165eb8396bd3c85ad24d54f9749963a1dedbe8466a12dc11df9fb8",
    "wg.py": "5e58cb3429eed7a8c14bfc349071e3df89f1dc8836b627d0c9c8e4427d72de7a",
    "wg-vpn.py": "3792362bf412bc1383cf9a982390203a607b8cd78e043bd9d582643d30064abc",
    "awg2.py": "fd20a2e7e63aa74c97ba69ab6ef8d672acc1f5c7520e46cfcf874e845b158d42",
    "LICENSE.awg": "1bf7c3f86d8e904aebfb8fb56b101f0327677df98353e4e0440457ee9355fedf",
    "LICENSE.xray": "2684de17300e0a434686f1ec7f8af6045207a4b457a3fe04b2b9ce655e7c5d50",
    "NOTICES.txt": "ea524f22fe001e6857302cc4f0728d7916fae1046c08d07ad90822206ac75975",
}

# Only these two pinned pre-fix scripts may be replaced during explicit preparation.
PREVIOUS_WG = {
    "wg.py": "86862b76a78093ad4263cc905a9a89571f7efa15a35705784077e86201f31ee9",
    "wg-vpn.py": "381404501660a77dc227959ef21a7a302a9496aa20fdf95bb0137b371ff995ef",
}


def list_update_busy(command, *, notify=None):
    """Shared by the manager and both standalone WG controllers."""
    data = command("systemctl", "show", "antizapret-update.service",
                   "--property=ActiveState,SubState,MainPID,ControlPID")
    state = dict(line.split("=", 1) for line in data.splitlines() if "=" in line)
    active = state.get("ActiveState")
    pids = (state.get("MainPID", ""), state.get("ControlPID", ""))
    if pids != ("0", "0"):
        # Only a confirmed live job can extend a Type=notify worker's start.
        if (notify is not None and active in ("activating", "active", "reloading", "deactivating")
                and any(pid.isdecimal() and int(pid) > 0 for pid in pids)):
            notify("EXTEND_TIMEOUT_USEC=90000000\nSTATUS=Waiting for AntiZapret lists")
        return True
    # A failed oneshot can wait an hour for RestartSec while still 'activating'.
    # Never treat start-pre, start, stop, reload or an unknown state as idle.
    return active not in ("inactive", "failed") and not (
        active == "activating" and state.get("SubState") == "auto-restart")


def wait_for_lists(command, notify, clock):
    # Keep kernel WG running without holding any client locks. The updater
    # has a one-hour timeout. Most failures enter retry delay within a second.
    start = clock.monotonic()
    while list_update_busy(command, notify=notify):
        elapsed = clock.monotonic() - start
        if elapsed >= 3600:
            raise TimeoutError("AntiZapret lists still busy")
        clock.sleep(.25 if elapsed < 1 else 2)


def trusted_path(path, directory=False):
    st = path.lstat()
    if (st.st_uid != os.geteuid() or st.st_mode & 0o022 or
            not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))):
        raise ValueError("Небезопасный путь компонента звонков.")


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(folder, *, trusted=True, hashes=HASHES, bundle=False, upgrade_wg=False):
    if trusted:
        trusted_path(folder.parent, True)
        trusted_path(folder, True)
    names = set(hashes)
    if bundle and os.path.lexists(folder / "udp21"):
        names.add("udp21")
        verify(folder / "udp21", trusted=trusted, hashes=UDP21_HASHES)
    if folder.is_symlink() or set(p.name for p in folder.iterdir()) != names:
        raise ValueError("Проверьте состав пакета звонков.")
    outdated = []
    for name, digest in hashes.items():
        p = folder / name
        if trusted:
            trusted_path(p)
        if p.is_symlink() or not p.is_file():
            raise ValueError("Проверьте состав пакета звонков.")
        actual = sha(p)
        if actual == digest:
            continue
        if not upgrade_wg or PREVIOUS_WG.get(name) != actual:
            raise ValueError("Контрольная сумма пакета звонков не совпала.")
        outdated.append(name)
    return outdated


def refresh_wg(target, source, *, trusted=True, bundle=False):
    """Check all files before updating. An interrupted pair can be resumed safely."""
    outdated = verify(target, trusted=trusted, bundle=bundle, upgrade_wg=True)
    if not outdated:
        return
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        for name in outdated:
            new = Path(temp) / name
            new.write_bytes((source / name).read_bytes())
            new.chmod(0o644)
            if sha(new) != HASHES[name]:
                raise ValueError("Изменился исходный обработчик WireGuard.")
        for name in outdated:
            old = target / name
            if old.is_symlink() or not old.is_file() or sha(old) != PREVIOUS_WG[name]:
                raise ValueError("Изменился установленный обработчик WireGuard.")
            (Path(temp) / name).replace(old)
    verify(target, trusted=trusted, bundle=bundle)


def stage(root: Path, source: Path):
    """Stage inert data only. No shell, archive extraction, service or kernel changes."""
    verify(source, trusted=False, bundle=True)
    trusted_path(root / "opt", True)
    parent = (root / PACK).parent
    if not os.path.lexists(parent):
        parent.mkdir(mode=0o755)
        parent.chmod(0o755)  # DynamicUser Xray must be able to traverse even with umask 077.
    trusted_path(parent, True)
    wide = os.path.lexists(source / "udp21")
    if wide and os.path.lexists(root / UDP21_PACK):
        verify(root / UDP21_PACK, hashes=UDP21_HASHES)
    if os.path.lexists(root / PACK):
        refresh_wg(root / PACK, source)
    else:
        _stage_folder(root / PACK, source, HASHES)
    if wide and not os.path.lexists(root / UDP21_PACK):
        _stage_folder(root / UDP21_PACK, source / "udp21", UDP21_HASHES)


def _stage_folder(target, source, hashes):
    # Keep an already running v1 pack byte-for-byte intact when adding /21.
    if os.path.lexists(target):
        verify(target, hashes=hashes)
        return
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        dest = Path(temp)
        for name in hashes:
            path = dest / name
            path.write_bytes((source / name).read_bytes())
            path.chmod(0o755 if name in ("wg", "wg-vpn", "amneziawg-go", "xray") else 0o644)
        verify(dest, hashes=hashes)
        dest.chmod(0o755)
        dest.rename(target)
