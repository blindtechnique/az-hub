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
    "xray_start.py": "3f8d179b3b755ef11902b5892e6e10dd0761e16e0b0782666838aecc512ab07d",
    "wg": "58e70e0d98c1df96b0c5946b41de6842b5954ff145715ff280e1874227c24fba",
    "wg-vpn": "30af1619ef15ec4bfafb77cccf43a126521ddc59e6c87e5fc67a2f5b3a3e5b10",
    "amneziawg-go": "8016f38b5e035411df63148aaf62daf965f7512fcd1128aa568097c3bffb04a3",
    "xray": "c7a9e0536654b8f92bc7f4210a4f49cffcecb95574bd9710b6be1716437f153c",
    "ovpn-14.ko": "df121ef1b669fce80c6e307fece30d53857ac14027e9838f571a11e71ba246d5",
    "ovpn-13.ko": "95469cca88165eb8396bd3c85ad24d54f9749963a1dedbe8466a12dc11df9fb8",
    "wg.py": "cc93fb21ec7c9888ee31f034a7b10793ed7252544467f297d54348cf2a52041e",
    "wg-vpn.py": "058ecb61e39bc9f97a2082092be9ed09f6ffad697c906ac9900124ef63bdd899",
    "awg2.py": "fd20a2e7e63aa74c97ba69ab6ef8d672acc1f5c7520e46cfcf874e845b158d42",
    "LICENSE.awg": "1bf7c3f86d8e904aebfb8fb56b101f0327677df98353e4e0440457ee9355fedf",
    "LICENSE.xray": "2684de17300e0a434686f1ec7f8af6045207a4b457a3fe04b2b9ce655e7c5d50",
    "NOTICES.txt": "ea524f22fe001e6857302cc4f0728d7916fae1046c08d07ad90822206ac75975",
}

# Pinned predecessors only. An interrupted update can resume file by file.
PREVIOUS_ENGINES = {
    "xray": "770fb688804caa6d741e8fa9a7330b4c45c6c4698e5bbd6aff3a0b7681c4837f",
    "wg": "0295f525d36981bf8ff63eb6a7fb210b800565abaac5278444e20ab89fc5b7ea",
    "wg-vpn": "2480a8e31e5c1765e803aa75ada0b8d8d37d5206fe1208993e35b19e50dedadf",
    "amneziawg-go": "af33a5b82eb1458082d1c0a6e4b2cf26816e4fee4e7a5a6da8187aea9d8ebefc",
}
PREVIOUS_LAUNCHER = {
    "xray_start.py": "e7dcbda2d1984b954ecccac062dcc53dd5878c3cb04c0407aca01c20490dc318",
}
PREVIOUS_WG = {
    "wg.py": "5e58cb3429eed7a8c14bfc349071e3df89f1dc8836b627d0c9c8e4427d72de7a",
    "wg-vpn.py": "3792362bf412bc1383cf9a982390203a607b8cd78e043bd9d582643d30064abc",
}
LEGACY_WG = {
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


def replaceable(name, digest):
    return any(name in old and old[name] == digest
               for old in (PREVIOUS_ENGINES, PREVIOUS_LAUNCHER, PREVIOUS_WG, LEGACY_WG))


def verify(folder, *, trusted=True, hashes=HASHES, bundle=False, allow_previous=False):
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
        if not allow_previous or not replaceable(name, actual):
            raise ValueError("Контрольная сумма пакета звонков не совпала.")
        outdated.append(name)
    return outdated


def refresh_pack(target, source, *, trusted=True, bundle=False):
    """Check all files before updating. A partial upgrade can be resumed safely."""
    outdated = verify(target, trusted=trusted, bundle=bundle, allow_previous=True)
    if not outdated:
        return
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        for name in outdated:
            new = Path(temp) / name
            new.write_bytes((source / name).read_bytes())
            new.chmod(0o755 if name in PREVIOUS_ENGINES else 0o644)
            if sha(new) != HASHES[name]:
                raise ValueError("Изменился исходный файл пакета звонков.")
        for name in outdated:
            old = target / name
            if old.is_symlink() or not old.is_file() or not replaceable(name, sha(old)):
                raise ValueError("Изменился установленный файл пакета звонков.")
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
        refresh_pack(root / PACK, source)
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
