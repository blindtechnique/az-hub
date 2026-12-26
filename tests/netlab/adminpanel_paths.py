"""Read-only example for a local AdminPanelAZ adapter. No AZ Hub imports or writes."""
from pathlib import Path
import stat


def _check(path: Path, *, directory: bool, optional: bool = False) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        if optional:
            return False
        raise
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
        raise ValueError(f"Unexpected AZ Hub path: {path}")
    return True


def data(root: Path = Path("/")) -> Path:
    code = root / "opt/antizapret-awg"
    for part in (code.parent, code):
        _check(part, directory=True)
    if _check(code / ".state-transfer-v1", directory=False, optional=True):
        raise ValueError("Retry after AZ Hub migration")
    if not _check(code / ".state-v1", directory=False, optional=True):
        return code
    state = root / "var/lib/az-hub/state"
    for part in (state.parents[2], state.parents[1], state.parent, state):
        _check(part, directory=True)
    return state


def profiles31(root: Path, service: str) -> list[Path]:
    # The caller already checked services.env, RandomTrailers and the node's
    # access policy. This is only an inventory, never authorisation to deliver.
    if service not in ("antizapret3", "vpn3", "antizapret31", "vpn31"):
        raise ValueError("Unknown 3.1 service")
    base = data(root)
    folder = base / "clients" / service
    profiles = []
    if (_check(folder.parent, directory=True, optional=True)
            and _check(folder, directory=True, optional=True)):
        for path in sorted(folder.iterdir()):
            if path.match(f"{service}-*-am.conf"):
                _check(path, directory=False)
                profiles.append(path)
    if base != data(root):
        raise ValueError("Retry after AZ Hub migration")
    return profiles
