"""Plan narrow path changes for already installed readers during a standalone AWG upgrade.

The combined updater deploys new VLESS and web readers before migrating state.
An AWG-only upgrade must also protect accounts served by older, separate copies.
Never touch a release kept for rollback, follow a script link or import target code.
"""
import os
from pathlib import Path
import re
import stat

FEED = b'''TOOLS = Path("/opt/antizapret-awg")


def registry_path(root):
    # VLESS can run without the management package. Never import from the
    # registry's writable directory, even when both services use the same DB.
    code = root / "opt/antizapret-awg"
    data = root / "var/lib/az-hub/state" if (code / ".state-v1").is_file() else code
    return data / "client-registry.json"


REGISTRY = registry_path(Path("/"))'''
REGISTRY = b'REGISTRY = Path("/opt/antizapret-awg/client-registry.json")'
ACCESS = b'ETC.parent.parent / "opt/antizapret-awg/client-registry.json"'
STORE = b'STORE = Path("opt/antizapret-awg/client-registry.json")'
EXPIRY = b'root / "opt/antizapret-awg/expiry.tsv"'


def _check(ok: bool, path: Path) -> None:
    if not ok:
        raise ValueError(f"Проверьте установленный модуль перед переносом данных: {path}")


def _trusted(path: Path, *, directory: bool = False) -> None:
    st = path.lstat()
    _check((stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
           and st.st_uid == os.geteuid() and not st.st_mode & 0o022, path)


def _convert(path: Path, src: bytes) -> bytes:
    if path.name == "feed.py":
        if REGISTRY not in src:
            _check(b"opt/antizapret-awg/client-registry.json" not in src, path)
            return src
        _check(src.count(REGISTRY) == 1 and b"def share_worker(" in src and b"def page_descriptions(" in src
               and src.count(b"sys.path.insert(0, str(REGISTRY.parent))") == 2, path)
        return src.replace(REGISTRY, FEED).replace(b"str(REGISTRY.parent)", b"str(TOOLS)")
    if path.name == "manage.py":
        if ACCESS not in src:
            _check(b"opt/antizapret-awg/client-registry.json" not in src, path)
            return src
        _check(src.count(ACCESS) == 2 and b"import feed as delivery" in src and b"def speed_refs():" in src
               and b"def project_access(" in src, path)
        return src.replace(ACCESS, b"delivery.registry_path(ETC.parent.parent)")
    if b'if Path("/opt/antizapret-awg/.state-v1").is_file()' in src and EXPIRY not in src:
        return src
    if STORE not in src:
        _check(b"opt/antizapret-awg/client-registry.json" not in src and EXPIRY not in src, path)
        return src
    _check(src.count(STORE) == src.count(EXPIRY) == 1 and b"def load(path):" in src, path)
    new = (b'STORE = (Path("var/lib/az-hub/state/client-registry.json")\n'
           b'         if Path("/opt/antizapret-awg/.state-v1").is_file()\n'
           b'         else Path("opt/antizapret-awg/client-registry.json"))')
    return src.replace(STORE, new).replace(EXPIRY, b'root / STORE.parent / "expiry.tsv"')


def paths(root: Path) -> list[Path]:
    """Derive the rollback inventory from the host, never from an archive."""
    result: list[Path] = []
    opt = root / "opt"
    link = opt / "antizapret-vless/current"
    folders = []
    if link.is_symlink():
        target = link.readlink()
        if target.is_absolute() and target.parent == Path("/opt/antizapret-vless"):
            target = Path(target.name)
        folder = link.parent / target
        _check(folder.parent == link.parent and bool(re.fullmatch(r"release-[\w.-]+", folder.name)), link)
        _trusted(link.parent, directory=True)
        folders.append((folder, "manage.py"))
    else:
        _check(not link.exists(), link)
    page = opt / "az-hub-page"
    if (page / "page_server.py").is_file():
        _trusted(page / "page_server.py")
        folders.append((page, "az_clients.py"))
    for directory, name in folders:
        _trusted(opt, directory=True)
        _trusted(directory, directory=True)
        for script in ("feed.py", name):
            path = directory / script
            _trusted(path)
            result.append(path)
    return result


def edits(root: Path) -> list[tuple[Path, bytes]]:
    """Return real file paths in dependency order. Publication belongs to the installer."""
    result = []
    for path in paths(root):
        before = path.read_bytes()
        after = _convert(path, before)
        if path.parent.name != "az-hub-page" and path.name == "feed.py":
            _check(b"def registry_path(root):" in after, path)
        if after != before:
            compile(after, str(path), "exec")
            result.append((path, after))
    return result
