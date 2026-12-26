"""Trusted stock backup import for the pinned clean installer only."""
import os
import hashlib
from pathlib import Path
import shutil
import sys
import tarfile

import az_base_update as base
import az_recover as recovery
from awg_archive import require

DEST = {"wireguard": "etc/wireguard", "easyrsa3": "etc/openvpn/easyrsa3",
        "config": "root/antizapret/config", "custom": "root/antizapret",
        "knot-resolver": "etc/knot-resolver"}


def destination(name: str) -> Path:
    folder, *parts = name.split("/")
    require(folder in DEST and all(p not in ("", ".", "..") for p in parts), "Неизвестный путь в архиве")
    path = Path(DEST[folder], *parts)
    if parts and folder != "easyrsa3":
        allowed = {"wireguard": ("key", "antizapret.conf", "vpn.conf"),
                   "config": ("*.txt",), "custom": ("custom*.sh",),
                   "knot-resolver": ("custom*.lua", "renumber*.lua")}
        require(len(parts) == 1 and any(path.match(mask) for mask in allowed[folder]),
                "Нештатный файл в архиве AntiZapret")
    return path


def archive(root: Path, expected: str | None = None) -> Path | None:
    home = root/"root"
    found = list(home.glob("backup*.tar.gz"))
    require(len(found) <= 1, "Оставьте в /root только один штатный backup*.tar.gz")
    if not found:
        require(expected in (None, "none"), "Штатный архив исчез после проверки")
        return None
    path = found[0]
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.geteuid()
            and not path.stat().st_mode & 0o022, "Проверьте владельца и права штатного архива")
    if expected is not None:
        recovery.check(path, expected)
    return path


def preview(root: Path) -> str:
    path = archive(root)
    if not path:
        return "none"
    checksum = recovery.backup.digest(path)
    recovery.stock_keys(path)
    with tarfile.open(path, "r:gz") as stock:
        for item in stock:
            destination(item.name)
    return checksum


def stage(root: Path, expected: str, target: Path) -> None:
    path = archive(root, expected)
    # Keep the first doall on the reviewed scripts, before an install receipt
    # exists. Only the text sources may change during the bootstrap download.
    updater = target / base.UPDATE
    if updater.exists() or updater.is_symlink():
        raw, meta = base.snapshot(updater)
        require(base.digest(raw) in (base.PINS[base.UPDATE][1], base.LOCAL[base.UPDATE]),
                "Неизвестный загрузчик списков AntiZapret")
        prepared = base.prepare(target, {base.UPDATE: raw}, target)[base.UPDATE]
        if raw != prepared:
            base.replace(target, base.UPDATE, meta, prepared)
    if not path:
        return
    require(target.is_dir() and target.resolve() == target, "Проверьте каталог установки")
    with tarfile.open(path, "r:gz") as stock:
        for item in stock:
            dest = target/destination(item.name)
            require(dest.resolve() == dest and (item.isdir() or item.isfile()), "Нештатный путь в архиве")
            if item.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                with stock.extractfile(item) as src, dest.open("wb") as out:
                    shutil.copyfileobj(src, out)
                mode = recovery.ca_mode(item.mode) if item.name == recovery.CA_CERT else 0o600
                dest.chmod(mode)


def finish(root: Path, expected: str) -> None:
    path = archive(root, expected)
    if path:
        recovery.verify_base(root, recovery.stock_keys(path))
        recovery.verify_peers(root, path)
        with tarfile.open(path, "r:gz") as stock:
            for item in stock:
                if item.isfile() and item.name.startswith("easyrsa3/pki/private/") and item.name.endswith(".key"):
                    with stock.extractfile(item) as src:
                        require(hashlib.file_digest(src, "sha256").hexdigest() ==
                                recovery.backup.digest(root/destination(item.name)),
                                "Не подтверждено восстановление ключей OpenVPN")
    # The installer has just verified the base and any restored native archive.
    # Older installs get this change through their normal, backed-up update plan.
    raw, meta = base.snapshot(root / base.UPDATE)
    require(raw is not None, "В установке AntiZapret отсутствует update.sh")
    updated = base.verified_guard(raw)
    parser, parser_meta = base.snapshot(root / base.PARSE)
    require(parser is not None, "В установке AntiZapret отсутствует parse.sh")
    guarded = base.verified_parser(parser)
    base.register(root, "install")
    if updated != raw:
        base.replace(root, base.UPDATE, meta, updated)
    if guarded != parser:
        base.replace(root, base.PARSE, parser_meta, guarded)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        if sys.argv[1:] == ["preview"]:
            print(preview(Path("/")))
        elif sys.argv[1] == "stage":
            stage(Path("/"), sys.argv[2], Path(sys.argv[3]))
        elif sys.argv[1] == "finish":
            finish(Path("/"), sys.argv[2])
        else:
            sys.exit(2)
    except (OSError, EOFError, ValueError, tarfile.TarError) as exc:
        sys.exit(f"Установка AntiZapret остановлена. {exc}")
