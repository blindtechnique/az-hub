"""Run the installed AntiZapret exporter with a private working directory."""
import fcntl
import hashlib
import os
import re
import sys
from pathlib import Path
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import time

# Without the server certificate or key the pinned client.sh regenerates the PKI.
REQUIRED = {"wireguard/antizapret.conf", "wireguard/vpn.conf", "wireguard/key",
            "easyrsa3/pki/ca.crt", "easyrsa3/pki/private/ca.key",
            "easyrsa3/pki/issued/antizapret-server.crt", "easyrsa3/pki/private/antizapret-server.key"}


def private_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.stat()
    if path.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Каталог штатных копий должен принадлежать владельцу процесса и быть закрытым")


class BackupBusy(BlockingIOError):
    """Reservation failed before any backup data was prepared."""


def reserve_backup(handle):
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        raise BackupBusy from exc


def password():
    import getpass
    value = os.environ.pop("BACKUP_PASS", "")
    if not value and sys.stdin.isatty():
        value = getpass.getpass("Пароль для обоих архивов · ")
        if value != getpass.getpass("Повторите пароль · "):
            raise ValueError("Пароли не совпали")
    if not value.strip() or any(c in value for c in "\r\n\0"):
        raise ValueError("Нужен пароль архива. Для автоматизации используйте BACKUP_PASS.")
    return value


def open_stock(path, directory, secret):
    import awg_archive
    if not awg_archive.encrypted_name(path):
        return path
    if not secret:
        raise ValueError("Нужен пароль AntiZapret")
    with path.open("rb") as src:
        if src.read(len(awg_archive.MAGIC)) != awg_archive.MAGIC:
            raise ValueError("Неверный формат архива AntiZapret")
    os.environ["BACKUP_PASS"] = secret
    try:
        return awg_archive.decrypt(path, directory)
    finally:
        os.environ.pop("BACKUP_PASS", None)


def export_command(source, work):
    if os.environ.get("AZ_HUB_RESTRICTED_WORKER") != "archive":
        return ["unshare", "--mount", "--propagation", "private", "--",
                "bash", "-ec", 'mount --bind "$1" "$2" && exec bash "$2/client.sh" 8',
                "az-stock", str(work), str(source)]
    # PID 1 constructs the private mount. Neither the Telegram worker nor
    # client.sh needs CAP_SYS_ADMIN. Do not pass the encryption password.
    if (source != Path("/root/antizapret") or work.resolve() != work or
            not re.fullmatch(r"/(?:var/backups/az-hub|run/az-hub/az-recovery-[a-z0-9_]+)/tmp[a-z0-9_]+", str(work))):
        raise ValueError("Недопустимый каталог экспорта")
    return ["/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--pipe",
            "--description=AZ Hub stock export", "--property=CapabilityBoundingSet=",
            "--property=NoNewPrivileges=yes", "--property=PrivateTmp=yes", "--property=ProtectSystem=strict",
            "--property=ProtectHome=tmpfs", f"--property=BindPaths={work}:/root/antizapret",
            "--property=RestrictNamespaces=yes", "--property=ProtectKernelModules=yes",
            "--property=ProtectKernelTunables=yes", "--property=ProtectControlGroups=yes",
            "--property=InaccessiblePaths=-/etc/shadow -/etc/gshadow -/run/systemd/private -/run/dbus",
            "--property=SystemCallFilter=~@mount @debug @module @reboot @swap @raw-io",
            "--property=SystemCallErrorNumber=EPERM", "--property=IPAddressDeny=any",
            "--property=RuntimeMaxSec=215", "--property=UMask=0077", "--property=LimitCORE=0",
            "--", "/bin/bash", "/root/antizapret/client.sh", "8"]


def export(source, store, lock, secret=None, *, receipt_store=None):
    import awg_archive
    secret = secret or password()
    # client.sh 8 removes its scratch directory and overwrites backup-<ip>.
    # Hide both paths in this process only. Never fall back to running in place.
    private_directory(store)
    with lock.open("a") as guard, tempfile.TemporaryDirectory(dir=store) as tmp:
        reserve_backup(guard)
        work = Path(tmp)
        (work/"config").mkdir()
        for src in (source/"client.sh", source/"setup", *source.glob("config/*.txt"), *source.glob("custom*.sh")):
            shutil.copy2(src, work/src.relative_to(source))
        subprocess.run(export_command(source, work), stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, check=True, timeout=220)
        files = list(work.glob("backup*.tar.gz"))
        if len(files) != 1 or files[0].is_symlink() or not files[0].is_file():
            raise ValueError("Штатная копия не создана")
        archive = files[0]
        archive.chmod(0o600)
        with tarfile.open(archive, "r:gz") as tar:
            for name in REQUIRED:
                item = tar.getmember(name)
                if not item.isfile() or not item.size:
                    raise ValueError("Неполная штатная копия")
            for src in (*work.glob("config/*.txt"), *work.glob("custom*.sh")):
                tar.getmember(("config/" if src.parent.name == "config" else "custom/") + src.name)
        with archive.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        dest = store / (time.strftime("backup-%Y%m%d-%H%M%S-") + secrets.token_hex(4) + ".tar.gz")
        dest = dest.with_name(dest.name + ".enc")
        os.environ["BACKUP_PASS"] = secret
        try:
            sealed = awg_archive.encrypt_file(archive, work)
        finally:
            os.environ.pop("BACKUP_PASS", None)
        os.link(sealed, dest)
        # Restoration on the issuing host needs only the digest, never the outgoing file.
        receipts = (receipt_store or store) / ".stock-issued"
        private_directory(receipts)
        (receipts/digest).touch(mode=0o600)
        return dest, checksum(dest)


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_target(home):
    for name in ("easyrsa3", "wireguard", "config", "knot-resolver", "custom"):
        if os.path.lexists(home/name):
            raise ValueError("Остались каталоги предыдущего восстановления в /root")
    if any(home.glob("backup*.tar.gz")):
        raise ValueError("В /root уже есть штатный архив")


def issued(store, digest):
    receipts = store/".stock-issued"
    if not receipts.is_dir():
        return False
    private_directory(store)
    private_directory(receipts)
    receipt = receipts/digest
    return receipt.is_file() and not receipt.is_symlink()


def stage(home, store, file, *, plan=False):
    # Native tarballs contain executable hooks. Trust only exact exports recorded
    # locally, never a checksum supplied in a Telegram message.
    digest = checksum(file)
    if not issued(store, digest):
        raise ValueError("Нет местной отметки выдачи. Перенос выполняется через SSH")
    check_target(home)
    check_profiles(file, home.parent)
    if plan:
        return digest
    import awg_archive
    from az_schedule import server_password
    dest = store / ("stock-restore-" + digest + ".tar.gz.enc")
    with tempfile.TemporaryDirectory(dir=store) as tmp:
        copy = Path(tmp)/"input"
        shutil.copyfile(file, copy)
        copy.chmod(0o600)
        if checksum(copy) != digest:
            raise ValueError("Архив изменился")
        os.environ["BACKUP_PASS"] = server_password(home.parent / "var/lib/az-hub-schedules")
        try:
            os.replace(awg_archive.encrypt_file(copy, Path(tmp)), dest)
        finally:
            os.environ.pop("BACKUP_PASS", None)
    return digest


def check_profiles(archive, root=Path("/")):
    """Compare the live access inventory in both directions. The CRL itself rotates."""
    conflict = "Архив изменит ключи, профили WG или отзывы сертификатов OpenVPN. Восстановление остановлено."
    pki = root / "etc/openvpn/easyrsa3/pki"
    expected = {"wireguard/" + name: root / "etc/wireguard" / name
                for name in ("antizapret.conf", "vpn.conf", "key")}
    for name in ("ca.crt", "index.txt", "serial"):
        expected["easyrsa3/pki/" + name] = pki / name
    trees = ("issued", "private", "revoked")

    def inventory(directory):
        if directory.resolve() != directory or not directory.is_dir():
            raise ValueError(conflict)
        for path in directory.iterdir():
            if path.is_symlink():
                raise ValueError(conflict)
            if path.is_dir():
                inventory(path)
            else:
                expected["easyrsa3/pki/" + path.relative_to(pki).as_posix()] = path

    for tree in trees:
        if tree != "revoked" or os.path.lexists(pki / tree):
            inventory(pki / tree)
    prefixes = ("wireguard/",) + tuple("easyrsa3/pki/" + tree + "/" for tree in trees)
    with tarfile.open(archive, "r:gz") as tar:
        seen = set()
        for item in tar:
            name = item.name
            relative = Path(name)
            if (not item.isfile() and not item.isdir()) or relative.is_absolute() or (
                    ".." in relative.parts or relative.as_posix() != name):
                raise ValueError(conflict)
            if item.isdir() and name not in expected:
                continue
            if name not in expected and not name.startswith(prefixes):
                continue
            if name in seen or name not in expected or not item.isfile():
                raise ValueError(conflict)
            path = expected[name]
            if path.resolve() != path or not path.is_file() or path.stat().st_size != item.size:
                raise ValueError(conflict)
            with tar.extractfile(item) as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != checksum(path):
                    raise ValueError(conflict)
            seen.add(name)
        if seen != set(expected) or not REQUIRED <= seen:
            raise ValueError(conflict)


def restore(home, store, lock, digest):
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("Неверная сумма")
    from az_job_limits import check_manager
    check_manager()
    from az_schedule import server_password
    legacy = store / ("stock-restore-" + digest + ".tar.gz")
    encrypted = legacy.with_suffix(".gz.enc")
    secret = server_password(home.parent / "var/lib/az-hub-schedules", create=not encrypted.exists())
    src = encrypted if encrypted.exists() else legacy
    if not issued(store, digest) or src.is_symlink() or not src.is_file():
        raise ValueError("Архив не подтверждён")
    with tempfile.TemporaryDirectory(dir=store) as tmp:
        plain = open_stock(src, Path(tmp), secret)
        if checksum(plain) != digest:
            raise ValueError("Архив не подтверждён")
        check_target(home)
        check_profiles(plain, home.parent)
        check_manager()
        export(home/"antizapret", store, lock, secret)
        apply_stock(home, lock, digest, plain, temporary=plain.parent == Path(tmp))


def apply_stock(home, lock, digest, src, *, temporary=False):
    with lock.open("a") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check_target(home)
        # A revoke or key rotation may have completed during the timer or rescue export.
        check_profiles(src, home.parent)
        from az_job_limits import check_manager
        check_manager()
        from az_restore_guard import Guard, sync
        recovery = Guard(home.parent, "stock")
        recovery.arm_stock(digest, src)
        target = home / ("backup-" + digest + ".tar.gz")
        try:
            with target.open("xb") as dst, src.open("rb") as inp:
                shutil.copyfileobj(inp, dst)
            if checksum(target) != digest or list(home.glob("backup*.tar.gz")) != [target]:
                raise ValueError("Проверьте архивы в /root")
            if temporary:
                src.unlink()
                sync(src.parent)
            check_manager()
            subprocess.run(["bash", str(home/"antizapret/client.sh"), "9"], check=True,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            sync(home)
            recovery.verify_stock()
        except BaseException:
            recovery.recover()
            raise
        recovery.finish()


if __name__ == "__main__":
    from az_job_limits import Revoked
    os.umask(0o077)
    home = Path("/root")
    store = Path("/var/backups/az-hub")
    lock = Path(os.environ.get("AWG_CLIENT_SH_LOCK", "/run/antizapret-client.lock"))
    try:
        if len(sys.argv) == 3 and sys.argv[1] in ("stage", "check"):
            import awg_archive
            path = Path(sys.argv[2])
            with tempfile.TemporaryDirectory() as temp:
                plain = open_stock(path, Path(temp), password() if awg_archive.encrypted_name(path) else "")
                print(stage(home, store, plain, plan=sys.argv[1] == "check"))
            sys.exit(0)
        if len(sys.argv) == 3 and sys.argv[1] in ("restore", "restore-safe", "restore-pair"):
            with Path("/run/az-hub-components.lock").open("a") as guard:
                fcntl.flock(guard, fcntl.LOCK_EX)
                if Path("/var/lib/az-hub/update/pending.json").exists():
                    raise ValueError("Сначала завершите обновление AZ Hub")
                restore(home, store, lock, sys.argv[2])
                if sys.argv[1] == "restore-pair":
                    with (store / ".console-resume/stock-ok").open("x") as done:
                        done.write(sys.argv[2])
                        done.flush()
                        os.fsync(done.fileno())
            sys.exit(0)
        if len(sys.argv) == 3 and sys.argv[1] == "--outgoing":
            private_directory(store)
            path, digest = export(home/"antizapret", Path(sys.argv[2]), lock, receipt_store=store)
        elif len(sys.argv) == 1:
            path, digest = export(home/"antizapret", store, lock)
        else:
            raise ValueError("Неизвестная операция")
    except Revoked as exc:
        raise SystemExit(str(exc)) from None
    except BackupBusy:
        print("Идёт другая операция. Повторите позже.", file=sys.stderr)
        sys.exit(os.EX_TEMPFAIL)
    except (OSError, KeyError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc) if isinstance(exc, ValueError) else f"Ошибка AntiZapret ({type(exc).__name__})")
    print("SHA256", digest)
    print(path)
