"""Durable undo for an interrupted local restore. Also runs standalone at early boot."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tarfile
import tempfile


def check(ok: bool) -> None:
    if not ok:
        raise ValueError("Проверьте журнал восстановления и исходные файлы. Автоматический откат остановлен.")


def sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path: Path, data: bytes, mode: int = 0o600) -> None:
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())
    os.replace(f.name, path)
    sync(path.parent)


def fingerprint(path: Path, *, flush: bool = False) -> str | None:
    """Hash contents, relative names, ownership and permissions. Never follow links."""
    if not os.path.lexists(path):
        return None
    h = hashlib.sha256()

    def visit(p: Path) -> None:
        st = p.lstat()
        h.update(json.dumps([p.name if p != path else "", st.st_mode, st.st_uid, st.st_gid]).encode())
        if stat.S_ISDIR(st.st_mode):
            for entry in sorted(p.iterdir()):
                visit(entry)
            h.update(b"]")
        else:
            check(stat.S_ISREG(st.st_mode))
            with p.open("rb") as stream:
                h.update(hashlib.file_digest(stream, "sha256").digest())
        if flush:
            sync(p)

    visit(path)
    return h.hexdigest()


def clone(src: Path, dst: Path) -> None:
    st = src.lstat()
    if stat.S_ISDIR(st.st_mode):
        dst.mkdir(mode=0o700)
        for child in src.iterdir():
            clone(child, dst / child.name)
    else:
        check(stat.S_ISREG(st.st_mode))
        shutil.copyfile(src, dst)
    os.chown(dst, st.st_uid, st.st_gid)
    shutil.copystat(src, dst)


def restore(src: Path, dst: Path, expected: str | None) -> None:
    check(dst.parent.resolve() == dst.parent and not dst.is_symlink())
    if fingerprint(dst) != expected:
        # Keep the undo copy until the destination AND its parent are durable.
        # A second power cut can always retry from the same immutable source.
        with tempfile.TemporaryDirectory(dir=dst.parent) as temp:
            ready = Path(temp) / "new"
            if expected is not None:
                clone(src, ready)
                check(fingerprint(ready, flush=True) == expected)
            if dst.is_dir() or (dst.exists() and expected is None):
                dst.rename(Path(temp) / "old")
            if expected is not None:
                ready.replace(dst)
    check(fingerprint(dst, flush=True) == expected)
    sync(dst.parent)


class Guard:
    def __init__(self, root: Path, kind: str):
        check(kind in ("awg", "stock"))
        self.kind = kind
        self.root = root
        self.state = root / ("var/lib/az-hub-restore-" + kind)
        self.pending = self.state / "pending.json"
        self.etc = root / "etc/amnezia/amneziawg"
        # The boot copy is a single file and cannot import the installed
        # application. Route the undo vault using the same marker as az_paths.
        self.code = root / "opt/antizapret-awg"
        layout = self.code / ".state-v1"
        self.dest = self.code
        if os.path.lexists(layout):
            check(layout.is_file() and not layout.is_symlink() and self.code.resolve() == self.code)
            self.dest = root / "var/lib/az-hub/state"
            check(self.dest.is_dir() and self.dest.resolve() == self.dest)
        self.marker = self.etc / ".restore-in-progress"
        self.pki = root / "etc/openvpn/easyrsa3"
        self.unit = root / "etc/systemd/system" / ("az-hub-restore-" + kind + ".service")
        self.link = self.unit.parent / "sysinit.target.wants" / self.unit.name

    def definition(self) -> bytes:
        folder = "/" + str(self.state.relative_to(self.root))
        readonly = "ReadOnlyPaths=-/opt/antizapret-awg\n" if self.dest != self.code else ""
        return f"""[Unit]
Description=AZ Hub - recover interrupted {self.kind} restore
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target antizapret.service
ConditionPathExists={folder}/pending.json

[Service]
Type=oneshot
TimeoutStartSec=5min
UMask=0077
NoNewPrivileges=yes
LimitCORE=0
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID
{readonly}ExecStart=/usr/bin/python3 -IB {folder}/recover.py {self.kind}
""".encode()

    def prepare(self) -> None:
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        check(self.state.resolve() == self.state and self.state.stat().st_uid == os.geteuid()
              and not self.state.stat().st_mode & 0o077 and not os.path.lexists(self.pending))
        check(not os.path.lexists(self.unit) or
              (not self.unit.is_symlink() and self.unit.read_bytes() == self.definition()))
        check(not os.path.lexists(self.link) or
              (self.link.is_symlink() and self.link.readlink() == self.unit))
        sync(self.state.parent)

    def arm(self, record: dict) -> None:
        # components.pyz may be unpacked in a transient directory. Boot must
        # require neither that tree nor any keys from the Telegram process.
        write(self.state / "recover.py", Path(__file__).read_bytes())
        self.link.parent.mkdir(parents=True, exist_ok=True)
        write(self.unit, self.definition(), 0o644)
        if not self.link.is_symlink():
            self.link.symlink_to(self.unit)
        sync(self.link.parent)
        # systemd reads this link on the next boot. Never run on a live reload.
        write(self.pending, json.dumps(record).encode())

    def finish(self) -> None:
        self.pending.unlink()
        sync(self.state)
        if self.link.is_symlink() and self.link.readlink() == self.unit:
            self.link.unlink()
            sync(self.link.parent)
        if self.unit.is_file() and self.unit.read_bytes() == self.definition():
            self.unit.unlink()
            sync(self.unit.parent)
        if self.kind == "stock":
            shutil.rmtree(self.state / "original")
        (self.state / "recover.py").unlink(missing_ok=True)

    def allowed(self, dst: Path) -> bool:
        return ((dst.parent == self.etc and
                 bool(re.fullmatch(r"[\w.-]+\.(conf|env|meta|v3)|server_host", dst.name)))
                or dst in (self.dest / "clients", self.dest / "expiry.tsv"))

    def arm_awg(self, vault: Path, undo: list, marker: bytes) -> None:
        self.prepare()
        check(vault.parent == self.dest and vault.resolve() == vault)
        rows = []
        for i, (src, dst) in enumerate(undo):
            check(self.allowed(dst) and dst.parent.resolve() == dst.parent)
            before = fingerprint(dst)
            check(src == (vault / str(i) if before else None))
            if src:
                check(fingerprint(src, flush=True) == before)
            rows.append([str(dst.relative_to(self.root)), before])
        sync(vault)
        sync(self.dest)
        self.arm({"vault": vault.name, "rows": rows, "marker": hashlib.sha256(marker).hexdigest()})

    def commit_awg(self, items: list) -> None:
        for _, dst in items:
            fingerprint(dst, flush=True)
            sync(dst.parent)
        self.marker.unlink()
        sync(self.etc)
        self.finish()

    def undo_awg(self, data: dict) -> None:
        # No marker means either no write yet or a fully committed restore.
        if not os.path.lexists(self.marker):
            return
        check(not self.marker.is_symlink() and
              hashlib.sha256(self.marker.read_bytes()).hexdigest() == data["marker"])
        check(re.fullmatch(r"\.before-restore-[\w-]+", data["vault"]))
        vault = self.dest / data["vault"]
        check(vault.resolve() == vault and vault.stat().st_uid == os.geteuid()
              and not vault.stat().st_mode & 0o077)
        work = []
        for i, (name, expected) in enumerate(data["rows"]):
            src, dst = vault / str(i), self.root / name
            check(not Path(name).is_absolute() and self.allowed(dst) and dst.parent.resolve() == dst.parent)
            check(fingerprint(src) == expected)
            work.append((src, dst, expected))
        check(work)
        for item in reversed(work):
            restore(*item)
        self.marker.unlink()
        sync(self.etc)

    def arm_stock(self, digest: str, archive: Path) -> None:
        self.prepare()
        expected = {}
        scratch = {}
        # The stock script may regenerate crl.pem. Check the revocation ledger
        # and the actual identities instead of requiring a byte-identical CRL.
        with tarfile.open(archive, "r:gz") as tar:
            for item in tar:
                if item.isdir():
                    continue
                check(item.isfile() and ".." not in Path(item.name).parts and item.name not in scratch)
                with tar.extractfile(item) as f:
                    scratch[item.name] = hashlib.file_digest(f, "sha256").hexdigest()
                if item.name.startswith("easyrsa3/pki/"):
                    name = item.name.removeprefix("easyrsa3/")
                    if name in ("pki/ca.crt", "pki/index.txt", "pki/serial") or name.startswith(
                            ("pki/private/", "pki/issued/", "pki/revoked/")):
                        expected[name] = scratch[item.name]
        check({"pki/ca.crt", "pki/private/ca.key", "pki/issued/antizapret-server.crt",
               "pki/private/antizapret-server.key"} <= expected.keys())
        original = self.state / "original"
        check(self.pki.resolve() == self.pki and (self.pki / "pki/ca.crt").is_file())
        before = fingerprint(self.pki)
        if original.exists():
            shutil.rmtree(original)
        clone(self.pki, original)
        check(fingerprint(original, flush=True) == before)
        scratch["backup-" + digest + ".tar.gz"] = digest
        self.arm({"before": before, "digest": digest, "expected": expected, "scratch": scratch})

    def complete(self, expected: dict) -> bool:
        for name, digest in expected.items():
            path = self.pki / name
            check(name.startswith("pki/") and ".." not in Path(name).parts)
            if path.resolve() != path or not path.is_file():
                return False
            with path.open("rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                    return False
        return bool(expected)

    def verify_stock(self) -> None:
        check(self.complete(json.loads(self.pending.read_bytes())["expected"]))
        fingerprint(self.pki, flush=True)
        sync(self.pki.parent)

    @staticmethod
    def clean_staging(home: Path, path: Path, hashes: dict) -> None:
        if path.is_symlink() or os.path.ismount(path):
            return
        if path.is_dir():
            for child in list(path.iterdir()):
                Guard.clean_staging(home, child, hashes)
            if not any(path.iterdir()):
                path.rmdir()
        elif path.is_file():
            known = hashes.get(str(path.relative_to(home)))
            with path.open("rb") as f:
                if known and hashlib.file_digest(f, "sha256").hexdigest() == known:
                    path.unlink()

    def undo_stock(self, data: dict) -> None:
        home = self.root / "root"
        check(re.fullmatch("[0-9a-f]{64}", data["digest"]))
        original = self.state / "original"
        check(data["before"] and fingerprint(original) == data["before"])
        scratch = [home / x for x in ("easyrsa3", "wireguard", "config", "knot-resolver", "custom")]
        scratch.append(home / ("backup-" + data["digest"] + ".tar.gz"))
        # client.sh requests reboot itself. If it already finished copying
        # and removed its staging trees, do not undo a successful restore.
        if any(os.path.lexists(p) for p in scratch) or not self.complete(data["expected"]):
            restore(original, self.pki, data["before"])
            # check_target verified these paths were absent under the lock.
            # Remove exact archive files only. Preserve unknown or torn data.
            quarantine = None
            for path in scratch:
                self.clean_staging(home, path, data["scratch"])
                if os.path.lexists(path):
                    if quarantine is None:
                        quarantine = Path(tempfile.mkdtemp(prefix=".az-interrupted-", dir=home))
                        print("Проверьте оставшиеся файлы", quarantine)
                    path.rename(quarantine / path.name)
                    sync(quarantine)
            sync(home)

    def recover(self) -> None:
        check(self.state.resolve() == self.state and self.state.stat().st_uid == os.geteuid()
              and not self.state.stat().st_mode & 0o077 and not self.pending.is_symlink())
        data = json.loads(self.pending.read_bytes())
        if self.kind == "stock":
            self.undo_stock(data)
        else:
            self.undo_awg(data)
        self.finish()
        print("AZ Hub · проверка после прерванного восстановления завершена", self.kind)


if __name__ == "__main__":
    Guard(Path("/"), sys.argv[1]).recover()
