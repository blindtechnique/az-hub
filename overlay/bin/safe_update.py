# SPDX-License-Identifier: GPL-3.0-or-later
"""Unattended update of an existing installation. Keep the verified archive on failure."""
import fcntl
import hashlib
import importlib.util
import json
import time
import os
from pathlib import Path
import subprocess
import signal
import stat
import shutil
from contextlib import contextmanager
import sys
import tarfile
import tempfile

import awg_archive as archive
import awg_rollback as rollback
import host_guard
import az_paths

BIN = Path(__file__).resolve().parent
ETC = Path("/etc/amnezia/amneziawg")
DEST = Path("/opt/antizapret-awg")
UNIT = Path("/etc/systemd/system/awg-bot.service")
PREFIX = ".layer-"
LOCK = Path("/run/antizapret-awg.lock")


def report(phase, target, *, speed_ok=True):
    # Bot reporting is optional. A messaging failure must never roll back a healthy server.
    path = os.environ.get("AWG_UPDATE_RESULT")
    if path:
        data = dict(phase=phase, backup=str(target), time=int(time.time()))
        if not speed_ok:
            data["step"] = "speed"
        try:
            archive.atomic(Path(path), json.dumps(data).encode())
        except OSError:
            print("Не удалось записать статус для бота", file=sys.stderr)


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


public_fd = None


def run(*args, **kwargs):
    # If the coordinator is killed, the watchdog must wait for its child too.
    keep = () if public_fd is None else (public_fd,)
    return subprocess.run(args, stdin=subprocess.DEVNULL, check=True, pass_fds=keep, **kwargs)


def active(name):
    return subprocess.run(["systemctl", "is-active", "--quiet", name]).returncode == 0


def files(root):
    return {p.relative_to(root): hashlib.sha256(p.read_bytes()).digest() for p in root.rglob("*") if p.is_file()}


def verify_profiles(stage, *, after_legacy_probe=False):
    separators = []
    for saved in (stage / "amneziawg").iterdir():
        current = ETC / saved.name
        old, new = saved.read_bytes(), current.read_bytes()
        if saved.suffix == ".conf":
            # Rollback runs the restored client tool. Older versions remove
            # the temporary peer but leave its leading LF under our lock.
            if after_legacy_probe and new == old + b"\n":
                separators.append((current, old))
            old, new = ([line for line in data.splitlines() if line.strip()] for data in (old, new))
        check(old == new, f"Изменился файл {current}")
    check(files(stage / archive.CLIENTS) == files(az_paths.data(DEST) / "clients"), "Изменились файлы клиентов")
    for path, original in separators:
        check(not path.is_symlink() and path.read_bytes() == original + b"\n", f"Изменился файл {path}")
        archive.atomic(path, original)


def verify_saved(stage, bot_active):
    verify_profiles(stage)
    state = stage / archive.STATE
    for name in ("expiry.tsv", "stats.db"):
        saved, current = state / name, az_paths.data(DEST) / name
        if saved.exists():
            check(current.is_file(), f"Пропал {name}")
            if name == "expiry.tsv":
                check(saved.read_bytes() == current.read_bytes(), "Изменились сроки клиентов")
    # The installer synchronizes its bot answers with the running configuration.
    answers = archive.env(az_paths.data(DEST) / "install-state.env")
    for key, value in archive.env(state / "install-state.env").items():
        if key not in ("AWG_BOT_INSTALL", "AWG_BOT_ADMINS", "AWG_BOT_TOKEN"):
            check(answers.get(key) == value, f"Изменился параметр {key}")
    check(UNIT.is_file() == (bot_active is not None), "Изменилось наличие Telegram-бота")
    if bot_active is not None:
        check(active("awg-bot") == bot_active, "Изменилось состояние Telegram-бота")
    official = "https://raw.githubusercontent.com/blindtechnique/az-hub/"
    bot = archive.env(az_paths.data(DEST) / "bot.env")
    for key, value in archive.env(state / "bot.env").items():
        if key == "AWG_INSTALL_SH_URL" and (not value or value.startswith(
                (official, "https://raw.githubusercontent.com/blindtechnique/az-awg2/"))):
            value = official + (DEST / (PREFIX + "branch")).read_text().strip() + "/install.sh"
        check(bot.get(key) == value, f"Изменился параметр бота {key}")


def check_live(services):
    for iface, (unit, port, _, _) in services.items():
        check(active(unit), f"Служба {unit} не активна")
        archive.verify_live(ETC, iface, port)


class UpdateFailure(RuntimeError):
    def __init__(self, message, code):
        super().__init__(message)
        self.code = code


PROJECT_ID = "az-awg2" if rollback.AZ else "awg3"
JOURNAL = Path("/var/lib") / (PROJECT_ID + "-update")
WATCH = PROJECT_ID + "-recover"
interrupted = None


def checkpoint():
    global interrupted
    if interrupted:
        reason, interrupted = interrupted, None
        raise InterruptedError(f"Обновление прервано сигналом {reason}")


def request_stop(signum, _frame):
    # Let the current child finish before touching the same files.
    global interrupted
    interrupted = signum


def digest(path):
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def recovery_units(*, legacy=False):
    # A queued boot sync needs the public AWG lock to reserve its subnets.
    # Only order existing jobs. AWG-only hosts must not start VLESS.
    sync = " az-vless-sync.service" if rollback.AZ and not legacy else ""
    service = f"""[Unit]
Description=Recover interrupted {PROJECT_ID} update
After=network-online.target{sync}
Wants=network-online.target
ConditionPathExists={JOURNAL}/pending.json
ConditionPathExists=!{JOURNAL}/manual

[Service]
Type=oneshot
UMask=0077
NoNewPrivileges=yes
LimitCORE=0
PrivateTmp=yes
ProtectKernelLogs=yes
# Doctor reads module metadata after rollback. Keep it visible but read-only.
ReadOnlyPaths=-/usr/lib/modules
# ss -p needs access to other services' /proc/<pid>/fd for the pre-update port check.
SystemCallFilter=~@module ptrace process_vm_readv process_vm_writev
ProtectClock=yes
LockPersonality=yes
InaccessiblePaths=-/root/.ssh -/root/.gnupg -/root/.aws
RestrictNamespaces=mnt net
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETUID CAP_SETGID CAP_KILL CAP_SYS_ADMIN CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SYS_PTRACE
ExecStart=/usr/bin/python3 -EsB {JOURNAL}/bin/safe_update.py --automatic
"""
    timer = f"""[Unit]
Description=Check interrupted {PROJECT_ID} update

[Timer]
OnActiveSec=30s
OnUnitInactiveSec=30s
AccuracySec=5s

[Install]
WantedBy=timers.target
"""
    return service, timer


def legacy_https_drop(units):
    return (units / "nginx.service.d/az-hub-update-https.conf",
            f"[Service]\nExecStartPre=-/usr/bin/python3 -IB {JOURNAL}/https_socket.py --pending\n".encode())


def https_guard_module():
    # Recovery runs from the frozen journal, without access to the checkout.
    path = (JOURNAL / "https_socket.py" if BIN == JOURNAL / "bin"
            else BIN.parents[1] / "vless/https_socket.py")
    spec = importlib.util.spec_from_file_location("https_socket", path)
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    return guard


def managed_https(guard):
    private = guard.PRIVATE
    for path, mode in ((private, 0o700), (private / "web", 0o755)):
        st = path.lstat()
        check(path.resolve() == path and stat.S_ISDIR(st.st_mode) and not st.st_uid
              and stat.S_IMODE(st.st_mode) == mode, f"Проверьте каталог {path}")
    listener = private / "web/https.sock"
    st = listener.lstat()
    check(stat.S_ISSOCK(st.st_mode) and not st.st_uid and st.st_nlink == 1, f"Проверьте сокет {listener}")
    # The boot helper imports the installed site's renderer. Keep its search
    # path separate from AWG imports, in particular during rollback.
    original = sys.path.copy()
    try:
        check(guard.managed_site(), "Проверьте конфигурацию общего HTTPS")
    finally:
        sys.path[:] = original


def legacy_https_guard(protected=None):
    """Cover standalone --safe-update on a shared 443 predating the VLESS boot guard."""
    if not rollback.AZ:
        return
    drop, body = legacy_https_drop(rollback.SYSTEM)
    directory = drop.parent
    helper = JOURNAL / "https_socket.py"
    if protected is not None:
        if ("tcp 0.0.0.0:443" not in (protected.get("entry") or ()) or "nginx.service" not in protected["units"]):
            return
        guard = https_guard_module()
        if not os.path.lexists(guard.PRIVATE / "web/https.sock"):
            return
        managed_https(guard)
        directory.mkdir(mode=0o755, exist_ok=True)
    if not directory.exists() or (protected is None and not os.path.lexists(drop)):
        return
    st = directory.lstat()
    check(directory.resolve() == directory and stat.S_ISDIR(st.st_mode) and not st.st_uid and not st.st_mode & 0o022,
          f"Проверьте каталог {directory}")
    if os.path.lexists(drop):
        st = drop.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid or st.st_mode & 0o022 or drop.read_bytes() != body:
            check(protected is None, f"Уже существует чужой файл {drop}")
            return
        if protected is None:
            drop.unlink()
            sync_dir(directory)
    if protected is not None:
        missing = []
        for path, data, _ in guard.artifacts(rollback.SYSTEM):
            if not os.path.lexists(path):
                missing.append(path.name)
            else:
                check(guard.matches(path, data), f"Уже существует чужой файл {path}")
        if not missing:
            return
        archive.atomic(helper, (BIN.parents[1] / "vless/https_socket.py").read_bytes())
        sync_dir(JOURNAL)
        archive.atomic(drop, body)
        drop.chmod(0o644)
        sync_dir(directory)
        return missing


def publish_https_guard():
    """Keep the pending guard live until both permanent files are durable."""
    guard = https_guard_module()
    managed_https(guard)

    def write(path, data, mode):
        archive.atomic(path, data)
        path.chmod(mode)
        sync_dir(path.parent)

    if guard.install(rollback.SYSTEM, write):
        run("systemctl", "daemon-reload")


def rollback_https_guard(missing):
    guard = https_guard_module()
    for path, data, _ in reversed(guard.artifacts(rollback.SYSTEM)):
        if path.name in missing and os.path.lexists(path) and guard.matches(path, data):
            path.unlink()
            sync_dir(path.parent)


def sync_recovery_timer():
    # systemctl may create or remove the wants directory along with the link.
    wants = rollback.SYSTEM / "timers.target.wants"
    if wants.is_dir():
        sync_dir(wants)
    sync_dir(rollback.SYSTEM)


def arm(target, before, protected, *, server_key=False):
    # Freeze the *local* recovery code. Never execute scripts supplied by an imported archive.
    for directory in (BIN, BIN.parent / "obfuscation"):
        out = JOURNAL / directory.name
        out.mkdir(exist_ok=True)
        sources = {p.name: p for p in directory.iterdir() if p.suffix in (".py", ".sh")}
        for old in out.iterdir():
            if old.suffix in (".py", ".sh") and old.name not in sources:
                old.unlink()
        for name, src in sources.items():
            archive.atomic(out / name, src.read_bytes())
        sync_dir(out)
    service, timer = recovery_units()
    for suffix, content in ((".service", service), (".timer", timer)):
        path = rollback.SYSTEM / (WATCH + suffix)
        check(not path.is_symlink() and (not path.exists() or
              path.read_text().startswith(content.splitlines()[0] + "\n" + content.splitlines()[1] + "\n")),
              f"Уже существует чужой файл {path}")
        archive.atomic(path, content.encode())
        path.chmod(0o644)  # Public systemd definitions contain no credentials.
    missing = legacy_https_guard(protected)
    run("systemctl", "daemon-reload")
    (JOURNAL / "manual").unlink(missing_ok=True)
    data = dict(archive=str(target), digest=digest(target), before=before, protected=protected, server_key=server_key,
                https_missing=missing,
                lock=os.readlink(f"/proc/self/fd/{public_fd}"),
                original=sorted(p.name for p in ETC.iterdir()),
                result=os.environ.get("AWG_UPDATE_RESULT"))
    with target.open("rb") as f:
        os.fsync(f.fileno())
    sync_dir(target.parent)
    # Both the backup folder and the journal can be new. Persist their
    # directory entries and the boot-time recovery path before arming.
    sync_dir(target.parent.parent)
    sync_dir(JOURNAL.parent)
    run("systemctl", "enable", "--now", WATCH + ".timer")
    sync_recovery_timer()
    archive.atomic(JOURNAL / "pending.json", json.dumps(data).encode())
    sync_dir(JOURNAL)
    return missing


def finish(committed=False):
    if not committed:
        missing = json.loads((JOURNAL / "pending.json").read_text()).get("https_missing")
        if missing:
            rollback_https_guard(missing)
    if committed and os.environ.get("AWG_UPDATE_RESULT", "").startswith("/var/lib/az-hub/update/awg-"):
        # One durable commit point shared with the outer coordinator, even
        # when power fails before the optional bot receipt can be written.
        os.replace(JOURNAL / "pending.json", JOURNAL / "completed.json")
    else:
        (JOURNAL / "pending.json").unlink()
    (JOURNAL / "manual").unlink(missing_ok=True)
    sync_dir(JOURNAL)
    try:
        legacy_https_guard()
    except (OSError, RuntimeError) as exc:
        print(f"Проверьте временную настройку nginx — {exc}", file=sys.stderr)
    try:
        run("systemctl", "disable", "--now", WATCH + ".timer")
        sync_recovery_timer()
    except (OSError, RuntimeError, subprocess.CalledProcessError):
        print(f"Отключите {WATCH}.timer вручную. Завершённая операция не повторится.", file=sys.stderr)


def unexpected():
    known = json.loads((JOURNAL / "pending.json").read_text())["original"]
    extra = sorted(p.name for p in ETC.iterdir() if p.name not in known
                   and (p.suffix in (".conf", ".env", ".v3", ".meta") or p.name == "server_host"))
    check(not extra, f"Новые файлы оставлены для ручной проверки в {ETC}: {extra}")


def expire(stage, services, entries, live):
    """Use the same revocation rules as restore, including exported links and QR."""
    ledger = stage / archive.STATE / "expiry.tsv"
    if not ledger.exists() or not any(int(row.split("\t")[2]) <= time.time()
                                      for row in ledger.read_text().splitlines() if row):
        return
    config = stage / "amneziawg"
    original = {iface: digest(config / (iface + ".conf")) for iface in services}
    archive.clients(stage, services)
    for path, item, src in entries:
        if path in (DEST / "expiry.tsv", az_paths.data(DEST) / "expiry.tsv"):
            archive.atomic(src, ledger.read_bytes())
    if live:
        for iface, (unit, _, _, _) in services.items():
            name = iface + ".conf"
            if digest(config / name) != original[iface]:
                archive.replace(config / name, ETC / name)
                if active(unit):
                    run("systemctl", "restart", unit)
        archive.replace(stage / archive.CLIENTS, az_paths.data(DEST) / "clients")
        archive.replace(ledger, az_paths.data(DEST) / ledger.name)


@contextmanager
def workspace():
    # Private, fixed location allows cleanup after SIGKILL, even for encrypted archives.
    JOURNAL.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(not JOURNAL.is_symlink() and JOURNAL.stat().st_uid == os.getuid()
          and not JOURNAL.stat().st_mode & 0o077, f"Проверьте права {JOURNAL}")
    scratch = JOURNAL / "unpacked"
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(mode=0o700)
    try:
        yield scratch / "stage"
    finally:
        shutil.rmtree(scratch)


def resume(automatic):
    pending = JOURNAL / "pending.json"
    if not pending.exists():
        print("Нет прерванного обновления")
        return
    if automatic and (JOURNAL / "manual").exists():
        return
    data = json.loads(pending.read_text())
    check(os.path.samefile(public_fd, data["lock"]), "Изменилась блокировка операции")
    target = Path(data["archive"])
    if data.get("result"):
        os.environ["AWG_UPDATE_RESULT"] = data["result"]
    try:
        # A killed process may have left decrypted temporary data.
        scratch = JOURNAL / "unpacked"
        if scratch.exists():
            shutil.rmtree(scratch)
        check(digest(target) == data["digest"], "Архив изменён")
        if target.suffix == ".enc" and data.get("server_key"):
            from az_schedule import server_password
            os.environ["BACKUP_PASS"] = server_password(JOURNAL.parent / "az-hub-schedules", create=False)
        if target.suffix == ".enc" and not os.environ.get("BACKUP_PASS"):
            check(not automatic and sys.stdin.isatty(), "Для восстановления нужен пароль архива")
            import getpass
            os.environ["BACKUP_PASS"] = getpass.getpass("Пароль архива: ")
        with workspace() as stage:
            try:
                key = az_paths.data(DEST) / ".backup-signing-key"
                if (DEST / az_paths.TRANSFER).is_file() and not key.exists():
                    # Power may have failed between moving the key and flipping
                    # the layout marker. Only consult the two fixed locations.
                    other = DEST.parent.parent / az_paths.REL / key.name
                    key = DEST / key.name if other == key else other
                archive.unpack(target, stage, key)
            except SystemExit as exc:
                raise ValueError("Не удалось открыть архив. Проверьте пароль") from exc
            os.environ.pop("BACKUP_PASS", None)
            config = stage / "amneziawg"
            services = archive.validate(config, archive.env(config / "services.env"))
            entries = rollback.load(stage, DEST)
            os.environ["AWG_LOCK"] = str(target.parent / "operations.lock")
            os.environ["AWG_RECOVERY_OWNER"] = PROJECT_ID
            recover(stage, target, entries, data["before"], services, RuntimeError("Прерванное обновление"), data.get("protected"))
    except UpdateFailure:
        raise
    except Exception as exc:
        report("recovery_failed", target)
        raise UpdateFailure(f"Проверьте архив {target}. {exc}", 3) from exc


def recover(stage, target, entries, before, services, cause, protected):
    print(f"Ошибка обновления или проверки — {cause}", file=sys.stderr, flush=True)
    report("recovering", target)
    print(f"Возвращаю предыдущую версию из {target}", flush=True)
    try:
        expire(stage, services, entries, live=False)
        rollback.restore(stage, ETC, DEST, entries, before, active, run)
    except Exception as exc:
        report("recovery_failed", target)
        raise UpdateFailure(f"Откат не завершён. Проверьте службы и архив {target}. Ошибка — {exc}", 3) from exc
    print("Файлы возвращены. Повторно проверяю службы и туннели.", flush=True)
    try:
        # Older installed doctors may return 0 on errors or lack --strict.
        run("bash", BIN / "awg-doctor.sh", "--deep", "--strict", env=dict(os.environ, AWG_DOCTOR_AWG_ONLY="1"))
        verify_profiles(stage, after_legacy_probe=True)
        expire(stage, services, entries, live=True)
        check_live(services)
        verify_profiles(stage)
        unexpected()
        for path, item, src in entries:
            check(rollback.matches(path, item, src), f"Не восстановлен файл {path}")
        if protected is not None:
            host_guard.verify(protected)
        if before[3] is not None:
            check(active("awg-bot") == before[3], "Проверьте состояние Telegram-бота")
    except Exception as exc:
        report("recovery_failed", target)
        raise UpdateFailure(f"Файлы возвращены, но повторная проверка не прошла. "
                            f"Проверьте сервер вручную. Архив {target}. Ошибка — {exc}", 3) from exc
    finish()
    report("rolled_back", target)
    raise UpdateFailure(f"Обновление отменено. Предыдущая версия восстановлена и проверена. "
                        f"Архив — {target}", 2) from cause


def update(repo, folder):
    def git(*args):
        return run("git", "-C", repo, *args, capture_output=True, text=True).stdout.strip()

    revision = git("rev-parse", "HEAD")
    short = git("rev-parse", "--short=12", "HEAD")
    branch = git("branch", "--show-current")
    if not branch and rollback.AZ:
        from component_bundle import checkout_channel
        branch = checkout_channel(repo)
    check(branch and branch == os.environ.get("AWG_REPO_BRANCH", branch), "Проверьте ветку Git")
    check((ETC / "services.env").is_file() and DEST.is_dir(), "Сначала установите AWG")
    check(not any((ETC / name).exists() for name in (".restore-in-progress", ".migrate-in-progress")),
          "Сначала завершите восстановление или миграцию")
    host_guard.check_dropins()
    host_guard.check_awg_base()
    bot_active = active("awg-bot") if UNIT.is_file() else None
    print("1/3 Создаю и проверяю резервную копию", flush=True)
    target = folder / "backup.tar.gz"
    server_key = not os.environ.get("BACKUP_PASS")
    if server_key:
        from az_schedule import server_password
        os.environ["BACKUP_PASS"] = server_password(JOURNAL.parent / "az-hub-schedules")
    with workspace() as stage:
        try:
            run("bash", BIN / "awg-backup.sh", "backup", target, "--include-legacy-bot", "--for-update")
            target = Path(str(target) + ".enc")
            archive.unpack(target, stage, az_paths.data(DEST) / ".backup-signing-key")
        finally:
            os.environ.pop("BACKUP_PASS", None)
        config = stage / "amneziawg"
        services = archive.validate(config, archive.env(config / "services.env"))
        if bot_active is not None:
            bot = archive.env(stage / archive.STATE / "bot.env")
            check(bot.get("AWG_BOT_TOKEN") and bot.get("AWG_BOT_ADMINS"),
                  "В копии нет действующих настроек бота")
        print(f"Копия проверена — {target}", flush=True)
        entries = rollback.load(stage, DEST)
        before = rollback.status(services, active, bot_active)
        protected = host_guard.snapshot()
        missing = arm(target, before, protected, server_key=server_key)
        try:
            checkpoint()
            expire(stage, services, entries, live=True)
            report("updating", target)
            print(f"2/3 Обновляю {branch} до {revision[:12]} без диалога", flush=True)
            run("bash", repo / "install.sh", "--update", env=dict(os.environ, AWG_VERIFY_UPDATE="1"))
            checkpoint()
            report("checking", target)
            print("3/3 Проверяю установленную версию, настройки и туннели", flush=True)
            check((DEST / (PREFIX + "branch")).read_text().strip() == branch and
                  (DEST / (PREFIX + "rev")).read_text().strip() == short
                  and revision == git("rev-parse", "HEAD"), "Не совпадает установленная версия")
            verify_saved(stage, bot_active)
            run("bash", DEST / "awg-doctor.sh", "--deep", "--strict", env=dict(os.environ, AWG_DOCTOR_AWG_ONLY="1"))
            verify_saved(stage, bot_active)
            expire(stage, services, entries, live=True)
            verify_saved(stage, bot_active)
            check_live(services)
            unexpected()
            # Repair derived files only after comparing the original bytes.
            # The rollback snapshot retains the previous layout and contents.
            archive.exports(az_paths.data(DEST) / "clients", DEST, "--migrate-tree")
            host_guard.verify(protected)
            checkpoint()
            if missing:
                publish_https_guard()
                checkpoint()
        except (Exception, KeyboardInterrupt) as exc:
            recover(stage, target, entries, before, services, exc, protected)
    finish(committed=True)
    import az_ovpn_speed
    speed_ok = az_ovpn_speed.after_update(DEST)
    import az_bot_envs
    az_bot_envs.collect(DEST, UNIT)
    report("ok", target, speed_ok=speed_ok)
    print(f"Обновление и проверка прошли успешно. Резервная копия — {target}")


@contextmanager
def exclusive(public):
    global public_fd
    with public.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        public_fd = lock.fileno()
        original = {k: os.environ.get(k) for k in ("AWG_LOCK", "AWG_RECOVERY_OWNER")}
        try:
            yield
        except UpdateFailure as exc:
            if exc.code == 3:
                archive.atomic(JOURNAL / "manual", b"1")
            raise
        finally:
            public_fd = None
            for key, value in original.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


def main(repo):
    check(os.geteuid() == 0, "Запустите от root")
    # Public lock excludes client edits, expiry and other updates throughout
    # the transaction. Nested backup, bot refresh and doctor share a private one.
    public = Path(os.environ.get("AWG_LOCK", LOCK))
    pending = JOURNAL / "pending.json"
    if str(repo) in ("--recover", "--automatic") and pending.exists():
        try:
            public = Path(json.loads(pending.read_text())["lock"])
        except FileNotFoundError:
            return  # The active update just completed.
    with exclusive(public):
        if str(repo) in ("--recover", "--automatic"):
            return resume(str(repo) == "--automatic")
        check(not (JOURNAL / "pending.json").exists(),
              f"Сначала завершите откат: python3 -EsB {JOURNAL}/bin/safe_update.py --recover")
        base = Path(os.environ.get("AWG_BACKUP_DIR", "/root"))
        for tree in (ETC, DEST):
            check(not base.resolve().is_relative_to(tree.resolve()), "Выберите каталог копий вне файлов AWG")
        folder = Path(tempfile.mkdtemp(prefix="az-awg2-before-update-", dir=base.resolve()))
        print(f"Каталог резервной копии — {folder}", flush=True)
        os.environ["AWG_RECOVERY_OWNER"] = PROJECT_ID
        os.environ["AWG_LOCK"] = str(folder / "operations.lock")
        try:
            update(repo, folder)
        finally:
            (folder / "operations.lock").unlink(missing_ok=True)


if __name__ == "__main__":
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, request_stop)
    try:
        main(Path(sys.argv[1]))
    except UpdateFailure as exc:
        if exc.code == 3:
            print(f"После проверки повторите: python3 -EsB {JOURNAL}/bin/safe_update.py --recover", file=sys.stderr)
        print(exc, file=sys.stderr)
        sys.exit(0 if exc.code == 2 and sys.argv[1] == "--automatic" else exc.code)
    except BlockingIOError:
        if sys.argv[1] == "--automatic":
            sys.exit(0)
        sys.exit("Другая операция AWG уже выполняется. Повторите позже")
    except (RuntimeError, OSError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        sys.exit(f"safe-update: {exc}")
