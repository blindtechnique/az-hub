"""Durable undo journal for the bot installer. Also runs from a private frozen copy."""
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path("/var/lib/az-hub/update")
PROGRAM = Path("/opt/antizapret-awg")
UNITS = Path("/etc/systemd/system")
WATCH = "az-hub-update-recover"
LOCK = Path("/run/az-hub-components.lock")
AWG = Path("/var/lib/az-awg2-update")
CURRENT = Path("/opt/antizapret-vless/current")
VLESS_PENDING = Path("/etc/antizapret-vless/pending.json")
SOCKET = "az-hub-page.socket"
# A running 1.5.x updater freezes its own watchdog before loading the target
# checkout's management.py. Only replace these known, compatible watchdogs.
LEGACY_WATCHDOGS = {
    "c9524a0946c0666ff52388fad457a729cc9224b4743ea4673a00b206cd3b4c46",  # 1.5.0
    "7986c8b57abfb7c416ace901a0ab58890aa6db639e4a168b4972eba704ba95c1",  # 1.5.1
}


def run(*args, **kwargs):
    sp.run(args, check=True, stdin=sp.DEVNULL, **kwargs)


def check_vless(runner):
    # Let sync take the lock between doctor calls. The last probe at +21s
    # covers one 15s timer interval, 1s accuracy and 5s of startup slack.
    delays = (0, 1, 2, 4, 6, 8)
    for attempt, delay in enumerate(delays, 1):
        if delay:
            time.sleep(delay)
        try:
            runner("/usr/local/bin/az-vless", "doctor", stdout=sp.DEVNULL,
                   stderr=sp.PIPE, timeout=120)
            return
        except sp.CalledProcessError as exc:
            reason = exc.stderr or ""
            if isinstance(reason, bytes):
                reason = reason.decode(errors="replace")
            if (attempt == len(delays) or exc.returncode != 1
                    or reason.strip() != "Не подтверждено поколение Xray"):
                print(reason.strip(), file=sys.stderr)
                raise


def sync(folder):
    fd = os.open(folder, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, content, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
            os.replace(tmp, path)
            sync(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    check(not path.is_symlink() and (not path.exists() or path.is_file()), f"Проверьте {path}")
    if path.exists():
        return path.read_bytes(), path.stat().st_mode & 0o777


def signature(item):
    return None if item is None else [digest(item[0]), item[1]]


def file_change(previous, target):
    return {"old": signature(previous),
            "content": base64.b64encode(previous[0]).decode() if previous else None,
            "allowed": [signature(target)]}


def release(root):
    # A rollback may itself have created a fresh release before losing power.
    return {f.name: digest(f.read_bytes()) for f in sorted(root.iterdir()) if f.is_file()}


def install_watch():
    definitions = {
        "service": f"""[Unit]
Description=Recover interrupted AZ Hub update
After=network-online.target az-awg2-recover.service
After=antizapret.service nginx.service az-vless-sync.service az-hub-page.socket awg-bot.service
Wants=network-online.target
ConditionPathExists={ROOT}/pending.json
ConditionPathExists=!{ROOT}/manual

[Service]
Type=oneshot
UMask=0077
NoNewPrivileges=yes
LimitCORE=0
PrivateTmp=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectClock=yes
LockPersonality=yes
InaccessiblePaths=-/root/.ssh -/root/.gnupg -/root/.aws
RestrictNamespaces=mnt net
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_SETUID CAP_SETGID CAP_KILL CAP_SYS_ADMIN CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
TimeoutStartSec=15min
ExecStart=/usr/bin/python3 -IB {ROOT}/recover.py --automatic
StandardOutput=append:/var/log/az-awg-update.log
StandardError=inherit
""",
        "timer": """[Unit]
Description=Check interrupted AZ Hub update

[Timer]
OnActiveSec=20s
OnUnitInactiveSec=20s
AccuracySec=2s

[Install]
WantedBy=timers.target
"""}
    for suffix, text in definitions.items():
        path = UNITS / f"{WATCH}.{suffix}"
        check(not path.is_symlink() and (not path.exists() or
              path.read_text().splitlines()[:2] == text.splitlines()[:2]), f"Чужая служба {path}")
        atomic(path, text.encode(), 0o644)
    run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", WATCH + ".timer")
    sync(UNITS / "timers.target.wants")


def stop_watch():
    try:
        run("systemctl", "disable", "--now", WATCH + ".timer")
        # systemctl may remove the wants directory with its last symlink.
        try:
            sync(UNITS / "timers.target.wants")
        except FileNotFoundError:
            pass
        sync(UNITS)
    except (OSError, sp.CalledProcessError):
        print("Проверьте таймер", WATCH, flush=True)


def validate_root():
    st = ROOT.lstat()
    check(ROOT.is_dir() and ROOT.resolve() == ROOT and st.st_uid == os.getuid()
          and not st.st_mode & 0o077, f"Проверьте права {ROOT}")


def pending():
    return (ROOT / "pending.json").exists()


def status_path(path):
    # A CLI update may have crossed the layout boundary since it started.
    state = PROGRAM.parent.parent / "var/lib/az-hub/state"
    if path.parent in (PROGRAM, state) and path.name in (".console-update.json", "az-update-status.json.safe"):
        if (PROGRAM / ".state-transfer-v1").exists():
            return None  # Publishing a second copy would block the transfer.
        return (state if (PROGRAM / ".state-v1").is_file() else PROGRAM) / path.name
    return path


def layout_record(data):
    return ROOT / (Path(data["receipt"]).name + ".layout")


def prepare_layout(paths):
    """Run from the target checkout before standalone tools stop any writers."""
    if not pending():
        return
    validate_root()
    data = json.loads((ROOT / "pending.json").read_bytes())
    check(not data["awg"] and data["step"] == "tools", "Сначала завершите обновление AZ Hub")
    watchdog = ROOT / "recover.py"
    previous = read(watchdog)
    source = Path(__file__)
    body = source.read_bytes()
    check(previous and previous[1] == 0o600 and
          (previous[0] == body or digest(previous[0]) in LEGACY_WATCHDOGS),
          "Неизвестный обработчик восстановления AZ Hub")
    helper = (source.parents[1] / "overlay/bin/az_paths.py").read_bytes()
    checksum = digest(helper)
    frozen = ROOT / ("paths-" + checksum + ".py")
    if os.path.lexists(frozen):
        check(read(frozen) == (helper, 0o600), "Изменён обработчик переноса данных")
    else:
        atomic(frozen, helper)
    if previous[0] != body:
        atomic(watchdog, body)
    writers = paths._writers() if PROGRAM == paths.PROGRAM else set()
    # A previous release rewrites pending.json on every step. Bind this
    # additional record to its unique receipt, independently of those writes.
    record = layout_record(data)
    check(not os.path.lexists(record), "Перенос уже подготовлен")
    atomic(record, json.dumps(dict(sha256=checksum, writers=sorted(writers),
                                   active=sorted(paths._active(writers)))).encode())


def layout_undo(data):
    if data.get("awg") or data.get("step") != "tools" or not data.get("receipt"):
        return None
    record = read(layout_record(data))
    if record is None:
        return None
    check(record[1] == 0o600, "Проверьте права на запись переноса данных")
    info = json.loads(record[0])
    checksum = info["sha256"]
    check(len(checksum) == 64 and all(c in "0123456789abcdef" for c in checksum),
          "Неверная запись переноса данных")
    frozen = ROOT / ("paths-" + checksum + ".py")
    script = read(frozen)
    check(script and script[1] == 0o600 and digest(script[0]) == checksum,
          "Изменён обработчик переноса данных")
    # Never import from the partially replaced installation or the data tree.
    return runpy.run_path(str(frozen)), info


class Journal:
    def __init__(self, data):
        self.data = data

    @classmethod
    def arm(cls, plan, status, backup, awg, *, bot=True):
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        validate_root()
        check(not pending(), "Сначала завершите восстановление AZ Hub")
        sync(ROOT.parent)
        atomic(ROOT / "recover.py", Path(__file__).read_bytes())
        install_watch()
        (ROOT / "manual").unlink(missing_ok=True)
        receipt = ROOT / ("awg-" + secrets.token_hex(12) + ".json")
        journal = cls(dict(target=plan["target"], sha=plan["sha"], status=str(status),
                           backup=str(backup), bot=bot, awg=awg, receipt=str(receipt), files={},
                           step="backup", managed=False))
        journal.save()
        return journal

    def save(self, **fields):
        self.data.update(fields)
        atomic(ROOT / "pending.json", json.dumps(self.data).encode())

    def stage_files(self, desired, managed=False, **fields):
        for path, target in desired.items():
            previous = read(path)
            if previous == target:
                continue
            key = str(path)
            if key not in self.data["files"]:
                self.data["files"][key] = file_change(previous, target)
                continue
            entry = self.data["files"][key]
            check(signature(previous) == entry["old"] or signature(previous) in entry["allowed"],
                  f"Файл изменился во время обновления {path}")
            entry["allowed"].append(signature(target))
        self.save(managed=managed or self.data["managed"], **fields)

    def report(self, phase):
        record = {k: self.data[k] for k in ("backup", "sha", "target")}
        record.update(phase=phase, time=int(time.time()),
                      step=None if phase == "ok" else self.data["step"])
        path = status_path(Path(self.data["status"]))
        if path is not None:
            atomic(path, json.dumps(record).encode())

    def finish(self):
        (ROOT / "pending.json").unlink()
        sync(ROOT)
        (ROOT / "manual").unlink(missing_ok=True)
        Path(self.data["receipt"]).unlink(missing_ok=True)
        layout_record(self.data).unlink(missing_ok=True)
        stop_watch()


def restore_files(data):
    layout = layout_undo(data)
    state = PROGRAM.parent.parent / "var/lib/az-hub/state"
    todo = []
    for name, entry in reversed(data["files"].items()):
        path = Path(name)
        if (layout and path.parent == state and path.name in ("bot.env", ".hub-channel")
                and not os.path.lexists(path) and os.path.lexists(PROGRAM / path.name)):
            # A second interruption may have already moved this file back.
            path = PROGRAM / path.name
        current = signature(read(path))
        if current == entry["old"]:
            continue
        check(current in entry["allowed"], f"Файл изменён вручную {path}")
        old = entry["old"]
        raw = base64.b64decode(entry["content"], validate=True) if old else None
        check(not old or digest(raw) == old[0], f"Повреждена копия {path}")
        todo.append((path, current, raw, old))

    # Validate the whole set before the first replacement. Re-check each write.
    if layout:
        paths, info = layout
        if PROGRAM == paths["PROGRAM"]:
            paths["_quiesce"](set(info["writers"]))
    if data.get("standalone"):
        enabled, active = data["timer"]
        for name, target in data["links"].items():
            path = Path(name)
            check(not os.path.lexists(path) or (path.is_symlink() and path.readlink() == Path(target)),
                  f"Изменена ссылка {path}")
        if active != "active":
            sp.run(["systemctl", "stop", "awg-stats.timer"], check=False)
        if enabled != "enabled":
            sp.run(["systemctl", "disable", "awg-stats.timer"], check=False)
        for name, target in data["links"].items():
            path = Path(name)
            if path.is_symlink() and path.readlink() == Path(target):
                path.unlink()
                sync(path.parent)
    for path, current, raw, old in todo:
        check(signature(read(path)) == current, f"Изменён файл {path}")
        if old is None:
            path.unlink()
            sync(path.parent)
        else:
            atomic(path, raw, old[1])
    if layout:
        paths["revert"](PROGRAM)
    if data["files"] or layout:
        run("systemctl", "daemon-reload")
    if layout and info["active"]:
        run("systemctl", "start", *info["active"])
    if data["managed"]:
        run("nginx", "-t")
        run("systemctl", "reload", "nginx")
    # A layout migration already restarted the original active writers above.
    if not layout and data.get("standalone") and data.get("bot", True):
        run("systemctl", "restart", "awg-bot")


def check_vless_source(item):
    old = Path(item["old"])
    check(not old.is_symlink() and release(old) == item["files"]
          and not any((old / name).is_symlink() for name in item["files"]),
          "Проверьте исходную версию VLESS")
    return old


def vless_rollback_plan(item, link):
    """Validate both generations before either rollback path touches shared HTTPS."""
    current = link.resolve(strict=True)
    check(link.is_symlink() and current.parent == link.parent
          and Path(item["old"]).parent == link.parent, "Проверьте исходную версию VLESS")
    old = check_vless_source(item)
    live = release(current)
    check(not any((current / name).is_symlink() for name in live), "Проверьте текущую версию VLESS")
    # Older installs bundled setup helpers that manage.py update does not
    # copy. A completed rollback can therefore have the exact old runtime
    # without these helpers. Never relax checks on the saved source or payload.
    helpers = {"home_site.py", "management.py", "component_awg.py", "page_setup.py",
               "https_reinstall.py", "components.py", "page_server.py"}
    runtime = {name: sha for name, sha in item["files"].items() if name not in helpers}
    restored = live == item["files"] or ({"xray", "manage.py"} <= runtime.keys() and live == runtime)
    if not restored:
        check(all(live.get(name) == sha for name, sha in item["new"].items()),
              "Установлена другая версия VLESS")
    return old, restored


def restore_vless(item, *, files=None):
    old, restored = vless_rollback_plan(item, CURRENT)
    if files is not None:
        restore_files(files)
    if not restored or VLESS_PENDING.exists():
        # manage.update takes its own lock, honours pending revocations and
        # renders old code from live state. Never restore an old users database.
        run("/usr/bin/python3", "-B", old / "manage.py", "update", "--xray",
            old / "xray", "--sha256", item["files"]["xray"])


def committed(data):
    if data.get("committed"):
        return True
    if data["step"] != "tools" or not data["awg"]:
        return False
    marker = AWG / "completed.json"
    if marker.is_file() and json.loads(marker.read_bytes()).get("result") == data["receipt"]:
        return True
    receipt = Path(data["receipt"])
    return receipt.exists() and json.loads(receipt.read_bytes()).get("phase") == "ok"


def recover(automatic):
    if not pending() or (automatic and (ROOT / "manual").exists()):
        return
    validate_root()
    journal = Journal(json.loads((ROOT / "pending.json").read_bytes()))
    data = journal.data
    try:
        # The AWG watchdog must restore its own snapshot first. It may include
        # some shared tools already replaced by the web stage.
        if data["awg"] and (AWG / "pending.json").exists():
            check(not (AWG / "manual").exists(), "Завершите восстановление AWG")
            if automatic:
                return
            raise ValueError("Ожидается восстановление AWG")
        journal.report("recovering")
        done = committed(data)
        if not done:
            if data.get("vless"):
                restore_vless(data["vless"], files=data)
            else:
                restore_files(data)
        if data.get("has_vless"):
            check_vless(run)
        if data.get("page"):
            run("systemctl", "is-active", "--quiet", SOCKET)
        if data.get("bot", True):
            run("systemctl", "is-active", "--quiet", "awg-bot")
        journal.report("ok" if done else "rolled_back")
    except Exception:
        atomic(ROOT / "manual", b"1")
        journal.report("recovery_failed")
        raise
    journal.finish()


def main(automatic):
    with LOCK.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if automatic:
                return
            raise
        recover(automatic)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] not in (["--automatic"], ["--recover"]):
        sys.exit("Укажите --recover")
    main(sys.argv[1] == "--automatic")
