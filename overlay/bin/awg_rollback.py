# SPDX-License-Identifier: GPL-3.0-or-later
"""Local rollback for an update and its journal. Never apply paths from an imported backup."""
import filecmp
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

import awg_archive as archive
import az_paths

BIN = Path(__file__).resolve().parent
LOCAL = Path("/usr/local/bin")
SYSTEM = Path("/etc/systemd/system")
AZ = archive.STATE == "awgstate"
TIMERS = ("awg-stats.timer", "awg-expire.timer")


def targets(dest, *, transferred=None):
    # Include destinations that do not exist yet, so a failed first upgrade
    # also removes newly deployed files. Leave unrelated /opt contents alone.
    names = {"bot/awg_bot.py", "bot/client_card.py", "bot/client_connections.py", "bot/mt_card.py", "bot/client_portal.py", "bot/client_requests.py", "bot/client_support.py", "bot/request_review.py", "bot/client_downloads.py", "bot/client_guide.py", "bot/client_hwid.py", "bot/client_creation.py", "bot/client_templates.py", "bot/client_list.py", "bot/client_limits.py",
             "bot/profile_files.py", "bot/profile_status.py", "bot/client_routes.py", "bot/client_confirm.py", "bot/client_workflow.py", "bot/bot_workers.py", "bot/message_format.py", "bot/bot_info.py", "bot/profile_actions.py", "bot/legacy_clients.py", "bot/client_groups.py", "bot/registry_reader.py", "bot/client_sharing.py", "bot/page_appearance.py", "bot/antizapret_settings.py", "bot/protocol_settings.py", "bot/awg_settings.py", "bot/vless_settings.py", "bot/vless_clients.py", "bot/bot_updates.py", "bot/hub_update.py", "bot/update_install.py", "bot/update_recovery.py", "bot/vless_delivery.py", "bot/archive_core.py", "bot/archive_bridge.py", "bot/dialog_storage.py", "bot/backup_restore.py", "bot/bot_schedule.py", "bot/bot_notifications.py", "bot/notify_sources.py", "bot/telegram_store.py", "bot/telegram_transport.py", "bot/telegram_gateway.py", "bot/telegram_policy.py", "bot/bot_admins.py", "components.pyz", "bot/bot_components.py", "bot/bot_doctor.py", "bot/doctor_guided.py", "bot/bot_jobs.py", "bot/bot_keyboard.py", "bot/quick_keyboard.py", "bot/client_devices.py", "bot.env", "install-state.env", "expiry.tsv"}
    names.update((".layer-branch", ".layer-rev") if AZ else (".branch", ".rev", ".url", "install.sh"))
    for directory in (BIN, BIN.parent / "obfuscation"):
        names.update(p.name for p in directory.iterdir() if p.suffix in (".py", ".sh"))
    commands = {"awg-client", "awg-backup", "awg-doctor", "awg-obfuscation", "amneziawg-go"}
    commands.update({"az-awg2-update"} if AZ else {"awg3-update", "awg3", "awg-port", "awg-upstream-check"})
    units = {"awg-bot.service", "awg3@.service", "awg-stats.service", "awg-expire.service", *TIMERS}
    paths = {dest / name for name in names} | {LOCAL / name for name in commands}
    if AZ:
        if dest.parts[-2:] == ("opt", "antizapret-awg"):
            from az_state_readers import paths as readers
            paths.update(readers(dest.parent.parent))
            paths.add(dest / az_paths.MARKER)
            if transferred is None:
                transferred = az_paths.data(dest) != dest
            if transferred:
                private = dest.parent.parent / az_paths.REL
                paths = {private / p.name if p.parent == dest and az_paths.managed(p.name) else p
                         for p in paths}
        from az_access import code_dropins
        from az_bot_runtime import UNITS
        from az_kmod import hooks
        paths.update(hooks(SYSTEM.parent.parent))
        paths.update(code_dropins(SYSTEM))
        units.update(UNITS)
        units.update(("az-hub-access.timer", "az-hub-access.quota.timer",
                      "az-hub-access.service", "az-hub-access.boot.service"))
        if not os.path.lexists(LOCAL / "az-hub") or (LOCAL / "az-hub").is_symlink():
            paths.add(LOCAL / "az-hub")
        units.update(("awg-reintegrate.service", "awg-quick@.service.d/override.conf",
                      "antizapret.service.d/awg-reintegrate.conf"))
        paths.add(archive.AZ / "custom-up.sh")
    # The early DKMS build override and its executable are one rollback unit.
    paths.update({LOCAL.parent / "lib/awg-dkms/build.py", SYSTEM.parent.parent / "dkms/amneziawg.conf"})
    return sorted(paths | {SYSTEM / name for name in units})


def capture(state, dest):
    root = state / "rollback"
    root.mkdir(mode=0o700)
    entries = []
    for i, path in enumerate(targets(dest)):
        item = {"path": str(path)}
        if path.is_symlink():
            item["link"] = os.readlink(path)
        elif path.exists():
            if not path.is_file():
                raise ValueError(f"Ожидался файл {path}")
            st = path.stat()
            item.update(mode=stat.S_IMODE(st.st_mode), uid=st.st_uid, gid=st.st_gid)
            shutil.copyfile(path, root / str(i))
        entries.append(item)
    (root / "files.json").write_text(json.dumps(entries))


def load(stage, dest):
    root = stage / archive.STATE / "rollback"
    entries = json.loads((root / "files.json").read_text())
    # An interrupted upgrade can have switched directories since capture.
    # Select between two fixed lists without trusting paths from the archive.
    paths = targets(dest)
    if AZ and [str(p) for p in paths] != [e["path"] for e in entries]:
        marker = str(dest / az_paths.MARKER)
        old_layout = any(i["path"] == marker and "mode" not in i for i in entries)
        if old_layout:
            paths = targets(dest, transferred=False)
    if [str(p) for p in paths] != [e["path"] for e in entries]:
        raise ValueError("Не совпадает список файлов для отката")
    return [(p, e, root / str(i)) for i, (p, e) in enumerate(zip(paths, entries))]


def matches(path, item, src):
    if "link" in item:
        return path.is_symlink() and os.readlink(path) == item["link"]
    if "mode" not in item:
        return not path.exists() and not path.is_symlink()
    if path.is_symlink() or not path.is_file():
        return False
    st = path.stat()
    return (stat.S_IMODE(st.st_mode) == item["mode"] and st.st_uid == item["uid"]
            and st.st_gid == item["gid"] and filecmp.cmp(path, src, shallow=False))


def put(path, item, src):
    if matches(path, item, src):
        return
    if "mode" not in item and "link" not in item:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        new = Path(tmp) / "new"
        if "link" in item:
            new.symlink_to(item["link"])
        else:
            shutil.copyfile(src, new)
            if os.geteuid() == 0:
                os.chown(new, item["uid"], item["gid"])
            new.chmod(item["mode"])
        os.replace(new, path)


def enabled(unit):
    return subprocess.run(["systemctl", "is-enabled", "--quiet", unit],
                          stderr=subprocess.DEVNULL).returncode == 0


def status(services, active, bot_active):
    switches = (*TIMERS, "awg-reintegrate.service") if AZ else TIMERS
    triggers = list(TIMERS)
    if AZ:
        triggers.extend(("az-hub-access.timer", "az-vless-sync.timer"))
    if AZ and bot_active is not None:
        # Removing the unit file does not close an already listening socket.
        # These static sockets are pulled in by awg-bot.service, not enabled.
        from az_bot_runtime import UNITS
        triggers.extend(name for name in UNITS if name.endswith(".socket"))
    return ({name: enabled(name) for name in switches},
            {name: active(name) for name in triggers},
            {unit: active(unit) for unit, _, _, _ in services.values()}, bot_active)


def restore(stage, etc, dest, entries, before, active, run):
    """Attempt independent repairs even if one service cannot be restarted."""
    switches, triggers, tunnels, bot = before
    errors = []

    def attempt(fn, *args):
        try:
            fn(*args)
        except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
            errors.append(str(exc))

    def ctl(action, unit):
        attempt(run, "systemctl", action, unit)

    if bot is not None and active("awg-bot"):
        ctl("stop", "awg-bot")
    for unit in triggers:
        if active(unit):
            ctl("stop", unit)
    # Remove newly enabled links while the new unit files still exist.
    for unit, wanted in switches.items():
        if not wanted and enabled(unit):
            ctl("disable", unit)

    if AZ and any(p == dest / az_paths.MARKER and "mode" not in meta for p, meta, _ in entries):
        if (dest / az_paths.MARKER).exists() or (dest / az_paths.TRANSFER).exists():
            az_paths.revert(dest)
    private = az_paths.data(dest)
    for path, item, src in entries:
        attempt(put, path, item, src)
    config = stage / "amneziawg"
    for src in config.iterdir():
        attempt(archive.replace, src, etc / src.name)
    # Keep client directories private even with the invoking shell's default umask.
    mask = os.umask(0o077)
    try:
        attempt(archive.replace, stage / archive.CLIENTS, private / "clients")
    finally:
        os.umask(mask)
    # SQLite backup is a consistent standalone database, without sidecars.
    state = stage / archive.STATE
    for suffix in ("-wal", "-shm", "-journal", ""):
        src = state / ("stats.db" + suffix)
        attempt(archive.replace, src if src.exists() else None, private / src.name)

    attempt(run, "systemctl", "daemon-reload")
    for unit, wanted in switches.items():
        if wanted and not enabled(unit):
            ctl("enable", unit)
    for unit, running in tunnels.items():
        if running:
            ctl("restart", unit)
        elif active(unit):
            ctl("stop", unit)
    for unit, running in triggers.items():
        if running:
            ctl("start", unit)
    if bot:
        ctl("start", "awg-bot")
    for unit, running in {**triggers, **tunnels}.items():
        if active(unit) != running:
            errors.append(f"Не восстановлено состояние {unit}")
    if bot is not None and active("awg-bot") != bot:
        errors.append("Не восстановлено состояние awg-bot")
    for unit, wanted in switches.items():
        if enabled(unit) != wanted:
            errors.append(f"Не восстановлен автозапуск {unit}")
    if errors:
        raise RuntimeError("\n".join(errors))
