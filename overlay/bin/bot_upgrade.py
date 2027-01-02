"""Update the installed bot in place. Never start a disabled/stopped bot."""
from pathlib import Path
import sys
import re

REPO = Path(__file__).resolve().parents[2]
OFFICIAL = "https://raw.githubusercontent.com/blindtechnique/az-hub/"


def yes(question, default=False):
    if sys.stdin.isatty() and sys.stderr.isatty():
        import az_prompt
        if az_prompt.interactive():
            return az_prompt.confirm(question, default)
    while True:
        answer = input(question + (" [Д/н] " if default else " [д/Н] ")).strip().lower()
        if not answer:
            return default
        if answer in ("y", "yes", "д", "да"):
            return True
        if answer in ("n", "no", "н", "нет"):
            return False


def ids(raw, existing=False):
    parts = [item.strip() for item in raw.split(",")]
    if not all(re.fullmatch(r"-?[1-9][0-9]{0,18}" if existing else r"[1-9][0-9]{0,18}", item) for item in parts):
        raise ValueError("Нужны числовые Telegram ID через запятую")
    return list(dict.fromkeys(parts))


def ask_ids(prompt):
    while True:
        try:
            if sys.stdin.isatty() and sys.stderr.isatty():
                import az_prompt
                return ids(az_prompt.field(prompt))
            return ids(input(prompt))
        except ValueError as exc:
            print(exc)


def choose_admins(current):
    existing = ids(current, existing=True)
    print("Установленный Telegram-бот сохранится. Текущие администраторы — " + ", ".join(existing))
    keep = yes("Оставить всех этих администраторов?", True)
    chosen = existing.copy() if keep else ask_ids("Новый полный список ID (через запятую) ")
    if yes("Добавить ещё администратора?"):
        chosen.extend(ask_ids("Telegram ID (можно несколько через запятую) "))
    chosen = list(dict.fromkeys(chosen))
    if chosen == existing:
        return current
    print("Итоговый список администраторов — " + ", ".join(chosen))
    if not set(existing).issubset(chosen) and not yes("Убрать отсутствующих в списке администраторов?"):
        print("Сохранён прежний список.")
        return current
    return ",".join(chosen)


def field(text, key):
    values = re.findall(r"(?m)^[ \t]*" + key + r"[ \t]*=[ \t]*(.*)$", text)
    if len(values) > 1:
        raise ValueError("Повторяется параметр " + key)
    return values[0].strip().strip("'\"") if values else ""


def assign(text, key, value):
    line = key + "=" + value
    pattern = r"(?m)^[ \t]*" + key + r"[ \t]*=.*$"
    if re.search(pattern, text):
        return re.sub(pattern, lambda _: line, text)
    return text.rstrip("\n") + "\n" + line + "\n"


# --install-bot can run on a 1.2.1 layer, without the full AWG/VLESS installer.
# Deploy the workers' shared Python APIs in the same rollback scope as the bot.
WORKER_LIBRARIES = (
    "az_paths.py", "az_state_readers.py",
    "az_identity.py", "az_clients.py", "az_access.py", "az_quota.py", "az_ovpn_speed.py", "az_vless_speed.py",
    "awg-doctor-deep.py", "awg-doctor-vless.py", "az_kmod.py", "awg-doctor.sh",
    "az_share.py", "az_incy.py", "az_router.py", "az_geo.py", "awg_stats.py", "awg_archive.py",
)


def bot_files(repo, dest):
    from az_install_manifest import checkout_paths
    az_paths = checkout_paths(repo)
    helpers = (*az_paths.REGISTRY_MODULES, *az_paths.STATS_MODULES, *az_paths.DOCTOR_MODULES,
               *az_paths.MTPROXYL_MODULES, *az_paths.CALL_MODULES, *az_paths.MOVE_MODULES, *WORKER_LIBRARIES)
    if dest.parts[-2:] == ("opt", "antizapret-awg") and (dest.parent.parent / "var/lib/az-hub/controller-only").is_file():
        # A separate controller has no installer for local protocols to supply
        # these imports of the transfer agent. No VPN units or profiles.
        helpers += ("awg_state.py", "az_ovpn_events.py", "az_speed.py", "az_queues.py")
    names = ("archive_core.py", "archive_bridge.py", "dialog_storage.py", "backup_restore.py", "bot_schedule.py", "bot_notifications.py", "notify_sources.py", "telegram_store.py", "telegram_transport.py", "telegram_gateway.py", "telegram_policy.py", "bot_admins.py", "bot_components.py", "bot_doctor.py", "doctor_guided.py", "bot_jobs.py", "bot_keyboard.py", "quick_keyboard.py", "client_card.py", "client_connections.py", "mt_card.py", "client_portal.py", "client_requests.py", "client_support.py", "request_review.py", "client_downloads.py", "client_guide.py", "client_hwid.py", "client_creation.py", "client_templates.py", "client_devices.py", "client_list.py", "client_limits.py", "profile_files.py", "profile_status.py", "client_routes.py", "client_confirm.py", "client_workflow.py", "bot_workers.py", "message_format.py", "bot_info.py", "profile_actions.py", "legacy_clients.py", "client_groups.py", "registry_reader.py", "client_sharing.py", "page_appearance.py", "antizapret_settings.py", "protocol_settings.py", "awg_settings.py", "vless_settings.py", "vless_clients.py", "bot_updates.py", "hub_update.py", "update_install.py", "update_recovery.py", "vless_delivery.py", "awg_bot.py")
    return [(dest / "bot" / name, (repo / "bot" / name).read_bytes(),
             0o755 if name == "awg_bot.py" else 0o644) for name in names] + [
        (dest / name, (repo / "overlay/bin" / name).read_bytes(), 0o755)
        for name in (*helpers, "az_setup_runner.py", "az_base_update.py", "az_list_guard.py", "az_dns_guard.py", "az_warp.py",
                     "az_schedule.py", "az_awg_import.py", "az_reports.py", "az_console.py", "az_console_info.py", "az_console_common.py", "az_console_card.py", "az_console_connections.py", "az_console_delivery.py", "az_console_files.py", "az_console_components.py", "az_console_protocols.py", "az_job_limits.py")]


def legacy_service(dest, text):
    commands = re.findall(r"^ExecStart=(.*)$", text, re.M)
    legacy = re.escape(str(dest)) + r"/(?:venv|vless-bot-venv|bot-envs/cpython-\d+-[0-9a-f]{64})/bin/python "
    return len(commands) == 1 and re.fullmatch(legacy + re.escape(str(dest / "bot/awg_bot.py")), commands[0])


def previous_portal(dest, service):
    """Only the previous unit's immutable mount describes the outgoing bot."""
    import az_bot_envs
    parent = dest / "bot-envs"
    prefix = "BindReadOnlyPaths=" + str(parent) + "/"
    names = re.findall("^" + re.escape(prefix) + "(" + az_bot_envs.CODE.pattern + "):"
                       + re.escape(az_bot_envs.MOUNT) + "$", service, re.M)
    if len(names) != 1:
        return False
    tree = parent / names[0]
    module = tree / "bot/client_portal.py"
    return not any(p.is_symlink() for p in (tree, module.parent, module)) and module.is_file()


def isolated_files(dest, units, edits, python=None):
    import az_bot_runtime as runtime
    import az_paths
    unit = units / "awg-bot.service"
    if unit.is_symlink() or (az_paths.data(dest) / "bot.env").is_symlink() or (dest / "bot").is_symlink():
        raise ValueError("Проверьте пути настроек бота")
    text = ""
    if unit.exists():
        text = unit.read_text()
        current = "/run/az-hub-frontend/venv/bin/python -IB /run/az-hub-frontend/bot/awg_bot.py"
        commands = re.findall(r"^ExecStart=(.*)$", text, re.M)
        if commands not in ([current], ["/usr/bin/env AZ_HUB_BOT_ISOLATED=1 " + current]) and not legacy_service(dest, text):
            raise ValueError("Нестандартная служба бота. Проверьте ExecStart")
    # Inspect the old generation before deployment can recreate a missing tree.
    retired = dest.parts[-2:] == ("opt", "antizapret-awg") and not previous_portal(dest, text)
    result = runtime.deployment(dest, units, edits, python or runtime.prepare(dest))
    # A release without /my cannot disable an older portal database itself.
    # Expire the former session before publishing any worker that can read it.
    if retired:
        root = dest.parent.parent
        if (root / "var/lib/az-hub-schedules/client-telegram.db").exists():
            import az_bot_clients
            az_bot_clients.pause_after_rollback(root)
    return result


def prepare(dest, units, interactive, branch):
    """Return proposed edits. Runtime configuration wins over stale installer answers."""
    unit = units / "awg-bot.service"
    if not unit.is_file():
        return []
    script = dest / "bot/awg_bot.py"
    if not script.is_file():
        raise ValueError("Есть служба awg-bot, но отсутствует " + str(script))
    edits = bot_files(REPO, dest)
    builder = REPO / "overlay/bin/component_bundle.py"
    if builder.is_file():
        import runpy
        marker = dest / (".layer-rev" if (dest / ".layer-rev").is_file() else ".hub-rev")
        installed = marker.read_text().strip() if marker.is_file() else ""
        edits.append((dest / "components.pyz", runpy.run_path(str(builder))["build"](REPO, installed), 0o600))
    import az_paths
    env = az_paths.data(dest) / "bot.env"
    state = az_paths.data(dest) / "install-state.env"
    service = unit.read_text()
    config = env.read_text() if env.exists() else ""
    inline = field(service, "Environment=AWG_BOT_TOKEN")
    if inline:
        if "EnvironmentFile=" in service or env.exists():
            raise ValueError("Смешанная настройка бота. Проверьте EnvironmentFile и bot.env")
        config = assign("", "AWG_BOT_TOKEN", inline)
        config = assign(config, "AWG_BOT_ADMINS", field(service, "Environment=AWG_BOT_ADMINS"))
    elif not any(re.search(r"(?m)^EnvironmentFile=-?" + re.escape(str(path)) + r"$", service)
                 for path in (env, dest / "bot.env")):
        raise ValueError("Нестандартный EnvironmentFile бота. Проверьте " + str(unit))
    current = field(config, "AWG_BOT_ADMINS")
    if not current or not field(config, "AWG_BOT_TOKEN"):
        raise ValueError("Не найдены действующие настройки Telegram-бота")
    admins = choose_admins(current) if interactive else current
    if admins != current:
        config = assign(config, "AWG_BOT_ADMINS", admins)
    url = field(config, "AWG_INSTALL_SH_URL")
    if not url or url.startswith((OFFICIAL, "https://raw.githubusercontent.com/blindtechnique/az-awg2/")):
        config = assign(config, "AWG_INSTALL_SH_URL", OFFICIAL + branch + "/install.sh")
    if not env.exists() or env.read_text() != config or env.stat().st_mode & 0o077:
        edits.insert(1, (env, config.encode(), 0o600))
    if state.is_file():
        original = state.read_text()
        updated = re.sub(r"(?m)^AWG_BOT_TOKEN=.*\n?", "", original)
        if field(updated, "AWG_BOT_ADMINS"):
            updated = assign(updated, "AWG_BOT_ADMINS", "'" + admins + "'")
        if updated != original:
            edits.append((state, updated.encode(), 0o600))
    return edits + isolated_files(dest, units, edits)


def apply(edits, stack, replace, run, *, enable=False):
    if not edits:
        return
    active = run("systemctl", "is-active", "--quiet", "awg-bot", check=False).returncode == 0
    enabled = enable and run("systemctl", "is-enabled", "--quiet", "awg-bot", check=False).returncode == 0
    reload_unit = any(path.name == "awg-bot.service" for path, _, _ in edits)

    def restart(install=False):
        if reload_unit:
            run("systemctl", "daemon-reload")
        if install and enable and not enabled:
            stack.callback(run, "systemctl", "disable", "awg-bot", check=False)
            run("systemctl", "enable", "awg-bot")
        if active or (install and enable):
            if not active:
                stack.callback(run, "systemctl", "stop", "awg-bot", check=False)
            run("systemctl", "restart", "awg-bot")
            run("systemctl", "is-active", "--quiet", "awg-bot")
            if install and reload_unit:
                import az_bot_runtime
                dest = next(p.parent.parent for p, _, _ in edits if p.name == "awg_bot.py")
                az_bot_runtime.verify_frontend(dest, edits)

    stack.callback(restart)
    for path, content, mode in edits:
        replace(stack, path, content, mode)
    restart(install=True)


def install(dest, units, branch, *, credentials=None, initialize_portal=None):
    from contextlib import ExitStack
    from parallel31 import replace, run
    from component_bundle import build
    import az_bot_runtime as runtime

    token, admins = credentials if credentials is not None else sys.stdin.read().splitlines()
    if not re.fullmatch("[0-9]+:[A-Za-z0-9_-]+", token):
        raise ValueError("Проверьте токен")
    ids(admins)
    python = runtime.prepare(dest)
    edits = bot_files(REPO, dest)
    edits += isolated_files(dest, units, edits, python)
    edits.append((dest / "components.pyz", build(REPO), 0o600))
    import az_paths
    env = az_paths.data(dest) / "bot.env"
    config = env.read_text() if env.exists() else (REPO / "bot/bot.env.template").read_text()
    if initialize_portal is not None:
        config = assign(config, "AZ_HUB_CONTROLLER_ONLY", "1")
    for key, value in (("AWG_BOT_TOKEN", token), ("AWG_BOT_ADMINS", admins), ("AWG_VENV_PY", str(python))):
        config = assign(config, key, value)
    if not field(config, "AWG_INSTALL_SH_URL"):
        config = assign(config, "AWG_INSTALL_SH_URL", OFFICIAL + branch + "/install.sh")
    edits.append((env, config.encode(), 0o600))
    with ExitStack() as stack:
        # A layer installed with --no-bot has no directory for the first atomic write.
        bot_dir = dest / "bot"
        if not bot_dir.exists():
            bot_dir.mkdir(mode=0o700)
            stack.callback(bot_dir.rmdir)
        if initialize_portal is not None:
            initialize_portal()
        apply(edits, stack, replace, run, enable=True)
        stack.pop_all()
    import az_bot_envs
    az_bot_envs.collect(dest, units / "awg-bot.service")


def remove(dest, units):
    from parallel31 import run
    import az_bot_runtime as runtime
    unit = units / "awg-bot.service"
    if unit.is_symlink() or not (runtime.matches((REPO / "bot/awg-bot.service").read_text(), unit.read_text())
                                 or legacy_service(dest, unit.read_text())):
        raise ValueError(f"Проверьте изменённую службу {unit}")
    paths = []
    for name in runtime.UNITS:
        path = units / name
        if not path.exists():
            continue
        template = REPO / ("bot" if name == runtime.TRANSPORT else "overlay/systemd") / name
        if path.is_symlink() or not path.is_file() or not (
                runtime.matches(template.read_text(), path.read_text()) if name == runtime.TRANSPORT
                else path.read_bytes() == template.read_bytes()):
            raise ValueError(f"Изменена служба {path}. Проверьте её перед удалением.")
        paths.append(path)
    run("systemctl", "disable", "--now", "awg-bot")
    for path in paths:
        path.unlink()
    (units / "awg-bot.service").unlink()
    run("systemctl", "daemon-reload")
    from az_install_manifest import checkout_paths
    readers = checkout_paths(REPO).NODE_READERS
    for name in runtime.SCRIPTS:
        if not name.startswith("az_bot_") or name in readers:
            continue  # restore_guide is also used by the CLI.
        path = dest / name
        if path.is_file() and path.read_bytes() == (REPO / "overlay/bin" / name).read_bytes():
            path.unlink()


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    dest, units = Path("/opt/antizapret-awg"), Path("/etc/systemd/system")
    if sys.argv[1:] == ["--remove"]:
        remove(dest, units)
    elif len(sys.argv) == 3 and sys.argv[1] == "--install":
        import az_paths
        az_paths.deploy(sys.argv[2])
        install(dest, units, sys.argv[2])
    else:
        sys.exit(2)
