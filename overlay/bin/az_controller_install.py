"""Fresh controller install. It has a real bot but no local VPN or statistics timer."""
from __future__ import annotations

import getpass
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import az_bot_clients
import az_identity
import az_nodes as nodes
import az_nodes_portal as portal
import az_paths
import bot_upgrade


def check(root: Path) -> None:
    base = root / "opt/antizapret-awg"
    binary = root / "usr/local/bin/az-hub"
    if (binary.parent.resolve() != binary.parent or base.resolve() != base
            or (root / az_paths.REL).resolve() != root / az_paths.REL
            or any(os.path.lexists(root / name) for name in (
                "root/antizapret/client.sh", "etc/amnezia/amneziawg/services.env",
                "etc/antizapret-vless/state.json", portal.RECEIVER))):
        raise ValueError("Для отдельного управления нужен свободный VPS. На сервере с VPN откройте az-hub --nodes.")
    if nodes.controller(root):
        nodes.require(nodes.read_private(root / nodes.CONTROLLER) == {"server": az_identity.server_id(root)})
        nodes.require(not os.path.lexists(binary) or binary.is_symlink() and binary.readlink() == base / "az_schedule.py")
    elif any(os.path.lexists(root / name) for name in (
            "etc/systemd/system/awg-bot.service", "var/lib/az-hub-schedules/client-telegram.db",
            "var/lib/az-hub", "opt/antizapret-awg", "usr/local/bin/az-hub")):
        raise ValueError("Обнаружена прежняя установка. Настройки не изменены.")


def install(root: Path, branch: str, token: str, admins: str) -> None:
    check(root)
    nodes.require(branch in ("main", "alpha") and re.fullmatch(r"[1-9]\d{0,15}:[A-Za-z0-9_-]+", token))
    bot_upgrade.ids(admins)
    bot = int(token.partition(":")[0])
    nodes.require(portal.number(bot) and all(portal.number(int(i)) and int(i) != bot for i in admins.split(",")))
    base, state = root / "opt/antizapret-awg", root / az_paths.REL
    if os.path.lexists(state / "bot.env"):
        # Updating the program is not an implicit change of owner or bot.
        current = (state / "bot.env").read_text()
        nodes.require(bot_upgrade.field(current, "AWG_BOT_TOKEN") == token
                      and bot_upgrade.field(current, "AWG_BOT_ADMINS") == admins)
    server = az_identity.server_id(root)
    if not nodes.controller(root):
        nodes.write_private(root / nodes.CONTROLLER, dict(server=server))
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    state.mkdir(mode=0o700, exist_ok=True)
    marker = base / az_paths.MARKER
    if not marker.exists():
        with marker.open("x") as stream:
            stream.write("1\n")
    nodes.require(az_paths.data(base) == state)
    with nodes.exclusive(root):
        (root / nodes.CONTROL).mkdir(mode=0o700, exist_ok=True)
        nodes.require(nodes.agent.transaction_dir(root) == root / nodes.CONTROL)
    fresh_portal = not os.path.lexists(root / "var/lib/az-hub-schedules/client-telegram.db")

    def initialize_portal() -> None:
        # Run after the old-generation guard and before Telegram reads the
        # initial command list. Never reactivate an existing disabled portal.
        if fresh_portal:
            with az_bot_clients.database(root) as db:
                db.execute("INSERT OR IGNORE INTO portal VALUES (?,1,?)", (bot, secrets.token_hex(16)))

    binary = root / "usr/local/bin/az-hub"
    binary.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    new_link = not os.path.lexists(binary)
    if new_link:
        binary.symlink_to(base / "az_schedule.py")
    marker = root / nodes.ENABLED
    enable = not marker.exists()
    try:
        if enable:
            nodes.write_private(marker, dict(server=server))
        bot_upgrade.install(base, root / "etc/systemd/system", branch, credentials=(token, admins),
                            initialize_portal=initialize_portal)
    except BaseException:
        if enable:
            marker.unlink(missing_ok=True)
        if new_link and binary.is_symlink() and binary.readlink() == base / "az_schedule.py":
            binary.unlink()
        raise


def main(branch: str) -> None:
    if os.geteuid() or not sys.stdin.isatty():
        raise ValueError("Установку управления запускайте из терминала root.")
    root = Path("/")
    check(root)
    env = root / az_paths.REL / "bot.env"
    if env.is_file():
        token = bot_upgrade.field(env.read_text(), "AWG_BOT_TOKEN")
        admins = bot_upgrade.field(env.read_text(), "AWG_BOT_ADMINS")
    else:
        token = getpass.getpass("Токен нового управляющего бота · ввод скрыт › ").strip()
        admins = input("Telegram ID владельца › ").strip()
        nodes.require(admins.isascii() and admins.isdigit())
    print("Управляющий сервер · один бот, общий /my и мониторинг. VPN здесь не устанавливается.")
    print("Потребуются python3-venv и openssh-client. При обновлении бот перезапустится.")
    if input("Продолжить? [д/Н] ").strip().lower() not in ("д", "да", "y", "yes"):
        return
    if not Path("/usr/bin/ssh-keygen").is_file() or not list(Path("/usr/share/python-wheels").glob("pip*.whl")):
        subprocess.run(["apt-get", "update"], check=True)
        subprocess.run(["apt-get", "install", "-y", "python3-venv", "openssh-client"], check=True)
    install(root, branch, token, admins)
    print("В Telegram откройте /start → Серверы → Добавить сервер. В терминале выполните az-hub.")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main(sys.argv[1])
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
