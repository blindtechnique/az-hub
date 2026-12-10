#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
awg_bot.py — Telegram-бот управления AntiZapret-AWG (слои 2.0 и 3.0).
Полностью кнопочный (единственная команда /start). Старается жить одним
сообщением: каждое нажатие РЕДАКТИРУЕТ текущее сообщение, а не шлёт новое.
Файлы (конфиги/QR/бэкап) — отдельными сообщениями (их редактировать нельзя).
"""

import asyncio
import base64
import io
from pathlib import Path
import tempfile
import glob
import gzip
import hashlib
import tarfile
import zlib
import html
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlsplit

from aiogram import Bot, Dispatcher, F
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
from aiogram.types import (
    Message, FSInputFile, CallbackQuery,
    InlineKeyboardMarkup, InlineKeyboardButton,
)

TOKEN = os.environ.get("AWG_BOT_TOKEN", "")
ADMINS = {int(x) for x in os.environ.get("AWG_BOT_ADMINS", "").replace(" ", "").split(",") if x}
OWNER = next((int(x) for x in os.environ.get("AWG_BOT_ADMINS", "").split(",") if x.strip()), None)
CLIENT_SH = os.environ.get("AWG_CLIENT_SH", "/usr/local/bin/awg-client")
OBF_SH = os.environ.get("AWG_OBF_SH", "/usr/local/bin/awg-obfuscation")
BACKUP_SH = os.environ.get("AWG_BACKUP_SH", "/usr/local/bin/awg-backup")
UPSTREAM_SH = os.environ.get("AWG_UPSTREAM_CLIENT_SH", "/root/antizapret/client.sh")
CLIENT_DIR = os.environ.get("AWG_CLIENT_DIR", "/opt/antizapret-awg/clients")
OVPN_DIR = os.environ.get("AWG_OVPN_DIR", "/root/antizapret/client/openvpn")
STATS_PY = os.environ.get("AWG_STATS_PY", "/opt/antizapret-awg/awg_stats.py")
EXPORT_PY = os.environ.get("AWG_EXPORT_PY", "/opt/antizapret-awg/awg-export.py")
VENV_PY = os.environ.get("AWG_VENV_PY", "/opt/antizapret-awg/venv/bin/python")
RUNNER_PY = os.environ.get("AWG_RUNNER_PY", "/opt/antizapret-awg/az_setup_runner.py")
DOALL_SH = os.environ.get("AWG_DOALL_SH", "/root/antizapret/doall.sh")
SERVICES_ENV = os.environ.get("AWG_SERVICES_ENV", "/etc/amnezia/amneziawg/services.env")
STATUS_FILE = os.environ.get("AWG_UPDATE_STATUS", "/opt/antizapret-awg/az-update-status.json")
INSTALL_SH_URL = os.environ.get(
    "AWG_INSTALL_SH_URL",
    "https://raw.githubusercontent.com/blindtechnique/az-hub/alpha/install.sh")
LOG_DIR = "/var/log"

if not TOKEN or not ADMINS:
    print("AWG_BOT_TOKEN и AWG_BOT_ADMINS обязательны (systemd Environment=)", file=sys.stderr)
    sys.exit(1)

# ванильный AntiZapret кладёт junk-only «-am» конфиги сюда (client.sh опция 4)
VANILLA_AM_DIR = os.environ.get("AWG_VANILLA_AM_DIR", "/root/antizapret/client/amneziawg")
# client.sh не рассчитан на параллельные вызовы (бот + админ-панель) — сериализуем
CLIENT_SH_LOCK = os.environ.get("AWG_CLIENT_SH_LOCK", "/run/antizapret-client.lock")

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
PY = VENV_PY if os.path.exists(VENV_PY) else "python3"
bot = Bot(TOKEN)
dp = Dispatcher(storage=MemoryStorage())
_pending_restore = {}


class Flow(StatesGroup):
    style_input = State()
    component_input = State()
    hub_input = State()
    admin_id = State()
    name = State()
    azcfg_input = State()
    vless_name = State()
    vless_access = State()
    vless_setting = State()
    vless_probe = State()


# какой config-файл AntiZapret редактирует админ (chat_id → имя файла)
_azcfg_edit = {}


UPDATE_UNIT = "az-awg-update"
UPDATE_LOG = f"{LOG_DIR}/az-awg-update.log"
UPDATE_STATUS = STATUS_FILE + ".safe"
UPDATE_ROOT = Path("/opt/antizapret-awg")
UPDATE_CLI = "/usr/local/bin/az-awg2-update"
OFFICIAL = "https://raw.githubusercontent.com/blindtechnique/az-hub/"
UPDATE_LABELS = {
    "starting": "⏳ Загружаю обновление и готовлю резервную копию.",
    "updating": "⏳ Копия проверена. Обновляю сервер.",
    "checking": "🔎 Проверяю настройки, службы и туннели.",
    "recovering": "↩️ Проверка или установка не прошла. Возвращаю предыдущую версию.",
    "ok": "✅ Обновление установлено. Проверка пройдена.",
    "rolled_back": "↩️ Обновление отменено. Предыдущая версия восстановлена и проверена.",
    "recovery_failed": "🚨 Откат или повторная проверка не завершились успешно. Проверьте сервер по SSH.",
    "unknown": "⚠️ Нет подтверждения успешного обновления. Проверьте журнал на сервере.",
}
FINAL_CODES = {"ok": 0, "rolled_back": 2, "recovery_failed": 3}


def save_update(data):
    data = dict(data, time=int(time.time()))
    with tempfile.NamedTemporaryFile("w", dir=Path(UPDATE_STATUS).parent, delete=False) as f:
        json.dump(data, f)
    try:
        os.replace(f.name, UPDATE_STATUS)
    finally:
        Path(f.name).unlink(missing_ok=True)


def read_update():
    try:
        data = json.loads(Path(UPDATE_STATUS).read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def update_text(data):
    if not data:
        return "Пока нет сведений об обновлении через бота."
    phase = data.get("phase")
    if phase not in FINAL_CODES and phase != "unknown" and not unit_active(UPDATE_UNIT):
        phase = "unknown"
    lines = [UPDATE_LABELS.get(phase, UPDATE_LABELS["unknown"])]
    if data.get("time"):
        lines.append(time.strftime("%d.%m.%Y %H:%M:%S UTC", time.gmtime(data["time"])))
    if data.get("backup"):
        lines.append("Архив на VPS\n<code>" + html.escape(str(data["backup"])) + "</code>")
    lines.append("Журнал на VPS\n<code>" + UPDATE_LOG + "</code>")
    return "\n\n".join(lines)


def start_update():
    # A separate service keeps the running Python process alive when the bot
    # is replaced or rolled back. systemd also rejects concurrent starts.
    if not (UPDATE_ROOT / "bot.env").is_file():
        return "Не найден bot.env. Сначала обновите сервер по SSH."
    if unit_active(UPDATE_UNIT):
        return "Обновление уже выполняется. Откройте результат через несколько минут."
    try:
        fd = os.open(UPDATE_LOG, os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    except OSError:
        return "Не удалось открыть журнал обновления на VPS."
    rc, _, _ = run(["systemd-run", "--collect", "--unit=" + UPDATE_UNIT,
                    "-p", "Type=exec", "-p", f"EnvironmentFile={UPDATE_ROOT}/bot.env",
                    "-p", "StandardOutput=append:" + UPDATE_LOG,
                    "-p", "StandardError=append:" + UPDATE_LOG,
                    "--", sys.executable, os.path.abspath(__file__), "--update-worker"], timeout=30)
    if rc:
        return "Не удалось подтвердить запуск. Проверьте на VPS командой systemctl status az-awg-update."
    return "⏳ Обновление запущено. Бот может перезапуститься. Итог придёт отдельным сообщением."


def legacy_update_source():
    old = "https://raw.githubusercontent.com/blindtechnique/az-awg2/"
    if INSTALL_SH_URL.startswith(old):
        return True
    if INSTALL_SH_URL.startswith(OFFICIAL):
        try:
            return b"github.com/blindtechnique/az-awg2.git" in Path(UPDATE_CLI).read_bytes()
        except OSError:
            pass
    return False


def run_update():
    # Credentials are read by systemd, never passed on the command line or to git.
    env = {k: v for k, v in os.environ.items() if k not in ("AWG_BOT_TOKEN", "AWG_BOT_ADMINS")}
    env["AWG_UPDATE_RESULT"] = UPDATE_STATUS

    def execute(args):
        return subprocess.run(args, stdin=subprocess.DEVNULL, env=env).returncode

    if legacy_update_source():
        raise ValueError("Обновление указывает на старый проект az-awg2. Обновите AZ-Hub через SSH.")
    if INSTALL_SH_URL.startswith(OFFICIAL) and INSTALL_SH_URL.endswith("/install.sh"):
        # Prefer the channel recorded by the last installation over an old bot URL.
        branch_file = UPDATE_ROOT / ".layer-branch"
        branch = (branch_file.read_text().strip() if branch_file.is_file()
                  else INSTALL_SH_URL[len(OFFICIAL):-len("/install.sh")])
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", branch):
            raise ValueError("Недопустимая ветка")
        return execute([UPDATE_CLI, branch])
    # Keep explicitly configured mirrors. Never fall back to plain --update.
    with tempfile.TemporaryDirectory() as work:
        script = Path(work) / "install.sh"
        if execute(["curl", "-fsSL", "-o", str(script), "--", INSTALL_SH_URL]):
            return 1
        if "# AWG_SAFE_UPDATE_API=1" not in script.read_text().splitlines() or execute(["bash", "-n", str(script)]):
            print("Установщик не подтвердил поддержку отката и отчёта для бота.", flush=True)
            return 1
        return execute(["bash", str(script), "--safe-update"])


async def notify_update(text):
    pending = set(ADMINS)
    for attempt in range(30):
        for admin in list(pending):
            if admin not in ADMINS:
                pending.discard(admin)
                continue
            try:
                await bot.send_message(admin, text, parse_mode="HTML")
            except Exception:
                continue
            pending.remove(admin)
        if not pending:
            return
        if attempt < 29:
            await asyncio.sleep(10)
    print("Не всем администраторам удалось отправить результат. Он доступен в меню.", flush=True)


async def update_worker():
    save_update({"phase": "starting"})
    try:
        rc = await asyncio.to_thread(run_update)
    except (OSError, ValueError) as exc:
        print("Ошибка запуска обновления — " + type(exc).__name__, flush=True)
        rc = 1
    data = read_update()
    # A failed download or invalid argument can also exit with 2 or 3.
    # Require both the installer's explicit outcome and the corresponding exit code.
    if FINAL_CODES.get(data.get("phase")) != rc:
        data["phase"] = "unknown"
        rc = 1
    save_update(data)
    await notify_update(update_text(data))
    return rc


async def worker_main():
    try:
        return await update_worker()
    finally:
        await bot.session.close()


def is_admin(cid: int) -> bool:
    return cid in ADMINS


def private_admin(event):
    message = getattr(event, "message", None) or event
    chat = getattr(message, "chat", None)
    sender = getattr(event, "from_user", None)
    return bool(chat and sender and chat.type == "private" and sender.id == chat.id and is_admin(sender.id))


def run(cmd: list, timeout: int = 180, env: dict = None) -> tuple:
    try:
        env = dict(os.environ if env is None else env)
        env.pop("AWG_BOT_TOKEN", None)
        env.pop("AWG_BOT_ADMINS", None)
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, stdin=subprocess.DEVNULL, env=env)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except subprocess.TimeoutExpired:
        return 1, "", "timeout"
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


def vanilla_file_base(name: str) -> str:
    """Реплика логики FILE_NAME из ванильного client.sh (строки 49-51):
    из ИМЕНИ клиента срезаются префиксы antizapret-/vpn- (последовательно),
    а к имени ФАЙЛА ваниль приклеивает '-(SERVER_HOST)'. Поэтому клиент
    'antizapret-client' лежит в файле 'antizapret-client-(домен)-am.conf'."""
    if name.startswith("antizapret-"):
        name = name[len("antizapret-"):]
    if name.startswith("vpn-"):
        name = name[len("vpn-"):]
    return name


def find_vanilla_file(directory: str, svc: str, name: str, suffix: str):
    """Найти файл стокового клиента: сперва точное имя с '-(хост)', затем без
    суффикса (старые версии ванили). Возвращает путь или None."""
    base = vanilla_file_base(name)
    for pat in (f"{svc}-{base}-(*){suffix}", f"{svc}-{base}{suffix}"):
        found = sorted(glob.glob(os.path.join(directory, svc, pat)))
        if found:
            return found[0]
    return None


def run_client_sh(args: list, timeout: int = 300) -> tuple:
    """Вызвать ванильный client.sh под flock — client.sh переписывает
    /etc/wireguard/*.conf и chmod 600 на каждом вызове, поэтому параллельный
    запуск (бот + админ-панель) может побить файлы. flock -w ждёт до 30с."""
    if os.path.exists("/usr/bin/flock") or os.path.exists("/bin/flock"):
        return run(["flock", "-w", "30", CLIENT_SH_LOCK, UPSTREAM_SH, *args], timeout)
    return run([UPSTREAM_SH, *args], timeout)


def vanilla_wg_names() -> list:
    """Ванильные WG/AmneziaWG клиенты — источник истины client.sh 6."""
    rc, out, _ = run_client_sh(["6"], timeout=60)
    names = []
    for s in out.splitlines():
        s = s.strip()
        # client.sh 6 печатает имена клиентов; фильтруем служебные строки
        if NAME_RE.match(s) and s not in ("antizapret", "vpn"):
            names.append(s)
    return names


OVPN_STATUS_DIR = os.environ.get("AWG_OVPN_STATUS_DIR", "/etc/openvpn/server/logs")
OVPN_STATUS_FILES = ["antizapret-udp-status.log", "antizapret-tcp-status.log",
                     "vpn-udp-status.log", "vpn-tcp-status.log"]


def _human_bytes(n: int) -> str:
    f = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if f < 1024 or u == "TB":
            return f"{int(f)}B" if u == "B" else f"{f:.1f}{u}"
        f /= 1024
    return f"{f:.1f}TB"


def ovpn_sessions(name):
    """Статистика OpenVPN-клиента из status-логов AntiZapret (status-version 1).
    Секция CLIENT LIST: Common Name,Real Address,Bytes Received,Bytes Sent,
    Connected Since. Клиент может быть в нескольких файлах (udp/tcp ×
    antizapret/vpn) — суммируем и показываем, где подключён. История по
    OpenVPN не ведётся: статус-файл содержит только активные сессии."""
    import glob as _glob
    sessions = []
    readable = False
    files = [os.path.join(OVPN_STATUS_DIR, f) for f in OVPN_STATUS_FILES]
    files += _glob.glob(os.path.join(OVPN_STATUS_DIR, "*-status.log"))
    seen = set()
    for path in files:
        if path in seen or not os.path.exists(path):
            continue
        seen.add(path)
        tunnel = os.path.basename(path).replace("-status.log", "")
        try:
            lines = open(path, encoding="utf-8", errors="ignore").read().splitlines()
        except OSError:
            continue
        in_clients = False
        for ln in lines:
            if ln.startswith("OpenVPN CLIENT LIST"):
                readable = True
                in_clients = True
                continue
            if ln.startswith("ROUTING TABLE") or ln.startswith("GLOBAL STATS"):
                in_clients = False
                continue
            if not in_clients or ln.startswith(("Updated", "Common Name")) or "," not in ln:
                continue
            parts = ln.split(",")
            if len(parts) < 5 or parts[0] != name:
                continue
            try:
                rx, tx = int(parts[2]), int(parts[3])
            except ValueError:
                continue
            sessions.append((tunnel, parts[1].rsplit(":", 1)[0], parts[4], rx, tx))

    return sessions if readable else None


def ovpn_status(name: str) -> str:
    sessions = ovpn_sessions(name)
    name = html.escape(name)
    if sessions is None:
        return "OpenVPN · статус недоступен"
    if not sessions:
        return (f"📄 <b>{name}</b> · OpenVPN ⚪️ офлайн\n"
                "Сейчас не подключён. OpenVPN показывает статистику только по "
                "активным сессиям — история не сохраняется.")
    total_rx = sum(row[3] for row in sessions)
    total_tx = sum(row[4] for row in sessions)
    out = [f"📄 <b>{name}</b> · OpenVPN 🟢 онлайн",
           f"Трафик сессий: ↓{_human_bytes(total_rx)} ↑{_human_bytes(total_tx)}", ""]
    for tunnel, ip, since, rx, tx in sessions:
        out.append(f"🔌 {html.escape(tunnel)} · <code>{html.escape(ip)}</code> · с {html.escape(since)}\n"
                   f"    ↓{_human_bytes(rx)} ↑{_human_bytes(tx)}")
    return "\n".join(out)


def stats(*a) -> str:
    rc, out, err = run([PY, STATS_PY, *a])
    return out or err or "нет данных"


def server_host() -> str:
    try:
        for line in open("/root/antizapret/setup", encoding="utf-8"):
            if line.startswith("WIREGUARD_HOST="):
                h = line.split("=", 1)[1].strip().strip("'\"")
                if h:
                    return h
    except OSError:
        pass
    try:
        return socket.gethostname()
    except Exception:  # noqa: BLE001
        return "server"


# ── фоновые долгие операции (systemd-run: переживают рестарт бота) ──────────

def obf_env() -> dict:
    """awg-obfuscation.sh по умолчанию смотрит на antizapret.conf/vpn.conf,
    а в parallel-режиме серверные конфиги зовутся antizapret-awg/vpn-awg —
    передаём точные пути из services.env."""
    env = dict(os.environ)
    az, vpn = "antizapret", "vpn"
    az3, vpn3 = "antizapret-awg3", "vpn-awg3"
    try:
        for line in Path(SERVICES_ENV).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("AZ_IFACE="):
                az = line.split("=", 1)[1].strip("'\"")
            elif line.startswith("VPN_IFACE="):
                vpn = line.split("=", 1)[1].strip("'\"")
            elif line.startswith("AZ3_IFACE="):
                az3 = line.split("=", 1)[1].strip("'\"")
            elif line.startswith("VPN3_IFACE="):
                vpn3 = line.split("=", 1)[1].strip("'\"")
    except OSError:
        pass
    env["AWG_AZ_CONF"] = f"/etc/amnezia/amneziawg/{az}.conf"
    env["AWG_VPN_CONF"] = f"/etc/amnezia/amneziawg/{vpn}.conf"
    # слой 3.0 — свои интерфейсы и свой профиль (файлы obfuscation3.*)
    env["AWG3_AZ_CONF"] = f"/etc/amnezia/amneziawg/{az3}.conf"
    env["AWG3_VPN_CONF"] = f"/etc/amnezia/amneziawg/{vpn3}.conf"
    return env


# пресеты те же, что предлагает установщик; router и low объявлены без
# header protection, паддинга и таймингов — на слое 3.0 это означает, что
# он обфусцирует ровно как 2.0
OBF_PRESETS = ("router", "low", "medium", "high", "paranoid")
# исход операции пишется сюда: /run очищается при перезагрузке, и старый
# результат не притворится свежим
OBF_RESULT_FILE = "/run/awg-obf-reconf.result"
OBF_WEAK_FOR_V3 = ("router", "low")


def layer_client_count(v3: bool):
    """Сколько ЛЮДЕЙ потеряют доступ при смене профиля этого слоя.

    None — определить не удалось. Это не то же самое, что «клиентов нет».

    Считаем имена, а не конфиги: у одного человека их обычно два (split и
    полный туннель), и «сломается 2 конфига» звучит совсем не так, как
    «сломается доступ у одного человека»."""
    names = set()
    for svc in (("antizapret3", "vpn3") if v3 else ("antizapret", "vpn")):
        # rc проверяем: awg_names его отбрасывает, и любая ошибка давала
        # успокоительный ноль ровно тогда, когда со слоем что-то не так
        rc, out, _ = run([CLIENT_SH, "list", svc])
        if rc != 0:
            return None
        names.update(s.strip() for s in out.splitlines() if NAME_RE.match(s.strip()))
    return len(names)


def obf_apply_cmd(v3: bool, preset: str = "", tpl: str = "", mode: str = "", parallel=False) -> list:
    """Команда для transient-юнита: сменить профиль слоя и перевыпустить конфиги.

    systemd-run НЕ наследует окружение бота, поэтому пути к серверным конфигам
    передаём в самой командной строке. Без них awg-obfuscation.sh пойдёт в
    antizapret.conf/vpn.conf ванильного AntiZapret и перепишет чужой слой.

    regen-all не выполняется, если профиль не лёг на сервер вовсе: иначе
    клиентам раздались бы конфиги от профиля, которого там нет. А вот при коде 3
    («в файлы легло, до туннеля не доехало») он нужен: конфиг сервера уже
    изменился, и клиенты обязаны за ним последовать.

    Исход пишется в файл, а не в лог: юнит запущен с --collect и до опроса не
    доживает, а хвост лога забивает regen-all — по строке на каждый конфиг.
    """
    env = obf_env()
    keys = ("AWG3_AZ_CONF", "AWG3_VPN_CONF") if v3 else ("AWG_AZ_CONF", "AWG_VPN_CONF")
    parts = ["%s=%s" % (k, shlex.quote(env[k])) for k in keys]
    parts.append(shlex.quote(OBF_SH))
    if v3:
        parts.append("--v3")
    # --regenerate обязателен даже при смене пресета. Без него host, MTU и fp
    # берутся из дефолтов скрипта, и первая же смена профиля из бота стирает
    # Endpoint и MTU, записанные установщиком. Явный --preset при этом сильнее
    # сохранённого — ради этого и делался приоритет флагов.
    if parallel:
        # Ignore legacy interface overrides. --v31 resolves only its own targets.
        parts = [shlex.quote(OBF_SH), "--v31"]
    parts.append("--regenerate")
    if preset:
        parts += ["--preset", shlex.quote(preset)]
        if tpl and tpl != "auto":
            parts += ["--template", shlex.quote(tpl)]
    if mode:
        if not v3 or mode not in ("on", "omit"):
            raise ValueError("Неизвестный режим awg3")
        parts += ["--random-trailers", mode, "--disable-cookies", mode]
    parts.append("--apply")
    r = shlex.quote(OBF_RESULT_FILE)
    # Код 3 от обфускатора = «в файлы легло, до туннеля не доехало». Клиентам
    # всё равно надо раздать то, что теперь в конфиге сервера, поэтому regen-all
    # выполняется и здесь — но исход помечается отдельно.
    return ["bash", "-c", "\n".join([
        ": > " + r,
        " ".join(parts),
        "rc=$?",
        'if [ "$rc" = 0 ]; then ph=applied',
        'elif [ "$rc" = 3 ]; then ph=unconfirmed',
        "else echo result=apply_failed > " + r + "; exit 1",
        "fi",
        "if " + shlex.quote(CLIENT_SH) + " regen-all " + ("awg31" if parallel else "awg3" if v3 else "awg2") + "; then echo result=$ph > " + r,
        "else echo result=regen_failed > " + r + "; exit 1",
        "fi",
    ])]


def obf_result() -> str:
    """Исход операции — из файла, а не из хвоста лога.

    regen-all печатает по строке на каждый клиентский конфиг: на сотне людей
    это сотни строк ПОСЛЕ предупреждений обфускатора, и предупреждения
    гарантированно выпадают из окна лога. Кода возврата тоже не остаётся —
    юнит запущен с --collect и до опроса не доживает."""
    try:
        for line in open(OBF_RESULT_FILE, encoding="utf-8"):
            if line.startswith("result="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def obf_result_note(res: str, ver: str, logf: str) -> str:
    if res == "applied":
        return (f"✅ Профиль слоя {ver} применён, конфиги клиентов пересозданы.\n"
                f"⚠️ Каждому клиенту слоя {ver} нужно заново скачать и импортировать "
                f"конфиг.\nПорты и ключи не менялись.")
    if res == "unconfirmed":
        return (f"⚠️ Профиль записан и конфиги пересозданы, но демон не подтвердил "
                f"параметры 3.0 — туннель может работать как 2.0.\nЛог: {logf}")
    if res == "regen_failed":
        return (f"❌ Сервер уже на новом профиле, а конфиги клиентов пересоздать не "
                f"удалось: клиенты слоя {ver} сейчас без связи.\n"
                f"Повтори вручную: <code>awg-client regen-all</code>\nЛог: {logf}")
    if res == "apply_failed":
        return (f"❌ Профиль не применён. Конфиги клиентов НЕ трогались.\nЛог: {logf}")
    return (f"❓ Операция завершилась, но исход неизвестен (юнит убит?).\n"
            f"Проверь состояние: 🩺 Диагностика.\nЛог: {logf}")


def unit_active(unit: str) -> bool:
    rc, out, _ = run(["systemctl", "is-active", unit], timeout=10)
    return out.strip() in ("active", "activating")


def start_bg_unit(unit: str, cmd: list, logfile: str) -> tuple:
    """Запустить команду фоновым transient-юнитом с логом в файл.
    systemd-run --collect убирает юнит после завершения (даже failed)."""
    if unit_active(unit):
        return 1, "", "операция уже выполняется"
    open(logfile, "w").close()
    full = ["systemd-run", "--collect", f"--unit={unit}",
            "-p", f"StandardOutput=append:{logfile}",
            "-p", f"StandardError=append:{logfile}", "--"] + cmd
    return run(full, timeout=30)


def log_tail(logfile: str, lines: int = 14, width: int = 3200) -> str:
    try:
        data = open(logfile, encoding="utf-8", errors="ignore").read()
    except OSError:
        return "(лог пуст)"
    tail = "\n".join(data.splitlines()[-lines:])
    return tail[-width:] if tail else "(лог пуст)"


def read_status() -> dict:
    try:
        return json.load(open(STATUS_FILE, encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def write_status_flag(**kw):
    try:
        cur = read_status()
        cur.update(kw)
        json.dump(cur, open(STATUS_FILE, "w", encoding="utf-8"), ensure_ascii=False)
    except Exception:  # noqa: BLE001
        pass


async def watch_unit(c: CallbackQuery, unit: str, logfile: str, title: str,
                     done_note: str, back_cb: str = "upd:menu",
                     poll: float = 4.0, max_minutes: int = 95):
    """Живой прогресс: редактируем одно сообщение хвостом лога, пока юнит жив."""
    started = time.time()
    while unit_active(unit):
        if time.time() - started > max_minutes * 60:
            await show(c, f"{title}\n⚠️ Превышен лимит {max_minutes} мин — "
                          "смотри лог на сервере.", kb([back(back_cb)]))
            return
        await show(c, f"{title}\n<pre>{html.escape(log_tail(logfile))}</pre>",
                   kb([back(back_cb)]), stamp=True)
        await asyncio.sleep(poll)
    # юнит завершился (--collect убрал его; результат — по логу/статусу)
    await show(c, f"{title}\n<pre>{html.escape(log_tail(logfile))}</pre>\n\n{done_note}",
               kb([back(back_cb)]), stamp=True)



def match_button(text, action):
    return InlineKeyboardButton(text="🟢 " + text, callback_data=action, style="success")


def kb(rows) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(inline_keyboard=[
        [item if isinstance(item, InlineKeyboardButton) else InlineKeyboardButton(text=item[0], callback_data=item[1]) for item in row] for row in rows])


def back(cb="menu:main"):
    return [("⬅️ Назад", cb)]


async def show(c: CallbackQuery, text: str, markup: InlineKeyboardMarkup, stamp: bool = False):
    """Редактировать текущее сообщение (жить одним сообщением). Если нельзя
    (текст не изменился / предыдущее — не текстовое после файла) — послать новое."""
    if stamp:
        text = f"{text}\n\n<i>обновлено {time.strftime('%H:%M:%S')}</i>"
    try:
        await c.message.edit_text(text, parse_mode="HTML", reply_markup=markup, disable_web_page_preview=True)
    except TelegramBadRequest:
        try:
            await c.message.answer(text, parse_mode="HTML", reply_markup=markup, disable_web_page_preview=True)
        except Exception:  # noqa: BLE001
            pass


# ── меню ──────────────────────────────────────────────────────────────────────

def endpoint_header(l2, l3):
    # Read on every menu opening so a standalone address change needs no bot restart.
    default = server_host()
    custom = {}
    try:
        with open(SERVICES_ENV, encoding="utf-8") as stream:
            for line in stream:
                key, _, value = line.partition("=")
                if key in ("AWG_ENDPOINT2", "AWG_ENDPOINT3", "AWG_ENDPOINT31"):
                    custom[key] = value.strip().strip("'\"")
    except OSError:
        pass
    rows = [("2.0", "2", l2), (primary_version(), "3", l3), ("3.1", "31", has_parallel31())]
    hosts = [(label, custom.get("AWG_ENDPOINT" + slot) or default) for label, slot, on in rows if on]
    if not any(custom.values()):
        return " · <code>" + html.escape(default) + "</code>"
    return "".join(f"\nAWG {label} · <code>{html.escape(host)}</code>" for label, host in hosts)


def standalone_vless():
    root = Path(STATS_PY).parent
    return ((root / ".vless-tools").is_file() and not (root / ".layer-branch").exists()
            and not Path(SERVICES_ENV).exists())


def menu_header() -> str:
    address = endpoint_header(*layers_available()) if has_awg_layer() else ""
    return "🔐 <b>AZ-Hub</b>" + address + "\nГлавное меню"


def home_installed():
    try:
        style = json.loads(Path("/etc/az-hub/appearance.json").read_bytes())
        return bool(style.get("site") or style.get("public"))
    except (OSError, ValueError):
        return False


def component_buttons():
    entries = []
    if not standalone_vless():
        entries.append(("⚙️ AntiZapret", "azcfg:menu"))
    l2, l3 = layers_available() if has_awg_layer() else (False, False)
    if l2:
        entries.append(("🛡 AmneziaWG 2.0", "component:2"))
    if l3:
        entries.append(("🛡 AmneziaWG " + primary_version(), "component:3"))
    if has_parallel31():
        entries.append(("🛡 AmneziaWG 3.1", "parallel31:show"))
    if os.access(VLESS, os.X_OK):
        entries.append(("🔐 VLESS", "vl:settings" if hub_script().is_file() else "vl:menu"))
    if page_enabled(False) or Path("/etc/az-hub/page.json").exists():
        entries.append(("🌐 Страница подключения", "component:page"))
    if home_installed():
        entries.append(("🏠 Заглушка", "component:home"))
    return entries


def main_menu() -> InlineKeyboardMarkup:
    rows = []
    standalone = standalone_vless()
    if not standalone or hub_script().is_file():
        rows.append([("👥 Клиенты", "clients:menu")])
    rows.append([("ℹ️ Информация", "info:server"), ("🩺 Диагностика", "doctor:run")])
    rows.append([("🧩 Компоненты", "component:list")])
    if not standalone:
        rows.append([("🔄 Обновление", "upd:menu")])
    if not standalone or component_bundle().is_file():
        rows.append([("💾 Бэкап", "archive:save"), ("♻️ Восстановить", "archive:restore")])
    return kb(rows)


COMPONENTS = {
    "awg2": "AmneziaWG 2.0",
    "awg31": "AmneziaWG 3.1",
    "vless": "VLESS Reality",
    "page": "Страница подключения",
    "home": "Заглушка",
}


def component_bundle():
    return Path(STATS_PY).parent / "components.pyz"


HUB_ARCHIVES = Path("/var/backups/az-hub")
ARCHIVE_PART = 18 * 1024 * 1024  # Each part must also fit Telegram getFile.


def write_backup_part(source, target, size):
    with target.open("xb") as dst:
        while size:
            block = source.read(min(size, 1024 * 1024))
            if not block:
                raise OSError("Incomplete archive")
            dst.write(block)
            size -= len(block)


async def send_hub_archive(c, path, digest, label="AZ-Hub"):
    size = path.stat().st_size
    count = (size + ARCHIVE_PART - 1) // ARCHIVE_PART
    if not count:
        raise OSError("Empty archive")
    # Keep one private part on disk at a time. Never load a full backup into RAM.
    with path.open("rb") as source, tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        for i in range(count):
            part = path
            if count > 1:
                part = Path(tmp, f"{path.name}.part{i+1:03}")
                await asyncio.to_thread(write_backup_part, source, part, min(ARCHIVE_PART, size - source.tell()))
            if not private_admin(c):
                raise PermissionError("Administrator access revoked")
            caption = label + " · " + path.name
            if count > 1:
                caption += f" · часть {i+1} из {count}\nСоберите все части по порядку перед восстановлением."
            caption += "\nВнутри приватные ключи. Храните копию в защищённом месте."
            caption += "\nSHA256 всего архива\n<code>" + digest + "</code>"
            await bot.send_document(c.from_user.id, FSInputFile(part, filename=part.name),
                                    caption=caption, parse_mode="HTML", request_timeout=300)
            if count > 1:
                part.unlink()
                if i + 1 < count:
                    await asyncio.sleep(1)
    return count


LABEL = {"hub": "AZ-Hub", "stock": "AntiZapret", "awg": "Прежний AWG"}
RESTORE_ERRORS = (OSError, ValueError, EOFError, zlib.error, tarfile.TarError, TelegramAPIError, asyncio.TimeoutError, subprocess.TimeoutExpired)


def bundle_cmd(action, *args):
    return ["/usr/bin/python3", "-IB", str(component_bundle()), action, *map(str, args)]


def recovery_guide(records, missing):
    data = {k: (path.name, digest, (path.stat().st_size + ARCHIVE_PART - 1) // ARCHIVE_PART)
            for k, (path, digest) in records.items()}
    source = Path(__file__).resolve().parents[1] / "overlay/bin/restore_guide.py"
    cmd = ([sys.executable, "-IB", str(source)] if source.is_file()
           else bundle_cmd("hub-backup", "guide"))
    result = subprocess.run(cmd, input=json.dumps(dict(records=data, missing=missing, versions=versions())).encode(),
                            capture_output=True, timeout=30)
    if result.returncode:
        raise ValueError("Не удалось подготовить инструкцию")
    return result.stdout.decode("utf-8")


async def send_guide(c, records, missing):
    text = await asyncio.to_thread(recovery_guide, records, missing)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / ("restore.txt" if set(records) == {"stock", "hub"} else "instructions.txt")
        path.write_text(text, encoding="utf-8")
        if not private_admin(c):
            raise PermissionError
        await bot.send_document(c.from_user.id, FSInputFile(path, filename=path.name),
                                caption=("Сохраните restore.txt вместе с обоими архивами. Мастер сам проверит их при переносе."
                                         if path.name == "restore.txt" else "Инструкция для ручного восстановления."))


async def make_archive(kind):
    cmd = bundle_cmd("stock-backup") if kind == "stock" else bundle_cmd("hub-backup", "backup")
    rc, out, _ = await asyncio.to_thread(run, cmd, timeout=300)
    lines = out.splitlines()
    path = Path(lines[-1]) if lines else Path()
    prefix = "backup" if kind == "stock" else "hub"
    if (rc or path.parent != HUB_ARCHIVES or not re.fullmatch(prefix + r"-[\w.-]+\.tar\.gz", path.name)
            or path.is_symlink() or not path.is_file()):
        raise ValueError("archive")
    checksum = re.fullmatch(r"SHA256 ([0-9a-f]{64})", lines[-2]) if len(lines) >= 2 else None
    return path, checksum[1] if checksum else ""


async def deliver(c, kinds):
    await show(c, "Готовлю копии. Дождитесь отчёта о доставке.", kb([back()]))
    records, missing, report = {}, [], []
    for kind in kinds:
        if not private_admin(c):
            return
        try:
            path, digest = await make_archive(kind)
            if not digest:
                raise ValueError("checksum")
            records[kind] = path, digest
            count = await send_hub_archive(c, path, digest, LABEL[kind])
            report.append(f"✅ {LABEL[kind]} · отправлено файлов {count}")
        except RESTORE_ERRORS:
            missing.append(kind)
            report.append(f"⚠️ {LABEL[kind]} · доставка не подтверждена. Проверьте копию на VPS.")
            if kind == "stock" and kind not in records:
                report.append("Проверьте штатный client.sh и поддержку unshare. Запасной вариант через SSH — "
                              "<code>/root/antizapret/client.sh 8</code>.")
        if kind in records:
            report.append("<code>" + html.escape(str(records[kind][0])) + "</code>")
    if not private_admin(c):
        return
    try:
        await send_guide(c, records, missing)
        report.append("Инструкция отправлена отдельным файлом.")
    except RESTORE_ERRORS:
        report.append("⚠️ Инструкция не доставлена. Сохраните суммы из подписей к архивам или запросите новый комплект.")
    await c.message.answer("\n".join(report), parse_mode="HTML", reply_markup=kb([back("archive:save")]))
    return await show(c, "Отчёт о доставке отправлен ниже.", kb([back()]))


async def archive_menu(c, action):
    if not private_admin(c):
        return
    available = component_bundle().is_file()
    rows = []
    if action.startswith(("archive:load:", "archive:apply:", "archive:check:")):
        return await recovery_action(c, action)
    if action == "archive:guide":
        try:
            await send_guide(c, {}, [])
            text = "Инструкция отправлена в этот чат."
        except RESTORE_ERRORS:
            text = "Не удалось отправить инструкцию. Повторите позже."
        return await show(c, text, kb([back("archive:restore")]))
    if action in ("archive:create", "archive:send", "archive:stock", "archive:both"):
        if not available:
            return await show(c, "Обновите инструменты AZ-Hub.", kb([back()]))
        if action != "archive:create":
            return await deliver(c, {"archive:send": ["hub"], "archive:stock": ["stock"],
                                     "archive:both": ["stock", "hub"]}[action])
        try:
            path, _ = await make_archive("hub")
        except RESTORE_ERRORS:
            return await show(c, "Не удалось создать копию. Проверьте сервер.", kb([back()]))
        if private_admin(c):
            return await show(c, "✅ Копия AZ-Hub на сервере\n<code>" + html.escape(str(path)) + "</code>", kb([back()]))
        return
    if action == "archive:save":
        text = ("<b>Резервная копия</b>\nПолная копия включает два архива и restore.txt для переноса на новый VPS. "
                "Мастер сам проверит оба архива по restore.txt. Архивы также остаются на сервере.\n\n"
                "В Telegram попадут приватные ключи без пароля. Штатный архив содержит ключ центра "
                "сертификации OpenVPN. Токен бота сохраните отдельно.")
        if available:
            rows.extend([[("📦 Оба архива и инструкция", "archive:both")],
                         [("Только AntiZapret", "archive:stock")], [("Только AZ-Hub", "archive:send")],
                         [("Сохранить AZ-Hub только на VPS", "archive:create")]])
        if not standalone_vless():
            rows.append([("Прежний архив AWG", "backup:run")])
    else:
        text = ("<b>Восстановление</b>\nВыберите копию этого сервера. Сначала проверю файлы и покажу план. "
                "Для переезда, старых неподписанных или зашифрованных копий скачайте инструкцию. Пароли в чат не отправляйте.")
        if available:
            if resume_file(c.from_user.id).is_file():
                rows.extend([[("Продолжить AZ-Hub", "archive:load:resume")],
                             [("Отменить второй шаг", "archive:load:forget")]])
            rows.extend([[("Оба архива · с перезагрузкой", "archive:load:both")],
                         [("AntiZapret · с перезагрузкой", "archive:load:stock")],
                         [("Только AZ-Hub", "archive:load:hub")]])
        if not standalone_vless():
            rows.append([("Прежний архив AWG", "archive:load:awg")])
        rows.append([("📄 Инструкция и переезд", "archive:guide")])
    return await show(c, text, kb(rows + [back()]))


async def geo_menu(c, action):
    if not private_admin(c) or c.from_user.id != OWNER:
        return await show(c, "Настройки доступны владельцу.", kb([back("info:server")]))
    if action == "external":
        return await show(c, "Передавать публичные IP клиентов сервису ipinfo.io по HTTPS? "
                          "Сервис увидит каждый запрошенный адрес.",
                          kb([[("Да, включить", "geo:https")], back("geo:status")]))
    if action not in ("status", "local", "https", "off", "refresh"):
        return
    script = Path(STATS_PY).with_name("az_geo.py")
    rc, out, err = await asyncio.to_thread(run, ["/usr/bin/python3", "-IB", str(script), action])
    status = (err or "Не удалось получить настройки") if rc else out
    rows = [[("Локальная база", "geo:local")], [("Внешний HTTPS", "geo:external")],
            [("Выключить", "geo:off")]]
    if not rc and out.startswith("Локальная база"):
        rows.append([("Обновить базы", "geo:refresh")])
    rows.append(back("info:server"))
    return await show(c, "<b>Геолокация</b>\n" + html.escape(status[:400]) +
                      "\n\nЛокальная база определяет город и сеть на сервере. "
                      "Внешний сервис получает IP клиентов. При отключении остаётся только IP.",
                      kb(rows))


def missing_components():
    l2, l3 = layers_available() if has_awg_layer() else (False, False)
    present = dict(
        awg2=l2,
        awg31=has_parallel31() or (l3 and primary_version() == "3.1"),
        vless=os.access(VLESS, os.X_OK),
        page=page_enabled(False),
        home=home_installed(),
    )
    return [k for k in COMPONENTS if not present[k]]


async def component_call(op, **params):
    def call():
        proc = subprocess.run(
            ["/usr/bin/python3", "-IB", str(component_bundle())],
            input=json.dumps(dict(params, op=op)),
            text=True,
            capture_output=True,
            check=True,
            timeout=195,
            env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
        )
        return json.loads(proc.stdout)

    try:
        data = await asyncio.to_thread(call)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError("Установщик не ответил. Проверьте результат в разделе «Компоненты».") from None
    if data.get("error"):
        raise ValueError(data["error"])
    return data


async def component_preview(message, state, kind, value):
    await state.clear()
    nav = back("component:list")
    try:
        plan = await component_call("plan", kind=kind, value=value)
    except ValueError as exc:
        return await message.answer(html.escape(str(exc)), reply_markup=kb([nav]))
    nonce = secrets.token_hex(12)
    text = plan.pop("text")
    await state.update_data(component_pending=(nonce, int(time.time()), plan))
    return await message.answer(
        "🧩 <b>План установки</b>\n\n"
        + html.escape(text)
        + "\n\nДействующие профили сохранятся. При ошибке установленные пакеты и выпущенный сертификат могут остаться.",
        parse_mode="HTML",
        reply_markup=kb(
            [
                [("Установить в течение 2 минут", "component:apply:" + nonce)],
                [("Отмена", "component:list")],
            ]
        ),
    )


async def component_action(c, state, action):
    if not private_admin(c) or c.from_user.id != OWNER:
        return await show(c, "Устанавливать компоненты может только владелец бота.", kb([back()]))
    pending = (await state.get_data()).get("component_pending")
    await state.clear()
    nav = back("component:list")
    try:
        if action.startswith("component:add:"):
            kind = action.split(":")[-1]
            if kind not in missing_components():
                raise ValueError("Компонент уже установлен или недоступен.")
            if kind in ("page", "home") and (Path("/etc/az-subscription/base").is_file() or (kind == "home" and page_enabled(False))):
                return await component_preview(c.message, state, kind, "")
            if kind == "home":
                prompt = "Введите домен заглушки, например site.example.org. Потребуются HTTPS 443 и TCP 80 для сертификата."
            elif kind == "page":
                prompt = (
                    "Введите домен страницы. Порт HTTPS по умолчанию 8443. Пример · vpn.example.org 8443"
                )
            elif kind == "vless":
                prompt = (
                    "Введите домен или IPv4 входа. Порт TCP REALITY по умолчанию 443. "
                    "Действующий HTTPS будет использован автоматически.\n\n"
                    "Пример без нового сайта · vpn.example.org 443\n"
                    "Создать также HTTPS-подписки на своём домене · vpn.example.org 443 8443"
                )
            else:
                prompt = (
                    "Введите домен или IPv4 входа. Два свободных UDP-порта подберутся автоматически. "
                    "Можно указать свои, сначала AntiZapret, затем полный VPN.\n\nПример · vpn.example.org 25001 25002"
                )
            await state.set_state(Flow.component_input)
            await state.update_data(component_kind=kind)
            return await show(c, "🧩 <b>" + COMPONENTS[kind] + "</b>\n\n" + prompt, kb([nav]))
        if action.startswith("component:apply:"):
            if (
                not pending
                or action != "component:apply:" + pending[0]
                or not 0 <= time.time() - pending[1] <= 120
            ):
                raise ValueError("Подтверждение устарело. Откройте план заново.")
            await component_call("start", issued=pending[1], **pending[2])
        elif action != "component:status":
            return
        result = await component_call("status")
        icon = {"running": "⏳", "ok": "✅", "error": "⚠️"}.get(result["state"], "ℹ️")
        return await show(
            c,
            icon + " " + html.escape(result["message"]),
            kb([[("🔄 Обновить статус", "component:status")], nav]),
        )
    except ValueError as exc:
        return await show(c, html.escape(str(exc)), kb([nav]))


STYLE_FIELDS = dict(
    heading="Заголовок страницы",
    tab="Название вкладки",
    accent="Акцентный цвет",
)


def style_summary(info):
    s = info["settings"]
    values = dict(
        s,
        heading=s["heading"] or "Из подписки",
        tab=s["tab"] or "Подключение VPN",
        accent=s["accent"] or "Стандартный",
    )

    def line(key):
        return STYLE_FIELDS[key] + " · " + html.escape(values[key])

    lines = [
        "🎨 <b>Страница подключения</b>",
        *(line(k) for k in ("heading", "tab", "accent")),
        "Иконка · " + ("Своя" if s.get("icon") else "Стандартная"),
    ]
    return "\n".join(lines)


def home_summary(info):
    status = "🟢 Включена" if info["settings"]["public"] else "⚪ Выключена"
    lines = [
        "🏠 <b>Заглушка</b> · " + status,
        html.escape(info["root"]),
        "",
        "При первом включении сервер случайно выберет сайт и сохранит его. Он открывается только на HTTPS 443. С REALITY можно использовать один порт, если домен сайта отличается от SNI. "
        "Имена клиентов и ссылки на подключение туда не попадут.",
    ]
    if not info["managed"]:
        lines.append(
            "Для своего nginx подключите /opt/az-hub-page/home-nginx.conf в HTTPS server на 443, "
            "только если корень сайта свободен."
        )
    return "\n".join(lines)


async def home_menu(c, prefix=""):
    try:
        info = await component_call("appearance")
    except ValueError as exc:
        return await show(c, html.escape(str(exc)), kb([back("component:list")]))
    rows = []
    if private_admin(c) and c.from_user.id == OWNER:
        rows.append([("Выключить", "style:off") if info["settings"]["public"] else ("Включить", "style:on")])
    return await show(c, prefix + home_summary(info), kb(rows + [back("component:list")]))


async def style_plan(message, state, key, value):
    target = "component:home" if key == "public" else "style:menu"
    await state.clear()
    try:
        info = await component_call("appearance", key=key, value=value)
    except ValueError as e:
        return await message.answer(html.escape(str(e)), reply_markup=kb([back(target)]))
    nonce = secrets.token_hex(10)
    await state.update_data(style_pending=(nonce, time.time(), key, value, info["revision"]))
    note = (
        "Сбросить оформление страницы подключения? Публичная главная останется без изменений." if key == "reset" else "Применить для всех клиентов?"
    )
    if key == "public":
        note = ("Включить" if value else "Выключить") + " заглушку на 443?"
    return await message.answer(
        (home_summary(info) if key == "public" else style_summary(info)) + "\n\n" + note,
        parse_mode="HTML",
        reply_markup=kb([[("Применить", "style:save:" + nonce)], [("Отмена", target)]]),
    )


async def style_action(c, state, action):
    if not private_admin(c) or c.from_user.id != OWNER:
        return await show(c, "Оформление доступно владельцу в личном чате.", kb([back()]))
    pending = (await state.get_data()).get("style_pending")
    await state.clear()
    home = action in ("on", "off") or (action.startswith("save:") and pending and pending[2] == "public")
    nav = back("component:home" if home else "style:menu")
    try:
        if action.startswith("save:"):
            if not pending or action != "save:" + pending[0] or not 0 <= time.time() - pending[1] <= 120:
                raise ValueError("Подтверждение устарело. Откройте настройки заново.")
            info = await component_call(
                "appearance", key=pending[2], value=pending[3], revision=pending[4], apply=True
            )
            if pending[2] == "public":
                return await home_menu(c, "✅ Сохранено.\n\n")
            prefix = "✅ Сохранено. Обновите страницу в браузере.\n\n"
        elif action in ("on", "off", "reset"):
            return await style_plan(
                c.message, state, "reset" if action == "reset" else "public", action == "on"
            )
        elif action == "remove-icon":
            return await style_plan(c.message, state, "icon", "-")
        elif action.startswith("color:"):
            return await style_plan(c.message, state, "accent", action.split(":", 1)[1])
        elif action == "icon":
            await state.set_state(Flow.style_input)
            await state.update_data(style_field="icon")
            return await show(c, "Пришлите фото или файл PNG, JPEG или WebP до 5 МБ и 16 мегапикселей. "
                              "Бот обрежет изображение по центру и скруглит углы. "
                              "Для прозрачного фона отправьте PNG файлом. Перед сохранением появится превью.",
                              kb([[("Вернуть стандартную иконку", "style:remove-icon")], nav]))
        elif action in STYLE_FIELDS:
            await state.set_state(Flow.style_input)
            await state.update_data(style_field=action)
            rows = []
            if action == "accent":
                prompt = "Выберите цвет или отправьте свой код, например <code>#2563EB</code>."
                rows = [
                    [("🟢 Зелёный", "style:color:#078562"), ("🔵 Синий", "style:color:#2563EB")],
                    [("🟣 Фиолетовый", "style:color:#7946CC"), ("🟠 Оранжевый", "style:color:#EA751D")],
                ]
            else:
                prompt = f"{STYLE_FIELDS[action]} · отправьте одну строку до 80 символов."
            return await show(c, prompt + "\nМинус восстанавливает исходное значение.", kb(rows + [nav]))
        else:
            info = await component_call("appearance")
            prefix = ""
        rows = [[("Иконка страницы", "style:icon")]] + [[(STYLE_FIELDS[k], "style:" + k)] for k in STYLE_FIELDS]
        return await show(
            c,
            prefix + style_summary(info),
            kb(rows + [[("Сбросить оформление", "style:reset")], back("component:page")]),
        )
    except ValueError as e:
        return await show(c, html.escape(str(e)), kb([back("component:page")]))


async def component_menu(c, action):
    entries = component_buttons()
    if action == "component:list":
        stock = [
            name
            for name, present in (
                ("WireGuard / AmneziaWG 1.5", has_wireguard()),
                ("OpenVPN", has_openvpn()),
            )
            if present
        ]
        text = ["🧩 <b>Компоненты</b>"]
        if stock:
            text.append("Штатные протоколы · " + ", ".join(stock))
        rows = [[entry] for entry in entries]
        if getattr(getattr(c, "from_user", None), "id", None) == OWNER:
            if component_bundle().is_file():
                missing = missing_components()
                text.append(
                    "Перед установкой бот покажет план." if missing else "Все компоненты установлены."
                )
                rows.extend([("➕ " + COMPONENTS[k], "component:add:" + k)] for k in missing)
                rows.append([("📋 Результат установки", "component:status")])
            else:
                text.append(
                    "Обновите инструменты из каталога AZ-Hub · <code>bash install.sh --page-tools</code>"
                )
        return await show(c, "\n".join(text), kb(rows + [back()]))
    if action not in {cb for _, cb in entries}:
        return await show(c, "Компонент недоступен.", kb([back()]))
    if action == "component:home":
        return await home_menu(c)
    if action == "component:page":
        status = "🟢 Выдача включена" if page_enabled(False) else "⚪ Новая выдача недоступна"
        text = (
            "🌐 <b>Страница подключения</b>\n"
            + status
            + "\n\nОткройте карточку клиента и выберите «Общая страница подключения». "
            "В ссылку войдут только выбранные подключения."
            "\n\nНастройка на сервере из каталога AZ-Hub\n<code>bash install.sh --page</code>"
            "\n\nОтключить новую выдачу и сохранить прежние ссылки\n<code>bash install.sh --page --off</code>"
        )
        rows = [[("👥 Клиенты", "clients:menu")]]
        if getattr(getattr(c, "from_user", None), "id", None) == OWNER:
            rows.insert(0, [("🎨 Оформление", "style:menu")])
        return await show(c, text, kb(rows + [back("component:list")]))
    third = action == "component:3"
    suffix = ":3" if third else ""
    version = primary_version() if third else "2.0"
    rows = [
        [("👁 Текущая обфускация", "obf:show" + suffix)],
        [("🛠 Сменить пресет", "reconf3:preset" if third else "reconf:preset:2")],
        [("🎲 Новые сигнатуры", "obf:regen" + suffix)],
    ]
    if third and version == "3.0" and not has_parallel31():
        rows.append([("Перейти на 3.1 с заменой конфигов", "obf:31:on")])
    return await show(c, "🛡 <b>AmneziaWG " + version + "</b>", kb(rows + [back("component:list")]))


def upd_menu() -> InlineKeyboardMarkup:
    return kb([
        [("🔎 Проверить обновления", "upd:check")],
        [("📋 Обновить списки АнтиЗапрета", "upd:doall")],
        [("🛡 Безопасное обновление AZ-Hub", "upd:awg")],
        [("📋 Результат обновления", "upd:result")],
        [("🛠 Перенастроить обфускацию", "reconf:preset")],
        back(),
    ])


def has_openvpn() -> bool:
    """OpenVPN установлен, если есть серверные конфиги AntiZapret."""
    import glob as _g
    return bool(_g.glob("/etc/openvpn/server/antizapret-*.conf")
                or _g.glob("/etc/openvpn/server/vpn-*.conf"))


def has_wireguard() -> bool:
    """Стоковый WireGuard установлен, если есть его серверные конфиги."""
    return os.path.exists("/etc/wireguard/antizapret.conf") \
        or os.path.exists("/etc/wireguard/vpn.conf")


def has_awg_layer() -> bool:
    """Наш слой AmneziaWG 2.0 установлен."""
    return os.path.exists(SERVICES_ENV)


def primary_version():
    """Read the actual profile so upgrades never relabel existing clients."""
    path = os.path.join(os.path.dirname(SERVICES_ENV), "obfuscation3.env")
    try:
        with open(path, encoding="utf-8") as stream:
            for line in stream:
                if line.startswith("AWG_RandomTrailers="):
                    return "3.1" if line.split("=", 1)[1].strip().strip("'\"") == "on" else "3.0"
        return "3.0"
    except OSError:
        return "3.x"


def has_parallel31():
    try:
        with open(SERVICES_ENV, encoding="utf-8") as stream:
            return any(line.strip() in ("LAYER31=1", "LAYER31='1'", 'LAYER31="1"')
                       for line in stream)
    except OSError:
        return False


def layers_available() -> tuple:
    """(есть_2_0, есть_3_0) по services.env.

    Слои независимы: 2.0 живёт на kernel-модуле, 3.0 — на userspace-демоне
    amneziawg-go, у каждого свои интерфейсы, порты и профиль обфускации.
    Установщик мог поднять любой из них или оба сразу.
    """
    l2, l3 = True, False
    try:
        for line in Path(SERVICES_ENV).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("LAYER2="):
                l2 = line.split("=", 1)[1].strip("'\"") == "1"
            elif line.startswith("LAYER3="):
                l3 = line.split("=", 1)[1].strip("'\"") == "1"
    except OSError:
        pass
    return l2, l3


# человекочитаемые названия сервисов обоих слоёв
SVC_TITLE = {
    "antizapret":  "AmneziaWG 2.0 · AntiZapret",
    "vpn":         "AmneziaWG 2.0 · Полный VPN",
    "antizapret31": "AmneziaWG 3.1 · AntiZapret",
    "vpn31": "AmneziaWG 3.1 · Полный VPN",
    "antizapret3": f"AmneziaWG {primary_version()} · AntiZapret",
    "vpn3":        f"AmneziaWG {primary_version()} · Полный VPN",
}
SVC_TAG = {"antizapret": "🌐", "vpn": "🔒", "antizapret3": "🌐³", "vpn3": "🔒³", "antizapret31": "🌐³·¹", "vpn31": "🔒³·¹"}

# Сколько клиентов на страницу списка. Десять умещаются на экран телефона
# целиком, вместе с навигацией и «Назад».
CLIENTS_PER_PAGE = 10


def render_doctor(out: str, err: str = "") -> str:
    """awg-doctor --json → аккуратный экран в стиле остальных.

    Сырой вывод скрипта в чат не годится: там ANSI-раскраска, которая в Telegram
    превращается в мусор вида «[1;32m», и никакой структуры. Поэтому берём JSON
    и рисуем сами — разделы жирным, статусы кружками, итог отдельной строкой.
    """
    try:
        data = json.loads(out)
    except (ValueError, TypeError):
        # скрипт не смог даже стартовать (слой не установлен и т.п.)
        msg = (err or out or "").strip() or "не удалось получить результат"
        return f"🩺 <b>Диагностика</b>\n\n{html.escape(msg[:1500])}"

    icon = {"OK": "🟢", "FAIL": "🔴", "WARN": "🟡", "INFO": "ℹ️"}
    lines, first = [], True
    for ch in data.get("checks", []):
        st, text = ch.get("status", ""), html.escape(ch.get("text", ""))
        if st == "SECTION":
            lines.append(("" if first else "\n") + f"<b>{text}</b>")
            first = False
        else:
            lines.append(f"{icon.get(st, '•')} {text}")

    problems = data.get("problems", 0)
    total = sum(1 for ch in data.get("checks", []) if ch.get("status") in ("OK", "FAIL", "WARN"))
    warns = sum(1 for ch in data.get("checks", []) if ch.get("status") == "WARN")
    if problems:
        tail = f"🔴 <b>Проблем: {problems}</b> из {total} проверок"
    elif warns:
        tail = f"🟡 <b>Есть замечания</b> · {warns}"
    elif not total:
        tail = "Нет активных проверок."
    else:
        tail = f"🟢 <b>Всё в порядке</b> · пройдено проверок {total}"
    return "🩺 <b>Диагностика</b>\n" + tail + "\n\n" + "\n".join(lines)


# Paging must never repeat a deep probe. Keep only recent reports in memory.
_doctor_reports = {}


def doctor_lines(line):
    """Split long escaped diagnostic lines without breaking tags or entities."""
    match = re.fullmatch(r"( *)(?:<(b|i)>(.*)</\2>)", line)
    prefix, suffix = "", ""
    if match:
        indent, tag, line = match.groups()
        prefix, suffix = indent + "<" + tag + ">", "</" + tag + ">"
    while len(line) > 960:
        cut = 960
        amp = line.rfind("&", 950, cut)
        if amp >= 0 and ";" not in line[amp:cut]:
            cut = amp
        yield prefix + line[:cut] + suffix
        line = line[cut:]
    yield prefix + line + suffix


def doctor_pages(body):
    header, _, details = body.partition("\n\n")
    pages, lines, section = [], [], ""
    limit = 12
    for raw in details.splitlines():
        if not raw:
            continue
        heading = raw.startswith("<b>") and raw.endswith("</b>")
        for line in doctor_lines(raw):
            if lines and (len(lines) >= limit - int(heading) or
                          len("\n".join(lines)) + len(line) > 1500):
                pages.append(header + "\n\n" + "\n".join(lines))
                lines = [section] if section and not heading else []
            if heading:
                section = line
            lines.append(line)
    if lines or not pages:
        pages.append(header + "\n\n" + "\n".join(lines))
    return pages


def doctor_view(token, index):
    _, _, pages, rows, stamp = _doctor_reports[token]
    nav = []
    if index:
        nav.append(("◀ Предыдущая", f"doctor:page:{token}:{index-1}"))
    if index + 1 < len(pages):
        nav.append(("Следующая ▶", f"doctor:page:{token}:{index+1}"))
    text = pages[index] + f"\n\n<i>Страница {index+1} из {len(pages)} · проверено {stamp}</i>"
    return text, kb([nav, *rows])


def doctor_report(chat, body, rows):
    pages = doctor_pages(body)
    stamp = time.strftime("%H:%M:%S")
    if len(pages) == 1:
        return pages[0] + f"\n\n<i>проверено {stamp}</i>", kb(rows)
    now = time.monotonic()
    for key, report in list(_doctor_reports.items()):
        if report[1] <= now:
            del _doctor_reports[key]
    while len(_doctor_reports) >= 24:
        del _doctor_reports[next(iter(_doctor_reports))]
    token = secrets.token_hex(6)
    _doctor_reports[token] = (chat, now + 900, pages, rows, stamp)
    return doctor_view(token, 0)


async def doctor_turn(c, data):
    match = re.fullmatch(r"doctor:page:([0-9a-f]{12}):([0-9]{1,6})", data)
    report = _doctor_reports.get(match[1]) if match else None
    if (not report or report[0] != c.message.chat.id or report[1] <= time.monotonic()
            or int(match[2]) >= len(report[2])):
        return await show(c, "Этот отчёт больше недоступен. Запустите проверку заново.",
                          kb([[("🩺 Диагностика", "doctor:run")], back()]))
    return await show(c, *doctor_view(match[1], int(match[2])))


async def show_doctor(c, body, rows):
    return await show(c, *doctor_report(c.message.chat.id, body, rows))


def render_selftest(out: str) -> str:
    """awg-selftest → тот же стиль: файл строкой, замечания под ним."""
    body = []
    for ln in (out or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        if s.startswith("✓"):
            body.append("🟢 " + html.escape(s[1:].strip()))
        elif s.startswith("✗"):
            body.append("🔴 " + html.escape(s[1:].strip()))
        elif s.startswith(("конфигов с проблемами", "проверено")):
            body.append("\n<b>" + html.escape(s) + "</b>")
        else:
            body.append("   <i>" + html.escape(s) + "</i>")
    if not body:
        body = ["клиентских конфигов не найдено"]
    return "📄 <b>Проверка выдаваемых конфигов</b>\n\n" + "\n".join(body)


def clients_menu(*, installed_only=False) -> InlineKeyboardMarkup:
    # показываем только те типы клиентов, что реально доступны на сервере
    # (пользователь мог поставить AntiZapret без OpenVPN и/или без WireGuard)
    rows = []
    stock = not installed_only or os.access(UPSTREAM_SH, os.X_OK)
    awg = has_awg_layer() and (not installed_only or os.access(CLIENT_SH, os.X_OK)
                               and (any(layers_available()) or has_parallel31()))
    ovpn = stock and has_openvpn()
    if awg:
        # подпись зависит от того, какие слои подняты: 2.0, 3.0 или оба
        _l2, _l3 = layers_available()
        versions = [v for v, on in (("2.0", _l2), (primary_version(), _l3), ("3.1", has_parallel31())) if on]
        _lbl = "➕ AmneziaWG " + " / ".join(versions)
        rows.append([(_lbl, "awg:menu")])
    row2 = []
    if stock and has_wireguard():
        row2.append(("➕ WireGuard / AWG 1.5", "vanilla:add"))
    if ovpn:
        row2.append(("➕ OpenVPN", "ovpn:menu"))
    if row2:
        rows.append(row2)
    # временные клиенты — только для слоя (наш механизм TTL) или OpenVPN
    if awg or ovpn:
        rows.append([("⏳ Временный клиент", "temp:menu")])
    if os.access(VLESS, os.X_OK):
        rows.append([("➕ VLESS", "vl:add")])
    rows.append([("📋 Список клиентов", "clients:list")])
    rows.append(back())
    return kb(rows)


def client_menu(svc: str, name: str, parent=None) -> InlineKeyboardMarkup:
    return kb([
        [("ℹ️ Информация", f"clinfo:{svc}:{name}")],
        [("📥 Скачать конфиг", f"cldl:{svc}:{name}")],
        [("🗑 Удалить", f"cldel:{svc}:{name}")],
        back("hub:card:" + parent) if parent else [("⬅️ К списку", "clients:list")],
    ])


# ── списки ────────────────────────────────────────────────────────────────────

def awg_names(svc: str) -> list:
    rc, out, _ = run([CLIENT_SH, "list", svc])
    return [s.strip() for s in out.splitlines() if NAME_RE.match(s.strip())]


def ovpn_names() -> list:
    rc, out, _ = run_client_sh(["3"], timeout=60)
    return [s.strip() for s in out.splitlines()
            if NAME_RE.match(s.strip()) and s.strip() != "antizapret-server"]


# ── отправка артефактов (отдельными сообщениями) ─────────────────────────────

def profile_note(path: str) -> str:
    with open(path, encoding="utf-8") as conf:
        fields = {k.strip(): v.strip() for line in conf
                  for k, sep, v in [line.partition("=")] if sep}
    flags = [f"{k}={fields[k]}" for k in ("RandomTrailers", "DisableCookies")
             if fields.get(k) in ("on", "off")]
    if flags:
        return ("\n\nAmneziaWG 3.1 · " + ", ".join(flags) +
                ". Нужен совместимый клиент, например AmneziaVPN 5.0.1.5+.")
    if any(fields.get(k) for k in ("HeaderProtectionKey", "ContentPaddingAddition",
                                    "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime",
                                    "KeepaliveTimeout", "MaxHandshakeAttempts")):
        return ("\n\nAmneziaVPN 5.0.1.5+ может показать «version 3.1». "
                "В этом профиле RandomTrailers и DisableCookies отсутствуют.")
    return ""


def svc_is_v3(svc: str) -> bool:
    """Слой 3.0: у него отдельные сервисы и отдельный профиль обфускации."""
    return svc in ("antizapret3", "vpn3", "antizapret31", "vpn31")


CLIENT_PRESETS = {
    "testa": "Имитация QUIC",
    "testb": "Имитация DNS",
    "testc": "Случайный пакет",
}


def preset_note(preset):
    return " · " + CLIENT_PRESETS[preset] if preset in CLIENT_PRESETS else ""


def endpoint_note(path: str) -> str:
    # The user may have kept older files. Show exactly what this attachment uses.
    with open(path, encoding="utf-8") as conf:
        for line in conf:
            match = re.fullmatch(r"(?i)\s*Endpoint\s*=\s*([a-z0-9._:\[\]-]+:\d+)\s*(?:#.*)?", line.strip())
            if match:
                return "\nEndpoint = " + match[1]
    return ""


async def send_awg_files(chat: int, svc: str, name: str):
    # Use one private snapshot throughout asynchronous delivery. Historical
    # QR paths can be ambiguous even when the original .conf is correct.
    original = Path(CLIENT_DIR) / svc / f"{svc}-{name}-am.conf"
    if not original.is_file() or original.is_symlink():
        await bot.send_message(chat, "Конфиг клиента не найден. Обновите список.")
        return False
    with tempfile.TemporaryDirectory() as tmp:
        base = os.path.join(tmp, f"{svc}-{name}")
        conf = base + "-am.conf"
        rc, _, _ = run([sys.executable, EXPORT_PY, original.as_posix(), "--name", f"{svc}-{name}",
                        "--outdir", tmp, "--snapshot"])
        if rc or not os.path.isfile(conf) or not os.path.isfile(base + ".vpn"):
            await bot.send_message(chat, "Не удалось проверить экспорт. Запустите awg-client repair-exports.")
            return False
        await send_snapshot(chat, svc, name, conf, base + ".conf.png", base + ".vpn")


def amnezia_qr_parts(uri):
    """AmneziaVPN qrCodeUtils framing, big-endian QDataStream QByteArray."""
    import base64
    import struct
    if not uri.startswith("vpn://"):
        return []
    data = base64.urlsafe_b64decode(uri[6:] + "=" * (-len(uri[6:]) % 4))
    count = (len(data) + 849) // 850
    if not 1 <= count <= 10:
        return []  # Keep the file and URI for very large configurations.
    parts = []
    for index in range(count):
        block = data[index * 850:(index + 1) * 850]
        header = struct.pack(">hBBI", 1984, count, index, len(block))
        parts.append(base64.urlsafe_b64encode(header + block).rstrip(b"=").decode())
    return parts


async def send_qr_series(chat, uri):
    try:
        import segno
        parts = amnezia_qr_parts(uri)
    except (ImportError, ValueError):
        return
    with tempfile.TemporaryDirectory() as tmp:
        for i, part in enumerate(parts, 1):
            image = Path(tmp) / f"amnezia-{i}.png"
            segno.make(part, error="m", micro=False).save(str(image), scale=7, border=4)
            await bot.send_photo(chat, FSInputFile(image),
                                 caption=f"AmneziaVPN · QR {i}/{len(parts)}. Сканируй по порядку в одном сеансе.")


async def send_snapshot(chat, svc, name, conf, qr, vpn):
    if os.path.exists(conf):
        with open(conf, encoding="utf-8") as stream:
            markers = {line.strip() for line in stream if line.lstrip().startswith("# awg-client-preset")}
            preset = next((preset_note(key) for key in CLIENT_PRESETS
                           if "# awg-client-preset = " + key in markers), " · Стандартный")
        await bot.send_document(
            chat, FSInputFile(conf, filename=f"{name}.conf"),
            caption=f"📄 {svc}/{name} — AmneziaWG" + preset + endpoint_note(conf)
                    + (profile_note(conf) if svc_is_v3(svc) else ""))
    # getsize > 0 — страховка от битого нулевого PNG: send_photo на пустом файле
    # роняет хендлер целиком, и пользователь остаётся с «⏳ Создаю…» навсегда.
    native_qr = os.path.exists(qr) and os.path.getsize(qr) > 0
    if native_qr:
        # Telegram may rescale a photo. Keep the original module grid available
        # for dense profiles and fall back to a document if the photo is refused.
        original = os.path.isfile(conf) and os.path.getsize(conf) > 2953
        try:
            await bot.send_photo(chat, FSInputFile(qr),
                                 caption="📱 QR — отсканируй в приложении AmneziaWG")
        except TelegramBadRequest:
            original = True
        if original:
            try:
                await bot.send_document(
                    chat, FSInputFile(qr, filename=f"{name}-QR.png"),
                    caption="QR без сжатия. Если фото не читается, откройте этот PNG в полном размере. "
                            "Он содержит приватный ключ, как и файл .conf.")
            except TelegramBadRequest:
                await bot.send_message(chat, "Telegram отклонил PNG. Используйте файл .conf или ссылку.")
    else:
        # Молча пропасть QR не должен: экспортёр теперь не падает на слишком
        # длинном конфиге, а просто не делает картинку — объясняем, что дальше.
        await bot.send_message(chat, "Для AmneziaWG импортируй файл .conf. Одиночный QR создать не удалось.")
    if os.path.exists(vpn):
        with open(vpn, encoding="utf-8") as stream:
            uri = stream.read().strip()
        if len(uri) > 4096:
            await bot.send_document(chat, FSInputFile(vpn, filename=f"{name}-vpn.txt"),
                                    caption="🔗 Скопируй ссылку vpn:// целиком из файла в AmneziaVPN.")
        else:
            await bot.send_message(chat, "🔗 <b>Ссылка vpn:// для приложения Amnezia</b>:",
                                   parse_mode="HTML")
            await bot.send_message(chat, f"<code>{html.escape(uri)}</code>", parse_mode="HTML")
        if not native_qr and os.path.isfile(conf):
            await send_qr_series(chat, uri)


def ensure_vanilla_client_dirs():
    """Ваниль НЕ делает mkdir для /root/antizapret/client/* — каталоги приходят
    из setup. Если их нет (старая установка, ручная чистка), рендер в client.sh
    падает на редиректе '>' с ERR-trap. Создаём заранее — это безопасно."""
    base = os.path.dirname(VANILLA_AM_DIR.rstrip("/"))
    for tree in ("amneziawg", "wireguard"):
        for svc in ("antizapret", "vpn"):
            os.makedirs(os.path.join(base, tree, svc), exist_ok=True)


def run_export(conf: str, name: str, outdir: str) -> tuple:
    """awg-export.py: сперва venv-python бота, при неудаче — системный python3
    (segno/qrcode могут стоять только в одном из них). Возвращает (rc, лог)."""
    cmd_tail = [EXPORT_PY, conf, "--name", name, "--outdir", outdir, "--all"]
    rc, out, err = run([PY] + cmd_tail, timeout=60)
    if rc != 0 and PY != "python3":
        rc, out, err = run(["python3"] + cmd_tail, timeout=60)
    return rc, (err or out or "").strip()


async def send_vanilla_wg_files(chat: int, name: str):
    """Стоковый WG-клиент: для обоих туннелей (antizapret split + vpn full)
    отдаём обфусцированный «-am» .conf, QR и ссылку vpn:// для приложения Amnezia.
    URI/QR генерим на лету через awg-export.py из готового -am конфига ванили.
    Если файлов нет — самолечение: mkdir каталогов + повторный client.sh 4
    (он идемпотентен: для существующего клиента ключи сохраняются, файлы
    профилей пересоздаются заново)."""
    def _find_all() -> dict:
        return {svc: find_vanilla_file(VANILLA_AM_DIR, svc, name, "-am.conf")
                for svc in ("antizapret", "vpn")}

    confs = _find_all()
    regen_tail = ""
    if not all(confs.values()):
        ensure_vanilla_client_dirs()
        rc, out, err = run_client_sh(["4", name])
        regen_tail = (err or out or "").strip()[-700:]
        confs = _find_all()

    sent = 0
    for svc, label in (("antizapret", "AntiZapret (split)"), ("vpn", "Полный VPN")):
        conf = confs.get(svc)
        if not conf:
            continue
        sent += 1
        await bot.send_document(chat, FSInputFile(conf, filename=os.path.basename(conf)),
                                caption=f"📄 {label} — AmneziaWG 1.5")
        # сгенерировать QR (.png) и vpn:// (.vpn + -vpn.png) рядом с конфигом
        base = os.path.splitext(conf)[0]                 # …/svc-name-(host)-am
        rc, elog = run_export(conf, os.path.basename(base), os.path.dirname(conf))
        qr, vpn = base + ".conf.png", base + ".vpn"
        if rc != 0 and not (os.path.exists(qr) or os.path.exists(vpn)):
            hint = ("нет модуля QR — выполните: "
                    "<code>/opt/antizapret-awg/venv/bin/pip install segno</code>"
                    if "ModuleNotFoundError" in elog or "ImportError" in elog else "")
            await bot.send_message(
                chat, f"⚠️ {label}: QR/URI не сгенерированы. {hint}\n"
                      f"<code>{html.escape(elog[-500:])}</code>", parse_mode="HTML")
            continue
        if os.path.exists(qr) and os.path.getsize(qr) > 0:
            await bot.send_photo(chat, FSInputFile(qr),
                                 caption=f"📱 {label}: QR для AmneziaWG")
        else:
            await bot.send_message(
                chat, f"ℹ️ {label}: QR не сгенерирован — конфиг не влезает в "
                      f"QR-код. Используй файл .conf или ссылку vpn:// ниже.")
        if os.path.exists(vpn):
            uri = open(vpn, encoding="utf-8").read().strip()
            await bot.send_message(chat, f"🔗 <b>{label} — ссылка vpn://</b> (Amnezia):",
                                   parse_mode="HTML")
            for chunk in (uri[i:i + 3800] for i in range(0, len(uri), 3800)):
                await bot.send_message(chat, f"<code>{html.escape(chunk)}</code>",
                                       parse_mode="HTML")
    if not sent:
        msg = "⚠️ «-am» конфиги стокового клиента не найдены и пересоздать их не удалось."
        if not os.path.exists("/etc/wireguard/templates/antizapret-client-am.conf"):
            msg += ("\n\nПричина: на сервере нет шаблонов "
                    "<code>/etc/wireguard/templates/*-am.conf</code> — установленный "
                    "AntiZapret старой версии, без AmneziaWG-профилей. "
                    "Обновите AntiZapret из терминала (🔎 Проверка обновлений подскажет команду), "
                    "затем нажмите «Скачать» ещё раз.")
        elif regen_tail:
            msg += f"\n\nВывод client.sh:\n<code>{html.escape(regen_tail)}</code>"
        await bot.send_message(chat, msg, parse_mode="HTML")


async def send_ovpn_files(chat: int, name: str):
    sent = 0
    for sub, label in (("antizapret", "split-routing"), ("vpn", "полный туннель")):
        conf = find_vanilla_file(OVPN_DIR, sub, name, ".ovpn")
        if conf:
            await bot.send_document(chat, FSInputFile(conf, filename=os.path.basename(conf)),
                                    caption=f"📄 OpenVPN {label}")
            sent += 1
    if not sent:
        await bot.send_message(chat, "⚠️ .ovpn не найдены.")


# ── /start ───────────────────────────────────────────────────────────────────

@dp.message(Command("start"))
async def cmd_start(m: Message, state: FSMContext):
    if not is_admin(m.chat.id):
        return await m.answer("⛔️ Доступ запрещён.")
    drop_restore(m.chat.id)
    await state.clear()
    await m.answer(menu_header(), parse_mode="HTML", reply_markup=main_menu())


# ── ввод имени клиента ───────────────────────────────────────────────────────

@dp.message(Flow.style_input, F.photo)
@dp.message(Flow.style_input, F.document)
async def style_icon(m: Message, state: FSMContext):
    if not private_admin(m) or m.from_user.id != OWNER:
        return
    if (await state.get_data()).get("style_field") != "icon":
        return
    media = m.photo[-1] if m.photo else m.document
    nav = kb([back("style:menu")])
    if not media.file_size or media.file_size > 5 * 1024**2:
        return await m.answer("Выберите изображение до 5 МБ.", reply_markup=nav)
    try:
        buf = io.BytesIO()
        await bot.download(media.file_id, destination=buf, timeout=30)
        encoded = base64.b64encode(buf.getvalue()).decode("ascii")
        icon = (await component_call("icon", value=encoded))["icon"]
        from aiogram.types import BufferedInputFile
        await m.answer_photo(BufferedInputFile(base64.b64decode(icon), filename="icon.png"),
                             caption="Иконка страницы подключения")
    except ValueError as e:
        return await m.answer(html.escape(str(e)), reply_markup=nav)
    except Exception:
        # Telegram errors may include a private download URL.
        return await m.answer("Не удалось получить изображение или показать превью. Повторите отправку.",
                              reply_markup=nav)
    await style_plan(m, state, "icon", icon)


@dp.message(Flow.style_input, F.text)
async def style_input(m: Message, state: FSMContext):
    if private_admin(m) and m.from_user.id == OWNER:
        key = (await state.get_data()).get("style_field")
        if key == "icon":
            if m.text.strip() == "-":
                return await style_plan(m, state, key, "-")
            return await m.answer("Пришлите изображение или минус для сброса.", reply_markup=kb([back("style:menu")]))
        if key in STYLE_FIELDS:
            await style_plan(m, state, key, m.text.strip())


@dp.message(Flow.component_input,F.text)
async def component_input(m: Message,state: FSMContext):
    if not private_admin(m) or m.from_user.id != OWNER:
        return
    kind=(await state.get_data()).get("component_kind")
    if kind not in COMPONENTS:
        return
    await component_preview(m,state,kind,m.text.strip())


@dp.message(Flow.name, F.text)
async def on_name(m: Message, state: FSMContext):
    if not is_admin(m.chat.id):
        return
    name = m.text.strip()
    if not NAME_RE.match(name):
        return await m.answer("Имя: 1–32 символа (буквы, цифры, _ , -). Ещё раз:")
    data = await state.get_data()
    await state.clear()
    mid = data.get("_mid")
    try:
        await m.delete()                     # убрать введённое имя — меньше сообщений
    except Exception:  # noqa: BLE001
        pass

    async def upd(text, markup=None):        # редактируем исходное сообщение диалога
        if mid:
            try:
                return await bot.edit_message_text(text, m.chat.id, mid,
                                                   parse_mode="HTML", reply_markup=markup)
            except Exception:  # noqa: BLE001
                pass
        await m.answer(text, parse_mode="HTML", reply_markup=markup)

    kind = data.get("kind")
    if kind in ("awg", "temp_awg"):
        svc = data["svc"]; ttl = data.get("ttl")
        await upd(f"⏳ Создаю <b>{html.escape(name)}</b> ({svc})…")
        cmd = [CLIENT_SH, "add", name, svc] + (["--ttl", ttl] if ttl else [])
        preset = data.get("preset")
        if preset in CLIENT_PRESETS:
            cmd.extend(["--client-preset", preset])
        rc, out, err = run(cmd)
        if rc != 0:
            return await upd(f"❌ {html.escape(err or out)}", main_menu())
        if await send_awg_files(m.chat.id, svc, name) is False:
            return await upd("Клиент создан, но выдача файлов не завершена. Повторите скачивание.", main_menu())
        await upd(f"✅ <b>{html.escape(name)}</b> ({svc}) готов"
                  + preset_note(preset)
                  + (f" · удалится через {ttl}" if ttl else ""))
        await m.answer(menu_header(), parse_mode="HTML", reply_markup=await after_creation(name, svc))
    elif kind == "vanilla":
        await upd(f"⏳ Создаю стокового WG <b>{html.escape(name)}</b> (оба туннеля)…")
        # client.sh 4 создаёт клиента сразу в antizapret+vpn (split и full)
        rc, out, err = run_client_sh(["4", name])
        if rc != 0:
            return await upd(f"❌ {html.escape(err or out)[:900]}", main_menu())
        await send_vanilla_wg_files(m.chat.id, name)
        await upd(f"✅ Стоковый WG <b>{html.escape(name)}</b> готов "
                  "(AntiZapret + Полный VPN)")
        await m.answer(menu_header(), parse_mode="HTML", reply_markup=await after_creation(name, "vanilla"))
    elif kind in ("ovpn", "temp_ovpn"):
        days = data["days"]
        await upd(f"⏳ Создаю OpenVPN <b>{html.escape(name)}</b> ({days}д)…")
        rc, out, err = run_client_sh(["1", name, days])
        if rc != 0:
            return await upd(f"❌ {html.escape(err or out)[:900]}", main_menu())
        await send_ovpn_files(m.chat.id, name)
        await upd(f"✅ OpenVPN <b>{html.escape(name)}</b> готов")
        await m.answer(menu_header(), parse_mode="HTML", reply_markup=await after_creation(name, "ovpn"))


async def ask_name(c: CallbackQuery, state: FSMContext, **data):
    await state.set_state(Flow.name)
    data["_mid"] = c.message.message_id      # чтобы дальше редактировать это же сообщение
    await state.set_data(data)
    await show(c, "✍️ Введи имя клиента (буквы, цифры, _ , -):",
               kb([[("✖️ Отмена", "menu:main")]]))


@dp.message(Flow.azcfg_input, F.text)
async def on_azcfg_input(m: Message, state: FSMContext):
    if not is_admin(m.chat.id):
        return
    which = _azcfg_edit.get(m.chat.id)
    await state.clear()
    if not which:
        return await m.answer(menu_header(), parse_mode="HTML", reply_markup=main_menu())
    path = f"/root/antizapret/config/{which}.txt"
    try:
        existing = ([l.rstrip("\n") for l in open(path, encoding="utf-8")]
                    if os.path.exists(path) else [])
    except OSError:
        existing = []
    added, removed = 0, 0
    for raw in m.text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("-"):
            tgt = line[1:].strip()
            if tgt in existing:
                existing = [x for x in existing if x != tgt]
                removed += 1
        elif line not in existing:
            existing.append(line)
            added += 1
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(existing) + ("\n" if existing else ""))
    except OSError as e:
        return await m.answer(f"❌ Не удалось записать: {e}")
    await m.answer(f"✅ <b>{which}.txt</b>: добавлено {added}, удалено {removed}.\n"
                   "Чтобы применить — «📋 Обновить списки».",
                   parse_mode="HTML",
                   reply_markup=kb([[("📋 Обновить списки", "upd:doall")],
                                    [("⚙️ К настройкам", "azcfg:menu")]]))


VLESS = "/usr/local/bin/az-vless"


async def vl_call(*args):
    command = [VLESS, *args]
    if args and args[0] == "online":
        rc, out, err = await asyncio.to_thread(run, command + ["--last"])
        if not rc:
            return json.loads(out)
        if "--last" not in (err or ""):
            raise RuntimeError("VLESS")
    rc, out, _ = await asyncio.to_thread(run, command)
    if rc:
        raise RuntimeError("VLESS")
    return json.loads(out) if out else None


async def vl_link(message, field, label, value):
    # Telegram keeps the copyable code span when the admin forwards the link.
    text = f"{label}\n<code>{html.escape(value)}</code>"
    if field == "page":
        text = f"{label}\n{html.escape(value)}"
    if field == "singbox":
        url = parse_qs(urlsplit(value).query)["url"][0]
        text = f"{label}\n<code>{html.escape(url)}</code>\n\nОтсканируйте QR-код или добавьте подписку по ссылке."
    await message.answer(text, parse_mode="HTML",
                         disable_web_page_preview=True, protect_content=False)
    with tempfile.TemporaryDirectory() as td:
        path = Path(td, field + ".png")
        try:
            import segno
            segno.make(value, error="m", micro=False).save(str(path), scale=8, border=4)
        except (ImportError, OSError, ValueError):
            await message.answer("QR недоступен. Ссылка отправлена выше.")
        else:
            await message.answer_photo(FSInputFile(str(path)), caption=label, protect_content=False)


VL_PAGES = {"az": "AntiZapret", "both": "AntiZapret + полный VPN", "vpn": "Только полный VPN"}


def page_enabled(legacy=True):
    try:
        config = json.loads(Path("/etc/az-hub/page.json").read_text())
        return config.get("enabled") and (legacy or bool(config.get("base")))
    except FileNotFoundError:
        return legacy
    except (OSError, ValueError):
        return False


async def vl_page_link(message, name, scope):
    if not page_enabled():
        return False
    links = await vl_call("subscriptions", name, "--page", scope)
    if not links or not links.get("page"):
        return False
    await vl_link(message, "page", "Подключение · " + VL_PAGES[scope], links["page"])
    return True


async def vl_document(message, filename, profile):
    with tempfile.TemporaryDirectory() as td:
        path = Path(td, filename)
        path.write_text(json.dumps(profile, indent=2), encoding="utf-8")
        await message.answer_document(FSInputFile(str(path)), protect_content=False)


async def vl_send(message, name, mode="az", *, flags=()):
    data = await vl_call("export", name, *flags)
    await vl_document(message, f"{mode}-{name}.json", data[mode])
    field, label = ("link", "Полный VLESS") if mode == "vpn" else ("subscription", "Подписка AZ")
    if data.get(field):
        await vl_link(message, field, label, data[field])


VL_APPS = {"happ": "Happ", "v2rayng": "v2rayNG", "singbox": "sing-box"}


async def vl_app_link(message, name, app, scope="az"):
    links = await vl_call("subscriptions", name, "--app", app, "--access", scope)
    if not links.get(app):
        return False
    await vl_link(message, app, VL_APPS[app] + " · " + VL_PAGES[scope], links[app])
    return True


async def vl_default(message, name):
    try:
        return await vl_app_link(message, name, "happ")
    except RuntimeError:
        # Tools can be upgraded before the server module.
        return await vl_happ(message, name)


async def vl_happ(message, name, *, both=False, flags=()):
    # An older CLI rejects this flag instead of exposing its combined feed as AZ.
    links = await vl_call("subscriptions", name, *flags, "--happ", "both" if both else "az")
    if not links.get("happ"):
        return False
    label = "Happ · AntiZapret и полный VPN" if both else "Happ · только AntiZapret"
    await vl_link(message, "happ", label, links["happ"])
    return True


async def vl_home(message):
    # Keep the keyboard separate so the administrator can forward just the credentials.
    await message.answer(menu_header(), parse_mode="HTML", reply_markup=main_menu())


VL_XHTTP_LINKS = {
    "xhapp": ("Happ · AntiZapret", "happ", "az"),
    "xboth": ("Happ · AntiZapret + полный VPN", "happ", "both"),
    "xng": ("v2rayNG · AntiZapret", "v2rayng", "az"),
    "xngboth": ("v2rayNG · AntiZapret + полный VPN", "v2rayng", "both"),
    "xngvpn": ("v2rayNG · Только полный VPN", "v2rayng", "vpn"),
    "xtun": ("v2rayNG · AntiZapret с TUN Xray", "v2rayng-tun", "az"),
}
VL_XHTTP_FILES = {
    "xfileh": ("JSON · Happ · AntiZapret", "happ"),
    "xfileng": ("JSON · v2rayNG · AntiZapret", "v2rayng"),
    "xfilevpn": ("JSON · полный VPN", "vpn"),
}


async def vl_xhttp(c, op, name, info=None, *, tls=False):
    nav = kb([back("vl:download:" + name)])
    info = info or await vl_call("settings")
    flag, prefix, title = ("--xhttp-tls", "tls-", "XHTTP TLS") if tls else ("--xhttp", "", "XHTTP Reality")
    if not info.get("tls_port" if tls else "xhttp_port"):
        return await show(c, "XHTTP выключен. Откройте «Настройки VLESS», чтобы включить его.", nav)
    if op == "xhttp":
        rows = []
        if info.get("base"):
            rows.extend([(label, f"vl:{key}:{name}")] for key, (label, _, _) in VL_XHTTP_LINKS.items())
        rows.extend([(label, f"vl:{key}:{name}")] for key, (label, _) in VL_XHTTP_FILES.items())
        rows = [[(label, action.replace("vl:", "vl:" + prefix, 1)) for label, action in row] for row in rows]
        text = f"{title} · {name}"
        if not info.get("base"):
            text += "\nДля подписок настройте HTTPS. Сейчас доступны файлы JSON."
        parent = "vl:user:" if sum(bool(info.get(k)) for k in ("port", "xhttp_port", "tls_port")) == 1 and info.get("port") == 0 else "vl:download:"
        return await show(c, text, kb(rows + [back(parent + name)]))
    if op in VL_XHTTP_LINKS:
        label, target, scope = VL_XHTTP_LINKS[op]
        option = "--v2rayng" if target == "v2rayng" and scope != "az" else "--happ"
        links = await vl_call("subscriptions", name, flag, option, scope)
        if not links.get(target):
            return await show(c, "Подписка XHTTP недоступна. Проверьте HTTPS и пул FakeDNS.", nav)
        await vl_link(c.message, target, label + " · " + title, links[target])
    else:
        _, target = VL_XHTTP_FILES[op]
        if target == "vpn":
            profile = (await vl_call("export", name, flag))["vpn"]
        else:
            profile = await vl_call("export", name, flag, "--android", target)
        await vl_document(c.message, f"xhttp-{prefix}{target}-{name}.json", profile)
    return await vl_home(c.message)


@dp.message(Flow.vless_name, F.text)
async def vl_name(m: Message, state: FSMContext):
    if not is_admin(m.chat.id) or m.chat.type != "private" or m.from_user.id != m.chat.id:
        return
    parts = m.text.strip().split()
    if (len(parts) not in (1, 2) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", parts[0])
            or (len(parts) == 2 and not re.fullmatch(r"[1-9][0-9]{0,3}", parts[1]))):
        return await m.answer("Введите имя и, при необходимости, срок в днях. Например, ivan 7")
    await state.clear()
    try:
        await vl_call("add", parts[0], "--days", parts[1] if len(parts) == 2 else "0")
    except RuntimeError:
        return await m.answer("Создание не подтверждено. Проверьте список и диагностику VLESS.", reply_markup=main_menu())
    await m.answer("Клиент создан. Полный VPN можно получить отдельно в карточке клиента.",
                   reply_markup=kb([[("Открыть клиента", "vl:user:" + parts[0])], back("vl:menu")]))
    try:
        try:
            sent = await vl_page_link(m, parts[0], "az")
        except RuntimeError:
            sent = False  # Older CLI without --page.
        if not sent and not await vl_default(m, parts[0]):
            await m.answer("Подписка Happ недоступна. Отправляю профиль AntiZapret.")
            await vl_send(m, parts[0])
    except (RuntimeError, ValueError, OSError):
        await m.answer("Клиент уже создан. Проверьте выдачу в его карточке.")
    finally:
        await m.answer(menu_header(), parse_mode="HTML", reply_markup=await after_creation(parts[0], "vless"))


VL_FIELDS = {
    "xhttp-tls-port": "XHTTP TLS использует домен и сертификат штатной HTTPS-подписки. Укажите её порт или отдельный свободный порт. Для отключения отправьте 0",
    "only-tls": "Порт XHTTP TLS. Можно указать порт штатной подписки. Оба входа REALITY отключатся, прежние профили REALITY перестанут работать",
    "subscription-port": "HTTPS-порт штатной подписки. Прежние порты и ссылки сохранятся",
    "only-tcp": "Порт TCP Reality. После подтверждения XHTTP Reality отключится",
    "only-xhttp": "Порт XHTTP Reality, например 443. После подтверждения все входы TCP Reality отключатся",
    "both-tcp": "Два порта через пробел, сначала TCP Reality, затем XHTTP. Например 443 24443",
    "both-xhttp": "Два порта через пробел, сначала XHTTP, затем TCP Reality. Например 24443 443",
    "xhttp-port": "Укажите отдельный TCP-порт для XHTTP, например 24443. Для отключения отправьте 0. "
                  "После подтверждения VLESS переподключится",
    "happ-az-flag": "Значок AntiZapret в Happ. Отправьте код страны (EE), флаг (🇪🇪) или минус для отключения",
    "happ-vpn-flag": "Значок полного VPN в Happ, подписке и ссылке vless://. Отправьте код страны (RU), флаг (🇷🇺) или минус для отключения",
    "key-days": "Смена ключей REALITY в днях от 1 до 3650, либо 0 для отключения",
    "update-hours": "Интервал обновления подписок в целых часах от 1 до 8760",
    "title": "Название подписки до 25 символов. Для возврата к домену отправьте один знак минус",
    "host": "Публичный адрес выдачи", "port": "TCP-порт REALITY", "sni": "Домен SNI",
    "sid-days": "Интервал смены Short ID в днях от 1 до 3650, либо 0 для отключения",
}
VL_CLIENT = {"fingerprint": "uTLS обычных профилей", "happ-fingerprint": "uTLS Happ", "sniffing": "Sniffing"}
VL_BACK = "vl:settings"


def vl_overview(info):
    def names(values):
        return ", ".join(map(str, values)) or "нет"

    reality = bool(info["port"] or info.get("xhttp_port"))
    lines = [f"REALITY · {info['host']} · SNI {info['sni']}" if reality else "REALITY выключен",
             f"TCP Reality · {info['port'] or 'выключен'}",
             f"Прежние порты · {names(info['old_ports'])}",
             f"Прежние SNI · {names(info['old_sni'])}",
             "Подписка · " + info["titles"]["az"] + (" (авто)" if info["automatic_title"] else ""),
             "Значок AntiZapret · " + (info.get("happ_flags", {}).get("az") or "нет"),
             "Значок VPN (full) · " + (info.get("happ_flags", {}).get("vpn") or "нет"),
             "С полным VPN · " + info["titles"]["both"],
             f"Обновление подписок · каждые {info['update_hours']} ч",
             f"Клиентов · {info['clients']}",
             "", "Публичный ключ REALITY", info["public_key"],
             (f"Смена ключей каждые {info['key_days']} дн. · {info['next_keys']}" if info["key_days"]
              else "Автосмена ключей выключена"),
             "", "Для новых клиентов",
             f"uTLS · {info['fingerprint']} · Happ {info['happ_fingerprint']}",
             f"Sniffing · {info['sniffing']}", "",
             f"Метка Short ID · {info['sid_label']} · прежних {info['old_ids']} · запас {info['reserve']}",
             (f"Смена каждые {info['sid_days']} дн. · {info['next_rotation']}" if info["sid_days"]
              else "Автосмена Short ID выключена")]
    cert = info.get("certificate")
    if "primary" in info:
        label = {"tcp": "TCP Reality", "xhttp": "XHTTP Reality", "tls": "XHTTP TLS"}
        lines.insert(1, "Основной транспорт · " + label[info["primary"]])
        lines.append("HTTPS подписки · " + (info.get("advertised_base") or info.get("base") or "не настроен"))
    if info.get("shared_443") in ("on", "only", "keep"):
        labels = {"on": "выдача на 443, прежние порты работают",
                  "only": "HTTPS только на 443", "keep": "раздельная выдача, 443 сохранён"}
        lines.append("Общий порт · " + labels[info["shared_443"]])
    if info.get("tls_port"):
        lines.insert(1, f"XHTTP TLS · TCP {info.get('advertised_tls_port', info['tls_port'])} · домен подписки")
    if "xhttp_port" in info:
        port = info["xhttp_port"]
        lines.insert(1, f"XHTTP REALITY · TCP {port}" if port else "XHTTP REALITY · выключен")
    if cert:
        lines.extend(["", "HTTPS подписки · " + (cert["domain"] or "не настроен")])
        if cert["managed"]:
            lines.extend(["Срок · " + (cert["expires"] or "не определён"),
                          "Автопродление · " + ("включено" if cert["automatic"] else "проверьте Certbot")])
        else:
            lines.append("Нет сертификата под управлением установщика.")
    lines.extend(info.get("notes", []))
    if info.get("result"):
        lines.append(info["result"])
    return html.escape("\n".join(lines))


async def vl_preview(message, *args):
    report = await vl_call("settings", *args, "--prepare", str(message.chat.id))
    rows = []
    if report.get("nonce"):
        rows.append([("Применить в течение 2 минут", "vl:save:" + report["nonce"])])
    else:
        report["result"] = "Изменений нет."
    await message.answer("<b>План VLESS</b>\n" + vl_overview(report), parse_mode="HTML",
                         reply_markup=kb(rows + [back(VL_BACK)]))


@dp.message(Flow.vless_probe, F.text)
async def vl_probe_input(m: Message, state: FSMContext):
    if not is_admin(m.chat.id) or m.chat.type != "private" or m.from_user.id != m.chat.id:
        return
    domain = m.text.strip().lower()
    nav = kb([back("vl:doctor")])
    if len(domain) > 253 or not re.fullmatch(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]{0,62}", domain):
        return await m.answer("Введите только домен, например youtube.com", reply_markup=nav)
    await state.clear()
    _, out, err = await asyncio.to_thread(run, ["/usr/local/bin/awg-doctor", "--vless-only",
                                                "--json", "--vless-domain", domain])
    text, nav = doctor_report(m.chat.id, f"<b>{domain}</b> · TCP 443\n" + render_doctor(out, err),
                              [back("vl:doctor")])
    await m.answer(text, parse_mode="HTML", reply_markup=nav)


@dp.message(Flow.vless_setting, F.text)
async def vl_setting_input(m: Message, state: FSMContext):
    if not is_admin(m.chat.id) or m.chat.type != "private" or m.from_user.id != m.chat.id:
        return
    key = (await state.get_data()).get("field")
    await state.clear()
    if key not in VL_FIELDS:
        return
    try:
        value = m.text.strip()
        if key == "only-tls":
            if not 1 <= int(value) <= 65535:
                raise ValueError("Проверьте порт")
            return await vl_preview(m, "--port", "0", "--xhttp-port", "0", "--xhttp-tls-port", str(int(value)), "--primary", "tls")
        if key.startswith(("only-", "both-")):
            primary = key.split("-")[1]
            ports = list(map(int, value.split()))
            if len(ports) != (2 if key.startswith("both-") else 1) or not all(1 <= n <= 65535 for n in ports):
                raise ValueError("Проверьте порты")
            tcp, xp = (ports + [0])[:2]
            if primary == "xhttp":
                tcp, xp = xp, tcp
            return await vl_preview(m, "--port", str(tcp), "--xhttp-port", str(xp), "--primary", primary)
        await vl_preview(m, "--" + key + "=" + ("" if key == "title" and value == "-" else value))
    except (ValueError, RuntimeError, OSError):
        await m.answer("Введите код страны, флаг или минус." if key in ("happ-az-flag", "happ-vpn-flag") else
                       "План не готов. Проверьте значение, доступность SNI и занятость порта.",
                       reply_markup=kb([back(VL_BACK)]))


async def vl_settings(c, state, op, value):
    nav = kb([back(VL_BACK)])
    if op == "settings":
        info = await vl_call("settings")
        xhttp = []
        if "xhttp_port" in info:
            status = f"порт {info['xhttp_port']}" if info["xhttp_port"] else "выключен"
            xhttp = [[("XHTTP · " + status, "vl:field:xhttp-port")]]
        if "primary" in info:
            xhttp.insert(0, [("Входы и основной транспорт", "vl:inputs")])
            if info.get("base"):
                if "shared_443" in info:
                    xhttp.append([("Общий порт 443", "vl:shared")])
                xhttp.append([("Порт HTTPS-подписки", "vl:field:subscription-port")])
                if "tls_port" in info:
                    xhttp.append([("XHTTP TLS · свой домен", "vl:field:xhttp-tls-port")])
        return await show(c, "<b>Настройки VLESS</b>\n" + vl_overview(info), kb([
            [("Адрес", "vl:field:host"), ("Порт TCP Reality", "vl:field:port"), ("SNI", "vl:field:sni")],
            *xhttp,
            [("uTLS", "vl:choice:fingerprint"), ("uTLS Happ", "vl:choice:happ-fingerprint")],
            [("Sniffing", "vl:choice:sniffing")],
            [("Новый Short ID", "vl:newid"), ("Автосмена", "vl:field:sid-days")],
            [("Ключи REALITY", "vl:keys")],
            [("Значок AntiZapret", "vl:field:happ-az-flag"), ("Значок VPN", "vl:field:happ-vpn-flag")],
            [("Название подписки", "vl:field:title"), ("Интервал", "vl:field:update-hours")],
            [("Статус HTTPS подписки", "vl:cert:status")],
            [("Отключить прежние значения", "vl:history")],
            [("🩺 Диагностика", "vl:doctor")], back("component:list") if hub_script().is_file() else back("vl:menu")]))
    if op == "inputs":
        if value == "disable-reality":
            return await vl_preview(c.message, "--disable-reality")
        info = await vl_call("settings")
        rows = []
        for key, field, title in (("tcp", "port", "TCP Reality"), ("xhttp", "xhttp_port", "XHTTP Reality"),
                                  ("tls", "tls_port", "XHTTP TLS")):
            if info.get(field) and info["primary"] != key:
                rows.append([("Сделать основным " + title + " без смены портов", "vl:primary:" + key)])
        if info.get("can_disable_reality") and info.get("tls_port") and (info["port"] or info.get("xhttp_port")):
            rows.append([("Отключить REALITY · оставить XHTTP TLS", "vl:inputs:disable-reality")])
        elif "tls_port" in info and info.get("base") and (info["port"] or info.get("xhttp_port")):
            rows.append([("Перейти на XHTTP TLS без REALITY", "vl:field:only-tls")])
        return await show(c, "Основной транспорт используется при создании клиента. "
                          "Перед отключением REALITY проверьте XHTTP TLS на своём домене.\n"
                          f"TCP Reality · {info['port'] or 'выключен'}\nXHTTP Reality · {info['xhttp_port'] or 'выключен'}"
                          f"\nXHTTP TLS · {info.get('tls_port') or 'выключен'}\nНастройки REALITY ниже сохраняют вход TLS.",
                          kb(rows + [[("REALITY · только TCP", "vl:field:only-tcp")],
                                     [("REALITY · только XHTTP", "vl:field:only-xhttp")],
                                     [("Оба · основной TCP Reality", "vl:field:both-tcp")],
                                     [("Оба · основной XHTTP", "vl:field:both-xhttp")], back(VL_BACK)]))
    if op == "shared":
        if value in ("on", "only", "keep", "off"):
            return await vl_preview(c.message, "--shared-443", value)
        return await show(c, "Для совместной работы с REALITY нужен TCP REALITY на 443 и штатная HTTPS-подписка. Если XHTTP TLS выключен, первый вариант включит его и на порту подписки. "
                          "Домен подписки должен отличаться от всех SNI REALITY. "
                          "Для перехода выберите первый вариант. Закрывайте прежние порты только после обновления клиентов.",
                          kb([[("Выдавать 443 и сохранить старые порты", "vl:shared:on")],
                              [("Разнести порты и сохранить ссылки на 443", "vl:shared:keep")],
                              [("Закрыть прежние HTTPS-порты", "vl:shared:only")],
                              [("Убрать HTTPS-выдачу с 443", "vl:shared:off")], back(VL_BACK)]))
    if op == "primary" and value in ("tcp", "xhttp", "tls"):
        return await vl_preview(c.message, "--primary", value)
    if op == "save" and re.fullmatch("[a-f0-9]{32}", value):
        report = await vl_call("settings", "--confirm", value, "--admin", str(c.from_user.id))
        return await show(c, vl_overview(report), nav)
    if op == "field" and value in VL_FIELDS:
        await state.set_state(Flow.vless_setting)
        await state.update_data(field=value)
        return await show(c, VL_FIELDS[value] + ". Введите новое значение.", nav)
    if op == "newid":
        return await vl_preview(c.message, "--rotate-sid")
    if op == "history":
        return await show(c, "Сначала обновите подписки и файлы. Какую группу прежних значений отключить?",
                          kb([[("Порты", "vl:retire:ports"), ("SNI", "vl:retire:sni"),
                               ("Short ID", "vl:retire:ids")], back(VL_BACK)]))
    if op == "retire" and value in ("ports", "sni", "ids"):
        return await vl_preview(c.message, "--retire", value)
    if op == "cert" and value == "status":
        info = await vl_call("settings", "--certificate", "status")
        return await show(c, vl_overview(info), nav)
    if op == "keys":
        info = await vl_call("settings")
        text = ("<b>Ключи REALITY · X25519</b>\nПубличный ключ\n<code>" + html.escape(info["public_key"])
                + "</code>\n\nПриватный ключ остаётся на сервере. После смены обновите подписки "
                  "и заново выдайте отдельные файлы. Старые профили перестанут подключаться.")
        return await show(c, text, kb([[("Создать новую пару", "vl:newkeys")],
                                       [("Автосмена ключей", "vl:field:key-days")], back(VL_BACK)]))
    if op == "newkeys":
        return await vl_preview(c.message, "--rotate-keys")
    field, _, option = value.partition(":")
    if field in VL_CLIENT:
        choices = (("auto", "on", "route", "off") if field == "sniffing"
                   else ("chrome", "firefox", "safari", "ios", "android", "edge"))
        if op == "choice":
            labels = {"auto": "Штатный режим", "on": "Включить", "route": "Только маршрутизация",
                      "off": "Выключить анализ"}
            buttons = [(labels.get(x, x), "vl:scope:" + field + ":" + x) for x in choices]
            note = " · Android сохраняет восстановление FakeDNS" if field == "sniffing" else ""
            return await show(c, VL_CLIENT[field] + note,
                              kb([buttons[i:i+2] for i in range(0, len(buttons), 2)] + [back(VL_BACK)]))
        if option in choices:
            if op == "scope":
                return await show(c, VL_CLIENT[field] + " · " + option, kb([
                    [("Только новые клиенты", "vl:future:" + value)],
                    [("Новые и существующие", "vl:everyone:" + value)], back(VL_BACK)]))
            if op in ("future", "everyone"):
                return await vl_preview(c.message, "--" + field, option, *(["--existing"] if op == "everyone" else []))
    return await show(c, "Откройте настройки заново.", nav)


async def vl_addresses(name):
    heading = "🌐 <b>IP подключений</b>"
    try:
        data = await asyncio.wait_for(vl_call("online", name), timeout=8)
        rows = data["addresses"]
        if not data["online"]:
            text = "\n⚪ Офлайн · Xray не видит активных подключений"
            last = data.get("last_seen")
            if last:
                stamp = time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(last["seen"]))
                text += f"\nПоследний замеченный IP · {stamp}\n<code>{html.escape(last['ip'])}</code>"
                text += "\n" + html.escape(last["provider"][:60] or "Провайдер неизвестен")
                text += " · " + html.escape(last["city"][:45] or "Город неизвестен")
            return text
        lines = ["\n🟢 Онлайн · есть подключения в Xray", heading]
        if not rows:
            lines.append("Публичный IP недоступен")
        for row in rows:
            modes = " + ".join("AntiZapret" if mode == "az" else "VPN" for mode in row["modes"])
            provider = html.escape(row["provider"][:60] or "Провайдер неизвестен")
            city = html.escape(row["city"][:45] or "Город неизвестен")
            lines.extend([f"<code>{html.escape(row['ip'])}</code> · {modes}", f"{provider} · {city}"])
        if data["total"] > len(rows):
            lines.append(f"Показано {len(rows)} из {data['total']}")
        return "\n".join(lines)
    except (RuntimeError, ValueError, OSError, KeyError, TypeError, asyncio.TimeoutError):
        return "\n⚪ Статус и IP временно недоступны"


def vl_status(info):
    reasons = []
    if info.get("expired"):
        reasons.append("срок истёк")
    if info.get("exhausted"):
        reasons.append("лимит исчерпан")
    return ", ".join(reasons)


VL_FORMATS = {"happ": "Happ · JSON", "v2rayng": "v2rayNG · оба режима", "singbox": "sing-box",
              "vpn": "Полный VPN · vless:// и подписка"}


def vl_transport_menu(name, info, key):
    if not key:
        rows = [[(label, f"vl:tls:{name}:{k}")] for k, label in VL_FORMATS.items()]
        return (f"Подключение · {name}\nВыберите формат. Изменения коснутся только этого клиента. "
                "После изменения обновите подписку или получите новую разовую ссылку.",
                kb(rows + [back("vl:user:" + name)]))
    fp, split = info["transport"][key]
    mode = "личные настройки" if key in info["custom"] else "по умолчанию"
    text = f"{VL_FORMATS[key]} · {name}\nuTLS · {fp} · {mode}"
    prefix = f"vl:settls:{name}:{key}:"
    choices = [("✓ " + f if f == fp else f, prefix + f + (":on" if split else ":off"))
               for f in ("chrome", "firefox", "safari", "ios", "android", "edge")]
    rows = [choices[i:i+2] for i in range(0, len(choices), 2)]
    if key == "vpn":
        text += "\nСсылка vless:// не передаёт разбиение TLS."
    else:
        text += "\n" + ("Разбиение записи TLS" if key == "singbox" else "Фрагментация ClientHello в Xray")
        text += " · " + ("вкл." if split else "выкл.")
        rows.append([("Выключить разбиение" if split else "Включить разбиение",
                      prefix + fp + (":off" if split else ":on"))])
    rows.extend([[("Вернуть настройки по умолчанию", prefix + "default")], back("vl:tls:" + name)])
    return text, kb(rows)


def vl_page(users, page):
    names = sorted(users, key=str.casefold)
    pages = max(1, (len(names) + CLIENTS_PER_PAGE - 1) // CLIENTS_PER_PAGE)
    page = min(max(0, page), pages - 1)
    start = page * CLIENTS_PER_PAGE
    chunk = names[start:start + CLIENTS_PER_PAGE]
    rows = [[("➕ Создать", "vl:add"), ("🩺 Диагностика", "vl:doctor")],
            [("⚙️ Настройки VLESS", VL_BACK)]]
    for name in chunk:
        info = users[name]
        reason = vl_status(info)
        suffix = " · " + reason if reason else (" ⏳" if info["expires"] else "")
        rows.append([(name + suffix, "vl:user:" + name)])
    active = sum(not vl_status(info) for info in users.values())
    text = f"VLESS Reality\nКлиентов {len(names)}, активны {active}."
    if pages > 1:
        rows.append([("⬅️", f"vl:page:{(page-1) % pages}"),
                     (f"стр. {page+1}/{pages}", f"vl:page:{page}"),
                     ("➡️", f"vl:page:{(page+1) % pages}")])
        text += f" Показаны {start+1}–{start+len(chunk)}."
    return text, kb(rows + [back("component:list")])


@dp.message(Flow.vless_access, F.text)
async def vl_access_input(m: Message, state: FSMContext):
    if not is_admin(m.chat.id) or m.chat.type != "private" or m.from_user.id != m.chat.id:
        return
    data = await state.get_data()
    name, op = data["client"], data["operation"]
    value = m.text.strip()
    nav = back("vl:user:" + name)
    if op == "renew" and re.fullmatch(r"[0-9]{1,5}", value) and int(value) <= 36500:
        label = f"Продлить на {int(value)} дн." if int(value) else "Снять ограничение срока"
    elif op == "quota" and re.fullmatch(r"[0-9]{1,10}([.,][0-9]{1,3})?", value):
        label = f"Установить общий лимит {value} ГБ" if float(value.replace(",", ".")) else "Снять лимит трафика"
    else:
        return await m.answer("Проверьте число и повторите ввод.", reply_markup=kb([nav]))
    try:
        nonce = await vl_call("prepare", op, name, str(m.from_user.id), value)
    except (RuntimeError, ValueError, OSError):
        return await m.answer("Проверьте значение и доступность клиента.", reply_markup=kb([nav]))
    await state.clear()
    await m.answer(f"{label} для {name}?", reply_markup=kb([
        [("Подтвердить в течение 2 минут", "vl:confirm:" + nonce)], nav]))


def vl_return_name(message):
    # Each confirmation already carries its own Back target, even after an FSM
    # reset or another prompt. Use it only for display after CLI verification.
    markup = getattr(message, "reply_markup", None)
    for row in getattr(markup, "inline_keyboard", ()):
        for button in row:
            target = button.callback_data or ""
            if target.startswith(("vl:user:", "vl:tls:")):
                name = target.split(":", 3)[2]
                if NAME_RE.fullmatch(name):
                    return name
    return None


async def vl_parent(name):
    # Resolve the current owner even if the profile was merged or detached.
    try:
        cards = (await hub_call("list"))["clients"]
        return next((card["id"] for card in cards if any(
            r["service"] == "vless" and r["name"] == name for r in card["profiles"])), None)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return None


async def vl_menu(c, state, action, parent=None):
    if c.message.chat.type != "private" or c.from_user.id != c.message.chat.id:
        return await c.message.answer("VLESS доступен администратору в личном чате.")
    await state.clear()
    hub = hub_script().is_file()
    nav = kb([back("clients:menu" if hub else "vl:menu")])
    saved = ""
    try:
        op, _, name = action.partition(":")
        if op in ("settings", "inputs", "primary", "shared", "save", "field", "keys", "newkeys", "newid", "history", "retire", "cert", "choice", "scope", "future", "everyone"):
            return await vl_settings(c, state, op, name)
        if op == "add":
            await state.set_state(Flow.vless_name)
            return await show(c, "Введите имя. Для временного клиента добавьте срок в днях, например ivan 7.", nav)
        if op == "probe":
            await state.set_state(Flow.vless_probe)
            return await show(c, "Введите домен из своего списка AntiZapret. Проверим выдачу Fake IP и соединение по TCP 443.",
                              kb([back("vl:doctor")]))
        if op == "doctor":
            _, out, err = await asyncio.to_thread(run, ["/usr/local/bin/awg-doctor", "--vless-only", "--json"])
            return await show_doctor(c, render_doctor(out, err), [[("Проверить Fake IP", "vl:probe")], back("vl:menu")])
        if op == "confirm":
            await vl_call("confirm", name, str(c.from_user.id))
            saved = "✅ Изменения сохранены."
            op, name = "user", vl_return_name(c.message)
            if not name:
                return await show(c, saved, nav)
        try:
            users = await vl_call("list", "--all")
        except RuntimeError:
            # A tools-only upgrade can leave the previous VLESS CLI installed.
            users = await vl_call("list")
        modern = all(isinstance(v, dict) for v in users.values())
        if not modern:
            users = {n: dict(expires=v) for n, v in users.items()}
        if op in ("menu", "page"):
            return await show(c, *vl_page(users, int(name) if name.isdigit() else 0))
        if op in ("tls", "settls"):
            name, _, value = name.partition(":")
            if name not in users or not modern:
                return await show(c, "Клиент недоступен.", nav)
            if op == "tls":
                return await show(c, *vl_transport_menu(name, users[name], value))
            key, _, choice = value.partition(":")
            nonce = await vl_call("prepare", "transport", name, str(c.from_user.id), value)
            desc = "вернуть настройки по умолчанию"
            if choice != "default":
                fp, split = choice.split(":")
                desc = "uTLS " + fp
                if key != "vpn":
                    desc += ", разбиение " + ("включено" if split == "on" else "выключено")
            return await show(c, f"{name} · {VL_FORMATS[key]}\n{desc}\nПосле применения обновите подписку "
                              "или получите новую ссылку.", kb([
                                  [("Применить в течение 2 минут", "vl:confirm:" + nonce)],
                                  back(f"vl:tls:{name}:{key}")]))
        if name not in users:
            return await show(c, saved or "Клиент недоступен.", nav)
        info = users[name]
        if op == "connect":
            rows = [[(label, f"vl:connect-{scope}:{name}")] for scope, label in VL_PAGES.items()]
            return await show(c, f"Подключение · {name}\nВыберите доступ для получателя ссылки.",
                              kb(rows + [back("vl:user:" + name)]))
        if op.startswith("connect-") and op[8:] in VL_PAGES:
            if not await vl_page_link(c.message, name, op[8:]):
                return await show(c, "Этот вариант недоступен. Проверьте HTTPS и включённые входы.",
                                  kb([back("vl:connect:" + name)]))
            return await vl_home(c.message)
        if op in ("renew", "quota"):
            await state.set_state(Flow.vless_access)
            await state.update_data(client=name, operation=op)
            prompt = ("Введите число дней. Срок продлевается от даты окончания, а для истёкшего или бессрочного "
                      "клиента отсчитывается от сегодняшнего дня. 0 снимает ограничение. Расход сохраняется."
                      if op == "renew" else
                      "Введите общий лимит в ГБ для обоих режимов, например 10 или 0,5. "
                      "Учитываются оба направления с момента включения лимита. Изменение объёма сохраняет расход. "
                      "0 снимает лимит. Проверка примерно каждые 15 секунд. При исчерпании блокируются новые "
                      "подключения. Открытые потоки могут продолжать передачу.")
            return await show(c, prompt, kb([back("vl:user:" + name)]))
        if op.startswith("tls-") and op[4:] in ("xhttp", *VL_XHTTP_LINKS, *VL_XHTTP_FILES):
            return await vl_xhttp(c, op[4:], name, tls=True)
        if op == "xhttp" or op in VL_XHTTP_LINKS or op in VL_XHTTP_FILES:
            return await vl_xhttp(c, op, name)
        tcp_flags = ("--tcp",) if "primary" in info else ()
        if not info.get("tcp", True) and op in ("tcp", "vpnsub", "vpnlink", "send", "sendvpn", "happ",
                                                "happfull", "v2rayng", "v2rayng-tun", "singbox"):
            return await show(c, "TCP Reality выключен. Откройте список доступных конфигов.", nav)
        if op == "appfull":
            rows = [[(f"{VL_APPS[app]} · {VL_PAGES[scope]}", f"vl:app-{app}-{scope}:{name}")]
                    for scope in ("both", "vpn") for app in ("happ", "v2rayng")]
            return await show(c, f"Полный VPN · {name}\nВыберите приложение и доступ.",
                              kb(rows + [back("vl:download:" + name)]))
        if op.startswith("app-"):
            app, _, scope = op[4:].partition("-")
            if app not in VL_APPS or scope not in VL_PAGES or (app == "singbox" and scope != "az"):
                return await show(c, "Выберите приложение заново.", nav)
            if not await vl_app_link(c.message, name, app, scope):
                return await show(c, "Подписка недоступна. Проверьте HTTPS и включённые входы.", nav)
            return await vl_home(c.message)
        if op in ("download", "separate", "tcp"):
            parent = ("vl:download:" if op == "separate" else "vl:user:") + name
            xhttp = False
            settings = {}
            if op in ("download", "separate") and modern:
                try:
                    settings = await vl_call("settings")
                    xhttp = bool(settings.get("xhttp_port") or settings.get("tls_port"))
                except RuntimeError:
                    # Keep the original downloads available with older CLI versions.
                    pass
            if op == "download" and settings.get("app_subscriptions") and settings.get("base"):
                rows = [[(label + " · AntiZapret", f"vl:app-{app}-az:{name}")]
                        for app, label in VL_APPS.items() if app != "singbox" or settings.get("port")]
                rows += [[("С полным VPN", "vl:appfull:" + name)],
                         [("Отдельный транспорт и файлы", "vl:separate:" + name)], back(parent)]
                return await show(c, f"Подписка · {name}\nВыберите приложение. Транспорт можно переключать внутри подписки.", kb(rows))
            if xhttp:
                choices = [("tcp", "TCP Reality", "tcp", settings.get("port", 1)),
                           ("xhttp", "XHTTP Reality", "xhttp", settings.get("xhttp_port")),
                           ("tls", "XHTTP TLS", "tls-xhttp", settings.get("tls_port"))]
                choices.sort(key=lambda item: item[0] != settings.get("primary"))
                rows = [[(label, f"vl:{action}:{name}")] for _, label, action, enabled in choices if enabled]
                if len(rows) == 1:
                    return await vl_xhttp(c, "xhttp", name, settings, tls=bool(settings.get("tls_port")))
                return await show(c, f"Скачать конфиг · {name}\nВыберите транспорт. Срок и лимит общие.",
                                  kb(rows + [back(parent)]))
            if op == "tcp":
                parent = "vl:download:" + name
            return await show(c, f"Скачать конфиг · {name}\nПодписку можно обновлять в приложении. Ссылка vless:// добавляет один профиль.", kb([
                [("Happ · AntiZapret", "vl:happ:" + name)],
                [("Happ · AntiZapret + полный VPN", "vl:happfull:" + name)],
                [("v2rayNG · AntiZapret", "vl:v2rayng:" + name)],
                [("v2rayNG · AntiZapret с TUN Xray", "vl:v2rayng-tun:" + name)],
                [("sing-box · AntiZapret", "vl:singbox:" + name)],
                [("JSON и ссылка · AntiZapret", "vl:send:" + name)],
                [("Подписка · только полный VPN", "vl:vpnsub:" + name)],
                [("vless:// · полный VPN", "vl:vpnlink:" + name)],
                [("JSON и ссылка · полный VPN", "vl:sendvpn:" + name)],
                back(parent)]))
        if op == "vpnsub":
            links = await vl_call("subscriptions", name, "--vpn-only")
            if not links.get("vpn"):
                return await show(c, "Подписка недоступна. Проверьте HTTPS-адрес подписок.", nav)
            await vl_link(c.message, "vpn", "Подписка · полный VPN", links["vpn"])
            return await vl_home(c.message)
        if op == "vpnlink":
            data = await vl_call("export", name, *tcp_flags)
            await vl_link(c.message, "link", "Полный VPN · vless://", data["link"])
            return await vl_home(c.message)
        if op in ("send", "sendvpn"):
            await vl_send(c.message, name, "vpn" if op == "sendvpn" else "az", flags=tcp_flags)
            return await vl_home(c.message)
        if op in ("happ", "happfull"):
            if not await vl_happ(c.message, name, both=op == "happfull", flags=tcp_flags):
                return await show(c, "Подписка недоступна. Проверьте HTTPS-адрес --base и пул FakeDNS.", nav)
            return await vl_home(c.message)
        if op in ("v2rayng", "v2rayng-tun", "singbox"):
            links = await vl_call("subscriptions", name, *tcp_flags)
            if not links.get(op):
                return await show(c, "Подписка недоступна. Проверьте HTTPS-адрес --base и пул FakeDNS.", nav)
            label = {"v2rayng": "v2rayNG · AntiZapret",
                     "singbox": "sing-box · AntiZapret",
                     "v2rayng-tun": "v2rayNG · AntiZapret с TUN Xray"}[op]
            await vl_link(c.message, op, label, links[op])
            return await vl_home(c.message)
        if op in ("delete", "rotate", "reset-quota"):
            nonce = await vl_call("prepare", op, name, str(c.from_user.id))
            label = {"delete": "Удалить оба профиля", "rotate": "Заменить все ссылки подписок",
                     "reset-quota": "Обнулить расход лимита, сохранив общую статистику"}[op]
            return await show(c, f"{label} для {name}?", kb([
                [("Подтвердить в течение 2 минут", "vl:confirm:" + nonce)], back("vl:user:" + name)]))
        if hub and not parent:
            parent = await vl_parent(name)
        lines = [saved] if saved else []
        lines.append(await asyncio.to_thread(stats, "client", name, "vless"))
        reason = vl_status(info)
        if modern and not reason:
            lines.append(await vl_addresses(name))
        lines.append("\n⏸ Доступ приостановлен · " + reason if reason else "\n🟢 Доступ открыт")
        lines.append(time.strftime("До %Y-%m-%d %H:%M UTC", time.gmtime(info["expires"]))
                     if info["expires"] else "Без ограничения срока")
        rows = [] if reason else [[("📥 Скачать конфиг", "vl:download:" + name)]]
        if not reason and info.get("pages") and page_enabled():
            rows.insert(0, [("🔗 Страница подключения", "vl:connect:" + name)])
        if modern:
            rows.append([("⚙️ Настройки подключения", "vl:tls:" + name)])
            rows.append([("📅 Срок и продление", "vl:renew:" + name), ("📊 Лимит", "vl:quota:" + name)])
            if info.get("limit"):
                used = info["up"] + info["down"]
                lines.append(f"Расход лимита · {_human_bytes(used)} из {_human_bytes(info['limit'])}")
                rows.append([("Обнулить расход лимита", "vl:reset-quota:" + name)])
            else:
                lines.append("Без лимита трафика")
        page = sorted(users, key=str.casefold).index(name) // CLIENTS_PER_PAGE
        target = f"vl:page:{page}" if page else "vl:menu"
        if hub or parent:
            target = "hub:card:" + parent if parent else "clients:menu"
        rows.extend([[("Заменить все ссылки подписок", "vl:rotate:" + name)],
                     [("Удалить", "vl:delete:" + name)], back(target)])
        return await show(c, "\n".join(lines), kb(rows))
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
        if saved:
            return await show(c, saved + " Откройте карточку заново, чтобы увидеть изменения.", nav)
        return await show(c, "Операция VLESS не подтверждена. Проверьте список и az-vless doctor.", kb([back()]))


# ── все callbacks (через show() — редактирование одного сообщения) ───────────

def versions():
    # A tools-only upgrade can replace the bot without changing the AWG revision.
    dates = []
    for path in (UPDATE_ROOT / ".layer-rev", UPDATE_ROOT / "bot/awg_bot.py", Path(VLESS)):
        try:
            dates.append(path.stat().st_mtime)
        except OSError:
            pass
    version = time.strftime("%Y%m%d%H%M", time.gmtime(max(dates))) if dates else "нет даты установки"
    lines = ["AZ-Hub · " + version]
    if os.access(VLESS, os.X_OK):
        rc, out, _ = run(["/opt/antizapret-vless/current/xray", "version"], timeout=3)
        match = re.match(r"Xray ([\w.-]+)", out)
        lines.append("Xray · " + (match[1] if not rc and match else "версия недоступна"))
    return "\n".join(lines)


def save_admins(actor, target, add):
    """The first configured ID is the owner. Keep the installer's fallback in sync."""
    if actor != OWNER or actor not in ADMINS or target == OWNER or not 0 < target < 2**52:
        raise ValueError("Недопустимый администратор")
    if (target in ADMINS) == add:
        raise ValueError("Список уже изменился")
    updated = ADMINS | {target} if add else ADMINS - {target}
    value = ",".join(map(str, [OWNER, *sorted(updated - {OWNER})]))
    config = UPDATE_ROOT / "bot.env"
    state = UPDATE_ROOT / "install-state.env"
    field = re.compile(r"""(?m)^AWG_BOT_ADMINS=(['"]?)([0-9, ]+)\1$""")
    changes = []
    for path in (state, config):
        if path.is_symlink():
            raise ValueError("Проверьте файлы установки через SSH")
        if path == state and not path.exists():
            continue
        original = path.read_text()
        if path == state and "AWG_BOT_ADMINS=" not in original:
            continue
        matches = field.findall(original)
        if len(matches) != 1 or original.count("AWG_BOT_ADMINS=") != 1:
            raise ValueError("Проверьте список администраторов через SSH")
        ids = [int(x) for x in matches[0][1].split(",") if x.strip()]
        if not ids or ids[0] != OWNER or set(ids) != ADMINS:
            raise ValueError("Список изменён вне бота. Проверьте настройки через SSH")
        changes.append((path, original, field.sub(lambda m: "AWG_BOT_ADMINS=" + m[1] + value + m[1], original)))

    def write_private(path, content):
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            try:
                f.write(content.encode())
                f.flush()
                os.fsync(f.fileno())
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)

    done = []
    try:
        for path, original, new in changes:
            if path.read_text() != original:
                raise ValueError("Файл настроек изменился. Откройте список заново")
            write_private(path, new)
            done.append((path, original))
    except Exception:
        for path, original in reversed(done):
            write_private(path, original)
        raise
    ADMINS.clear()
    ADMINS.update(updated)
    os.environ["AWG_BOT_ADMINS"] = value
    drop_restore(target)
    _azcfg_edit.pop(target, None)


async def admin_confirmation(state, target, add):
    nonce = secrets.token_hex(8)
    await state.clear()
    await state.update_data(admin_change=(nonce, target, add, time.monotonic() + 120))
    verb = "Дать права администратора" if add else "Отозвать права администратора"
    warning = "\nАдминистратор сможет выдавать ключи, получать резервные копии и менять настройки сервера." if add else "\nУже выданные VPN-ключи останутся действительными."
    return (f"{verb} для Telegram ID {target}?{warning}",
            kb([[("Подтвердить в течение 2 минут", "admins:apply:" + nonce)], back("admins:list")]))


@dp.message(Flow.admin_id, F.text)
async def admin_input(m: Message, state: FSMContext):
    if not private_admin(m) or m.from_user.id != OWNER:
        return
    value = m.text.strip()
    if not re.fullmatch(r"[1-9][0-9]{0,15}", value) or int(value) >= 2**52 or int(value) in ADMINS:
        return await m.answer("Нужен числовой Telegram ID нового администратора.", reply_markup=kb([back("admins:list")]))
    text, markup = await admin_confirmation(state, int(value), True)
    await m.answer(text, reply_markup=markup)


async def admins_menu(c, state, action):
    if not private_admin(c) or c.from_user.id != OWNER:
        return
    note = ""
    if action == "admins:add":
        await state.clear()
        await state.set_state(Flow.admin_id)
        return await show(c, "Введите числовой Telegram ID нового администратора.", kb([back("admins:list")]))
    if action.startswith("admins:remove:"):
        value = action.split(":")[-1]
        if value.isdecimal() and int(value) in ADMINS - {OWNER}:
            return await show(c, *await admin_confirmation(state, int(value), False))
    if action.startswith("admins:apply:"):
        change = (await state.get_data()).get("admin_change")
        if change and action == "admins:apply:" + change[0] and time.monotonic() <= change[3]:
            try:
                save_admins(c.from_user.id, change[1], change[2])
                note = "Список обновлён.\n"
            except ValueError as exc:
                note = html.escape(str(exc)) + "\n"
            except OSError:
                note = "Не удалось записать настройки. Проверьте bot.env через SSH.\n"
        else:
            note = "Подтверждение устарело.\n"
    await state.clear()
    rows = [[("Убрать " + str(uid), f"admins:remove:{uid}")] for uid in sorted(ADMINS - {OWNER})]
    rows.extend([[("➕ Добавить администратора", "admins:add")], back("info:server")])
    return await show(c, note + f"<b>Администраторы</b>\nВладелец · <code>{OWNER}</code>\nСменить владельца можно через SSH.", kb(rows))


def hub_script():
    return Path(STATS_PY).with_name("az_clients.py")


async def hub_call(op, key="", arg="", confirm=""):
    # Notes are private. Keep them out of process arguments and error logs.
    def call():
        env = {k: v for k, v in os.environ.items() if k not in ("AWG_BOT_TOKEN", "AWG_BOT_ADMINS")}
        # Генератор QUIC использует системный python3-cryptography.
        python = "/usr/bin/python3" if op in ("share", "repair-quic") else sys.executable
        proc = subprocess.run([python, "-IB", str(hub_script()), "request"],
                              input=json.dumps(dict(op=op, key=key, arg=arg, confirm=confirm)),
                              capture_output=True, text=True, timeout=900 if op.startswith("device-") else 15, env=env)
        data = json.loads(proc.stdout)
        if proc.returncode:
            raise ValueError(data.get("error", "Реестр недоступен"))
        return data
    return await asyncio.to_thread(call)


def hub_list(data, page=0, query="", parent=""):
    items = data["clients"]
    current = next((item for item in items if item["id"] == parent), None)
    if parent and not current:
        raise ValueError("Карточка изменилась")
    if current:
        items = [item for item in items if item["id"] != parent]
        items.sort(key=lambda item: not bool(set(current["names"]) & set(item["names"])))
    if query:
        items = [item for item in items if query.casefold() in
                 (item["name"] + " " + item["description"]).casefold()]
    pages = max(1, (len(items)+CLIENTS_PER_PAGE-1)//CLIENTS_PER_PAGE)
    page = max(0, min(page, pages-1))
    prefix = "hub:pick:" + parent + ":" if parent else "hub:page:"
    rows = [] if parent else [[("➕ Создать", "hub:new"), ("🔍 Найти", "hub:search")]]
    counts = {}
    numbers = {}
    for item in data["clients"]:
        name = item["name"][:64]
        counts[name] = counts.get(name, 0)+1
        numbers[item["id"]] = counts[name]
    for item in items[page*CLIENTS_PER_PAGE:(page+1)*CLIENTS_PER_PAGE]:
        same = current and set(current["names"]) & set(item["names"])
        name = item["name"][:64]
        suffix = f' · {numbers[item["id"]]}' if counts[name] > 1 else ""
        label = ("Совпадает имя · " if same else "") + name + suffix
        action = "hub:merge:" + parent + ":" if parent else "hub:card:"
        rows.append([match_button(label[:90], action + item["id"]) if same else (label[:90], action + item["id"])])
    if pages > 1:
        rows.append([("⬅️", prefix + str((page-1) % pages)), (f"{page+1}/{pages}", prefix + str(page)),
                     ("➡️", prefix + str((page+1) % pages))])
    if query:
        rows.append([("Все клиенты", "clients:menu")])
    rows.append(back("hub:card:" + parent if parent else "menu:main"))
    text = ("Выберите карточку для объединения с <b>" + html.escape(current["name"][:100]) + "</b>."
            "\nСовпадения по имени показаны первыми. Дальше можно проверить состав." if parent else
            f'👥 <b>Клиенты</b> · {len(items)}' + ("\nРезультаты поиска" if query else ""))
    if not items:
        text += "\nНет подходящих записей."
    if data["issues"]:
        text += "\n⚠️ Часть записей требует проверки. Подробности в CLI."
    return text, kb(rows)


def hub_profile(row):
    archive = " · архив" if row.get("certificate_record", "V") != "V" else ""
    return (row["name"] or "Без имени") + " · " + row["label"] + archive


def card_bytes(value):
    n = float(value)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ", "ПБ"):
        if n < 1024 or unit == "ПБ":
            return f"{n:.1f}".removesuffix(".0").replace(".", ",") + " " + unit
        n /= 1024


def card_age(seen, now):
    if not seen:
        return "время неизвестно"
    delta = max(0, now - int(seen))
    if delta < 60:
        return "меньше минуты назад"
    if delta < 3600:
        return f"{delta//60} мин назад"
    if delta < 86400:
        return f"{delta//3600} ч назад"
    return time.strftime("%d.%m.%Y", time.gmtime(seen))


def card_access(row, now):
    from datetime import datetime, timezone
    end = row.get("expires", 0)
    if row["service"] == "ovpn":
        try:
            fmt = "%Y%m%d%H%M%SZ" if len(end) == 15 else "%y%m%d%H%M%SZ"
            end = datetime.strptime(end, fmt).replace(tzinfo=timezone.utc).timestamp()
        except (ValueError, TypeError, OverflowError):
            end = None
    if row.get("certificate_record", "V") != "V":
        reason = "архивный сертификат"
    elif end and end <= now:
        reason = "срок истёк"
    elif row.get("exhausted"):
        reason = "лимит исчерпан"
    elif end is None or (row.get("limit_bytes") and row.get("exhausted") is None):
        reason = "статус неизвестен"
    else:
        reason = ""
    date = ("Срок неизвестен" if end is None else
            time.strftime("До %d.%m.%Y", time.gmtime(end)) if end else "Без ограничения срока")
    limit = row.get("limit_bytes", 0)
    return reason, date, ("Лимит " + card_bytes(limit) if limit else "Без лимита трафика")


async def card_presence(row, info):
    addresses = list(info.get("recent", []))
    online = info.get("online")
    if row["service"] == "vless" and row["name"]:
        try:
            data = await asyncio.wait_for(vl_call("online", row["name"]), timeout=8)
            online = data["online"]
            for item in data.get("addresses", []) + ([data["last_seen"]] if data.get("last_seen") else []):
                location = " · ".join(filter(None, (item.get("provider"), item.get("city"))))
                addresses.append(dict(ip=item["ip"], location=location, seen=item.get("seen", 0), live=online))
        except (RuntimeError, ValueError, OSError, KeyError, TypeError, asyncio.TimeoutError):
            pass
    elif row["service"] == "ovpn" and row["name"] and row.get("certificate_record") == "V":
        sessions = ovpn_sessions(row["name"])
        if sessions is not None:
            online = bool(sessions)
            addresses.extend(dict(ip=s[1], live=True) for s in sessions)
    elif online and addresses:
        addresses[0] = dict(addresses[0], live=True)
    return online, addresses


def card_traffic(profiles, traffic):
    lines = ["", "📊 <b>Трафик</b>"]
    totals = {}
    counters = []
    for row in profiles:
        info = traffic.get(row["ref"], {})
        if "up" not in info:
            continue
        proto = row["protocol"]
        totals[proto] = totals.get(proto, 0) + info["total"]
        counters.append(info)
    if counters:
        for title, prefix in (("Всего", ""), ("Сегодня", "today_")):
            if all(prefix + "up" in item for item in counters):
                down, up = (card_bytes(sum(item[prefix + k] for item in counters)) for k in ("down", "up"))
                lines.append(f"{title}    ↓ {down}    ↑ {up}")
            else:
                lines.append(title + "    Нет данных")
        lines.append("<i>За сутки по UTC · ↓ скачано, ↑ отправлено клиентом</i>")
        lines.append("")
        lines.extend(f"{proto}    {card_bytes(n)}" for proto, n in totals.items())
    else:
        lines.append("Нет накопленной статистики")
    if any(row["service"] == "ovpn" for row in profiles):
        lines.append("OpenVPN · текущие сессии в профиле, в итог не входят")
    if counters and any(row["service"] != "ovpn" and "up" not in traffic.get(row["ref"], {}) for row in profiles):
        lines.append("Итог только по подключениям с данными")
    return lines


async def hub_card(card):
    key = card["id"]
    now = int(time.time())
    notes = html.escape(card["description"])
    lines = ["👤 <b>" + html.escape(card["name"][:120]) + "</b>", ""]
    traffic = card.get("traffic", {})
    profiles, rows, links, addresses, states, conditions = [], [], [], {}, [], []
    for source in card["profiles"]:
        proto, _, mode = source["label"].partition(" · ")
        if proto.startswith("AWG "):
            proto = "AmneziaWG " + proto[4:]
        prefix = (source["name"] + " · " if len(card["names"]) > 1 and source["name"] else "")
        if source.get("device"):
            prefix = card["devices"][source["device"]]["label"] + " · "
        title = prefix + proto
        mode = "Полный VPN" if mode == "VPN" else mode
        button = title + (" · " + mode if mode else "")
        ref = source["ref"]
        profiles.append(dict(source, protocol=html.escape(proto)))
        reason, date, limit = card_access(source, now)
        conditions.append((reason, date, limit))
        online, recent = await card_presence(source, traffic.get(ref, {}))
        states.append(online)
        dot = "🟢 " if online else "⚪ " if online is False else ""
        if not source.get("device"):
            rows.append([(dot + button[:90], f"hub:open:{key}:{ref[:20]}")])
        for item in recent:
            ip = item["ip"]
            old = addresses.get(ip, {})
            rank = (bool(item.get("live")), int(item.get("seen") or 0))
            if ip:
                addresses[ip] = dict(rank=max(rank, old.get("rank", (False, 0))),
                                     location=item.get("location") or old.get("location", ""))
        mark = "✅" if not reason else "❔" if reason == "статус неизвестен" else "⏸"
        extra = " · " + reason if reason else ""
        modes = ("AntiZapret", "Полный VPN") if source["service"] == "vless" else (mode,)
        labels = [f"{mark} " + html.escape(title + (" · " + m if m else "")) + extra for m in modes]
        links.append((labels, date, limit))

    reasons = [r for r, _, _ in conditions]
    if not conditions:
        lines.append("Нет доступных профилей")
    elif not any(reasons):
        lines.append("🟢 Доступ открыт")
    elif "статус неизвестен" in reasons:
        lines.append("❔ Доступ известен не для всех подключений")
    elif all(reasons):
        lines.append("⏸ Доступ приостановлен")
    else:
        lines.append("🟡 Доступ открыт частично")
    dates = {d for _, d, _ in conditions}
    limits = {v for _, _, v in conditions}
    if len(dates) == 1:
        lines.append("📅 " + next(iter(dates)))
    else:
        lines.append("📅 Сроки указаны у подключений")
    limited = [r for r in profiles if r.get("limit_bytes")]
    per_limit = bool(limited) and sum(r["service"] == "vless" for r in profiles) > 1
    if len(limits) == 1 and not per_limit:
        lines.append("📦 " + next(iter(limits)))
    elif limited and not per_limit:
        lines.append("📦 Лимит " + card_bytes(limited[0]["limit_bytes"]) + " · VLESS")
    elif conditions:
        lines.append("📦 Лимиты указаны у подключений")
    if any(states):
        lines.append("🟢 Онлайн")
    elif None in states:
        lines.append("⚪ Активность известна не для всех подключений" if len(states) > 1 else "⚪ Активность неизвестна")
    else:
        lines.append("⚪ Офлайн")
    if notes:
        lines.extend(["", notes, "<i>" + ("Видно на странице подключения" if card["public"] else
                                         "Только для администратора") + "</i>"])
    if card["missing"]:
        lines.append("⚠️ Часть профилей отсутствует. Проверьте установку.")
    lines.extend(card_traffic(profiles, traffic))
    lines.extend(["", "🌐 <b>Последние IP</b>"])
    if not addresses:
        lines.append("Нет данных")
    for ip in sorted(addresses, key=lambda k: addresses[k]["rank"], reverse=True)[:5]:
        live, seen = addresses[ip]["rank"]
        location = html.escape(addresses[ip]["location"][:100])
        lines.extend(["<code>" + html.escape(ip) + "</code>",
                      (location + " · " if location else "") + ("сейчас" if live else card_age(seen, now)), ""])
    if lines[-1]:
        lines.append("")
    lines.append("🔌 <b>Подключения</b>")
    for labels, date, limit in links:
        details = ([date] if len(dates) > 1 else []) + ([limit] if per_limit else [])
        block = labels + ([" · ".join(details)] if details else [])
        if len(html.unescape("\n".join(lines + block))) > 3850:
            lines.append("Остальные подключения доступны по кнопкам ниже.")
            break
        lines.extend(block)
    rows.append([("📱 Устройства · " + str(len(card.get("devices", {}))), "hub:devices:" + key)])
    rows.extend([[("➕ Добавить протокол", "hub:new:" + key)],
                 [("📝 Описание", "hub:edit:" + key), ("Объединить", "hub:pick:" + key + ":0")]])
    if page_enabled(False) or card.get("shared"):
        rows.append([("🔗 Общая страница подключения", "hub:sharing:" + key)])
    if card["public"] or notes and (card.get("shared") or any(r["service"] == "vless" for r in card["profiles"])):
        rows.append([("Скрыть на странице", "hub:hide:" + key) if card["public"] else
                     ("Показать на странице", "hub:publish:" + key)])
    if len(card["profiles"]) > 1:
        rows.append([("Отделить профиль", "hub:split:" + key)])
    if card["missing"]:
        rows.append([("Отвязать отсутствующие профили", "hub:forget:" + key)])
    rows.extend([[("🔄 Обновить", "hub:card:" + key)], [("⬅️ К списку", "clients:menu")]])
    return "\n".join(lines), kb(rows)


async def hub_plan(state, op, key, arg=""):
    plan = await hub_call(op, key, arg)
    nonce = secrets.token_hex(8)
    titles = {"describe": "Сохранить описание?", "publish": "Опубликовать описание?",
              "hide": "Скрыть описание?", "merge": "Объединить карточки?", "detach": "Отделить профиль?",
              "forget": "Оставить в карточке только найденные профили? Если остальные вернутся, они появятся отдельно."}
    lines = ["<b>" + titles[op] + "</b>"]
    for row in plan["profiles"]:
        mark = " → отдельная карточка" if op == "detach" and row["ref"] == arg else ""
        lines.append(html.escape(hub_profile(row)) + mark)
    if op in ("merge", "detach"):
        lines.append("\nКлючи, сроки и отдельные ссылки VLESS сохранятся.")
        if op == "detach":
            lines.append("Отдельная карточка будет без описания.")
    lines.append("\nОписание после сохранения\n" + (html.escape(plan["description"]) or "Нет описания"))
    if plan.get("revoke_shared"):
        lines.append("Общие страницы этих карточек и ссылки на файлы WG, AWG и OpenVPN будут отключены.")
    lines.append("Текст увидят владельцы общей страницы и отдельных страниц VLESS этой карточки."
                 if plan["visible"] else "На страницах подключения описание будет скрыто.")
    text = "\n".join(lines)
    if len(text) > 3900:
        raise ValueError("Слишком много профилей для просмотра. Используйте CLI.")
    await state.clear()
    await state.update_data(hub_pending=(nonce, time.monotonic()+120, op, key, arg, plan["confirm"]))
    return text, kb([[("Подтвердить в течение 2 минут", "hub:apply:" + nonce)], back("hub:card:" + key)])


@dp.message(Flow.hub_input, F.text)
async def hub_input(m: Message, state: FSMContext):
    if not private_admin(m):
        return
    data = await state.get_data()
    key = data.get("hub_edit")
    try:
        if data.get("device_input"):
            owner, op, did = data["device_input"]
            text, markup = await device_plan(state, owner, op, (did+" "+m.text.strip()).strip())
        elif key:
            value = m.text.strip()
            text, markup = await hub_plan(state, "describe", key, "" if value == "-" else value)
        else:
            query = m.text.strip()[:100]
            await state.clear()
            await state.update_data(hub_search=query)
            text, markup = hub_list(await hub_call("list"), query=query)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return await m.answer(str(exc) if type(exc) is ValueError else "Реестр недоступен", reply_markup=kb([back("clients:menu")]))
    await m.answer(text, parse_mode="HTML", reply_markup=markup, disable_web_page_preview=True)


async def hub_share(c, state, data, op, key, arg):
    nav = back("hub:card:" + key)
    if op == "link":
        result = await hub_call("link", key)
        await vl_link(c.message, "page", "Страница подключения", result["url"])
        return await c.message.answer(menu_header(), parse_mode="HTML", reply_markup=main_menu())
    if op == "unshare":
        return await hub_share_plan(c, state, op, key, "")
    options = await hub_call("options", key)
    if op == "sharing" and options["shared"]:
        labels = "\n".join(html.escape(x) for x in options["current"])
        return await show(c, "В общую ссылку включены\n" + labels, kb([
            [("Отправить ссылку и QR", "hub:link:" + key)],
            [("Выбрать заново", "hub:choose:" + key)],
            [("Отозвать общую ссылку", "hub:unshare:" + key)], nav]))
    items = options["options"]
    if not items:
        return await show(c, "Нет доступных файлов. Проверьте срок, ключи и наличие готовых конфигураций.", kb([nav]))
    selected = []
    page = 0
    if op in ("toggle", "more", "issue"):
        saved = data.get("share_selection")
        if not saved or saved[0] != key:
            raise ValueError("Откройте выбор профилей заново")
        selected, page = saved[1:]
        if any(k not in items for k in selected):
            raise ValueError("Профили изменились. Проверьте выбор заново.")
        if op == "issue":
            return await hub_share_plan(c, state, "share", key, ",".join(selected))
        if op == "more":
            page = int(arg)
        elif arg in selected:
            selected.remove(arg)
        elif arg in items:
            selected.append(arg)
    pages = (len(items)+9)//10
    page = max(0,min(page,pages-1))
    await state.update_data(share_selection=(key,selected,page))
    names = {label.partition(" · ")[0] for label in items.values()}
    def short(label):
        return label.split(" · ", 1)[-1] if len(names) == 1 else label
    rows = [[(("☑ " if k in selected else "☐ ") + short(label), f"hub:toggle:{key}:{k}")]
            for k,label in list(items.items())[page*10:page*10+10]]
    if pages > 1:
        rows.append([("⬅️",f"hub:more:{key}:{(page-1)%pages}"),(f"{page+1}/{pages}",f"hub:more:{key}:{page}"),
                     ("➡️",f"hub:more:{key}:{(page+1)%pages}")])
    if selected:
        rows.append([(f"Проверить выбор · {len(selected)}", "hub:issue:" + key)])
    return await show(c, "Отметьте подключения для одной личной ссылки. Полный VPN выбирайте только по просьбе клиента."
                      "\nПоказаны доступные конфигурации. Для двух режимов VLESS отметьте один общий пункт.", kb(rows+[nav]))


async def hub_share_plan(c, state, op, key, arg):
    plan = await hub_call(op, key, arg)
    lines = ["<b>Создать общую страницу?</b>" if op == "share" else "<b>Отозвать общую ссылку?</b>"]
    lines.extend(html.escape(label) for label in plan["labels"])
    if op == "share":
        lines.append("\nКаждый владелец ссылки получит выбранные подключения.")
        if plan["description"]:
            lines.append("На странице также появится описание\n" + html.escape(plan["description"]))
    if plan["replacing"]:
        lines.append("Прежняя общая страница и её ссылки на файлы WG, AWG и OpenVPN перестанут открываться.")
    lines.append("Ранее полученные ключи, файлы и отдельные подписки VLESS останутся действительными.")
    nonce = secrets.token_hex(8)
    await state.update_data(hub_pending=(nonce, time.monotonic()+120, op, key, arg, plan["confirm"]))
    return await show(c, "\n".join(lines), kb([[("Подтвердить в течение 2 минут", "hub:apply:"+nonce)],
                                            back("hub:card:"+key)]))


def installed_profiles():
    options = {}
    if has_awg_layer() and os.access(CLIENT_SH, os.X_OK):
        l2, l3 = layers_available()
        for suffix, enabled in (("", l2), ("3", l3), ("31", has_parallel31())):
            if enabled:
                for mode in ("antizapret", "vpn"):
                    svc = mode + suffix
                    options[svc] = SVC_TITLE[svc]
    if os.access(UPSTREAM_SH, os.X_OK):
        if has_wireguard():
            options["vanilla"] = "WireGuard / AWG 1.5 · оба режима"
        if has_openvpn():
            options["ovpn"] = "OpenVPN"
    if os.access(VLESS, os.X_OK):
        options["vless"] = "VLESS"
    return options


async def attach_create(name, svc, preset, duration):
    if svc == "vless":
        await vl_call("add", name, "--days", duration)
        return
    if svc in ("vanilla", "ovpn"):
        args = ["4", name] if svc == "vanilla" else ["1", name, duration]
        result = await asyncio.to_thread(run_client_sh, args)
    else:
        args = [CLIENT_SH, "add", name, svc]
        if preset in CLIENT_PRESETS:
            args.extend(["--client-preset", preset])
        if duration:
            args.extend(["--ttl", duration])
        result = await asyncio.to_thread(run, args)
    if result[0]:
        raise RuntimeError("Не удалось создать профиль")



async def device_plan(state, key, op, arg):
    plan = await hub_call(op, key, arg)
    nonce = secrets.token_hex(8)
    await state.clear()
    await state.update_data(hub_pending=(nonce, time.monotonic()+120, op, key, arg, plan["confirm"]))
    return html.escape(plan["title"]), kb([[("Подтвердить", "hub:apply:"+nonce)], back("hub:devices:"+key)])


async def device_menu(c, state, card, op, arg):
    key = card["id"]
    devices = card.get("devices", {})
    home = "hub:devices:" + key
    nav = back(home)
    if op == "devices":
        limit = card.get("device_limit") or "без ограничений"
        text = (f"📱 <b>Устройства · {html.escape(card['name'][:80])}</b>\n\n"
                f"Зарегистрировано {len(devices)} · лимит {limit}\n"
                "Лимит учитывает только карточки устройств. Старые профили работают отдельно. "
                "Смена IP не расходует место. Копии скачанного ключа не различаются.")
        start = max(0, min(int(arg or 0), max(0, (len(devices)-1)//10))) * 10
        rows = [[(d["label"], "hub:phone:"+key+":"+did)] for did,d in list(devices.items())[start:start+10]]
        arrows = []
        if start:
            arrows.append(("←", home+":"+str(start//10-1)))
        if start+10 < len(devices):
            arrows.append(("→", home+":"+str(start//10+1)))
        if arrows:
            rows.append(arrows)
        if not card.get("device_limit") or len(devices) < card["device_limit"]:
            rows.append([("➕ Добавить устройство", "hub:dadd:"+key)])
        rows.extend([[("Лимит устройств", "hub:dlimit:"+key)], back("hub:card:"+key)])
        return await show(c, text, kb(rows))
    prompts = {"dadd":("device-add", "Введите название устройства, например «Телефон»."),
               "drename":("device-rename", "Введите новое название устройства."),
               "dlimit":("device-limit", "Сколько устройств разрешить этому клиенту? 0 снимает ограничение.")}
    if op in prompts:
        action, prompt = prompts[op]
        await state.set_state(Flow.hub_input)
        await state.update_data(device_input=(key,action,arg if op == "drename" else ""))
        return await show(c, prompt, kb([nav]))
    did, _, value = arg.partition(":")
    if did not in devices:
        raise ValueError("Откройте список устройств заново")
    device = devices[did]
    if op == "dissue":
        return await attach_menu(c, state, key, device=did)
    if op in ("drevoke", "dhwid", "dclean", "drecover"):
        action = "device-" + op[1:]
        return await show(c, *await device_plan(state, key, action, (did+" "+value).strip()))
    lines = ["📱 <b>"+html.escape(device["label"])+"</b>"]
    rows = []
    profiles = []
    traffic = card.get("traffic", {})
    for row in card["profiles"]:
        if row.get("device") != did:
            continue
        profiles.append(dict(row, protocol=html.escape(row["label"])))
        online, recent = await card_presence(row, traffic.get(row["ref"], {}))
        status = "🟢 Онлайн" if online else "⚪ Офлайн" if online is False else "Нет данных об активности"
        lines.extend(["", "<b>"+html.escape(row["label"])+"</b> · "+status])
        if recent:
            last = max(recent, key=lambda a: (bool(a.get("live")), a.get("seen") or 0))
            when = "сейчас" if last.get("live") else card_age(last.get("seen") or 0, int(time.time()))
            lines.append(html.escape(" · ".join(filter(None,[last["ip"],last.get("location"),when]))))
        rows.append([(row["label"], f"hub:open:{key}:{row['ref'][:20]}")])
        if row["service"] == "vless":
            mode = row.get("hwid")
            lines.append("HWID · "+{"bound":"привязан","waiting":"ожидается первый запрос"}.get(mode,"выключен"))
            lines.append("Привязка проверяет обновления подписки. Приложение должно передавать X-HWID. "
                         "JSON с сайта при привязке недоступен. Для замены ключей отзовите устройство.")
            prefix = f"hub:dhwid:{key}:{did}:"
            rows.append([("Сбросить HWID",prefix+"reset"),("Отключить",prefix+"off")] if mode else
                        [("Включить HWID",prefix+"bind")])
    if profiles:
        lines.extend(card_traffic(profiles, traffic))
    else:
        lines.append("Добавьте протокол для выпуска отдельного ключа.")
    if len(device["refs"]) != len(profiles):
        lines.append("Часть профилей отсутствует. Проверьте диагностику.")
        rows.append([("Отвязать отсутствующие записи",f"hub:dclean:{key}:{did}")])
    if device.get("pending"):
        lines.append("Выпуск был прерван. Проверьте результат перед продолжением.")
        rows.append([("Проверить выпуск",f"hub:drecover:{key}:{did}")])
    rows.extend([[("➕ Добавить протокол",f"hub:dissue:{key}:{did}")],
                 [("Переименовать",f"hub:drename:{key}:{did}"),("Отозвать",f"hub:drevoke:{key}:{did}")], nav])
    return await show(c, "\n".join(lines), kb(rows))

async def attach_menu(c, state, key, step="", pending=None, device=""):
    """The user selects a protocol in a card. Never infer ownership from a name alone."""
    data = await hub_call("list")
    card = next((i for i in data["clients"] if i["id"] == key), None)
    if not card or card["missing"]:
        raise ValueError("Проверьте отсутствующие профили в карточке.")
    names = [n for n in card["names"] if NAME_RE.fullmatch(n)]
    nav = back("hub:card:" + key)
    if not names and not (device or step):
        return await show(c, "У клиента нет подходящего имени для нового профиля.", kb([nav]))
    choice = {}
    if step:
        if (not pending or pending["key"] != key or pending["revision"] != card["revision"]
                or not 0 <= time.time() - pending["time"] <= 120 or step not in pending["actions"]):
            return await show(c, "Выбор устарел. Откройте карточку заново.", kb([nav]))
        choice = pending["actions"][step]
    nonce = secrets.token_hex(5)
    actions = {}
    rows = []

    def option(label, **values):
        token = nonce + str(len(actions))
        actions[token] = dict(choice, **values)
        rows.append([(label, "hub:attach:" + key + ":" + token)])

    device = choice.get("device", device)
    if device:
        if device not in card.get("devices", {}):
            raise ValueError("Устройство больше недоступно")
        choice.update(device=device, name="azd"+device)
        nav = back(f"hub:phone:{key}:{device}")
    name = choice.get("name", names[0] if len(names) == 1 else "")
    display = card["devices"][device]["label"] if device else name
    svc = choice.get("service")
    installed = installed_profiles()
    if device:
        installed = {k:v for k,v in installed.items() if k == "vless" or k in SVC_TITLE}
    used = {r["service"] for other in data["clients"] for r in other["profiles"]
            if r["name"] == name and r.get("certificate_record", "V") == "V"}
    available = {k:v for k,v in installed.items() if k not in used}
    if not name:
        text = "В карточке несколько имён. Какое использовать для нового профиля?"
        for n in names:
            option(n, name=n)
    elif not svc:
        text = f"Добавить протокол · <b>{html.escape(display)}</b>\n\n"
        text += "Выберите подключение." if available else "Свободных протоколов нет."
        for k, label in available.items():
            option(label, service=k)
        if not device and used.intersection(installed):
            text += "\nУже созданные профили с этим именем скрыты."
            rows.append([("Объединить с существующим", "hub:pick:" + key + ":0")])
    elif svc not in available:
        return await show(c, "Профиль уже существует или протокол недоступен.", kb([nav]))
    else:
        text = f"<b>{html.escape(display)}</b> · {installed[svc]}\n\n"
        presets = {"default": "Стандартный", **CLIENT_PRESETS}
        needs_preset = svc in SVC_TITLE and not (svc.endswith("3") and primary_version() == "3.0")
        durations = ({"365":"1 год", "1095":"3 года", "3650":"10 лет"} if svc == "ovpn" else
                     {"0":"Бессрочно", "1":"1 день", "7":"7 дней", "30":"30 дней", "365":"1 год"} if svc == "vless" else
                     {"":"Бессрочно"} if svc == "vanilla" else
                     {"":"Бессрочно", "1h":"1 час", "6h":"6 часов", "1d":"1 день", "7d":"7 дней", "30d":"30 дней"})
        if needs_preset and "preset" not in choice:
            text += "Выберите маскировку."
            for k, label in presets.items():
                option(label, preset=k)
        elif len(durations) > 1 and "duration" not in choice:
            text += "Срок нового подключения"
            for k, label in durations.items():
                option(label, duration=k)
        else:
            preset, duration = choice.get("preset", "default"), choice.get("duration", "")
            if device:
                arg = f"{device} {svc} {duration or '0'} {preset}"
                return await show(c, *await device_plan(state, key, "device-issue", arg))
            arg = json.dumps([name, svc])
            plan = await hub_call("attach", key, arg)
            if "confirm" in choice:
                if plan["confirm"] != choice["confirm"]:
                    raise ValueError("Карточка изменилась. Выберите протокол заново.")
                await show(c, text + "Добавляю подключение…", kb([nav]))
                try:
                    await attach_create(name, svc, preset, duration)
                    await hub_call("attach", key, arg, plan["confirm"])
                except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                    return await show(c, "Не удалось подтвердить добавление. Проверьте список клиентов. "
                                      "Если профиль создан отдельно, выберите «Объединить».", kb([nav]))
                body, markup = await hub_card(await hub_call("show", key))
                return await show(c, "✅ Подключение добавлено\n\n" + body, markup)
            if needs_preset:
                text += presets[preset] + "\n"
            text += durations[duration] + "\n\nДобавить подключение в эту карточку?"
            text += "\nСрок и лимиты других профилей не переносятся. Ранее выданные ссылки останутся без изменений."
            option("✅ Добавить", confirm=plan["confirm"])
    if step:
        rows.append(nav if device else back("hub:new:" + key))
        rows.append([("К карточке", "hub:card:" + key)])
    else:
        rows.append(nav)
    await state.update_data(attach=dict(key=key, revision=card["revision"], time=time.time(), actions=actions))
    return await show(c, text, kb(rows))


async def hub_menu(c, state, action):
    op, _, rest = action.partition(":")
    key, _, arg = rest.partition(":")
    data = await state.get_data()
    await state.clear()
    if op == "page":
        query = data.get("hub_search", "") if key else ""
        await state.update_data(hub_search=query)
        return await show(c, *hub_list(await hub_call("list"), int(key or 0), query))
    if op == "search":
        await state.set_state(Flow.hub_input)
        return await show(c, "Введите часть имени или описания.", kb([back("clients:menu")]))
    if op == "apply":
        pending = data.get("hub_pending")
        if not pending or pending[0] != key or pending[1] < time.monotonic():
            raise ValueError("Подтверждение устарело. Откройте карточку заново.")
        saved = await hub_call(*pending[2:])
        if saved.get("url"):
            await vl_link(c.message, "page", "Страница подключения", saved["url"])
            return await c.message.answer(menu_header(), parse_mode="HTML", reply_markup=main_menu())
        op, key = "card", saved["id"]
        if "device" in saved:
            arg = saved["device"]
            op = "phone" if arg else "devices"
    if op in ("sharing","choose","toggle","more","issue","link","unshare"):
        return await hub_share(c, state, data, op, key, arg)
    if op == "pick":
        return await show(c, *hub_list(await hub_call("list"), int(arg), parent=key))
    if op in ("merge", "publish", "hide", "forget"):
        return await show(c, *await hub_plan(state, op, key, arg))
    if op == "attach" or (op == "new" and key):
        return await attach_menu(c, state, key, arg, data.get("attach"))
    if op == "new":
        return await show(c, "Выберите установленный протокол.", clients_menu(installed_only=True))
    card = await hub_call("show", key)
    nav = back("hub:card:" + key)
    if op in ("devices","phone","dissue","dadd","dlimit","drename","drevoke","dhwid","dclean","drecover"):
        return await device_menu(c, state, card, op, arg)
    if op == "edit":
        await state.set_state(Flow.hub_input)
        await state.update_data(hub_edit=key)
        return await show(c, "Введите описание до 400 символов. Минус очищает текст. После изменения публикацию нужно подтвердить заново.", kb([nav]))
    if op == "split":
        return await show(c, "Какой профиль отделить?", kb([
            [(hub_profile(r)[:90], f"hub:detach:{key}:{r['ref'][:20]}")] for r in card["profiles"]] + [nav]))
    if op in ("open", "detach"):
        matches = [r for r in card["profiles"] if r["ref"].startswith(arg)]
        if len(matches) != 1:
            raise ValueError("Профиль изменился")
        row = matches[0]
        if op == "detach":
            return await show(c, *await hub_plan(state, op, key, row["ref"]))
        name, svc = row["name"], row["service"]
        if not name or not NAME_RE.fullmatch(name):
            raise ValueError("Для этого имени используйте прежний CLI")
        if svc == "vless":
            return await vl_menu(c, state, "user:" + name, parent=key)
        if svc == "ovpn" and row.get("certificate_record") != "V":
            return await show(c, "Архивная запись сертификата OpenVPN.", kb([nav]))
        text = html.escape(hub_profile(row))
        if svc == "vanilla":
            text += "\nAntiZapret создаёт WireGuard и AWG 1.5 вместе. Удаление затронет оба режима."
        return await show(c, text, client_menu(svc, name, parent=key))
    return await show(c, *await hub_card(card))


async def after_creation(name, service):
    menu = main_menu()
    if not hub_script().is_file():
        return menu
    try:
        matches = [card for card in (await hub_call("list"))["clients"] if name in card["names"]]
        created = next((card for card in matches if any(
            r["name"] == name and r["service"] == service and r.get("certificate_record", "V") == "V"
            for r in card["profiles"])), None)
        if created and len(matches) > 1:
            menu.inline_keyboard.insert(0, [match_button(
                "Совпало имя · проверить объединение", "hub:pick:" + created["id"] + ":0")])
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return menu


@dp.callback_query()
async def on_cb(c: CallbackQuery, state: FSMContext):
    if not is_admin(c.message.chat.id):
        return await c.answer("⛔️", show_alert=True)
    d = c.data or ""
    if not d.startswith(("archive:apply:", "archive:check:")):
        drop_restore(c.message.chat.id)
    if d == "restore:ask":
        d = "archive:load:awg"
    await c.answer()

    if d.startswith("doctor:page:"):
        return await doctor_turn(c, d)

    if d == "menu:main" or d.startswith("archive:"):
        await state.clear()
    if d.startswith("archive:"):
        return await archive_menu(c, d)

    if d.startswith("geo:"):
        await state.clear()
        return await geo_menu(c, d[4:])

    if d.startswith("vl:"):
        return await vl_menu(c, state, d[3:])

    if d.startswith("style:"):
        return await style_action(c, state, d[6:])

    if d.startswith("component:"):
        if d.startswith(("component:add:", "component:apply:")) or d=="component:status":
            return await component_action(c,state,d)
        await state.clear()
        return await component_menu(c, d)

    if d.startswith("admins:"):
        return await admins_menu(c, state, d)

    if hub_script().is_file() and (d.startswith("hub:") or d in ("clients:menu", "clients:list")
                                   or d.startswith("clients:list:")):
        if not private_admin(c):
            return
        action = d[4:] if d.startswith("hub:") else "page:" + d.partition("clients:list:")[2]
        try:
            return await hub_menu(c, state, action)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            msg = str(exc) if type(exc) is ValueError else "Реестр временно недоступен"
            rows = [[("Клиенты", "clients:menu")]]
            if not standalone_vless():
                rows.append([("Список WG, AWG и OpenVPN", "legacy:list:0")])
            if os.access(VLESS, os.X_OK):
                rows.append([("Список VLESS", "vl:menu")])
            return await show(c, html.escape(msg), kb(rows + [back()]))

    if standalone_vless() and d not in ("menu:main", "info:server", "doctor:run") and not (
            hub_script().is_file() and d.startswith(("cli:", "clinfo:", "cldl:", "cldel:", "clconfirm:", "vanilla:", "ovpn:",
                                                    "ovpndays:", "temp:", "temptype:", "tempod:"))):
        await state.clear()
        return await show(c, menu_header(), main_menu())

    if d == "menu:main":
        await state.clear()
        return await show(c, menu_header(), main_menu())

    if d == "info:server":
        rows = [[("🔄 Обновить", "info:server")]]
        if c.message.chat.id == OWNER:
            rows.append([("👤 Администраторы", "admins:list")])
            if Path(STATS_PY).with_name("az_geo.py").is_file():
                rows.append([("🌍 Геолокация", "geo:status")])
        body = await asyncio.to_thread(stats, "server")
        return await show(c, body + "\n\n" + await asyncio.to_thread(versions), kb(rows + [back()]), stamp=True)

    if d == "clients:menu":
        return await show(c, "👥 <b>Клиенты</b>", clients_menu())

    if d.startswith("legacy:list:"):
        d = "clients:list:" + d.rsplit(":", 1)[1]
    if d == "clients:list" or d.startswith("clients:list:"):
        # Страница: раньше список рисовался одним экраном с жёстким срезом [:80].
        # На сервере с сотней клиентов это молча теряло хвост, а листать сотню
        # кнопок в одном сообщении всё равно невозможно.
        page = 0
        if d.startswith("clients:list:"):
            try: page = max(0, int(d.rsplit(":", 1)[1]))
            except ValueError: page = 0
        az = [("antizapret", n) for n in awg_names("antizapret")]
        vp = [("vpn", n) for n in awg_names("vpn")]
        # клиенты слоя 3.0 живут в тех же каталогах, просто другие сервисы
        for _s3 in ("antizapret3", "vpn3", "antizapret31", "vpn31"):
            az += [(_s3, n) for n in awg_names(_s3)]
        van = [("vanilla", n) for n in vanilla_wg_names()]
        ov = [("ovpn", n) for n in ovpn_names()]
        allc = az + vp + van + ov
        pages = max(1, (len(allc) + CLIENTS_PER_PAGE - 1) // CLIENTS_PER_PAGE)
        page = min(page, pages - 1)
        chunk = allc[page * CLIENTS_PER_PAGE:(page + 1) * CLIENTS_PER_PAGE]
        rows = []
        for svc, n in chunk:
            tag = {**SVC_TAG, "vanilla": "🅰️", "ovpn": "📄"}[svc]
            rows.append([(f"{tag} {n}", f"cli:{svc}:{n}")])
        if not rows:
            rows = [[("(клиентов нет)", "clients:menu")]]
        if pages > 1:
            # По краям листаем по кругу: с первой страницы «назад» уводит на
            # последнюю. Так до хвоста списка добираться одним нажатием.
            prev_p = (page - 1) % pages
            next_p = (page + 1) % pages
            prefix = "legacy:list" if hub_script().is_file() else "clients:list"
            rows.append([("⬅️", f"{prefix}:{prev_p}"),
                         (f"стр. {page + 1}/{pages}", f"{prefix}:{page}"),
                         ("➡️", f"{prefix}:{next_p}")])
        rows.append(back("clients:menu"))
        legend = ("Выбери клиента:\n"
                  "🌐 AWG 2.0 · AntiZapret (split)   🔒 AWG 2.0 · полный VPN\n")
        if layers_available()[1]:
            legend += f"🌐³ AWG {primary_version()} · AntiZapret   🔒³ AWG {primary_version()} · полный VPN\n"
        if has_parallel31():
            legend += "🌐³·¹ AWG 3.1 · AntiZapret   🔒³·¹ AWG 3.1 · полный VPN\n"
        legend += "🅰️ сток WG   📄 OpenVPN"
        if pages > 1:
            legend += f"\n\nВсего {len(allc)}, показаны {page * CLIENTS_PER_PAGE + 1}–{page * CLIENTS_PER_PAGE + len(chunk)}."
        return await show(c, legend, kb(rows))

    if d.startswith("cli:"):
        _, svc, name = d.split(":", 2)
        tag = {**SVC_TITLE,
               "vanilla": "WireGuard / AWG 1.5 · AntiZapret + Полный VPN",
               "ovpn": "OpenVPN"}.get(svc, svc)
        return await show(c, f"👤 <b>{html.escape(name)}</b>\n{tag}", client_menu(svc, name))

    if d.startswith("clinfo:"):
        _, svc, name = d.split(":", 2)
        if svc == "ovpn":
            # живые сессии (гео/IP/трафик сейчас) + накопленная история из БД
            live = ovpn_status(name)
            hist = stats("client", name, "openvpn")
            body = live
            if hist and "не найден" not in hist:
                body = live + "\n\n— — —\n" + hist
            return await show(c, body,
                              kb([[("🔄 Обновить", f"clinfo:{svc}:{name}")],
                                  [("⬅️ Назад", f"cli:{svc}:{name}")]]), stamp=True)
        # Имя клиента уникально только внутри слоя: 'phone' может быть и в 2.0,
        # и в 3.0, и в ванили. Поэтому статистику всегда просим с origin.
        origin = {"vanilla": "vanilla", "antizapret3": "awg3", "vpn3": "awg3",
                  "antizapret31": "awg31", "vpn31": "awg31"}.get(svc, "awg2")
        args = ["client", name, origin]
        return await show(c, stats(*args),
                          kb([[("🔄 Обновить", f"clinfo:{svc}:{name}")],
                              [("⬅️ Назад", f"cli:{svc}:{name}")]]), stamp=True)

    if d.startswith("cldl:"):
        _, svc, name = d.split(":", 2)
        await show(c, f"📥 Отправляю конфиг <b>{html.escape(name)}</b>…",
                   kb([[("⬅️ Назад", f"cli:{svc}:{name}")]]))
        if svc == "ovpn":
            await send_ovpn_files(c.message.chat.id, name)
        elif svc == "vanilla":
            await send_vanilla_wg_files(c.message.chat.id, name)
        else:
            await send_awg_files(c.message.chat.id, svc, name)
        # после файлов — заново открыть меню отдельным сообщением
        await bot.send_message(c.message.chat.id, menu_header(),
                               parse_mode="HTML", reply_markup=main_menu())
        return

    if d.startswith(("cldel:", "clconfirm:")):
        if not private_admin(c):
            return
        pending = (await state.get_data()).get("profile_delete")
        await state.clear()
        if d.startswith("cldel:"):
            _, svc, name = d.split(":", 2)
        elif pending and pending[0] == d and pending[1] > time.monotonic():
            svc, name = pending[2:4]
        else:
            return await show(c, "Подтверждение устарело.", main_menu())
        refs = []
        if hub_script().is_file():
            try:
                data = await hub_call("list")
                refs = sorted(r["ref"] for card in data["clients"] for r in card["profiles"]
                              if r["service"] == svc and r["name"] == name and r.get("certificate_record", "V") == "V")
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                return await show(c, "Не удалось сверить профиль. Удаление отменено.", main_menu())
            if not refs or (len(refs) > 1 and svc != "vanilla"):
                return await show(c, "Проверьте профиль в CLI. Удаление отменено.", main_menu())
        if d.startswith("cldel:"):
            token = "clconfirm:" + secrets.token_hex(8)
            await state.update_data(profile_delete=(token, time.monotonic()+120, svc, name, refs))
            title = {"vanilla": "WireGuard / AWG 1.5 · оба режима", "ovpn": "OpenVPN"}.get(svc, SVC_TITLE.get(svc, svc))
            return await show(c, "Удалить доступ " + html.escape(name + " · " + title) + "?",
                              kb([[("Удалить в течение 2 минут", token)], back("clients:menu")]))
        if pending[4] != refs:
            return await show(c, "Профиль изменился. Удаление отменено.", main_menu())
        if svc == "ovpn":
            rc, out, err = run_client_sh(["2", name], timeout=120)
        elif svc == "vanilla":
            rc, out, err = run_client_sh(["5", name], timeout=120)  # WG delete
        else:
            rc, out, err = run([CLIENT_SH, "del", name, svc])
        txt = (f"🗑 Удалён: {html.escape(name)}" if rc == 0
               else f"❌ {html.escape(err or out)[:500]}")
        return await show(c, txt, kb([[("⬅️ К списку", "clients:list")], back()]))

    if d == "awg:menu":
        # если поднят и слой 3.0 — сперва спрашиваем версию протокола,
        # иначе оставляем прежний экран без лишнего шага
        _l2, _l3 = layers_available()
        if has_parallel31():
            rows = [[(title, "awgver:" + key)] for key, title, enabled in
                    (("2", "AmneziaWG 2.0", _l2), ("3", "AmneziaWG " + primary_version(), _l3),
                     ("31", "AmneziaWG 3.1", True)) if enabled]
            return await show(c, "Выберите профиль", kb(rows + [back("clients:menu")]))
        if _l3 and _l2:
            return await show(c, "Выберите версию, которую поддерживает устройство",
                              kb([[("AmneziaWG 2.0", "awgver:2")],
                                  [(f"AmneziaWG {primary_version()}", "awgver:3")],
                                  back("clients:menu")]))
        suff = "3" if (_l3 and not _l2) else ""
        return await show(c, "AmneziaWG — тип:", kb([
            [("🌐 AntiZapret (split)", f"awgsvc:antizapret{suff}")],
            [("🔒 Полный VPN", f"awgsvc:vpn{suff}")], back("clients:menu")]))

    if d.startswith("awgver:"):
        key = d.split(":", 1)[1]
        if key not in ("2", "3", "31") or (key == "31" and not has_parallel31()):
            return
        suff = "" if key == "2" else key
        ver = {"2": "2.0", "3": primary_version(), "31": "3.1"}[key]
        return await show(c, f"AmneziaWG {ver} — тип туннеля:", kb([
            [("🌐 AntiZapret (split)", f"awgsvc:antizapret{suff}")],
            [("🔒 Полный VPN", f"awgsvc:vpn{suff}")], back("awg:menu")]))
    if d.startswith(("awgsvc:", "tempad:", "awgpreset:")):
        parts = d.split(":")
        if len(parts) != {"awgsvc": 2, "tempad": 3, "awgpreset": 4}[parts[0]]:
            return
        svc = parts[1]
        ttl = parts[2] if len(parts) >= 3 else ""
        if svc not in SVC_TITLE or ttl not in ("", "1h", "6h", "1d", "7d", "30d"):
            return
        if parts[0] == "tempad" and not ttl:
            return
        legacy = svc.endswith("3") and primary_version() == "3.0"
        if parts[0] != "awgpreset" and not legacy:
            await state.clear()
            prefix = f"awgpreset:{svc}:{ttl}:"
            previous = "temptype:" + svc if ttl else "awg:menu"
            return await show(c, SVC_TITLE[svc] + (f" · {ttl}" if ttl else "") +
                              "\n\nВыберите маскировку нового клиента. "
                              "Начните со стандартного варианта. Если связь нестабильна, попробуйте другой. "
                              "Варианты меняют начало подключения. Имитация DNS сохраняет ваш DNS-сервер. Настройки других клиентов не изменятся.",
                              kb([[("Стандартный", prefix + "default")],
                                  *[[(label, prefix + key)] for key, label in CLIENT_PRESETS.items()],
                                  back(previous)]))
        preset = parts[3] if parts[0] == "awgpreset" else "default"
        if preset != "default" and (legacy or preset not in CLIENT_PRESETS):
            return
        return await ask_name(c, state, kind="temp_awg" if ttl else "awg", svc=svc, ttl=ttl, preset=preset)

    if d == "vanilla:add":
        return await ask_name(c, state, kind="vanilla")

    if d == "ovpn:menu":
        return await show(c, "OpenVPN — срок сертификата:", kb([
            [("1 год", "ovpndays:365"), ("3 года", "ovpndays:1095")],
            [("10 лет", "ovpndays:3650")], back("clients:menu")]))
    if d.startswith("ovpndays:"):
        return await ask_name(c, state, kind="ovpn", days=d.split(":", 1)[1])

    if d == "temp:menu":
        rows = []
        if has_awg_layer():
            _l2, _l3 = layers_available()
            if has_parallel31():
                rows.extend([[(SVC_TITLE[svc], "temptype:" + svc)] for svc in ("antizapret31", "vpn31")])
            # подпись версии добавляем только когда слоёв два — иначе лишний шум
            v2 = " 2.0" if _l3 and _l2 else ""
            if _l2:
                rows.append([(f"🌐 AWG{v2} AntiZapret", "temptype:antizapret")])
                rows.append([(f"🔒 AWG{v2} Полный VPN", "temptype:vpn")])
            if _l3:
                rows.append([(f"🌐³ AWG {primary_version()} AntiZapret", "temptype:antizapret3")])
                rows.append([(f"🔒³ AWG {primary_version()} Полный VPN", "temptype:vpn3")])
        if has_openvpn():
            rows.append([("📄 OpenVPN", "temptype:ovpn")])
        rows.append(back("clients:menu"))
        return await show(c, "Временный клиент — тип:", kb(rows))
    if d.startswith("temptype:"):
        t = d.split(":", 1)[1]
        if t == "ovpn":
            return await show(c, "Срок (OpenVPN — сертификат):", kb([
                [("1 день", "tempod:1"), ("7 дней", "tempod:7")],
                [("30 дней", "tempod:30")], back("clients:menu")]))
        return await show(c, "Время жизни (авто-удаление):", kb([
            [("1 час", f"tempad:{t}:1h"), ("6 часов", f"tempad:{t}:6h")],
            [("1 день", f"tempad:{t}:1d"), ("7 дней", f"tempad:{t}:7d")],
            [("30 дней", f"tempad:{t}:30d")], back("clients:menu")]))
    if d.startswith("tempod:"):
        return await ask_name(c, state, kind="temp_ovpn", days=d.split(":", 1)[1])

    # ═══ ОБНОВЛЕНИЕ ══════════════════════════════════════════════════════════

    if d == "upd:menu":
        return await show(c, "🔄 <b>Обновление</b>", upd_menu())

    if d == "upd:check":
        await show(c, "🔎 Проверяю изменения кода на GitHub…", kb([back("upd:menu")]))
        rc, out, err = await asyncio.get_event_loop().run_in_executor(
            None, lambda: run([PY, RUNNER_PY, "check-updates"], timeout=90))
        try:
            ch = json.loads(out)
        except Exception:  # noqa: BLE001
            return await show(c, f"❌ Не удалось проверить: {html.escape((err or out)[:300])}",
                              kb([back("upd:menu")]))
        az, lay = ch.get("antizapret", {}), ch.get("layer", {})

        def _line(name, info, action):
            if not info.get("remote"):
                return f"• {name} — не удалось получить версию с GitHub"
            if not info.get("known"):
                reason = "локальная сборка" if info.get("local", "").startswith("local-") else "исходная версия неизвестна"
                return f"• {name} — {reason}, сравнение недоступно"
            if info.get("changed"):
                return f"• {name}: 🟢 версия отличается → {action}"
            return f"• {name}: ✅ актуально, обновлять не обязательно"

        txt = ("🔎 <b>Проверка обновлений (код, не списки)</b>\n\n"
               + _line("AntiZapret", az, "обнови из терминала (см. ниже)") + "\n"
               + _line("AZ-Hub · " + html.escape(lay.get("branch", "alpha")), lay, "«Безопасное обновление AZ-Hub»") + "\n\n"
               "Полное обновление AntiZapret делается штатной командой в терминале "
               "сервера:\n<code>bash &lt;(wget -qO- --no-hsts --inet4-only "
               "https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/"
               "setup.sh)</code>\n\n"
               "Списки блокировок — отдельной кнопкой «Обновить списки».")
        return await show(c, txt, kb([back("upd:menu")]))

    # ═══ НАСТРОЙКИ ANTIZAPRET (штатные функции GubernievS) ═══════════════════

    if d == "azcfg:menu":
        rows = []
        if has_openvpn():
            rows.append([("🩹 Патч OpenVPN (анти-цензура)", "azcfg:patch")])
            rows.append([("⚡ OpenVPN DCO вкл/выкл", "azcfg:dco")])
        rows.append([("📝 include-hosts (в туннель)", "azcfg:edit:include-hosts")])
        rows.append([("📝 exclude-hosts (мимо туннеля)", "azcfg:edit:exclude-hosts")])
        rows.append([("📝 include-ips (IP в туннель)", "azcfg:edit:include-ips")])
        rows.append(back("component:list"))
        note = ("⚙️ <b>Настройки AntiZapret</b>\n"
                "Штатные функции. Правки списков хостов/IP применяются после "
                "«🔄 Обновление → 📋 Обновить списки».")
        if not has_openvpn():
            note += "\n\n(OpenVPN не установлен — патч и DCO скрыты.)"
        return await show(c, note, kb(rows))

    if d == "azcfg:patch":
        return await show(c, "🩹 <b>Анти-цензурный патч OpenVPN</b> (только UDP)\n"
                          "0) Нет — снять патч\n"
                          "1) Strong — рекомендуется\n"
                          "2) Error-free — если Strong рвёт связь (роутеры MikroTik)",
                          kb([[("0", "azcfg:patchset:0"), ("1", "azcfg:patchset:1"),
                               ("2", "azcfg:patchset:2")], back("azcfg:menu")]))
    if d.startswith("azcfg:patchset:"):
        val = d.split(":")[2]
        logf = f"{LOG_DIR}/az-patch-openvpn.log"
        rc, _, err = start_bg_unit("az-patch-openvpn",
                                   ["bash", "/root/antizapret/patch-openvpn.sh", val], logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err)[:300]}", kb([back("azcfg:menu")]))
        return await watch_unit(c, "az-patch-openvpn", logf,
                                f"🩹 <b>Патч OpenVPN → {val}…</b>",
                                "✅ Готово (клиентам может понадобиться переподключение).",
                                back_cb="azcfg:menu")

    if d == "azcfg:dco":
        return await show(c, "⚡ <b>OpenVPN DCO</b> (Data Channel Offload, ускорение)\n"
                          "Требуется OpenVPN 2.7.",
                          kb([[("Включить", "azcfg:dcoset:y"),
                               ("Выключить", "azcfg:dcoset:n")], back("azcfg:menu")]))
    if d.startswith("azcfg:dcoset:"):
        val = d.split(":")[2]
        logf = f"{LOG_DIR}/az-dco.log"
        rc, _, err = start_bg_unit("az-dco",
                                   ["bash", "/root/antizapret/openvpn-dco.sh", val], logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err)[:300]}", kb([back("azcfg:menu")]))
        return await watch_unit(c, "az-dco", logf,
                                f"⚡ <b>DCO → {'вкл' if val=='y' else 'выкл'}…</b>",
                                "✅ Готово.", back_cb="azcfg:menu")

    if d.startswith("azcfg:edit:"):
        which = d.split(":", 2)[2]
        path = f"/root/antizapret/config/{which}.txt"
        cur = ""
        try:
            cur = open(path, encoding="utf-8").read().strip()
        except OSError:
            pass
        shown = cur if cur else "(пусто)"
        if len(shown) > 1500:
            shown = shown[:1500] + "\n…(первые 1500 символов)"
        titles = {"include-hosts": "домены В туннель",
                  "exclude-hosts": "домены МИМО туннеля",
                  "include-ips": "IP/подсети В туннель"}
        return await show(c, f"📝 <b>{which}.txt</b> — {titles.get(which, '')}\n\n"
                          f"<pre>{html.escape(shown)}</pre>\n\n"
                          "После правок нужно «📋 Обновить списки».",
                          kb([[("➕ Добавить строки", f"azcfg:add:{which}")],
                              [("🗑 Очистить файл", f"azcfg:clear:{which}")],
                              back("azcfg:menu")]))

    if d.startswith("azcfg:add:"):
        which = d.split(":", 2)[2]
        _azcfg_edit[c.from_user.id] = which
        await state.set_state(Flow.azcfg_input)
        return await show(c, f"✏️ Пришли строки для добавления в <b>{which}.txt</b> "
                          "(каждая с новой строки). Строка вида «-значение» — удалить её.",
                          kb([back("azcfg:menu")]))

    if d.startswith("azcfg:clear:"):
        which = d.split(":", 2)[2]
        path = f"/root/antizapret/config/{which}.txt"
        try:
            open(path, "w", encoding="utf-8").close()
        except OSError as e:
            return await show(c, f"❌ {e}", kb([back("azcfg:menu")]))
        return await show(c, f"🗑 <b>{which}.txt</b> очищен.\n"
                          "Применится после «📋 Обновить списки».",
                          kb([[("📋 Обновить списки сейчас", "upd:doall")],
                              back("azcfg:menu")]))

    # ── списки АнтиЗапрета (doall.sh) — быстро и безопасно
    if d == "upd:doall":
        logf = f"{LOG_DIR}/az-doall.log"
        rc, _, err = start_bg_unit("az-doall", ["bash", DOALL_SH], logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err)[:400]}", kb([back("upd:menu")]))
        return await watch_unit(c, "az-doall", logf, "📋 <b>Обновление списков…</b>",
                                "✅ Списки обновлены (custom-хук обновил и правила слоя AmneziaWG).")

    if d == "upd:result":
        return await show(c, update_text(read_update()),
                          kb([[("🔄 Обновить статус", "upd:result")], back("upd:menu")]))
    if d in ("upd:awg", "updawg:go", "updawg:safe") and legacy_update_source():
        return await show(c, "Обновление пока указывает на старый проект az-awg2. "
                          "Установите обновление AZ-Hub через SSH по инструкции в README.", kb([back("upd:menu")]))
    if (d in ("upd:awg", "updawg:go", "updawg:safe") and INSTALL_SH_URL.startswith(OFFICIAL)
            and not os.access(UPDATE_CLI, os.X_OK)):
        return await show(c, "В установленной версии AZ-Hub нет команды безопасного обновления. "
                          "Для обновления AZ-Hub воспользуйтесь инструкцией в README через SSH.",
                          kb([back("upd:menu")]))
    if d in ("upd:awg", "updawg:go"):
        return await show(c, "🛡 <b>Безопасное обновление AZ-Hub</b>\n\n"
                          "Сначала сохраню и проверю бэкап. После установки проверю настройки, "
                          "клиентов и туннели. При ошибке верну предыдущую версию и повторю проверку.\n\n"
                          "Возможен короткий разрыв связи. Итог получат администраторы.",
                          kb([[("✅ Обновить с откатом при ошибке", "updawg:safe")], back("upd:menu")]))
    if d == "updawg:safe":
        message = await asyncio.to_thread(start_update)
        return await show(c, message, kb([[("📋 Результат обновления", "upd:result")], back("upd:menu")]))

    # ── перенастройка обфускации кнопками (порты и клиентские ключи не меняются)
    #    reconf:*  — слой 2.0, reconf3:* — слой 3.0. Шаги и вид меню одинаковые.
    if d == "reconf:preset":
        _l2, _l3 = layers_available()
        if _l3 and _l2:
            # оба слоя: сперва спрашиваем, какому менять профиль
            return await show(c, "🛠 <b>Перенастройка обфускации</b>\nКакой слой:",
                              kb([[("AmneziaWG 2.0", "reconf:preset:2")],
                                  [("AmneziaWG " + primary_version(), "reconf3:preset")],
                                  back("upd:menu")]))
        if _l3 and not _l2:
            d = "reconf3:preset"
    if d in ("reconf:preset", "reconf:preset:2", "reconf3:preset"):
        p = "reconf3" if d.startswith("reconf3") else "reconf"
        ttl = " " + primary_version() if p == "reconf3" else ""
        # Для слоя 3.0 «поменьше шума» значит не то, что для 2.0: router и low
        # объявлены с header_protection=False, content_padding=None и
        # timings=False. Выбрав их, владелец получает слой 3.0 без единого
        # признака 3.0 — и потом ищет поломку там, где её нет.
        hint = ("\n\n⚠️ <b>router</b> и <b>low</b> — без header protection, "
                "паддинга и таймингов: без опций 3.1 слой работает как 2.0.\n"
                "Полный набор функций начинается с <b>medium</b>." if p == "reconf3" else "")
        return await show(c, f"🛠 <b>Перенастройка обфускации{ttl}</b>\n"
                          f"Интенсивность:{hint}",
                          kb([[("router", f"{p}:p:router"), ("low", f"{p}:p:low")],
                              [("medium", f"{p}:p:medium"), ("high", f"{p}:p:high")],
                              [("paranoid", f"{p}:p:paranoid")], back("component:3" if p == "reconf3" else "component:2")]))
    if d.startswith("reconf:p:") or d.startswith("reconf3:p:"):
        p, _, preset = d.split(":", 2)
        return await show(c, f"Пресет <b>{preset}</b>. Мимикрия:",
                          kb([[("авто", f"{p}:t:{preset}:auto"),
                               ("quic", f"{p}:t:{preset}:quic"),
                               ("tls", f"{p}:t:{preset}:tls")],
                              [("web", f"{p}:t:{preset}:web"),
                               ("voip", f"{p}:t:{preset}:voip"),
                               ("dns", f"{p}:t:{preset}:dns")],
                              [("mixed", f"{p}:t:{preset}:mixed")],
                              back("reconf3:preset" if p == "reconf3" else "reconf:preset:2")]))
    if d.startswith("reconf:t:") or d.startswith("reconf3:t:") \
            or d in ("obf:regen", "obf:regen:3", "obf:31:on", "obf:31:omit"):
        # Шаг подтверждения. Раньше выбор шаблона применял профиль СРАЗУ, и одно
        # случайное нажатие отключало всех клиентов слоя без единого вопроса.
        # Кнопка «новые сигнатуры» делала то же самое и вовсе без экрана: она
        # зовёт --regenerate, а тот сам ставит APPLY=1 и перезапускает интерфейсы.
        mode = d.split(":")[-1] if d.startswith("obf:31:") else ""
        if mode:
            v3, preset, tpl = True, "", ""
            go = "obf:31:go:" + mode
            btn, home = "Да, сменить antizapret3 и vpn3", "component:3"
        elif d.startswith("obf:regen"):
            v3 = d.endswith(":3"); preset = ""; tpl = ""
            go = "obf:regen:go:3" if v3 else "obf:regen:go"
            btn, home = "🎲 Да, перевыпустить сигнатуры", "component:3" if v3 else "component:2"
        else:
            p, _, preset, tpl = d.split(":", 3)
            v3 = p == "reconf3"
            go = f"{p}:go:{preset}:{tpl}"
            btn, home = "✅ Да, сменить профиль", f"{p}:p:{preset}"
        ver, other = ("3.x (antizapret3 и vpn3)", "2.0") if v3 else ("2.0", "3.x")
        n = layer_client_count(v3)
        who = (f"<b>{n}</b>" if n is not None
               else "<b>не удалось определить</b> — проверь <code>awg-client list</code>")
        if mode:
            what = ("Включить RandomTrailers и DisableCookies. Нужны клиенты 3.1. "
                    "Сервер перестанет отправлять cookie-ответы при нагрузке."
                    if mode == "on" else "Убрать оба поля 3.1. Это создаст новый профиль.")
            weak = ""
        elif preset:
            what = f"Новый профиль: <b>{preset}</b> / {tpl}"
            weak = ("\n⚠️ Пресет <b>{}</b> объявлен без header protection. Слой awg3 "
                    "сохранит выбранные опции 3.1.".format(preset)
                    if v3 and preset in OBF_WEAK_FOR_V3 else "")
        else:
            what = ("Пресет остаётся прежним. Параметры генерируются заново "
                    "(I-пакеты и H-диапазоны).")
            weak = ""
        return await show(
            c,
            f"⚠️ <b>Смена профиля обфускации — слой {ver}</b>\n"
            f"{what}{weak}\n\n"
            f"Параметры обфускации обязаны совпадать на сервере и у клиента, "
            f"поэтому <b>все выданные конфиги слоя {ver} перестанут работать</b>.\n"
            f"• затронуто людей: {who}\n"
            f"• конфиги пересоздадутся сами, но каждому придётся заново скачать "
            f"свой (Клиенты → имя → Скачать конфиг)\n"
            f"• туннели слоя {ver} на время операции разорвутся\n"
            f"• слой {other} продолжит работать: его профиль не меняется",
            kb([[(btn, go)], back(home)]))

    if d.startswith("reconf:go:") or d.startswith("reconf3:go:") \
            or d.startswith("obf:regen:go") or d in ("obf:31:go:on", "obf:31:go:omit"):
        mode = d.split(":")[-1] if d.startswith("obf:31:go:") else ""
        if mode:
            v3, preset, tpl = True, "", ""
        elif d.startswith("obf:regen:go"):
            v3 = d.endswith(":3"); preset = ""; tpl = ""
        else:
            p, _, preset, tpl = d.split(":", 3)
            v3 = p == "reconf3"
        ver = "awg3" if v3 else "2.0"
        # Операция долгая: смена профиля перезапускает интерфейсы, а regen-all
        # на сотне клиентов идёт минутами. В обработчике callback её держать
        # нельзя — Telegram оборвёт запрос, а бот всё это время глухой.
        # Юнит заодно служит замком: второй админ получит отказ, а не гонку.
        unit = "awg-obf-reconf"
        logf = f"{LOG_DIR}/awg-obf-reconf.log"
        rc, _, err = start_bg_unit(unit, obf_apply_cmd(v3, preset, tpl, mode), logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err)[:400]}", kb([back("component:3" if v3 else "component:2")]))
        title = (f"🛠 <b>Меняю профиль {ver} на {preset}/{tpl}…</b>" if preset
                 else f"🎲 <b>Перевыпускаю сигнатуры слоя {ver}…</b>")
        await watch_unit(c, unit, logf, title, "", back_cb="component:3" if v3 else "component:2")
        return await show(c, f"🛠 <b>Слой {ver}</b>\n"
                          f"<pre>{html.escape(log_tail(logf))}</pre>\n\n"
                          f"{obf_result_note(obf_result(), ver, logf)}",
                          kb([back("component:3" if v3 else "component:2")]), stamp=True)

    if d in ("doctor:run", "doctor:deep", "doctor:selftest"):
        deep = d == "doctor:deep"
        if d == "doctor:selftest":
            await show(c, "🩺 Проверяю выдаваемые конфиги…", kb([back()]))
            rc, out, err = run([PY, "/opt/antizapret-awg/awg-selftest.py", "--all"],
                               timeout=120)
            body = render_selftest(out or err)
        else:
            await show(c, "🩺 Проверяю связность…" +
                       ("\n<i>глубокая проверка поднимает клиента в namespace, "
                        "это до минуты</i>" if deep else ""), kb([back()]))
            rc, out, err = await asyncio.to_thread(run, ["/usr/local/bin/awg-doctor", "--json"]
                               + (["--deep"] if deep else []), timeout=240)
            body = render_doctor(out, err)
        rows = [[("🔄 Ещё раз", d)]]
        if d != "doctor:deep" and not standalone_vless():
            rows.append([("🔬 Глубокая проверка", "doctor:deep")])
        if d != "doctor:selftest" and not standalone_vless() and Path("/opt/antizapret-awg/awg-selftest.py").is_file():
            rows.append([("📄 Проверить конфиги клиентов", "doctor:selftest")])
        if os.path.isfile(VLESS):
            rows.append([("Проверить Fake IP VLESS", "vl:probe")])
        rows.append(back())
        return await show_doctor(c, body, rows)

    if d.startswith("parallel31:"):
        if not has_parallel31():
            return await show(c, "Отдельный слой 3.1 не установлен", kb([back("component:list")]))
        action = d.split(":", 1)[1]
        if action == "show":
            _, out, err = run([OBF_SH, "--v31", "--show"])
            rows = [[(p, "parallel31:ask:" + p)] for p in ("router", "low", "medium", "high", "paranoid")]
            rows.append([("Обновить сигнатуры", "parallel31:ask:keep")])
            rows.append(back("component:list"))
            return await show(c, "<b>Отдельный слой 3.1</b>\n<code>" +
                              html.escape((out or err)[:3300]) + "</code>\nВыберите новый пресет", kb(rows))
        step, _, preset = action.partition(":")
        if preset not in ("router", "low", "medium", "high", "paranoid", "keep"):
            return
        if step == "ask":
            return await show(c, "Изменится только отдельный профиль 3.1. "
                              "Всем его клиентам нужно будет заново импортировать конфиги.",
                              kb([[("Да, сменить профиль 3.1", "parallel31:go:" + preset)],
                                  back("parallel31:show")]))
        if step != "go":
            return
        cmd = obf_apply_cmd(True, "" if preset == "keep" else preset, parallel=True)
        logf = f"{LOG_DIR}/awg-obf-reconf.log"
        rc, _, err = start_bg_unit("awg-obf-reconf", cmd, logf)
        if rc:
            return await show(c, html.escape(err)[:400], kb([back("parallel31:show")]))
        await watch_unit(c, "awg-obf-reconf", logf, "Обновляю отдельный профиль 3.1", "", back_cb="parallel31:show")
        return await show(c, obf_result_note(obf_result(), "3.1", logf), kb([back("parallel31:show")]))

    if d == "obf:menu":
        # у слоёв 2.0 и 3.0 отдельные профили (obfuscation.env / obfuscation3.env):
        # разные интерфейсы, разные датапасы. Если стоят оба — показываем оба ряда.
        _l2, _l3 = layers_available()
        # «Сменить» раньше вело на obf:regen, который пресет НЕ меняет — он
        # лишь перевыпускает сигнатуры внутри прежнего пресета. Смена пресета
        # жила в меню обновлений, где её никто не искал.
        rows = []
        if _l2:
            rows.append([("👁 Показать 2.0", "obf:show"), ("🎲 Новые сигнатуры 2.0", "obf:regen")]
                        if _l3 else [("👁 Показать", "obf:show"),
                                     ("🎲 Новые сигнатуры", "obf:regen")])
        if has_parallel31():
            rows.append([("Отдельный профиль 3.1", "parallel31:show")])
        if _l3:
            if primary_version() == "3.0" and not has_parallel31():
                rows.append([("Перевести действующий 3.0 на 3.1 с заменой конфигов", "obf:31:on")])
            rows.append([("👁 Показать awg3", "obf:show:3"),
                         ("🎲 Новые сигнатуры awg3", "obf:regen:3")])
        rows.append([("🛠 Сменить пресет", "reconf:preset")])
        rows.append(back())
        return await show(c, "🛡 Обфускация:", kb(rows))
    if d in ("obf:show", "obf:show:3"):
        v3 = d.endswith(":3")
        rc, out, err = run([OBF_SH] + (["--v3"] if v3 else []) + ["--show"], env=obf_env())
        head = f"🛡 <b>AmneziaWG {primary_version()}</b>\n" if v3 else ""
        return await show(c, f"{head}<code>{html.escape((out or err)[:3500])}</code>",
                          kb([back("component:3" if v3 else "component:2")]))
    if d == "backup:run":
        if not private_admin(c):
            return await show(c, "Получить ключи можно только в личном чате.", kb([back()]))
        await show(c, "💾 Создаю бэкап…", kb([back()]))
        rc, out, _ = await asyncio.to_thread(run,[BACKUP_SH, "backup", "--telegram"], timeout=300)
        path = Path(out.splitlines()[-1].strip()) if out else Path()
        if rc or not path.is_file() or path.is_symlink():
            return await show(c, "Не удалось создать архив AWG.", kb([back()]))
        try:
            with path.open("rb") as stream:
                digest = (await asyncio.to_thread(hashlib.file_digest,stream,"sha256")).hexdigest()
            await send_hub_archive(c,path,digest,LABEL["awg"])
        except RESTORE_ERRORS:
            return await show(c, "Не удалось отправить архив AWG. Проверьте копию на VPS.", kb([back()]))
        return await show(c, "✅ Бэкап отправлен.", kb([back()]))

RESTORE_BACK = "archive:restore"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


def drop_restore(uid, expected=None):
    task = _pending_restore.get(uid)
    if task and (expected is None or task is expected):
        _pending_restore.pop(uid)
        task["timer"].cancel()
        if not task.get("busy"):
            task["tmp"].cleanup()


def expire_restore(uid, task, seconds):
    if task.get("timer"):
        task["timer"].cancel()
    task["until"] = time.monotonic() + seconds
    task["timer"] = asyncio.get_running_loop().call_later(seconds, drop_restore, uid, task)


def archive_type(path):
    # No extraction here. The selected backend verifies the local signature
    # or issuance receipt before trusting any content.
    with gzip.open(path, "rb") as stream:
        size = 0
        while chunk := stream.read(1024 * 1024):
            size += len(chunk)
            if size > 2 * 1024**3:
                raise ValueError("size")
    names = set()
    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            if len(names) >= 100000:
                raise ValueError("count")
            names.add(Path(member.name).parts[0] if Path(member.name).parts else "")
    if "hub" in names and "MANIFEST" in names:
        return "hub"
    if "amneziawg" in names and "MANIFEST" in names:
        return "awg"
    if {"wireguard", "easyrsa3"} <= names:
        return "stock"
    raise ValueError("format")


class RecoveryNotice(ValueError):
    pass


async def recovery_plan(kind, path):
    actual = await asyncio.to_thread(archive_type, path)
    if actual != kind:
        raise RecoveryNotice(f"Получен архив «{LABEL[actual]}». Сейчас нужен «{LABEL[kind]}».")
    if kind == "stock":
        cmd = bundle_cmd("stock-backup", "check", path)
    elif kind == "hub":
        cmd = bundle_cmd("hub-backup", "restore", path, "--plan")
    else:
        cmd = [BACKUP_SH, "restore", str(path), "--telegram", "--plan"]
    rc, out, err = await asyncio.to_thread(run, cmd, timeout=300)
    if rc:
        reason = "Проверьте подпись, совместимость и состав копии. Для переноса используйте инструкцию."
        if kind == "stock":
            reason = ("Принимаются только штатные копии, выданные этим сервером через AZ-Hub. "
                      "Проверьте также, что в /root нет старого backup*.tar.gz и каталогов распаковки.")
        raise RecoveryNotice(LABEL[kind] + " не прошёл проверку. " + reason)
    if kind == "stock":
        return ("AntiZapret заменит штатные ключи и настройки, выполнит скрипты из копии и перезагрузит VPS. "
                "Позднее отозванные ключи могут снова заработать. Текущая база будет сохранена перед заменой. "
                "Проверьте доступ к консоли хостера.")
    plan = (err + "\n" + out).strip()
    if "Подтвердите список через SSH" in plan or "Уйдут или изменятся" in plan:
        raise RecoveryNotice("Изменятся клиенты или сроки AWG. Проверьте план и подтвердите замену через SSH.")
    if len(plan) > 1600:
        raise RecoveryNotice("План слишком длинный для проверки в чате. Проверьте его целиком через SSH с --plan.")
    warning = ("Прежний формат может заменить настройки OpenVPN и перезапустить службы.\n"
               if kind == "awg" else "")
    return LABEL[kind] + "\n" + warning + plan


async def review_upload(uid, task):
    kind = task["next"]
    plan = await recovery_plan(kind, task["path"])
    task["plans"][kind] = plan
    task["part"] = 0
    task["prefix"] = ""
    if task["both"] and kind == "stock":
        task["next"] = "hub"
        task["path"] = Path(task["tmp"].name)/"hub.tar.gz"
        expire_restore(uid, task, 900)
        return "AntiZapret проверен. Теперь пришлите архив AZ-Hub.", kb([back(RESTORE_BACK)])
    task["next"] = None
    task["nonce"] = secrets.token_hex(10)
    expire_restore(uid, task, 120)
    native = "stock" in task["plans"]
    text = "<b>План восстановления</b>\n\n" + html.escape("\n\n".join(task["plans"].values()))
    if task["both"]:
        text += "\n\nПосле перезагрузки откройте «Восстановить → Продолжить AZ-Hub». Второй шаг потребует подтверждения."
    text += "\n\nПодтверждение действует 2 минуты."
    label = "Восстановить AntiZapret и перезагрузить VPS" if native else "Применить восстановление"
    return text, kb([[(label, "archive:apply:" + task["nonce"])], back(RESTORE_BACK)])


def resume_file(uid):
    return HUB_ARCHIVES / f".resume-{uid}.tar.gz"


def remember_second_step(uid, path):
    dest = resume_file(uid)
    if dest.exists():
        raise RecoveryNotice("Сначала завершите или отмените предыдущий перенос AZ-Hub.")
    with tempfile.TemporaryDirectory(dir=HUB_ARCHIVES) as tmp:
        copy = Path(tmp)/"resume"
        with path.open("rb") as src, copy.open("xb") as dst:
            os.fchmod(dst.fileno(), 0o600)
            shutil.copyfileobj(src, dst)
        dest.with_suffix(".boot").write_text(BOOT_ID.read_text())
        os.link(copy, dest)


async def apply_recovery(c, task):
    uid = c.from_user.id
    root = Path(task["tmp"].name)
    for kind, expected in task["plans"].items():
        if await recovery_plan(kind, root/(kind+".tar.gz")) != expected:
            raise RecoveryNotice("План изменился. Откройте восстановление заново.")
    if not private_admin(c) or _pending_restore.get(uid) is not task:
        raise RecoveryNotice("Запрос отменён.")
    if "stock" in task["plans"]:
        if task["both"]:
            await make_archive("hub")
        rc, digest, _ = await asyncio.to_thread(run, bundle_cmd("stock-backup","stage",root/"stock.tar.gz"))
        if rc or not re.fullmatch("[0-9a-f]{64}", digest):
            raise RecoveryNotice("Не удалось подготовить штатную копию. Восстановление не запущено.")
        if task["both"]:
            await asyncio.to_thread(remember_second_step, uid, root/"hub.tar.gz")
        if not private_admin(c) or _pending_restore.get(uid) is not task:
            raise RecoveryNotice("Запрос отменён.")
        unit = "az-hub-stock-restore"
        cmd = ["systemd-run","--unit="+unit,"--on-active=15s","--timer-property=RemainAfterElapse=no","--collect",
               "--setenv=AWG_CLIENT_SH_LOCK="+CLIENT_SH_LOCK,
               *bundle_cmd("stock-backup","restore",digest)]
        rc, _, _ = await asyncio.to_thread(run, cmd, timeout=30)
        if rc:
            raise RecoveryNotice("Запуск не подтверждён. Перед повтором проверьте systemctl status " + unit + ".timer")
        text = ("Запланировано штатное восстановление с перезагрузкой. Дождитесь загрузки и проверьте подключения. "
                "Если сервер не перезагрузился, проверьте журнал командой journalctl -u " + unit + ".service")
        if task["both"]:
            text += "\nПосле проверки базы откройте «Восстановить → Продолжить AZ-Hub»."
        return text
    kind = next(iter(task["plans"]))
    path = root/(kind+".tar.gz")
    cmd = (bundle_cmd("hub-backup","restore",path,"--apply") if kind=="hub" else
           [BACKUP_SH,"restore",str(path),"--telegram"])
    rc, _, _ = await asyncio.to_thread(run, cmd, timeout=900)
    if rc:
        raise RecoveryNotice("Завершение не подтверждено. Проверьте Доктор, журнал и состояние служб до повтора.")
    if task.get("resume"):
        resume_file(uid).unlink(missing_ok=True)
        resume_file(uid).with_suffix(".boot").unlink(missing_ok=True)
    return "✅ Восстановление завершено. Проверьте Доктор и прежние подключения."


async def recovery_action(c, action):
    uid = c.from_user.id
    _, op, value = action.split(":",2)
    nav = kb([back(RESTORE_BACK)])
    if op == "load":
        drop_restore(uid)
        if value == "forget":
            resume_file(uid).unlink(missing_ok=True)
            resume_file(uid).with_suffix(".boot").unlink(missing_ok=True)
            return await show(c,"Ожидание второго шага отменено. Исходные архивы сохранены.",nav)
        if value not in (*LABEL,"both","resume"):
            return
        kind = {"both":"stock","resume":"hub"}.get(value,value)
        tmp = tempfile.TemporaryDirectory(prefix="az-upload-")
        task = dict(tmp=tmp,path=Path(tmp.name)/(kind+".tar.gz"),next=kind,both=value=="both",
                    resume=value=="resume",plans={},part=0,prefix="",nonce=secrets.token_hex(10))
        _pending_restore[uid] = task
        expire_restore(uid,task,900)
        if value != "resume":
            return await show(c,f"Пришлите архив «{LABEL[kind]}» этого сервера. Части отправляйте по одной с первой. "
                              "После последней нажмите «Проверить части». Перед применением покажу план.",nav)
    else:
        task = _pending_restore.get(uid)
        if not task or task["nonce"] != value or time.monotonic() >= task["until"]:
            return await show(c,"Запрос устарел. Откройте восстановление заново.",nav)
        if task.get("busy"):
            return
    task["busy"] = True
    try:
        if op == "load":
            if resume_file(uid).with_suffix(".boot").read_text() == BOOT_ID.read_text():
                raise RecoveryNotice("Сначала дождитесь перезагрузки и проверьте восстановление AntiZapret.")
            await asyncio.to_thread(shutil.copyfile,resume_file(uid),task["path"])
            text,nav = await review_upload(uid,task)
        elif op == "check" and task["part"] and task["next"]:
            text,nav = await review_upload(uid,task)
        elif op == "apply" and not task["next"]:
            text = html.escape(await apply_recovery(c,task))
            drop_restore(uid,task)
        else:
            return
    except RESTORE_ERRORS as exc:
        text = html.escape(str(exc)) if isinstance(exc,RecoveryNotice) else "Проверка не завершена. Проверьте комплект и повторите."
        drop_restore(uid,task)
    finally:
        task["busy"] = False
        if _pending_restore.get(uid) is not task:
            task["tmp"].cleanup()
    return await show(c,text,nav)


@dp.message(F.document)
async def on_document(m: Message):
    if not private_admin(m):
        return
    uid = m.from_user.id
    task = _pending_restore.get(uid)
    if not task or not task["next"] or time.monotonic() >= task["until"]:
        return await m.answer("Для загрузки копии откройте «Восстановить» и выберите тип архива.",
                              reply_markup=kb([[("Восстановить","archive:restore")]]))
    if task.get("busy"):
        return await m.answer("Дождитесь проверки предыдущего файла и повторите отправку.")
    name = m.document.file_name or ""
    part = re.fullmatch(r"(.+\.tar\.gz)\.part([0-9]{3})",name,re.I)
    nav = kb([back(RESTORE_BACK)])
    if name.lower().endswith(".enc") or (m.document.file_size or 0)>20*1024**2:
        return await m.answer("Зашифрованные файлы и документы больше 20 МиБ восстановите через SSH. "
                              "Инструкция доступна в меню восстановления. Пароль в чат не отправляйте.",reply_markup=nav)
    if part:
        if int(part[2]) != task["part"]+1 or (task["prefix"] and part[1]!=task["prefix"]):
            return await m.answer(f"Нужна часть {task['part']+1:03} того же архива.",reply_markup=nav)
    elif task["part"] or not name.lower().endswith((".tar.gz",".tgz")):
        return await m.answer("Нужен .tar.gz или очередная часть этого же архива.",reply_markup=nav)
    task["busy"] = True
    try:
        f = await bot.get_file(m.document.file_id)
        with task["path"].open("ab") as dst:
            await bot.download_file(f.file_path,dst,seek=False)
        if task["path"].stat().st_size>2*1024**3:
            raise RecoveryNotice("Слишком большой архив. Используйте SSH.")
        if not private_admin(m) or _pending_restore.get(uid) is not task:
            return
        if part:
            task["part"] += 1
            task["prefix"] = part[1]
            task["nonce"] = secrets.token_hex(10)
            expire_restore(uid,task,900)
            text = f"Получена часть {task['part']:03}. Пришлите следующую или проверьте комплект."
            nav = kb([[("Проверить части","archive:check:"+task["nonce"])],back(RESTORE_BACK)])
        else:
            text,nav = await review_upload(uid,task)
    except RESTORE_ERRORS as exc:
        text = html.escape(str(exc)) if isinstance(exc,RecoveryNotice) else "Не удалось проверить архив. Начните заново с полной копией."
        drop_restore(uid,task)
    finally:
        task["busy"] = False
        if _pending_restore.get(uid) is not task:
            task["tmp"].cleanup()
    await m.answer(text,parse_mode="HTML",reply_markup=nav)


# Compatibility with completion markers left by the previous bot.
async def report_pending():
    """После рестарта бота (перезагрузка сервера / обновление слоя) — отчитаться
    о завершившихся фоновых операциях. Флаг reported ставится ТОЛЬКО после
    успешной отправки: сразу после ребута сеть может быть не готова, поэтому
    ждём и повторяем — иначе отчёт потеряется навсегда."""
    st = read_status()
    # (сообщение, каким флагом пометить после успешной отправки)
    jobs = []
    if st.get("awg_upd") == "ok" and not st.get("awg_reported"):
        jobs.append(("✅ <b>AZ-Hub обновлён</b>, бот перезапущен. "
                     "Клиенты и обфускация не менялись.",
                     dict(awg_reported=True, awg_upd=None)))
    elif st.get("awg_upd") == "fail" and not st.get("awg_reported"):
        jobs.append(("❌ <b>Обновление AZ-Hub не удалось.</b> "
                     "Лог: /var/log/az-awg-update.log",
                     dict(awg_reported=True, awg_upd=None)))
    if not jobs:
        return
    for text, flag in jobs:
        sent = False
        for attempt in range(30):                 # до ~5 минут ожидания сети
            for admin in list(ADMINS):
                if admin not in ADMINS:
                    continue
                try:
                    await bot.send_message(admin, text, parse_mode="HTML")
                    sent = True
                except Exception:  # noqa: BLE001
                    pass
            if sent:
                write_status_flag(**flag)          # помечаем ТОЛЬКО после отправки
                break
            await asyncio.sleep(10)


async def main():
    from aiogram.types import BotCommand
    dp.message.filter(private_admin)
    dp.callback_query.filter(private_admin)
    if hub_script().is_file():
        try:
            await hub_call("repair-quic")
        except (OSError, ValueError, subprocess.SubprocessError):
            print("Не удалось проверить варианты QUIC на ранее выданных страницах.", file=sys.stderr)
    await bot.set_my_commands([BotCommand(command="start", description="Меню")])
    print(f"AntiZapret-AWG bot up. Administrators: {len(ADMINS)}")
    # в фоне: ретраи ожидания сети не должны задерживать старт polling
    asyncio.create_task(report_pending())
    await dp.start_polling(bot)


if __name__ == "__main__":
    if sys.argv[1:] == ["--update-worker"]:
        sys.exit(asyncio.run(worker_main()))
    asyncio.run(main())
