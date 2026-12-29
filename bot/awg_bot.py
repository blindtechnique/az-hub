#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
awg_bot.py — Telegram-бот управления AntiZapret-AWG (слои 2.0 и 3.0).
Кнопочное меню /start и личный раздел /my. Старается жить одним
сообщением: каждое нажатие РЕДАКТИРУЕТ текущее сообщение, а не шлёт новое.
Файлы (конфиги/QR/бэкап) — отдельными сообщениями (их редактировать нельзя).
"""

import asyncio
from pathlib import Path
import html
import json
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time

# The management installer also validates this entry point with isolated Python.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from client_card import NAME_RE, card_access as card_access, card_section, hub_profile, render_card
from bot_keyboard import back, kb
import client_groups
import legacy_clients
from backup_restore import BackupRestore, route_archive
import client_routes
from client_routes import late_navigation as late_navigation, requires_manager as requires_manager
import bot_schedule
import bot_notifications
import bot_updates
import hub_update
from bot_updates import UPDATE_ROOT
import antizapret_settings
import protocol_settings
import awg_settings
import bot_admins
import quick_keyboard
import bot_components
import bot_doctor
import bot_jobs
import bot_info
import vless_clients
import vless_delivery
import vless_settings
import profile_files
import page_appearance
import profile_status
import registry_reader
from profile_files import CLIENT_PRESETS
import profile_actions
import client_creation
import client_connections
import client_devices
import client_list
import client_sharing
import client_limits
from client_list import hub_list as hub_list

from aiogram import Bot, Dispatcher, F
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from dialog_storage import DialogStorage
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest, TelegramNetworkError
from aiogram.types import (
    Message, CallbackQuery,
    InlineKeyboardMarkup,
)

TOKEN = os.environ.get("AWG_BOT_TOKEN", "")
ADMINS = {int(x) for x in os.environ.get("AWG_BOT_ADMINS", "").replace(" ", "").split(",") if x}
OWNER = next((int(x) for x in os.environ.get("AWG_BOT_ADMINS", "").split(",") if x.strip()), None)
CLIENT_SH = os.environ.get("AWG_CLIENT_SH", "/usr/local/bin/awg-client")
OBF_SH = os.environ.get("AWG_OBF_SH", "/usr/local/bin/awg-obfuscation")
UPSTREAM_SH = os.environ.get("AWG_UPSTREAM_CLIENT_SH", "/root/antizapret/client.sh")
CLIENT_DIR = os.environ.get("AWG_CLIENT_DIR", "/opt/antizapret-awg/clients")
if CLIENT_DIR == str(UPDATE_ROOT / "clients"):
    CLIENT_DIR = str(hub_update.state_dir(UPDATE_ROOT) / "clients")
OVPN_DIR = os.environ.get("AWG_OVPN_DIR", "/root/antizapret/client/openvpn")
STATS_PY = os.environ.get("AWG_STATS_PY", "/opt/antizapret-awg/awg_stats.py")
EXPORT_PY = os.environ.get("AWG_EXPORT_PY", "/opt/antizapret-awg/awg-export.py")
VENV_PY = os.environ.get("AWG_VENV_PY", "/opt/antizapret-awg/venv/bin/python")
RUNNER_PY = os.environ.get("AWG_RUNNER_PY", "/opt/antizapret-awg/az_setup_runner.py")
DOALL_SH = os.environ.get("AWG_DOALL_SH", "/root/antizapret/doall.sh")
SERVICES_ENV = os.environ.get("AWG_SERVICES_ENV", "/etc/amnezia/amneziawg/services.env")
LOG_DIR = "/var/log"

if not TOKEN or not ADMINS:
    print("AWG_BOT_TOKEN и AWG_BOT_ADMINS обязательны (systemd Environment=)", file=sys.stderr)
    sys.exit(1)

# ванильный AntiZapret кладёт junk-only «-am» конфиги сюда (client.sh опция 4)
VANILLA_AM_DIR = os.environ.get("AWG_VANILLA_AM_DIR", "/root/antizapret/client/amneziawg")
# client.sh не рассчитан на параллельные вызовы (бот + админ-панель) — сериализуем
CLIENT_SH_LOCK = os.environ.get("AWG_CLIENT_SH_LOCK", "/run/antizapret-client.lock")
CLIENT_SH_LOCK_WAIT = 30

if "bot-envs" in Path(sys.prefix).parts and VENV_PY == "/opt/antizapret-awg/venv/bin/python":
    VENV_PY = sys.executable
PY = VENV_PY if os.path.exists(VENV_PY) else "python3"
bot = Bot(TOKEN)
dp = Dispatcher(storage=DialogStorage())


class Flow(StatesGroup):
    style_input = State()
    component_input = State()
    hub_input = State()
    notice_percent = State()
    admin_id = State()
    archive_password = State()
    name = State()
    azcfg_input = State()
    vless_name = State()
    vless_access = State()
    vless_setting = State()
    vless_probe = State()


# какой config-файл AntiZapret редактирует админ (chat_id → имя файла)
_azcfg_edit = {}


def is_admin(cid: int) -> bool:
    return cid in ADMINS and bot_admins.current(cid)


def manager(uid):
    return is_admin(uid) and uid in bot_updates.managers(OWNER, ADMINS)


def private_admin(event):
    return bot_admins.private_admin(event, is_admin)


def run(cmd: list, timeout: int = 180, env: dict = None) -> tuple:
    if registry_reader.isolated():
        raise registry_reader.Restricted()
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


def run_client_sh(args: list, timeout: int = 300) -> tuple:
    """Вызвать ванильный client.sh под flock — client.sh переписывает
    /etc/wireguard/*.conf и chmod 600 на каждом вызове, поэтому параллельный
    запуск (бот + админ-панель) может побить файлы. flock -w ждёт до 30с."""
    if os.path.exists("/usr/bin/flock") or os.path.exists("/bin/flock"):
        rc, out, err = run(["flock", "-w", str(CLIENT_SH_LOCK_WAIT), "-E", str(os.EX_TEMPFAIL),
                            CLIENT_SH_LOCK, UPSTREAM_SH, *args], timeout)
        if rc == os.EX_TEMPFAIL and not (out or err):
            err = "Другой процесс занят клиентами AntiZapret. Повторите операцию позже."
        return rc, out, err
    return run([UPSTREAM_SH, *args], timeout)


def stats(*a) -> str:
    if registry_reader.isolated():
        try:
            return registry_reader.report(*a)
        except (OSError, ValueError, KeyError):
            return "Статистика временно недоступна"
    rc, out, _ = run([PY, STATS_PY, *a, "--telegram"])
    return out if not rc and out else "Статистика временно недоступна"


def server_host() -> str:
    try:
        with open("/root/antizapret/setup", encoding="utf-8") as setup:
            for line in setup:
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

OBF_RESULT_FILE = "/run/awg-obf-reconf.result"


def layer_client_count(v3):
    return awg_settings.layer_client_count(v3, run, CLIENT_SH, NAME_RE)


def obf_apply_cmd(v3, preset="", tpl="", mode="", parallel=False):
    return awg_settings.apply_cmd(v3, preset, tpl, mode, parallel, services_env=SERVICES_ENV,
                                  obf_sh=OBF_SH, client_sh=CLIENT_SH, result_file=OBF_RESULT_FILE)


def obf_result():
    return awg_settings.obf_result(OBF_RESULT_FILE)


def unit_active(unit: str) -> bool:
    rc, out, _ = run(["systemctl", "is-active", unit], timeout=10)
    return out.strip() in ("active", "activating")


_unit_start_lock = threading.Lock()


def start_bg_unit(unit: str, cmd: list, logfile: str) -> tuple:
    """Запустить команду фоновым transient-юнитом с логом в файл.
    systemd-run --collect убирает юнит после завершения (даже failed)."""
    with _unit_start_lock:
        if unit_active(unit):
            return 1, "", "операция уже выполняется"
        open(logfile, "w").close()
        full = ["systemd-run", "--collect", f"--unit={unit}",
                "--property=ReadOnlyPaths=/opt/antizapret-awg",
                "-p", f"StandardOutput=append:{logfile}",
                "-p", f"StandardError=append:{logfile}", "--"] + cmd
        return run(full, timeout=30)


def log_tail(logfile: str, lines: int = 14, width: int = 3200) -> str:
    try:
        with open(logfile, "rb") as stream:
            end = stream.seek(0, os.SEEK_END)
            stream.seek(max(0, end - 4 * (width + 2)))
            data = stream.read().decode("utf-8", errors="ignore")
    except OSError:
        return "(лог пуст)"
    tail = "\n".join(data.splitlines()[-lines:])
    return tail[-width:] if tail else "(лог пуст)"


async def watch_unit(c: CallbackQuery, unit: str, logfile: str, title: str,
                     done_note: str, back_cb: str = "upd:menu",
                     poll: float = 4.0, max_minutes: int = 95):
    """Живой прогресс: редактируем одно сообщение хвостом лога, пока юнит жив."""
    started = time.monotonic()
    while await asyncio.to_thread(unit_active, unit):
        if time.monotonic() - started > max_minutes * 60:
            await show(c, f"{title}\n⚠️ Превышен лимит {max_minutes} мин — "
                          "смотри лог на сервере.", kb([back(back_cb)]))
            return
        tail = await asyncio.to_thread(log_tail, logfile)
        await show(c, f"{title}\n<pre>{html.escape(tail)}</pre>",
                   kb([back(back_cb)]), stamp=True)
        await asyncio.sleep(poll)
    # юнит завершился (--collect убрал его; результат — по логу/статусу)
    tail = await asyncio.to_thread(log_tail, logfile)
    await show(c, f"{title}\n<pre>{html.escape(tail)}</pre>\n\n{done_note}",
               kb([back(back_cb)]), stamp=True)



async def show(c: CallbackQuery, text: str, markup: InlineKeyboardMarkup, stamp: bool = False):
    """Вернуть сообщение, в котором открыт экран, в том числе после отправки файла."""
    if stamp:
        text = f"{text}\n\n<i>обновлено {time.strftime('%H:%M:%S UTC', time.gmtime())}</i>"
    try:
        if await bot_jobs.edit_screen(c.message, text, markup, is_admin):
            return c.message
    except TelegramBadRequest:
        if not bot_jobs.current_visit(is_admin) or not is_admin(c.message.chat.id):
            return
        try:
            sent = await c.message.answer(text, parse_mode="HTML", reply_markup=markup, disable_web_page_preview=True)
            client_list.remember(sent, client_list.position(c.message))
            return sent
        except (TelegramAPIError, OSError):
            # Delivery may have succeeded. Do not send again or replay the callback.
            logging.getLogger(__name__).warning("Telegram не подтвердил отправку экрана")
        except Exception as exc:
            logging.getLogger(__name__).error("Ошибка отправки экрана (%s)", type(exc).__name__)


# ── меню ──────────────────────────────────────────────────────────────────────

def endpoint_header(l2, l3):
    # Read on every menu opening so a standalone address change needs no bot restart.
    if registry_reader.isolated():
        hosts = registry_reader.features().get("endpoints", {})
        default = hosts.get("default", "")
        custom = {"AWG_ENDPOINT" + slot: hosts.get(slot) for slot in ("2", "3", "31")}
        if not default and not any(custom.values()):
            return ""
    else:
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
    if registry_reader.isolated():
        return registry_reader.features().get("standalone", False)
    root = Path(STATS_PY).parent
    return ((root / ".vless-tools").is_file() and not (root / ".layer-branch").exists()
            and not Path(SERVICES_ENV).exists())


def menu_header() -> str:
    if registry_reader.isolated():
        features = registry_reader.features()
        address = endpoint_header(features.get("awg2"), bool(features.get("third_version")))
    else:
        address = endpoint_header(*layers_available()) if has_awg_layer() else ""
    return "🔐 <b>AZ-Hub</b>" + address + "\nГлавное меню"


def component_inventory():
    if registry_reader.isolated():
        values = registry_reader.features()
        return bot_components.Inventory(**{k: values[k] for k in bot_components.Inventory.__annotations__ if k in values})
    awg2, third = layers_available() if has_awg_layer() else (False, False)
    return bot_components.Inventory(
        standalone=standalone_vless(), awg2=awg2, third_version=primary_version() if third else "",
        parallel31=has_parallel31(), vless=os.access(VLESS, os.X_OK), hub=has_registry(),
        page=page_enabled(), page_configured=Path("/etc/az-hub/page.json").exists(),
        home=bot_components.home_installed(), wireguard=has_wireguard(), openvpn=has_openvpn(),
        existing_https=Path("/etc/az-subscription/base").is_file() or bot_components.page_has_base(),
    )


def has_client_menu():
    return not standalone_vless() or has_registry()


def main_menu(uid=None) -> InlineKeyboardMarkup:
    full = manager(OWNER if uid is None else uid)
    rows = []
    standalone = standalone_vless()
    if has_client_menu():
        rows.append([(quick_keyboard.CLIENTS, "clients:menu")])
        if registry_reader.isolated():
            import client_portal
            if client_portal.menu_enabled():
                rows.append([(quick_keyboard.REQUESTS, "rq:list:0")])
    rows.append([("ℹ️ Информация", "info:server"), ("🩺 Диагностика", "doctor:run")])
    if full or not standalone:
        rows.append([("🧩 Компоненты", "component:list")])
    notices = ("🔔 Уведомления", "notify:menu")
    rows.append([("🔄 Обновление", "upd:menu"), notices] if full else [notices])
    if not standalone or bundle_available():
        backup = ("💾 Бэкап", "archive:save")
        rows.append([backup, ("♻️ Восстановить", "archive:restore")] if full else [backup])
    rows.append([(quick_keyboard.SHOW, quick_keyboard.ADMIN_SHOW)])
    return kb(rows)


def bundle_available():
    if registry_reader.isolated():
        return registry_reader.features().get("bundle", False)
    return component_bundle().is_file()


def component_bundle():
    return Path(STATS_PY).parent / "components.pyz"


async def geo_menu(c, action, state=None):
    return await bot_info.geo_menu(c, action, state=state, private_admin=private_admin, manager=manager,
                                   run=run, show=show, stats_py=STATS_PY)


async def component_call(op, **params):
    if registry_reader.isolated():
        actor = bot_admins.request_actor()
        if not actor or not manager(actor):
            raise registry_reader.Restricted()
        if (op in ("plan", "start", "status", "view", "mtproxyl", "adopt_mtproxyl", "mt_selfmask", "mt_user", "whatsapp")
                or (op == "appearance" and params.get("key") == "public")):
            result = await asyncio.to_thread(registry_reader.component, actor, op, **params)
            if bot_admins.request_actor() != actor or not manager(actor):
                raise registry_reader.Restricted()
            if (op == "start" or (op == "status" and result["state"] in ("ok", "error"))
                    or (op in ("adopt_mtproxyl", "mt_selfmask", "mt_user", "whatsapp") and params.get("confirm"))):
                bot_jobs.invalidate_reads()
            return result
        if op not in ("appearance", "icon"):
            raise registry_reader.Restricted()
        value = params.get("value", "")
        result = await asyncio.to_thread(registry_reader.deliver, actor, op, params.get("key", ""),
                                         value if isinstance(value, str) else json.dumps(value),
                                         params["revision"] if params.get("apply") else "")
        if not manager(actor):
            raise registry_reader.Restricted()
        return result
    if op in ("mtproxyl", "adopt_mtproxyl", "mt_selfmask", "mt_user", "whatsapp"):
        raise registry_reader.Restricted()
    return await bot_components.call_installer(component_bundle(), op, **params)


def appearance_panel():
    return page_appearance.Appearance(bot, OWNER, private_admin, component_call, show, Flow.style_input)


def has_openvpn() -> bool:
    """OpenVPN установлен, если есть серверные конфиги AntiZapret."""
    if registry_reader.isolated():
        return registry_reader.features()["openvpn"]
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
    if registry_reader.isolated():
        return registry_reader.features().get("third_version") or "3.x"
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
    if registry_reader.isolated():
        return registry_reader.features()["parallel31"]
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


def clients_menu(*, installed_only=False) -> InlineKeyboardMarkup:
    stock = not installed_only or os.access(UPSTREAM_SH, os.X_OK)
    versions = []
    if has_awg_layer() and (not installed_only or os.access(CLIENT_SH, os.X_OK)):
        v2, v3 = layers_available()
        versions = [v for v, on in (("2.0", v2), (primary_version(), v3), ("3.1", has_parallel31())) if on]
    return legacy_clients.clients_menu(versions, stock and has_wireguard(), stock and has_openvpn(),
                                       os.access(VLESS, os.X_OK))


def legacy_client_list():
    return legacy_clients.collect(run, run_client_sh, CLIENT_SH, NAME_RE)


# ── отправка артефактов (отдельными сообщениями) ─────────────────────────────

def profile_delivery():
    return profile_files.ProfileDelivery(
        bot=bot, run=run, client_sh=run_client_sh, hub_call=hub_call,
        hub_script=hub_script, is_admin=is_admin, python=PY, exporter=EXPORT_PY,
        client_dir=CLIENT_DIR, vanilla_dir=VANILLA_AM_DIR, ovpn_dir=OVPN_DIR, services=SVC_TITLE,
    )


async def send_awg_files(chat: int, svc: str, name: str):
    return await profile_delivery().send_awg_files(chat, svc, name)


async def send_vanilla_wg_files(chat: int, name: str):
    return await profile_delivery().send_vanilla_wg_files(chat, name)


async def send_ovpn_files(chat: int, name: str):
    return await profile_delivery().send_ovpn_files(chat, name)


# ── /start ───────────────────────────────────────────────────────────────────

async def reset_navigation(uid: int, state: FSMContext):
    archives.drop_restore(uid)
    _azcfg_edit.pop(uid, None)
    if registry_reader.isolated():
        registry_reader.cancel_vless(uid)
    await state.clear()


@dp.message(Command("start"))
@dp.message(Command("keyboard"))
@dp.message(quick_keyboard.button)
async def cmd_start(m: Message, state: FSMContext, shortcuts=None, command=None):
    uid = m.chat.id
    if not is_admin(uid):
        return await m.answer("⛔️ Доступ запрещён.")
    if (getattr(m, "forward_origin", None) or getattr(m, "via_bot", None)
            or getattr(m, "business_connection_id", None) or getattr(getattr(m, "from_user", None), "is_bot", False)):
        return
    text = (getattr(m, "text", "") or "").strip()
    if shortcuts and command and command.command == "keyboard":
        return await shortcuts.request(uid)
    await reset_navigation(uid, state)
    try:
        if text == quick_keyboard.CLIENTS and has_client_menu():
            if has_registry():
                title, markup = hub_list(await menu_list("list"))
            else:
                title, markup = "👥 <b>Клиенты</b>", await asyncio.to_thread(clients_menu)
        elif text == quick_keyboard.REQUESTS and registry_reader.isolated():
            import client_portal
            import request_review
            if not client_portal.menu_enabled():
                return await m.answer("Клиентское меню выключено.", reply_markup=main_menu(uid))
            title, rows = await request_review.inbox(bot, uid, 0)
            markup = kb(rows)
        else:
            title, markup = menu_header(), main_menu(uid)
    except bot_admins.Revoked:
        return
    except (OSError, ValueError, KeyError):
        title, markup = "Не удалось открыть раздел. Повторите позже.", main_menu(uid)
    if is_admin(uid) and bot_jobs.current_visit():
        await m.answer(title, parse_mode="HTML", reply_markup=markup)


# ── ввод имени клиента ───────────────────────────────────────────────────────

@dp.message(Flow.archive_password, F.text)
async def archive_password(m: Message, state: FSMContext):
    if registry_reader.isolated() and private_admin(m):
        return await archives.password_input(m, state)


@dp.message(Flow.style_input, F.photo)
@dp.message(Flow.style_input, F.document)
async def style_icon(m: Message, state: FSMContext):
    return await appearance_panel().icon(m, state)


@dp.message(Flow.style_input, F.text)
async def style_input(m: Message, state: FSMContext):
    return await appearance_panel().text(m, state)


@dp.message(Flow.component_input, F.text)
async def component_input(m: Message, state: FSMContext):
    if private_admin(m) and manager(m.from_user.id):
        return await bot_components.typed_input(m, state, call=component_call)


@dp.message(Flow.name, F.text)
async def on_name(m: Message, state: FSMContext):
    return await profile_actions.enter_name(
        m, state, bot=bot, is_admin=is_admin, name_re=NAME_RE, services=SVC_TITLE,
        create_profile=create_profile, send_profile=send_profile, client_notice=client_notice,
        after_creation=after_creation, main_menu=main_menu, menu_header=menu_header)


async def ask_name(c: CallbackQuery, state: FSMContext, **data):
    await state.set_state(Flow.name)
    data["_mid"] = c.message.message_id      # чтобы дальше редактировать это же сообщение
    await state.set_data(data)
    await show(c, "✍️ Введите имя клиента. Подойдут латинские буквы, цифры, дефис и подчёркивание.",
               kb([[("✖️ Отмена", "menu:main")]]))


@dp.message(Flow.azcfg_input, F.text)
async def on_azcfg_input(m: Message, state: FSMContext):
    if not private_admin(m):
        return
    return await antizapret_settings.input_lines(
        m, state, edits=_azcfg_edit, is_admin=is_admin, header=menu_header, main_menu=lambda: main_menu(m.chat.id),
        remote=protocol_settings.call if registry_reader.isolated() else None)


VLESS = "/usr/local/bin/az-vless"


async def vl_call(*args):
    if registry_reader.isolated() and args and args[0] != "online":
        if args == ("settings",):
            return registry_reader.features()["inputs"]
        if args in (("list", "--all"), ("list",)):
            return await registry_reader.snapshot("vless")
        actor = bot_admins.request_actor()
        if actor and is_admin(actor):
            return await registry_reader.vless_delivery(actor, args)
        raise registry_reader.Restricted()
    command = [VLESS, *args]
    if args and args[0] == "online":
        if registry_reader.enabled():
            return await registry_reader.vless_online(args[1])
        rc, out, err = await asyncio.to_thread(run, command + ["--last"], timeout=4)
        if not rc:
            return json.loads(out)
        if "--last" not in (err or ""):
            raise RuntimeError("VLESS")
        rc, out, _ = await asyncio.to_thread(run, command, timeout=3)
    else:
        rc, out, _ = await asyncio.to_thread(run, command)
    if rc:
        raise RuntimeError("VLESS")
    return json.loads(out) if out else None


def page_enabled():
    if registry_reader.isolated():
        return registry_reader.features().get("page", False)
    try:
        config = json.loads(Path("/etc/az-hub/page.json").read_text())
        return bool(config.get("enabled") and config.get("base"))
    except (OSError, ValueError):
        return False


async def vl_home(message):
    # Keep the keyboard separate so the administrator can forward just the credentials.
    await message.answer(menu_header(), parse_mode="HTML", reply_markup=main_menu(message.chat.id))


def vless_downloads():
    return vless_delivery.Downloads(vl_call, show, vl_home)


@dp.message(Flow.vless_name, F.text)
async def vl_name(m: Message, state: FSMContext):
    if not is_admin(m.chat.id) or m.chat.type != "private" or m.from_user.id != m.chat.id:
        return
    if has_registry():
        await state.clear()
        return await m.answer("Создайте клиента в общем списке.", reply_markup=kb([
            [("➕ Создать", "hub:new")], back("clients:menu")]))
    parts = m.text.strip().split()
    if (len(parts) not in (1, 2) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", parts[0])
            or (len(parts) == 2 and not re.fullmatch(r"[1-9][0-9]{0,3}", parts[1]))):
        return await m.answer("Введите имя и, при необходимости, срок в днях. Например, ivan 7")
    await state.clear()
    try:
        await vl_call("add", parts[0], "--days", parts[1] if len(parts) == 2 else "0")
    except RuntimeError:
        return await m.answer("Создание не подтверждено. Проверьте список и диагностику VLESS.", reply_markup=main_menu(m.chat.id))
    bot_jobs.invalidate_reads()
    await client_notice(m, "created", parts[0], service="vless")
    await m.answer("Клиент создан. Полный VPN можно получить отдельно в карточке клиента.",
                   reply_markup=kb([[("Открыть клиента", "vl:user:" + parts[0])], back("vl:menu")]))
    await deliver_new_vless(m, parts[0])


async def deliver_new_vless(m, name):
    delivery = vless_downloads()
    try:
        if not await delivery.default(m, name):
            await m.answer("Подписка Happ недоступна. Отправляю профиль AntiZapret.")
            await delivery.export(m, name)
    except (RuntimeError, ValueError, OSError):
        await m.answer("Клиент уже создан. Проверьте выдачу в его карточке.")
    finally:
        await m.answer(menu_header(), parse_mode="HTML", reply_markup=await after_creation(name, "vless", m.chat.id))


def settings_panel(hub, state, pending=None):
    async def isolated_settings(*args):
        if args == ("settings",):
            return await component_call("view", kind="vless")
        return await protocol_settings.vless(state, pending, *args)

    return vless_settings.Settings(isolated_settings if registry_reader.isolated() else vl_call,
                                   show, Flow.vless_setting, hub)


@dp.message(Flow.vless_probe, F.text)
async def vl_probe_input(m: Message, state: FSMContext):
    if private_admin(m):
        async with bot_jobs.activity(bot, m.chat.id):
            return await bot_doctor.probe_input(m, state, run=run)


@dp.message(Flow.vless_setting, F.text)
async def vl_setting_input(m: Message, state: FSMContext):
    if not manager(m.chat.id) or m.chat.type != "private" or m.from_user.id != m.chat.id:
        return
    return await settings_panel(has_registry(), state).input(m, state)


async def vl_addresses(name):
    return await vless_clients.addresses(name, vl_call)


@dp.message(Flow.vless_access, F.text)
async def vl_access_input(m: Message, state: FSMContext):
    if not is_admin(m.chat.id) or m.chat.type != "private" or m.from_user.id != m.chat.id:
        return
    return await vless_clients.access_input(m, state, vl_call)


async def vl_menu(c, state, action, parent=None, *, device=None, apps_key=None, profile_apps=False, from_give=False):
    if c.message.chat.type != "private" or c.from_user.id != c.message.chat.id:
        return await c.message.answer("VLESS доступен администратору в личном чате.")
    hub = has_registry()
    op, _, name = action.partition(":")
    if hub and op in ("menu", "page", "add"):
        # Pre-registry keyboards may still be visible after an upgrade.
        return await registry_screen(c, state, "new" if op == "add" else "page")
    pending = (await state.get_data()).get("protocol_pending") if registry_reader.isolated() and op=="save" else None
    data = await state.get_data() if hub else {}
    origin = data.get("page_vless") if isinstance(data, dict) else None
    if hub and origin and (op == "confirm" or (op.startswith(("policy-", "savepolicy-")) and origin[1] == name)):
        apps_key = origin[0]
    await state.clear()
    target = ("hub:protocols:" + parent) if parent else None
    if hub and apps_key:
        target = "hub:apps:" + apps_key
        if op != "confirm":
            await state.update_data(page_vless=(apps_key, name))
    if device:
        target = f"hub:phone:{parent}:{device}"
    elif from_give and parent:
        target = f"hub:protocols:{parent}:give"
    profile = None
    if hub and not apps_key:
        profile = await vless_clients.profile_navigation(c, state, data, op, name, target, profile_apps)
    nav = kb([back(target or ("clients:menu" if hub else "vl:menu"))])
    try:
        if op in vless_settings.ACTIONS:
            if not manager(c.message.chat.id):
                return
            return await settings_panel(hub, state, pending).menu(c, state, op, name)
        if op == "add":
            await state.set_state(Flow.vless_name)
            return await show(c, "Введите имя. Для временного клиента добавьте срок в днях, например ivan 7.", nav)
        if op in ("doctor", "probe"):
            target = "vl:menu"
            if hub:
                target = "vl:settings" if manager(c.message.chat.id) else "clients:menu"
            async with bot_jobs.activity(bot, c.message.chat.id):
                return await bot_doctor.vless_menu(
                    c, state, op, probe_state=Flow.vless_probe, run=run, show=show,
                    target=target, report=name)
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
        return await show(c, "Операция VLESS не подтверждена. Проверьте список и az-vless doctor.", kb([back()]))
    clients = vless_clients.Clients(
        vl_call, show, Flow.vless_access, vless_downloads(), vl_addresses, stats, browse_list, deleted=client_notice,
        privileged=manager(c.message.chat.id), applications=sharing_panel().applications)
    return await clients.menu(c, state, op, name, hub=hub, target=target, nav=nav, profile=profile)


# ── все callbacks (через show() — редактирование одного сообщения) ───────────

def versions():
    if registry_reader.isolated():
        return registry_reader.fetch("versions")["text"]
    try:
        version = hub_update.installed_version(UPDATE_ROOT, run)
    except (OSError, ValueError):
        version = "не определена"
    lines = ["AZ-Hub · " + version]
    if os.access(VLESS, os.X_OK):
        rc, out, _ = run(["/opt/antizapret-vless/current/xray", "version"], timeout=3)
        match = re.match(r"Xray ([\w.-]+)", out)
        lines.append("Xray · " + (match[1] if not rc and match else "версия недоступна"))
    return "\n".join(lines)


async def save_admins(actor, target, add, *, ticket=""):
    await bot_admins.change(hub_update.state_dir(UPDATE_ROOT), OWNER, ADMINS, actor, target, add,
                            dp=dp, bot=bot, archives=archives, edits=_azcfg_edit, ticket=ticket)


def admin_panel():
    return bot_admins.AdminMenu(bot, ADMINS, OWNER, Flow.admin_id, private_admin, show, save_admins)


@dp.message(Flow.admin_id, F.text)
async def admin_input(m: Message, state: FSMContext):
    return await admin_panel().typed_value(m, state)


async def admins_menu(c, state, action):
    return await admin_panel().menu(c, state, action)


def has_registry():
    return registry_reader.enabled() or hub_script().is_file()


def hub_script():
    return Path(STATS_PY).with_name("az_clients.py")


async def hub_call(op, key="", arg="", confirm=""):
    if registry_reader.isolated():
        if op in ("list", "show") and not arg and not confirm:
            return await registry_reader.snapshot(op, key)
        if op in registry_reader.PROFILE_OPS or op in registry_reader.PAGE_OPS or op in ("access", "budget", "speed"):
            actor = bot_admins.request_actor()
            if actor and is_admin(actor):
                try:
                    if op in registry_reader.PAGE_OPS:
                        worker = registry_reader.deliver
                    elif op in registry_reader.PROFILE_OPS:
                        worker = registry_reader.change_profile
                    else:
                        worker = registry_reader.change_limits
                    return await asyncio.to_thread(worker, actor, op, key, arg, confirm)
                finally:
                    if confirm:
                        bot_jobs.invalidate_reads()
        raise registry_reader.Restricted()
    # Notes are private. Keep them out of process arguments and error logs.
    def call():
        env = {k: v for k, v in os.environ.items() if k not in ("AWG_BOT_TOKEN", "AWG_BOT_ADMINS")}
        # Генератор QUIC использует системный python3-cryptography.
        python = "/usr/bin/python3" if op in ("share", "share-keep", "repair-quic") else sys.executable
        proc = subprocess.run([python, "-IB", str(hub_script()), "request"],
                              input=json.dumps(dict(op=op, key=key, arg=arg, confirm=confirm)),
                              capture_output=True, text=True, timeout=900 if op.startswith("device-") or op == "client-delete" else 75 if op in ("access","budget","speed") else 15, env=env)
        data = json.loads(proc.stdout)
        if proc.returncode:
            raise ValueError(data.get("error", "Реестр недоступен"))
        return data
    try:
        return await asyncio.to_thread(call)
    finally:
        if confirm:
            bot_jobs.invalidate_reads()


async def browse_list(op):
    if op != "list":
        raise ValueError("Ожидался список клиентов")
    return await bot_jobs.shared_read(hub_call, "list")


async def menu_list(op):
    # Legacy WG delivery needs the full registry, ordinary list/search does not.
    if registry_reader.enabled():
        return await registry_reader.snapshot(op)
    return await browse_list(op)


async def card_presence(row, info):
    return await profile_status.presence(row, info, vl_call)


# A slow Xray probe can complete in the background. The card already has
# historical traffic and the last known address from the registry.
CARD_PRESENCE_TIMEOUT = 1.5


def mt_card_available():
    if not registry_reader.isolated() or registry_reader.features().get("mtproxyl_managed") is not True:
        return False
    actor = bot_admins.request_actor()
    return bool(actor and manager(actor))


async def hub_card(card, *, view="card"):
    if registry_reader.isolated():
        statuses = [registry_reader.status(p, {}, card["traffic"]) for p in card["profiles"]]
    else:
        statuses = await profile_status.card_statuses(card, card_presence, CARD_PRESENCE_TIMEOUT)
    text, rows = render_card(card, statuses, page_available=page_enabled(), view=view, mtproxyl=mt_card_available(),
                             checking=bot_jobs.checking_activity())
    return text, kb(rows)


async def show_client_card(c, key, *, card=None, prefix="", request_id=""):
    async def read():
        if registry_reader.enabled():
            text, rows = await registry_reader.card(key, page_available=page_enabled(), mtproxyl=mt_card_available())
            if request_id:
                rows = [[("📨 К заявке", "rq:view:" + request_id)], *rows]
            return prefix + text, kb(rows)
        data = await bot_jobs.shared_read(hub_call, "show", key)
        text, markup = await hub_card(data, view="card")
        return prefix + text, markup

    if card is None:
        text, markup = await read()
    else:
        text, markup = await hub_card(card)
        text = prefix + text
    if not bot_jobs.current_visit(is_admin):
        return
    message = await show(c, text, markup)
    if message is not None:
        bot_jobs.watch_card(message, text, read, is_admin)


async def hub_plan(state, op, key, arg=""):
    return await client_groups.preview(state, op, key, arg, hub_call)


@dp.message(Flow.notice_percent, F.text)
async def notice_percent(m: Message, state: FSMContext):
    return await bot_notifications.typed_threshold(m, state, private_admin)


@dp.message(Flow.hub_input, F.text)
async def hub_input(m: Message, state: FSMContext):
    if not private_admin(m):
        return
    data = await state.get_data()
    key = data.get("hub_edit")
    cursor = client_list.position(m, prompt=True)
    try:
        if data.get("new_client"):
            return await creation_flow().typed_value(m, state, data["new_client"])
        if data.get("budget_input") or data.get("access_input") or data.get("speed_input"):
            text, markup = await client_limits.typed_value(m.text, data, state, hub_call)
        elif data.get("device_input"):
            text, markup = await client_devices.typed_value(m.text, data["device_input"], state, hub_call)
        elif key:
            value = m.text.strip()
            if not value or len(value) > 400:
                raise ValueError("Введите от 1 до 400 символов. Для удаления отправьте минус (-).")
            text, markup = await hub_plan(state, "describe", key, "" if value == "-" else value)
        else:
            cursor = (0, m.text.strip()[:100])
            text, markup = await client_list.search(cursor[1], state, menu_list)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        target = "hub:edit:" + key if key else "clients:menu"
        sent = await m.answer(str(exc) if type(exc) is ValueError else "Реестр недоступен", reply_markup=kb([back(target)]))
        client_list.remember(sent, cursor)
        return sent
    sent = await m.answer(text, parse_mode="HTML", reply_markup=markup, disable_web_page_preview=True)
    client_list.remember(sent, cursor)


def sharing_panel():
    return client_sharing.Sharing(hub_call, show, vl_home, vl_menu, show_client_card)


def installed_profiles():
    options = {}
    if registry_reader.isolated():
        inventory = component_inventory()
        for suffix, present in (("", inventory.awg2), ("3", inventory.third_version), ("31", inventory.parallel31)):
            if present:
                for mode in ("antizapret", "vpn"):
                    options[mode + suffix] = SVC_TITLE[mode + suffix].replace("3.x", inventory.third_version or "3.x")
        if inventory.wireguard:
            options["vanilla"] = "WireGuard / AWG 1.5 · оба режима"
        if inventory.openvpn:
            options["ovpn"] = "OpenVPN"
        if inventory.vless:
            options["vless"] = "VLESS"
        return options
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


async def send_profile(chat, svc, name, *, mobile=False, keenetic=False, router=""):
    if registry_reader.isolated():
        if chat != bot_admins.request_actor() or not is_admin(chat):
            raise registry_reader.Restricted()
        try:
            async with bot_jobs.wg_export((svc, name)):
                arg = svc + (":" + router if router else ":keenetic-vpn" if keenetic == "vpn" else ":keenetic" if keenetic else ":mobile" if mobile else "")
                payload = await bot_jobs.finish_in_thread(registry_reader.deliver, chat, "files", name, arg)
                return await profile_delivery().send_created_files(chat, svc, name, payload["files"])
        except ValueError as exc:
            await bot.send_message(chat, str(exc))
            return False
    if router or keenetic:
        await bot.send_message(chat, "Для профилей роутеров нужна служба выдачи AZ Hub. Обновите бота или используйте консоль.")
        return False
    if mobile:
        if svc not in legacy_clients.SVC_TAG or (svc.endswith("3") and primary_version() != "3.1"):
            await bot.send_message(chat, "Мобильный профиль доступен для AWG 2.0 и 3.1.")
            return False
        return await profile_delivery().send_awg_files(chat, svc, name, mobile=True)
    if svc == "ovpn":
        return await send_ovpn_files(chat, name)
    if svc == "vanilla":
        return await send_vanilla_wg_files(chat, name)
    return await send_awg_files(chat, svc, name)


async def send_created(message, name, svc, delivery=None):
    if delivery is not None:
        if not is_admin(message.chat.id):
            return
        if registry_reader.isolated():
            if bot_admins.request_actor() != message.chat.id:
                raise registry_reader.Restricted()
            try:
                delivery = await asyncio.to_thread(registry_reader.deliver, message.chat.id, "first", name,
                                                   ":".join([svc, *delivery["refs"]]))
            except (KeyError, ValueError):
                # The profile is already saved. Do not retry creation on delivery errors.
                delivery = {}
        if svc == "vless" and delivery.get("happ"):
            await vless_delivery.send_link(message, "happ", f"{name} · Happ · AntiZapret", delivery["happ"], png=delivery.get("qr"))
        elif svc == "vless" and delivery.get("az"):
            await vless_delivery.send_document(message, f"az-{name}.json", delivery["az"], f"{name} · AntiZapret")
            if delivery.get("subscription"):
                await vless_delivery.send_link(message, "subscription", f"{name} · Подписка AZ", delivery["subscription"], png=delivery.get("qr"))
        elif delivery.get("files"):
            await profile_delivery().send_created_files(message.chat.id, svc, name, delivery["files"])
        else:
            await message.answer("Клиент создан. Проверьте выдачу в его карточке.")
        menu = await after_creation(name, svc, message.chat.id) if svc == "vless" else main_menu(message.chat.id)
        return await message.answer(menu_header(), parse_mode="HTML", reply_markup=menu)
    if svc == "vless":
        return await deliver_new_vless(message, name)
    await send_profile(message.chat.id, svc, name)
    return await message.answer(menu_header(), parse_mode="HTML", reply_markup=main_menu(message.chat.id))


async def create_profile(name, svc, preset, duration):
    return await profile_actions.create(name, svc, preset, duration, run=run, stock=run_client_sh,
                                        client_sh=CLIENT_SH, services=SVC_TITLE)


async def attach_create(name, svc, preset, duration):
    if svc == "vless":
        await vl_call("add", name, "--days", duration)
        bot_jobs.invalidate_reads()
        return
    rc, _, _ = await create_profile(name, svc, preset, duration)
    if rc:
        raise RuntimeError("Не удалось создать профиль")


async def client_notice(event, kind, name, key="", service=""):
    # The profile worker already queued the event with the actual admin ID.
    if registry_reader.isolated() or not private_admin(event):
        return
    if not key and kind == "created" and has_registry():
        try:
            cards = (await hub_call("list"))["clients"]
            matches = [card["id"] for card in cards if any(
                p["name"] == name and p["service"] == service for p in card["profiles"])]
            if len(matches) == 1:
                key = matches[0]
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    await bot_notifications.audit(event, kind, name, key, owner=OWNER, service=service)


def creation_flow():
    return client_creation.CreationFlow(
        call=hub_call, show=show, show_card=show_client_card, installed=installed_profiles,
        create=attach_create, deliver=send_created, input_state=Flow.hub_input,
        name_re=NAME_RE, presets=CLIENT_PRESETS, services=SVC_TITLE, version=primary_version,
        created=client_notice, isolated=registry_reader.isolated(),
        mt_enabled=mt_card_available,
    )


async def profile_info(c, svc, name, refresh, target):
    return await bot_info.profile_info(c, svc, name, refresh, target, stats=stats, show=show)


async def registry_screen(c, state, action):
    if not private_admin(c):
        return
    client_list.remember(c.message, client_list.position(c.message), prompt=True)
    try:
        return await hub_menu(c, state, action)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        # Never replay writes, credential delivery or a stale confirmation.
        op, _, rest = action.partition(":")
        key = rest.partition(":")[0]
        rows = []
        if op == "page":
            rows.append([("🔄 Повторить", "clients:list" if key == "back" else "clients:menu")])
        else:
            if key and op in ("card", "protocols", "stats", "sharing", "choose", "devices", "tg", "matrix", "give", "extra"):
                rows.append([("🔄 Повторить", f"hub:{op}:{key}")])
            if key and (op in client_sharing.PAGE_ACTIONS or op in ("merge", "split", "detach", "forget", "client-delete", "matrix", "give", "extra")):
                rows.append([("👤 К карточке", "hub:card:" + key)])
            rows.append([("👥 Клиенты", "clients:list")])
        msg = str(exc) if type(exc) is ValueError else "Реестр временно недоступен"
        return await show(c, html.escape(msg), kb(rows + [back()]))


async def hub_menu(c, state, action):
    op, _, rest = action.partition(":")
    key, _, arg = rest.partition(":")
    if op == "mtp":
        if (not private_admin(c) or not registry_reader.isolated() or not manager(c.from_user.id)
                or bot_admins.request_actor() != c.from_user.id):
            return
        if not mt_card_available():
            await state.clear()
            return await show(c, "MTProxyL недоступен.", kb([back("clients:menu")]))
        import mt_card
        return await mt_card.menu(c, state, key, arg, call=component_call, show=show, manager=manager)
    data = await state.get_data()
    if op == "tpl":
        # A stale template button must not clear a newer draft or approval.
        return await creation_flow().menu(c, state, op, key, arg, data)
    if "page_offer" in data and op in ("address", "apply", "toggle", "more", "issue", "awgapps"):
        # A pre-upgrade request draft was scoped to one profile and one account.
        raise ValueError("Подтверждение устарело. Откройте карточку заново.")
    if op == "address":
        return await sharing_panel().address(c, state, data.get("share_address"), key, arg)
    if op == "client-delete":
        return await show(c, *await client_groups.delete_menu(key, arg, state, hub_call, component_call))
    if op in ("matrix", "modes"):
        card = await hub_call("show", key)
        if op == "matrix" or card.get("connections"):
            # Old global mode keyboards may outlive per-protocol exceptions.
            return await client_connections.menu(
                c, state, key, arg if op == "matrix" else "", card, data.get("matrix"),
                call=hub_call, show=show, add=creation_flow().attach_menu)
        await state.clear()
        return await show(c, *await client_limits.menu(
            op, key, arg, card, state=state, input_state=Flow.hub_input, call=hub_call))
    if op == "apply":
        pending = data.get("hub_pending")
        if not pending or pending[0] != key or pending[1] < time.monotonic():
            # An old button must not discard the current draft or confirmation.
            raise ValueError("Подтверждение устарело. Откройте карточку заново.")
    if op == "apply" and pending[2] == "access" and pending[4].startswith("matrix:"):
        await client_connections.claim_confirmation(c.from_user.id, state, pending)
    elif op == "apply" and pending[2] in ("share", "share-keep", "unshare", "router-policy", "wg-policy",
                                          "client-delete", "describe", "publish", "hide"):
        await client_sharing.claim_confirmation(state, pending)
    else:
        await state.clear()
    if op in ("page", "search", "pick"):
        return await show(c, *await client_list.menu(
            op, key, arg, message=c.message, state=state, input_state=Flow.hub_input, call=menu_list))
    if op == "card":
        return await show_client_card(c, key)
    if op in ("give", "extra"):
        card = await hub_call("show", key)
        text, rows = card_section(card, op, page_available=page_enabled(), mtproxyl=mt_card_available())
        return await show(c, text, kb(rows))
    if op == "tg" and registry_reader.isolated():
        import client_portal
        return await client_portal.admin_card(c, key, arg, admin_panel())
    if op in ("protocols", "stats"):
        view = "give-files" if op == "protocols" and arg == "give" else op
        if registry_reader.enabled():
            text, rows = await registry_reader.card(key, page_available=page_enabled(), view=view)
            return await show(c, text, kb(rows))
        card = await bot_jobs.shared_read(hub_call, "show", key)
        return await show(c, *await hub_card(card, view=view))
    if op == "apply":
        if pending[2] == "client-delete":
            text = await client_groups.apply_delete(pending, hub_call, component_call)
            return await show(c, text, kb([[("👥 К списку клиентов", "clients:list")]]))
        saved = await hub_call(*pending[2:])
        if pending[2] == "router-policy" and data.get("router_apps", "").partition(":")[0] == pending[3]:
            return await sharing_panel().applications(c, data["router_apps"], "✅ Настройки роутера сохранены.")
        if pending[2] == "wg-policy" and data.get("page_wg", "").partition(":")[0] == pending[3]:
            return await sharing_panel().applications(c, data["page_wg"], "✅ Изменения сохранены.")
        if pending[2] == "share-keep" and data.get("page_update") == pending[3]:
            origin = data.get("page_origin", "c0" if data.get("page_from_apps") else "")
            target = client_sharing.preview_back(pending[3], origin)
            if target.startswith("hub:apps:"):
                return await sharing_panel().applications(c, target.removeprefix("hub:apps:"), "✅ Изменения сохранены.")
            return await sharing_panel().menu(c, state, {}, "sharing", pending[3], origin)
        if saved.get("url"):
            return await sharing_panel().deliver(c.message, pending[3], saved)
        key = saved["id"]
        op, arg = client_routes.after_save(saved, pending)
        if op == "matrix":
            return await client_connections.menu(c, state, key, "", await hub_call("show", key), None,
                                                 call=hub_call, show=show, add=creation_flow().attach_menu, saved=True)
        if op == "card" and registry_reader.isolated():
            return await show_client_card(c, key)
    if op in client_sharing.PAGE_ACTIONS:
        if op == "app":
            return await sharing_panel().open_application(c, state, key, arg)
        return await sharing_panel().menu(c, state, data, op, key, arg)
    if op in client_sharing.WG_ACTIONS:
        return await sharing_panel().wg_menu(c, state, key, arg, data.get("wg_draft"))
    if op in client_groups.ACTIONS:
        return await show(c, *await client_groups.menu(
            op, key, arg, state=state, input_state=Flow.hub_input, call=hub_call))
    if op in ("new", "attach", "begin", "create", "dissue"):
        return await creation_flow().menu(c, state, op, key, arg, data)
    if op in ("devices", "phone") and registry_reader.enabled():
        card = await registry_reader.snapshot("show", key)
        return await show(c, *await client_devices.menu(
            op, arg, card, state=state, input_state=Flow.hub_input, call=hub_call,
            presence=registry_reader.device_presence))
    card = await bot_jobs.shared_read(hub_call, "show", key)
    if op in ("access", "budget", "modes", "speed"):
        return await show(c, *await client_limits.menu(
            op, key, arg, card, state=state, input_state=Flow.hub_input, call=hub_call))
    if op in client_devices.MENU_OPS:
        return await show(c, *await client_devices.menu(
            op, arg, card, state=state, input_state=Flow.hub_input, call=hub_call, presence=card_presence))
    if op in client_routes.PROFILES:
        return await client_routes.profile(c, state, op, key, arg, card, isolated=registry_reader.isolated(),
                                           name_re=NAME_RE, label=hub_profile, vl_menu=vl_menu,
                                           profile_info=profile_info, show=show)
    return await show_client_card(c, key, card=card)


async def after_creation(name, service, uid=None):
    menu = main_menu(uid)
    if not has_registry():
        return menu
    return await client_groups.suggest_merge(menu, name, service, hub_call)


@dp.callback_query()
async def on_cb(c: CallbackQuery, state: FSMContext, shortcuts=None):
    if not is_admin(c.message.chat.id):
        return await c.answer("⛔️", show_alert=True)
    d = c.data or ""
    if d in (quick_keyboard.ADMIN_SHOW, quick_keyboard.ADMIN_HIDE):
        markup = getattr(c.message, "reply_markup", None)
        sender = getattr(c.message, "from_user", None)
        if (not shortcuts or not private_admin(c) or not sender or sender.id != bot.id
                or not any(b.callback_data == d for row in getattr(markup, "inline_keyboard", []) for b in row)):
            return
        try:
            await c.answer(request_timeout=5)
        except (TelegramNetworkError, TelegramBadRequest, TimeoutError):
            return
        if is_admin(c.from_user.id):
            await shortcuts.request(c.from_user.id, action=d)
            if is_admin(c.from_user.id) and bot_jobs.current_visit():
                try:
                    await c.message.edit_reply_markup(reply_markup=main_menu(c.from_user.id))
                except TelegramBadRequest:
                    pass  # The same action in an old message can leave its markup unchanged.
        return
    if not d.startswith(("archive:apply:", "archive:check:")):
        archives.drop_restore(c.message.chat.id)
    if d == "restore:ask":
        d = "archive:load:awg"
    expired = False
    reason = "Кнопка устарела. Откройте нужное меню заново."
    try:
        await c.answer(request_timeout=5)
    except (TelegramNetworkError, TimeoutError):
        # Only read-only screens may proceed without a fresh acknowledgement.
        reason = "Нет ответа от Telegram. Действие не запущено. Откройте меню заново."
        expired = True
    except TelegramBadRequest as exc:
        # A long-poll reconnect can deliver callbacks too late to acknowledge.
        if "query is too old" not in str(exc).lower():
            raise
        expired = True
    if not is_admin(c.message.chat.id) or getattr(getattr(c, "from_user", None), "id", c.message.chat.id) != c.message.chat.id:
        return
    if registry_reader.isolated() and (expired or not d.startswith("vl:confirm:")):
        registry_reader.cancel_vless(c.message.chat.id)
    if expired and not late_navigation(d):
        _azcfg_edit.pop(c.message.chat.id, None)
        await state.clear()
        return await show(c, reason, main_menu(c.message.chat.id))
    if not d.startswith("azcfg:") and isinstance(_azcfg_edit.get(c.message.chat.id), antizapret_settings.Clear):
        _azcfg_edit.pop(c.message.chat.id, None)
    if registry_reader.isolated() and getattr(Flow.archive_password, "state", None) and await state.get_state() == Flow.archive_password.state:
        await state.clear()
    if requires_manager(d) and not manager(c.message.chat.id):
        return
    return await _dispatch_callback(c, state, d)


async def _dispatch_callback(c: CallbackQuery, state: FSMContext, d: str):
    """Route only callbacks validated by on_cb. Workers also recheck permissions."""
    if registry_reader.isolated() and d.startswith(("cldel:", "clconfirm:", "vl:delete:", "vl:confirm:delete-")):
        return await profile_actions.isolated_delete(
            c, state, d, show=show, hub_call=hub_call, private_admin=private_admin,
            client_notice=client_notice, services=SVC_TITLE)
    if registry_reader.isolated() and profile_actions.is_creation(d):
        return await registry_screen(c, state, "new")
    if registry_reader.isolated() and protocol_settings.handles(d):
        return await protocol_settings.handle(c, state, d, show=show, edits=_azcfg_edit,
                                              input_state=Flow.azcfg_input, is_admin=is_admin,
                                              view=component_call, is_manager=manager)
    if registry_reader.isolated() and registry_reader.needs_worker(d):
        raise registry_reader.Restricted()

    if d in bot_updates.ACTIONS or d.startswith(("upd:base-go:", "upd:plan:", "upd:review:", "upd:apply:")):
        return await bot_updates.menu(c, d, show=show, run=run, unit_active=unit_active,
                                      start_bg_unit=start_bg_unit, watch_unit=watch_unit,
                                      python=PY, runner=RUNNER_PY, doall=DOALL_SH,
                                      is_admin=is_admin if d == "azcfg:doall" else manager,
                                      owner=OWNER, standalone=standalone_vless())

    if d.startswith("doctor:page:"):
        context = await state.get_data()
        if isinstance(context, dict) and context.get("probe_back") == d:
            await state.clear()
        return await bot_doctor.doctor_turn(c, d, show=show)

    if d.startswith("notify:"):
        await state.clear()
        return await bot_notifications.menu(c, d, owner=OWNER, private_admin=private_admin,
                                            show=show, show_card=show_client_card,
                                            state=state, input_state=Flow.notice_percent)

    if d.startswith("schedule:"):
        await state.clear()
        return await bot_schedule.menu(c, d, owner=OWNER, private_admin=private_admin, show=show)

    if d == "menu:main":
        await state.clear()
    if d.startswith("archive:"):
        return await route_archive(c, d, state, bot=bot, menu=archives.archive_menu,
                                   key_state=Flow.archive_password, isolated=registry_reader.isolated(),
                                   features=registry_reader.features)

    if d.startswith("geo:"):
        return await geo_menu(c, d[4:], state)

    if d.startswith("vl:"):
        return await vl_menu(c, state, d[3:])

    if d.startswith("style:"):
        return await appearance_panel().action(c, state, d[6:])

    if d.startswith("component:"):
        if not private_admin(c):
            return
        if d == "component:whatsapp" or d.startswith("component:whatsapp:"):
            if not registry_reader.isolated() or not manager(c.from_user.id):
                return
            return await bot_components.whatsapp(c, state, d, call=component_call, show=show)
        if d == "component:mtproxyl" or d.startswith("component:mtproxyl:"):
            if not registry_reader.isolated() or not manager(c.from_user.id):
                return
            return await bot_components.mtproxyl(c, state, d, component_inventory(), call=component_call, show=show)
        if bot_components.install_action(d):
            return await bot_components.install(c, state, d, owner=manager(c.message.chat.id),
                                                inventory=component_inventory, input_state=Flow.component_input,
                                                call=component_call, show=show)
        await state.clear()
        return await bot_components.menu(c, d, component_inventory(), owner=manager(c.message.chat.id),
                                         bundle=component_bundle(), show=show, home_menu=appearance_panel().home_menu,
                                         portal_settings=registry_reader.isolated() and c.from_user.id == OWNER,
                                         calls_available=registry_reader.isolated(),
                                         available=bundle_available())

    if d.startswith(("rq:", "give:")) and registry_reader.isolated():
        import client_portal
        if not client_portal.menu_enabled():
            await state.clear()
            return await show(c, "Клиентское меню выключено.", main_menu(c.message.chat.id))
    if d.startswith("give:") and registry_reader.isolated():
        import client_downloads
        return await client_downloads.admin(c, state, d, admin_panel())
    if d.startswith("rq:") and registry_reader.isolated():
        import request_review
        return await request_review.menu(c, state, d, admin_panel(), show_card=show_client_card)
    if d.startswith("admins:portal") and registry_reader.isolated():
        import client_portal
        await state.clear()
        return await client_portal.settings(c, d, admin_panel())
    if d.startswith("admins:"):
        return await admins_menu(c, state, d)

    if (d.startswith("hub:") or legacy_clients.is_list(d)) and has_registry():
        return await registry_screen(c, state, client_routes.registry_action(d))

    if standalone_vless() and not client_routes.standalone_action(d, has_registry):
        await state.clear()
        return await show(c, menu_header(), main_menu(c.message.chat.id))

    if d == "menu:main":
        return await show(c, menu_header(), main_menu(c.message.chat.id))

    if d == "info:server":
        return await bot_info.server(c, stats=stats, versions=versions, manager=manager,
                                     show=show, stats_py=STATS_PY, geo=registry_reader.features().get("geo"))

    return await _legacy_callback(c, state, d)


async def _legacy_callback(c: CallbackQuery, state: FSMContext, d: str):
    """Handle older keyboards and the standalone installation without a registry."""
    if legacy_clients.is_list(d) or d.startswith(client_routes.LEGACY_PROFILE):
        return await legacy_clients.menu(
            c, state, d, show=show, menu_buttons=clients_menu, read_list=legacy_client_list, titles=SVC_TITLE,
            name_re=NAME_RE, has_registry=has_registry(), browse=browse_list, info=profile_info,
            send=send_profile, bot=bot, home=vl_home)

    if d.startswith(("cldel:", "clconfirm:")):
        return await profile_actions.delete(
            c, state, d, private_admin=private_admin, main_menu=main_menu, show=show,
            hub_script=hub_script, hub_call=hub_call, services=SVC_TITLE, name_re=NAME_RE,
            stock=run_client_sh, run=run, client_sh=CLIENT_SH, client_notice=client_notice)

    if profile_actions.is_creation(d):
        return await profile_actions.select(
            c, state, d, services=SVC_TITLE, ask_name=ask_name, show=show,
            layers_available=layers_available, primary_version=primary_version,
            has_parallel31=has_parallel31, has_awg_layer=has_awg_layer, has_openvpn=has_openvpn)

    if d.startswith("azcfg:"):
        return await antizapret_settings.menu(
            c, state, d, edits=_azcfg_edit, is_admin=is_admin, input_state=Flow.azcfg_input, has_openvpn=has_openvpn,
            show=show, start_bg_unit=start_bg_unit, watch_unit=watch_unit, log_dir=LOG_DIR)

    if d.startswith(("obf:", "reconf:", "reconf3:", "parallel31:")):
        return await awg_settings.menu(
            c, d, show=show, run=run, layers_available=layers_available, primary_version=primary_version,
            has_parallel31=has_parallel31, layer_client_count=layer_client_count,
            obf_apply_cmd=obf_apply_cmd, obf_result=obf_result, start_bg_unit=start_bg_unit,
            watch_unit=watch_unit, log_tail=log_tail, log_dir=LOG_DIR, obf_sh=OBF_SH, services_env=SERVICES_ENV,
            view=component_call if registry_reader.isolated() else None)

    if d in ("doctor:run", "doctor:deep", "doctor:selftest"):
        async with bot_jobs.activity(bot, c.message.chat.id):
            return await bot_doctor.overview(c, d, run=run, show=show, standalone=standalone_vless(),
                                             python=PY, vless_path=VLESS)

    if d == "backup:run":
        return await archives.archive_menu(c, "archive:save")


@dp.message(F.document)
async def on_document(m: Message):
    if private_admin(m) and manager(m.chat.id):
        return await archives.on_document(m)


if registry_reader.isolated():
    from archive_bridge import IsolatedArchives as ArchiveHandler
else:
    ArchiveHandler = BackupRestore

archives = ArchiveHandler(bot=bot, run=run, show=show, component_bundle=component_bundle,
                        versions=versions, private_admin=private_admin, standalone_vless=standalone_vless,
                        client_lock=CLIENT_SH_LOCK, manager=manager, available=bundle_available if registry_reader.isolated() else None)


def install_handlers():
    dp.message.filter(private_admin)
    dp.callback_query.filter(private_admin)
    shortcuts = quick_keyboard.Keyboard(bot, dp.fsm.storage, is_admin, has_client_menu)
    bot.session.middleware(shortcuts.admin_menu)
    bot_admins.install_guards(dp, bot, is_admin)
    if registry_reader.isolated():
        import client_portal
        client_portal.install(dp, bot, is_admin, shortcuts=shortcuts, reset=reset_navigation)
        bot.session.middleware(registry_reader.guard_delivery)
        dp.message.middleware(registry_reader.middleware)
        dp.callback_query.middleware(registry_reader.middleware)
    dp["shortcuts"] = shortcuts


async def main():
    from aiogram.types import BotCommand
    install_handlers()
    if registry_reader.isolated():
        if os.geteuid() == 0:
            raise RuntimeError("Изолированный бот требует отдельного пользователя")
        generation = await bot_admins.startup(OWNER, ADMINS)
        await dp.fsm.storage.activate(bot.id, ADMINS, generation)
        import client_portal
        # Signal readiness only after the privileged service accepted the ACL.
        # Telegram connectivity is independent of the local installation.
        notify = os.environ.get("NOTIFY_SOCKET")
        if notify:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
                receiver.sendto(b"READY=1", notify.replace("@", "\0", 1) if notify.startswith("@") else notify)
    elif has_registry():
        try:
            await hub_call("repair-quic")
        except (OSError, ValueError, subprocess.SubprocessError):
            print("Не удалось проверить варианты QUIC на ранее выданных страницах.", file=sys.stderr)
    if registry_reader.isolated():
        commands = await client_portal.startup_commands(bot, OWNER)
        while True:
            try:
                await bot.set_my_commands(commands)
                break
            except TelegramNetworkError:
                print("Нет связи с Telegram. Повтор через 15 секунд.", file=sys.stderr)
                await asyncio.sleep(15)
    else:
        await bot.set_my_commands([BotCommand(command="start", description="Меню"), quick_keyboard.command()])
    print(f"AntiZapret-AWG bot up. Administrators: {len(ADMINS)}", flush=True)
    # в фоне: ретраи ожидания сети не должны задерживать старт polling
    monitor = asyncio.create_task(bot_notifications.doctor_loop(OWNER, ADMINS))
    if registry_reader.isolated():
        # Both bot modes use the same atomic schedule claim in the server database.
        scheduler = asyncio.create_task(bot_schedule.loop(archives, ADMINS, OWNER))
        reporter = asyncio.create_task(bot_updates.isolated_reports(bot, ADMINS, OWNER))
        notices = asyncio.create_task(bot_notifications.isolated_loop(bot, ADMINS, OWNER))
        try:
            await dp.start_polling(bot)
        finally:
            await bot_jobs.stop_cards()
            scheduler.cancel()
            reporter.cancel()
            notices.cancel()
            monitor.cancel()
            await asyncio.gather(scheduler, reporter, notices, monitor, return_exceptions=True)
        return
    reporter = asyncio.create_task(bot_updates.report_pending(bot, ADMINS))
    scheduler = asyncio.create_task(bot_schedule.loop(archives, ADMINS, OWNER))
    notices = asyncio.create_task(bot_notifications.loop(bot, ADMINS, OWNER, hub_call))
    releases = asyncio.create_task(bot_updates.release_loop(bot, ADMINS, OWNER))
    try:
        await dp.start_polling(bot)
    finally:
        await bot_jobs.stop_cards()
        notices.cancel()
        scheduler.cancel()
        reporter.cancel()
        releases.cancel()
        monitor.cancel()
        await asyncio.gather(scheduler, reporter, releases, notices, monitor, return_exceptions=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--update-worker"]:
        sys.exit(asyncio.run(bot_updates.worker_main(bot, ADMINS, unit_active)))
    asyncio.run(main())
