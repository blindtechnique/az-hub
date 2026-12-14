#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
awg_bot.py — Telegram-бот управления AntiZapret-AWG (слои 2.0 и 3.0).
Полностью кнопочный (единственная команда /start). Старается жить одним
сообщением: каждое нажатие РЕДАКТИРУЕТ текущее сообщение, а не шлёт новое.
Файлы (конфиги/QR/бэкап) — отдельными сообщениями (их редактировать нельзя).
"""

import asyncio
from pathlib import Path
import html
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time

# The management installer also validates this entry point with isolated Python.
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from client_card import (budget_text, card_access as card_access, speed_text,
                         deletion_date, hub_profile, render_card)
from bot_keyboard import back, kb, match_button
from backup_restore import BackupRestore
import bot_schedule
import bot_notifications
import bot_updates
import hub_update
from bot_updates import UPDATE_ROOT
import antizapret_settings
import awg_settings
import bot_admins
import bot_components
import bot_doctor
import bot_jobs
import vless_clients
import vless_delivery
import vless_settings
import profile_files
import page_appearance
import profile_status
from profile_files import CLIENT_PRESETS, preset_note
import client_creation
import client_devices
import client_list
import client_sharing
import client_limits
from client_list import CLIENTS_PER_PAGE, hub_list as hub_list

from aiogram import Bot, Dispatcher, F
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.fsm.storage.memory import MemoryStorage
from aiogram.exceptions import TelegramBadRequest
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

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
if "bot-envs" in Path(sys.prefix).parts and VENV_PY == "/opt/antizapret-awg/venv/bin/python":
    VENV_PY = sys.executable
PY = VENV_PY if os.path.exists(VENV_PY) else "python3"
bot = Bot(TOKEN)
dp = Dispatcher(storage=MemoryStorage())


class Flow(StatesGroup):
    style_input = State()
    component_input = State()
    hub_input = State()
    notice_percent = State()
    admin_id = State()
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


def vanilla_wg_names() -> list:
    """Ванильные WG/AmneziaWG клиенты — источник истины client.sh 6."""
    rc, out, _ = run_client_sh(["6"], timeout=60)
    names = []
    for s in out.splitlines():
        s = s.strip()
        # client.sh 6 печатает имена клиентов; фильтруем служебные строки
        if NAME_RE.fullmatch(s) and s not in ("antizapret", "vpn"):
            names.append(s)
    return names


def stats(*a) -> str:
    rc, out, err = run([PY, STATS_PY, *a])
    return out or err or "нет данных"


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
    """Редактировать текущее сообщение (жить одним сообщением). Если нельзя
    (текст не изменился / предыдущее — не текстовое после файла) — послать новое."""
    if stamp:
        text = f"{text}\n\n<i>обновлено {time.strftime('%H:%M:%S')}</i>"
    try:
        await c.message.edit_text(text, parse_mode="HTML", reply_markup=markup, disable_web_page_preview=True)
    except TelegramBadRequest as exc:
        if "message is not modified" in str(exc).lower():
            return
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


def component_inventory():
    awg2, third = layers_available() if has_awg_layer() else (False, False)
    return bot_components.Inventory(
        standalone=standalone_vless(), awg2=awg2, third_version=primary_version() if third else "",
        parallel31=has_parallel31(), vless=os.access(VLESS, os.X_OK), hub=hub_script().is_file(),
        page=page_enabled(), page_configured=Path("/etc/az-hub/page.json").exists(),
        home=bot_components.home_installed(), wireguard=has_wireguard(), openvpn=has_openvpn(),
    )


def main_menu(uid=None) -> InlineKeyboardMarkup:
    full = manager(OWNER if uid is None else uid)
    rows = []
    standalone = standalone_vless()
    if not standalone or hub_script().is_file():
        rows.append([("👥 Клиенты", "clients:menu")])
    rows.append([("ℹ️ Информация", "info:server"), ("🩺 Диагностика", "doctor:run")])
    if full or not standalone:
        rows.append([("🧩 Компоненты", "component:list")])
    notices = ("🔔 Уведомления", "notify:menu")
    rows.append([("🔄 Обновление", "upd:menu"), notices] if full else [notices])
    if not standalone or component_bundle().is_file():
        backup = ("💾 Бэкап", "archive:save")
        rows.append([backup, ("♻️ Восстановить", "archive:restore")] if full else [backup])
    return kb(rows)


def component_bundle():
    return Path(STATS_PY).parent / "components.pyz"


async def geo_menu(c, action):
    if not private_admin(c) or not manager(c.from_user.id):
        return await show(c, "Настройки доступны владельцу и суперадминам.", kb([back("info:server")]))
    if action == "external":
        return await show(c, "Передавать публичные IP клиентов сервису ipinfo.io по HTTPS? "
                          "Сервис увидит каждый запрошенный адрес.",
                          kb([[("Да, включить", "geo:https")], back("geo:status")]))
    if action == "period":
        return await show(c, "<b>Автообновление геобазы</b>\n"
                          "Выберите, как часто проверять обновления. Ручная проверка останется доступна.",
                          kb([[("Ежедневно", "geo:auto-daily"), ("Еженедельно", "geo:auto-weekly")],
                              [("Ежемесячно", "geo:auto-monthly"), ("Выключить", "geo:auto-off")],
                              back("geo:status")]))
    if action not in ("status", "local", "https", "off", "refresh",
                      "auto-daily", "auto-weekly", "auto-monthly", "auto-off"):
        return
    script = Path(STATS_PY).with_name("az_geo.py")
    rc, out, err = await asyncio.to_thread(run, ["/usr/bin/python3", "-IB", str(script), action])
    status = (err or "Не удалось получить настройки") if rc else out
    rows = [[("Локальная база", "geo:local")], [("Внешний HTTPS", "geo:external")],
            [("Выключить", "geo:off")]]
    if not rc and out.startswith("Локальная база"):
        rows.insert(0, [("🔄 Обновить сейчас", "geo:refresh"), ("📅 Автообновление", "geo:period")])
    if rc or action == "refresh":
        rows.insert(0, [("Проверить состояние", "geo:status")])
    rows.append(back("info:server"))
    return await show(c, "<b>Геолокация</b>\n" + html.escape(status[:400]) +
                      "\n\nЛокальная база определяет город и сеть на сервере. "
                      "Внешний сервис получает IP клиентов. При отключении остаётся только IP.",
                      kb(rows))


async def component_call(op, **params):
    return await bot_components.call_installer(component_bundle(), op, **params)


def appearance_panel():
    return page_appearance.Appearance(bot, OWNER, private_admin, component_call, show, Flow.style_input)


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


def client_menu(svc: str, name: str, *, target=None, detail=None, delivery=()) -> InlineKeyboardMarkup:
    rows = [
        [("ℹ️ Информация", detail or f"clinfo:{svc}:{name}")],
        [("📥 Скачать конфиг", f"cldl:{svc}:{name}")]]
    rows.extend([button] for button in delivery)
    return kb(rows + [
        [("🗑 Удалить", f"cldel:{svc}:{name}")],
        back(target) if target else [("⬅️ К списку", "clients:list")],
    ])


# ── списки ────────────────────────────────────────────────────────────────────

def awg_names(svc: str) -> list:
    rc, out, _ = run([CLIENT_SH, "list", svc])
    return [s.strip() for s in out.splitlines() if NAME_RE.fullmatch(s.strip())]


def ovpn_names() -> list:
    rc, out, _ = run_client_sh(["3"], timeout=60)
    return [s.strip() for s in out.splitlines()
            if NAME_RE.fullmatch(s.strip()) and s.strip() != "antizapret-server"]


def legacy_client_list():
    rows = [(svc, name) for svc in ("antizapret", "antizapret3", "vpn3", "antizapret31", "vpn31", "vpn")
            for name in awg_names(svc)]
    rows.extend(("vanilla", name) for name in vanilla_wg_names())
    rows.extend(("ovpn", name) for name in ovpn_names())
    return rows


# ── отправка артефактов (отдельными сообщениями) ─────────────────────────────

def profile_delivery():
    return profile_files.ProfileDelivery(
        bot=bot, run=run, client_sh=run_client_sh, hub_call=hub_call,
        hub_script=hub_script, is_admin=is_admin, python=PY, exporter=EXPORT_PY,
        client_dir=CLIENT_DIR, vanilla_dir=VANILLA_AM_DIR, ovpn_dir=OVPN_DIR,
    )


async def send_awg_files(chat: int, svc: str, name: str):
    return await profile_delivery().send_awg_files(chat, svc, name)


async def send_vanilla_wg_files(chat: int, name: str):
    return await profile_delivery().send_vanilla_wg_files(chat, name)


async def send_ovpn_files(chat: int, name: str):
    return await profile_delivery().send_ovpn_files(chat, name)


# ── /start ───────────────────────────────────────────────────────────────────

@dp.message(Command("start"))
async def cmd_start(m: Message, state: FSMContext):
    if not is_admin(m.chat.id):
        return await m.answer("⛔️ Доступ запрещён.")
    archives.drop_restore(m.chat.id)
    await state.clear()
    await m.answer(menu_header(), parse_mode="HTML", reply_markup=main_menu(m.chat.id))


# ── ввод имени клиента ───────────────────────────────────────────────────────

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
    if not is_admin(m.chat.id):
        return
    name = m.text.strip()
    if not NAME_RE.fullmatch(name):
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
        rc, out, err = await asyncio.to_thread(run, cmd)
        if rc != 0:
            return await upd(f"❌ {html.escape(err or out)}", main_menu(m.chat.id))
        await client_notice(m, "created", name, service=svc)
        if await send_awg_files(m.chat.id, svc, name) is False:
            return await upd("Клиент создан, но выдача файлов не завершена. Повторите скачивание.", main_menu(m.chat.id))
        await upd(f"✅ <b>{html.escape(name)}</b> ({svc}) готов"
                  + preset_note(preset)
                  + (f" · удалится через {ttl}" if ttl else ""))
        await m.answer(menu_header(), parse_mode="HTML", reply_markup=await after_creation(name, svc, m.chat.id))
    elif kind == "vanilla":
        await upd(f"⏳ Создаю стокового WG <b>{html.escape(name)}</b> (оба туннеля)…")
        # client.sh 4 создаёт клиента сразу в antizapret+vpn (split и full)
        rc, out, err = await asyncio.to_thread(run_client_sh, ["4", name])
        if rc != 0:
            return await upd(f"❌ {html.escape(err or out)[:900]}", main_menu(m.chat.id))
        await client_notice(m, "created", name, service="vanilla")
        await send_vanilla_wg_files(m.chat.id, name)
        await upd(f"✅ Стоковый WG <b>{html.escape(name)}</b> готов "
                  "(AntiZapret + Полный VPN)")
        await m.answer(menu_header(), parse_mode="HTML", reply_markup=await after_creation(name, "vanilla", m.chat.id))
    elif kind in ("ovpn", "temp_ovpn"):
        days = data["days"]
        await upd(f"⏳ Создаю OpenVPN <b>{html.escape(name)}</b> ({days}д)…")
        rc, out, err = await asyncio.to_thread(run_client_sh, ["1", name, days])
        if rc != 0:
            return await upd(f"❌ {html.escape(err or out)[:900]}", main_menu(m.chat.id))
        await client_notice(m, "created", name, service="ovpn")
        await send_ovpn_files(m.chat.id, name)
        await upd(f"✅ OpenVPN <b>{html.escape(name)}</b> готов")
        await m.answer(menu_header(), parse_mode="HTML", reply_markup=await after_creation(name, "ovpn", m.chat.id))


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
    return await antizapret_settings.input_lines(
        m, state, edits=_azcfg_edit, is_admin=is_admin, header=menu_header, main_menu=lambda: main_menu(m.chat.id))


VLESS = "/usr/local/bin/az-vless"


async def vl_call(*args):
    command = [VLESS, *args]
    if args and args[0] == "online":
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
    if hub_script().is_file():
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


def settings_panel(hub):
    return vless_settings.Settings(vl_call, show, Flow.vless_setting, hub)


@dp.message(Flow.vless_probe, F.text)
async def vl_probe_input(m: Message, state: FSMContext):
    if private_admin(m):
        async with bot_jobs.activity(bot, m.chat.id):
            return await bot_doctor.probe_input(m, state, run=run)


@dp.message(Flow.vless_setting, F.text)
async def vl_setting_input(m: Message, state: FSMContext):
    if not manager(m.chat.id) or m.chat.type != "private" or m.from_user.id != m.chat.id:
        return
    return await settings_panel(hub_script().is_file()).input(m, state)


async def vl_addresses(name):
    return await vless_clients.addresses(name, vl_call)


@dp.message(Flow.vless_access, F.text)
async def vl_access_input(m: Message, state: FSMContext):
    if not is_admin(m.chat.id) or m.chat.type != "private" or m.from_user.id != m.chat.id:
        return
    return await vless_clients.access_input(m, state, vl_call)


async def vl_menu(c, state, action, parent=None, *, device=None):
    if c.message.chat.type != "private" or c.from_user.id != c.message.chat.id:
        return await c.message.answer("VLESS доступен администратору в личном чате.")
    hub = hub_script().is_file()
    op, _, name = action.partition(":")
    if hub and op in ("menu", "page", "add"):
        # Pre-registry keyboards may still be visible after an upgrade.
        return await registry_screen(c, state, "new" if op == "add" else "page")
    await state.clear()
    target = ("hub:protocols:" + parent) if parent else None
    if device:
        target = f"hub:phone:{parent}:{device}"
    nav = kb([back(target or ("clients:menu" if hub else "vl:menu"))])
    try:
        if op in vless_settings.ACTIONS:
            if not manager(c.message.chat.id):
                return
            return await settings_panel(hub).menu(c, state, op, name)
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
        privileged=manager(c.message.chat.id))
    return await clients.menu(c, state, op, name, hub=hub, target=target, nav=nav)


# ── все callbacks (через show() — редактирование одного сообщения) ───────────

def versions():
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


async def save_admins(actor, target, add):
    await bot_admins.change(UPDATE_ROOT, OWNER, ADMINS, actor, target, add,
                            dp=dp, bot=bot, archives=archives, edits=_azcfg_edit)


def admin_panel():
    return bot_admins.AdminMenu(bot, ADMINS, OWNER, Flow.admin_id, private_admin, show, save_admins)


@dp.message(Flow.admin_id, F.text)
async def admin_input(m: Message, state: FSMContext):
    return await admin_panel().typed_value(m, state)


async def admins_menu(c, state, action):
    return await admin_panel().menu(c, state, action)


def hub_script():
    return Path(STATS_PY).with_name("az_clients.py")


async def hub_call(op, key="", arg="", confirm=""):
    # Notes are private. Keep them out of process arguments and error logs.
    def call():
        env = {k: v for k, v in os.environ.items() if k not in ("AWG_BOT_TOKEN", "AWG_BOT_ADMINS")}
        # Генератор QUIC использует системный python3-cryptography.
        python = "/usr/bin/python3" if op in ("share", "share-keep", "repair-quic") else sys.executable
        proc = subprocess.run([python, "-IB", str(hub_script()), "request"],
                              input=json.dumps(dict(op=op, key=key, arg=arg, confirm=confirm)),
                              capture_output=True, text=True, timeout=900 if op.startswith("device-") else 75 if op in ("access","budget","speed") else 15, env=env)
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


async def card_presence(row, info):
    return await profile_status.presence(row, info, vl_call)


# A slow Xray probe can complete in the background. The card already has
# historical traffic and the last known address from the registry.
CARD_PRESENCE_TIMEOUT = 0.65


async def hub_card(card, *, view="card"):
    statuses = await profile_status.card_statuses(card, card_presence, CARD_PRESENCE_TIMEOUT)
    text, rows = render_card(card, statuses, page_available=page_enabled(), view=view)
    return text, kb(rows)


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
    if plan.get("delete_at") and op in ("merge","detach"):
        lines.append("⚠️ Без продления все затронутые профили, включая присоединённые, будут удалены "
                     + deletion_date(plan["delete_at"]))
    if plan.get("speed_policy"):
        title = "У каждой карточки будет свой лимит" if op == "detach" else "Новый общий лимит скорости"
        lines.append(title + " · " + speed_text(plan["speed_policy"]))
    if plan.get("budget_merge"):
        lines.append("После объединения расход сложится. " + budget_text(plan["budget_merge"]))
    if plan.get("pause_detached"):
        lines.append("Расход останется в исходной карточке. Отделённый профиль встанет на паузу. Задайте ему свой лимит перед возобновлением.")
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


@dp.message(Flow.notice_percent, F.text)
async def notice_percent(m: Message, state: FSMContext):
    return await bot_notifications.typed_threshold(m, state, private_admin)


@dp.message(Flow.hub_input, F.text)
async def hub_input(m: Message, state: FSMContext):
    if not private_admin(m):
        return
    data = await state.get_data()
    key = data.get("hub_edit")
    try:
        if data.get("new_client"):
            return await creation_flow().typed_value(m, state, data["new_client"])
        if data.get("budget_input") or data.get("access_input") or data.get("speed_input"):
            text, markup = await client_limits.typed_value(m.text, data, state, hub_call)
        elif data.get("device_input"):
            text, markup = await client_devices.typed_value(m.text, data["device_input"], state, hub_call)
        elif key:
            value = m.text.strip()
            text, markup = await hub_plan(state, "describe", key, "" if value == "-" else value)
        else:
            text, markup = await client_list.search(m.text, state, browse_list)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return await m.answer(str(exc) if type(exc) is ValueError else "Реестр недоступен", reply_markup=kb([back("clients:menu")]))
    await m.answer(text, parse_mode="HTML", reply_markup=markup, disable_web_page_preview=True)


def sharing_panel():
    return client_sharing.Sharing(hub_call, show, vl_home)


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


async def send_created(message, name, svc):
    if svc == "vless":
        return await deliver_new_vless(message, name)
    if svc == "ovpn":
        await send_ovpn_files(message.chat.id, name)
    elif svc == "vanilla":
        await send_vanilla_wg_files(message.chat.id, name)
    else:
        await send_awg_files(message.chat.id, svc, name)
    return await message.answer(menu_header(), parse_mode="HTML", reply_markup=main_menu(message.chat.id))


async def attach_create(name, svc, preset, duration):
    if svc == "vless":
        await vl_call("add", name, "--days", duration)
        bot_jobs.invalidate_reads()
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
    bot_jobs.invalidate_reads()
    if result[0]:
        raise RuntimeError("Не удалось создать профиль")


async def client_notice(event, kind, name, key="", service=""):
    if not private_admin(event):
        return
    if not key and kind == "created" and hub_script().is_file():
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
        call=hub_call, show=show, card_view=hub_card, installed=installed_profiles,
        create=attach_create, deliver=send_created, input_state=Flow.hub_input,
        name_re=NAME_RE, presets=CLIENT_PRESETS, services=SVC_TITLE, version=primary_version,
        created=client_notice,
    )


async def profile_info(c, svc, name, refresh, target):
    if svc == "ovpn":
        live, hist = await asyncio.gather(
            profile_status.ovpn_status(name),
            bot_jobs.shared_read(asyncio.to_thread, stats, "client", name, "openvpn"),
        )
        body = live + ("\n\n— — —\n" + hist if hist and "не найден" not in hist else "")
    else:
        # Names are only unique within a layer.
        origin = {"vanilla": "vanilla", "antizapret3": "awg3", "vpn3": "awg3",
                  "antizapret31": "awg31", "vpn31": "awg31"}.get(svc, "awg2")
        body = await bot_jobs.shared_read(asyncio.to_thread, stats, "client", name, origin)
    return await show(c, body, kb([[("🔄 Обновить", refresh)], back(target)]), stamp=True)


async def registry_screen(c, state, action):
    if not private_admin(c):
        return
    try:
        return await hub_menu(c, state, action)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        # Never replay writes, credential delivery or a stale confirmation.
        op, _, rest = action.partition(":")
        key = rest.partition(":")[0]
        rows = []
        if op == "page":
            rows.append([("🔄 Повторить", "clients:menu")])
        else:
            if key and op in ("card", "protocols", "stats", "sharing", "choose", "devices"):
                rows.append([("🔄 Повторить", f"hub:{op}:{key}")])
            if key and op in client_sharing.PAGE_ACTIONS:
                rows.append([("👤 К карточке", "hub:card:" + key)])
            rows.append([("👥 Клиенты", "clients:menu")])
        msg = str(exc) if type(exc) is ValueError else "Реестр временно недоступен"
        return await show(c, html.escape(msg), kb(rows + [back()]))


async def hub_menu(c, state, action):
    op, _, rest = action.partition(":")
    key, _, arg = rest.partition(":")
    data = await state.get_data()
    if op == "address":
        return await sharing_panel().address(c, state, data.get("share_address"), key, arg)
    if op == "apply":
        pending = data.get("hub_pending")
        if not pending or pending[0] != key or pending[1] < time.monotonic():
            # An old button must not discard the current draft or confirmation.
            raise ValueError("Подтверждение устарело. Откройте карточку заново.")
    await state.clear()
    if op in ("page", "search", "pick"):
        return await show(c, *await client_list.menu(
            op, key, arg, data=data, state=state, input_state=Flow.hub_input, call=browse_list))
    if op in ("card", "protocols", "stats"):
        card = await bot_jobs.shared_read(hub_call, "show", key)
        return await show(c, *await hub_card(card, view=op))
    if op == "apply":
        saved = await hub_call(*pending[2:])
        if saved.get("url"):
            return await sharing_panel().deliver(c.message, pending[3], saved)
        op, key = "card", saved["id"]
        if pending[2] == "access" and pending[4].startswith("mode-"):
            op, arg = "modes", ""
        if "wg_ref" in saved:
            op, arg = "open", saved["wg_ref"][:20]
        if "device" in saved:
            arg = saved["device"]
            op = "phone" if arg else "devices"
    if op in client_sharing.PAGE_ACTIONS:
        return await sharing_panel().menu(c, state, data, op, key, arg)
    if op in client_sharing.WG_ACTIONS:
        return await sharing_panel().wg_menu(c, state, key, arg, data.get("wg_draft"))
    if op in ("merge", "publish", "hide", "forget"):
        return await show(c, *await hub_plan(state, op, key, arg))
    if op in ("new", "attach", "begin", "create", "dissue"):
        return await creation_flow().menu(c, state, op, key, arg, data)
    card = await bot_jobs.shared_read(hub_call, "show", key)
    nav = back("hub:card:" + key)
    if op in ("access", "budget", "modes", "speed"):
        return await show(c, *await client_limits.menu(
            op, key, arg, card, state=state, input_state=Flow.hub_input, call=hub_call))
    if op in client_devices.MENU_OPS:
        return await show(c, *await client_devices.menu(
            op, arg, card, state=state, input_state=Flow.hub_input, call=hub_call, presence=card_presence))
    if op == "edit":
        await state.set_state(Flow.hub_input)
        await state.update_data(hub_edit=key)
        return await show(c, "Введите описание до 400 символов. Минус очищает текст. После изменения публикацию нужно подтвердить заново.", kb([nav]))
    if op == "split":
        return await show(c, "Какой профиль отделить?", kb([
            [(hub_profile(r)[:90], f"hub:detach:{key}:{r['ref'][:20]}")] for r in card["profiles"]] + [nav]))
    if op in ("open", "dopen", "info", "dinfo", "detach"):
        matches = [r for r in card["profiles"] if r["ref"].startswith(arg)]
        if len(matches) != 1:
            raise ValueError("Профиль изменился")
        row = matches[0]
        if op == "detach":
            return await show(c, *await hub_plan(state, op, key, row["ref"]))
        name, svc = row["name"], row["service"]
        if not name or not NAME_RE.fullmatch(name):
            raise ValueError("Для этого имени используйте прежний CLI")
        # The same profile can be opened from both Protocols and Devices.
        device = row.get("device") if op in ("dopen", "dinfo") else None
        target = f"hub:phone:{key}:{device}" if device else "hub:protocols:" + key
        if svc == "vless":
            return await vl_menu(c, state, "user:" + name, parent=key, device=device)
        if svc == "ovpn" and row.get("certificate_record") != "V":
            return await show(c, "Архивная запись сертификата OpenVPN.", kb([back(target)]))
        prefix = "hub:d" if device else "hub:"
        detail = f"{prefix}info:{key}:{arg}"
        if op in ("info", "dinfo"):
            return await profile_info(c, svc, name, detail, f"{prefix}open:{key}:{arg}")
        text = html.escape(hub_profile(row))
        if svc == "vanilla":
            text += "\nAntiZapret создаёт WireGuard и AWG 1.5 вместе. Удаление затронет оба режима."
        delivery = client_sharing.profile_buttons([(key, row)])
        return await show(c, text, client_menu(svc, name, target=target, detail=detail, delivery=delivery))
    return await show(c, *await hub_card(card))


async def after_creation(name, service, uid=None):
    menu = main_menu(uid)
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


def requires_manager(data):
    # Old keyboards remain clickable after demotion or a restart.
    if data.startswith("archive:"):
        return data not in {"archive:save", "archive:send", "archive:stock", "archive:both", "archive:create"}
    if data.startswith("azcfg:"):
        return data not in {"azcfg:menu", "azcfg:doall"} and not data.startswith(
            ("azcfg:edit:", "azcfg:add:", "azcfg:clear:", "azcfg:confirm:"))
    if data.startswith("vl:"):
        return data.split(":", 2)[1] in vless_settings.ACTIONS
    if data.startswith("component:"):
        return data != "component:list"
    return data.startswith(("upd:", "updawg:", "style:", "geo:", "admins:", "obf:", "reconf:",
                            "reconf3:", "parallel31:", "restore:", "schedule:vps", "schedule:report"))


def late_navigation(data):
    # Only reopen read-only views. Never replay a confirmation, export or change.
    return (data in {"menu:main", "clients:menu", "component:list", "azcfg:menu", "vl:menu"}
            or data.startswith(("hub:card:", "hub:protocols:", "hub:stats:", "hub:page:", "azcfg:edit:",
                                "vl:user:", "vl:download:", "vl:files:", "vl:page:")))


@dp.callback_query()
async def on_cb(c: CallbackQuery, state: FSMContext):
    if not is_admin(c.message.chat.id):
        return await c.answer("⛔️", show_alert=True)
    d = c.data or ""
    if not d.startswith(("archive:apply:", "archive:check:")):
        archives.drop_restore(c.message.chat.id)
    if d == "restore:ask":
        d = "archive:load:awg"
    expired = False
    try:
        await c.answer()
    except TelegramBadRequest as exc:
        # A long-poll reconnect can deliver callbacks too late to acknowledge.
        if "query is too old" not in str(exc).lower():
            raise
        expired = True
    if not is_admin(c.message.chat.id) or getattr(getattr(c, "from_user", None), "id", c.message.chat.id) != c.message.chat.id:
        return
    if expired and not late_navigation(d):
        _azcfg_edit.pop(c.message.chat.id, None)
        await state.clear()
        return await show(c, "Кнопка устарела. Откройте нужное меню заново.", main_menu(c.message.chat.id))
    if not d.startswith("azcfg:") and isinstance(_azcfg_edit.get(c.message.chat.id), antizapret_settings.Clear):
        _azcfg_edit.pop(c.message.chat.id, None)
    if requires_manager(d) and not manager(c.message.chat.id):
        return

    if d in bot_updates.ACTIONS or d.startswith(("upd:plan:", "upd:review:", "upd:apply:")):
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
                                            show=show, call=hub_call, card_view=hub_card,
                                            state=state, input_state=Flow.notice_percent)

    if d.startswith("schedule:"):
        await state.clear()
        return await bot_schedule.menu(c, d, owner=OWNER, private_admin=private_admin, show=show)

    if d == "menu:main" or d.startswith("archive:"):
        await state.clear()
    if d.startswith("archive:"):
        if d in ("archive:create", "archive:send", "archive:stock", "archive:both"):
            async with bot_jobs.activity(bot, c.message.chat.id):
                return await archives.archive_menu(c, d)
        return await archives.archive_menu(c, d)

    if d.startswith("geo:"):
        await state.clear()
        return await geo_menu(c, d[4:])

    if d.startswith("vl:"):
        return await vl_menu(c, state, d[3:])

    if d.startswith("style:"):
        return await appearance_panel().action(c, state, d[6:])

    if d.startswith("component:"):
        if bot_components.install_action(d):
            return await bot_components.install(c, state, d, owner=private_admin(c) and manager(c.message.chat.id),
                                                inventory=component_inventory, input_state=Flow.component_input,
                                                call=component_call, show=show)
        await state.clear()
        return await bot_components.menu(c, d, component_inventory(), owner=manager(c.message.chat.id),
                                         bundle=component_bundle(), show=show, home_menu=appearance_panel().home_menu)

    if d.startswith("admins:"):
        return await admins_menu(c, state, d)

    if d.startswith(("hub:", "clients:list:", "legacy:list:")) or d in ("clients:menu", "clients:list"):
        if hub_script().is_file():
            action = d[4:] if d.startswith("hub:") else "page:" + d.partition("clients:list:")[2]
            return await registry_screen(c, state, action)

    if standalone_vless() and d not in ("menu:main", "info:server", "doctor:run") and not (
            hub_script().is_file() and d.startswith(("cli:", "clinfo:", "cldl:", "cldel:", "clconfirm:", "vanilla:", "ovpn:",
                                                    "ovpndays:", "temp:", "temptype:", "tempod:"))):
        await state.clear()
        return await show(c, menu_header(), main_menu(c.message.chat.id))

    if d == "menu:main":
        return await show(c, menu_header(), main_menu(c.message.chat.id))

    if d == "info:server":
        rows = [[("🔄 Обновить", "info:server")]]
        if manager(c.message.chat.id):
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
        allc = await asyncio.to_thread(legacy_client_list)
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
            rows.append([("⬅️", f"clients:list:{prev_p}"),
                         (f"стр. {page + 1}/{pages}", f"clients:list:{page}"),
                         ("➡️", f"clients:list:{next_p}")])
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
        delivery = []
        if svc != "ovpn" and hub_script().is_file():
            delivery = await client_sharing.legacy_buttons(svc, name, browse_list)
        return await show(c, f"👤 <b>{html.escape(name)}</b>\n{tag}", client_menu(svc, name, delivery=delivery))

    if d.startswith("clinfo:"):
        _, svc, name = d.split(":", 2)
        return await profile_info(c, svc, name, d, f"cli:{svc}:{name}")

    if d.startswith("cldl:"):
        _, svc, name = d.split(":", 2)
        async with bot_jobs.activity(bot, c.message.chat.id):
            if svc == "ovpn":
                await send_ovpn_files(c.message.chat.id, name)
            elif svc == "vanilla":
                await send_vanilla_wg_files(c.message.chat.id, name)
            elif await send_awg_files(c.message.chat.id, svc, name) is False:
                return
        return await vless_delivery.finish_delivery(c.message, vl_home)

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
            return await show(c, "Подтверждение устарело.", main_menu(c.message.chat.id))
        refs = []
        if hub_script().is_file():
            try:
                data = await hub_call("list")
                refs = sorted(r["ref"] for card in data["clients"] for r in card["profiles"]
                              if r["service"] == svc and r["name"] == name and r.get("certificate_record", "V") == "V")
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                return await show(c, "Не удалось сверить профиль. Удаление отменено.", main_menu(c.message.chat.id))
            if not refs or (len(refs) > 1 and svc != "vanilla"):
                return await show(c, "Проверьте профиль в CLI. Удаление отменено.", main_menu(c.message.chat.id))
        if d.startswith("cldel:"):
            token = "clconfirm:" + secrets.token_hex(8)
            await state.update_data(profile_delete=(token, time.monotonic()+120, svc, name, refs))
            title = {"vanilla": "WireGuard / AWG 1.5 · оба режима", "ovpn": "OpenVPN"}.get(svc, SVC_TITLE.get(svc, svc))
            return await show(c, "Удалить доступ " + html.escape(name + " · " + title) + "?",
                              kb([[("Удалить в течение 2 минут", token)], back("clients:menu")]))
        if pending[4] != refs:
            return await show(c, "Профиль изменился. Удаление отменено.", main_menu(c.message.chat.id))
        if svc == "ovpn":
            rc, out, err = await asyncio.to_thread(run_client_sh, ["2", name], timeout=120)
        elif svc == "vanilla":
            rc, out, err = await asyncio.to_thread(run_client_sh, ["5", name], timeout=120)
        else:
            rc, out, err = await asyncio.to_thread(run, [CLIENT_SH, "del", name, svc])
        if rc == 0:
            keys = [card["id"] for card in data["clients"] if any(
                p["ref"] in refs for p in card["profiles"])] if refs else []
            await client_notice(c, "deleted", name, keys[0] if len(keys) == 1 else "", svc)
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

    if d.startswith("azcfg:"):
        return await antizapret_settings.menu(
            c, state, d, edits=_azcfg_edit, is_admin=is_admin, input_state=Flow.azcfg_input, has_openvpn=has_openvpn,
            show=show, start_bg_unit=start_bg_unit, watch_unit=watch_unit, log_dir=LOG_DIR)

    if d.startswith(("obf:", "reconf:", "reconf3:", "parallel31:")):
        return await awg_settings.menu(
            c, d, show=show, run=run, layers_available=layers_available, primary_version=primary_version,
            has_parallel31=has_parallel31, layer_client_count=layer_client_count,
            obf_apply_cmd=obf_apply_cmd, obf_result=obf_result, start_bg_unit=start_bg_unit,
            watch_unit=watch_unit, log_tail=log_tail, log_dir=LOG_DIR, obf_sh=OBF_SH, services_env=SERVICES_ENV)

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


archives = BackupRestore(bot=bot, run=run, show=show, component_bundle=component_bundle,
                        versions=versions, private_admin=private_admin, standalone_vless=standalone_vless,
                        client_lock=CLIENT_SH_LOCK)


async def main():
    from aiogram.types import BotCommand
    dp.message.filter(private_admin)
    dp.callback_query.filter(private_admin)
    bot_admins.install_guards(dp, bot, is_admin)
    if hub_script().is_file():
        try:
            await hub_call("repair-quic")
        except (OSError, ValueError, subprocess.SubprocessError):
            print("Не удалось проверить варианты QUIC на ранее выданных страницах.", file=sys.stderr)
    await bot.set_my_commands([BotCommand(command="start", description="Меню")])
    print(f"AntiZapret-AWG bot up. Administrators: {len(ADMINS)}", flush=True)
    # в фоне: ретраи ожидания сети не должны задерживать старт polling
    reporter = asyncio.create_task(bot_updates.report_pending(bot, ADMINS))
    scheduler = asyncio.create_task(bot_schedule.loop(archives, ADMINS, OWNER))
    notices = asyncio.create_task(bot_notifications.loop(bot, ADMINS, OWNER, hub_call))
    releases = asyncio.create_task(bot_updates.release_loop(bot, ADMINS, OWNER))
    try:
        await dp.start_polling(bot)
    finally:
        notices.cancel()
        scheduler.cancel()
        reporter.cancel()
        releases.cancel()
        await asyncio.gather(scheduler, reporter, releases, notices, return_exceptions=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--update-worker"]:
        sys.exit(asyncio.run(bot_updates.worker_main(bot, ADMINS, unit_active)))
    asyncio.run(main())
