"""AZ Hub safe updates, detached worker and delivery of restart reports."""
import asyncio
import base64
import html
import json
import logging
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

from message_format import utc
import hub_update
import telegram_store
from telegram_store import write_json, read_json


STATUS_FILE = os.environ.get("AWG_UPDATE_STATUS", "/opt/antizapret-awg/az-update-status.json")
INSTALL_SH_URL = os.environ.get(
    "AWG_INSTALL_SH_URL",
    "https://raw.githubusercontent.com/blindtechnique/az-hub/alpha/install.sh")
UPDATE_UNIT = "az-awg-update"
UPDATE_LOG = "/var/log/az-awg-update.log"
UPDATE_STATUS = STATUS_FILE + ".safe"
UPDATE_ROOT = Path("/opt/antizapret-awg")
RECOVERY = Path("/var/lib/az-hub/update")
UPDATE_CLI = "/usr/local/bin/az-awg2-update"
OFFICIAL = "https://raw.githubusercontent.com/blindtechnique/az-hub/"
UPDATE_LABELS = {
    "backup": "💾 Создаю и проверяю оба архива и инструкцию.",
    "vless": "🔐 Проверяю и обновляю VLESS.",
    "web": "🌐 Проверяю страницу подключения и публичную главную.",
    "tools": "🔄 Обновляю инструменты и Telegram-бота.",
    "aborted": "⛔ Обновление остановлено до установки. Повторите проверку.",
    "starting": "⏳ Загружаю обновление и готовлю резервную копию.",
    "updating": "⏳ Копия проверена. Обновляю сервер.",
    "checking": "🔎 Проверяю настройки, службы и туннели.",
    "recovering": "↩️ Проверка или установка не прошла. Возвращаю предыдущую версию.",
    "ok": "✅ Обновление установлено. Проверка пройдена.",
    "rolled_back": "↩️ Обновление отменено. Предыдущая версия восстановлена и проверена.",
    "recovery_failed": "🚨 Откат или повторная проверка не завершились успешно. Проверьте сервер по SSH.",
    "unknown": "⚠️ Нет подтверждения успешного обновления. Проверьте журнал на сервере.",
}
FINAL_CODES = {"ok": 0, "aborted": 1, "rolled_back": 2, "recovery_failed": 3}
STEPS = {"speed": "⚠️ Ограничитель скорости OpenVPN не настроен. Проверьте az-hub --ovpn-speed status.",
         "page_check": "Проверьте установку страницы подключения и запуск az-hub-page.socket.",
         "busy": "Другая операция с компонентами ещё выполняется.",
         "checkout": "Проверьте доступ к GitHub, канал и права администратора.",
         "backup": "Не удалось подготовить копию или изменились параметры установки.",
         "vless": "Проверьте VLESS и поддерживаемую версию Xray.",
         "web": "Проверьте страницу подключения и публичную главную.",
         "tools": "Проверьте журнал обновления AWG и общих инструментов."}


def status_path(path):
    # A detached update can migrate data or roll back while this process lives.
    # Preserve custom paths outside the installation.
    path = Path(path)
    return str(hub_update.state_dir(path.parent) / path.name)


def save_update(data):
    write_json(status_path(UPDATE_STATUS), dict(data, time=int(time.time())))


def read_update():
    return read_json(status_path(UPDATE_STATUS))


def update_text(data, unit_active):
    if not data:
        return "Пока нет сведений об обновлении через бота."
    phase = data.get("phase")
    if not isinstance(phase, str):
        phase = "unknown"
    pending = (RECOVERY / "pending.json").exists()
    if (pending or phase not in FINAL_CODES and phase != "unknown") and not unit_active(UPDATE_UNIT):
        phase = "unknown"
        if pending:
            phase = "recovery_failed" if (RECOVERY / "manual").exists() else "recovering"
    lines = [UPDATE_LABELS.get(phase, UPDATE_LABELS["unknown"])]
    if data.get("step") and str(data["step"]) in STEPS:
        lines.append(STEPS[str(data["step"])])
    if phase == "ok" and data.get("target") in hub_update.CHANNELS:
        display = data.get("display") or str(data.get("sha", ""))[:12]
        lines.append(f'{data["target"]} · <code>{html.escape(str(display)[:48])}</code>')
    stamp = data.get("time")
    if type(stamp) is int and 0 < stamp < 253402300800:
        lines.append(utc(stamp))
    if data.get("backup"):
        lines.append("Резервная копия на VPS\n<code>" + html.escape(str(data["backup"])) + "</code>")
    lines.append("Журнал на VPS\n<code>" + UPDATE_LOG + "</code>")
    return "\n\n".join(lines)


def start_update(run, unit_active, plan=None):
    # A separate service keeps the running Python process alive when the bot
    # is replaced or rolled back. systemd also rejects concurrent starts.
    config = hub_update.state_dir(UPDATE_ROOT) / "bot.env"
    if not config.is_file():
        return "Не найден bot.env. Сначала обновите сервер по SSH."
    if unit_active(UPDATE_UNIT):
        return "Обновление уже выполняется. Откройте результат через несколько минут."
    if (RECOVERY / "pending.json").exists():
        return "Предыдущее обновление не завершено. Откройте «Результат обновления»."
    try:
        fd = os.open(UPDATE_LOG, os.O_CREAT | os.O_APPEND | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    except OSError:
        return "Не удалось открыть журнал обновления на VPS."
    extra = []
    if plan:
        encoded = base64.urlsafe_b64encode(json.dumps(plan).encode()).decode()
        extra.append("--setenv=AZ_HUB_UPDATE_PLAN=" + encoded)
    rc, _, _ = run(["systemd-run", "--collect", "--unit=" + UPDATE_UNIT, *extra, *hub_update.job_properties("update"),
                    "-p", "Type=exec", "-p", f"EnvironmentFile={config}",
                    "-p", "StandardOutput=append:" + UPDATE_LOG,
                    "-p", "StandardError=append:" + UPDATE_LOG,
                    "--", sys.executable, str(Path(__file__).resolve().with_name("awg_bot.py")), "--update-worker"], timeout=30)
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


def run_update(*, authorize=None):
    # Credentials are read by systemd, never passed on the command line or to git.
    env = {k: v for k, v in os.environ.items() if k not in ("AWG_BOT_TOKEN", "AWG_BOT_ADMINS")}
    env["AWG_UPDATE_RESULT"] = status_path(UPDATE_STATUS)

    def execute(args):
        if authorize is not None:
            authorize()
        return subprocess.run(args, stdin=subprocess.DEVNULL, env=env).returncode

    if legacy_update_source():
        raise ValueError("Обновление указывает на старый проект az-awg2. Обновите AZ-Hub через SSH.")
    if encoded := env.pop("AZ_HUB_UPDATE_PLAN", ""):
        plan = json.loads(base64.urlsafe_b64decode(encoded))
        env.pop("AWG_UPDATE_RESULT", None)
        env["GIT_TERMINAL_PROMPT"] = "0"
        return execute(["/usr/bin/python3", "-IB", str(Path(__file__).with_name("update_install.py")),
                        json.dumps(plan), status_path(UPDATE_STATUS)])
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


def configured_ids():
    return telegram_store.configured_ids(UPDATE_ROOT)


def managers(owner, admins):
    if os.environ.get("AZ_HUB_BOT_ISOLATED") == "1":
        import registry_reader
        ctx = registry_reader.features()
        delegated = ctx.get("delegates", []) if owner and ctx.get("role_owner") == owner else []
        return {owner, *delegated}.intersection(admins)
    return hub_update.managers(hub_update.state_dir(UPDATE_ROOT), owner, admins)


def configured_managers():
    ids = configured_ids()
    return managers(ids[0], ids) if ids else set()


def current_manager(uid, admins):
    return uid in admins and uid in configured_managers()


def alert_path(uid):
    return telegram_store.alert_path(UPDATE_ROOT, uid)


def alerts(owner):
    return telegram_store.alerts(UPDATE_ROOT, owner)


def alert_button(owner, enabled=None):
    if enabled is None:
        enabled = alerts(owner).get("enabled")
    if enabled:
        return [("🔔 Релизы main · уведомления включены", "upd:alerts:off")]
    return [("🔕 Релизы main · уведомления выключены", "upd:alerts:on")]


def current_owner(owner, admins):
    return bool(owner and owner in admins and (configured_ids() or [])[:1] == [owner])


async def check_release(bot, admins, owner):
    from aiogram.types import InlineKeyboardButton
    from bot_keyboard import kb
    initial = alerts(owner)
    if not initial.get("enabled") or not current_manager(owner, admins):
        return
    result = await asyncio.to_thread(hub_update.latest_main_release)
    if not result or alerts(owner) != initial or not current_manager(owner, admins):
        return
    tag, sha = result
    last = initial.get("last")
    if last and tuple(map(int, tag[1:].split("."))) <= tuple(map(int, last[1:].split("."))):
        return
    rev = hub_update.read(hub_update.revision_file(UPDATE_ROOT))
    if last and not (re.fullmatch("[0-9a-f]{7,40}", rev) and sha.startswith(rev)):
        url = f"https://github.com/blindtechnique/az-hub/releases/tag/{tag}"
        await bot.send_message(owner, f"🔔 Вышла стабильная версия AZ Hub {tag} · main",
                               reply_markup=kb([[InlineKeyboardButton(text="Что нового", url=url)],
                                                [("🔄 Обновление", "upd:menu")]]))
    # First check establishes a baseline. Never overwrite an opt-out during delivery.
    if alerts(owner) == initial and current_manager(owner, admins):
        write_json(alert_path(owner), dict(initial, last=tag))


async def release_loop(bot, admins, owner):
    await asyncio.sleep(45)
    while True:
        try:
            for uid in sorted(managers(owner, admins)):
                try:
                    await check_release(bot, admins, uid)
                except Exception as exc:
                    print("Проверка релизов", type(exc).__name__, file=sys.stderr)
        except Exception as exc:
            # Network and Telegram errors must not stop polling or consume the release.
            print("Проверка релизов AZ Hub — " + type(exc).__name__, file=sys.stderr)
        await asyncio.sleep(6 * 3600)


async def notify_update(bot, admins, text, *, pending=None, checkpoint=None):
    """Retry failed recipients only. A removed administrator loses pending delivery."""
    # The update broker also imports this module without aiogram installed.
    from aiogram.exceptions import TelegramAPIError

    pending = set(admins if pending is None else pending)
    warned = False
    for attempt in range(30):
        for admin in sorted(pending):
            ids = await asyncio.to_thread(configured_ids)
            if not ids:
                break
            allowed = managers(ids[0], ids)
            if admin in admins and admin in allowed:
                try:
                    await bot.send_message(admin, text, parse_mode="HTML")
                except (TelegramAPIError, OSError):
                    # Keep this recipient pending until the next permissions check.
                    continue
                except Exception as exc:
                    if not warned:
                        logging.getLogger(__name__).warning("Ошибка отправки отчёта об обновлении (%s)", type(exc).__name__)
                        warned = True
                    continue
            pending.discard(admin)
            if checkpoint:
                await asyncio.to_thread(checkpoint, sorted(pending))
        if not pending:
            return
        if attempt < 29:
            await asyncio.sleep(10)
    print("Не всем администраторам удалось отправить результат. Он доступен в меню.", flush=True)


async def report_pending(bot, admins):
    """Finish reports written by older versions without duplicating successful sends."""
    record = await asyncio.to_thread(read_json, status_path(STATUS_FILE))
    messages = {
        "ok": "✅ <b>AZ-Hub обновлён</b>, бот перезапущен. Клиенты и обфускация не менялись.",
        "fail": "❌ <b>Обновление AZ-Hub не удалось.</b> Лог: /var/log/az-awg-update.log",
    }
    text = messages.get(str(record.get("awg_upd")))
    if not text or record.get("awg_reported"):
        return
    pending = record.get("awg_pending")
    if not isinstance(pending, list) or not all(type(uid) is int for uid in pending):
        pending = None

    def checkpoint(remaining):
        current = read_json(status_path(STATUS_FILE))
        if current != record:
            return  # Do not overwrite another job's status.
        if remaining:
            record["awg_pending"] = remaining
        else:
            record.pop("awg_pending", None)
            record.update(awg_reported=True, awg_upd=None)
        write_json(status_path(STATUS_FILE), record)

    await notify_update(bot, admins, text, pending=pending, checkpoint=checkpoint)


async def update_worker(bot, admins, unit_active):
    save_update({"phase": "starting"})
    try:
        rc = await asyncio.to_thread(run_update)
    except (OSError, ValueError) as exc:
        print("Ошибка запуска обновления — " + type(exc).__name__, flush=True)
        rc = 1
    data = read_update()
    # A failed download or invalid argument can also exit with 2 or 3.
    # Require both the installer's explicit outcome and the corresponding exit code.
    if FINAL_CODES.get(str(data.get("phase"))) != rc:
        data["phase"] = "unknown"
        rc = 1
    save_update(data)
    await notify_update(bot, admins, update_text(data, unit_active))
    return rc


async def worker_main(bot, admins, unit_active):
    try:
        return await update_worker(bot, admins, unit_active)
    finally:
        await bot.session.close()


def upd_menu(owner=None):
    from bot_keyboard import back, kb
    return kb([
        [("🔎 Проверить обновления", "upd:check")],
        *([alert_button(owner)] if owner else []),
        [("📋 Обновить списки АнтиЗапрета", "upd:doall")],
        [("🛡 Безопасное обновление AZ-Hub", "upd:awg")],
        [("📋 Результат обновления", "upd:result")],
        back("menu:service"),
    ])


ACTIONS = {"upd:base", "upd:base-status", "azcfg:doall", "upd:menu", "upd:check", "upd:doall", "upd:result", "upd:awg", "updawg:go", "updawg:safe",
           "upd:channels", "upd:upstream", "upd:alerts:on", "upd:alerts:off"}


def check_versions(run, python, runner, base_only=False):
    args = [python, runner, "check-updates"]
    if base_only:
        args.append("--antizapret-only")
    return run(args, timeout=90)


def result_text(unit_active):
    return update_text(read_update(), unit_active)


_plans = {}


def preview_back(action):
    if action.startswith("upd:plan:"):
        return "upd:channels"
    return "menu:service" if action == "upd:menu" else "upd:menu"


def default_channel():
    url = INSTALL_SH_URL
    if not url.startswith(OFFICIAL) or not url.endswith("/install.sh"):
        return ""
    return url[len(OFFICIAL):-len("/install.sh")]


def discover(run, need_refs, target=None):
    branch = hub_update.channel(UPDATE_ROOT, default_channel())
    if not default_channel() or branch not in hub_update.CHANNELS or legacy_update_source():
        return None
    if not need_refs:
        return branch, None
    try:
        return branch, hub_update.discover(UPDATE_ROOT, branch, run, target)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, hub_update.HTTPException):
        return branch, None


async def preview(c, d, branch, data, *, owner, standalone, unit_active, run, show, is_admin, remote=None):
    from aiogram.types import InlineKeyboardButton
    from bot_keyboard import approval_hint, back, kb
    actor = c.message.chat.id
    nav = kb([back("upd:menu")])
    if d == "upd:channels":
        _plans.pop(actor, None)
        if actor != owner:
            return await show(c, "Канал выбирает владелец или суперадмин.", nav)
        return await show(c, f"Текущий канал · {branch}\nВыбранный канал сохранится после успешного обновления.",
                          kb([[("Стабильный · main", "upd:plan:main")],
                              [("Разработка · alpha", "upd:plan:alpha")], back("upd:menu")]))
    if d.startswith(("upd:review:", "upd:apply:")):
        current = _plans.get(actor)
        if not current or d != current[0] or time.monotonic() > current[1]:
            return await show(c, "Это подтверждение устарело. Откройте обновление заново.", nav)
        _, expiry, plan = _plans.pop(actor)
        if not is_admin(actor) or (actor != owner and plan["target"] != branch):
            return await show(c, "Недостаточно прав.", nav)
        if d.startswith("upd:review:"):
            apply = "upd:apply:" + secrets.token_hex(10)
            display = plan.get("display", plan["sha"][:12])
            origin = plan.pop("origin", "upd:menu")
            _plans[actor] = (apply, expiry, plan)
            return await show(c, f'Обновить AZ Hub из <b>{plan["target"]}</b> · <code>{display}</code>?\n\n'
                              "Сохраню оба архива и инструкцию на VPS. При ошибке запущу откат. "
                              "Бот перезапустится, возможен краткий перерыв связи. "
                              "Экземпляры OpenVPN без обработчика скорости перезапустятся. Подключения к ним прервутся."
                              + approval_hint(plan.get("approval")),
                              kb([[("✅ Подтвердить обновление", apply)], back(origin)]))
        if remote is not None:
            message = (await remote_call(actor, "apply", plan["target"], plan["ticket"]))["text"]
        else:
            message = await asyncio.to_thread(start_update, run, unit_active, plan)
        return await show(c, message, kb([[("📋 Результат обновления", "upd:result")], back("upd:menu")]))

    target = d.split(":")[-1] if d.startswith("upd:plan:") else branch
    if target not in hub_update.CHANNELS or (target != branch and actor != owner):
        return await show(c, "Канал недоступен.", nav)
    _plans.pop(actor, None)
    rows = []
    lines = ["🔄 <b>Обновление AZ Hub</b>"]
    try:
        info, heads, tags = data
        sha = heads[target]
        if not sha or info["branch"] != branch:
            raise ValueError
        if not is_admin(actor):
            return
        current = info["rev"]
        heading = "Последний релиз · " if target == "main" else "Доступно · "
        lines += ["", "Установлено · " + info["installed"], heading + info["available"] + " · " + target]
        if info.get("stable") == "newer":
            lines.append("Установленная сборка новее релиза. Обновлений нет.")
        same = bool(re.fullmatch("[a-f0-9]{7,40}", current) and sha.startswith(current) and target == branch)
        if same:
            lines.append("Версия AZ Hub актуальна.")
        lines += ["", "<b>Установленные компоненты</b>", *("✅ " + name for name in info["parts"])]
        url = "https://github.com/blindtechnique/az-hub/blob/" + sha + "/CHANGELOG.md"
        lines.append("")
        if target != branch:
            lines.append(f"⚠️ Смена канала {branch} → {target}. Версия может оказаться старше.")
            if info.get("warning"):
                lines.append(info["warning"])
        if target == "alpha":
            lines.append("Канал разработки может содержать ошибки.")
        lines.append("База AntiZapret останется без изменений.")
        if info.get("blocker"):
            lines.append("⛔ Переход недоступен. " + info["blocker"])
        elif (bool(remote.get("confirm")) if remote is not None else
              target != "main" or info.get("stable") in ("update", "switch")):
            token = "upd:review:" + secrets.token_hex(10)
            plan = dict(actor=actor, branch=branch, target=target, sha=sha,
                        fingerprint=info["fingerprint"], display=info["available"])
            if d.startswith("upd:plan:") or d == "upd:check":
                plan["origin"] = d
            if remote is not None:
                plan["ticket"] = remote["confirm"]
                plan["approval"] = remote.get("approval")
            _plans[actor] = (token, time.monotonic() + 180, plan)
            label = "Переустановить текущую версию" if same else "Обновить с резервной копией"
            rows.append([("🛡 " + label, token)])
        rows.append([InlineKeyboardButton(text="📋 Что нового", url=url)])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        lines.append("Не удалось подтвердить релиз main. Обновление недоступно." if target == "main"
                     else "Не удалось проверить версию или состав установки. Обновление не запущено.")
    refresh = d if d.startswith("upd:plan:") else "upd:check"
    rows.append([("🔎 Проверить обновления", refresh)])
    if actor == owner:
        channel = branch if branch == target else f"{branch} → {target}"
        rows.append([("⚙️ Канал обновлений · " + channel, "upd:channels")])
        rows.append(alert_button(owner, remote["alerts"] if remote is not None else None))
    rows.append([("📋 Результат обновления", "upd:result")])
    if not standalone:
        if remote is not None:
            rows.append([("🔄 Обновление AntiZapret", "upd:base")])
        rows.extend([[("🔎 Проверить код AntiZapret", "upd:upstream")],
                     [("📋 Обновить списки АнтиЗапрета", "upd:doall")]])
    rows.append(back(preview_back(d)))
    return await show(c, "\n".join(lines), kb(rows))


async def menu(c, d, *, show, run, unit_active, start_bg_unit, watch_unit, python, runner, doall, is_admin,
               owner=None, standalone=False):
    import bot_jobs
    from bot_keyboard import back, kb
    actor = c.message.chat.id
    if os.environ.get("AZ_HUB_BOT_ISOLATED") == "1":
        return await isolated_menu(c, d, show=show, is_admin=is_admin, standalone=standalone)
    if d != "azcfg:doall":
        if actor not in managers(owner, {owner, actor}) or not is_admin(actor):
            return await show(c, "Обновление доступно владельцу и суперадминам.", kb([back()]))
        owner = actor  # Use this manager's release preferences and confirmation.
    if d in ("upd:alerts:on", "upd:alerts:off"):
        actor = c.message.chat.id
        nav = kb([back("upd:menu")])
        if actor != owner or not is_admin(actor) or not current_manager(owner, {actor}):
            return await show(c, "Уведомления доступны владельцу и суперадминам.", nav)
        enabled = d == "upd:alerts:on"
        try:
            write_json(alert_path(owner), dict(alerts(owner), enabled=enabled))
        except OSError:
            return await show(c, "Не удалось сохранить настройку уведомлений.", nav)
        text = ("Буду сообщать о новых стабильных релизах main. Установка только по подтверждению."
                if enabled else "Уведомления о релизах main выключены.")
        return await show(c, text, kb([alert_button(owner), back("upd:menu")]))
    lists_back = "azcfg:menu" if d == "azcfg:doall" else "upd:menu"
    if d == "azcfg:doall":
        d = "upd:doall"
    if standalone and d in ("upd:doall", "upd:upstream"):
        return await show(c, "Действие недоступно.", kb([back()]))
    if d not in ("upd:doall", "upd:result", "upd:upstream"):
        need_refs = d != "upd:channels" and not d.startswith(("upd:review:", "upd:apply:"))
        if need_refs or d == "upd:channels":
            _plans.pop(actor, None)
        if need_refs:
            await show(c, "🔎 Проверяю версию AZ Hub и установленные компоненты…", kb([back(preview_back(d))]))
        target = d.split(":")[-1] if d.startswith("upd:plan:") else None
        result = await bot_jobs.shared_read(asyncio.to_thread, discover, run, need_refs, target)
        if result:
            return await preview(c, d, *result, owner=owner, standalone=standalone, unit_active=unit_active,
                                 run=run, show=show, is_admin=is_admin)
        if d.startswith(("upd:plan:", "upd:review:", "upd:apply:")) or d == "upd:channels" or standalone:
            return await show(c, "Проверьте источник обновления через SSH.", kb([back(preview_back(d))]))
    if d == "upd:menu":
        return await show(c, "🔄 <b>Обновление</b>", upd_menu(owner if c.message.chat.id == owner else None))

    if d in ("upd:check", "upd:upstream"):
        base_only = d == "upd:upstream"
        status = "Проверяю код AntiZapret…" if base_only else "Проверяю изменения кода на GitHub…"
        await show(c, "🔎 " + status, kb([back("upd:menu")]))
        rc, out, err = await bot_jobs.shared_read(
            asyncio.to_thread, check_versions, run, python, runner, base_only)
        try:
            ch = json.loads(out)
        except Exception:  # noqa: BLE001
            return await show(c, f"❌ Не удалось проверить: {html.escape((err or out)[:300])}",
                              kb([back("upd:menu")]))
        return await show(c, versions_text(ch, base_only), kb([back("upd:menu")]))

    # ── списки АнтиЗапрета (doall.sh) — быстро и безопасно
    if d == "upd:doall":
        logf = "/var/log/az-doall.log"
        rc, _, err = await asyncio.to_thread(start_bg_unit, "az-doall", ["bash", doall], logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err[:400])}", kb([back(lists_back)]))
        return await watch_unit(c, "az-doall", logf, "📋 <b>Обновление списков…</b>",
                                "✅ Списки обновлены (custom-хук обновил и правила слоя AmneziaWG).",
                                back_cb=lists_back)

    if d == "upd:result":
        return await show(c, await asyncio.to_thread(result_text, unit_active),
                          kb([[("🔄 Обновить статус", "upd:result")], back("upd:menu")]))
    if d in ("upd:awg", "updawg:go", "updawg:safe") and await asyncio.to_thread(legacy_update_source):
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
        if not is_admin(c.message.chat.id):
            return
        message = await asyncio.to_thread(start_update, run, unit_active)
        return await show(c, message, kb([[("📋 Результат обновления", "upd:result")], back("upd:menu")]))


def versions_text(ch, base_only):
    az, lay = ch.get("antizapret", {}), ch.get("layer", {})

    if base_only:
        lines = az.get("lines") or ["Не удалось сверить ревизию. Повторите проверку позже."]
        return "🔎 <b>Код AntiZapret</b>\n\n" + html.escape("\n".join(lines))

    def _line(name, info, action):
        if not info.get("remote"):
            return f"• {name} — не удалось получить версию с GitHub"
        if not info.get("known"):
            reason = "локальная сборка" if info.get("local", "").startswith("local-") else "исходная версия неизвестна"
            return f"• {name} — {reason}, сравнение недоступно"
        if info.get("changed"):
            return f"• {name}: 🟢 версия отличается → {action}"
        return f"• {name}: ✅ актуально, обновлять не обязательно"

    lines = [_line("AZ-Hub · " + html.escape(lay.get("branch", "alpha")), lay, "«Безопасное обновление AZ-Hub»")]
    lines.extend(["", "<b>Код AntiZapret</b>", html.escape("\n".join(az.get("lines") or ["Проверка недоступна."]))])
    return "🔎 <b>Проверка обновлений</b>\n\n" + "\n".join(lines)


def exchange(uid, op, value="", token=""):
    import registry_reader
    return registry_reader.exchange("/run/az-hub-bot-ipc/updates.sock",
                                    dict(actor=uid, op=op, value=value, token=token), 135)


async def remote_call(uid, op, value="", token=""):
    import bot_admins
    if bot_admins.request_actor() != uid:
        raise PermissionError
    result = await asyncio.to_thread(exchange, uid, op, value, token)
    if bot_admins.request_actor() != uid:
        raise PermissionError
    return result


async def isolated_menu(c, d, *, show, is_admin, standalone):
    from bot_keyboard import approval_hint, back, kb
    uid = c.message.chat.id
    if uid != c.from_user.id or not is_admin(uid):
        return
    nav = kb([back("upd:menu")])
    args = dict(owner=uid, standalone=standalone, unit_active=None, run=None, show=show, is_admin=is_admin)
    try:
        if d in ("upd:base", "upd:base-status") or d.startswith("upd:base-go:"):
            if standalone:
                return await show(c, "База AntiZapret не установлена.", nav)
            rows = []
            if d == "upd:base":
                result = await remote_call(uid, "base-plan")
                if result.get("confirm"):
                    token = base64.urlsafe_b64encode(bytes.fromhex(result["confirm"])).decode().rstrip("=")
                    rows.append([("Подтвердить обновление с копией", "upd:base-go:" + token)])
            elif d == "upd:base-status":
                result = await remote_call(uid, "base-status")
            else:
                token = base64.b64decode(d.split(":")[-1]+"=", altchars=b"-_", validate=True).hex()
                result = await remote_call(uid, "base-apply", token=token)
            rows.extend([[("Результат AntiZapret", "upd:base-status")],
                         back("upd:menu" if d == "upd:base" else "upd:base")])
            return await show(c, html.escape(result["text"]) + approval_hint(result.get("approval")), kb(rows))
        if d == "upd:result":
            result = await remote_call(uid, "result")
            return await show(c, result["text"], kb([[("🔄 Обновить статус", d)], back("upd:menu")]))
        if d == "upd:upstream":
            await show(c, "🔎 Проверяю код AntiZapret…", nav)
            result = await remote_call(uid, "upstream")
            return await show(c, result["text"], nav)
        if d in ("upd:alerts:on", "upd:alerts:off"):
            result = await remote_call(uid, "alerts", d.split(":")[-1])
            text = ("Буду сообщать о новых стабильных релизах main. Установка только по подтверждению."
                    if result["enabled"] else "Уведомления о релизах main выключены.")
            return await show(c, text, kb([alert_button(uid, result["enabled"]), back("upd:menu")]))
        if d == "upd:channels":
            _plans.pop(uid, None)
            remote = await remote_call(uid, "channels")
            return await preview(c, d, remote["branch"], None, remote=remote, **args)
        if d.startswith(("upd:review:", "upd:apply:")):
            current = _plans.get(uid)
            if not current or not current[2].get("ticket"):
                return await show(c, "Это подтверждение устарело. Откройте обновление заново.", nav)
            return await preview(c, d, current[2]["branch"], None, remote={}, **args)
        # Old one-click confirmations reopen a fresh plan, never install blindly.
        target = d.split(":")[-1] if d.startswith("upd:plan:") else ""
        _plans.pop(uid, None)
        await show(c, "🔎 Проверяю версию AZ Hub и установленные компоненты…", kb([back(preview_back(d))]))
        remote = await remote_call(uid, "menu", target)
        branch = remote["branch"]
        if remote.get("mirror"):
            key = "upd:review:" + secrets.token_hex(10)
            _plans[uid] = (key, time.monotonic()+180, dict(target=branch, branch=branch, ticket=remote["confirm"],
                                                           approval=remote.get("approval"), sha="", display="зеркало установки"))
            return await show(c, "🔄 <b>Обновление AZ Hub</b>\nИспользуется настроенное зеркало установки.",
                              kb([[("🛡 Безопасное обновление AZ-Hub", key)], alert_button(uid, remote["alerts"]),
                                  [("📋 Результат обновления", "upd:result")],
                                  *([] if standalone else [[("🔄 Обновление AntiZapret", "upd:base")],
                                                            [("🔎 Проверить код AntiZapret", "upd:upstream")],
                                                            [("📋 Обновить списки АнтиЗапрета", "upd:doall")]]),
                                  back("menu:service")]))
        return await preview(c, d, branch, remote.get("data"), remote=remote, **args)
    except (OSError, ValueError, KeyError):
        return await show(c, "Действие не подтверждено. Проверьте права и результат обновления.",
                          kb([[("📋 Результат обновления", "upd:result")], back(preview_back(d))]))


async def deliver_remote(bot, admins, uid, release=False):
    from aiogram.types import InlineKeyboardButton
    from bot_keyboard import kb
    if uid not in admins:
        return
    result = await asyncio.to_thread(exchange, uid, "release" if release else "pending")
    if not result or uid not in admins:
        return
    if release:
        tag = result["tag"]
        url = f"https://github.com/blindtechnique/az-hub/releases/tag/{tag}"
        await bot.send_message(uid, f"🔔 Вышла стабильная версия AZ Hub {tag} · main",
                               reply_markup=kb([[InlineKeyboardButton(text="Что нового", url=url)],
                                                [("🔄 Обновление", "upd:menu")]]))
    else:
        await bot.send_message(uid, result["text"], parse_mode="HTML")
    await asyncio.to_thread(exchange, uid, "seen" if release else "ack", "", result["token"])


async def deliver_base_release(bot, admins, uid):
    from bot_keyboard import kb
    if uid not in admins:
        return
    result = await asyncio.to_thread(exchange, uid, "base-release")
    if result and uid in admins:
        action = ("🔄 Обновление AntiZapret", "upd:base") if result["ready"] else ("🔎 Проверить код AntiZapret", "upd:upstream")
        await bot.send_message(uid, result["text"], reply_markup=kb([[action]]))
        await asyncio.to_thread(exchange, uid, "base-seen", "", result["token"])


async def isolated_reports(bot, admins, owner):
    import registry_reader
    next_release = time.monotonic()+45
    while True:
        try:
            with registry_reader.reading_as(owner):
                meta = await registry_reader.snapshot("features")
            managers_now = {owner}
            if meta.get("role_owner") == owner:
                managers_now.update(meta.get("delegates", []))
            check = time.monotonic() >= next_release
            if check:
                next_release = time.monotonic()+6*3600
            for uid in sorted(managers_now.intersection(admins)):
                for release in ([False, True] if check else [False]):
                    if not release and not meta.get("update_pending"):
                        continue
                    try:
                        await deliver_remote(bot, admins, uid, release)
                    except Exception as exc:
                        print("Отчёт об обновлении", type(exc).__name__, file=sys.stderr)
                if check and not meta.get("standalone"):
                    try:
                        await deliver_base_release(bot, admins, uid)
                    except Exception as exc:
                        print("Версия AntiZapret", type(exc).__name__, file=sys.stderr)
        except (OSError, ValueError):
            pass
        await asyncio.sleep(15)
