"""AZ Hub safe updates, detached worker and delivery of restart reports."""
import asyncio
import base64
import html
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

from aiogram.types import InlineKeyboardButton
from bot_keyboard import back, kb
import bot_jobs
import hub_update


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
STEPS = {"busy": "Другая операция с компонентами ещё выполняется.",
         "checkout": "Проверьте доступ к GitHub, канал и права администратора.",
         "backup": "Не удалось подготовить копию или изменились параметры установки.",
         "vless": "Проверьте VLESS и поддерживаемую версию Xray.",
         "web": "Проверьте страницу подключения и публичную главную.",
         "tools": "Проверьте журнал обновления AWG и общих инструментов."}


def write_json(path, data):
    with tempfile.NamedTemporaryFile("w", dir=Path(path).parent, delete=False) as f:
        json.dump(data, f)
    try:
        os.replace(f.name, path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def save_update(data):
    write_json(UPDATE_STATUS, dict(data, time=int(time.time())))


def read_json(path):
    try:
        data = json.loads(Path(path).read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def read_update():
    return read_json(UPDATE_STATUS)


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
        lines.append(time.strftime("%d.%m.%Y %H:%M:%S UTC", time.gmtime(stamp)))
    if data.get("backup"):
        lines.append("Резервная копия на VPS\n<code>" + html.escape(str(data["backup"])) + "</code>")
    lines.append("Журнал на VPS\n<code>" + UPDATE_LOG + "</code>")
    return "\n\n".join(lines)


def start_update(run, unit_active, plan=None):
    # A separate service keeps the running Python process alive when the bot
    # is replaced or rolled back. systemd also rejects concurrent starts.
    if not (UPDATE_ROOT / "bot.env").is_file():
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
    rc, _, _ = run(["systemd-run", "--collect", "--unit=" + UPDATE_UNIT, *extra,
                    "-p", "Type=exec", "-p", f"EnvironmentFile={UPDATE_ROOT}/bot.env",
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


def run_update():
    # Credentials are read by systemd, never passed on the command line or to git.
    env = {k: v for k, v in os.environ.items() if k not in ("AWG_BOT_TOKEN", "AWG_BOT_ADMINS")}
    env["AWG_UPDATE_RESULT"] = UPDATE_STATUS

    def execute(args):
        return subprocess.run(args, stdin=subprocess.DEVNULL, env=env).returncode

    if legacy_update_source():
        raise ValueError("Обновление указывает на старый проект az-awg2. Обновите AZ-Hub через SSH.")
    if encoded := env.pop("AZ_HUB_UPDATE_PLAN", ""):
        plan = json.loads(base64.urlsafe_b64decode(encoded))
        env.pop("AWG_UPDATE_RESULT", None)
        env["GIT_TERMINAL_PROMPT"] = "0"
        return execute(["/usr/bin/python3", "-IB", str(Path(__file__).with_name("update_install.py")),
                        json.dumps(plan), UPDATE_STATUS])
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
    # The detached process cannot observe the polling process's in-memory set.
    try:
        text = (UPDATE_ROOT / "bot.env").read_text()
    except (OSError, UnicodeError):
        return None
    ids = re.findall(r"""(?m)^AWG_BOT_ADMINS=(['"]?)([0-9, ]+)\1$""", text)
    if len(ids) != 1:
        return None
    return [int(uid) for uid in ids[0][1].split(",") if uid.strip().isdigit()]


def configured_admins():
    ids = configured_ids()
    return set(ids) if ids is not None else None


def managers(owner, admins):
    return hub_update.managers(UPDATE_ROOT, owner, admins)


def configured_managers():
    ids = configured_ids()
    return managers(ids[0], ids) if ids else set()


def current_manager(uid, admins):
    return uid in admins and uid in configured_managers()


def alert_path(uid):
    ids = configured_ids()
    if not ids or uid != ids[0]:
        return UPDATE_ROOT / f".release-alerts-{uid}.json"
    return UPDATE_ROOT / ".release-alerts.json"


def alerts(owner):
    data = read_json(alert_path(owner))
    return data if data.get("owner") == owner else {"owner": owner, "enabled": True}


def alert_button(owner):
    if alerts(owner).get("enabled"):
        return [("🔔 Релизы main · уведомления включены", "upd:alerts:off")]
    return [("🔕 Релизы main · уведомления выключены", "upd:alerts:on")]


def current_owner(owner, admins):
    return bool(owner and owner in admins and (configured_ids() or [])[:1] == [owner])


async def check_release(bot, admins, owner):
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
    rev = hub_update.read(UPDATE_ROOT / (".layer-rev" if hub_update.AWG.exists() else ".hub-rev"))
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
    pending = set(admins if pending is None else pending)
    for attempt in range(30):
        for admin in sorted(pending):
            ids = await asyncio.to_thread(configured_ids)
            if not ids:
                break
            allowed = managers(ids[0], ids)
            if admin in admins and admin in allowed:
                try:
                    await bot.send_message(admin, text, parse_mode="HTML")
                except Exception:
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
    record = await asyncio.to_thread(read_json, STATUS_FILE)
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
        current = read_json(STATUS_FILE)
        if current != record:
            return  # Do not overwrite another job's status.
        if remaining:
            record["awg_pending"] = remaining
        else:
            record.pop("awg_pending", None)
            record.update(awg_reported=True, awg_upd=None)
        write_json(STATUS_FILE, record)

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
    return kb([
        [("🔎 Проверить обновления", "upd:check")],
        *([alert_button(owner)] if owner else []),
        [("📋 Обновить списки АнтиЗапрета", "upd:doall")],
        [("🛡 Безопасное обновление AZ-Hub", "upd:awg")],
        [("📋 Результат обновления", "upd:result")],
        back(),
    ])


ACTIONS = {"azcfg:doall", "upd:menu", "upd:check", "upd:doall", "upd:result", "upd:awg", "updawg:go", "updawg:safe",
           "upd:channels", "upd:upstream", "upd:alerts:on", "upd:alerts:off"}


def check_versions(run, python, runner, base_only=False):
    args = [python, runner, "check-updates"]
    if base_only:
        args.append("--antizapret-only")
    return run(args, timeout=90)


def result_text(unit_active):
    return update_text(read_update(), unit_active)


_plans = {}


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
        info = hub_update.inventory(UPDATE_ROOT, branch)
        heads, tags = hub_update.refs(run)
        target = target or branch
        if target == "main":
            tag, sha, info["stable"] = hub_update.stable_target(info["rev"], switching=branch != "main")
            heads["main"] = sha
            tags[sha] = tag[1:]
        sha = heads.get(target)
        if sha:
            current = info["rev"]
            same = target == branch and bool(re.fullmatch("[a-f0-9]{7,40}", current)) and sha.startswith(current)
            available = hub_update.display_version(sha, tags, target)
            installed = available if same else hub_update.display_version(current, tags, branch)
            if not same and installed == available and available.endswith(" UTC"):
                installed += " · " + current[:7]
                available += " · " + sha[:7]
            if info.get("stable") == "newer":
                installed = "сборка после " + available
            info.update(installed=installed, available=available)
        return branch, (info, heads, tags)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, hub_update.HTTPException):
        return branch, None


async def preview(c, d, branch, data, *, owner, standalone, unit_active, run, show, is_admin):
    actor = c.message.chat.id
    nav = kb([back("upd:menu")])
    if d == "upd:channels":
        _plans.pop(actor, None)
        if actor != owner:
            return await show(c, "Канал выбирает владелец или суперадмин.", nav)
        return await show(c, "Выберите канал. Он сохранится только после успешного обновления.",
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
            _plans[actor] = (apply, expiry, plan)
            return await show(c, f'Обновить AZ Hub из <b>{plan["target"]}</b> · <code>{display}</code>?\n\n'
                              "Сохраню оба архива и инструкцию на VPS. При ошибке запущу откат. "
                              "Бот перезапустится, возможен краткий перерыв связи.",
                              kb([[("✅ Подтвердить обновление", apply)], back("upd:menu")]))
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
        if target == "alpha":
            lines.append("Канал разработки может содержать ошибки.")
        lines.append("База AntiZapret останется без изменений.")
        if target != "main" or info.get("stable") in ("update", "switch"):
            token = "upd:review:" + secrets.token_hex(10)
            _plans[actor] = (token, time.monotonic() + 180,
                             dict(actor=actor, branch=branch, target=target, sha=sha,
                                  fingerprint=info["fingerprint"], display=info["available"]))
            label = "Переустановить текущую версию" if same else "Обновить с резервной копией"
            rows.append([("🛡 " + label, token)])
        rows.append([InlineKeyboardButton(text="📋 Что нового", url=url)])
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        lines.append("Не удалось подтвердить релиз main. Обновление недоступно." if target == "main"
                     else "Не удалось проверить версию или состав установки. Обновление не запущено.")
    rows.append([("🔎 Проверить обновления", "upd:check")])
    if actor == owner:
        rows.append([("⚙️ Канал обновлений · " + branch, "upd:channels")])
        rows.append(alert_button(owner))
    rows.append([("📋 Результат обновления", "upd:result")])
    if not standalone:
        rows.extend([[("Проверить код AntiZapret", "upd:upstream")],
                     [("📋 Обновить списки АнтиЗапрета", "upd:doall")]])
    rows.append(back() if d == "upd:menu" else back("upd:menu"))
    return await show(c, "\n".join(lines), kb(rows))


async def menu(c, d, *, show, run, unit_active, start_bg_unit, watch_unit, python, runner, doall, is_admin,
               owner=None, standalone=False):
    actor = c.message.chat.id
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
        if need_refs:
            await show(c, "🔎 Проверяю версию AZ Hub и установленные компоненты…", kb([back("upd:menu")]))
        target = d.split(":")[-1] if d.startswith("upd:plan:") else None
        result = await bot_jobs.shared_read(asyncio.to_thread, discover, run, need_refs, target)
        if result:
            return await preview(c, d, *result, owner=owner, standalone=standalone, unit_active=unit_active,
                                 run=run, show=show, is_admin=is_admin)
        if d.startswith(("upd:plan:", "upd:review:", "upd:apply:")) or d == "upd:channels" or standalone:
            return await show(c, "Проверьте источник обновления через SSH.", kb([back()]))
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

        heading = "Код AntiZapret" if base_only else "Проверка обновлений (код, не списки)"
        lines = [_line("AntiZapret", az, "обнови из терминала (см. ниже)")]
        if not base_only:
            lines.append(_line("AZ-Hub · " + html.escape(lay.get("branch", "alpha")), lay, "«Безопасное обновление AZ-Hub»"))
        txt = (f"🔎 <b>{heading}</b>\n\n" + "\n".join(lines) + "\n\n"
               "Полное обновление AntiZapret делается штатной командой в терминале "
               "сервера:\n<code>bash &lt;(wget -qO- --no-hsts --inet4-only "
               "https://raw.githubusercontent.com/GubernievS/AntiZapret-VPN/main/"
               "setup.sh)</code>\n\n"
               "Списки блокировок — отдельной кнопкой «Обновить списки».")
        return await show(c, txt, kb([back("upd:menu")]))

    # ── списки АнтиЗапрета (doall.sh) — быстро и безопасно
    if d == "upd:doall":
        logf = "/var/log/az-doall.log"
        rc, _, err = await asyncio.to_thread(start_bg_unit, "az-doall", ["bash", doall], logf)
        if rc != 0:
            return await show(c, f"❌ {html.escape(err)[:400]}", kb([back(lists_back)]))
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
