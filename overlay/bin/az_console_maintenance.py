"""Root console inside components.pyz. Keep the bot's authorization boundary separate."""
import json
import os
from pathlib import Path
import re
import subprocess as sp
import time

import az_console as ui
import az_console_info as info
import hub_update as hub
import update_install as installer
import update_recovery as recovery

BUNDLE = hub.DEST / "components.pyz"
STATUS = hub.state_dir(hub.DEST) / ".console-update.json"
UNIT = "az-awg-update"
PHASE = {"speed": "Ограничитель скорости OpenVPN не настроен. Проверьте az-hub --ovpn-speed status.",
         "page_check": "Проверьте установку страницы подключения и запуск az-hub-page.socket.",
         "checkout": "Проверка версии", "backup": "Создание резервных копий",
         "vless": "Обновление VLESS", "web": "Обновление страницы",
         "tools": "Обновление инструментов", "ok": "Обновление завершено",
         "aborted": "Установка остановлена", "recovering": "Восстановление",
         "rolled_back": "Выполнен откат", "recovery_failed": "Требуется проверка восстановления",
         "busy": "Идёт другая операция"}
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def git(args, timeout):
    result = sp.run(args, timeout=timeout, capture_output=True, text=True, stdin=sp.DEVNULL,
                    env={"PATH": PATH, "GIT_TERMINAL_PROMPT": "0"})
    return result.returncode, result.stdout, result.stderr


def plan_update(target):
    branch = hub.channel(hub.DEST, "")
    if branch not in hub.CHANNELS or target not in hub.CHANNELS:
        raise ValueError("Проверьте канал установки. Поддерживаются main и alpha.")
    try:
        version, heads, _ = hub.discover(hub.DEST, branch, git, target)
        sha = heads[target]
        if not sha or not re.fullmatch("[a-f0-9]{40}", sha):
            raise ValueError
    except (OSError, sp.SubprocessError, KeyError, TypeError, AttributeError, hub.HTTPException, ValueError):
        raise ValueError("Не удалось подтвердить версию и состав установки. Проверьте доступ к GitHub.") from None
    bot = installer.BOT_UNIT.is_file()
    parts = version["parts"][:]
    if not bot:
        parts[-1] = "Инструменты консоли"
    lines = [f"Установлено · {version['installed']} · {branch}",
             f"Цель · {version['available']} · {target}", *parts]
    if version.get("blocker"):
        return None, lines + ["Переход недоступен. " + version["blocker"]]
    if version.get("stable") == "newer":
        return None, lines + ["Установленная сборка новее последнего релиза."]
    if branch == target and re.fullmatch("[a-f0-9]{7,40}", version["rev"]) and sha.startswith(version["rev"]):
        return None, lines + ["Уже установлена актуальная версия."]
    if branch != target:
        lines.append(version.get("warning", "Смена канала может вернуть более старую версию и прежнее меню."))
    if target == "alpha":
        lines.append("alpha — канал разработки.")
    lines += ["До установки будут проверены оба архива и restore.txt.",
              "Возможен короткий перерыв связи. База AntiZapret сохранится.",
              "Экземпляры OpenVPN без обработчика скорости перезапустятся. Подключения к ним прервутся."]
    return dict(branch=branch, target=target, sha=sha, bot=bot, issued=int(time.time()),
                fingerprint=version["fingerprint"], display=version["available"]), lines


def worker(plan):
    if (os.geteuid() or not 0 <= time.time() - plan["issued"] <= 150
            or plan["branch"] != hub.channel(hub.DEST, "")
            or plan["target"] not in hub.CHANNELS):
        raise ValueError("План устарел. Повторите проверку.")
    return installer.main(installer.ConsolePlan(plan), STATUS)


def result(expected=None):
    if not STATUS.exists():
        return "Запусков из консоли ещё не было."
    data = json.loads(STATUS.read_bytes())
    if expected and (data.get("sha") != expected["sha"] or data.get("time", 0) < expected["issued"]):
        return "Не удалось подтвердить результат запуска."
    phase = data.get("phase")
    state = PHASE.get(phase, "Неизвестный результат")
    if phase in ("checkout", "backup", "vless", "web", "tools", "recovering"):
        if not recovery.pending() and sp.run(["systemctl", "is-active", "--quiet", UNIT]).returncode:
            state = "Операция прервана. Проверьте журнал."
    lines = [state, time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(data["time"])),
             f"{data['target']} · {data.get('display') or data['sha'][:12]}"]
    if data.get("step"):
        lines.append(PHASE.get(data["step"], "Проверьте журнал"))
    if data.get("backup"):
        lines.append("Копия · " + data["backup"])
    return "\n".join(map(ui.clean, lines))


def launch(plan):
    print("  Выполняется обновление. При разрыве SSH проверьте результат через az-hub.", flush=True)
    job = sp.run(["systemd-run", "--quiet", "--wait", "--collect", "--unit=" + UNIT,
                  "-p", "Type=exec", *hub.job_properties("update"), "--", "/usr/bin/python3", "-IB",
                  BUNDLE, "maintenance", "apply", json.dumps(plan)], stdin=sp.DEVNULL)
    if job.returncode:
        print("  Ошибка запуска или установки. Проверьте журнал и результат обновления.")
    print(result(plan))
    print("  Журнал · journalctl -u az-awg-update\n  Для нового сеанса выполните az-hub.")
    return 10


STOCK_SETUP = Path("/root/antizapret/setup")


def updates():
    pos = 1
    while True:
        branch = hub.channel(hub.DEST, "")
        rows = ["Проверить обновления", "Выбрать канал", "Результат обновления"]
        if STOCK_SETUP.is_file():
            rows.extend(["Проверить код AntiZapret", "Обновление AntiZapret"])
        pos = ui.choose("Обновление AZ Hub", rows,
                        info.version(Path("/")), default=pos)
        if not pos:
            return
        if pos == 5 and len(rows) == 5:
            import az_base_update as base
            stamp, lines = base.plan(Path("/"))
            action = ui.choose("Обновление AntiZapret", ["Результат обновления"] +
                               (["Установить с резервной копией"] if stamp else []), "\n".join(lines))
            if action == 2 and stamp and ui.approve("Обновить AntiZapret?", lines):
                print("  Выполняется обновление. При обрыве SSH откройте результат повторно.", flush=True)
                if base.launch(stamp, wait=True):
                    print("  Проверьте журнал az-hub-base-update.")
                action = 1
            if action == 1:
                ui.choose("Результат AntiZapret", [], base.status(Path("/")))
            continue
        if pos == 4 and len(rows) >= 4:
            import az_setup_runner
            print("  Проверяю код AntiZapret…", flush=True)
            data = az_setup_runner.review_base()
            ui.choose("Код AntiZapret", [], "\n".join(az_setup_runner.review_lines(data)))
            continue
        if pos == 3:
            print(result(), "\n  Журнал · journalctl -u az-awg-update")
            input("  Enter  ·  Назад ")
            continue
        target = branch
        if pos == 2:
            index = ui.choose("Канал обновлений", ["main · только стабильные релизы", "alpha · разработка"],
                              f"Текущий канал · {branch}\nКанал изменится после успешной установки.", default=0)
            if not index:
                continue
            target = hub.CHANNELS[index - 1]
        print("  Проверяю версию и состав установки…", flush=True)
        plan, lines = plan_update(target)
        if not plan:
            ui.choose("Версии", [], "\n".join(lines))
        elif plan["bot"] and sp.run(["systemctl", "is-active", "--quiet", "awg-bot"]).returncode:
            raise ValueError("Установленный бот остановлен. Перед обновлением запустите awg-bot.")
        elif ui.approve("Установить с резервной копией?", lines):
            return launch(plan)


def main(args):
    if os.geteuid():
        raise SystemExit("Нужен root")
    try:
        if args == ["base-backup"]:
            try:
                print(installer.backup(Path(__file__).resolve().parents[2]))
            except sp.CalledProcessError as exc:
                # Preserve the backup writer's contention signal across components.pyz.
                if exc.returncode == os.EX_TEMPFAIL:
                    return os.EX_TEMPFAIL
                raise
            return 0
        if args == ["update"]:
            return updates()
        if args == ["restore"]:
            from az_console_restore import restore_menu
            return restore_menu()
        if len(args) == 2 and args[0] == "apply":
            return worker(json.loads(args[1]))
        raise ValueError("Неизвестная операция")
    except (KeyboardInterrupt, EOFError):
        return 1 if args[:1] == ["apply"] else 0
    except ui.ERRORS as exc:
        print(ui.paint(ui.message(exc), "31"))
        if args[:1] in (["apply"], ["base-backup"]):
            return 1
        input("  Enter  ·  Назад ")
