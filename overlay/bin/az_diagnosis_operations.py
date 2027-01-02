"""Read existing local checkpoints. Only fixed labels may leave the server."""
import fcntl
import os
from pathlib import Path
import stat
import time

import az_diagnosis_net as net

RECOVERY = "var/lib/az-hub/recovery/state.json"
UPDATE = "var/lib/az-hub/update/pending.json"
BASE = "var/lib/az-hub-base-update/pending.json"
AWG = "var/lib/az-awg2-update/pending.json"
FIX = "var/lib/az-hub/components/doctor-pending.json"
RESUME = "bash /var/lib/az-hub/recovery/project/install.sh --recover"
RESTORE = {"base": "подготовка базы", "installing": "установка AntiZapret", "reboot": "перезагрузка",
           "components": "установка компонентов", "migrate": "возврат данных", "finish": "проверка и запуск статистики"}
PHASE = {"starting": "подготовка", "checkout": "загрузка", "backup": "резервная копия",
         "vless": "обновление VLESS", "web": "страница подключения", "tools": "программы и бот",
         "page_check": "проверка страницы", "updating": "установка", "checking": "проверка",
         "recovering": "откат", "recovery_failed": "откат не подтверждён", "rolled_back": "откат завершён",
         "aborted": "остановлено", "ok": "завершено"}
FINISHED = {"ok", "rolled_back", "aborted"}
BASE_STEPS = {"Подготовка обновления…", "Проверка файлов AntiZapret…", "Создание резервных копий…",
              "Проверка настроек перед применением…", "Установка обновления AntiZapret…"}
OTHER = {
    "etc/amnezia/amneziawg/.restore-in-progress":
        "AWG · восстановление из копии. Проверьте копию и исходный журнал восстановления по SSH.",
    "etc/amnezia/amneziawg/.migrate-in-progress":
        "AWG · перенос. Сверьте исходные профили и каталог назначения перед продолжением.",
    "etc/antizapret-vless/pending.json":
        "VLESS · смена настроек. Проверьте az-vless-sync.timer и журнал az-vless-sync.service.",
    "var/lib/az-hub/components/whatsapp-pending.json":
        "Звонки WhatsApp · дождитесь автоматического отката. При отказе проверьте службы. "
        "Только для этого компонента по SSH\npython3 -IB /opt/antizapret-awg/az_calls.py --recover",
    "var/lib/az-hub/components/mt-users.pending":
        "MTProxyL · сверьте состояние компонента и его пользователей до новой операции.",
    "var/backups/az-hub/.uninstall-pending":
        "Удаление AZ Hub · при остановке проверьте журнал. Для возврата из той же версии проекта по SSH\n"
        "bash install.sh --uninstall --rollback",
}


def exists(root, rel):
    try:
        (root / rel).lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def blocked(root):
    return (any(exists(root, path) for path in (RECOVERY, UPDATE, BASE, AWG, *OTHER))
            or busy(root, "az-hub-recover") is not False
            or busy(root, "az-hub-backup") is not False or component_status(root)[1])


def component_status(root):
    record = net.data(root, "var/lib/az-hub/components/result.json")
    if record.get("state") != "running":
        return "", False
    message = record.get("message")
    stage = "проверка плана" if message == "Повторная проверка плана" else "установка"
    for title in ("AmneziaWG 2.0", "AmneziaWG 3.1", "VLESS Reality", "Страница подключения", "Заглушка"):
        if message == "Устанавливается " + title:
            stage += " · " + title
            break
    status = net.route.command(root, "systemctl", "show", "-p", "ActiveState", "--value", "az-hub-component.service")
    state = status.stdout.strip() if status and not status.returncode else ""
    if state in ("inactive", "failed"):
        return "Компоненты · " + stage + ". Установщик остановлен. Сверьте результат в «Компонентах».", False
    return "Компоненты · " + stage + ". Дождитесь результата и обновите отчёт.", True


LOCKS = (("az-hub-recover", "Мастер восстановления"), ("az-hub-backup", "Архивы"),
         ("az-hub-components", "Обновление или изменение компонентов"), ("whatsapp", "Звонки WhatsApp"))


def busy(root, name):
    # Inspect an existing lock without creating a file or waiting for the writer.
    path = (root / "var/lib/az-hub/components/whatsapp.lock" if name == "whatsapp"
            else root / "run" / (name + ".lock"))
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return False
        finally:
            os.close(fd)
    except FileNotFoundError:
        return False
    except BlockingIOError:
        return True
    except OSError:
        return None


def recovery(root, active):
    state = net.data(root, RECOVERY)
    phase = state.get("phase")
    if type(phase) is not str or phase not in RESTORE:
        return "Восстановление · этап неизвестен. Сохраните журнал и проверьте состояние по SSH."
    index = list(RESTORE).index(phase) + 1
    text = f"Восстановление · {index}/{len(RESTORE)} · {RESTORE[phase]}."
    if active is not False:
        return text + " Дождитесь завершения мастера. Не повторяйте запуск."
    if state.get("applying") is not False and "applying" in state:
        return text + " Результат применения данных неизвестен. Не запускайте повторно. Сверьте журнал и страховочную копию вручную."
    if phase == "reboot":
        boot = net.read(root, "proc/sys/kernel/random/boot_id", 64).strip()
        if not boot or not state.get("boot"):
            return text + " Проверьте, завершилась ли перезагрузка."
        if boot == state["boot"]:
            return text + " Проверьте SSH во втором окне. Запланируйте ручную перезагрузку и вернитесь к мастеру."
    if phase == "components" and state.get("running"):
        text += " Сначала сверьте результат последнего шага вручную."
    return text + " Проверьте базу и SSH. Продолжение в консоли\n" + RESUME


def latest(root):
    candidates = []
    for folder in ("var/lib/az-hub/state", "opt/antizapret-awg"):
        for name in (".console-update.json", "az-update-status.json.safe", "az-update-status.json"):
            state = net.data(root, folder + "/" + name)
            stamp = state.get("time")
            phase = state.get("phase")
            if type(stamp) is int and 0 < stamp <= time.time() + 300 and type(phase) is str and phase in PHASE:
                candidates.append((stamp, phase))
    return max(candidates, default=(0, ""))


def telegram_resume(root, actor):
    if type(actor) is not int or not 0 < actor < 2**52:
        return "", False
    # Show the second step only to the same manager. Do not list other chats.
    archive = f"var/backups/az-hub/.resume-{actor}.tar.gz"
    path = root / archive
    try:
        if not path.is_file() or path.resolve() != path.absolute():
            return "", False
    except (OSError, RuntimeError):
        return "", False
    previous = net.read(root, Path(archive).with_suffix(".boot"), 64).strip()
    current = net.read(root, "proc/sys/kernel/random/boot_id", 64).strip()
    if not previous or not current or previous == current:
        return "Два архива · 1/2. Проверьте az-hub-stock-restore.service и перезагрузку базы.", False
    return "Два архива · 2/2. Сначала проверьте AntiZapret. Затем откройте «Восстановить → Продолжить AZ-Hub».", True


def report(root, actor=None):
    rows = ["Операции и восстановление", "По журналам этого сервера. Настройки не изменяются."]
    items = []
    for lock, label in LOCKS:
        status = busy(root, lock)
        if status is True:
            items.append(label + " · операция выполняется. Дождитесь результата и обновите отчёт.")
        elif status is None:
            items.append(label + " · не удалось проверить блокировку. Сверьте состояние службы.")
    active = bool(items)
    stamp, phase = latest(root)
    component, installing = component_status(root)
    if component:
        items.append(component)
    active = active or installing
    if exists(root, RECOVERY):
        items.append(recovery(root, active))
    if exists(root, AWG):
        items.append("AWG · незавершённое обновление. Сначала проверьте az-awg2-recover.service." +
                     ("" if active else " После остановки и сверки журнала по SSH\naz-awg2-update --recover"))
    if exists(root, UPDATE):
        step = net.data(root, UPDATE).get("step")
        label = PHASE.get(step, "этап не определён") if type(step) is str else "этап не определён"
        note = "AZ Hub · " + label + ". "
        if exists(root, AWG):
            note += "Сначала завершите восстановление AWG."
        elif active:
            note += "Дождитесь результата."
        else:
            note += ("Проверьте az-hub-update-recover.service. При отказе устраните причину и продолжите по SSH\n"
                     "python3 -IB /var/lib/az-hub/update/recover.py --recover")
        items.append(note)
    elif phase and phase not in FINISHED:
        items.append("AZ Hub · последний этап · " + PHASE[phase] + ". Сверьте «Обновления» и журнал службы.")
    base = net.data(root, "var/lib/az-hub-base-update/status.json").get("message")
    if exists(root, BASE) or (type(base) is str and base in BASE_STEPS):
        step = base if type(base) is str and base in BASE_STEPS else "изменение базы"
        note = "AntiZapret · " + step + "\nПроверьте az-hub --base-update status."
        if exists(root, BASE) and not active:
            note += " Если автоматический откат прерван, после проверки журнала по SSH\naz-hub --base-update recover"
        items.append(note)
    for path, hint in OTHER.items():
        if exists(root, path):
            items.append(hint.split(" · ")[0] + " · есть незавершённый журнал. Подождите." if active else hint)
    if exists(root, FIX):
        items.append("Доктор · дождитесь завершения операции." if active else
                     "Доктор · запуск службы не завершён. Откройте «Службы сервера» для сверки и подтверждения результата.")
    resume, can_resume = ("", False) if items else telegram_resume(root, actor)
    if resume:
        items.append(resume)
    if items:
        rows.extend(["Не удаляйте журналы. Перед ручным продолжением убедитесь, что автоматический откат завершился.",
                     *("\n• " + item for item in items)])
    else:
        rows.append("Незавершённых операций в проверенных журналах не найдено.")
    if phase:
        rows.append("\nПоследняя запись обновления AZ Hub · " + PHASE[phase] +
                    time.strftime(" · %d.%m %H:%M UTC", time.gmtime(stamp)))
    return dict(text="\n".join(rows), resume=can_resume)
