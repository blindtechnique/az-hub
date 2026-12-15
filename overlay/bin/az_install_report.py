"""One private stage log per interactive installation. Never record prompts or command output."""
from contextlib import contextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

DIRECTORY = Path("/var/log/az-hub")
RUN = "AZ_HUB_INSTALL_LOG"
STAGES = {
    "lists": "Дополнительный список antifilter",
    "base": "Установка AntiZapret", "stock": "AntiZapret", "resume": "Продолжение установки",
    "awg2": "AmneziaWG 2.0", "awg3": "AmneziaWG 3.1", "both": "AmneziaWG 2.0 и 3.1",
    "stats": "Статистика", "geo": "Геолокация", "bot": "Telegram-бот",
    "speed": "Учёт и скорость OpenVPN", "address": "Адреса AWG",
    "vless": "VLESS", "https": "HTTPS и сертификат", "share": "Общий порт 443",
    "tools": "Настройка управления", "doctor": "Диагностика VLESS",
    "page": "Страница подключения", "home": "Публичная главная",
    "guard": "Проверка служб и портов", "save": "Сохранение настроек",
}
STATUS = {
    "run": ("36", "Выполняется"), "ok": ("32", "Готово"), "found": ("32", "Обнаружен"),
    "skip": ("37", "Пропущено"), "keep": ("36", "Без изменений"), "off": ("90", "Отключено"),
    "cancel": ("33", "Отменено"), "warn": ("33", "Нужна проверка"), "fail": ("31", "Ошибка"),
}


def create():
    DIRECTORY.mkdir(mode=0o700, exist_ok=True)
    st = DIRECTORY.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise ValueError("Проверьте права каталога журналов")
    prefix = datetime.now(timezone.utc).strftime("install-%Y%m%d-%H%M%S-")
    fd, path = tempfile.mkstemp(prefix=prefix, suffix=".log", dir=DIRECTORY)
    os.close(fd)
    return Path(path).name


def log_path():
    name = os.environ.get(RUN, "")
    if not re.fullmatch(r"install-[0-9]{8}-[0-9]{6}-[a-z0-9_]+\.log", name):
        raise ValueError("Неверное имя журнала")
    return DIRECTORY / name


@contextmanager
def journal():
    fd = os.open(log_path(), os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "a+", encoding="utf-8") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
            raise ValueError("Проверьте права журнала")
        yield f


def mark(stage, status="run"):
    if not os.environ.get(RUN):
        return
    line = f"{stage} {status}  {STAGES[stage]} · {STATUS[status][1]}"
    try:
        with journal() as f:
            f.write(f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ} {line}\n")
            f.flush()
            os.fsync(f.fileno())
    except (OSError, ValueError):
        print("Не удалось записать этап установки в журнал.", file=sys.stderr)


def finish(rc):
    with journal() as f:
        f.seek(0)
        stages = {}
        for line in f:
            _, stage, status, *_ = line.split()
            stages[stage] = status
        for stage, status in stages.items():
            if status == "run":
                stages[stage] = "fail" if rc else "cancel"
                mark(stage, stages[stage])
        if "cancel" in stages.values() and rc in (0, 2):
            partial = "ok" in stages.values()
            title, color = ("Часть этапов отменена" if partial else "Установка отменена"), "33"
        elif rc:
            title, color = f"Установка прервана · код {rc}", "31"
        elif "warn" in stages.values():
            title, color = "Завершено с предупреждениями", "33"
        else:
            title, color = "Установка завершена", "32"
        f.write(f"{datetime.now(timezone.utc):%Y-%m-%dT%H:%M:%SZ} result {rc}  {title}\n")

    visual = sys.stdout.isatty() and os.environ.get("TERM") != "dumb"
    def paint(text, code):
        if visual and "NO_COLOR" not in os.environ:
            return f"\033[{code}m{text}\033[0m"
        return text

    # Keep errors and any manual instructions available in scrollback.
    print("\n" + paint("  AZ Hub   /   ", "1;36") + paint(title, "1;" + color))
    print("  " + "─" * 50)
    for stage, status in stages.items():
        code, label = STATUS[status]
        print(f"  {STAGES[stage]:<31} " + paint(label, code))
    print("  " + "─" * 50)
    print("  Журнал этапов")
    print(paint(f"  {log_path()}", "36"))
    if stages.get("lists") == "warn":
        print("\n  Дополнительный список не загрузился. Повторите обновление списков.")
    if stages.get("base") == "fail":
        print("\n  Проверьте вывод установки AntiZapret выше.")
    elif stages.get("base") == "ok":
        print("\n  Проверьте SSH, перезагрузите сервер и запустите bash install.sh")
    elif stages.get("vless") in ("fail", "cancel") and any(stages.get(k) == "ok" for k in ("awg2", "awg3", "both")):
        print("\n  AWG установлен. Вернуться к VLESS можно через bash install.sh --vless")
    elif stages.get("https") == "fail":
        print("\n  Проверьте домен и порт 80. Повторите настройку HTTPS.")
    elif stages.get("home") == "warn":
        print("\n  Повторите настройку главной через bash install.sh --home")
    elif not rc and stages.get("stats") == "ok":
        print("\n  Управление сервером · az-hub")


@contextmanager
def session(enabled):
    """Sub-wizards inherit the run and must not print a second summary."""
    owner = enabled and not os.environ.get(RUN)
    if owner:
        try:
            os.environ[RUN] = create()
        except (OSError, ValueError):
            print("Журнал установки недоступен.", file=sys.stderr)
            owner = False
    code = 1
    try:
        yield
        code = 0
    finally:
        if owner:
            try:
                finish(code)
            except (OSError, ValueError, KeyError):
                print("Не удалось прочитать журнал установки.", file=sys.stderr)
            finally:
                del os.environ[RUN]


if __name__ == "__main__":
    action, *args = sys.argv[1:]
    if action == "start":
        print(create())
    elif action == "finish":
        finish(int(args[0]))
    elif action == "mark":
        mark(*args)
