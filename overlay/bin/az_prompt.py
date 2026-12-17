"""Short installer choices. Enter accepts the suggestion, typing replaces it."""
import codecs
from contextlib import redirect_stdout
import select
import os
import sys
import termios
import tty

YES = ("д", "да", "y", "yes")
NO = ("н", "нет", "n", "no")


def interactive():
    return sys.stdin.isatty() and sys.stderr.isatty() and os.environ.get("TERM") != "dumb"


def menu(title, rows, hint="", *, default=1, exit_text="Назад", colors=None, toggles=()):
    """Use the console renderer on stderr. stdout may carry a shell result."""
    from az_console import choose
    with redirect_stdout(sys.stderr):
        return choose(title, rows, hint, exit_text, default=default, colors=colors, toggles=toggles)


def select_value(title, values, default, hint="", *, labels=None):
    values = tuple(values)
    index = values.index(default) + 1 if default in values else 1
    selected = menu(title, dict(enumerate(labels or values, 1)), hint, default=index, exit_text="Отмена")
    if not selected:
        raise Cancelled
    return values[selected - 1]


class Cancelled(EOFError):
    """The operator left a form without committing its draft."""


def review(title, lines, action="Применить", *, back="Отмена"):
    from az_console import clean
    text = "\n".join(clean(line) for line in lines if line)
    return menu(title, {1: action}, text, default=0, exit_text=back, colors={1: "1;32"}) == 1


def field(label, default="", *, hint=""):
    if not interactive():
        return input(label + (f" [{default}]" if default else "") + " ").strip() or default
    if hint:
        print(hint, file=sys.stderr)
    return choice(label, default)


def choice(label: str, default: str | int, *, toggle: bool = False) -> str:
    default = str(default)
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        return input(f"{label} [{default}] ").strip() or default
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    out = sys.stderr
    value = None
    escape = ""
    decode = codecs.getincrementaldecoder("utf8")()
    try:
        # Keep queued input, including pasted answers for subsequent prompts.
        tty.setcbreak(fd, termios.TCSANOW)
        prefix = ""
        if interactive():
            color = "" if "NO_COLOR" in os.environ else "\033[1;36m"
            reset = "\033[0m" if color else ""
            prefix = f"  {color}›{reset} "
        print(f"{prefix}{label.rstrip()} \033[7m{default}\033[0m", end="", file=out, flush=True)
        while True:
            # Read a whole UTF-8 character even with LC_ALL=C. Do not buffer
            # later lines intended for the calling shell.
            char = os.read(fd, 1)
            if not char or char == b"\x04":
                raise EOFError
            key = decode.decode(char)
            if not key:
                continue
            if key in ("\n", "\r"):
                return (value or "").strip() or default
            if key == "\033":
                if interactive() and not select.select([fd], [], [], .12)[0]:
                    raise Cancelled
                escape = key
                continue
            if escape:
                escape += key
                if escape in ("\033[", "\033O") or key.isdigit() or key == ";":
                    continue
                sequence, escape = escape, ""
                if toggle and sequence in ("\033[A", "\033[B", "\033[C", "\033[D", "\033OA", "\033OB"):
                    key = "switch"
                elif sequence == "\033[3~":
                    key = "\x7f"
                else:
                    continue
            if key == "switch":
                new = "н" if (value or default).lower() in YES else "д"
            elif key in ("\b", "\x7f"):
                new = (value or "")[:-1]
            elif key == "\x15":
                new = ""
            elif key.isprintable():
                new = (value or "") + key
            else:
                continue
            old = default if value is None else value
            value = new
            print("\b" * len(old) + "\033[K" + value, end="", file=out, flush=True)
    finally:
        termios.tcsetattr(fd, termios.TCSANOW, saved)
        print(file=out)


def confirm(label, default=False):
    for _ in range(5):
        suffix = "  ↑↓ Да / Нет" if interactive() else " (Да/Нет)"
        answer = choice(label + suffix, "д" if default else "н", toggle=True).lower()
        if answer in YES + NO:
            return answer in YES
        print("Введите Д или Н. Можно также Y или N.", file=sys.stderr)
    raise ValueError("Пять неверных ответов. Действие отменено.")


def installer_menu(default, title, hint, *entries):
    rows = {}
    for entry in entries:
        number, label = entry.split(":", 1)
        ident = int(number)
        if ident <= 0 or ident in rows or not label:
            raise ValueError
        rows[ident] = label
    if int(default) not in rows:
        raise ValueError
    colors = {int(default): "1;32"}
    if title == "Обслуживание":
        colors.update({1: "33", 2: "33", 5: "31"})
    # Bash captures only the number. All terminal output stays on the TTY.
    return menu(title, rows, hint, default=int(default), exit_text="Выход", colors=colors)


if __name__ == "__main__":
    try:
        if sys.argv[1] == "base-info":
            from pathlib import Path
            from az_console_protocols import base_summary
            menu("Параметры AntiZapret", [], base_summary(Path("/")))
        elif sys.argv[1] == "review":
            print("y" if review(sys.argv[2], sys.argv[4:], sys.argv[3]) else "n")
        elif sys.argv[1] == "menu":
            print(installer_menu(*sys.argv[2:]))
        elif sys.argv[1] == "confirm":
            print("y" if confirm(sys.argv[2], sys.argv[3] == "y") else "n")
        else:
            print(choice(sys.argv[2], sys.argv[3]))
    except Cancelled:
        sys.exit(2)
    except (EOFError, KeyboardInterrupt, ValueError, OSError):
        sys.exit("Ввод прерван или ответ некорректен. Установка остановлена.")
