"""Short installer choices. Enter accepts the suggestion, typing replaces it."""
import codecs
import os
import sys
import termios
import tty

YES = ("д", "да", "y", "yes")
NO = ("н", "нет", "n", "no")


def choice(label, default):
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
        print(label.rstrip(), end=" ", file=out)
        print(f"\033[7m{default}\033[0m", end="", file=out, flush=True)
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
                escape = key
                continue
            if escape:
                escape += key
                if escape in ("\033[", "\033O") or key.isdigit() or key == ";":
                    continue
                delete = escape == "\033[3~"
                escape = ""
                if not delete:
                    continue
                key = "\x7f"
            if key in ("\b", "\x7f"):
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
        answer = choice(label + " (Да/Нет)", "д" if default else "н").lower()
        if answer in YES + NO:
            return answer in YES
        print("Введите Д или Н. Можно также Y или N.", file=sys.stderr)
    raise ValueError("Пять неверных ответов. Действие отменено.")


if __name__ == "__main__":
    try:
        if sys.argv[1] == "confirm":
            print("y" if confirm(sys.argv[2], sys.argv[3] == "y") else "n")
        else:
            print(choice(sys.argv[2], sys.argv[3]))
    except (EOFError, KeyboardInterrupt, ValueError, OSError):
        sys.exit("Ввод прерван или ответ некорректен. Установка остановлена.")
