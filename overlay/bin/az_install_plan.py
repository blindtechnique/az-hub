"""Resolve AWG choices for install.sh. Only the shell handles Telegram secrets."""
from dataclasses import dataclass, replace
import os
from pathlib import Path
import re
import subprocess
import sys

import az_install as form
import az_prompt as ui
from az_install_state import answers, atomic_write, saved
from az_install_checks import BROWSERS, LEVELS, TEMPLATES, domain, port_pair, render_state, validate_cli


@dataclass(frozen=True)
class Request:
    version: str
    preset: str
    template: str
    preset3: str
    template3: str
    browser: str


@dataclass(frozen=True)
class Settings:
    version: str
    preset: str
    template: str
    preset3: str
    template3: str
    browser: str
    mtu: str
    host: str

    def fields(self) -> tuple[str, ...]:
        return (self.version, self.preset, self.template, self.preset3, self.template3,
                self.browser, self.mtu, self.host)

    def render(self, bot: str, admins: str) -> str:
        return render_state(self.preset, self.template, self.preset3, self.template3,
                            self.browser, bot, admins, self.mtu, self.host, self.version)


def resolve(old: dict[str, str], cli: Request) -> Settings:
    """An explicit preset changes only the specified fields, including in --plan."""
    settings = Settings(cli.version or old.get("VER") or "both",
                        cli.preset or old.get("PRESET") or "medium",
                        cli.template or old.get("TEMPLATE", ""),
                        cli.preset3 or old.get("PRESET3", ""),
                        cli.template3 or old.get("TEMPLATE3", ""),
                        cli.browser or old.get("FP") or "chrome",
                        old.get("MTU") or "1320", old.get("HOST", ""))
    settings.render("0", "")
    return settings


def line(prompt: str) -> str:
    # Bash reads the bot answer next. TextIOWrapper/input can swallow it from a pipe.
    if sys.stdin.isatty():
        print(prompt, file=sys.stderr, end="", flush=True)
    answer = bytearray()
    while len(answer) <= 1024:
        char = os.read(0, 1)
        if not char:
            raise EOFError
        if char == b"\n":
            return answer.decode().strip()
        answer.extend(char)
    raise ValueError("Слишком длинный ответ.")


def pick(items: tuple[str, ...], default: int, start: int = 1) -> str:
    for _ in range(5):
        if sys.stdin.isatty() and sys.stderr.isatty():
            answer = ui.choice("Выбор", str(default))
        else:
            answer = line(f"Выбор [{default}] ") or str(default)
        for i, item in enumerate(items, start):
            if answer == str(i):
                return item
        print(f"Выберите пункт от {start} до {start + len(items) - 1}.", file=sys.stderr)
    raise ValueError("Пять неверных ответов. Установка отменена.")


def legacy(version: str, previous: str, first: bool, cli: Request, old: dict[str, str],
           installed: bool, ports: list[str], reserved: str) -> Settings:
    """Maintain the number and order of reads used by scripts and dumb terminals."""
    if not version:
        print("Какую версию AmneziaWG поднять?\n"
              "  1) 2.0 · модуль ядра   2) 3.1 · userspace   3) обе сразу", file=sys.stderr)
        versions = tuple(form.VERSIONS)
        version = pick(versions, versions.index(previous or "both") + 1)
    if cli.preset:
        return resolve(old, replace(cli, version=version))

    levels = "  1) router  2) low  3) medium  4) high  5) paranoid"
    preset, preset3 = "medium", ""
    if not first or version != "3":
        print("Обфускация AmneziaWG 2.0", levels, file=sys.stderr)
        preset = pick(LEVELS, 3)
    if version != "2":
        print("Обфускация AmneziaWG 3.1", levels, file=sys.stderr)
        print("  router и low — БЕЗ header protection, паддинга и таймингов.\n"
              "  Для полного набора функций 3.1 выберите medium или выше.\n"
              "  MTU 3.1 по умолчанию 1380. При первой установке можно задать --awg3-mtu 1280.",
              file=sys.stderr)
        preset3 = pick(LEVELS, 3)
        if preset3 in ("router", "low"):
            print(f"Выбран {preset3}, слой 3.1 будет без header protection.", file=sys.stderr)
    print("Для первого подключения рекомендуем medium и шаблон web (3).\n"
          "Шаблон пакетов  0) авто  1) quic  2) tls  3) web  4) voip  5) dns  6) mixed", file=sys.stderr)
    template = pick(("", *TEMPLATES), 0, 0)
    print("Браузер  1) chrome  2) firefox  3) safari", file=sys.stderr)
    browser = pick(BROWSERS, 1)
    mtu = "1320"
    if version != "3" or not sys.stdin.isatty():
        print("MTU 2.0  1) 1320  2) 1420  3) 1280 (мобильные сети)  4) свой", file=sys.stderr)
        mtu = pick(("1320", "1420", "1280", ""), 1)
        while not mtu:
            value = line("Введите MTU от 576 до 1500  ")
            if re.fullmatch("[1-9][0-9]{2,3}", value) and 576 <= int(value) <= 1500:
                mtu = value
    print("Домен для мимикрии  1) авто  2) свой домен", file=sys.stderr)
    host = line("Домен для мимикрии, например yandex.ru  ") if pick(("auto", "custom"), 1) == "custom" else ""
    if not domain(host):
        raise ValueError("Проверьте домен. Введите имя без схемы, пути и порта.")
    if installed:
        print("Действующие порты сохраняются. Для смены используйте --ports.", file=sys.stderr)
    else:
        for i, label in enumerate(form.PORTS.values()):
            if ports[i] or (version == "3" and i < 2) or (version == "2" and i >= 2):
                continue
            while True:
                port = line(f"UDP {label} (Enter для автоматического выбора)  ")
                if form.udp(port, ports, reserved.split()):
                    ports[i] = port
                    break
                print("Укажите другой свободный UDP-порт от 1 до 65535.", file=sys.stderr)
    return Settings(version, preset, template, preset3, "", browser, mtu, host)


def cli_ports(pair: str, pair3: str) -> list[str]:
    return [*(port_pair(pair, "--awg-ports") or ("", "")),
            *(port_pair(pair3, "--awg3-ports") or ("", ""))]


def preflight(path: Path, cli: Request, pair: str, pair3: str, reserved: str,
              installed: str, options3: str, actions: str, plan: str) -> None:
    validate_cli(cli.preset, cli.preset3, cli.template, cli.template3, cli.browser, pair, pair3)
    if actions.count("1") > 1:
        raise ValueError("Выберите одно действие установки, обновления или удаления за запуск.")
    ports = cli_ports(pair, pair3)
    if installed == "0":
        for port in ports:
            if port and not form.udp(port, (), reserved.split()):
                raise ValueError(f"UDP {port} занят или зарезервирован. Выберите другой порт.")
    if options3 and ("1" in actions or cli.version not in ("3", "both") or installed == "1" or path.exists()):
        raise ValueError("Опции 3.1 установщика предназначены для нового слоя с --awg 3 или --awg both. "
                         "На установленном сервере используйте --update.")
    # Only migration and a fresh dry run bypass draft(). Never override pinned endpoints.
    if plan == "1":
        if installed == "1" or path.exists():
            ports = [""] * 4
    elif actions[1] != "1":
        ports = [""] * 4
    print(*ports, "end", sep=":")


def draft(path: Path, cli: Request, reconfigure: str, installed: str, interactive: str,
          first: str, no_bot: str, has_bot: str, has_vless: str, reserved: str,
          pair: str, pair3: str, trailers: str, cookies: str, mtu3: str) -> None:
    old = saved(path)
    if path.exists() and reconfigure != "1" and not cli.preset:
        if pair or pair3:
            print("--awg-ports/--awg3-ports не применены. Порты закреплены в services.env.\n"
                  "Для смены используйте bash install.sh --ports и заново раздайте конфиги.", file=sys.stderr)
        print("reuse")
        return
    if installed == "1" and (pair or pair3):
        raise ValueError("Для смены действующих портов используйте install.sh --ports")
    ports = cli_ports(pair, pair3)
    previous = old.get("VER", "")
    version = cli.version or (previous if cli.preset and reconfigure != "1" else "")
    bot = "skip" if no_bot == "1" else "ask"
    follow = ""
    if interactive == "1" and not cli.preset:
        mode = "skip" if no_bot == "1" else "existing" if has_bot == "1" else "offer"
        next_step = "skip" if first != "first-menu" else "existing" if has_vless == "1" else "offer"
        result = form.wizard(version, previous, installed, mode, next_step, reserved,
                             ports[0], ports[1], ports[2], ports[3],
                             cli.preset3, cli.template, cli.template3, cli.browser, trailers, cookies, mtu3)
        values = dict(zip(form.KEYS, result, strict=True))
        version = values["version"]
        settings = Settings(version, values["preset"], values["template"], values["preset3"],
                            cli.template3 if version != "2" else "", values["browser"], values["mtu"], values["host"])
        ports = [values[key] for key in form.PORTS]
        for i, port in enumerate(ports):
            if not form.udp(port, ports[:i] + ports[i + 1:], reserved.split()):
                raise ValueError("Проверьте доступность выбранных UDP-портов.")
        if installed == "0" and version != "2":
            mtu3 = values["mtu3"]
        if next_step == "offer":
            follow = values["vless"]
        bot = "existing" if mode == "existing" else "credentials" if values["bot"] == "1" else "skip"
    else:
        settings = legacy(version, previous, first == "first-menu", cli, old, installed == "1", ports, reserved)
    settings.render("0", "")
    # Fixed fields and terminator retain empty trailing answers in Bash command substitution.
    print(*settings.fields(), *ports, bot, follow, mtu3, "end", sep="\n")


def main(action: str, filename: str, *args: str) -> None:
    path = Path(filename)
    if action == "preflight":
        preflight(path, Request(*args[:6]), *args[6:])
    elif action == "draft":
        draft(path, Request(*args[:6]), *args[6:])
    elif action == "layer":
        old = saved(path)
        settings = resolve(old, Request(*args))
        bot, admins = old.get("BOT_INSTALL") or "0", old.get("BOT_ADMINS", "")
        settings.render(bot, admins)
        print(*settings.fields(), bot, admins, "end", sep="\n")
    elif action == "write":
        atomic_write(path, Settings(*args[:8]).render(*args[8:]))
    elif action == "publish":
        source = Path(args[0])
        text = source.read_text()
        answers(text)
        atomic_write(path, text)
    else:
        raise ValueError("Неизвестный шаг установки.")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except ui.Cancelled:
        sys.exit(3)
    except (KeyboardInterrupt, EOFError):
        sys.exit("Ввод прерван. Установка отменена.")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(exc, file=sys.stderr)
        sys.exit(2)
