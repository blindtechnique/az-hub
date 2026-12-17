"""Side-effect-free AWG parameter checks shared by the wizard and install.sh."""
from collections.abc import Iterable
import re
import sys

LEVELS = ("router", "low", "medium", "high", "paranoid")
TEMPLATES = ("quic", "tls", "web", "voip", "dns", "mixed")
BROWSERS = ("chrome", "firefox", "safari")


def domain(value: str) -> bool:
    return not value or (len(value) <= 253 and all(
        re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
        for part in value.split(".")))


def valid_port(value: str) -> bool:
    return bool(re.fullmatch(r"[1-9][0-9]{0,4}", value)) and int(value) <= 65535


def port_pair(raw: str, flag: str) -> tuple[str, ...]:
    if not raw:
        return ()
    ports = tuple(raw.split(","))
    if len(ports) != 2 or ports[0] == ports[1] or not all(map(valid_port, ports)):
        raise ValueError(f"❌ {flag}: нужно два разных порта 1-65535 через запятую, напр. 34567,45678")
    return ports


def validate_cli(preset: str, preset3: str, template: str, template3: str,
                 browser: str, ports: str, ports3: str) -> None:
    if any(v and v not in LEVELS for v in (preset, preset3)):
        raise ValueError("Неизвестный профиль AWG. Допустимы " + ", ".join(LEVELS) + ".")
    if any(v and v not in TEMPLATES for v in (template, template3)):
        raise ValueError("Неизвестный шаблон AWG. Допустимы " + ", ".join(TEMPLATES) + ".")
    if browser and browser not in BROWSERS:
        raise ValueError("Укажите chrome, firefox или safari.")
    first = port_pair(ports, "--awg-ports")
    for port in port_pair(ports3, "--awg3-ports"):
        if port in first:
            raise ValueError(f"❌ порт {port} уже занят слоем 2.0 — у слоёв должны быть разные порты")


def render_state(preset: str, template: str, preset3: str, template3: str, browser: str,
                 bot: str, admins: str, mtu: str, host: str, version: str) -> str:
    """The installer sources this file. Validate every field before opening it."""
    fields = (preset, template, preset3, template3, browser, host, mtu)
    if not all(re.fullmatch(r"[a-zA-Z0-9._-]*", v) for v in fields):
        raise ValueError("Недопустимый параметр AWG. Проверьте домен и профиль.")
    if not domain(host):
        raise ValueError("Проверьте домен. Введите имя без схемы, пути и порта.")
    if version not in ("2", "3", "both") or bot not in ("0", "1"):
        raise ValueError("Проверьте версию AWG и выбор бота.")
    if admins and not re.fullmatch(r"[0-9]+(?:,[0-9]+)*", admins):
        raise ValueError("Проверьте Telegram ID администраторов.")
    # Keep the legacy key order and empty token for older CLI readers.
    values = dict(PRESET=preset, TEMPLATE=template, PRESET3=preset3, TEMPLATE3=template3,
                  FP=browser, BOT_INSTALL=bot, BOT_TOKEN="", BOT_ADMINS=admins,
                  MTU=mtu, HOST=host, VER=version)
    return "".join(f"AWG_{k}='{v}'\n" for k, v in values.items())


def header_packages(system: str, kernel: str, flavour: str, arch: str,
                    images: Iterable[str]) -> list[str]:
    """Prefer installed image metapackages for this kernel family, including HWE."""
    packages = set()
    for line in images:
        fields = line.split()
        if len(fields) < 3 or fields[0] != "ii" or not re.fullmatch(r"linux-image-[a-z][a-z0-9+.-]*", fields[1]):
            continue
        if any(re.match(r"linux-image-(unsigned-)?[0-9]", dep) and dep.rstrip(",").endswith("-" + flavour)
               for dep in fields[2:]):
            packages.add("linux-headers-" + fields[1].removeprefix("linux-image-"))
    if packages:
        return sorted(packages)
    if system == "ubuntu":
        return ["linux-headers-" + flavour]
    if arch:
        for family in ("cloud-" + arch, "rt-" + arch, arch):
            if kernel.endswith("-" + family):
                return ["linux-headers-" + family]
    return []


def main(args: list[str]) -> int:
    try:
        if len(args) == 2 and args[0] == "domain":
            return 0 if domain(args[1]) else 2
        if len(args) == 5 and args[0] == "headers":
            packages = header_packages(args[1], args[2], args[3], args[4], sys.stdin)
            if not packages:
                return 1
            print("\n".join(packages))
        elif len(args) == 8 and args[0] == "cli":
            validate_cli(*args[1:])
        elif len(args) == 11 and args[0] == "state":
            print(render_state(*args[1:]), end="")
        else:
            return 2
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
