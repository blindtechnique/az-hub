"""Offline checks for one client .conf. Never source the input or print its values."""
import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys

LIMIT = 2 * 1024 * 1024
BASE = set("Address DNS PrivateKey Jc Jmin Jmax S1 S2 H1 H2 H3 H4".split())
V3 = set("HeaderProtectionKey ContentPaddingAddition RekeyAfterTime RekeyTimeout RejectAfterTime "
         "KeepaliveTimeout MaxHandshakeAttempts RandomTrailers DisableCookies".split())
EXTRA = set("I1 I2 I3 I4 I5 S3 S4 MTU ListenPort".split())
PEER = {"PublicKey", "AllowedIPs", "Endpoint"}
FLAGS = {"RandomTrailers", "DisableCookies"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_file(path):
    # A FIFO, symlink or device must not turn a check into a blocking read.
    require(not Path(path).is_symlink(), "Нужен обычный файл .conf")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "Нужен обычный файл .conf")
        raw = stream.read(LIMIT + 1)
    require(0 < len(raw) <= LIMIT, "Нужен непустой файл до 2 МиБ")
    return raw


def sections(raw):
    require(0 < len(raw) <= LIMIT, "Проверьте размер файла")
    interface, peer = {}, {}
    block = None
    for pos, line in enumerate(raw.decode("utf-8-sig").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[Interface]" and block is None:
            block = interface
        elif line == "[Peer]" and block is interface:
            block = peer
        else:
            field, sep, value = line.partition("=")
            field, value = field.strip(), value.strip()
            require(block is not None and sep and value and value.isprintable()
                    and field not in block, f"Строка {pos}. Проверьте раздел, повторы и значение поля")
            block[field] = value
    require(block is peer, "Ожидаются один [Interface] и один [Peer]")
    require(interface.keys() <= BASE | V3 | EXTRA and peer.keys() <= PEER | {"PersistentKeepalive", "PresharedKey"},
            "Лишние параметры или команды в клиентском профиле")
    missing = (BASE - interface.keys()) | (PEER - peer.keys())
    require(not missing, "Отсутствуют поля " + ", ".join(sorted(missing)))
    return interface, peer


def number(value, field, lo=0, hi=65535):
    require(re.fullmatch(r"[0-9]{1,10}", value) and lo <= int(value) <= hi, "Проверьте " + field)
    return int(value)


def endpoint(value):
    host, _, port = value.rpartition(":")
    number(port, "порт Endpoint", 1)
    if host.startswith("[") and host.endswith("]"):
        ipaddress.IPv6Address(host[1:-1])
    elif re.fullmatch(r"[0-9.]+", host):
        ipaddress.IPv4Address(host)
    else:
        require(0 < len(host) <= 253 and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", s)
                                             for s in host.split(".")), "Проверьте адрес Endpoint")


def check(raw):
    try:
        interface, peer = sections(raw)
    except UnicodeError:
        raise ValueError("Нужен текстовый файл UTF-8") from None
    # Parse only known names. Do not pass an exception containing a field value to the caller.
    for field in ("PrivateKey", "PublicKey", "PresharedKey", "HeaderProtectionKey"):
        key = interface.get(field, peer.get(field))
        if key is not None:
            try:
                decoded = base64.b64decode(key, validate=True)
            except ValueError:
                decoded = b""
            require(len(decoded) == 32 and any(decoded) and base64.b64encode(decoded).decode() == key,
                    "Проверьте формат " + field)
    for field, parse, values in (("Address", ipaddress.ip_interface, interface["Address"]),
                                 ("DNS", ipaddress.ip_address, interface["DNS"]),
                                 ("AllowedIPs", ipaddress.ip_network, peer["AllowedIPs"]),
                                 ("Endpoint", endpoint, peer["Endpoint"])):
        try:
            for part in values.split(",") if field != "Endpoint" else (values,):
                require("%" not in part, "Проверьте адрес")
                parse(part.strip())
        except ValueError:
            raise ValueError("Проверьте " + field) from None
    if "MTU" in interface:
        number(interface["MTU"], "MTU", 576)
    if "ListenPort" in interface:
        number(interface["ListenPort"], "ListenPort")
    if "PersistentKeepalive" in peer:
        number(peer["PersistentKeepalive"], "PersistentKeepalive")
    for field in {"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"} & interface.keys():
        number(interface[field], field)
    require(int(interface["Jmin"]) <= int(interface["Jmax"]), "Проверьте Jmin и Jmax")
    for field in {"I1", "I2", "I3", "I4", "I5"} & interface.keys():
        require(re.fullmatch(r"(?:<[^<>]+> *)+", interface[field]), "Проверьте " + field)
    ranges = {"H1", "H2", "H3", "H4"} | (V3 - FLAGS - {"HeaderProtectionKey"})
    for field in ranges & interface.keys():
        lo, sep, hi = interface[field].partition("-")
        start = number(lo, field, hi=2**32-1)
        if sep:
            number(hi, field, start, 2**32-1)
    for field in FLAGS & interface.keys():
        require(interface[field] in {"on", "off"}, "Проверьте " + field)
    require(("S3" in interface) == ("S4" in interface), "Нужны оба поля S3 и S4")
    require("S3" in interface or not V3 & interface.keys(), "Для AWG 3 нужны S3 и S4")
    if FLAGS & interface.keys():
        version = "3.1"
    elif V3 & interface.keys():
        version = "3.0"
    else:
        version = "2.0" if "S3" in interface else "1.5"
    return dict(valid=True, version=version, routes=1 + peer["AllowedIPs"].count(","))


def configure(parser):
    parser.add_argument("file", metavar="ФАЙЛ", help="клиентский .conf, только чтение")
    parser.add_argument("--json", action="store_true", help="показать результат в JSON без ключей")


def report(args):
    try:
        data = check(read_file(args.file))
    except (OSError, ValueError) as exc:
        data = dict(valid=False, error=str(exc) if isinstance(exc, ValueError) else "Не удалось прочитать файл")
    if args.json:
        print(json.dumps(data, ensure_ascii=False))
    elif data["valid"]:
        print(f'Структура AWG {data["version"]} корректна · маршрутов {data["routes"]}. Подключение не проверялось.')
    else:
        print(data["error"], file=sys.stderr)
    return 0 if data["valid"] else 1


def main(args):
    parser = argparse.ArgumentParser(description="Проверка клиентского профиля AWG на этом компьютере", allow_abbrev=False)
    configure(parser)
    return report(parser.parse_args(args))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
