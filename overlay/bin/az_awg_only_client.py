#!/usr/bin/python3 -IB
"""Small, version-aware interface for panels. No AZ Hub daemon or client registry."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys

CODE = Path("/opt/az-awg-only")
ETC = Path("/etc/az-awg-only")
DATA = Path("/var/lib/az-awg-only")
LOCK = Path("/run/az-awg-only.lock")
MANIFEST = ETC / "manifest.json"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")


def profiles(record):
    if record.get("schema") != 1 or record.get("removed") is not False:
        raise ValueError("Отдельный AWG не установлен")
    rows = []
    for item in record["services"]:
        name = item["service"]
        prefix = name + "-"
        clients = sorted(p.name[len(prefix):-len("-am.conf")] for p in (DATA / "clients" / name).glob(
            prefix + "*-am.conf") if p.is_file() and not p.is_symlink())
        rows.append(dict(service=name, version=item["version"], mode=name.removesuffix("3"),
                         iface=item["iface"], port=item["port"], clients=clients))
    return rows


def main(args):
    parser = argparse.ArgumentParser(description="Управление отдельными профилями AmneziaWG")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("list", "status"):
        show = sub.add_parser(action)
        show.add_argument("service", nargs="?")
        show.add_argument("--json", action="store_true")
    for action in ("add", "del", "activate"):
        cmd = sub.add_parser(action)
        cmd.add_argument("name")
        cmd.add_argument("service")
        if action == "del":
            cmd.add_argument("--device-key", help="сверить отпечаток, возвращённый при добавлении")
    options = parser.parse_args(args)
    if os.geteuid():
        raise ValueError("Нужен root")
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH if options.action in ("status", "list") else fcntl.LOCK_EX)
        entries = profiles(json.loads(MANIFEST.read_bytes()))
        if options.service is not None:
            entries = [r for r in entries if r["service"] == options.service]
            if not entries:
                raise ValueError("Это подключение не установлено. Проверьте az-awg status")
        if options.action in ("status", "list"):
            if options.json:
                print(json.dumps(dict(schema=1, profiles=entries)))
            else:
                for r in entries:
                    print(f'AWG {r["version"]} · {r["service"]} · UDP {r["port"]}')
                    for name in r["clients"]:
                        print(name)
            return 0
        if not NAME.fullmatch(options.name):
            raise ValueError("Имя до 63 символов из латинских букв, цифр, точек, дефисов и подчёркиваний")
        if options.action == "add" and options.service.startswith("antizapret"):
            routes = Path("/etc/wireguard/ips")
            if not routes.is_file() or not routes.read_text().strip():
                raise ValueError("Не найдены маршруты AntiZapret в /etc/wireguard/ips")
        expected = "new" if options.action == "add" else getattr(options, "device_key", None)
        if expected is not None and options.action == "del" and not re.fullmatch("[a-f0-9]{64}", expected):
            raise ValueError("Проверьте отпечаток профиля")
        keys = ["--device-key", expected] if expected is not None else []
        return subprocess.run([CODE / "client-awg.sh", *keys, options.action, options.name, options.service],
                              env={"PATH": "/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin",
                                   "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}).returncode


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        sys.exit(f"Проверьте установку отдельного AWG. {exc}")
