#!/usr/bin/python3 -IB
"""Small, version-aware interface for panels. No AZ Hub daemon or client registry."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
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


def verified_profile(entry, name, expected):
    """Snapshot one saved peer under the CLI lock, including the revocation check."""
    import az_awg_import
    import awg_state
    service = entry["service"]
    stem = f"{service}-{name}"
    path = DATA / "clients" / service / (stem + "-am.conf")
    server = ETC / (entry["iface"] + ".conf")
    if (path.resolve() != path or server.resolve() != server or path.stat().st_nlink != 1
            or path.stat().st_mode & 0o077):
        raise ValueError("Проверьте права на профиль")
    raw = az_awg_import.read_file(path)
    text = raw.decode("utf-8-sig")
    public, _, _ = awg_state.saved_peer(text, server, DATA / "expiry.tsv", name, service)
    source = "awg3" if entry["version"] == "3.1" else "awg2"
    data = json.dumps([source + "/" + entry["mode"], public], separators=(",", ":"))
    if hashlib.sha256(data.encode()).hexdigest() != expected:
        raise ValueError("Ключ устройства изменился")
    return raw, stem


def export(entry, name, expected, fmt):
    import az_awg_import
    raw, stem = verified_profile(entry, name, expected)
    az_awg_import.check(raw)
    if fmt == "conf":
        return raw
    # Derive only from the verified snapshot. Never read a sibling .vpn or PNG
    # left from a prior device that happened to have the same name.
    exporter = runpy.run_path(str(CODE / "awg-export.py"))
    text = raw.decode("utf-8-sig").replace("\r\n", "\n")
    exporter["validate_profile"](text, "AWG")
    if fmt.startswith("vpn"):
        payload = exporter["build_vpn_uri"](exporter["parse_conf"](text), stem)
        exporter["verify_uri"](payload, text, "AWG")
        if fmt == "vpn":
            return (payload + "\n").encode()
    else:
        payload = text
    image = exporter["qr_bytes"](payload, None)
    if not image:
        raise ValueError("QR недоступен. Выберите другой разрешённый формат")
    return image


def main(args):
    parser = argparse.ArgumentParser(description="Управление отдельными профилями AmneziaWG")
    sub = parser.add_subparsers(dest="action", required=True)
    import az_awg_import
    az_awg_import.configure(sub.add_parser("check", help="проверить .conf без импорта", allow_abbrev=False))
    for action in ("list", "status"):
        show = sub.add_parser(action)
        show.add_argument("service", nargs="?")
        show.add_argument("--json", action="store_true")
    for action in ("add", "del", "activate", "export"):
        cmd = sub.add_parser(action)
        cmd.add_argument("name")
        cmd.add_argument("service")
        if action != "add":
            cmd.add_argument("--device-key", required=action == "export", help="сверить отпечаток, возвращённый при добавлении")
        if action == "export":
            cmd.add_argument("--format", required=True, choices=("conf", "vpn", "conf-qr", "vpn-qr"))
    options = parser.parse_args(args)
    if options.action == "check":
        return az_awg_import.report(options)
    if os.geteuid():
        raise ValueError("Нужен root")
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH if options.action in ("status", "list", "export") else fcntl.LOCK_EX)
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
        if expected is not None and options.action != "add" and not re.fullmatch("[a-f0-9]{64}", expected):
            raise ValueError("Проверьте отпечаток профиля")
        if options.action == "export":
            if sys.stdout.isatty():
                raise ValueError("Направьте вывод в защищённый файл или канал панели")
            sys.stdout.buffer.write(export(entries[0], options.name, expected, options.format))
            return 0
        if options.action == "activate" and expected is not None:
            verified_profile(entries[0], options.name, expected)
            expected = None
        keys = ["--device-key", expected] if expected is not None else []
        return subprocess.run([CODE / "client-awg.sh", *keys, options.action, options.name, options.service],
                              env={"PATH": "/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin",
                                   "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}).returncode


if __name__ == "__main__":
    # Installed separately from its helpers. Never import from the caller's working directory.
    here = Path(__file__).resolve().parent
    sys.path.insert(0, str(CODE if here == Path("/usr/local/bin") else here))
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, KeyError, TypeError, ImportError, subprocess.SubprocessError) as exc:
        if sys.argv[1:2] == ["export"]:
            sys.exit("Выдача отклонена. Проверьте профиль, отпечаток и доступность формата.")
        sys.exit(f"Проверьте установку отдельного AWG. {exc}")
