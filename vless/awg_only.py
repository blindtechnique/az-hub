"""Independent AWG pairs on a stock AntiZapret host. No AZ Hub runtime."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import component_awg as layer
from component_awg import aw, host_guard, require
from az_awg_only_client import CODE, DATA, ETC, LOCK, MANIFEST

CLI = Path("/usr/local/bin/az-awg")
STATE = ETC / "services.env"
GROUPS = {"2": layer.TWO, "3.1": aw.PRIMARY, "both": layer.TWO + aw.PRIMARY}
INFO = {"2": ("awg2", "", 1320), "3.1": ("awg31", "3", 1380)}
TEMPLATE = {"2": "az-awg-only2@", "3.1": "az-awg-only3@"}
KERNEL = """[Unit]
Description=AmneziaWG 2.0 %i
After=network-online.target
Wants=network-online.target
Before=antizapret.service

[Service]
Type=oneshot
RemainAfterExit=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
LimitCORE=0
ExecStart=awg-quick up /etc/az-awg-only/%i.conf
ExecStop=awg-quick down /etc/az-awg-only/%i.conf

[Install]
WantedBy=multi-user.target
"""


def versions(choice):
    return tuple(INFO) if choice == "both" else (choice,)


def identity(service, iface, prefix):
    version = "3.1" if prefix.endswith("3") else "2"
    return dict(service=service, iface=iface, prefix=prefix, version=version,
                unit=TEMPLATE[version] + iface)


def new_record(args):
    az, vpn, dns = layer.stock_settings()
    host = args.host
    if args.ports is not None:
        require(len(args.ports.split(",")) == len(GROUPS[args.action]) and
                all(x == "auto" or (x.isascii() and x.isdigit()) for x in args.ports.split(",")),
                "В --ports укажите по два UDP-порта для каждой версии через запятую")
    if not host:
        setup = (layer.BASE / "setup").read_text()
        host = runpy.run_path(str(layer.TOOLS / "awg-export.py"))["setting"](setup, "WIREGUARD_HOST")
    require(host, "Укажите адрес сервера через --host")
    host = aw.client_endpoints.validate(host)
    require(host, "Укажите домен или IPv4 через --host")
    groups = GROUPS[args.action]
    pool = {}
    for _, _, prefix, source in groups:
        pool[source] = str((az if prefix.startswith("AZ") else vpn).ip).rsplit(".", 1)[0]
    services = []
    for svc, iface, prefix, port, net in aw.allocate(pool, args.ports, groups):
        services.append(dict(**identity(svc, iface, prefix), port=port, net=str(net),
                             dns=str(az.ip) if prefix.startswith("AZ") else dns))
    return dict(schema=1, selection=args.action, host=host, services=services, removed=False,
                base=host_guard.check_awg_base())


def template(version):
    return aw.UNITS / (TEMPLATE[version] + ".service")


def payload(choice):
    """The manifest may check this allowlist, never extend it with arbitrary paths."""
    scripts = ["awg_state.py", "client-awg.sh", "awg-export.py", "client_testa.py", "az_awg_import.py"]
    files = {CLI: ((layer.TOOLS / "az_awg_only_client.py").read_bytes(), 0o700)}
    if "2" in versions(choice):
        scripts.append("awg2-verify-profile.py")
        files[template("2")] = (KERNEL.encode(), 0o644)
    if "3.1" in versions(choice):
        scripts += ["awg3-datapath.sh", "awg3-uapi.py"]
        unit = (layer.ROOT / "overlay/systemd/awg3@.service").read_text()
        unit = unit.replace("/opt/antizapret-awg/", str(CODE) + "/")
        unit = unit.replace("[Service]", "[Service]\nEnvironment=PATH=/opt/az-awg-only:/usr/local/bin:/usr/sbin:/usr/bin:/bin")
        files[template("3.1")] = (unit.encode(), 0o644)
    for name in scripts:
        files[CODE / name] = ((layer.TOOLS / name).read_bytes(), 0o700)
    return files


def private(path, directory=False):
    st = path.lstat()
    require(path.resolve() == path and (stat.S_ISDIR(st.st_mode) if directory else
            stat.S_ISREG(st.st_mode) and st.st_nlink == 1) and not st.st_uid and not st.st_mode & 0o022,
            f"Небезопасный путь {path}")


def digest(path):
    private(path)
    body = path.read_bytes()
    if path.parent == ETC and path.suffix == ".conf":
        # Peer sections are mutable. Never accept extra executable directives in them.
        body, _, peers = body.partition(b"\n[Peer]")
        body = body.rstrip()
        for line in peers.splitlines():
            line = line.strip()
            require(not line or line.startswith(b"#") or line == b"[Peer]" or
                    line.partition(b"=")[0].strip() in (b"PublicKey", b"PresharedKey", b"AllowedIPs"),
                    f"Изменён профиль {path.name}")
    return hashlib.sha256(body).hexdigest()


def config_paths(record):
    yield STATE
    yield ETC / "server_host"
    for version in versions(record["selection"]):
        for ext in (".env", ".meta"):
            yield ETC / ("obfuscation" + INFO[version][1] + ext)
    for row in record["services"]:
        yield ETC / (row["iface"] + ".conf")
        if row["version"] == "3.1":
            for ext in (".env", ".v3"):
                yield ETC / (row["iface"] + ext)


def fingerprints(paths):
    return {str(p): digest(p) for p in paths}


def installed():
    private(MANIFEST)
    record = json.loads(MANIFEST.read_bytes())
    choice = record["selection"]
    require(record["schema"] == 1 and choice in GROUPS and type(record["removed"]) is bool,
            "Неизвестный формат отдельного AWG")
    rows = record["services"]
    require(len(rows) == len(GROUPS[choice]), "Неполный комплект AWG")
    for item, (svc, iface, prefix, _) in zip(rows, GROUPS[choice]):
        require(identity(svc, iface, prefix).items() <= item.items(), "Неверное имя службы AWG")
    require(record["configs"] == fingerprints(config_paths(record)), "Настройки сервера AWG изменены")
    return record


def check_units(record, fresh):
    for item in record["services"]:
        unit = item["unit"] + ".service"
        want = template(item["version"])
        text = aw.run("systemctl", "show", unit, "-p", "FragmentPath", "-p", "DropInPaths").stdout
        props = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        require(props.get("FragmentPath") == ("" if fresh else str(want)) and not props.get("DropInPaths"),
                "Чужая служба или переопределение " + unit)
        link = aw.UNITS / "multi-user.target.wants" / unit
        if os.path.lexists(link):
            require(not fresh and link.is_symlink() and link.resolve() == want, "Чужая ссылка " + str(link))
        if fresh:
            require(aw.run("systemctl", "is-active", "--quiet", unit, check=False).returncode,
                    "Служба уже работает " + unit)


def check_access_rules():
    tables = aw.run("nft", "list", "tables").stdout.splitlines()
    require("table inet az_hub_access" not in tables,
            "Остались правила доступа AZ Hub. Проверьте прежнюю установку, правила сохранены")


def verified_payload(action, record, files):
    # A v1.8 manifest has no validator. Only that one missing entry can be
    # introduced by update, and only at an unused path. Removal never adopts it.
    known = dict(files)
    validator = CODE / "az_awg_import.py"
    if str(validator) not in record["files"]:
        known.pop(validator)
        if action == "update":
            require(not os.path.lexists(validator), "Путь занят " + str(validator))
    require(record["files"] == fingerprints(known), "Файлы отдельного AWG изменены. Операция отменена")
    return known if action == "remove" else files


def preflight(args):
    require(not any(os.path.lexists(path) for path in
                    (aw.ETC / "services.env", aw.ETC / ".migrate-in-progress", aw.ETC / ".restore-in-progress",
                     Path("/var/lib/az-awg2-update/pending.json"), aw.DEST / "az_schedule.py",
                     aw.BIN / "awg-client")), "Обнаружена другая установка. Её профили не менялись")
    fresh = args.action in GROUPS
    for directory in (ETC, CODE, DATA):
        if os.path.lexists(directory):
            private(directory, True)
            if fresh:
                require(not any(directory.iterdir()), f"Каталог {directory} не пуст. Проверьте --awg-only restore")
    record = new_record(args) if fresh else installed()
    require(record["removed"] == (args.action == "restore"),
            "Проверьте состояние установки и команду --awg-only restore")
    writing = fresh or record["removed"]
    files = payload(record["selection"])
    if "3.1" in versions(record["selection"]):
        files[CODE / "amneziawg-go"] = (None, 0o700)
    if writing:
        for path in files:
            require(path.resolve() == path and not os.path.lexists(path), "Путь занят " + str(path))
        check_access_rules()
        host_guard.check_targets(record["services"])
    else:
        files = verified_payload(args.action, record, files)
    if args.action != "remove":
        require(record["base"] == host_guard.check_awg_base(), "Изменились адреса AntiZapret")
        if not fresh:
            az, _, dns = layer.stock_settings()
            require(all(row["dns"] == (str(az.ip) if row["prefix"].startswith("AZ") else dns)
                        for row in record["services"]), "Изменился DNS AntiZapret. Проверьте настройки базы")
    check_units(record, writing)
    return record, files


def dependencies(choice, files):
    if "2" in versions(choice):
        if (not shutil.which("awg") or not shutil.which("awg-quick") or
                subprocess.run(["modinfo", "amneziawg"], capture_output=True).returncode):
            subprocess.run(["bash", layer.DEPS, "--component-deps", "2"], check=True)
        aw.run("modprobe", "amneziawg")
    if "3.1" in versions(choice):
        if not (shutil.which("awg") and shutil.which("awg-quick")):
            subprocess.run(["bash", layer.DEPS, "--component-deps", "only31"], check=True)
        # Never replace the engine used by a different installation.
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as staging:
            aw.stage_engine(staging, Path(tmp), private_build=True)
            engine = Path(tmp) / "amneziawg-go"
            if not engine.exists():
                system_engine = shutil.which("amneziawg-go")
                require(system_engine, "Не обнаружен движок AWG 3.1")
                engine = Path(system_engine)
            files[CODE / "amneziawg-go"] = (engine.read_bytes(), 0o700)


def reload_units():
    aw.run("systemctl", "daemon-reload")


def provision(stack, record):
    fields = dict(MODE="parallel", LAYER2=0, LAYER3=0, **record["base"])
    for version in versions(record["selection"]):
        kind, suffix, mtu = INFO[version]
        services = [s for s in record["services"] if s["version"] == version]
        plan = dict(host=record["host"], kind=kind, suffix=suffix, services=services)
        fields.update(layer.provision(stack, plan, mtu, ETC, CODE))
    aw.replace(stack, STATE, aw.merge_state("", fields).encode())
    record["configs"] = fingerprints(config_paths(record))


def restore(stack, record):
    for item in record["services"]:
        unit = item["unit"]
        stack.callback(aw.stop_new, unit)
        aw.run("systemctl", "enable", "--now", unit)
        two = item["version"] == "2"
        layer.verify(item, ETC / "obfuscation.env", two, ETC, CODE)


def stop(stack, record):
    for row in record["services"]:
        unit = row["unit"]
        active = not aw.run("systemctl", "is-active", "--quiet", unit, check=False).returncode
        enabled = not aw.run("systemctl", "is-enabled", "--quiet", unit, check=False).returncode
        if active:
            stack.callback(aw.run, "systemctl", "start", unit)
        if enabled:
            stack.callback(aw.run, "systemctl", "enable", unit)
        aw.run("systemctl", "disable", "--now", unit)
        require(not Path("/sys/class/net", row["iface"]).exists(), f"Остался интерфейс {row['iface']}")


def apply(action, record, files):
    removing = action == "remove"
    writing = action in GROUPS or action == "restore"
    protected = None if removing else host_guard.snapshot()
    if not removing:
        dependencies(record["selection"], files)
        check_units(record, writing)
    if writing:
        check_access_rules()
        host_guard.check_targets(record["services"])
    with ExitStack() as stack:
        if removing:
            stop(stack, record)
        if action in GROUPS:
            for directory in (ETC, CODE, DATA):
                if not directory.exists():
                    directory.mkdir(mode=0o700)
                    stack.callback(directory.rmdir)
        stack.callback(reload_units)
        for path, (body, mode) in files.items():
            if writing or str(path) not in record["files"]:
                require(not os.path.lexists(path), "Путь занят " + str(path))
            else:
                require(digest(path) == record["files"][str(path)], "Изменился файл " + str(path))
            if removing or not path.exists() or path.read_bytes() != body or stat.S_IMODE(path.stat().st_mode) != mode:
                aw.replace(stack, path, None if removing else body, mode)
        reload_units()
        if not removing:
            check_units(record, False)
        if action in GROUPS:
            provision(stack, record)
        elif action == "restore":
            restore(stack, record)
        if not removing:
            host_guard.verify(protected)
            record["files"] = fingerprints(files)
        record["removed"] = removing
        aw.replace(stack, MANIFEST, (json.dumps(record, sort_keys=True) + "\n").encode())
        stack.pop_all()


def main(argv):
    parser = argparse.ArgumentParser(prog="bash install.sh --awg-only", allow_abbrev=False,
                                     description="Отдельный AWG поверх установленного AntiZapret")
    parser.add_argument("action", choices=(*GROUPS, "2.0", "update", "remove", "restore"))
    parser.add_argument("--host", help="домен или IPv4 для новых подключений")
    parser.add_argument("--ports", help="UDP через запятую, пара AntiZapret и VPN для каждой версии")
    parser.add_argument("--plan", action="store_true", help="только показать план")
    args = parser.parse_args(argv)
    if args.action == "2.0":
        args.action = "2"
    if args.action not in GROUPS and (args.host is not None or args.ports is not None):
        parser.error("Адрес и порты задаются только при установке")
    require(not os.geteuid(), "Запустите от root")
    os.umask(0o077)
    with ExitStack() as stack:
        if not args.plan:
            for path in (LOCK, aw.LOCK):
                lock = stack.enter_context(path.open("a"))
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record, files = preflight(args)
        print("Отдельный AmneziaWG. Бот, реестр, статистика и другие службы AZ Hub не устанавливаются.")
        for row in record["services"]:
            print(f'AWG {row["version"]} · {row["service"]} · {row["net"]} · UDP {row["port"]}')
        if args.action == "remove":
            print("Остановятся только указанные подключения AWG. Настройки, ключи клиентов и пакеты останутся.")
        elif args.action == "update":
            print("Обновятся программы и службы без перезапуска. Новый движок заработает после перезапуска AWG.")
        elif args.action == "restore":
            print("Будут активированы сохранённые профили и прежние клиентские ключи.")
        else:
            print("При необходимости установятся зависимости выбранных версий.")
            if args.ports is None or "auto" in args.ports:
                print("Свободные порты предварительные. Для закрепления укажите --ports.")
        if args.plan:
            return
        sys.stdout.flush()
        apply(args.action, record, files)
    print("Готово." if record["removed"] else "Готово. Проверка — az-awg status")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except subprocess.CalledProcessError as exc:
        sys.exit(f"Операция остановлена. Команда {Path(exc.cmd[0]).name} завершилась с кодом {exc.returncode}")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        sys.exit(f"Операция остановлена. {exc}")
