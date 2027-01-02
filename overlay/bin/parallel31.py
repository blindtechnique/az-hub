#!/usr/bin/env python3
"""Add an independent userspace layer without reconfiguring existing interfaces."""
import argparse
import signal
import shutil
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from functools import partial

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "obfuscation"))
import awg3_obfuscate as gen
import bot_upgrade
import az_paths
import host_guard
import az_prompt
from awg_state import protect
import client_endpoints
import client_mimic
import client_testa

DEST = Path("/opt/antizapret-awg")
ETC = Path("/etc/amnezia/amneziawg")
LOCK = Path("/run/antizapret-awg.lock")
KNOT = Path("/etc/knot-resolver/kresd.conf")
UNITS = Path("/etc/systemd/system")
BIN = Path("/usr/local/bin")
PRIMARY = [("antizapret3", "antizapret-awg3", "AZ3", "AZ_SUBNET"),
           ("vpn3", "vpn-awg3", "VPN3", "VPN_SUBNET")]
# (client service, interface, key prefix, previous subnet key)
TARGETS = [("antizapret31", "az-awg31", "AZ31", "AZ3_SUBNET"),
           ("vpn31", "vpn-awg31", "VPN31", "VPN3_SUBNET")]


def run(*args, check=True, data=None):
    return subprocess.run(args, check=check, input=data, text=True, stdout=subprocess.PIPE)


def read_state(path):
    values = {}
    for line in path.read_text().splitlines():
        key, sep, raw = line.partition("=")
        if sep and re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            values[key] = " ".join(shlex.split(raw, comments=True))
    return values


def atomic(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def replace(stack, path, data, mode=0o600):
    if path.is_symlink():
        raise ValueError(f"Не заменяю символьную ссылку {path}")
    if path.exists():
        stack.callback(atomic, path, path.read_bytes(), path.stat().st_mode & 0o777)
    else:
        stack.callback(path.unlink, missing_ok=True)
    if data is None:
        path.unlink(missing_ok=True)
    else:
        atomic(path, data, mode)


def settings(prefix, iface, port, net, old):
    base = str(net.network_address).rsplit(".", 1)[0]
    source = prefix[:-1] + "_DNS"
    result = {prefix+"_IFACE": iface, prefix+"_PORT": port, prefix+"_SUBNET": base,
              prefix+"_DNS": old[source], prefix+"_SPLIT": int(prefix.startswith("AZ"))}
    if prefix.startswith("VPN") and old.get(source + "_AUTO") == old[source]:
        result[prefix + "_DNS_AUTO"] = old[source]
    return result



def occupied_ports(old):
    used = {int(v) for k, v in old.items() if "PORT" in k and v.isdigit()}
    # Include ports redirected by AntiZapret even when ss has no listener.
    used.update((22, 53, 80, 443, 504, 508, 540, 580, 1194, 50080, 50443, 51080, 51443, 52080, 52443))
    for line in run("ss", "-Hlun").stdout.splitlines():
        used.add(int(line.split()[-2].rsplit(":", 1)[1]))
    return used


def port_input(label, default, used):
    while True:
        raw = (az_prompt.choice(f"{label}, UDP", default) if str(default).isdigit()
               else az_prompt.field(f"{label}, UDP", default))
        if not raw or raw == default:
            return default
        if re.fullmatch(r"[1-9][0-9]{0,4}", raw) and int(raw) <= 65535:
            if raw == default or int(raw) not in used:
                return raw
        print("Нужен свободный UDP-порт 1–65535. Проверьте также резерв AntiZapret.")


VLESS_RESERVATION = Path("/etc/antizapret-vless/reserved.json")


def allocate(old, requested, layers, interactive=False):
    used = occupied_ports(old)
    networks = [ipaddress.ip_network(v + ".0/24") for k, v in old.items() if "SUBNET" in k and v]
    # A stopped VLESS namespace has no routes. Honour its persistent reservation
    # while holding the same allocation lock. Never open VLESS credentials.
    if VLESS_RESERVATION.exists():
        networks.extend(ipaddress.IPv4Network(v) for v in json.loads(VLESS_RESERVATION.read_text()))
    for row in json.loads(run("ip", "-j", "-4", "route", "show", "table", "all").stdout):
        dst = row.get("dst", "default")
        if dst != "default":
            networks.append(ipaddress.ip_network(dst, strict=False))
    links = {r["ifname"] for r in json.loads(run("ip", "-j", "link", "show").stdout)}
    ports = requested.split(",") if requested else ["auto"] * len(layers)
    if len(ports) != len(layers):
        raise ValueError("Нужно UDP-портов для 3.1: " + str(len(layers)))
    if interactive and not requested:
        print("Новые UDP-порты AWG 3.1. Enter подберёт свободный порт.")
        for i, label in enumerate(("AntiZapret (раздельный)", "VPN (полный)")):
            ports[i] = port_input(label, "авто", used | {int(x) for x in ports if x.isdigit()})
            if ports[i] == "авто":
                ports[i] = "auto"
    reserved = {int(x) for x in ports if x.isdigit()}
    result = []
    for (svc, iface, prefix, source), raw in zip(layers, ports):
        if iface in links or iface in old.values() or Path("/run/amneziawg", iface+".sock").exists():
            raise ValueError(f"Интерфейс {iface} уже используется")
        if raw == "auto":
            free = sorted(set(range(20000, 60000)) - used - reserved)
            if not free:
                raise ValueError("Нет свободного UDP-порта")
            port = secrets.choice(free)
        else:
            port = int(raw)
        if not 1 <= port <= 65535 or port in used:
            raise ValueError(f"Недопустимый или занятый UDP-порт {port}")
        used.add(port)
        base = ipaddress.ip_network(old[source] + ".0/24")
        pool = base.supernet(new_prefix=16)
        # Keep AntiZapret split and full tunnel addresses in their respective aggregates.
        candidates = list(pool.subnets(new_prefix=24))
        index = candidates.index(base) + 1
        net = next((n for n in candidates[index:] + candidates[:index]
                    if n.is_private and not any(n.overlaps(other) for other in networks)), None)
        if net is None:
            raise ValueError(f"Нет свободной /24 в {pool}")
        networks.append(net)
        result.append((svc, iface, prefix, port, net))
    return result


def deploy_updater(stack, dest, bindir):
    source = ROOT.parent / "update.sh"
    command = bindir / "az-awg2-update"
    replace(stack, command, source.read_bytes(), 0o755)
    if not os.access(command, os.X_OK):
        raise ValueError(f"Не запускается {command}")
    branch = branch_name()
    replace(stack, dest / ".layer-branch", (branch + "\n").encode(), 0o644)


def ensure_client_dependencies(dest):
    if dest == Path("/opt/antizapret-awg"):
        client_testa.ensure_crypto()


def deploy(stack, dest, bindir):
    from az_install_manifest import checkout_paths
    modules = checkout_paths(ROOT.parent)
    ensure_client_dependencies(dest)
    deploy_updater(stack, dest, bindir)
    for name in ("clients", "bot.env", "install-state.env", "expiry.tsv"):
        path = az_paths.data(dest) / name
        if path.exists() or path.is_symlink():
            protect(path)
    # Only management code. No package installation, kernel reload, global timers
    # or replacement of the running Go executable.
    names = [
        "az_paths.py", "az_state_readers.py", "awg_archive.py", "awg_rollback.py", "az_kmod.py", "az_bot_runtime.py", "az_bot_envs.py", "client_endpoints.py", "bot_upgrade.py", "awg_state.py", "awg-backup.sh",
        *modules.DOCTOR_MODULES, "awg-doctor.sh",
        "awg-export.py",
        "awg-obfuscation.sh",
        "awg-selftest.py",
        *modules.REGISTRY_MODULES, *modules.STATS_MODULES, *modules.MTPROXYL_MODULES, *modules.CALL_MODULES, *modules.MOVE_MODULES,
        *modules.NODE_READERS,
        "awg_stats.py", "az_geo.py", "az_audit.py", "az_approval.py", "az_schedule.py", "az_awg_import.py", "az_reports.py", "az_ovpn_events.py", "az_console.py", "az_console_info.py", "az_console_common.py", "az_console_card.py", "az_console_connections.py", "az_console_delivery.py", "az_console_files.py", "az_console_components.py", "az_console_protocols.py", "az_job_limits.py", "az_identity.py", "az_clients.py", "az_share.py", "az_incy.py", "az_router.py",
        "az_access.py", "az_quota.py", "az_speed.py", "az_queues.py", "az_ovpn_speed.py", "az_vless_speed.py",
        "awg3-datapath.sh",
        "awg3-uapi.py",
        "client-awg.sh",
        "client_testa.py",
        "awg-doctor-deep.py", "awg-doctor-vless.py",
        "awg-knot-view.sh",
        "awg-reintegrate.sh",
        "awg2-verify-profile.py",
        "awg-upstream-check.sh",
        "az_setup_runner.py", "az_base_update.py", "az_list_guard.py", "az_dns_guard.py", "az_warp.py",
    ]
    for name in names:
        replace(stack, dest / name, (ROOT / "bin" / name).read_bytes(), 0o755)
    replace(stack, dest / "hub_update.py", (ROOT.parent / "bot/hub_update.py").read_bytes(), 0o644)
    console = bindir / "az-hub"
    if not os.path.lexists(console):
        console.symlink_to(dest / "az_schedule.py")
        stack.callback(console.unlink, missing_ok=True)
    replace(stack, dest / "awg3_obfuscate.py",
            (ROOT / "obfuscation/awg3_obfuscate.py").read_bytes(), 0o755)
    replace(stack, dest / "awg_obfuscate.py",
            (ROOT / "obfuscation/awg_obfuscate.py").read_bytes(), 0o755)

    record_revision(stack, dest)


def record_revision(stack, dest, *, short=False):
    from component_bundle import revision
    label = revision(ROOT.parent)
    if label:
        sha = label.splitlines()[0]
        replace(stack, dest / ".layer-rev", (sha[:12] if short else sha) + b"\n", 0o644)


def branch_name():
    branch = os.environ.get("AWG_REPO_BRANCH") or "alpha"
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", branch):
        raise ValueError("Недопустимое имя ветки")
    return branch


def stage_engine(stack, bindir, *, private_build=False):
    with tempfile.TemporaryDirectory() as tmp:
        candidate = Path(tmp) / "engine"
        subprocess.run(["bash", ROOT.parent / "patches/antizapret-awg-integration.sh",
                        "--prepare-go31"], check=True,
                       env=dict(os.environ, NEEDRESTART_MODE="l", AWG_STAGE_ENGINE=str(candidate),
                                AWG_PRIVATE_BUILD="1" if private_build else "0"))
        if candidate.exists():
            replace(stack, bindir / "amneziawg-go", candidate.read_bytes(), 0o755)


def sync_template(stack, units, *, install=False):
    """Refresh only the stock pre-hardening unit. Never restart a tunnel."""
    template = units / "awg3@.service"
    if template.is_symlink():
        return
    if template.exists():
        legacy = "533a0a52af0026af5e46e5fa6d6b210687132b5879b0dbfe1542220ed8034163"
        if not template.is_file() or hashlib.sha256(template.read_bytes()).hexdigest() != legacy:
            return
    elif not install:
        return
    stack.callback(run, "systemctl", "daemon-reload")
    replace(stack, template, (ROOT / "systemd/awg3@.service").read_bytes(), 0o644)
    run("systemctl", "daemon-reload")


def prepare_runtime(stack, dest, units, bindir):
    # Keep running processes intact. Roll back the binary if either new unit fails.
    stage_engine(stack, bindir)
    sync_template(stack, units, install=True)
    doctor = bindir / "awg-doctor"
    if not os.path.lexists(doctor):
        doctor.symlink_to(dest / "awg-doctor.sh")
        stack.callback(doctor.unlink, missing_ok=True)


def choose(title, choices, default):
    values = list(choices)
    if az_prompt.interactive():
        return az_prompt.select_value(title, values, default)
    print(title)
    for index, value in enumerate(values, 1):
        print(f"  {index}) {value}")
    while True:
        answer = az_prompt.choice("Выбор", default)
        if answer in values:
            return answer
        if answer.isdecimal() and 1 <= int(answer) <= len(values):
            return values[int(answer) - 1]
        print("Выберите номер или название из списка.")


def options(args):
    interactive = sys.stdin.isatty() and not args.plan and not args.defaults
    def option(value, title, choices, default):
        if value is not None:
            return value
        return choose(title, choices, default) if interactive else default

    preset = option(args.preset31, "Обфускация AWG 3.1. Для полного набора функций выберите medium или выше.",
                    gen.PRESETS, "medium")
    template = option(args.template31, "Мимикрия пакетов 3.1. Для первого подключения рекомендуем web. MTU по умолчанию 1380.", ["auto", *gen.TEMPLATES], "auto")
    fp = option(args.fp31, "Профиль браузера 3.1", gen.BFP, "chrome")
    cookies = option(args.cookies31, "DisableCookies. Значение on отключает cookie-ответы при нагрузке.",
                     ["on", "off"], "on")
    host = args.host31
    if host is None and interactive:
        host = az_prompt.field("Домен для мимикрии 3.1 · Enter для автовыбора",
                               hint="Адрес подключения задаётся дальше.")
    if host:
        host = client_mimic.domain(host)
    return preset, "" if template == "auto" else template, fp, cookies, host or ""


def merge_state(original, fields):
    # Preserve unrelated settings and comments, replacing only the selected fields.
    lines = [line for line in original.splitlines(keepends=True)
             if line.partition("=")[0] not in fields]
    return "".join(lines) + "\n" + "".join(f"{k}={shlex.quote(str(v))}\n" for k, v in fields.items())


def stop_new(unit):
    run("systemctl", "disable", "--now", unit)
    run("systemctl", "reset-failed", unit, check=False)


def read_profile_flag(path, key):
    return bot_upgrade.field(path.read_text(), "AWG_" + key)


def endpoint_slot(old, etc):
    if old.get("LAYER31") == "1":
        return "31"
    profile = etc / "obfuscation3.env"
    if old.get("LAYER3") == "1" and profile.is_file() and read_profile_flag(profile, "RandomTrailers") == "on":
        return "3"
    return None


def port_rows(old, etc):
    layers = []
    if old.get("LAYER2", "1") == "1":
        layers.append(("2.0", ""))
    slot = endpoint_slot(old, etc)
    if slot:
        layers.append(("3.1", slot))
    for version, suffix in layers:
        for service, prefix in (("antizapret", "AZ"), ("vpn", "VPN")):
            key = prefix + suffix
            if old.get(key + "_PORT"):
                yield version, service + suffix, key, old[key + "_PORT"]


def port_summary(old, etc):
    for version, service, _, number in port_rows(old, etc):
        print(f"AWG {version} · {service} · UDP {number}")
    print("Смена работающих портов с подтверждением — пункт 7 или install.sh --ports.")


def replace_number(data, key, previous, new):
    pattern = rb"(?m)^([ \t]*" + key + rb"[ \t]*=[ \t]*)(['\x22]?)([0-9]+)\2([ \t]*(?:#.*)?\r?)$"
    matches = list(re.finditer(pattern, data))
    if len(matches) != 1 or matches[0][3] != previous.encode():
        raise ValueError(f"{key.decode()} расходится с services.env. Проверьте awg-doctor")
    start, end = matches[0].span(3)
    return data[:start] + new.encode() + data[end:]


def live_port(iface, expected):
    if run("awg", "show", iface, "listen-port").stdout.strip() != expected:
        raise ValueError(f"{iface} не подтвердил UDP {expected}. Проверьте awg-doctor")


def set_port(iface, number):
    run("awg", "set", iface, "listen-port", number)
    live_port(iface, number)


def configure_ports(args, etc=ETC, dest=DEST):
    services = etc / "services.env"
    old = read_state(services)
    if old.get("MODE") != "parallel" or any((etc / n).exists() for n in
                                             (".restore-in-progress", ".migrate-in-progress")):
        raise ValueError("Нужна завершённая установка в режиме parallel")
    if args.plan:
        port_summary(old, etc)
        return
    if not sys.stdin.isatty():
        raise ValueError("Смена действующих портов требует подтверждения в терминале")
    used = occupied_ports(old)
    changes = []
    print("Enter сохраняет текущий порт. Откройте новые UDP-порты в firewall VPS и у провайдера.")
    for version, service, key, previous in port_rows(old, etc):
        new = port_input(f"AWG {version} · {service}", previous, used)
        if new == previous:
            continue
        used.add(int(new))
        iface = old[key + "_IFACE"]
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", iface):
            raise ValueError("Некорректное имя интерфейса")
        live_port(iface, previous)
        files = client_endpoints.client_files(dest, service)
        changes.append((iface, key, previous, new, files))
    if not changes:
        print("Порты остались прежними.")
        return
    for iface, _, previous, new, files in changes:
        print(f"{iface}    UDP {previous} → {new}    клиентских файлов на VPS — {len(files)}")
    print("Старые порты перестанут принимать подключения AWG. Правила внешнего firewall останутся прежними.")
    print("Сохранённые файлы, ссылки и QR обновятся. На устройствах смените порт или импортируйте файл заново.")
    print("Если SSH идёт через этот VPN, используйте прямое подключение к VPS.")
    if az_prompt.interactive():
        preview = [f"{iface} · UDP {previous} → {new} · файлов {len(files)}"
                   for iface, _, previous, new, files in changes]
        preview.extend(["Проверьте прямой SSH и откройте новые порты у провайдера.",
                        "Старые порты отключатся. Файлы, ссылки и QR на сервере обновятся.",
                        "На устройствах смените порт или импортируйте файл заново."])
        approved = az_prompt.review("Смена портов AWG", preview, "Переключить порты")
    else:
        approved = bot_upgrade.yes("Переключить указанные интерфейсы и закрыть их прежние порты?")
    if not approved:
        print("Изменений нет.")
        return
    with ExitStack() as stack:
        fields = {}
        for iface, key, previous, new, files in changes:
            conf = etc / (iface + ".conf")
            replace(stack, conf, replace_number(conf.read_bytes(), b"ListenPort", previous, new))
            env = etc / (iface + ".env")
            if key not in ("AZ", "VPN") or (env.is_file() and re.search(rb"(?m)^PORT\s*=", env.read_bytes())):
                replace(stack, env, replace_number(env.read_bytes(), b"PORT", previous, new))
            fields[key + "_PORT"] = new
            client_endpoints.rewrite_clients(files, dest, stack, replace,
                                             partial(client_endpoints.change_endpoint, port=new))
        replace(stack, services, merge_state(services.read_text(), fields).encode())
        refresh_client_tools(dest, stack)
        refresh_bot_code(dest, stack)
        # Switch only after every export succeeded. Undo even a partially failed bind.
        for iface, _, previous, new, _ in changes:
            live_port(iface, previous)
            stack.callback(set_port, iface, previous)
            set_port(iface, new)
        stack.pop_all()
    print("Новые порты подтверждены через awg. Запросите обновлённые файлы в Telegram.")


def refresh_bot_code(dest, stack):
    # Older bots show only the AntiZapret host. Refresh code without editing
    # bot.env or administrator IDs. Keep the frontend and workers together.
    deploy_updater(stack, dest, BIN)
    script = dest / "bot/awg_bot.py"
    if (UNITS / "awg-bot.service").is_file() and script.is_file():
        edits = bot_upgrade.bot_files(ROOT.parent, dest)
        edits += bot_upgrade.isolated_files(dest, UNITS, edits)
        if any(not path.is_file() or path.read_bytes() != content for path, content, _ in edits):
            bot_upgrade.apply(edits, stack, replace, run)


def refresh_client_tools(dest, stack):
    ensure_client_dependencies(dest)
    for name in ("clients", "bot.env", "install-state.env", "expiry.tsv"):
        path = az_paths.data(dest) / name
        if path.exists() or path.is_symlink():
            protect(path)
    # A VPS upgrading from main may still have a client generator that ignores overrides.
    for name in ("az_paths.py", "az_state_readers.py", "client-awg.sh", "awg-export.py", "awg_archive.py", "client_endpoints.py", "bot_upgrade.py", "awg_state.py", "awg-backup.sh", *az_paths.DOCTOR_MODULES, "awg-doctor.sh",
                 "awg-doctor-deep.py", "awg-doctor-vless.py", "awg3-uapi.py", "client_testa.py"):
        source = ROOT / "bin" / name
        target = dest / name
        if not target.exists() or target.read_bytes() != source.read_bytes():
            replace(stack, target, source.read_bytes(), 0o755)


def configure_mimic(args, etc=ETC, dest=DEST):
    services = etc / "services.env"
    old = read_state(services)
    slot = endpoint_slot(old, etc)
    if not slot or old.get("MODE") != "parallel" or any((etc / n).exists() for n in
                                                        (".restore-in-progress", ".migrate-in-progress")):
        raise ValueError("Нужна завершённая установка AWG 3.1")
    profile = read_state(etc / f"obfuscation{slot}.env")
    meta = read_state(etc / f"obfuscation{slot}.meta")
    prefix = "AWG_MIMIC" + slot + "_"
    current = old.get(prefix + "HOST")
    print("Маскировка клиентов 3.1 — " + (current or "исходные пакеты профиля"))
    if meta.get("META_HOST"):
        print("При создании исходного профиля указан домен " + meta["META_HOST"])
    print("Меняются только клиентские I-пакеты. Адрес подключения, порты и серверный профиль сохраняются.")
    if args.plan:
        return
    if not sys.stdin.isatty():
        raise ValueError("Для смены маскировки требуется подтверждение в терминале")
    if az_prompt.interactive():
        raw = az_prompt.select_value("Маскировка AWG 3.1", ("domain", "auto", "profile"), "domain",
                                     labels=("Указать домен", "Случайный домен", "Исходный профиль"))
        if raw == "domain":
            raw = az_prompt.field("Новый домен")
    else:
        raw = input("Новый домен, auto (случайный), profile (исходные пакеты) или Enter для выхода ").strip()
    if not raw:
        return
    if raw.lower() == "profile":
        host = ""
        values = {k: profile.get("AWG_" + k, "") for k in client_mimic.KEYS}
        print("Вернутся исходные I-пакеты серверного профиля.")
    else:
        host = secrets.choice(gen.HOSTPOOLS["tls"]) if raw.lower() == "auto" else client_mimic.domain(raw)
        print("Домен маскировки — " + host)
        values = client_mimic.packets(profile, meta, host, int(old.get("MTU" + slot) or 1380))
    files = [path for svc in ("antizapret", "vpn")
             for path in client_endpoints.client_files(dest, svc + slot)]
    regular = [path for path in files if not client_testa.saved_preset(path.read_text().splitlines())]
    if len(regular) != len(files):
        print(f"Клиенты с индивидуальной маскировкой сохранят свой I1 ({len(files) - len(regular)}).")
    files = regular
    update = files and bot_upgrade.yes(f"Обновить также сохранённые файлы 3.1 ({len(files)}), ссылки и QR?")
    print("Прежние клиенты смогут подключаться. Для новой маскировки импортируйте обновлённый файл.")
    if az_prompt.interactive():
        approved = az_prompt.review("Проверка маскировки AWG 3.1", [
            host or "Исходный профиль", f"Обновить файлов · {len(files) if update else 0}",
            "Прежние клиенты сохранят доступ. Для новой маскировки нужен повторный импорт."])
    else:
        approved = bot_upgrade.yes("Применить выбор для AWG 3.1?")
    if not approved:
        print("Изменений нет.")
        return
    fields = {prefix + "HOST": host}
    fields.update({prefix + k: values[k] if host else "" for k in client_mimic.KEYS})
    with ExitStack() as stack:
        refresh_client_tools(dest, stack)
        refresh_bot_code(dest, stack)
        if update:
            client_endpoints.rewrite_clients(files, dest, stack, replace,
                                             lambda data: client_mimic.rewrite(data, values))
        replace(stack, services, merge_state(services.read_text(), fields).encode())
        stack.pop_all()
    print("Маскировка для выдачи 3.1 сохранена.")


def endpoint_summary(fields, rewrites):
    lines = []
    for key, address in fields.items():
        version = "2.0" if key == "AWG_ENDPOINT2" else "3.1"
        lines.append(f"Адрес AWG {version} · {address or 'из AntiZapret'}")
    for clients, address in rewrites:
        lines.append(f"Обновить файлов · {len(clients)} · {address or 'адрес из AntiZapret'}")
    if rewrites:
        lines.append("Для смены адреса на устройстве повторно импортируйте конфиг.")
    return lines


def configure_endpoints(args, etc=ETC, dest=DEST):
    services = etc / "services.env"
    old = read_state(services)
    if old.get("MODE") != "parallel":
        raise ValueError("Для настройки адресов нужен режим parallel")
    if any((etc / name).exists() for name in (".restore-in-progress", ".migrate-in-progress")):
        raise ValueError("Сначала завершите восстановление или миграцию")
    interactive = sys.stdin.isatty() and not args.defaults and not args.plan
    port_summary(old, etc)
    fields, rewrites = client_endpoints.choose(args, old, endpoint_slot(old, etc), dest, interactive)
    if args.plan:
        print("Только план. Файлы не изменены.")
        return
    if not (fields or rewrites):
        return
    if interactive and az_prompt.interactive() and not az_prompt.review(
            "Адреса подключения AWG", endpoint_summary(fields, rewrites)):
        return
    with ExitStack() as stack:
        refresh_client_tools(dest, stack)
        if fields:
            replace(stack, services, merge_state(services.read_text(), fields).encode())
        client_endpoints.apply(rewrites, dest, stack, replace)
        refresh_bot_code(dest, stack)
        stack.pop_all()
    print("Настройки адресов сохранены. Туннели продолжают работать.")


def install(args, etc=ETC, dest=DEST, knot=KNOT, units=UNITS, bindir=BIN):
    services = etc / "services.env"
    old = read_state(services)
    if old.get("MODE") != "parallel":
        raise ValueError("Для обновления без изменения AWG2 нужен режим parallel. Старые replace/keep оставлены без изменений")
    if any((etc / name).exists() for name in (".restore-in-progress", ".migrate-in-progress")):
        raise ValueError("Сначала завершите восстановление или миграцию")
    primary = old.get("LAYER3", "0") == "0"
    existing = etc / "obfuscation3.env"
    if primary:
        if old.get("LAYER2", "1") != "1" or not (etc / "obfuscation.env").is_file():
            raise ValueError("Не найден действующий профиль AWG2")
        for prefix in ("AZ", "VPN"):
            if not all(old.get(prefix + "_" + k) for k in ("IFACE", "PORT", "SUBNET", "DNS")):
                raise ValueError("Неполные параметры AWG2 в services.env")
            if not (etc / (old[prefix + "_IFACE"] + ".conf")).is_file():
                raise ValueError("Не найден конфиг AWG2 для " + prefix)
        old = {k: v for k, v in old.items() if not k.startswith(("AZ3_", "VPN3_"))}
    elif not existing.is_file():
        raise ValueError("Нет сохранённого профиля 3.x")
    port_summary(old, etc)
    already = old.get("LAYER31") == "1" or (
        not primary and read_profile_flag(existing, "RandomTrailers") == "on")
    interactive = sys.stdin.isatty() and not args.defaults and not args.plan
    if already:
        if args.ports31:
            raise ValueError("3.1 уже работает. Для смены портов используйте install.sh --ports")
        if args.host31 is not None:
            raise ValueError("3.1 уже работает. Для смены маскировки используйте --mimic31")
        if old.get("LAYER31") == "1":
            if primary or not all((etc / ("obfuscation31." + ext)).is_file() for ext in ("env", "meta")):
                raise ValueError("Неполный профиль 3.1")
            for _, iface, _, _ in TARGETS:
                if not all((etc / (iface + ext)).is_file() for ext in (".conf", ".env", ".v3")):
                    raise ValueError(f"Неполный слой 3.1 ({iface})")
        print("3.1 уже настроен. Ключи, порты и профили сохраняются.")
        fields, rewrites = client_endpoints.choose(args, old, endpoint_slot(old, etc), dest, interactive)
        if not args.plan:
            edits = bot_upgrade.prepare(dest, units, interactive, branch_name())
            if interactive and az_prompt.interactive() and not az_prompt.review(
                    "Обслуживание AWG 3.1", ["Ключи, порты и профили сохраняются.",
                    "Обновятся инструменты управления.", *endpoint_summary(fields, rewrites)]):
                return
            with ExitStack() as stack:
                deploy(stack, dest, bindir)
                if fields:
                    replace(stack, services, merge_state(services.read_text(), fields).encode())
                client_endpoints.apply(rewrites, dest, stack, replace)
                bot_upgrade.apply(edits, stack, replace, run)
                stack.pop_all()
            if interactive and bot_upgrade.yes("Отдельно настроить домен маскировки клиентов 3.1 (пункт 8)?"):
                configure_mimic(args, etc, dest)
            if interactive and bot_upgrade.yes("Отдельно настроить работающие UDP-порты (пункт 7)?"):
                configure_ports(args, etc, dest)
        return
    if any(k.startswith(("LAYER31", "IFACE31", "PORT31", "SUBNET31", "MTU31", "AZ31_", "VPN31_")) for k in old):
        raise ValueError("В services.env уже есть параметры 3.1. Проверьте состояние перед добавлением")
    if not knot.is_file():
        raise ValueError(f"Нет конфигурации DNS AntiZapret {knot}")
    resolvers = [unit for unit in ("kresd@1", "kresd@2", "knot-resolver")
                 if run("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0]
    if not resolvers:
        raise ValueError("Нет активной службы Knot Resolver")
    layers = PRIMARY if primary else TARGETS
    targets = allocate(old, args.ports31, layers, interactive)
    planned = [dict(iface=iface, unit="awg3@"+iface, port=port, net=str(net))
               for _, iface, _, port, net in targets]
    host_guard.check_targets(planned)
    mtu = int(old.get("MTU3") or 1380)
    state = dict(LAYER3=1, MTU3=mtu) if primary else dict(LAYER31=1, MTU31=mtu)
    profile_name = "obfuscation3" if primary else "obfuscation31"
    paths = [etc / (profile_name + ".env"), etc / (profile_name + ".meta")]
    for svc, iface, prefix, port, net in targets:
        state.update(settings(prefix, iface, port, net, old))
        paths.extend(etc / (iface + ext) for ext in (".conf", ".env", ".v3"))
        paths.append(az_paths.data(dest) / "clients" / svc)
        unit = "awg3@" + iface
        if run("systemctl", "is-enabled", unit, check=False).returncode == 0 or \
                run("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0:
            raise ValueError(f"Служба {unit} уже используется")
        print(f"{svc}   {iface}   UDP {port}   {net}   MTU {mtu}")
    for path in paths:
        if os.path.lexists(path):
            raise ValueError(f"Уже существует {path}. Перезапись запрещена")
    preset, template, fp, cookies, host = options(args)
    print(f"Профиль 3.1, {preset}, мимикрия {template or 'auto'}, {fp}. RandomTrailers=on, DisableCookies={cookies}.")
    print("Действующие туннели сохраняются. При обновлении DNS-правил Knot возможна короткая пауза DNS.")
    fields, rewrites = client_endpoints.choose(args, old, "3" if primary else "31", dest, interactive)
    state.update(fields)
    if args.plan:
        print("Только план. Автоматический порт при установке может измениться.")
        if not shutil.which("amneziawg-go"):
            print("Будет установлен amneziawg-go.")
        return
    edits = bot_upgrade.prepare(dest, units, interactive, branch_name())
    if interactive and az_prompt.interactive():
        preview = [f"{svc} · UDP {port} · {net}" for svc, _, _, port, net in targets]
        preview.extend([f"Профиль · {preset} · MTU {mtu}", f"Шаблон · {template or 'авто'} · {fp}",
                        f"Домен имитации · {host or 'авто'}", f"DisableCookies · {cookies}",
                        *endpoint_summary(fields, rewrites),
                        "Действующие туннели сохранятся. Возможна короткая пауза DNS."])
        if not shutil.which("amneziawg-go"):
            preview.append("Будет установлен amneziawg-go.")
        if not az_prompt.review("Проверка AWG 3.1", preview, "Добавить AWG 3.1"):
            return
    profile = gen.generate(preset=preset, template=template, fp=fp, custom_host=host,
                           mtu=mtu, random_trailers="on", disable_cookies=cookies)
    native = gen.to_interface_block(profile, v3=False)
    native_keys = {gen.UAPI_NAMES[k] for k in gen.IFACE_KEYS_20}
    extra = "\n".join(line for line in gen.to_uapi(profile).splitlines()
                      if line.partition("=")[0] not in native_keys)
    meta = f"META_PRESET={preset}\nMETA_TEMPLATE={template}\nMETA_FP={fp}\nMETA_HOST={host}\nMETA_MTU={mtu}\n"
    protected = host_guard.snapshot()
    with ExitStack() as rollback:
        prepare_runtime(rollback, dest, units, bindir)
        deploy(rollback, dest, bindir)
        replace(rollback, paths[0], (gen.to_env(profile) + "\n").encode())
        replace(rollback, paths[1], meta.encode())
        for svc, iface, prefix, port, net in targets:
            key = run("awg", "genkey").stdout.strip()
            if not key or not run("awg", "pubkey", data=key + "\n").stdout.strip():
                raise ValueError("Не удалось создать ключ нового интерфейса")
            conf = (f"[Interface]\nPrivateKey = {key}\nAddress = {net[1]}/24\n"
                    f"ListenPort = {port}\nMTU = {mtu}\n{native}\n")
            env = f"SUBNET={net}\nPORT={port}\nMTU={mtu}\n"
            env += "NAT=0\nDNS=" + shlex.quote(state[prefix+"_DNS"])
            for ext, text in ((".conf", conf), (".env", env+"\n"), (".v3", extra+"\n")):
                replace(rollback, etc / (iface + ext), text.encode())
            unit = "awg3@" + iface
            rollback.callback(stop_new, unit)
            run("systemctl", "enable", "--now", unit)
            run("systemctl", "is-active", "--quiet", unit)
            addresses = json.loads(run("ip", "-j", "-4", "addr", "show", "dev", iface).stdout)
            if not any(a["local"] == str(net[1]) and a["prefixlen"] == 24
                       for link in addresses for a in link["addr_info"]):
                raise ValueError(f"{iface}: нет адреса {net[1]}/24")
            if run("awg", "show", iface, "listen-port").stdout.strip() != str(port):
                raise ValueError(f"{iface}: не подтверждён UDP-порт {port}")
            helper = dest / "awg3-uapi.py"
            run(sys.executable, helper, "verify", iface, etc / (iface + ".v3"))
        updated = merge_state(services.read_text(), state).encode()
        original = knot.read_bytes()
        restarted = []

        def undo_dns():
            if not knot.exists() or knot.read_bytes() != original:
                # Keep the owner and permissions of the existing resolver configuration.
                knot.write_bytes(original)
            for unit in reversed(restarted):
                if run("systemctl", "restart", unit, check=False).returncode:
                    print(f"Проверьте восстановление DNS: {unit}", file=sys.stderr)

        rollback.callback(undo_dns)
        with tempfile.NamedTemporaryFile(dir=etc) as pending:
            pending.write(updated)
            pending.flush()
            subprocess.run(["bash", dest / "awg-knot-view.sh"], check=True,
                           env=dict(os.environ, AWG_SERVICES=pending.name, AWG_KRESD=str(knot),
                                    AWG_DEFER_DNS="1"))
        if knot.read_bytes() != original:
            for resolver in resolvers:
                restarted.append(resolver)
                run("systemctl", "restart", resolver)
                run("systemctl", "is-active", "--quiet", resolver)
        replace(rollback, services, updated)
        client_endpoints.apply(rewrites, dest, rollback, replace)
        bot_upgrade.apply(edits, rollback, replace, run)
        saved = az_paths.data(dest) / "install-state.env"
        if primary and saved.is_file():
            data = merge_state(saved.read_text(), dict(AWG_VER="both", AWG_PRESET3=preset,
                                                       AWG_TEMPLATE3=template))
            replace(rollback, saved, data.encode())
        host_guard.verify(protected)
        rollback.pop_all()
    if dest == Path("/opt/antizapret-awg"):
        if subprocess.run(["/usr/bin/python3", "-IB", dest / "az_ovpn_speed.py", "--install"]).returncode:
            print("Скорость OpenVPN недоступна. Проверьте az-hub --ovpn-speed status.")
    print("Сервисы для новых клиентов — " + ", ".join(t[0] for t in targets))
    print("Слой 3.1 добавлен. Откройте указанные UDP-порты в сетевом экране сервера.")


def interrupted(signum, _frame):
    raise InterruptedError(f"Сигнал {signum}, установка прервана")


def acquire_operation_lock(lock, *, refresh):
    # The statistics and expiry timers can run between setup_stats and
    # --refresh-bot. Wait only for this lock, never repeat the operation.
    deadline = time.monotonic() + (15 if refresh else 0)
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            left = deadline - time.monotonic()
            if left <= 0:
                raise ValueError("AWG занят другой операцией. Повторите после её завершения.") from None
            time.sleep(min(left, 0.1))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--add31", action="store_true")
    action.add_argument("--mimic31", action="store_true", help="изменить клиентскую маскировку 3.1")
    action.add_argument("--ports", action="store_true", help="показать или сменить действующие UDP-порты")
    action.add_argument("--endpoints", action="store_true", help="изменить адреса выдачи без перезапуска туннелей")
    parser.add_argument("--endpoint2", help="домен, IPv4 или auto для AWG 2.0")
    parser.add_argument("--endpoint31", help="домен, IPv4 или auto для AWG 3.1")
    action.add_argument("--refresh-bot", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--update", action="store_true")
    parser.add_argument("--defaults", action="store_true", help="без вопросов, оставить всех администраторов")
    parser.add_argument("--template31", choices=["auto", *gen.TEMPLATES])
    parser.add_argument("--fp31", choices=gen.BFP)
    parser.add_argument("--cookies31", choices=["on", "off"])
    parser.add_argument("--host31")
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--ports31", help="UDP-порты по порядку через запятую, по умолчанию auto")
    parser.add_argument("--preset31", choices=gen.PRESETS)
    args = parser.parse_args()
    if args.endpoints and (args.update or any((args.template31, args.fp31, args.cookies31, args.host31,
                                               args.ports31, args.preset31))):
        parser.error("--endpoints меняет только адреса подключения")
    if args.refresh_bot and (args.plan or args.endpoint2 is not None or args.endpoint31 is not None):
        parser.error("Для адресов используйте --endpoints")
    operation = install
    if args.ports or args.mimic31:
        if any(value is not None and value is not False for name, value in vars(args).items()
               if name not in ("ports", "mimic31", "plan")):
            parser.error("С этой командой допускается только --plan")
        operation = configure_ports if args.ports else configure_mimic
    elif args.endpoints:
        operation = configure_endpoints
    if os.geteuid():
        parser.error("Запустите от root")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    os.umask(0o077)
    try:
        if args.plan:
            operation(args)
        else:
            # safe-update holds the public lock throughout backup and recovery.
            lock_path = Path(os.environ.get("AWG_LOCK", LOCK)) if args.refresh_bot else LOCK
            with lock_path.open("a") as lock:
                acquire_operation_lock(lock, refresh=args.refresh_bot)
                if (Path("/var/lib/az-awg2-update/pending.json").exists()
                        and os.environ.get("AWG_RECOVERY_OWNER") != "az-awg2"):
                    raise ValueError("Сначала завершите откат обновления AWG")
                az_paths.deploy()
                if args.refresh_bot:
                    edits = bot_upgrade.prepare(DEST, UNITS, sys.stdin.isatty() and not args.defaults, branch_name())
                    with ExitStack() as stack:
                        sync_template(stack, UNITS)
                        deploy_updater(stack, DEST, BIN)
                        bot_upgrade.apply(edits, stack, replace, run)
                        if os.environ.get("AWG_DEFER_REVISION") == "1":
                            record_revision(stack, DEST, short=True)
                        stack.pop_all()
                else:
                    operation(args)
                import az_bot_envs
                az_bot_envs.collect(DEST, UNITS / "awg-bot.service")
    except az_prompt.Cancelled:
        print("Действие отменено.")
    except (EOFError, OSError, KeyError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Ошибка настройки AWG: {exc}\n")


if __name__ == "__main__":
    main()
