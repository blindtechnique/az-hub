"""Add only a missing pair of AWG interfaces. Never run migration or regen-all."""

import ipaddress
import json
import os
import re
import runpy
import subprocess as sp
import sys
from contextlib import ExitStack
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "overlay/bin"
sys.path[:0] = [str(TOOLS), str(ROOT / "overlay/obfuscation")]
import awg_obfuscate as gen2
import parallel31 as aw
import host_guard
import az_kmod
import az_paths
import component_bundle
import management

WG = Path("/etc/wireguard")
BASE = Path("/root/antizapret")
DEPS = ROOT / "patches/antizapret-awg-integration.sh"
TWO = [
    ("antizapret", "antizapret-awg", "AZ", "STOCK_AZ_SUBNET"),
    ("vpn", "vpn-awg", "VPN", "STOCK_VPN_SUBNET"),
]


def require(cond, message):
    if not cond:
        raise ValueError(message)


def stock(mode):
    conf = WG / (mode + ".conf")
    raw = conf.read_text().split("[Peer]", 1)[0]
    addresses = re.findall(r"(?mi)^\s*Address\s*=\s*([0-9.]+/\d+)", raw)
    require(len(addresses) == 1, "Проверьте адрес штатного WireGuard")
    addr = ipaddress.IPv4Interface(addresses[0])
    require(addr.network.prefixlen == 24 and addr.is_private, "Нужна штатная частная сеть WireGuard /24")
    return addr


def stock_settings():
    require(
        (WG / "ips").is_file() and (WG / "ips").read_text().strip(),
        "Нет маршрутов AntiZapret в wireguard/ips",
    )
    az, vpn = stock("antizapret"), stock("vpn")
    require(
        az.network.supernet(new_prefix=16) != vpn.network.supernet(new_prefix=16),
        "Пересекаются диапазоны AntiZapret и VPN",
    )
    export = runpy.run_path(str(TOOLS / "awg-export.py"))
    setup = BASE / "setup"
    dns = str(az.ip)
    if setup.exists() and export["setting"](setup.read_text(), "VPN_DNS") == "2":
        pair = export["native_vpn_dns"](BASE, WG)
        require(pair, "Не удалось определить штатный DNS полного VPN")
        dns = ",".join(pair)
    return az, vpn, dns


def inspect(kind, host, ports):
    state = aw.ETC / "services.env"
    old = aw.read_state(state) if state.exists() else {}
    require(
        not any((aw.ETC / f).exists() for f in (".migrate-in-progress", ".restore-in-progress")),
        "Сначала завершите миграцию или восстановление",
    )
    require(not state.exists() or bool(old), "Пустой файл настроек AWG")
    require(not old or old.get("MODE") in ("parallel", "keep"), "Проверьте режим действующего AWG")
    az, vpn, dns = stock_settings()
    two = kind == "awg2"
    primary = old.get("LAYER3") == "1"
    modern = primary and aw.read_profile_flag(aw.ETC / "obfuscation3.env", "RandomTrailers") == "on"
    installed = (
        bool(old) and old.get("LAYER2", "1") == "1" if two else modern or old.get("LAYER31") == "1"
    )
    require(not installed, "Эта версия уже установлена")
    suffix = "" if two else "31" if primary else "3"
    group = TWO if two else aw.TARGETS if primary else aw.PRIMARY
    # Older single-version installations reserve placeholder fields for the absent pair.
    unused = tuple(prefix + "_" for _, _, prefix, _ in group)
    pool = {k: v for k, v in old.items() if not k.startswith(unused)}
    group = [
        (svc, iface, prefix, "STOCK_SUBNET" + str(n)) for n, (svc, iface, prefix, _) in enumerate(group)
    ]
    for n, addr in enumerate((az, vpn)):
        pool["STOCK_SUBNET" + str(n)] = str(addr.ip).rsplit(".", 1)[0]
    targets = aw.allocate(pool, ports or None, group)
    profile = "obfuscation" + suffix
    paths = [aw.ETC / (profile + x) for x in (".env", ".meta")]
    services = []
    for svc, iface, prefix, port, net in targets:
        unit = ("awg-quick@" if two else "awg3@") + iface
        require(
            all(
                aw.run("systemctl", cmd, "--quiet", unit, check=False).returncode
                for cmd in ("is-enabled", "is-active")
            ),
            "Интерфейс уже используется",
        )
        paths.extend(aw.ETC / (iface + ext) for ext in (".conf", ".env", ".v3"))
        paths.append(az_paths.data(aw.DEST) / "clients" / svc)
        services.append(
            dict(
                unit=unit,
                iface=iface,
                prefix=prefix,
                port=port,
                net=str(net),
                dns=str(az.ip) if prefix.startswith("AZ") else dns,
            )
        )
    require(
        not any(os.path.lexists(p) for p in paths), "Остались файлы этой версии. Перезапись запрещена."
    )
    host_guard.check_targets(services)
    return dict(kind=kind, suffix=suffix, host=host, services=services)


def deploy_tools(stack, two):
    dest = aw.DEST
    dest.mkdir(parents=True, exist_ok=True)
    aw.ensure_client_dependencies(dest)
    for folder in (TOOLS, ROOT / "overlay/obfuscation"):
        for f in folder.iterdir():
            target = dest / f.name
            if f.suffix in (".py", ".sh") and not os.path.lexists(target):
                aw.replace(stack, target, f.read_bytes(), 0o755)
    for name, script in (
        ("awg-client", "client-awg.sh"),
        ("awg-obfuscation", "awg-obfuscation.sh"),
        ("awg-backup", "awg-backup.sh"),
        ("awg-doctor", "awg-doctor.sh"),
    ):
        link = aw.BIN / name
        if not os.path.lexists(link):
            link.symlink_to(dest / script)
            stack.callback(link.unlink, missing_ok=True)
        require(link.resolve() == (dest / script).resolve(), "Обнаружена другая команда управления AWG")
    if not (dest / ".layer-branch").exists():
        # The updater starts reading the layer markers as soon as AWG is
        # present. Carry the standalone installation's identity across.
        saved = az_paths.data(dest) / ".hub-channel"
        channel = saved.read_text().strip() if saved.is_file() else ""
        if not channel:
            source = (os.environ.get("AWG_REPO_BRANCH") or component_bundle.checkout_channel(ROOT)
                      or component_bundle.archive_channel(ROOT))
            channel = "main" if source == "main" else "alpha"
        require(channel in ("main", "alpha"), "Проверьте канал обновлений AZ Hub")
        aw.replace(stack, dest / ".layer-branch", (channel + "\n").encode(), 0o644)
        if not (dest / ".layer-rev").exists():
            saved = dest / ".hub-rev"
            rev = saved.read_text().strip() if saved.is_file() else ""
            if not rev and (label := component_bundle.revision(ROOT)):
                rev = label.splitlines()[0].decode("ascii")
            if rev:
                require(re.fullmatch(r"[a-f0-9]{7,40}", rev), "Проверьте ревизию AZ Hub")
                aw.replace(stack, dest / ".layer-rev", (rev + "\n").encode(), 0o644)
    if not os.path.lexists(aw.BIN / "az-awg2-update"):
        aw.replace(stack, aw.BIN / "az-awg2-update", (ROOT / "update.sh").read_bytes(), 0o755)
    stack.callback(aw.run, "systemctl", "daemon-reload")
    for name in ("awg-expire.service", "awg-expire.timer"):
        if not (aw.UNITS / name).exists():
            aw.replace(stack, aw.UNITS / name, (ROOT / "bot" / name).read_bytes(), 0o644)
    if two:
        az_kmod.install(az_kmod.hooks(), lambda *args: aw.replace(stack, *args))
    else:
        aw.prepare_runtime(stack, dest, aw.UNITS, aw.BIN)
    aw.run("systemctl", "daemon-reload")


def profile(two, mtu):
    gen = gen2 if two else aw.gen
    params = gen.generate(
        preset="medium", mtu=mtu, **({} if two else dict(random_trailers="on", disable_cookies="on"))
    )
    if two:
        return gen.to_env(params), gen.to_interface_block(params), ""
    native = gen.to_interface_block(params, v3=False)
    keys = {gen.UAPI_NAMES[k] for k in gen.IFACE_KEYS_20}
    extra = "\n".join(
        line for line in gen.to_uapi(params).splitlines() if line.partition("=")[0] not in keys
    )
    return gen.to_env(params), native, extra


def start(stack, item, mtu, native, extra, envfile, two, *, etc=None, dest=None):
    etc = etc or aw.ETC
    iface, unit, port = item["iface"], item["unit"], item["port"]
    gateway = ipaddress.ip_network(item["net"])[1]
    key = aw.run("awg", "genkey").stdout.strip()
    require(key and aw.run("awg", "pubkey", data=key + "\n").stdout.strip(), "Ошибка создания ключа")
    conf = f"[Interface]\nPrivateKey = {key}\nAddress = {gateway}/24\nListenPort = {port}\nMTU = {mtu}\n{native}\n"
    files = {".conf": conf}
    if not two:
        files[".env"] = f"SUBNET={item['net']}\nPORT={port}\nMTU={mtu}\nNAT=0\nDNS={item['dns']}\n"
        files[".v3"] = extra + "\n"
    for ext, value in files.items():
        path = etc / (iface + ext)
        require(not os.path.lexists(path), "Конфигурация уже существует")
        aw.replace(stack, path, value.encode())
    stack.callback(aw.stop_new, unit)
    aw.run("systemctl", "enable", "--now", unit)
    verify(item, envfile, two, etc, dest or aw.DEST)


def verify(item, envfile, two, etc, dest):
    iface, unit, port = item["iface"], item["unit"], item["port"]
    gateway = ipaddress.ip_network(item["net"])[1]
    aw.run("systemctl", "is-active", "--quiet", unit)
    require(
        aw.run("awg", "show", iface, "listen-port").stdout.strip() == str(port),
        "Не подтверждён порт AWG",
    )
    links = json.loads(aw.run("ip", "-j", "-4", "addr", "show", "dev", iface).stdout)
    require(
        any(
            a["local"] == str(gateway) and a["prefixlen"] == 24
            for link in links
            for a in link["addr_info"]
        ),
        "Не подтверждён адрес AWG",
    )
    if two:
        aw.run(
            sys.executable,
            dest / "awg2-verify-profile.py",
            envfile,
            etc / (iface + ".conf"),
            iface,
        )
    else:
        aw.run(sys.executable, dest / "awg3-uapi.py", "verify", iface, etc / (iface + ".v3"))


def provision(undo, plan, mtu, etc, dest):
    """Create one pair using the same profile, addressing and live checks in either layout."""
    two = plan["kind"] == "awg2"
    suffix = plan["suffix"]
    fields = {
        "LAYER" + (suffix or "2"): 1,
        "MTU" + suffix: mtu,
        "AWG_ENDPOINT" + (suffix or "2"): plan["host"],
    }
    env, native, extra = profile(two, mtu)
    stem = etc / ("obfuscation" + suffix)
    envfile = stem.with_suffix(".env")
    aw.replace(undo, envfile, (env + "\n").encode())
    meta = f"META_PRESET=medium\nMETA_TEMPLATE=\nMETA_FP=chrome\nMETA_HOST=\nMETA_MTU={mtu}\n"
    aw.replace(undo, stem.with_suffix(".meta"), meta.encode())
    if not (etc / "server_host").exists():
        aw.replace(undo, etc / "server_host", (plan["host"] + "\n").encode())
    for item in plan["services"]:
        prefix = item["prefix"] + "_"
        split = int(prefix.startswith("AZ"))
        for k, v in dict(
            IFACE=item["iface"],
            PORT=item["port"],
            DNS=item["dns"],
            SPLIT=split,
            SUBNET=item["net"].rsplit(".", 1)[0],
        ).items():
            fields[prefix + k] = v
        if not split and "," in item["dns"]:
            fields[prefix + "DNS_AUTO"] = item["dns"]
        start(undo, item, mtu, native, extra, envfile, two, etc=etc, dest=dest)
    return fields


def install(plan):
    host_guard.check_targets(plan["services"])
    protected = host_guard.snapshot()
    two = plan["kind"] == "awg2"
    suffix = plan["suffix"]
    mtu = 1320 if two else 1380
    aw.ETC.mkdir(mode=0o700, parents=True, exist_ok=True)
    state = aw.ETC / "services.env"
    original = state.read_text() if state.exists() else "MODE=parallel\nLAYER2=0\nLAYER3=0\n"
    from az_job_limits import check_manager
    check_manager()
    sp.run(["bash", DEPS, "--component-deps", "2" if two else "31"], check=True)
    # Let dpkg finish. Never publish interfaces for a stale delegation.
    check_manager()
    host_guard.check_targets(plan["services"])
    with ExitStack() as undo:
        if aw.DEST.parts[-2:] == ("opt", "antizapret-awg") and az_paths.data(aw.DEST) == aw.DEST:
            if aw.DEST == az_paths.PROGRAM and (state.exists() or management.existing_layout(aw.DEST) or any(
                    (aw.UNITS / name).exists() for name in ("awg-bot.service", "awg-stats.service"))):
                az_paths.deploy()
            else:
                # The first AWG component may precede the bot and the page.
                # Set the data path before installing any state consumers.
                az_paths.activate(aw.DEST)
                undo.callback(az_paths.revert, aw.DEST)
        deploy_tools(undo, two)
        fields = provision(undo, plan, mtu, aw.ETC, aw.DEST)
        updated = aw.merge_state(original, fields)
        if suffix == "3" and "LAYER2=" not in original and state.exists():
            updated = aw.merge_state(updated, {"LAYER2": 1})
        aw.replace(undo, state, updated.encode())
        saved = az_paths.data(aw.DEST) / "install-state.env"
        enabled = aw.read_state(state)
        version = (
            "both"
            if enabled.get("LAYER2", "1") == "1" and enabled.get("LAYER3") == "1"
            else "2"
            if two
            else "3"
        )
        original_install = saved.read_text() if saved.exists() else "AWG_BOT_INSTALL=1\n"
        aw.replace(undo, saved, aw.merge_state(original_install, {"AWG_VER": version}).encode())
        timer = "awg-expire.timer"
        if not state_before_timer(timer):
            undo.callback(aw.run, "systemctl", "disable", "--now", timer, check=False)
            aw.run("systemctl", "enable", "--now", timer)
        host_guard.verify(protected)
        check_manager()
        undo.pop_all()


def state_before_timer(timer):
    return any(
        aw.run("systemctl", cmd, "--quiet", timer, check=False).returncode == 0
        for cmd in ("is-enabled", "is-active")
    )
