"""Linux probes and narrowly scoped service actions for WhatsApp call support."""
from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import time

from az_calls_assets import HASHES, PACK, UDP21_HASHES, UDP21_PACK, XRAY, list_update_busy, sha, trusted_path, verify

import az_calls_kernels as kernels

PROGRAM = "/opt/antizapret-awg/az_calls.py"
LOADER = "az-hub-whatsapp-dco.service"
STOCK = "3626993d73e8360908f1dbfdf4c6e7913fde50c449063070b40cd01de1a02c25"
KERNEL = "7.0.0-44-generic"
STOCK_FILE = "cb4767798ec2ce4f3f5c48a2abfc01aa93579b337101e5c3a1da688a27719c57"
IMAGE = "b9bf9d1463a63a53512e473f3589e66097eb6d40981d6059af231b6ef251a3b9"
MODULES = {
    "ovpn-14.ko": "256da19fbc0a200133312d49cad1d5fd61c936fbfc2e9bb05fd80d5d906997ec",
    "ovpn-13.ko": "b1281d8fa74832b16e2f259b920887dfe47e103df3e460432b4e474f8b9c54b9",
    "ovpn-14-udp21.ko": "8749ee8c4f6c2801161ad189162a257a327a41308c3d2899585543ddb4fd27c8",
    "ovpn-13-udp21.ko": "78be70e2023a20edfcd697f997e7e40d5787cea6230d4cd85421e53e2b344dde",
}
CIDRS = frozenset(("157.240.0.0/16 31.13.24.0/21 31.13.64.0/18 129.134.0.0/17 185.60.216.0/22 "
                   "173.252.64.0/18 69.171.192.0/18 69.63.176.0/20 66.220.144.0/20 57.144.0.0/14 "
                   "57.141.0.0/20 204.15.20.0/22 74.119.76.0/22 103.4.8.0/22").split())
UNITS = {}
for prefix in ("antizapret", "vpn"):
    UNITS[prefix] = ("wg", "wg-quick@" + prefix + ".service")
    for suffix in ("-awg", "-awg3"):
        UNITS[prefix + suffix] = ("awg", ("awg3@" if suffix.endswith("3") else "awg-quick@") + prefix + suffix + ".service")
    for suffix in ("-udp", "-tcp"):
        UNITS[prefix + suffix] = ("ovpn", "openvpn-server@" + prefix + suffix + ".service")
UNITS["vless"] = ("vless", "az-vless.service")


class Refused(ValueError):
    """Fixed public messages only."""


def need(ok, message="Не удалось проверить службы. Действующие настройки сохранены."):
    if not ok:
        raise Refused(message)


def run(*args, timeout=16):
    return subprocess.run(args, capture_output=True, check=True, timeout=timeout, text=True,
                          env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                               "LC_ALL": "C.UTF-8"}).stdout.strip()


def unit(action, name):
    return run("systemctl", action, name, timeout=65)


def sample_stats():
    try:
        unit("start", "awg-stats.service")
    except PROBE_ERRORS:
        raise Refused("Сборщик не подтвердил запись расхода. Переключение отменено.") from None


def properties(name):
    fields = "ActiveState,MainPID,FragmentPath,DropInPaths,UnitFileState,NeedDaemonReload"
    data = run("systemctl", "show", name, "--property=" + fields)
    return dict(line.split("=", 1) for line in data.splitlines() if "=" in line)


RESULTS = Path("/root/antizapret/result")


def boot_policy():
    # OpenVPN is ordered before antizapret.service. Only during cold start,
    # use the same two CIDR lists up.sh will restore, never a saved allowlist.
    sets = set(run("ipset", "list", "-name").splitlines())
    expected = {"antizapret-forward", "antizapret-drop"}
    if sets.intersection(expected):
        need(expected <= sets)
        return policy()
    need(properties("antizapret.service").get("ActiveState") in ("inactive", "activating"))
    trusted_path(RESULTS, True)
    return policy(from_disk=True)


def policy(*, from_disk=False):
    """Only the intersection with AntiZapret's current forwarding and drop policy."""
    def entries(name):
        if from_disk:
            path = RESULTS / (name.removeprefix("antizapret-") + "-ips.txt")
            trusted_path(path)
            with path.open(encoding="ascii") as stream:
                for line in stream:
                    need(line.endswith("\n"))
                    yield ipaddress.IPv4Network(line.strip())
            return
        for line in run("ipset", "save", name).splitlines():
            if line.startswith("add " + name + " "):
                need("nomatch" not in line.split())
                yield ipaddress.IPv4Network(line.split()[2])

    allowed = list(map(ipaddress.IPv4Network, CIDRS))
    nets = list(ipaddress.collapse_addresses(
        max(a, b, key=lambda x: x.prefixlen) for b in entries("antizapret-forward")
        for a in allowed if a.overlaps(b)))
    for drop in entries("antizapret-drop"):
        parts = []
        for net in nets:
            if not net.overlaps(drop):
                parts.append(net)
            elif not net.subnet_of(drop):
                parts.extend(net.address_exclude(drop))
        nets = parts
        need(len(nets) <= 256)
    need(0 < len(nets) <= 256, "Нет подтверждённых сетей ретрансляторов AntiZapret.")
    return sorted(map(str, nets))


def variant(nets, *, udp21=False):
    family = "-udp21" if udp21 else ""
    if set(nets) == CIDRS:
        return "ovpn-14" + family + ".ko"
    if set(nets) == CIDRS - {"103.4.8.0/22"}:
        return "ovpn-13" + family + ".ko"
    return ""


def module_path(module, kernel=None):
    need(module in MODULES)
    kernel = kernel or os.uname().release
    need(kernel == KERNEL or kernel in kernels.EXTRA)
    if kernel == KERNEL:
        return Path("/") / (UDP21_PACK if module in UDP21_HASHES else PACK) / module
    return kernels.directory(Path("/"), kernel) / module


def builds(kernel=None):
    """Only build IDs of the target ABI may authorize a live driver swap."""
    kernel = kernel or os.uname().release
    if kernel == KERNEL:
        return STOCK, MODULES
    entry = kernels.EXTRA.get(kernel)
    return (entry.stock, entry.notes) if entry else ("", {})


def driver():
    path = Path("/sys/module/ovpn/notes/.note.gnu.build-id")
    return sha(path) if path.exists() else ""


def dco_ready(module):
    notes = builds()[1]
    return (module in notes and driver() == notes[module]
            and Path("/sys/module/ovpn/parameters/az_calls").read_text().strip() == "Y")


def native_dco(build: str) -> bool:
    """Identify a fallback after reboot. This never authorizes unloading a new driver."""
    stock, _ = builds()
    if stock:
        return build == stock
    if not build or build in MODULES.values() or any(build in k.notes.values() for k in kernels.EXTRA.values()):
        return False
    try:
        # A newer kernel has its own build ID. Never treat an out-of-tree
        # module as the kernel default, even if it is also called ovpn.
        folder = Path("/sys/module/ovpn")
        options = []
        if os.environ.get("AZ_HUB_MODINFO_VIEW") == "1":
            from az_kmod import VIEW
            options = ["-b", str(VIEW)]
        return (not (folder / "parameters/az_calls").exists()
                and "O" not in (folder / "taint").read_text()
                and run("modinfo", *options, "-F", "intree", "ovpn") == "Y")
    except (OSError, subprocess.SubprocessError):
        return False


def retained_driver(spec: dict, before: dict) -> str:
    """The journal records the native module that must survive off AND undo."""
    selected = [d for d in spec.get("devices", []) if UNITS[d][0] == "ovpn"]
    if not selected:
        return ""
    marked = {before[d].get("retain_dco", "") for d in selected}
    need(len(marked) == 1)
    return marked.pop()


def compatibility_issue(kernel=None):
    kernel = kernel or os.uname().release
    if kernel != KERNEL and kernel not in kernels.EXTRA:
        return "для этого ядра нет совместимого модуля звонков"
    if sha(Path("/boot/vmlinuz-" + kernel)) != (IMAGE if kernel == KERNEL else kernels.EXTRA[kernel].image):
        return "образ ядра отличается от проверенного"
    if Path("/proc/sys/kernel/modules_disabled").read_text().strip() != "0":
        return "изменение модулей ядра запрещено"
    if Path("/sys/module/module/parameters/sig_enforce").read_text().strip() != "N":
        return "ядро требует подписанные модули"
    if "[none]" not in Path("/sys/kernel/security/lockdown").read_text():
        return "ядро ограничивает загрузку модулей"
    return ""


def module_issue(module, kernel, view=None):
    if module not in MODULES:
        return "нет варианта для этих маршрутов"
    problem = compatibility_issue(kernel)
    if problem:
        return problem
    path = module_path(module, kernel)
    if kernel in kernels.EXTRA:
        if not path.parent.is_dir():
            return "не установлен комплект звонков для " + kernel
        kernels.check(Path("/"), kernel)
    elif module in UDP21_HASHES:
        verify(path.parent, hashes=UDP21_HASHES)
    else:
        trusted_path(path)
        need(sha(path) == HASHES[module])
    options = ["-b", str(view)] if view else []
    # A local DKMS override can have the same vermagic as Ubuntu's ovpn.
    stock_file = STOCK_FILE if kernel == KERNEL else kernels.EXTRA[kernel].native_file
    native_path = Path(run("modinfo", *options, "-k", kernel, "-F", "filename", "ovpn"))
    base = (view or Path("/")) / "lib/modules" / kernel
    if (not native_path.is_absolute() or not native_path.resolve().is_relative_to(base.resolve())
            or not native_path.is_file() or sha(native_path) != stock_file):
        return "файл штатного ovpn отличается от проверенного"
    native = run("modinfo", *options, "-k", kernel, "-F", "vermagic", "ovpn")
    if not native.startswith(kernel + " ") or run("modinfo", "-F", "vermagic", path) != native:
        return "версия модуля не совпадает с ядром"
    return ""


def module_ok(module):
    return not module_issue(module, os.uname().release)


def devices():
    return sorted(dev["ifname"] for dev in json.loads(run("ip", "-j", "-d", "link", "show"))
                  if dev.get("linkinfo", {}).get("info_kind") == "ovpn")


def switch_driver(module, enable, *, boot=False):
    """Called only after all affected instances stopped. Never force module removal."""
    need(module in MODULES)
    if enable:
        # The pinned previous WG binaries do not affect the DCO payload.
        try:
            verify(Path("/") / PACK, allow_previous=True)
            supported = module_ok(module) and variant(boot_policy() if boot else policy(),
                                                      udp21=module in UDP21_HASHES) == module
        except PROBE_ERRORS:
            if not boot:
                raise
            supported = False
        if not supported and boot and (not driver() or native_dco(driver())):
            # A change in routing policy must not prevent ordinary OpenVPN boot.
            # Status checks use the active driver, never this oneshot's exit code.
            print("Изменились условия загрузки модуля звонков. Сохранён штатный запуск OpenVPN.")
            return
        need(supported, "Изменились условия загрузки модуля звонков.")
        if dco_ready(module):
            return
    if not Path("/sys/module/ovpn").exists():
        run("modprobe", "ovpn")
    stock, notes = builds()
    need(stock and module in notes)
    if not enable and driver() == stock:
        return
    need(driver() == (stock if enable else notes[module]))
    need(not devices() and not list(Path("/sys/module/ovpn/holders").iterdir())
         and Path("/sys/module/ovpn/refcnt").read_text().strip() == "0", "Драйвер DCO занят другой службой.")
    run("rmmod", "ovpn")
    try:
        if enable:
            run("insmod", module_path(module), "az_calls=1")
            need(dco_ready(module))
        else:
            run("modprobe", "ovpn")
            need(driver() == stock)
    finally:
        if not Path("/sys/module/ovpn").exists():
            run("modprobe", "ovpn")


def label(dev, transports=()):
    kind = UNITS[dev][0]
    if kind == "vless":
        return "VLESS" + (" · " + ", ".join(transports) if transports else "")
    title = {"wg": "WG / AWG 1.5", "awg": "AWG 3.1" if dev.endswith("3") else "AWG 2.0",
             "ovpn": "OpenVPN " + dev[-3:].upper()}[kind]
    return title + (" · AZ" if dev.startswith("anti") else " · VPN")


def wg_unit(dev):
    return "az-hub-whatsapp-wg" + ("-vpn" if dev == "vpn" else "") + ".service"


def config(dev):
    kind = UNITS[dev][0]
    if kind == "vless":
        return Path("/etc/antizapret-vless/server.json")
    return Path({"wg": "/etc/wireguard", "awg": "/etc/amnezia/amneziawg",
                 "ovpn": "/etc/openvpn/server"}[kind]) / (dev + ".conf")


def dco_managed(root):
    units = root / "etc/systemd/system"
    return (os.path.lexists(units / LOADER) or os.path.lexists(units / "az-ovpn-dco.service")
            or os.path.lexists(root / "var/lib/az-hub/components/whatsapp-pending.json"))


@contextmanager
def manual_dco(root):
    # The settings worker can read (but cannot rewrite) this on a live system.
    path = root / "run/az-hub-components.lock"
    path.parent.mkdir(exist_ok=True)
    descriptor = os.open(path, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "rb") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield not dco_managed(root)


def dco_status(dev):
    try:
        from awg_stats_ovpn import ovpn_status
    except ImportError:
        raise Refused("Нет модуля чтения состояния OpenVPN.") from None
    path = Path("/run/openvpn-server") / (dev + ".sock")
    st = path.lstat()
    import stat
    need(stat.S_ISSOCK(st.st_mode) and st.st_uid == 0)
    data = ovpn_status(path)
    values = re.findall(r"^GLOBAL_STATS[\t,]dco_enabled[\t,]([01])\r?$", data, re.M)
    need(len(values) == 1, "OpenVPN не подтвердил режим DCO.")
    return values[0] == "1", len(re.findall(r"^CLIENT_LIST[\t,]", data, re.M))


def peer_state(kind, dev):
    rows = run("wg" if kind == "wg" else "awg", "show", dev, "dump").splitlines()
    server = rows.pop(0).split()
    peers, active = [], 0
    for row in rows:
        key, psk, _, addr, hs, _, _, keepalive = row.split()
        peers.append((key, psk, addr, keepalive))
        active += int(hs) > time.time() - 180
    return server, peers, active


def peer_hash(server, peers):
    return hashlib.sha256(repr((server, sorted(peers))).encode()).hexdigest()


def peer_signature(kind, dev):
    server, peers, active = peer_state(kind, dev)
    return peer_hash(server, peers), active


def expiry_proofs(root, before):
    """Pin only exact AWG removals possible during the switch and its recovery."""
    ledger = root / "var/lib/az-hub/state/expiry.tsv"
    if not ledger.exists():
        return
    from awg_state import without_peer

    trusted_path(ledger)
    due = {}
    horizon = time.time() + 600  # Includes the 260 s watchdog and its 240 s recovery job.
    for row in ledger.read_text().splitlines():
        parts = row.split("\t")
        if len(parts) != 3 or not re.fullmatch(r"[0-9]{1,12}", parts[2]):
            continue
        name, service, end = parts
        if not 0 < int(end) <= horizon or not re.fullmatch(r"(antizapret|vpn)(31?)?", service):
            continue
        mode = service.rstrip("31")
        suffix = service[len(mode):]
        dev = mode + ("-awg3" if suffix else "-awg")
        due.setdefault(dev, {})[name] = (int(end), "awg" + (suffix or "2") + "/" + mode)
    for dev, names in due.items():
        entry = before.get(dev, {})
        if "signature" not in entry:
            continue
        raw = config(dev).read_bytes()
        server, peers, _ = peer_state("awg", dev)
        need(hashlib.sha256(raw).hexdigest() == entry["config"] and
             peer_hash(server, peers) == entry["signature"], "Изменились параметры AWG. Повторите проверку.")
        text = raw.decode()
        keys = dict(re.findall(r"(?m)^\[Peer\]\n# ([^\n]+)\nPublicKey = (\S+)$", text))
        # Earlier deadlines can expire first even if the ledger is unsorted. Keep
        # ledger order within each batch. Persist hashes only, never names or keys.
        proofs = []
        for name, (end, source) in sorted(names.items(), key=lambda item: item[1][0]):
            key = keys.get(name)
            if not key or not any(peer[0] == key for peer in peers):
                continue
            ref = hashlib.sha256(json.dumps([source, key], separators=(",", ":")).encode()).hexdigest()
            text = without_peer(text, key)
            peers = [peer for peer in peers if peer[0] != key]
            proofs.append([end, ref, hashlib.sha256(text.encode()).hexdigest(), peer_hash(server, peers)])
        if proofs:
            entry["expiry"] = proofs


def check_peers(dev, entry):
    kind = UNITS[dev][0]
    disk = sha(config(dev))
    live = peer_signature(kind, dev)[0]
    if disk == entry["config"]:
        need(live == entry["signature"], "Изменились параметры пиров.")
        return
    # A deadline alone is insufficient. Require the registry receipt from expire-check
    # AND the exact remaining file and live peers, including server parameters.
    if kind == "awg" and entry.get("expiry"):
        import az_registry_store as registry
        groups = registry.load(Path("/") / registry.STORE)
        expired = {ref: end for g in groups.values() for ref, end in g.get("expired_awg", {}).items()}
        for end, ref, expected_disk, expected_live in entry["expiry"]:
            if end > time.time() or expired.get(ref) != end:
                break
            if disk == expected_disk and live == expected_live:
                return
    raise Refused("Изменились настройки или состав пиров.")


NET = Path("/sys/class/net")


def restore_mtu(dev, entry, enabled):
    """Restarted AWG can reload the file MTU instead of AntiZapret's live MTU."""
    kind, unit_name = UNITS[dev]
    mtu = entry["mtu"]
    need(kind == "awg" and type(mtu) is int and 68 <= mtu <= 65535)
    link = NET / dev
    if int((link / "mtu").read_text()) == mtu:
        return
    index = (link / "ifindex").read_text()
    props = properties(unit_name)
    need(props["ActiveState"] == "active" and props.get("NeedDaemonReload") == "no" and
         sha(Path(props["FragmentPath"])) == entry["unit"])
    running(dev, props, enabled)
    check_peers(dev, entry)
    need((link / "ifindex").read_text() == index)
    run("/usr/sbin/ip", "link", "set", "dev", dev, "mtu", str(mtu))
    need((link / "ifindex").read_text() == index and int((link / "mtu").read_text()) == mtu,
         "Не удалось восстановить MTU.")


def executable(pid, *, stock_openvpn=None):
    # DynamicUser Xray and OpenVPN after dropping privileges may hide /proc/PID/exe.
    # No CAP_SYS_PTRACE in the bot worker. Only inspect the fixed systemd MainPID.
    need(pid.isdecimal() and int(pid) > 1)
    proc = Path("/proc") / pid
    try:
        return os.readlink(proc / "exe")
    except PermissionError:
        args = (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
        binary = os.fsdecode(args[0])
        if stock_openvpn and binary == "openvpn":
            # Share the installed service's strict parser, including the optional
            # speed hook. Neither argv[0] nor a caller-supplied PATH is sufficient.
            import az_ovpn_speed
            need(az_ovpn_speed.program(stock_openvpn) == binary)
            need(az_ovpn_speed.process(stock_openvpn)[0] == int(pid))
            for base in run("systemd-path", "search-binaries-default").split(":"):
                path = Path(base) / "openvpn"
                if path.is_absolute() and path.is_file() and os.access(path, os.X_OK):
                    trusted_path(path)
                    return str(path)
        need(binary.startswith("/"))
        return binary


# Match the inbounds generated by vless/profiles.py, including the TLS
# listener behind nginx. Public ports and the primary transport can change.
VLESS_INPUTS = {
    "clients": ("tcp", "reality", "TCP REALITY Vision"),
    "clients-xhttp": ("xhttp", "reality", "XHTTP REALITY"),
    "clients-tls": ("xhttp", "none", "XHTTP TLS"),
}


def active_vless_transports():
    """Called after running() matches the process to the component's Xray."""
    if sha(Path("/") / PACK / "xray") != HASHES["xray"]:
        return []
    return vless_transports(json.loads(config("vless").read_bytes()))


def vless_transports(body):
    if not isinstance(body, dict) or not isinstance(body.get("inbounds"), list):
        return []
    found = set()
    for inbound in body["inbounds"]:
        if not isinstance(inbound, dict):
            return []
        tag = inbound.get("tag")
        if not isinstance(tag, str) or tag not in VLESS_INPUTS:
            continue
        network, security, _ = VLESS_INPUTS[tag]
        stream = inbound.get("streamSettings", {})
        if (tag in found or inbound.get("protocol") != "vless" or not isinstance(stream, dict)
                or stream.get("network") != network or stream.get("security") != security):
            return []  # A single process handles all of the known tags.
        found.add(tag)
    return [title for tag, (_, _, title) in VLESS_INPUTS.items() if tag in found]


def server_pool(dev):
    import az_ovpn_speed
    trusted_path(config(dev))
    return az_ovpn_speed.network(dev)


def udp21_pool(dev):
    need(dev in ("antizapret-udp", "vpn-udp"))
    return ipaddress.IPv4Network("10.29.0.0/21" if dev == "antizapret-udp" else "10.28.0.0/21")


def check_udp21(dev):
    """Never resize an existing pool. Check a dormant TCP peer as well as live routes."""
    pool = udp21_pool(dev)
    need(server_pool(dev) == pool, "Настройки и фактическая подсеть OpenVPN не совпадают.")
    other = dev.removesuffix("-udp") + "-tcp"
    if os.path.lexists(config(other)):
        need(not pool.overlaps(server_pool(other)), "Пул UDP /21 пересекается с пулом TCP.")
    for link in json.loads(run("ip", "-j", "-4", "address", "show")):
        if link["ifname"] != dev:
            for addr in link["addr_info"]:
                net = ipaddress.IPv4Network((addr["local"], addr["prefixlen"]), strict=False)
                need(not pool.overlaps(net), "Пул UDP /21 пересекается с другой сетью.")
    for route in json.loads(run("ip", "-j", "-4", "route", "show", "table", "all")):
        if route.get("dev") == dev or route["dst"] in ("default", "0.0.0.0/0"):
            continue
        need(not pool.overlaps(ipaddress.IPv4Network(route["dst"])),
             "Пул UDP /21 пересекается с маршрутом другой сети.")


def boot_pools_ok(spec):
    # OpenVPN may not have created its devices yet. Check the planned addresses
    # against the current files and other interfaces before loading the driver.
    try:
        for dev in spec["devices"]:
            if dev.endswith("-udp"):
                if dev in spec.get("udp21", ()):
                    check_udp21(dev)
                elif server_pool(dev) != ipaddress.IPv4Network((udp21_pool(dev).network_address, 22)):
                    return False
    except PROBE_ERRORS:
        return False
    return True


def live_prefix(dev):
    rows = json.loads(run("ip", "-j", "-4", "address", "show", "dev", dev))
    expected = ("10.29." if dev.startswith("anti") else "10.28.") + ("0.1" if dev.endswith("udp") else "4.1")
    addrs = rows[0]["addr_info"]
    if len(addrs) != 1 or addrs[0]["local"] != expected:
        return None
    return addrs[0]["prefixlen"]


def inspect_service(dev, p, managed):
    kind, name = UNITS[dev]
    conf = config(dev)
    trusted_path(conf)
    entry = dict(pid=p["MainPID"], config=sha(conf), enabled=p.get("UnitFileState", ""),
                 unit=sha(Path(p["FragmentPath"])), overrides=p.get("DropInPaths", ""),
                 reason="", clients=None)
    overrides = [Path(f) for f in entry["overrides"].split()]
    entry["override_hashes"] = [sha(f) for f in overrides]
    if p.get("NeedDaemonReload") != "no":
        entry["reason"] = "нужна сверка systemd"
    foreign = [f for f in overrides if not (managed and f.name == "89-az-hub-whatsapp.conf")]
    if (any(s in entry["overrides"] for s in ("90-az-relays", "95-az-dco"))
            or (kind in ("awg", "vless") and any(re.search(r"(?m)^\s*Exec(Start|Stop|Reload)\s*=", f.read_text())
                                                  for f in foreign))):
        entry["reason"] = "внешняя установка"
    entry["unsafe"] = bool(entry["reason"])
    if kind == "ovpn":
        enabled, count = dco_status(dev)
        entry.update(dco=enabled, clients=count)
        if not enabled:
            entry["reason"] = "TUN, режим сохранится"
        elif not managed:
            program = executable(p["MainPID"], stock_openvpn=dev)
            if (re.search(r"(?mi)^\s*disable-dco\b", conf.read_text())
                    or not any(path.is_file() and os.path.samefile(program, path)
                               for path in (Path("/usr/local/sbin/openvpn"), Path("/usr/sbin/openvpn")))):
                entry["reason"] = "нестандартная настройка OpenVPN"
        if enabled and not entry["reason"]:
            prefix = entry["prefix"] = live_prefix(dev)
            if prefix == 21 and dev.endswith("-udp"):
                try:
                    check_udp21(dev)
                except Refused as exc:
                    entry["reason"] = str(exc)
            elif prefix != 22:
                entry["reason"] = "для этой подсети нет совместимого модуля звонков, DCO сохранится"
    elif kind == "vless":
        core = Path("/opt/antizapret-vless/current/xray")
        entry["transports"] = vless_transports(json.loads(conf.read_bytes()))
        entry["core"] = sha(core)
        if entry["core"] != XRAY:
            if managed and os.path.samefile(executable(p["MainPID"]), core):
                entry["reason"] = "работает выбранная сборка Xray без модуля звонков"
                entry["retain_core"] = True
            else:
                entry["reason"] = "другая сборка Xray"
        elif not entry["transports"]:
            entry["reason"] = "не подтверждены штатные входы VLESS"
        elif not managed and not os.path.samefile(executable(p["MainPID"]), core):
            entry["reason"] = "другой процесс Xray"
    else:
        text = conf.read_text()
        if re.search(r"(?im)^\s*SaveConfig\s*=\s*(true|1|yes)\b", text):
            entry["reason"] = "включён SaveConfig"
            entry["unsafe"] = True
        entry["signature"], entry["clients"] = peer_signature(kind, dev)
        entry["mtu"] = int((Path("/sys/class/net") / dev / "mtu").read_text())
        if kind == "wg" and not managed and not entry["reason"]:
            runner = "wg-vpn.py" if dev == "vpn" else "wg.py"
            if properties(wg_unit(dev)).get("FragmentPath") or Path("/run/wireguard/" + dev + ".sock").exists():
                entry["reason"] = "внешний обработчик"
            else:
                try:
                    run("/usr/bin/python3", "-IB", Path("/") / PACK / runner, "check")
                except subprocess.SubprocessError:
                    entry["reason"] = "нет пиров или нестандартный интерфейс"
        if kind == "awg" and not managed:
            if re.search(r"(?im)^\s*(PreUp|PostUp|PreDown|PostDown|DNS|Table|SaveConfig)\s*=", text):
                entry["reason"] = "собственные правила AWG"
            if dev.endswith("3"):
                params = conf.with_name("obfuscation3.env")
                trusted_path(params)
                entry["version"] = sha(params)
                if ("awg3-datapath.sh" not in Path(p["FragmentPath"]).read_text()
                        or not re.search(r"""(?m)^AWG_RandomTrailers=['"]?on['"]?\s*$""", params.read_text())):
                    entry["reason"] = "требуется AWG 3.1"
            block = ("10.29." if dev.startswith("anti") else "10.28.") + ("10.1/24" if dev.endswith("3") else "9.1/24")
            if not re.search(r"(?mi)^\s*Address\s*=\s*" + re.escape(block) + r"\s*$", text):
                entry["reason"] = "нестандартная подсеть AWG"
    return entry


PROBE_ERRORS = (OSError, ValueError, KeyError, IndexError, TypeError, subprocess.SubprocessError)


def inspect(root, owned):
    need(root == Path("/") and os.geteuid() == 0)
    pack = "готов"
    try:
        if verify(root / PACK, allow_previous=True):
            pack = "устарел"
        need(os.uname().machine == "x86_64")
    except (ValueError, OSError):
        pack = "нужен проверенный пакет linux-amd64"
    try:
        nets = policy()
    except PROBE_ERRORS:
        nets = []
    services = {}
    for dev, (kind, name) in UNITS.items():
        p = properties(name)
        if p.get("ActiveState") in ("inactive", "failed") and dev not in owned:
            continue
        if p.get("ActiveState") != "active":
            services[dev] = dict(reason="служба не работает или перезапускается")
            continue
        try:
            if kind == "wg" and pack != "готов" and dev not in owned:
                services[dev] = dict(reason=pack)
                continue
            entry = inspect_service(dev, p, dev in owned)
            if dev in owned and not entry["reason"]:
                try:
                    running(dev, p, True)
                except PROBE_ERRORS:
                    entry["reason"] = "обработка звонков не подтверждена"
            services[dev] = entry
        except PROBE_ERRORS:
            services[dev] = dict(reason="не подтверждены состояние и параметры службы")
    dco = [d for d in services if UNITS[d][0] == "ovpn" and services[d].get("dco")]
    wide = [d for d in dco if d.endswith("-udp") and services[d].get("prefix") == 21]
    module = variant(nets, udp21=bool(wide))
    mod_id = ""
    live_dco = []
    if dco:
        try:
            mod_id = driver()
            managed = bool(set(owned).intersection(dco))
            stock, notes = builds()
            expected = notes.get(module) if managed else stock
            live_dco = devices()
            if managed and native_dco(mod_id):
                # The boot loader declined a replacement. Only remove our
                # systemd dependencies, without stopping any OpenVPN instance.
                for dev in dco:
                    if dev in owned:
                        services[dev]["retain_dco"] = mod_id
            need(sorted(dco) == live_dco and expected and mod_id == expected)
            need(not os.path.lexists(root / "etc/systemd/system/az-ovpn-dco.service"))
            if set(owned).intersection(dco):
                need(dco_ready(module))
            if wide and os.uname().release == KERNEL and not (root / UDP21_PACK).is_dir():
                for d in wide:
                    if not services[d]["reason"]:
                        services[d]["reason"] = "нет дополнения для UDP /21, DCO сохранится"
            need(all(not services[d]["reason"] for d in dco))
            need(module_ok(module))
        except PROBE_ERRORS:
            try:
                issue = compatibility_issue()
                if not issue and os.uname().release in kernels.EXTRA and module:
                    issue = module_issue(module, os.uname().release)
            except PROBE_ERRORS:
                issue = "не удалось проверить ядро"
            for d in dco:
                if not services[d]["reason"]:
                    if services[d].get("retain_dco"):
                        services[d]["reason"] = "работает штатный DCO, " + (issue or "обработка звонков отключена")
                    else:
                        services[d]["reason"] = "DCO сохранится, " + (issue or "проверьте драйвер, сети и интерфейсы")
    return dict(kernel=os.uname().release, services=services, nets=nets, pack=pack, module=module,
                driver=mod_id, live_dco=live_dco,
                needs_udp21=bool(wide) and os.uname().release == KERNEL and not os.path.lexists(root / UDP21_PACK),
                busy=Path("/var/lib/az-hub/update/pending.json").exists()
                or Path("/var/lib/az-hub-base-update/pending.json").exists()
                or list_update_busy(run))


def running(dev, props, enabled):
    kind = UNITS[dev][0]
    need(props["ActiveState"] == "active")
    if kind == "wg":
        need((properties(wg_unit(dev)).get("ActiveState") == "active") == enabled)
        need(Path("/sys/class/net", dev, "tun_flags").exists() == enabled)
        if enabled:
            need(Path("/run/wireguard", dev + ".sock").is_socket())
    elif kind == "ovpn":
        need(dco_status(dev)[0] and dev in devices(), "OpenVPN не подтвердил DCO.")
    elif enabled:
        binary = "xray" if kind == "vless" else "amneziawg-go"
        need(os.path.samefile(executable(props["MainPID"]), Path("/") / PACK / binary))
        if kind == "awg":
            numbers = (Path("/run/az-relays") / (dev + ".stats")).read_text().split()
            need(len(numbers) == 7 and numbers[0] == props["MainPID"] and numbers[1] == numbers[2])
    elif kind == "vless":
        need(os.path.samefile(executable(props["MainPID"]), Path("/opt/antizapret-vless/current/xray")),
             "Не подтверждён возврат выбранной сборки Xray.")
    else:
        need(props["MainPID"] == "0" or not executable(props["MainPID"]).startswith("/" + PACK + "/"))


def check_after(spec, before, enabled):
    keep = retained_driver(spec, before)
    if spec["module"]:
        if keep:
            need(driver() == keep and native_dco(keep), "Во время операции изменился драйвер DCO.")
        else:
            stock, _ = builds()
            need(dco_ready(spec["module"]) if enabled else stock and driver() == stock)
        active = devices()
        need(active == sorted(d for d in spec["devices"] if UNITS[d][0] == "ovpn"))
        for dev in active:
            if "prefix" in before[dev]:
                need(live_prefix(dev) == before[dev]["prefix"], "Подсеть OpenVPN изменилась.")
                if enabled and not keep and before[dev]["prefix"] == 21:
                    check_udp21(dev)
    for dev, entry in before.items():
        if "pid" not in entry:
            continue
        kind, name = UNITS[dev]
        p = properties(name)
        need(p["ActiveState"] == "active" and p.get("UnitFileState", "") == entry["enabled"])
        if kind in ("wg", "awg") and (dev in spec["devices"] or entry.get("expiry")):
            check_peers(dev, entry)
        else:
            need(sha(config(dev)) == entry["config"])
        if dev not in spec["devices"]:
            need(p["MainPID"] == entry["pid"])
            continue
        if keep and kind == "ovpn":
            need(p["MainPID"] == entry["pid"], "OpenVPN перезапустился во время операции.")
        if kind in ("wg", "awg"):
            need(int((NET / dev / "mtu").read_text()) == entry["mtu"], "Изменился MTU.")
        if kind == "vless" and entry.get("retain_core"):
            need(p["MainPID"] == entry["pid"] and sha(Path("/opt/antizapret-vless/current/xray")) == entry["core"])
            running(dev, p, False)
        else:
            running(dev, p, enabled)
    if enabled and not keep:
        need(policy() == spec["nets"])


def wait_wg(directory=Path("/run"), seconds=25):
    """Wait for a quiet start window. The signed controller still takes all locks itself."""
    deadline = time.monotonic() + seconds
    while True:
        # access-sync can release the client locks between cards. Wait for the
        # whole oneshot rather than picking a gap before its next acquisition.
        if properties("az-hub-access.service").get("ActiveState") in ("activating", "reloading"):
            need(time.monotonic() < deadline, "Сверка доступа ещё выполняется. Проверьте службы.")
            time.sleep(.25)
            continue
        try:
            with ExitStack() as held:
                for name in ("az-hub-components", "antizapret-client", "antizapret-awg"):
                    try:
                        fd = os.open(directory / (name + ".lock"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    except FileNotFoundError:
                        continue
                    held.callback(os.close, fd)
                    flag = fcntl.LOCK_SH if name == "az-hub-components" else fcntl.LOCK_EX
                    fcntl.flock(fd, flag | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            # Release every earlier lock before waiting for a quota/expiry pass.
            need(time.monotonic() < deadline, "Не завершена другая операция с WG. Проверьте службы.")
            time.sleep(.2)


def service_files(spec):
    """No literal filenames, credentials or command lines come from Telegram or saved state."""
    selected = spec["devices"]
    nets = spec["nets"]
    need(selected and sorted(set(selected)) == selected and set(selected) <= set(UNITS))
    need(0 < len(nets) <= 256 and all(str(ipaddress.IPv4Network(n)) == n and
         any(ipaddress.IPv4Network(n).subnet_of(ipaddress.IPv4Network(c)) for c in CIDRS) for n in nets))
    need(spec["module"] in ("", *MODULES))
    need(bool(spec["module"]) == any(UNITS[d][0] == "ovpn" for d in selected))
    results = {}
    if spec["module"]:
        wide = spec.get("udp21", [])
        need(wide == sorted(set(wide)) and all(d in selected and d.endswith("-udp") for d in wide))
        need(variant(nets, udp21=bool(wide)) == spec["module"])
        results[LOADER] = ("[Unit]\nDescription=AZ Hub WhatsApp DCO\nAfter=systemd-modules-load.service\n"
                           "[Service]\nType=oneshot\nRemainAfterExit=yes\n"
                           f"ExecStart=/usr/bin/python3 -IB {PROGRAM} --boot-dco\n"
                           "ProtectHome=tmpfs\nProtectSystem=strict\nNoNewPrivileges=yes\n"
                           f"BindReadOnlyPaths=-{RESULTS}\n"
                           "CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_MODULE\n")
    for dev in selected:
        kind, name = UNITS[dev]
        path = name + ".d/89-az-hub-whatsapp.conf"
        if kind == "ovpn":
            # Never change the OpenVPN command, ciphers or the choice of DCO.
            results[path] = f"[Unit]\nWants={LOADER}\nAfter={LOADER}\n"
        elif kind == "wg":
            target = wg_unit(dev)
            runner = "wg-vpn.py" if dev == "vpn" else "wg.py"
            results[path] = f"[Unit]\nWants={target}\n"
            # Both launchers take the same client lock until READY=1. Serialize
            # their boot jobs without pulling an unselected interface into use.
            after = " " + wg_unit("antizapret") if dev == "vpn" and "antizapret" in selected else ""
            # Preserve the exact old unit during checks, removal and rollback.
            wait = f"ExecStartPre=/usr/bin/python3 -IB {PROGRAM} --wait-wg\n" if spec.get("wait_wg") else ""
            results[target] = (
                f"[Unit]\nAfter=network-online.target antizapret.service {name}{after}\nRequires={name}\nPartOf={name}\n"
                "StartLimitIntervalSec=300\nStartLimitBurst=3\n[Service]\nType=notify\n"
                f"{wait}ExecStart=/usr/bin/python3 -IB /{PACK}/{runner} run\n"
                f"ExecStopPost=/usr/bin/python3 -IB /{PACK}/{runner} restore\n"
                "WatchdogSec=35s\nTimeoutStartSec=90s\nTimeoutStopSec=45s\nRestartForceExitStatus=75\n"
                "RestartSec=3s\nEnvironment=GOMEMLIMIT=200MiB\nLimitCORE=0\nUMask=0077\n"
                "ProtectSystem=strict\nReadWritePaths=/run\nNoNewPrivileges=yes\n"
                "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE\n")
        elif kind == "awg":
            third = dev.endswith("3")
            block = ("10.29." if dev.startswith("anti") else "10.28.") + ("10.0/24" if third else "9.0/24")
            results[path] = (
                f"[Service]\nEnvironment=AZ_CALLS_DEVICE={dev}\nEnvironment=AZ_CALLS_BLOCK={block}\n"
                f'Environment="AZ_CALLS_RELAYS={" ".join(nets)}"\n'
                "Environment=GOMAXPROCS=2\nEnvironment=GOMEMLIMIT=128MiB\nLimitCORE=0\n"
                "ExecStartPre=/usr/bin/install -d -m700 /run/az-relays\nExecStart=\n"
                f"ExecStart=/{PACK}/amneziawg-go -f %i\n")
            if not third:
                results[path] += ("Type=exec\nRemainAfterExit=no\nExecStop=\nExecReload=\n"
                                  f"ExecStartPost=/usr/bin/python3 -IB /{PACK}/awg2.py %i\n"
                                  "Restart=on-failure\nRestartSec=3s\n")
        else:
            results[path] = (f'[Service]\nEnvironment="AZ_RELAY_CIDRS={" ".join(nets)}"\n'
                             f"ExecStart=\nExecStart=/usr/bin/python3 -IB /{PACK}/xray_start.py run -c %d/config.json\n"
                             "LimitCORE=0\n")
    return results
