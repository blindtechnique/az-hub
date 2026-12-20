"""Read-only checks on the host. Never restart, stop or reconfigure foreign services."""
import argparse
import glob
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess as sp
import sys
import time

ETC = Path("/etc/amnezia/amneziawg")
WG = Path("/etc/wireguard")
UNITS = Path("/etc/systemd/system")
DEST = Path("/opt/antizapret-awg")
RESERVATION = Path("/etc/antizapret-vless/reserved.json")
WATCH = re.compile(r"^(ssh[d]?|antizapret|adminpanel|az-panel|x-ui|3x-ui|xray|sing-box|"
                   r"mtproto|mtproxy|telemt|mtg|nginx|apache2|caddy|traefik|haproxy|"
                   r"docker|containerd|kresd|dnsmasq|wg-quick|awg-quick|awg3|openvpn|az-vless|warp)", re.I)
MARKERS = {
    "/opt/mtproxyl": "MTProxyL", "/etc/mtproxyl-panel": "MTProxyL Panel",
    "/opt/AdminPanelAZ": "AdminPanelAZ", "/etc/x-ui": "3x-ui / x-ui", "/usr/local/x-ui": "3x-ui / x-ui",
    "/etc/nginx": "nginx", "/etc/caddy": "Caddy", "/etc/apache2": "Apache",
    "/etc/telemt": "Telemt", "/opt/MTProxy": "MTProxy", "/etc/mtproxy": "MTProxy",
    "/var/lib/docker/containers": "Docker", "/etc/az-subscription": "HTTPS AZ-Hub",
    "/etc/antizapret-vless/state.json": "VLESS AZ-Hub", "/root/antizapret": "AntiZapret",
    "/etc/amnezia/amneziawg/services.env": "AWG AZ-Hub",
}


def run(*cmd):
    try:
        return sp.run(cmd, check=True, capture_output=True, text=True, timeout=15).stdout
    except (OSError, sp.SubprocessError) as exc:
        raise ValueError(f"Не удалось выполнить проверку {cmd[0]} {cmd[1]}. Проверьте права и зависимости.") from exc


def listeners():
    result = {}
    for line in run("ss", "-Hlnutp").splitlines():
        fields = line.split()
        proto, address = fields[0], fields[4]
        owners = sorted(set(re.findall(r'\("([^"]+)",pid=', line)))
        result[f"{proto} {address}"] = ",".join(owners) or "?"
    return result


def services():
    rows = run("systemctl", "list-units", "--type=service,socket", "--state=active",
               "--plain", "--no-legend", "--no-pager")
    return sorted({line.split()[0] for line in rows.splitlines() if WATCH.match(line.strip())})


def dns_answers(address):
    # A local, non-recursive localhost A question. NXDOMAIN also proves a reply.
    query = os.urandom(2) + bytes.fromhex("00000001000000000000") + b"\x09localhost\x00\x00\x01\x00\x01"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(.6)
            sock.connect((address, 53))
            sock.send(query)
            data = sock.recv(4096)
            return len(data) >= 12 and data[:2] == query[:2] and bool(data[2] & 128) and (data[3] & 15) in (0, 3)
    except OSError:
        return False


AZ_SETUP = Path("/root/antizapret/setup")
WARP_SWITCHES = {"warp-antizapret": ("ANTIZAPRET_WARP", "1"),
                 "warp-vpn": ("VPN_WARP", "1"), "warp-dns": ("DNS_WARP", "n")}


def warp_state():
    """Read fresh upstream settings. Never source the file or retain credentials."""
    try:
        setup = AZ_SETUP.read_text().splitlines()
    except (OSError, UnicodeError):
        setup = None
    disabled, expected = [], {}
    for name, (key, off) in WARP_SWITCHES.items():
        path = WG / (name + ".conf")
        if setup is not None:
            values = [line.split("=", 1)[1].split("#")[0].strip().strip("\"'").lower()
                      for line in setup if re.match(rf"^\s*(?:export\s+)?{key}\s*=", line)]
            if (values and values[-1] == off) or (not values and not path.exists()):
                disabled.append(name)
        try:
            lines = path.read_text().splitlines()
        except (OSError, UnicodeError):
            if name in disabled:
                expected[name] = 0
            continue
        fixed = [line.split("=", 1)[1].split("#")[0].strip()
                 for line in lines if re.match(r"(?i)^\s*ListenPort\s*=", line)]
        if not fixed:
            expected[name] = 0
        elif len(fixed) == 1 and re.fullmatch(r"[0-9]{1,5}", fixed[0]):
            expected[name] = int(fixed[0])
    if not expected:
        return {}, disabled
    try:
        pairs = [line.split() for line in run("wg", "show", "all", "listen-port").splitlines()]
        ports = {name: int(port) for name, port in pairs}
    except ValueError:
        return {}, disabled
    # A fixed port may move only if the new configuration agrees with the kernel.
    return {name: port for name, port in ports.items() if expected.get(name) in (0, port)
            and 0 < port <= 65535 and port != 53 and list(ports.values()).count(port) == 1}, disabled


def checked_ports(state, disabled):
    aliases = {f"udp {addr}:{port}": name
               for name, port in state.get("warp_ports", state.get("dynamic_warp", {})).items()
               for addr in ("0.0.0.0", "[::]")}
    result = {}
    for key, owner in state["ports"].items():
        name = aliases.get(key) if owner == "?" else None
        if name in disabled:
            continue
        result[key.rsplit(":", 1)[0] + " (" + name + ")" if name else key] = owner
    return result


XHTTP_SOCKET = "az-vless-xhttp.socket"
XHTTP_SERVICE = "az-vless-xhttp.service"
ENTRY_SOCKET = "az-vless-entry.socket"
ENTRY_SERVICE = "az-vless-entry.service"
FEED_SOCKET = "az-vless-feed.socket"
FEED_ADDRESS = "127.0.0.1:18089"
FEED_REQUEST = re.compile(r"az-vless-feed@[0-9]+-127\.0\.0\.1:18089-127\.0\.0\.1:[1-9][0-9]{0,4}\.service")
ACTIVATED = (("xhttp", XHTTP_SOCKET, XHTTP_SERVICE), ("entry", ENTRY_SOCKET, ENTRY_SERVICE))


def feed_listener(ports):
    """Accept=yes leaves the listening descriptor with PID 1, even during a request."""
    if ports.get("tcp " + FEED_ADDRESS) != "systemd":
        return None
    try:
        info = run("systemctl", "show", FEED_SOCKET, "-p", "Listen", "-p", "Accept",
                   "-p", "Triggers", "-p", "ActiveState")
        fields = [line.split("=", 1) for line in info.splitlines()]
        props = dict(fields)
        if (props.get("ActiveState") != "active" or props.get("Accept") != "yes"
                or [v for k, v in fields if k == "Listen"] != [FEED_ADDRESS + " (Stream)"]
                or any(not FEED_REQUEST.fullmatch(name) for name in props.get("Triggers", "").split())):
            return None
        rows = run("ss", "-Hlnpt", "sport", "=", ":18089").splitlines()
        if (len(rows) != 1 or rows[0].split()[3] != FEED_ADDRESS
                or re.findall(r'\("([^"]+)",pid=(\d+),', rows[0]) != [("systemd", "1")]):
            return None
        template = run("systemctl", "cat", "--no-pager", "az-vless-feed@.service")
        start = "ExecStart=/usr/bin/python3 -I /opt/antizapret-vless/current/feed.py"
        commands = [s.strip() for s in template.splitlines() if s.strip().startswith("ExecStart=")]
        if commands not in ([start], [start + " --wait-ready"]):
            return None
        return hashlib.sha256(template.encode()).hexdigest()
    except (ValueError, IndexError):
        return None


def activated_listeners(ports, unit, handler):
    """Validate every systemd listener, idle or shared with its own handler."""
    try:
        info = run("systemctl", "show", unit, "-p", "Listen", "-p", "Triggers", "-p", "ActiveState")
        # systemctl may print multiple Listen= rows for retained REALITY ports.
        fields = [line.split("=", 1) for line in info.splitlines()]
        props = dict(fields)
        listen = " ".join(value for name, value in fields if name == "Listen")
        if props.get("Triggers") != handler or props.get("ActiveState") != "active":
            return None
        numbers = re.findall(r"0\.0\.0\.0:([1-9][0-9]{0,4}) \(Stream\)", listen)
        if (not numbers or listen != " ".join(f"0.0.0.0:{n} (Stream)" for n in numbers)
                or any(int(n) > 65535 for n in numbers) or len(set(numbers)) != len(numbers)
                or (unit == XHTTP_SOCKET and len(numbers) != 1)):
            return None
        service = run("systemctl", "show", handler, "-p", "MainPID", "-p", "ActiveState")
        state = dict(line.split("=", 1) for line in service.splitlines())
        expected = {("systemd", "1")}
        if state.get("ActiveState") == "active" and int(state["MainPID"]) > 1:
            expected.add(("python3", state["MainPID"]))
        elif state.get("ActiveState") != "inactive" or state.get("MainPID") != "0":
            return None
        keys = []
        for port in numbers:
            key = "tcp 0.0.0.0:" + port
            rows = run("ss", "-Hlnpt", "sport", "=", ":" + port).splitlines()
            if (len(rows) != 1 or rows[0].split()[3] != key[4:]
                    or set(re.findall(r'\("([^"]+)",pid=(\d+),', rows[0])) != expected
                    or ports.get(key) != ",".join(sorted(name for name, _ in expected))):
                return None
            keys.append(key)
        # Preserve the single-key format in existing XHTTP journals.
        return keys[0] if unit == XHTTP_SOCKET else sorted(keys)
    except (ValueError, KeyError, IndexError):
        # A race or an unrecognised format must not grant an exception.
        return None


def snapshot():
    # Ignore transient UDP source sockets. Keep DNS, known VPN listeners and kernel sockets.
    ports = {k: v for k, v in listeners().items() if k.startswith("tcp ") or k.endswith(":53")
             or v == "?" or any(WATCH.match(x) for x in v.split(","))}
    dns = [addr for addr in ("127.1.1.1", "127.2.2.2") if dns_answers(addr)]
    ports_by_name, disabled = warp_state()
    units = services()
    state = dict(units=units, ports=ports, dns=dns, warp_ports=ports_by_name, warp_off=disabled)
    for field, unit, handler in ACTIVATED:
        if unit in units:
            state[field] = activated_listeners(ports, unit, handler)
    if FEED_SOCKET in units:
        state["feed"] = feed_listener(ports)
    return state


def verify(before, attempts=None):
    # Knot can spend several seconds reloading large lists on low-memory hosts.
    automatic = attempts is None
    if automatic:
        attempts = 20
    for attempt in range(attempts):
        if attempt:
            time.sleep(1)
        now = snapshot()
        known = before.get("warp_ports", before.get("dynamic_warp", {}))
        disabled = set(now.get("warp_off", ())) & known.keys()
        retired = {f"wg-quick@{name}.service" for name in disabled}
        shared = set()
        invalid = set()
        # A request-specific instance exits after its response. A missing
        # listener, changed service template or unrelated unit is still a loss.
        requests = {name for name in before["units"] if FEED_REQUEST.fullmatch(name)}
        if requests and before.get("feed") and FEED_SOCKET in before["units"]:
            if before["feed"] == now.get("feed") and FEED_SOCKET in now["units"]:
                retired.update(requests)
            else:
                invalid.add(FEED_SOCKET)
        for field, unit, handler in ACTIVATED:
            keys = before.get(field)
            if not keys:
                continue
            if keys != now.get(field) or unit not in now["units"]:
                invalid.add(unit)
                continue
            # Only this handler may exit while all its sockets remain intact.
            retired.add(handler)
            shared.update([keys] if field == "xhttp" else keys)
        lost = sorted((set(before["units"]) - set(now["units"]) - retired) | invalid)
        current = checked_ports(now, disabled) if known else now["ports"]
        lost.extend(k for k, v in checked_ports(before, disabled).items()
                    if k not in current or (v != "?" and current[k] != v and k not in shared))
        lost.extend("DNS "+addr for addr in before.get("dns", []) if addr not in now.get("dns", []))
        if not lost:
            return
        if automatic and attempt >= 4 and not all(
                re.fullmatch(r"kresd@\d+\.service|(?:DNS |(?:tcp|udp) )127\.(?:1\.1\.1|2\.2\.2)(?::53)?", item)
                for item in lost):
            break
    raise ValueError("После установки изменились службы или порты: " + ", ".join(lost)
                     + ". Проверьте доступ и журнал. Чужие службы автоматически не перезапускаются.")


INTERFACES = Path("/etc/network/interfaces")


def inet6_stanzas(root):
    """Inspect common ifupdown includes without evaluating shell expressions."""
    pending = [root] if os.path.lexists(root) else []
    seen = set()
    while pending:
        path = pending.pop()
        real = path.resolve(strict=True)
        if real in seen:
            continue
        seen.add(real)
        if not real.is_file():
            raise ValueError(f"Проверьте файл ifupdown {path}")
        for line in path.read_text().replace("\\\n", " ").splitlines():
            fields = line.split("#", 1)[0].split()
            if not fields:
                continue
            if fields[0] == "iface" and len(fields) >= 3 and fields[2] == "inet6":
                yield f"{path} (iface {fields[1]} inet6)"
            if fields[0] in ("source", "source-directory"):
                for pattern in fields[1:]:
                    if any(c in pattern for c in "$~" + chr(96)):
                        raise ValueError(f"Проверьте нестандартное включение ifupdown в {path}")
                    for match in glob.glob(str(path.parent / pattern)):
                        child = Path(match)
                        if fields[0] == "source":
                            pending.append(child)
                        elif child.is_dir():
                            pending.extend(p for p in child.iterdir() if re.fullmatch(r"[a-zA-Z0-9_-]+", p.name))


def check_base_network(required):
    try:
        conflicts = sorted(inet6_stanzas(INTERFACES))
    except (OSError, RuntimeError, ValueError) as exc:
        message = f"Не удалось проверить ifupdown перед установкой базы. {exc}"
    else:
        if not conflicts:
            return
        message = ("AntiZapret отключает IPv6. В ifupdown найдены настройки IPv6 в "
                   + ", ".join(conflicts)
                   + ". После перезагрузки возможны зависание и потеря SSH. "
                     "Для простой статической схемы мастер может предложить исправление. Проверьте вход по IPv4 и согласуйте настройки сети "
                     "с хостером. Если нужен IPv6, пропустите --install-base. См. docs/coexistence.md.")
    if required:
        raise ValueError(message)
    print("Предупреждение для --install-base. " + message)


def inventory(base=False, *, inspect_base=True):
    if inspect_base:
        check_base_network(base)
    found = sorted({name for path, name in MARKERS.items() if os.path.lexists(path)})
    active = services()
    print("AZ-Hub · Проверка сервера")
    print("Найдены файлы    " + (", ".join(found) or "нет известных установок"))
    print("Активны          " + (", ".join(active) or "нет известных служб"))
    blockers = [u for u in active if not re.match(r"^(sshd?|kresd)([.@-])", u)]
    ssh_ports = set()
    if base and "ssh.socket" in active:
        listen = run("systemctl", "show", "ssh.socket", "-p", "Listen", "--value")
        ssh_ports.update(re.findall(r"(?:^|:|\s)(\d+)\s+\(Stream\)", listen))
    for endpoint, owner in sorted(listeners().items()):
        print(f"  {endpoint:<34} {owner}")
        address = endpoint.split()[1].rsplit(":", 1)[0].split("%")[0].strip("[]")
        if address not in ("::1",) and not address.startswith("127.") and not (
                endpoint.startswith("tcp ") and set(owner.split(",")) <= {"sshd", "sshd-session", "systemd"}
                and ("ssh" in owner or endpoint.rsplit(":", 1)[-1] in ssh_ports)):
            # ss truncates systemd-timesyncd to 15 characters. Its NTP client
            # briefly binds a high UDP port during startup on a clean Ubuntu VM.
            if (endpoint.startswith("udp ") and owner in ("systemd-timesyn", "systemd-timesyncd")
                    and int(endpoint.rsplit(":", 1)[1]) >= 32768):
                continue
            if owner not in ("systemd-network", "systemd-networkd", "dhclient", "chronyd"):
                blockers.append(endpoint)
    if base and (found or blockers):
        raise ValueError("Для --install-base нужен отдельный чистый VPS. Обнаружены другие службы или файлы. "
                         "Если AntiZapret уже работает, запустите bash install.sh без --install-base.")
    print("Проверьте также остановленные приложения и внешние правила проброса портов.")


def match_port(value, port, lookup, depth=0):
    if depth > 4:
        raise ValueError("Слишком сложное правило NAT")
    if isinstance(value, int) or str(value).isdigit():
        return int(value) == port
    if isinstance(value, str) and value.startswith("@"):
        return match_port(lookup(value[1:]), port, lookup, depth+1)
    if isinstance(value, list):
        return any(match_port(x, port, lookup, depth+1) for x in value)
    if isinstance(value, dict):
        if "range" in value:
            lo, hi = value["range"]
            return int(lo) <= port <= int(hi)
        for key in ("set", "elem", "val"):
            if key in value:
                return match_port(value[key], port, lookup, depth+1)
    raise ValueError("Не удалось определить диапазон портов NAT")


def nat_conflict(rule, port):
    expr = rule.get("expr", [])
    if not any("dnat" in e or "redirect" in e or "vmap" in e or
               e.get("xt", {}).get("name") in ("DNAT", "REDIRECT") for e in expr):
        return False

    def lookup(name):
        data = json.loads(run("nft", "-j", "-n", "list", "set", rule["family"], rule["table"], name))
        return next(x["set"].get("elem", []) for x in data["nftables"] if "set" in x)

    # Ignore port-independent address maps (AntiZapret Fake IP) and DNS redirects
    # scoped to a different destination port. Unknown port translations fail closed.
    address_scope = False
    for e in expr:
        m = e.get("match", {})
        left, right, op = m.get("left"), m.get("right"), m.get("op")
        if not isinstance(left, dict):
            continue
        p = left.get("payload", {})
        if p.get("protocol") in ("tcp", "icmp", "icmpv6"):
            return False
        if left.get("meta", {}).get("key") == "l4proto" or p.get("field") in ("protocol", "nexthdr"):
            if op == "==" and right in ("tcp", 6, "icmp", 1, "icmpv6", 58):
                return False
        if p.get("field") == "daddr":
            address_scope = True
        if p.get("field") == "dport" and op in ("==", "in", "!="):
            if match_port(right, port, lookup) == (op == "!="):
                return False
    if address_scope and rule.get("table") == "antizapret" and any(isinstance(e.get("dnat", {}).get("addr"), dict)
                             and "map" in e["dnat"]["addr"] and "port" not in e["dnat"] for e in expr):
        return False
    return True


def legacy_conflict(line, port):
    words = shlex.split(line)
    if not words or words[0] != "-A" or not {"DNAT", "REDIRECT"}.intersection(words):
        return False
    if "-p" in words and words[words.index("-p")+1] in ("tcp", "icmp", "6"):
        return False
    for flag in ("--dport", "--dports", "--destination-port"):
        if flag in words:
            pos = words.index(flag)
            matches = False
            for part in words[pos+1].split(","):
                a, sep, b = part.partition(":")
                matches |= int(a or 0) <= port <= int((b or 65535) if sep else a)
            return matches != (words[pos-1] == "!")
    return True


def check_nat(ports):
    items = json.loads(run("nft", "-j", "-n", "-t", "list", "ruleset"))["nftables"]
    rules = [x["rule"] for x in items if x.get("rule", {}).get("family") in ("ip", "ip6", "inet")]
    legacy = []
    for binary in ("iptables", "ip6tables"):
        if "legacy" in run(binary, "--version"):
            legacy.extend(run(binary+"-save", "-t", "nat").splitlines())
    for port in ports:
        if any(nat_conflict(r, port) for r in rules) or any(legacy_conflict(r, port) for r in legacy):
            raise ValueError(f"Возможен конфликт UDP {port} с NAT. Проверьте правила и выберите другой порт.")


def check_targets(targets):
    links = {r["ifname"] for r in json.loads(run("ip", "-j", "link", "show"))}
    networks = []
    for row in json.loads(run("ip", "-j", "-4", "route", "show", "table", "all")):
        dst = row.get("dst", "default")
        if dst not in ("default", "0.0.0.0/0") and row.get("type") not in ("unreachable", "blackhole", "prohibit", "throw"):
            networks.append(ip.ip_network(dst, strict=False))
    if RESERVATION.exists():
        networks.extend(ip.ip_network(x) for x in json.loads(RESERVATION.read_text()))
    used = {int(k.rsplit(":", 1)[1]) for k in listeners() if k.startswith("udp ")}
    ports = []
    for t in targets:
        name, port, net = t["iface"], int(t["port"]), ip.IPv4Network(t["net"])
        paths = [ETC / (name+ext) for ext in (".conf", ".env", ".v3")]
        paths.extend([Path("/run/amneziawg", name+".sock"), UNITS / (t["unit"]+".service")])
        if name in links or any(os.path.lexists(x) for x in paths):
            raise ValueError(f"Имя {name} уже используется. Проверьте интерфейс, службу и файлы AWG.")
        if port in used or not 1 <= port <= 65535:
            raise ValueError(f"UDP {port} занят или недопустим")
        if net.prefixlen != 24 or not net.is_private or any(net.overlaps(n) for n in networks):
            raise ValueError(f"Подсеть {net} занята или не подходит для AWG. Проверьте маршруты и сети Docker.")
        used.add(port)
        ports.append(port)
        networks.append(net)
    check_nat(ports)


def check_dropins():
    source = Path(__file__).resolve().parents[1] / "systemd"
    template = "awg-quick@.service.d/override.conf"
    hook = "antizapret.service.d/awg-reintegrate.conf"
    files = {template: template, hook: hook}
    for mode in ("antizapret", "vpn"):
        files[f"awg-quick@{mode}-awg.service.d/override.conf"] = template
    for rel, original in files.items():
        path = UNITS / rel
        if path.parent.is_symlink() or path.is_symlink() or (
                path.exists() and (not path.is_file() or path.read_bytes() != (source / original).read_bytes())):
            raise ValueError(f"Чужая настройка systemd {path}. Проверьте её перед установкой.")


STOCK_SETUP = Path("/root/antizapret/setup")


def stock_gateway(mode):
    path = WG / (mode + ".conf")
    raw = path.read_text().split("[Peer]", 1)[0] if path.is_file() else ""
    addresses = re.findall(r"(?m)^Address[ \t]*=[ \t]*([0-9.]+/24)\b", raw)
    if len(addresses) != 1:
        raise ValueError(f"Проверьте штатную подсеть /24 в {path}")
    addr = ip.IPv4Interface(addresses[0])
    if not addr.is_private or addr.ip != addr.network[1]:
        raise ValueError(f"Ожидается частная подсеть со шлюзом .1 в {path}")
    return addr


def check_awg_base():
    """Compare only network settings. Never source setup or echo its contents."""
    path = ETC / "services.env"
    saved = {}
    if path.exists():
        for line in path.read_text().splitlines():
            key, _, value = line.partition("=")
            saved[key] = value.strip().strip("\"'")
        if saved.get("MODE") != "parallel":
            return {}
    current = {}
    for mode, prefix in (("antizapret", "AZ"), ("vpn", "VPN")):
        addr = stock_gateway(mode)
        field = "BASE_" + prefix + "_IP"
        current[field] = str(addr.ip)
        # Older installations already recorded the stock DNS gateway.
        old = saved.get(field) or (saved.get("AZ_DNS") if prefix == "AZ" else None)
        if old and old != current[field]:
            raise ValueError(f"Изменился адрес шлюза {mode} ({old} → {addr.ip}). "
                             "Сверьте подсети базы с резервной копией до обновления AWG.")
        for suffix in ("", "3", "31"):
            if saved.get("LAYER" + (suffix or "2")) == "0":
                continue
            subnet = saved.get(prefix + suffix + "_SUBNET")
            if subnet:
                net = ip.IPv4Network(subnet + ".0/24")
                if net == addr.network or net.supernet(new_prefix=16) != addr.network.supernet(new_prefix=16):
                    raise ValueError(f"Подсеть AWG {net} несовместима с {mode} {addr.network}. "
                                     "Проверьте выбор CLIENT IP при обновлении AntiZapret.")
    setup = STOCK_SETUP.read_text(errors="replace") if STOCK_SETUP.is_file() else ""
    for key in ("ALTERNATIVE_CLIENT_IP", "ALTERNATIVE_FAKE_IP"):
        field = "BASE_" + key
        values = re.findall(rf"(?m)^{key}=['\"]?([yn])['\"]?[ \t]*$", setup)
        if len(values) == 1:
            current[field] = values[0]
        if field in saved and saved[field] != current.get(field):
            raise ValueError(f"В настройках AntiZapret изменился или отсутствует {key}. "
                             f"Прежний выбор {saved[field]}. Сверьте /root/antizapret/setup с копией.")
    return current


def check_base_access():
    ssh = os.environ.get("SSH_CONNECTION", "").split()
    if ssh and (len(ssh) != 4 or ip.ip_address(ssh[2]).version != 4):
        raise ValueError("Откройте SSH по IPv4. AntiZapret отключает IPv6.")
    routes = json.loads(run("ip", "-j", "-4", "route", "show", "default"))
    if not any(r.get("dev") and r.get("type", "unicast") == "unicast" for r in routes):
        raise ValueError("Не найден основной маршрут IPv4. Проверьте сеть с хостером.")
    return ssh, routes


def check_fresh(rows):
    if not rows:
        raise ValueError("Нет интерфейсов для проверки")
    if Path("/root/antizapret/custom-up.sh").is_symlink():
        raise ValueError("Проверьте ссылку custom-up.sh перед установкой")
    for mode in ("antizapret", "vpn"):
        addr = stock_gateway(mode)
        for iface, _, subnet in rows:
            if iface.startswith(mode+"-") and ip.IPv4Network(subnet+".0/24").supernet(new_prefix=16) != addr.network.supernet(new_prefix=16):
                raise ValueError(f"Подсеть {iface} не соответствует {mode} {addr.network}")
    for name, script in (("awg-client", "client-awg.sh"), ("awg-backup", "awg-backup.sh"),
                         ("awg-obfuscation", "awg-obfuscation.sh"), ("awg-doctor", "awg-doctor.sh")):
        link = Path("/usr/local/bin", name)
        if os.path.lexists(link) and link.resolve() != (DEST / script).resolve():
            raise ValueError(f"Команда {link} уже принадлежит другой установке")
    for suffix in ("", "3"):
        for ext in (".env", ".meta"):
            profile = ETC / ("obfuscation"+suffix+ext)
            if os.path.lexists(profile):
                raise ValueError(f"Найден прежний профиль {profile}. Проверьте установку перед продолжением.")
    check_dropins()
    targets = []
    for name, port, net in rows:
        unit = ("awg3@" if name.endswith("3") else "awg-quick@") + name
        targets.append(dict(iface=name, port=port, net=net+".0/24", unit=unit))
    check_targets(targets)
    print("Новые интерфейсы")
    for t in targets:
        print(f"  {t['iface']:<20} UDP {t['port']:<6} {t['net']}")
    print("Будут настроены службы AWG и DNS. Возможен перезапуск AntiZapret и краткий перерыв связи.")
    print("Сохраните снимок VPS. Полного автоматического отката первой установки нет.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("inventory", "awg-base", "base", "fresh", "dropins", "snapshot", "verify"))
    parser.add_argument("--target", nargs=3, action="append", default=[])
    args = parser.parse_args()
    if args.action == "awg-base":
        for key, value in check_awg_base().items():
            print(f"{key}={value}")
    elif args.action == "dropins":
        check_dropins()
    elif args.action == "snapshot":
        print(json.dumps(snapshot()))
    elif args.action == "verify":
        verify(json.load(sys.stdin))
    else:
        inventory(args.action == "base", inspect_base=args.action != "fresh")
        if args.action == "base":
            check_base_access()
            print("Явных конфликтов не найдено. Проверьте SSH по IPv4 и доступ к консоли хостера. "
                  "Штатный setup.sh может сам перезагрузить VPS.")
        elif args.action == "inventory" and (ETC / "services.env").is_file():
            settings = check_awg_base()
            if settings:
                print("Сохраните при обновлении AntiZapret")
                for key, value in settings.items():
                    print(f"  {key.removeprefix('BASE_')}={value}")
        if args.action == "fresh":
            check_fresh(args.target)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, IndexError, OSError, StopIteration) as exc:
        sys.exit(f"Проверка сервера не пройдена. {exc}")
