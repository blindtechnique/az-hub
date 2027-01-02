"""Read-only inventory of local IPv4 networks, DNS and public service ports."""
from dataclasses import dataclass, field
import ipaddress as ip
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

import az_diagnosis_repair as services
import az_diagnosis_route as route

NETWORKS = {"az": "AZ", "vpn": "VPN", "fake": "Fake IP", "va": "VLESS AZ", "vv": "VLESS VPN"}
PORTS = {"tcp": "REALITY", "xhttp": "XHTTP", "web": "HTTPS", "mt": "MTProxyL"}
for _mode, _mark in (("a", "AZ"), ("v", "VPN")):
    for _suffix, _title in (("w", "WG"), ("2", "AWG 2"), ("3", "AWG 3"), ("31", "AWG 3.1"),
                             ("u", "OpenVPN UDP"), ("t", "OpenVPN TCP")):
        NETWORKS[_mode + _suffix] = PORTS[_mode + _suffix] = _title + " " + _mark
POOLS = ("az", "vpn", "fake")
SOURCES = {"dnat": "DNS DNAT · UDP и TCP 53", "pair": "вторая половина сети Fake IP",
           "nat": "общая сеть SNAT/MASQUERADE", "setup": "настройки AntiZapret",
           "map": "действующее правило Fake IP"}
LOCAL = tuple(map(ip.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15")))


@dataclass
class Inventory:
    dns: str = "?"
    nets: dict = field(default_factory=dict)
    sources: dict = field(default_factory=dict)
    ports: list = field(default_factory=list)
    hosts: dict = field(default_factory=dict)
    checks: dict = field(default_factory=dict)
    warnings: list = field(default_factory=list)
    devices: dict = field(default_factory=dict)
    off: set = field(default_factory=set)
    occupied: set = field(default_factory=set)
    routes: list = field(default_factory=list)
    awg3: str = "3.x"

    def warn(self, message):
        if message not in self.warnings:
            self.warnings.append(message)

    def network(self, name, value, device=""):
        try:
            net = ip.IPv4Network(value, strict=False)
            if not local_range(net, name):
                raise ValueError
            self.nets[name] = net
            if device:
                self.devices[name] = device
        except (ValueError, TypeError):
            self.warn(NETWORKS[name] + " · подсеть не подтверждена. Сверьте конфигурацию.")

    def listen(self, name, value):
        if type(value) is str and re.fullmatch("[0-9]{1,5}", value):
            value = int(value)
        if type(value) is int and 1 <= value <= 65535:
            pair = (name, value)
            if pair not in self.ports:
                self.ports.append(pair)
        else:
            self.warn(PORTS[name] + " · не удалось определить порт. Проверьте конфигурацию.")


def local_range(net, name):
    return any(net.subnet_of(pool) for pool in (LOCAL if name == "fake" else LOCAL[:3]))


def protocol(name):
    return "TCP" if name in ("tcp", "xhttp", "web", "mt", "at", "vt") else "UDP"


def read(root, rel, limit=1 << 20):
    try:
        path = root / rel
        if path.resolve() == path.absolute():
            return route.small(path, limit)
    except (OSError, RuntimeError):
        return ""
    return ""


def data(root, rel):
    try:
        obj = json.loads(read(root, rel, 32 << 20))
        if isinstance(obj, dict):
            return obj
    except (ValueError, RecursionError):
        return {}
    return {}


def output(root, *args):
    try:
        proc = route.command(root, *args)
        if proc and not proc.returncode and len(proc.stdout) <= 16 << 20:
            return proc.stdout
    except UnicodeError:
        return None
    return None


def literal(text, field_name):
    rows = re.findall(r"(?m)^[ \t]*" + field_name + r"[ \t]*=[ \t]*([^#;\r\n]+)", text)
    return rows[0].strip().strip('"\'') if len(rows) == 1 else ""


def verifier_path(here):
    # The reviewed bundle also ships on installations without a VLESS service.
    # Only use application paths, never a path from a snapshot or inspected root.
    bundle = here / "components.pyz"
    if bundle.is_file():
        from az_calls_assets import trusted_path
        trusted_path(here, True)
        trusted_path(bundle)
        return bundle / "vless"
    folder = (Path("/opt/antizapret-vless/current") if here == Path("/opt/antizapret-awg")
              else here.parents[1] / "vless")
    return folder if (folder / "upstream.py").is_file() else None


def upstream_pools(nat, nft):
    import sys
    folder = verifier_path(Path(__file__).resolve().parent)
    if folder is None:
        return None
    sys.path.insert(0, str(folder))
    try:
        import upstream
        _, source, fake, _ = upstream.detect(json.loads(nft)["nftables"], nat)
        fake = ip.IPv4Network(fake)
        return upstream.client_pools(source, fake, nat), source, fake
    finally:
        sys.path.remove(str(folder))


def dns_pairs(nat):
    # A host without VLESS can still prove its DNS pools. Reject restricted,
    # negated, incomplete and ambiguous rules instead of guessing the other half.
    result = {}
    for key, target in (("az", "127.1.1.1"), ("vpn", "127.2.2.2")):
        rows = [line for line in nat.splitlines() if line.startswith("-A PREROUTING ")
                and re.search(r"--dport 53\b", line) and "--to-destination " + target in line]
        if not rows:
            continue
        nets, protos = set(), set()
        for row in rows:
            match = re.fullmatch(r"-A PREROUTING -s ([0-9./]+) -p (udp|tcp)(?: -m \2)? --dport 53 "
                                 r"-j DNAT --to-destination " + re.escape(target) + r"(?::53)?", row)
            if not match:
                raise ValueError
            nets.add(ip.IPv4Network(match[1]))
            protos.add(match[2])
        if len(nets) != 1 or len(rows) != 2 or protos != {"tcp", "udp"}:
            raise ValueError
        net = nets.pop()
        if not local_range(net, key) or net.prefixlen > 24:
            raise ValueError
        result[key] = net
    return result


def routing(root, inv):
    try:
        cfg = route.settings(root)
    except OSError:
        cfg = {}
    if cfg.get("VPN_DNS") in ("1", "2"):
        inv.dns = cfg["VPN_DNS"]
    else:
        inv.warn("Проверьте VPN_DNS в setup. Режим полного VPN неизвестен.")
    fallback = route.fake_range(cfg)
    if fallback:
        inv.network("fake", fallback)
        inv.sources["fake"] = "setup"
    nat = output(root, "iptables-save", "-t", "nat")
    nft = output(root, "nft", "-j", "-n", "--terse", "list", "ruleset")
    try:
        if not nat:
            raise ValueError
        verified = upstream_pools(nat, nft) if nft else None
        if verified:
            pools, source, fake = verified
            if fallback and fallback != fake:
                inv.warn("Fake IP в setup отличается от действующего правила. Сверьте базу до обновления.")
            inv.network("fake", fake)
            inv.sources["fake"] = "map"
            if not re.search(r"(?m)^-A PREROUTING .*--dport 53 .*--to-destination 127\.2\.2\.2\b", nat):
                inv.sources["vpn"] = "nat" if pools["az"] == source else "pair"
        else:
            pools = dns_pairs(nat)
            inv.warn("Путь Fake IP не подтверждён. Сверьте действующие правила и настройки AntiZapret.")
        for mode, net in pools.items():
            inv.network(mode, net)
            inv.sources.setdefault(mode, "dnat")
    except (ValueError, ImportError, AttributeError, IndexError, KeyError, TypeError, RecursionError, OSError):
        inv.warn("Правила NAT недоступны или неоднозначны. Проверьте DNS DNAT для TCP и UDP 53 и сеть SNAT.")
    if inv.dns == "1" and inv.sources.get("vpn") != "dnat":
        inv.warn("Для VPN_DNS=1 не подтверждён перехват полного VPN. Сверьте правила DNS.")
    if inv.dns == "2" and inv.sources.get("vpn") == "dnat":
        inv.warn("При VPN_DNS=2 найден перехват DNS полного VPN. Сверьте setup и действующие правила.")
    for mode in ("az", "vpn"):
        if mode not in inv.nets:
            inv.warn(NETWORKS[mode] + " · пул клиентов не определён. Не меняйте адреса до сверки.")
        if route.local_dns(mode, cfg):
            inv.checks[mode] = services.dns_ok(root, mode) if root == Path("/") else None
            if inv.checks[mode] is False:
                inv.warn(NETWORKS[mode] + " · DNS не ответил. Откройте «Службы сервера».")


def tunnels(root, inv):
    env = read(root, "etc/amnezia/amneziawg/services.env")
    primary = read(root, "etc/amnezia/amneziawg/obfuscation3.env")
    if primary.strip():
        inv.awg3 = "3.1" if literal(primary, "AWG_RandomTrailers") == "on" else "3.0"
    for key, mode, prefix in (("a", "antizapret", "AZ"), ("v", "vpn", "VPN")):
        for suffix, kind, default in (("", "w", mode), ("", "2", mode + "-awg"),
                                      ("3", "3", mode + "-awg3"), ("31", "31", "az-awg31" if key == "a" else "vpn-awg31")):
            name = key + kind
            dev = default if kind == "w" else literal(env, prefix + suffix + "_IFACE") or default
            if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", dev):
                inv.warn(NETWORKS[name] + " · проверьте имя интерфейса.")
                continue
            folder = "wireguard" if kind == "w" else "amnezia/amneziawg"
            rel = f"etc/{folder}/{dev}.conf"
            text = read(root, rel, 8 << 20).split("[Peer]", 1)[0]
            if text or (root / rel).exists() or (kind != "w" and literal(env, "LAYER" + kind) == "1"):
                inv.network(name, literal(text, "Address").split(",")[0].strip(), dev)
                inv.listen(name, literal(text, "ListenPort"))
        for proto in ("udp", "tcp"):
            dev = mode + "-" + proto
            rel = "etc/openvpn/server/" + dev + ".conf"
            text = read(root, rel)
            if not text and not (root / rel).exists():
                continue
            name = key + proto[0]
            network = re.findall(r"(?m)^[ \t]*server[ \t]+([\d.]+)[ \t]+([\d.]+)\b", text)
            ports = re.findall(r"(?m)^[ \t]*(?:port|lport)[ \t]+(\d+)\b", text)
            devices = re.findall(r"(?m)^[ \t]*dev[ \t]+([\w.-]{1,15})\b", text)
            inv.network(name, "/".join(network[0]) if len(network) == 1 else "", devices[0] if devices else dev)
            inv.listen(name, ports[0] if len(ports) == 1 else "")


def endpoints(root, inv):
    state = data(root, "etc/antizapret-vless/state.json")
    if state:
        for name, mode in (("va", "az"), ("vv", "vpn")):
            inv.network(name, state.get(mode), "azvl-host")
        if "fake" in inv.nets and state.get("fake") and state["fake"] != str(inv.nets["fake"]):
            inv.warn("Пул Fake IP в VLESS отличается от AntiZapret. Проверьте согласованность сетей.")
        old = state.get("old_ports", [])
        for port in (old[:16] if isinstance(old, list) else []):
            inv.listen("tcp", port)
        for key, prop in (("tcp", "port"), ("xhttp", "xhttp_port"), ("web", "tls_port")):
            if state.get(prop):
                inv.listen(key, state[prop])
        if state.get("shared_443") in ("on", "only", "keep") and not state.get("port"):
            inv.listen("web", 443)
        if state.get("port") or state.get("xhttp_port"):
            inv.hosts["vless"] = state.get("host")
    elif (root / "etc/antizapret-vless/state.json").exists():
        inv.warn("Проверьте состояние VLESS. Настройки не удалось прочитать.")
    page = data(root, "etc/az-hub/page.json")
    for key, rec in (("feed", state), ("page", page)):
        if not rec.get("base"):
            continue
        try:
            url = urlsplit(rec["base"])
            if url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None or url.port == 0:
                raise ValueError
            inv.hosts[key] = url.hostname
            # External reverse proxies do not necessarily listen on this machine.
            if (rec.get("managed") or (key == "feed" and
                    read(root, "etc/az-subscription/base").strip() == rec["base"])):
                port = url.port or 443
                shared = (port == 443 and ("tcp", 443) in inv.ports
                          and state.get("shared_443") in ("on", "only", "keep"))
                if not shared:
                    inv.listen("web", port)
        except (ValueError, AttributeError, TypeError):
            inv.warn("Проверьте адрес HTTPS страницы или подписки.")
    mt = read(root, "opt/mtproxyl/settings.conf")
    if mt:
        inv.listen("mt", literal(mt, "PROXY_PORT"))
        # Only the address component of previously recorded grants is relevant.
        bindings = data(root, "var/lib/az-hub/components/mt-users.json")
        addresses = set()
        for binding in bindings.values():
            if isinstance(binding, dict) and isinstance(binding.get("grants"), dict):
                for grant in binding["grants"].values():
                    if isinstance(grant, dict) and type(grant.get("host")) is str:
                        addresses.add(grant["host"].lower())
        if len(addresses) == 1:
            inv.hosts["proxy"] = addresses.pop()
        else:
            inv.warn("MTProxyL · сверьте адреса прокси в выданных ссылках.")


def local_conflicts(inv):
    from itertools import combinations
    for (a, left), (b, right) in combinations(inv.nets.items(), 2):
        if a in inv.off or b in inv.off or not left.overlaps(right):
            continue
        # A tunnel is meant to sit inside its corresponding client pool.
        if a in ("az", "vpn") and b not in POOLS or b in ("az", "vpn") and a not in POOLS:
            continue
        inv.warn(f"Пересечение · {NETWORKS[a]} и {NETWORKS[b]}. Сверьте подсети до переноса.")
    for key, net in inv.nets.items():
        if key in POOLS or key in inv.off:
            continue
        mode = "az" if key.startswith("a") or key == "va" else "vpn"
        other = "vpn" if mode == "az" else "az"
        if ((mode in inv.nets and not net.subnet_of(inv.nets[mode])) or
                (other in inv.nets and net.overlaps(inv.nets[other]))):
            inv.warn(f"{NETWORKS[key]} · сеть вне своего пула. Проверьте адрес туннеля.")
    for (a, port), (b, second) in combinations(inv.ports, 2):
        if a not in inv.off and b not in inv.off and port == second and protocol(a) == protocol(b):
            inv.warn(f"{protocol(a)} {port} · {PORTS[a]} и {PORTS[b]}. Проверьте общий вход или выберите разные порты.")


def disabled_openvpn(root, name):
    if name not in ("au", "at", "vu", "vt"):
        return False
    service = ("antizapret" if name[0] == "a" else "vpn") + ("-udp" if name[1] == "u" else "-tcp")
    status = route.command(root, "systemctl", "show", "--property=ActiveState,UnitFileState",
                           "openvpn-server@" + service + ".service")
    if not status or status.returncode:
        return False
    fields = dict(line.split("=", 1) for line in status.stdout.splitlines() if "=" in line)
    return fields.get("ActiveState") == "inactive" and fields.get("UnitFileState") in (
        "disabled", "masked", "masked-runtime", "indirect")


def runtime(root, inv):
    for name in {name for name, _ in inv.ports}:
        if disabled_openvpn(root, name):
            inv.off.add(name)
    raw = output(root, "ip", "-j", "-4", "route", "show", "table", "main")
    try:
        routes = json.loads(raw or "null")
        if not isinstance(routes, list):
            raise ValueError
        for row in routes:
            if row.get("dst", "default") == "default" or row.get("type", "unicast") != "unicast":
                continue
            subnet = ip.IPv4Network(row["dst"], strict=False)
            if not subnet.prefixlen:
                continue
            inv.routes.append((subnet, row.get("dev")))
            for key, net in inv.nets.items():
                if key in POOLS or key in inv.off or row.get("dev") == inv.devices.get(key):
                    continue
                if net.overlaps(subnet):
                    inv.warn(f"{NETWORKS[key]} · пересечение с маршрутом другого интерфейса. Проверьте ip route.")
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        inv.warn("Таблица маршрутов недоступна. Сверьте локальные сети перед переносом.")
    sockets = output(root, "ss", "-H", "-lntup")
    if sockets is None:
        inv.warn("Занятость портов не проверена. Сверьте ss -lntup.")
        return
    listeners = {}
    for line in sockets.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] not in ("tcp", "udp"):
            continue
        host, _, port = fields[4].rpartition(":")
        if not re.fullmatch(r"[0-9]{1,5}", port) or host.startswith("127.") or host in ("[::1]", "::1"):
            continue
        owners = set(re.findall(r'\("([^"]{1,32})",pid=', line))
        listeners.setdefault((fields[0].upper(), int(port)), set()).update(owners)
    inv.occupied.update(listeners)
    for service, port in inv.ports:
        proto = protocol(service)
        if service in inv.off:
            continue
        owners = listeners.get((proto, port))
        if owners is None:
            inv.warn(f"{PORTS[service]} · {proto} {port} не найден в ss. Проверьте службу и проброс порта.")
            continue
        if service == "mt":  # A Telemt executable can have an arbitrary name.
            continue
        allowed = {"tcp": {"systemd", "xray"}, "xhttp": {"systemd", "xray"},
                   "web": {"systemd", "nginx"}}.get(service)
        if allowed is None:
            allowed = {"openvpn"} if service[1:] in ("u", "t") else {"amneziawg-go", "wireguard-go"}
        if owners - allowed:
            inv.warn(f"{PORTS[service]} · {proto} {port} занят другим процессом. Проверьте владельца через ss -lntup.")


def inspect(root):
    inv = Inventory()
    routing(root, inv)
    tunnels(root, inv)
    endpoints(root, inv)
    runtime(root, inv)
    local_conflicts(inv)
    return inv


def lines(inv):
    text = ["DNS и конфликты", "VPN_DNS=" + inv.dns + " · " +
            {"1": "DNS полного VPN через Knot Resolver", "2": "DNS полного VPN из профиля или приложения"}.get(
                inv.dns, "режим не определён")]
    for mode, value in inv.checks.items():
        text.append("DNS " + NETWORKS[mode] + " · " +
                    {True: "ответ есть", False: "нет ответа", None: "не проверен"}[value])
    for key in POOLS:
        if key in inv.nets:
            text.append(f"{NETWORKS[key]} · {inv.nets[key]} · {SOURCES[inv.sources[key]]}")
    text.append("\nПодсети туннелей и порты")
    for name in dict.fromkeys([*inv.nets, *(row[0] for row in inv.ports)]):
        if name in POOLS:
            continue
        ports = [f"{protocol(name)} {p}" for k, p in inv.ports if name == k]
        title = NETWORKS.get(name) or PORTS[name]
        if name in ("a3", "v3"):
            title = title.replace("AWG 3 ", "AWG " + inv.awg3 + " ")
        parts = [title]
        if name in inv.off:
            parts.append("выключен")
        if name in inv.nets:
            parts.append(str(inv.nets[name]))
        text.append(" · ".join(parts + ports))
    if not inv.ports:
        text.append("Нет подтверждённых портов туннелей.")
    text.append("\nПроверить" if inv.warnings else "\nВ проверенных настройках конфликтов не найдено.")
    return [*text, *("• " + w for w in inv.warnings)]


def paginate(rows, page):
    if type(page) is not int or not 0 <= page < 100:
        raise ValueError
    pages = [""]
    for row in rows:
        if len(pages[-1]) + len(row) >= 3000:
            pages.append(rows[0] + " · продолжение\n")
        pages[-1] += row + "\n"
    if page >= len(pages):
        raise route.Refused("Состояние изменилось. Откройте отчёт заново.")
    return dict(text=pages[page].strip(), more=page + 1 < len(pages))
