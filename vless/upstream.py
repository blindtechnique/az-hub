"""Read AntiZapret's live rules. Never copy dynamic mappings into VLESS state."""
from ipaddress import IPv4Address, IPv4Network
import json
import re
import shlex

from profiles import addr, require

CHAIN = "ANTIZAPRET-MAPPING"
NATIVE = ("ip", "antizapret", "mapping_hook")
COMPAT = ("ip", "nat", CHAIN)


def key(rule):
    return rule["family"], rule["table"], rule["chain"]


def rule_id(rule):
    return (*key(rule), rule["handle"])


def expressions(rule):
    return [e for e in rule["expr"] if "counter" not in e]


def field(name):
    return {"payload": {"protocol": "ip", "field": name}}


def match(expr, name):
    m = expr.get("match", {})
    require(m.get("op") == "==" and m.get("left") == field(name),
            "Неверное условие адреса AntiZapret")
    value = m["right"]
    if isinstance(value, dict) and "prefix" in value:
        p = value["prefix"]
        return IPv4Network((p["addr"], p["len"]))
    require(isinstance(value, str), "Ожидался адрес или префикс AntiZapret")
    return IPv4Network(value)


PRIVATE_POOLS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def private(net):
    return any(net.subnet_of(pool) for pool in PRIVATE_POOLS)


def ranges(expr):
    src, dst = match(expr[0], "saddr"), match(expr[1], "daddr")
    require(private(src) and src.prefixlen <= 24 and not src.overlaps(dst)
            and (private(dst) or dst.subnet_of(IPv4Network("198.18.0.0/15"))),
            "Небезопасные или пересекающиеся сети источников и Fake IP")
    return src, dst


def combined_nat_pool(az, nat):
    """Older AntiZapret maps Fake IP only for AZ. Confirm the shared egress pool."""
    pool = az.supernet()
    prefix = f"-A POSTROUTING -s {pool} "
    rules = [line[len(prefix):] for line in nat.splitlines() if line.startswith(prefix)]
    # Only the two stock iptables-save forms cover both halves unconditionally.
    # Marked WARP, Docker and port-specific rules do not establish a client pool.
    error = "Не удалось подтвердить общую сеть AZ и VPN по правилам SNAT или MASQUERADE"
    require(len(rules) == 1 and private(pool), error)
    rule = re.fullmatch(r"-o [\w.-]{1,15} -j (?:MASQUERADE|SNAT --to-source ([0-9.]+))", rules[0])
    require(rule, error)
    if rule[1]:
        target = IPv4Address(rule[1])
        require(not (target.is_unspecified or target.is_loopback or target.is_multicast or target.is_reserved), error)
    return pool


def client_pools(source, fake, nat):
    """Infer roles from live AntiZapret rules, independently of address order."""
    found = {"az": set(), "vpn": set()}
    for line in nat.splitlines():
        if not line.startswith("-A PREROUTING ") or "--to-destination 127." not in line:
            continue
        tokens = shlex.split(line)[2:]
        if "--to-destination" not in tokens or "--dport" not in tokens:
            continue
        require(all(tokens.index(k) + 1 < len(tokens) for k in ("--to-destination", "--dport")),
                "Неполное правило DNS DNAT")
        dest = tokens[tokens.index("--to-destination") + 1]
        role = {"127.1.1.1": "az", "127.2.2.2": "vpn"}.get(dest.split(":")[0])
        if not role or tokens[tokens.index("--dport") + 1] != "53":
            continue
        # A restricted or negated DNS rule cannot establish the pool for
        # all VLESS traffic. Never interpret an unsupported VPN rule as absent.
        require(len(tokens) % 2 == 0, f"Нестандартное правило DNS DNAT для {role}")
        opts = {}
        for key, value in zip(tokens[::2], tokens[1::2]):
            if key == "--comment" or (key == "-m" and value == "comment"):
                continue
            require(key not in opts, "Повтор условия DNS DNAT")
            opts[key] = value
        proto = opts.get("-p")
        require(not set(opts) - {"-s", "-p", "-m", "--dport", "-j", "--to-destination"}
                and opts.get("-j") == "DNAT" and "-s" in opts and proto in ("udp", "tcp")
                and opts.get("-m", proto) == proto and dest.partition(":")[2] in ("", "53"),
                f"Нестандартное правило DNS DNAT для {role}")
        found[role].add((IPv4Network(opts["-s"]), proto))

    def both(role):
        rows = found[role]
        require(len(rows) == 2 and {proto for _, proto in rows} == {"udp", "tcp"}
                and len({net for net, _ in rows}) == 1,
                f"Нужна однозначная сеть {role} в правилах DNS DNAT для UDP и TCP")
        return next(iter(rows))[0]

    az = both("az")
    require(az.subnet_of(source) and az.prefixlen <= 24, "Сеть AZ не подходит для Fake IP или свободной /24")
    if found["vpn"]:
        vpn = both("vpn")
    else:
        # VPN_DNS=2 omits full-VPN DNS interception. The mapping source
        # covers both pools on newer bases, but only AZ on older ones.
        combined = combined_nat_pool(az, nat) if source == az else source
        require(az.prefixlen == combined.prefixlen + 1,
                "Нельзя определить сеть VPN без DNS DNAT и однозначной второй половины сети")
        vpn, = combined.address_exclude(az)
    require(private(vpn) and vpn.prefixlen <= 24 and not vpn.overlaps(az)
            and not vpn.overlaps(fake), "Небезопасная или пересекающаяся сеть VPN")
    return {"az": az, "vpn": vpn}


def validate_saved(nat, source, pool):
    # nft JSON often exposes only an opaque xt DNAT target. iptables-save
    # provides its actual arguments, including any destination port rewrite.
    jump = f"-A PREROUTING -s {source} -d {pool} -j {CHAIN}"
    require(jump in nat.splitlines() and f":{CHAIN} " in nat,
            "Переход в ANTIZAPRET-MAPPING не подтверждён через iptables-save")
    for line in nat.splitlines():
        if not line.startswith("-A " + CHAIN + " "):
            continue
        m = re.fullmatch(r"-A ANTIZAPRET-MAPPING -d ([0-9.]+)(?:/32)? -j DNAT --to-destination ([0-9.]+)", line)
        require(m and IPv4Address(m[1]) in pool, "Нестандартный DNAT в ANTIZAPRET-MAPPING")
        IPv4Address(m[2])


def recovery_aliases(items, chains, rules, pool):
    """Only a peer-specific Fake IP translation with no port or wildcard DNAT."""
    location = ("ip", "azhub_recovery", "fallback")
    chain = chains.get(location, {})
    if (chain.get("type"), chain.get("hook"), chain.get("prio")) != ("nat", "prerouting", -48):
        return set()
    if not any((m.get("family"), m.get("table"), m.get("name")) == (*location[:2], "cached")
               and m.get("type") == ["ipv4_addr", "ipv4_addr"] and m.get("map") == "ipv4_addr"
               and "timeout" in m.get("flags", ()) for row in items if (m := row.get("map"))):
        return set()
    verified = set()
    for rule in rules:
        if key(rule) != location or len(rule["expr"]) != 3:
            continue
        device, address, translation = rule["expr"]
        iface = device.get("match", {}).get("right")
        if (isinstance(iface, str) and re.fullmatch(r"antizapret-awg(?:3|31)?", iface)
                and device == {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": iface}}
                and address == {"match": {"op": "==", "left": field("daddr"), "right": {"prefix": {
                    "addr": str(pool.network_address), "len": pool.prefixlen}}}}
                and translation == {"dnat": {"addr": {"map": {
                    "key": {"concat": [field("saddr"), field("daddr")]}, "data": "@cached"}}}}):
            verified.add(rule_id(rule))
    return verified


def detect(items, nat):
    """Validate one live prerouting path and return only proven mapping rule IDs."""
    chains = {(c["family"], c["table"], c["name"]): c for row in items if (c := row.get("chain"))}
    rules = [row["rule"] for row in items if "rule" in row]
    native = [r for r in rules if key(r) == NATIVE and any("dnat" in e for e in r["expr"])]
    jumps = [r for r in rules if key(r)[:2] == COMPAT[:2] and any(
        e.get(op, {}).get("target") == CHAIN for e in r["expr"] for op in ("jump", "goto"))]
    require(len(native) + len(jumps) == 1,
            "Нужен ровно один путь Fake IP: nft mapping_hook или PREROUTING → ANTIZAPRET-MAPPING")
    entry = (native or jumps)[0]
    chain = chains.get(key(entry), {})
    require(chain.get("type") == "nat" and chain.get("hook") == "prerouting"
            and chain.get("prio", 0) < -40, "Подмена должна выполняться в PREROUTING до защиты VLESS")
    expr = expressions(entry)
    require(len(expr) == 3, "Нестандартное правило Fake IP")
    source, pool = ranges(expr)
    if native:
        require(expr[2] == {"dnat": {"addr": {"map": {"key": field("daddr"), "data": "@mapping"}}}},
                "Неизвестная карта DNAT AntiZapret")
        require(any(m.get("family") == "ip" and m.get("table") == "antizapret"
                    and m.get("name") == "mapping" and m.get("type") == m.get("map") == "ipv4_addr"
                    for row in items if (m := row.get("map"))), "Нет карты IPv4 mapping")
        return "nft-map", source, str(pool), {rule_id(entry)} | recovery_aliases(items, chains, rules, pool)

    require(key(entry)[2] == "PREROUTING" and expr[2] == {"jump": {"target": CHAIN}}
            and COMPAT in chains and "hook" not in chains[COMPAT], "Неизвестный переход в ANTIZAPRET-MAPPING")
    validate_saved(nat, source, pool)
    verified = set()
    for rule in rules:
        if key(rule) != COMPAT:
            continue
        expr = expressions(rule)
        require(len(expr) == 2, "Нестандартное правило в ANTIZAPRET-MAPPING")
        dst = match(expr[0], "daddr")
        require(dst.prefixlen == 32 and dst.network_address in pool, "DNAT вне пула Fake IP")
        if expr[1] != {"xt": {"type": "target", "name": "DNAT"}}:
            target = expr[1].get("dnat", {})
            require(set(target) == {"addr"}, "Ожидался DNAT одного адреса без изменения порта")
            IPv4Address(target["addr"])
        verified.add(rule_id(rule))
    return "iptables-chain", source, str(pool), verified | recovery_aliases(items, chains, rules, pool)


def snat_present(nat, device, source, mark):
    for line in nat.splitlines():
        if not line.startswith("-A POSTROUTING "):
            continue
        # Recognise only the unconditional and source/mark-scoped forms
        # used by AntiZapret. A port-specific SNAT proves nothing for HTTPS.
        tokens = shlex.split(line)[2:]
        if len(tokens) % 2:
            continue
        opts = dict(zip(tokens[::2], tokens[1::2]))
        if len(opts) * 2 != len(tokens) or set(opts) - {"-s", "-o", "-m", "--mark", "-j", "--to-source"}:
            continue
        if opts.get("-o") != device or opts.get("-j") not in ("SNAT", "MASQUERADE"):
            continue
        if opts.get("-m", "mark") != "mark" or ("-m" in opts and "--mark" not in opts):
            continue
        if IPv4Address(source) not in IPv4Network(opts.get("-s", "0.0.0.0/0")):
            continue
        if "--mark" in opts:
            value, _, mask = opts["--mark"].partition("/")
            if (int(str(mark or 0), 0) & int(mask or "0xffffffff", 0)) != int(value, 0):
                continue
        return True
    return False


# Current AntiZapret uses global masked rules, shared by every source.
# Table numbers 1 and 2 alone are common on unrelated routers.
WARP_TABLES = {"1": ("az", 2, "warp-antizapret"), "2": ("vpn", 4, "warp-vpn")}


def warp(run, c, items, nat):
    """Report policy evidence, not a claim that a particular flow used WARP."""
    rules = json.loads(run("ip", "-j", "-4", "rule", "show"))
    routes = json.loads(run("ip", "-j", "-4", "route", "show", "table", "all"))
    hooks = set()
    for row in items:
        r = row.get("rule")
        if not r:
            continue
        if key(r) == ("ip", "mangle", "PREROUTING") and any(
                e.get("jump", {}).get("target") == "ANTIZAPRET-WARP" for e in r["expr"]):
            hooks.add("ANTIZAPRET-WARP")
        if key(r) == ("ip", "antizapret", "warp_hook"):
            hooks.add("warp_hook")
    policies = []
    for r in rules:
        table = str(r.get("table", ""))
        native = WARP_TABLES.get(table)
        if not native and table not in ("13335", "13336"):
            continue
        mark = r.get("fwmark")
        if native and (int(str(mark or 0), 0) != native[1] or
                       int(str(r.get("fwmask") or 0), 0) != 0x6):
            continue
        src = r.get("src", "all")
        network = IPv4Network("0.0.0.0/0" if src == "all" else
                              src if "/" in src else (src, r.get("srclen", 32)))
        devices = sorted({route["dev"] for route in routes if str(route.get("table")) == table
                          and route.get("dst", "default") == "default" and "dev" in route})
        if native and devices != [native[2]]:
            continue
        for mode in ((native[0],) if native else ("az", "vpn")):
            source = addr(c, mode)
            if IPv4Address(source) not in network:
                continue
            policies.append(dict(mode=mode, table=table, mark=mark, mask=r.get("fwmask"),
                                 default_devices=devices, snat_devices=[
                                     d for d in devices if snat_present(nat, d, source, mark)]))
    return dict(hooks=sorted(hooks), policies=policies, egress="not-probed")


def check_routes(run, c, dev, report, required=None):
    """Ask the kernel for a forwarding decision without sending any packets.
    Supplying the mark tests policy routing independently of dynamic DNS marks.
    """
    target = "1.1.1.1"
    report["lookup_target"] = target
    matched = False
    for policy in report["policies"]:
        source = addr(c, policy["mode"])
        try:
            routes = json.loads(run("ip", "-j", "-4", "route", "get", target, "from", source,
                                    "iif", dev, "mark", str(policy["mark"] or 0)))
        except ValueError:
            routes = []
        route = routes[0] if routes else {}
        device = route.get("dev")
        table = str(route.get("table", "main")) if routes else None
        ok = (table == policy["table"] and device in policy["default_devices"]
              and device in policy["snat_devices"])
        policy.update(lookup_device=device, lookup_table=table, route_and_nat=ok)
        if required == policy["mode"] and ok:
            matched = True
    if required:
        require(matched, "Не подтверждены маршрут и NAT WARP для " + required +
                ". Проверьте вывод doctor без --require-warp-route")
