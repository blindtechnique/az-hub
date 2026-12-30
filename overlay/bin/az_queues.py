"""Owned per-card CAKE queues. All mutations run under the registry action lock."""
import contextlib
import fcntl
import ipaddress
import json
import os
import re
import secrets
from pathlib import Path

import az_speed as speed

NET = Path("/sys/class/net")
ERRORS = (OSError, ValueError, TypeError, KeyError, IndexError)
DIRECTIONS = (("egress", "dst_ip"), ("ingress", "src_ip"))
WG_STANDBY = {
    "antizapret": ("azwa20old", Path("/run/az-hub-whatsapp-wg/state")),
    "vpn": ("vpnwa21old", Path("/run/az-hub-whatsapp-wg-vpn/state")),
}


@contextlib.contextmanager
def network_lock():
    # The OpenVPN event worker must never wait for the registry or management socket.
    speed.DIRECTORY.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (speed.DIRECTORY / "queues.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


CERTIFICATE_ERROR = "Проверьте срок и статус сертификата OpenVPN."
OPENVPN_SETUP = ("На сервере не включён обработчик скорости OpenVPN. "
                 "Включите его командой az-hub --ovpn-speed enable. "
                 "Настройка вступит в силу после перезапуска экземпляров OpenVPN.")
VLESS_SETUP = "Проверьте настройку ограничения скорости VLESS на сервере."
MISSING_PROFILES = "Проверьте отсутствующие профили в меню «Протоколы»."


def revoked(row):
    # Keep historical credentials in the ownership digest, never in the selectors.
    return row["source"] == "openvpn" and row.get("certificate_record") == "R"


def unavailable(card):
    """Explain why a single limit cannot cover the whole card."""
    import az_ovpn_speed as ov

    if card.get("deleting"):
        return "Карточка удаляется."
    if not card["profiles"] or card.get("missing"):
        return MISSING_PROFILES
    profiles = [p for p in card["profiles"] if not revoked(p)]
    if not profiles or any(p.get("certificate_record") != "V" for p in profiles if p["source"] == "openvpn"):
        return CERTIFICATE_ERROR
    sources = {p["source"] for p in profiles}
    if "openvpn" in sources and not ov.configured():
        return OPENVPN_SETUP
    if "vless" in sources:
        import az_vless_speed as vl
        if not vl.configured():
            return VLESS_SETUP
    if any(s.split("/")[0] not in ("wg", "awg2", "awg3", "awg31") for s in sources - {"openvpn", "vless"}):
        return "Один из протоколов пока не поддерживает ограничение скорости."
    return ""


def eligible(card):
    return not unavailable(card)


def peer_addresses(cache, source, dev, config, identity):
    # The cache belongs to one locked pass. Validate both the saved and live peer lists.
    import az_access
    key = ("wg-addresses", source, dev, config)
    if key not in cache:
        cache[key] = az_access.peer_networks(source, dev, config)
    entries = cache[key]
    return sorted({az_access.single_address(dev, ref, net, entries)
                   for ref, net in entries if ref == identity})


def selectors(card, interfaces, cache, *, preview=False):
    """Match both the registered key and the live peer. Never infer ownership by name."""
    reason = unavailable(card)
    if reason:
        raise ValueError(reason)
    result = []
    for row in card["profiles"]:
        source = row["source"]
        if source == "vless" or revoked(row):
            continue
        if source == "openvpn":
            import az_ovpn_speed
            result.extend(az_ovpn_speed.targets(row, cache))
            continue
        dev, text = interfaces[source]
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", dev):
            raise ValueError("Неизвестный интерфейс")
        if dev not in cache:
            tool = "wg" if source.startswith("wg/") else "awg"
            ix = index(dev)
            live = []
            for line in speed.run(tool, "show", dev, "allowed-ips").splitlines():
                key, addresses = line.split(None, 1)
                if addresses == "(none)":
                    continue
                ips = [str(ipaddress.ip_network(a)) for a in addresses.replace(",", " ").split()]
                live.append("[Peer]\nPublicKey = " + key + "\nAllowedIPs = " + ",".join(ips))
            if index(dev) != ix:
                raise ValueError("Интерфейс изменился")
            cache[dev] = ix, source, "\n".join(live)
        ix, origin, peers = cache[dev]
        expected = peer_addresses(cache, source, dev, text, row["ref"])
        if not expected or origin != source or expected != peer_addresses(cache, source, dev, peers, row["ref"]):
            raise ValueError("Адрес или ключ активного профиля изменился")
        result.extend([dev, ix, version, addr] for _, version, addr in expected)
    rows = [r for r in card["profiles"] if r["source"] == "vless"]
    if rows:
        import az_vless_speed
        result.extend(az_vless_speed.targets(rows, cache, preview=preview))
    return sorted(result)


def index(dev):
    return int((NET / dev / "ifindex").read_text())


def file(key):
    if not re.fullmatch("[0-9a-f]{20}", key):
        raise ValueError("Неверная карточка")
    return speed.DIRECTORY / "owned" / (key + ".json")


def store(path, state):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    try:
        tmp.write_text(json.dumps(state))
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def boot_targets(groups, interfaces):
    import az_access
    limited = {ref: key for key, group in groups.items()
               if not group.get("deleting") and any(speed.desired(group))
               for ref in group["refs"]}
    if not limited:
        return {}
    pending = {}
    for source, (dev, text) in interfaces.items():
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", dev):
            raise ValueError("Неизвестный интерфейс")
        entries = az_access.peer_networks(source, dev, text, limited)
        for ref, net in entries:
            if ref in limited:
                target = az_access.single_address(dev, ref, net, entries)
                pending.setdefault(limited[ref], []).append(target)
    return pending


def boot_start(groups):
    """Hold only configured WG addresses until their first verified queue."""
    import az_clients
    if not any(any(speed.desired(g)) for g in groups.values()):
        return 0
    interfaces = {}
    az_clients.inspect(Path("/"), interfaces=interfaces)
    pending = boot_targets(groups, interfaces)
    if not pending:
        return 0
    with network_lock():
        marker = speed.DIRECTORY / "boot.json"
        if marker.exists():
            raise ValueError("Проверка скорости уже началась")
        name = "azh_boot_" + secrets.token_hex(12)
        tag = "AZ-Hub-start-" + secrets.token_hex(16)
        lines = [f'create table inet {name} {{ comment "{tag}"; }}']
        families = []
        for chain, priority in (("prerouting", -310), ("postrouting", -150)):
            lines.append(f"add chain inet {name} {chain} {{ type filter hook {chain} priority {priority}; }}")
        for version, family in ((4, "ip"), (6, "ip6")):
            elements = boot_elements(pending.values(), version)
            if not elements:
                continue
            families.append(version)
            lines.append(f"add set inet {name} hold{version} {{ type ifname . ipv{version}_addr; }}")
            lines.append(f"add element inet {name} hold{version} {{ {elements} }}")
            for chain, selector, field in (("prerouting", "iifname", "saddr"),
                                            ("postrouting", "oifname", "daddr")):
                lines.append(f"add rule inet {name} {chain} {selector} . {family} {field} @hold{version} drop")
        store(marker, dict(table=name, tag=tag, families=families, pending=pending))
        try:
            speed.run("nft", "-f", "-", data="\n".join(lines)+"\n")
        except ERRORS:
            marker.unlink(missing_ok=True)
            raise
    return len(pending)


def boot_elements(rows, version):
    elements = set()
    for targets in rows:
        for dev, family, address in targets:
            if family != version:
                continue
            ip = ipaddress.ip_address(address)
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", dev) or ip.version != version:
                raise ValueError("Неверная запись адреса при загрузке")
            elements.add(f'"{dev}" . {ip}')
    return ", ".join(sorted(elements))


def boot_release(waiting, current=None):
    """Release verified queues in batches. Never time out into an unshaped connection."""
    marker = speed.DIRECTORY / "boot.json"
    if not marker.exists():
        return
    state = json.loads(marker.read_bytes())
    name, tag = state["table"], state["tag"]
    if not (re.fullmatch(r"azh_boot_[0-9a-f]{24}", name) and
            re.fullmatch(r"AZ-Hub-start-[0-9a-f]{32}", tag)):
        raise ValueError("Сменилась таблица запуска")
    pending = state["pending"]
    keep = {}
    for key in pending.keys() & waiting:
        # Never retain an address that has changed owner since boot.
        rows = [r for r in pending[key] if current is None or tuple(r) in current.get(key, ())]
        if rows:
            keep[key] = rows
    if keep == pending:
        return
    if "table inet " + name not in speed.run("nft", "list", "tables").splitlines():
        marker.unlink()
        raise ValueError("Таблица запуска удалена во время восстановления")
    if f'comment "{tag}"' not in speed.run("nft", "-t", "list", "table", "inet", name):
        raise ValueError("Чужая таблица запуска")
    if not keep:
        speed.run("nft", "delete", "table", "inet", name)
        marker.unlink()
        return
    # Replacing set contents atomically also survives a crash before storing the marker.
    lines = []
    for version in state["families"]:
        if version not in (4, 6):
            raise ValueError("Некорректное семейство адресов")
        lines.append(f"flush set inet {name} hold{version}")
        elements = boot_elements(keep.values(), version)
        if elements:
            lines.append(f"add element inet {name} hold{version} {{ {elements} }}")
    speed.run("nft", "-f", "-", data="\n".join(lines)+"\n")
    store(marker, dict(state, pending=keep))


def filters(dev, direction):
    return json.loads(speed.run("tc", "-j", "filter", "show", "dev", dev, direction))


def matches(rule, entry):
    options = rule.get("options", {})
    actions = options.get("actions", [])
    return (rule.get("kind") == "flower" and rule.get("chain", 0) == 0
            and rule.get("protocol") == entry["proto"] and rule.get("pref") == entry["pref"]
            and options.get("handle") == 1 and len(actions) == 1
            and options.get("keys", {}).get(entry["field"]) == entry["addr"]
            and actions[0].get("kind") == "mirred" and actions[0].get("mirred_action") == "redirect"
            and actions[0].get("direction") == "egress" and actions[0].get("to_dev") == entry["to"]
            and actions[0].get("cookie") == entry["cookie"])


def clsact(dev, ix):
    path = speed.DIRECTORY / "clsact" / str(ix)
    kinds = {q["kind"] for q in json.loads(speed.run("tc", "-j", "qdisc", "show", "dev", dev))}
    if "clsact" in kinds:
        if not path.exists() or path.read_text() != dev:
            raise ValueError("На интерфейсе уже есть сторонняя очередь")
    else:
        if "ingress" in kinds or ix != index(dev):
            raise ValueError("Занят входящий интерфейс")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        speed.run("tc", "qdisc", "add", "dev", dev, "clsact")
        path.write_text(dev)


def cleanup_device(dev, ix):
    """The calls worker renames the original WG link without destroying its filters."""
    if (NET / dev).exists() and index(dev) == ix:
        return dev
    if dev not in WG_STANDBY:
        return None
    alias, path = WG_STANDBY[dev]
    if not (NET / alias).exists() or index(alias) != ix:
        return None
    from az_calls_assets import trusted_path
    trusted_path(path.parent, True)
    trusted_path(path)
    marker = speed.DIRECTORY / "clsact" / str(ix)
    trusted_path(marker)
    state = json.loads(path.read_bytes())
    if (not isinstance(state, dict) or state.get("switch") is not True
            or state.get("index") != ix or marker.read_text() != dev):
        raise ValueError("Не подтверждена принадлежность резервного интерфейса WG")
    return alias


def remove_rules(key, rules, targets):
    for item in rules:
        ix = item["ix"]
        dev = cleanup_device(item["dev"], ix)
        if not dev:
            continue
        direction = item["dir"]
        installed = filters(dev, direction)
        if any(matches(r, item) for r in installed):
            if index(dev) != ix:
                raise ValueError("Интерфейс изменился")
            speed.run("tc", "filter", "del", "dev", dev, direction, "protocol", item["proto"],
                      "pref", str(item["pref"]), "handle", "1", "flower")
        elif any(r.get("pref") == item["pref"] for r in installed):
            raise ValueError("Фильтр скорости заменён, нужно проверить привязку")
    import az_ovpn_speed as ov
    for dev, _, _, addr in targets:
        if dev in ov.TUNNELS:
            guard = ov.RUNTIME / (dev+"-"+addr)
            if guard.exists() and guard.read_text() == key:
                guard.unlink()
    for dev, ix in {(r[0], r[1]) for r in targets}:
        marker = speed.DIRECTORY / "clsact" / str(ix)
        if not marker.exists() or marker.read_text() != dev:
            continue
        link = cleanup_device(dev, ix)
        if link:
            if any(filters(link, d) for d, _ in DIRECTIONS):
                continue
            if any(q["kind"] == "clsact" for q in json.loads(speed.run("tc", "-j", "qdisc", "show", "dev", link))):
                if index(link) != ix:
                    raise ValueError("Интерфейс изменился")
                speed.run("tc", "qdisc", "del", "dev", link, "clsact")
        marker.unlink()


def add_rules(key, state, targets):
    path = file(key)
    down, up = (state["links"][k][0] for k in ("down", "up"))
    known = [r for f in path.parent.glob("*.json") for r in json.loads(f.read_bytes())["rules"]]
    for dev, ix, version, addr in targets:
        import az_ovpn_speed as ov
        if dev in ov.TUNNELS:
            guard = ov.RUNTIME / (dev+"-"+addr)
            with guard.open("x") as f:
                f.write(key)
        clsact(dev, ix)
        proto = "ip" if version == 4 else "ipv6"
        for (direction, field), to in zip(DIRECTIONS, (down, up)):
            current = filters(dev, direction)
            for rule in current:
                if not any(r["dev"] == dev and r["ix"] == ix and r["dir"] == direction
                           and matches(rule, r) and r["addr"] != addr for r in known
                           if r["pref"] == rule.get("pref")) and "options" in rule:
                    raise ValueError("Конфликт фильтров скорости")
            used = {r["pref"] for r in current}
            pref = next((p for p in range(22000, 32000) if p not in used), None)
            if not pref or index(dev) != ix:
                raise ValueError("Не удалось выделить фильтр")
            entry = dict(dev=dev, ix=ix, dir=direction, field=field, addr=addr, pref=pref,
                         proto=proto, to=to, cookie=secrets.token_hex(12))
            state["rules"].append(entry)
            store(path, state)
            speed.run("tc", "filter", "add", "dev", dev, direction, "protocol", proto,
                      "pref", str(pref), "handle", "1", "flower", field, addr,
                      "action", "mirred", "egress", "redirect", "dev", to, "cookie", entry["cookie"])
            if not any(matches(r, entry) for r in filters(dev, direction)):
                raise ValueError("Не подтверждён фильтр скорости")
            known.append(entry)


def update_addresses(card, targets):
    """Keep live CAKE queues and unchanged redirects when sessions come and go."""
    key = card["id"]
    path = file(key)
    state = json.loads(path.read_bytes())
    old = state["selectors"]
    if old == targets or state["profiles"] != speed.identity(card):
        return False
    links = speed.binding(Path("/"), card)
    if not links:
        return False
    speed.rates(links)
    removed = [r for r in old if r not in targets]
    added = [r for r in targets if r not in old]
    stale = [item for item in state["rules"]
             if any((item["dev"], item["ix"], item["addr"]) == (d, ix, a) for d, ix, _, a in removed)]
    remove_rules(key, stale, removed)
    state["rules"] = [r for r in state["rules"] if r not in stale]
    state["selectors"] = targets
    store(path, state)
    if added:
        retained = list(state["rules"])
        try:
            add_rules(key, state, added)
        except ERRORS:
            # A conflict on the newly returned interface must not tear down
            # redirects that were already serving the remaining profiles.
            remove_rules(key, state["rules"][len(retained):], added)
            state.update(rules=retained, selectors=[r for r in targets if r not in added])
            store(path, state)
            raise
    return True


def detach(key):
    """Never flush a chain, remove an unverified redirect or touch a replacement link."""
    path = file(key)
    if not path.exists():
        return
    state = json.loads(path.read_bytes())
    remove_rules(key, state["rules"], state["selectors"])
    for side, (dev, ix) in state["links"].items():
        if not (NET / dev).exists() or index(dev) != ix:
            continue
        speed.check_link((dev, ix, "", f"az-hub:{key}:{side}"))
        speed.run("ip", "link", "del", dev)
    (speed.DIRECTORY / path.name).unlink(missing_ok=True)
    path.unlink()


def memory_guard():
    """Leave headroom for the VPN processes when rebuilding many kernel queues."""
    info = Path("/proc/meminfo").read_text()
    counters = {k:int(v) for k,v in re.findall(r"^(MemAvailable|CmaFree):\s+(\d+)",info,re.M)}
    if "MemAvailable" in counters and counters["MemAvailable"] - counters.get("CmaFree",0) < 64*1024:
        raise ValueError("Недостаточно свободной памяти для новой очереди скорости")


def download_rtt(targets, rate):
    """Allow more burst headroom on slow Xray downloads, not on shared WG queues."""
    if 0 < rate <= 2 and targets and all(target[0] == speed.VLESS_DEV for target in targets):
        return 300
    return 100


def tune_download(key, state, endpoint, targets, rate):
    """Migrate only CAKE instances we own. Never replace a live queue."""
    target = download_rtt(targets, rate)
    if state.get("download_rtt", 100) == target:
        return
    dev, _, handle, _ = endpoint
    if dev != "azhd" + key[:11] or handle != "1337:":
        return
    # Revalidate ownership and type immediately before a live change.
    speed.current(endpoint)
    speed.run("tc", "qdisc", "change", "dev", dev, "root", "handle", handle,
              "cake", "rtt", f"{target}ms")
    state["download_rtt"] = target
    store(file(key), state)


def provision(card, targets, pair, *, smooth=False):
    memory_guard()
    key = card["id"]
    path = file(key)
    if path.exists() or (speed.DIRECTORY / path.name).exists():
        raise ValueError("Старая привязка скорости ещё не снята")
    state = dict(links={}, rules=[], selectors=targets, profiles=speed.identity(card),
                 download_rtt=download_rtt(targets, pair[0]))
    store(path, state)
    try:
        for side, value in zip(("down", "up"), pair):
            name = "azh" + side[0] + key[:11]
            speed.run("ip", "link", "add", name, "type", "ifb")
            try:
                speed.run("ip", "link", "set", name, "alias", f"az-hub:{key}:{side}")
                speed.check_link((name, index(name), "", f"az-hub:{key}:{side}"))
            except ERRORS:
                speed.run("ip", "link", "del", name)
                raise
            state["links"][side] = [name, index(name)]
            store(path, state)
            speed.run("ip", "link", "set", name, "up")
            rate = ["unlimited"] if smooth or not value else ["bandwidth", f"{value}mbit"]
            speed.run("tc", "qdisc", "add", "dev", name, "root", "handle", "1337:", "cake",
                      *rate, "besteffort", "flows", "split-gso",
                      *(["rtt", "300ms"] if side == "down" and state["download_rtt"] == 300 else []))
        down, up = (state["links"][k][0] for k in ("down", "up"))
        add_rules(key, state, targets)
        speed.publish(card, down, up)
        links = speed.binding(Path("/"), card)
        if smooth:
            speed.apply(links, speed.rates(links), pair)
        if speed.rates(links) != pair:
            raise ValueError("Скорость не подтверждена")
    except ERRORS:
        detach(key)
        raise


def healthy(card, targets, cache=None):
    path = file(card["id"])
    if not path.exists():
        return False
    state = json.loads(path.read_bytes())
    if (state["selectors"] != targets or state["profiles"] != speed.identity(card)
            or len(state["rules"]) != len(targets)*2):
        return False
    if cache is None:
        cache = {}
    for entry in state["rules"]:
        key = entry["dev"],entry["dir"]
        if key not in cache:
            cache[key] = {r.get("pref"):r for r in filters(*key) if "options" in r}
        if not matches(cache[key].get(entry["pref"],{}), entry):
            return False
    endpoints = speed.binding(Path("/"), card)
    return bool(endpoints and all((NET / dev).exists() and index(dev) == ix for dev, ix, *_ in endpoints))


def live_subset(card, group, interfaces, cache):
    """Keep the saved membership digest separate from verified live addresses."""
    from az_registry_store import missing_refs
    registered = set(group["refs"])
    present = {row["ref"] for row in card["profiles"]}
    missing = missing_refs(group, present)
    if (not present or not present <= registered or card.get("deleting")
            or len(present) != len(card["profiles"])
            or len(missing) != card.get("missing", 0)):
        raise ValueError("Состав карточки изменился")
    # Only reconciliation may maintain a partial binding. New speed requests
    # still require the complete card, including a match against every key.
    live = dict(card, missing=0)
    partial = bool(missing)
    try:
        targets = selectors(live, interfaces, cache)
    except ERRORS:
        if len(present) < 2:
            raise
        targets = []
        verified = False
        for row in card["profiles"]:
            try:
                targets.extend(selectors(dict(live, profiles=[row]), interfaces, cache))
                verified = True
            except ERRORS:
                partial = True
        if not verified:
            raise ValueError("Нет подтверждённых профилей для ограничения скорости")
        targets.sort()
    # Only this internal descriptor reaches IFB ownership checks. Missing refs
    # cannot produce selectors and a new key with the same name is never added.
    binding = dict(id=card["id"], profiles=[dict(ref=ref) for ref in sorted(registered)])
    return binding, targets, partial


def lease_targets(card, group, state, lease):
    """Change one OpenVPN address without re-discovering unrelated interfaces."""
    import az_ovpn_speed as ov
    dev, ix, address, owner = lease
    registered = set(group["refs"])
    binding = dict(id=card["id"], profiles=[dict(ref=ref) for ref in registered])
    if (dev not in ov.TUNNELS or index(dev) != ix or card.get("deleting")
            or state["profiles"] != speed.identity(binding)):
        raise ValueError("Изменилась привязка скорости OpenVPN")
    targets = [t for t in state["selectors"] if (t[0], t[3]) != (dev, address)]
    if owner and any(r["source"] == "openvpn" and r["ref"] in registered
                     and r["certificate_record"] == "V"
                     and [r["name"], ov.serial(r["serial"])] == owner for r in card["profiles"]):
        targets.append([dev, ix, 4, address])
    return binding, sorted(targets)


def sync(groups, cards, interfaces, *, only=None, lease=None):
    """Retire changed identities before assigning any address to a new owner."""
    directory = speed.DIRECTORY
    pending = {}
    moved = {}
    errors = set()
    cache = {}
    import az_clients
    active = {k for k, g in groups.items() if az_clients.needs_speed(g) and not g.get("deleting")
              and (cards.get(k, {}).get("profiles") or az_clients.missing_refs(g, set()))}
    owned = {f.stem for f in (directory / "owned").glob("*.json")}
    if only is None and len(active) > 1:
        rows = [r for key in active for r in cards.get(key, {}).get("profiles", [])
                if r["source"] == "vless" and r["ref"] in groups[key]["refs"]]
        try:
            if rows:
                import az_vless_speed
                az_vless_speed.prepare_many(rows, cache)
        except ERRORS:
            cache.pop("vless", None)  # Verify individual cards below.
    filters_cache = {}
    changes = {}
    snapshot = None
    if only is None and len(active & owned) >= 5:
        try:
            snapshot = speed.snapshot()
        except ERRORS:
            pass  # Fall back to the per-link checks.
    for key in sorted(active | owned):
        if only is not None and key not in only:
            continue
        wanted = key in active
        verified = False
        try:
            if not wanted:
                detach(key)
                continue
            if lease is not None and key in owned:
                # The OpenVPN worker cannot enter the Xray namespace. A lease
                # is not evidence that a different protocol lost its routes.
                # Leave repairs and clearing partial status to the full sync.
                state = json.loads(file(key).read_bytes())
                card, targets = lease_targets(cards[key], groups[key], state, lease)
                old = state["selectors"]
                kept = [t for t in old if t in targets]
                if kept != old and not update_addresses(card, kept):
                    raise ValueError("Не удалось снять адрес OpenVPN")
                if not healthy(card, kept, filters_cache):
                    raise ValueError("Проверьте очереди скорости OpenVPN")
                if kept != targets:
                    moved[key] = (card, targets)
                if state.get("partial"):
                    errors.add(key)
                continue
            card = cards[key]
            pair = speed.desired(groups[key])
            if key not in owned and (directory / (key+".json")).exists():
                # Externally prepared queues have a different lifecycle.
                endpoints = speed.binding(Path("/"), card)
                speed.apply(endpoints, speed.rates(endpoints), pair)
                continue
            card, targets, partial = live_subset(card, groups[key], interfaces, cache)
            if partial:
                errors.add(key)
            if key in owned:
                state = json.loads(file(key).read_bytes())
                if state["profiles"] == speed.identity(card):
                    old = state["selectors"]
                    kept = [t for t in old if t in targets]
                    if old != kept:
                        update_addresses(card, kept)
                    if healthy(card, kept, filters_cache):
                        verified = True
                        endpoints = speed.binding(Path("/"), card)
                        if snapshot is None:
                            speed.apply(endpoints, speed.rates(endpoints), pair)
                        elif tuple(speed.current(e, snapshot) for e in endpoints) != pair:
                            changes[key] = endpoints, pair
                        if old == targets:
                            tune_download(key, state, endpoints[0], targets, pair[0])
                        if kept != targets:
                            # Allow all previous owners to retire these IPs first.
                            moved[key] = (card, targets)
                        continue
            detach(key)
            pending[key] = (card, targets, pair)
        except ERRORS:
            errors.add(key)
            if key in owned and not verified and lease is None:
                try:
                    detach(key)
                except ERRORS:
                    pass
    errors.update(speed.reconcile(changes))
    for key, (card, targets) in moved.items():
        try:
            if not update_addresses(card, targets) or not healthy(card, targets):
                errors.add(key)
        except ERRORS:
            errors.add(key)
    boot = only is None and (directory / "boot.json").exists()
    waiting = set(pending)
    if boot:
        boot_release(waiting | errors, boot_targets(groups, interfaces))
    for key, args in pending.items():
        try:
            provision(*args)
        except ERRORS:
            errors.add(key)
        if boot:
            waiting.remove(key)
            if waiting and len(waiting) % 8 == 0:
                boot_release(waiting | errors)
    if boot:
        boot_release(errors)
    # The card must not report a healthy limit when only a subset was verified.
    for key in (active if only is None else active & only):
        try:
            path = file(key)
            if path.exists():
                state = json.loads(path.read_bytes())
                if state.get("partial", False) != (key in errors):
                    store(path, dict(state, partial=key in errors))
        except ERRORS:
            errors.add(key)
    return sorted(errors)
