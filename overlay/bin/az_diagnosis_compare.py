"""A bounded, non-authoritative inventory exchanged by managers, never a migration plan."""
import base64
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import time

import az_diagnosis_net as net
from az_diagnosis_route import Refused, target

PREFIX = "AZD1."
TTL = 86400
INVALID = "Нужна полная строка AZD1 с исходного VPS. Не присылайте конфигурации, ссылки или ключи."
HOSTS = {"page": "Страница", "feed": "Подписка VLESS", "vless": "Вход VLESS", "proxy": "MTProxyL"}
CERTS = {"valid": "домен и цепочка подтверждены", "invalid": "проверка сертификата не прошла",
         "expired": "истёк срок одного из сертификатов цепочки", "mismatch": "домен не совпадает с сертификатом",
         "unknown": "сертификат не проверен", "none": "проверка HTTPS не требуется"}
STATES = {0: "нет ответа", 1: "отвечает", 2: "не проверен", 3: "из профиля"}


def fingerprint(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()[:20]


def node(root):
    # server_id() would create the ID on first use. Reports are read-only.
    value = net.read(root, "var/lib/az-hub/server-id", 64).strip()
    return fingerprint(value) if re.fullmatch("[a-f0-9-]{36}", value) else ""


def certificate(root, host):
    if root != Path("/"):
        return "unknown"
    path = root / "etc/letsencrypt/live" / host / "fullchain.pem"
    try:
        if (not path.is_file() or path.stat().st_size > 1 << 20 or
                path.resolve().parent not in (path.parent, root / "etc/letsencrypt/archive" / host)):
            return "unknown"
    except (OSError, RuntimeError):
        return "unknown"
    result = net.route.command(root, "/usr/bin/openssl", "verify", "-purpose", "sslserver",
                               "-verify_hostname", host, "-CAfile", "/etc/ssl/certs/ca-certificates.crt",
                               "-no-CApath", "-untrusted", str(path), str(path))
    if result is None:
        return "unknown"
    return verify_status(result)


def verify_status(result):
    if not result.returncode:
        return "valid"
    if "certificate has expired" in result.stderr:
        return "expired"
    if "hostname mismatch" in result.stderr:
        return "mismatch"
    return "invalid"


def collect(root, inventory=None):
    inv = inventory if inventory is not None else net.inspect(root)
    hosts, certs = {}, {}
    for key, raw in inv.hosts.items():
        try:
            host = target(raw)
        except Refused:
            inv.warn("Нужно проверить адрес · " + HOSTS[key])
            continue
        is_domain = isinstance(host, str)
        if key in ("page", "feed") and is_domain and host not in certs:
            certs[host] = certificate(root, host)
        status = certs.get(host, "unknown") if key in ("page", "feed") else "none"
        hosts[key] = ["dns" if is_domain else "ip", fingerprint(str(host)), status]
    checks = [3 if mode == "vpn" and inv.dns == "2" else
              {None: 2, False: 0, True: 1}[inv.checks.get(mode)] for mode in ("az", "vpn")]
    return dict(time=int(time.time()), node=node(root), dns=inv.dns, checks=checks,
                nets={k: str(v) for k, v in inv.nets.items()}, ports=[list(p) for p in inv.ports],
                hosts=hosts, off=sorted(inv.off), awg3=inv.awg3, warnings=bool(inv.warnings))


def encode(data):
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    payload = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return PREFIX + payload + "." + fingerprint(payload)


def require(ok):
    if not ok:
        raise Refused(INVALID)


def decode(token):
    require(type(token) is str and len(token) <= 3000)
    match = re.fullmatch(r"AZD1\.([A-Za-z0-9_-]+)\.([0-9a-f]{20})", token)
    require(match and fingerprint(match[1]) == match[2])
    try:
        raw = base64.urlsafe_b64decode(match[1] + "===")
        value = json.loads(raw.decode("ascii"))
        require(type(value) is dict and set(value) == {"time", "node", "dns", "checks", "nets", "ports", "hosts", "off", "awg3", "warnings"})
        require(value["awg3"] in ("3.x", "3.0", "3.1"))
        require(type(value["time"]) is int and type(value["warnings"]) is bool)
        require(re.fullmatch(r"(?:[a-f0-9]{20})?", value["node"]))
        require(value["dns"] in ("1", "2", "?"))
        checks = value["checks"]
        require(type(checks) is list and len(checks) == 2 and all(type(i) is int and i in STATES for i in checks))
        require(type(value["nets"]) is dict and type(value["hosts"]) is dict)
        for key, cidr in value["nets"].items():
            require(key in net.NETWORKS and type(cidr) is str)
            network = ip.IPv4Network(cidr)
            require(str(network) == cidr and net.local_range(network, key))
        require(type(value["ports"]) is list and len(value["ports"]) <= 40)
        off = value["off"]
        require(type(off) is list and len(set(off)) == len(off) and set(off) <= {"au", "at", "vu", "vt"})
        pairs = set()
        for row in value["ports"]:
            require(type(row) is list and len(row) == 2)
            name, port = row
            require(name in net.PORTS and type(port) is int and 1 <= port <= 65535)
            require((name, port) not in pairs)
            pairs.add((name, port))
        for key, row in value["hosts"].items():
            require(key in HOSTS and type(row) is list and len(row) == 3)
            require(row[0] in ("dns", "ip") and re.fullmatch("[0-9a-f]{20}", row[1]) and row[2] in CERTS)
        require(encode(value) == token)
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        raise Refused(INVALID) from None
    age = time.time() - value["time"]
    if not -300 <= age <= TTL:
        raise Refused("Снимок старше суток или часы серверов расходятся. Проверьте время и создайте новый снимок.")
    return value


def snapshot(root):
    data = collect(root)
    token = encode(data)
    decode(token)
    return dict(text="Снимок исходного VPS · действует сутки\n"
                "Содержит внутренние подсети, порты, результаты проверок и отпечатки адресов. "
                "Передавайте только своему администратору. На целевом VPS откройте «Сравнить два VPS» → «Вставить снимок».",
                snapshot=token)


def compare(root, token):
    old = decode(token)
    current = net.inspect(root)
    new = collect(root, current)
    if old["node"] and old["node"] == new["node"]:
        raise Refused("Совпадает идентификатор сервера. Выберите другой VPS или проверьте, не клонирован ли он.")
    rows = ["Сравнение VPS · исходный → этот сервер",
            "Предварительная сверка. Подлинность снимка, внешний DNS, доступность портов и ключи не проверяются."]
    if not old["node"] or not new["node"]:
        rows.append("Не удалось различить серверы по идентификатору.")
    for label, src in (("Исходный", old), ("Этот", new)):
        a, b = src["checks"]
        rows.append(f"{label} · VPN_DNS={src['dns']} · AZ {STATES[a]}, VPN {STATES[b]}")
        if src["warnings"]:
            rows.append("Есть замечания. Откройте «DNS и конфликты» на этом узле." if src is new
                        else "Проверьте «DNS и конфликты» на исходном узле.")
    if new["dns"] != old["dns"] or "?" in (old["dns"], new["dns"]):
        rows.append("Сверьте режим DNS полного VPN и клиентские шаблоны.")
    rows.append("\nПодсети и порты")
    if any(key in old["nets"] for key in ("a3", "v3")):
        rows.append("Основной профиль AWG · " + old["awg3"] + " → " + new["awg3"])
    for name in sorted(set(old["off"]) | set(new["off"])):
        rows.append(net.PORTS[name] + " · " + ("выключен" if name in old["off"] else "настроен") +
                    " → " + ("выключен" if name in new["off"] else "сверьте запуск"))
    if not old["ports"] or not new["ports"] or any(k not in s["nets"] for s in (old, new) for k in net.POOLS):
        rows.append("Данных недостаточно для полной сверки сетей и служб.")
    matching = 0
    for name, cidr in old["nets"].items():
        other = new["nets"].get(name)
        if other != cidr:
            rows.append(f"{net.NETWORKS[name]} · {cidr} → {other or 'нет данных'}")
        else:
            matching += 1
        if name in net.POOLS or name in old["off"]:
            continue
        conflicts = [net.NETWORKS[k] for k, v in new["nets"].items() if k != name and k not in net.POOLS and k not in new["off"]
                     and ip.IPv4Network(cidr).overlaps(ip.IPv4Network(v))]
        if conflicts:
            rows.append(f"{net.NETWORKS[name]} · пересечение на цели с " + ", ".join(conflicts))
        network = ip.IPv4Network(cidr)
        if any(network.overlaps(route) and (not dev or dev != current.devices.get(name))
               for route, dev in current.routes):
            rows.append(net.NETWORKS[name] + " · на цели уже есть маршрут другого интерфейса. Сверьте ip route.")
    same = 0
    for name, port in old["ports"]:
        if name in old["off"]:
            same += int([name, port] in new["ports"])
            continue
        proto = net.protocol(name)
        conflicts = [net.PORTS[k] for k, p in new["ports"] if port == p and k != name and net.protocol(k) == proto
                     and k not in new["off"]]
        if conflicts:
            rows.append(f"{proto} {port} · {net.PORTS[name]} → занят под " + ", ".join(conflicts))
        elif [name, port] not in new["ports"] and (proto, port) in current.occupied:
            rows.append(f"{proto} {port} · {net.PORTS[name]} → уже слушает другая служба")
        elif [name, port] not in new["ports"]:
            ports = ", ".join(str(p) for k, p in new["ports"] if name == k)
            rows.append(f"{net.PORTS[name]} · {proto} {port} → {ports or 'служба не найдена'}")
        else:
            same += 1
    rows.append(f"Совпали подсети {matching}/{len(old['nets'])}, порты {same}/{len(old['ports'])}. "
                "Перед переносом сверьте занятые адреса клиентов и внешние правила доступа.")
    rows.append("\nДомены и сертификаты")
    if not old["hosts"]:
        rows.append("Зависимости от доменов не определены. Проверьте «Смена IP сервера».")
    for key, (kind, tag, status) in old["hosts"].items():
        dest = new["hosts"].get(key)
        if not dest:
            detail = "на цели не найдено"
        elif kind == "ip":
            detail = "адрес совпал" if tag == dest[1] else "смена IP, проверьте повторный импорт"
        elif tag == dest[1]:
            detail = "тот же домен, проверьте DNS"
        else:
            detail = "другой адрес, проверьте старый домен и ссылки"
        rows.append(HOSTS[key] + " · " + detail)
        if key in ("page", "feed"):
            rows.append("HTTPS · " + CERTS[status] + " → " + (CERTS[dest[2]] if dest else "нет данных"))
    rows.append("При смене домена настройте прежнее имя и сертификат или перевыдайте затронутые ссылки. "
                "Сравнение ничего не переносит.")
    text = "\n".join(rows)
    if len(text) > 3700:
        text = text[:3600].rsplit("\n", 1)[0] + "\nСписок неполный. Проверьте раздел «DNS и конфликты» на обоих VPS."
    return dict(text=text)
