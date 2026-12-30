"""Read-only comparison of a profile with the local AntiZapret data plane."""
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess


class Refused(ValueError):
    """Only these messages are safe to display in the two frontends."""


def target(value):
    error = "Введите только домен или IP без порта, пути, ссылки и ключей."
    if not isinstance(value, str) or not 1 <= len(value) <= 254 or "%" in value:
        raise Refused(error)
    try:
        return ip.ip_address(value)
    except ValueError:
        pass
    try:
        name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise Refused(error) from None
    if (len(name) > 253 or not re.fullmatch(
            r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", name)):
        raise Refused(error)
    return name


def small(path, limit=4194304):
    if path.is_file() and not path.is_symlink() and path.stat().st_size <= limit:
        with path.open("rb") as stream:
            return stream.read(limit).decode("utf-8-sig", "replace")
    return ""


def settings(root):
    # setup is a shell script with secrets. Only read literal, known fields.
    result = {}
    for line in small(root / "root/antizapret/setup", 262144).splitlines():
        key, _, value = line.partition("=")
        if key in ("CLIENT_IP", "FAKE_IP", "ALTERNATIVE_CLIENT_IP", "ALTERNATIVE_FAKE_IP",
                   "ANTIZAPRET_WARP", "VPN_WARP", "VPN_DNS", "RESTRICT_FORWARD"):
            value = value.strip().strip("\"'")
            result[key] = value if key not in result and re.fullmatch(r"[yn0-9.]{1,7}", value) else ""
    return result


def fake_range(cfg):
    if cfg.get("ALTERNATIVE_FAKE_IP") == "y":
        prefix = cfg.get("FAKE_IP", "198.18")
    elif cfg.get("ALTERNATIVE_FAKE_IP") == "n":
        prefix = (cfg.get("CLIENT_IP", "172") if cfg.get("ALTERNATIVE_CLIENT_IP") == "y" else "10") + ".30"
    else:
        return None
    try:
        return ip.IPv4Network(prefix + ".0.0/15")
    except ValueError:
        return None


def local_dns(mode, cfg):
    if mode == "az":
        return "127.1.1.1"
    if cfg.get("VPN_DNS") == "1":
        return "127.2.2.2"
    return ""


def answer(data, query):
    if (len(data) < 12 or data[:2] != query[:2] or data[2] & 0xfa != 0x80
            or data[4:6] != b"\0\1" or not data[12:].startswith(query[12:])):
        raise ValueError
    code = data[3] & 15
    if code:
        return {3: "домен не найден", 2: "ошибка резолвера"}.get(code, "отказ DNS"), []
    addresses = []
    pos = len(query)
    for _ in range(int.from_bytes(data[6:8], "big")):
        while 0 < data[pos] <= 63:
            pos += 1 + data[pos]
        if data[pos] and data[pos] < 192:
            raise ValueError
        pos += 2 if data[pos] else 1
        kind, cls, _, length = struct.unpack_from("!HHIH", data, pos)
        pos += 10
        if pos + length > len(data):
            raise ValueError
        if (kind, cls, length) == (1, 1, 4):
            addresses.append(ip.IPv4Address(data[pos:pos + 4]))
        pos += length
    return ("" if addresses else "нет IPv4 в ответе"), list(dict.fromkeys(addresses))


def lookup(root, resolver, name):
    # No system resolver fallback, shell argument, HTTP request or client traffic.
    if root != Path("/") or resolver not in ("127.1.1.1", "127.2.2.2"):
        return "локальный DNS недоступен", []
    parts = name.encode("ascii").split(b".")
    question = b"".join(bytes([len(part)]) + part for part in parts) + b"\0\0\1\0\1"
    flags = b"\0\0" if name == "localhost" else b"\1\0"
    query = os.urandom(2) + flags + bytes.fromhex("0001000000000000") + question
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.connect((resolver, 53))
            sock.send(query)
            return answer(sock.recv(4096), query)
    except (OSError, ValueError, IndexError, struct.error):
        return "нет корректного ответа", []


def zone(root, name, filename):
    # Exact name wins over a wildcard. Match only the generated RPZ syntax.
    path = root / "etc/knot-resolver" / filename
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 64 << 20:
        return None
    parts = name.split(".")
    keys = [name] + ["*." + ".".join(parts[i:]) for i in range(1, len(parts))] + ["*"]
    candidates = set(keys)
    matches = {}
    with path.open(encoding="utf-8", errors="replace") as stream:
        for record in stream:
            fields = record.split()
            if len(fields) >= 3 and fields[0].rstrip(".").lower() in candidates and fields[1].upper() == "CNAME":
                matches[fields[0].rstrip(".").lower()] = fields[2]
    for key in keys:
        if key in matches:
            return {".": True, "rpz-passthru.": False}.get(matches[key])
    return False


def profile_routes(root, row, mode):
    import az_share
    origin = row["source"].partition("/")[0]
    if origin == "vless":
        raw = "0.0.0.0/0" if mode == "vpn" else small(root / "etc/wireguard/ips")
        label = "Правила VLESS на сервере"
    else:
        formats = {"wg": ("wg", "am"), "openvpn": ("ovpn",)}.get(origin, ("awg",))
        for fmt in formats:
            try:
                raw = az_share.source(root, row, fmt, mode, {})[1].decode("utf-8-sig")
                break
            except az_share.ERRORS:
                if fmt == formats[-1]:
                    raise ValueError from None
        if origin == "openvpn":
            label = "Маршруты OpenVPN"
            if mode == "vpn":
                # Server push may be overridden by client filters.
                server = small(root / "etc/openvpn/server/vpn-udp.conf") + "\n" + small(root / "etc/openvpn/server/vpn-tcp.conf")
                raw = "0.0.0.0/0" if "redirect-gateway" in raw + server and "route-nopull" not in raw else ""
            else:
                ccd = root / "etc/openvpn/server/ccd"
                specific = ccd / row["name"]
                pushed = "" if "route-nopull" in raw else small(specific if specific.exists() else ccd / "DEFAULT")
                raw = " ".join(f"{addr}/{mask}" for addr, mask in re.findall(
                    r'(?im)^\s*(?:push\s+")?route\s+([\d.]+)\s+([\d.]+)', raw + "\n" + pushed))
        else:
            label = "AllowedIPs профиля"
            raw = ",".join(re.findall(r"(?im)^\s*AllowedIPs\s*=\s*(.+)$", raw))
    nets = [ip.ip_network(v, strict=False) for v in raw.replace(",", " ").split()]
    if not nets:
        raise ValueError
    return label, nets


def command(root, *args):
    if root != Path("/"):
        return None
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=1.5,
                              text=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        return None


def member(root, group, address):
    result = command(root, "ipset", "test", "antizapret-" + group, str(address))
    if result and result.returncode == 0:
        return True
    if result and result.returncode == 1 and "is NOT in set" in result.stderr:
        return False
    return None


def element(root, name, address):
    p = command(root, "nft", "get", "element", "ip", "antizapret", name, "{", str(address), "}")
    if p and not p.returncode:
        if name == "warp":
            return True
        match = re.search(r"\b" + re.escape(str(address)) + r"\s*:\s*([\d.]+)", p.stdout)
        return ip.IPv4Address(match[1]) if match else None
    if p and "No such file or directory" in p.stderr:
        check = command(root, "nft", "--terse", "list", "set" if name == "warp" else "map", "ip", "antizapret", name)
        if check and not check.returncode:
            return False
    return None


def warp(root, mode, cfg, address, real, fake):
    setting = cfg.get("ANTIZAPRET_WARP" if mode == "az" else "VPN_WARP")
    if setting == "1":
        return "WARP выключен для этого режима."
    if setting not in ("2", "3", "4"):
        return "Настройка WARP неизвестна."
    use = setting == "2"
    if not use:
        if fake is None:
            return "Для выборочного WARP не удалось определить диапазон Fake IP."
        use = fake and element(root, "warp", address)
        if use is None:
            return "Выборочный WARP · набор адресов недоступен."
        if not use:
            return "Выборочный WARP · адрес не выбран."
    mark = "2" if mode == "az" else "4"
    dev = "warp-antizapret" if mode == "az" else "warp-vpn"
    p = command(root, "ip", "-j", "-4", "route", "get", str(real), "mark", mark)
    try:
        actual = json.loads(p.stdout)[0]["dev"] if p and not p.returncode else None
    except (ValueError, KeyError, TypeError, IndexError):
        actual = None
    if not actual:
        return "WARP выбран, маршрут по метке не подтверждён."
    return "Маршрут по метке ведёт в WARP." if actual == dev else "Ожидался WARP, маршрут по метке ведёт в другой интерфейс."


def explain_ip(root, mode, cfg, address, nets, expected):
    lines = [str(address)]
    if address.is_unspecified or address.is_loopback:
        return lines + ["Локальный или нулевой адрес. Проверьте блокировку домена и настройки DNS."]
    pool = fake_range(cfg)
    fake = address in pool if pool else None
    if fake:
        lines.append("DNS выдал адрес из диапазона Fake IP." if expected is not None else "Адрес в диапазоне Fake IP.")
    elif fake is None:
        lines.append("Диапазон Fake IP не установлен по настройкам.")
    if expected is not None and fake is not None and fake != expected:
        lines.append("Ответ DNS расходится с правилом. Проверьте актуальность зон и кэш резолвера.")
    match = max((n for n in nets if address in n), key=lambda n: n.prefixlen, default=None)
    if not match and nets:
        lines.append("По профилю напрямую, мимо туннеля.")
        if fake or expected or mode == "vpn":
            lines.append("В профиле нет нужного маршрута. Сравните с текущей выдачей и настройками приложения.")
        return lines
    if match:
        lines.append(f"Через туннель по правилу {match}.")
    else:
        lines.append("Маршрут клиента неизвестен. Ниже условия для пакета, если он попадёт на сервер.")
    real = address
    if fake:
        real = element(root, "mapping", address)
        if not real:
            lines.append("Нет записи Fake IP в таблице подмены. Повторите DNS-запрос." if real is False
                         else "Не удалось проверить подмену Fake IP на сервере.")
            return lines
        lines.append(f"Подмена на сервере → {real}")
    drop = member(root, "drop", real)
    if drop:
        lines.append("Адрес назначения входит в список блокировки AntiZapret.")
    elif drop is None:
        lines.append("Список блокировки IP не проверен.")
    if mode == "az" and cfg.get("RESTRICT_FORWARD") == "y" and fake is False:
        allowed = member(root, "forward", address)
        lines.append({True: "Адрес в списке разрешённой пересылки.",
                      False: "Пересылка ограничена, адрес вне разрешённого списка.",
                      None: "Не удалось проверить список разрешённой пересылки."}[allowed])
    lines.append(warp(root, mode, cfg, address, real, fake))
    return lines


def report(root, row, mode, value, cfg):
    lines = []
    expected = None
    if isinstance(value, str):
        resolver = local_dns(mode, cfg)
        if resolver and zone(root, value, "deny.rpz"):
            lines.append("Домен попадает в зону блокировки DNS. Проверьте исключения.")
        if mode == "az":
            proxy = zone(root, value, "proxy.rpz")
            via_warp = zone(root, value, "warp.rpz")
            if via_warp or proxy:
                expected = True
                lines.append("По зоне AntiZapret ожидается Fake IP" + (" для WARP." if via_warp else "."))
            elif proxy is False and via_warp is False:
                expected = False
                lines.append("Домен вне зон подмены. Путь зависит от IP в ответе DNS.")
        elif not resolver:
            return ["Полный VPN · DNS выбирает профиль или приложение. Его ответ с сервера не виден.",
                    "Введите IPv4 из ответа DNS на устройстве для проверки маршрута."]
        else:
            expected = zone(root, value, "warp2.rpz")
        error, addresses = lookup(root, resolver, value)
        lines.append(f"DNS {resolver} · " + (error or f"получено IPv4-адресов — {len(addresses)}"))
        if not addresses:
            return lines + ["Проверьте DNS и списки блокировки. Маршрут до сайта по этому ответу определить нельзя."]
    elif value.version == 6:
        return ["Введён IPv6. Правила IPv4 и Fake IP к нему не применяются. Проверьте настройки IPv6 приложения."]
    else:
        lines.append("Введён IPv4. DNS не запрашивался.")
        addresses = [value]
    try:
        label, nets = profile_routes(root, row, mode)
        lines.append(label)
    except (ValueError, OSError, KeyError):
        nets = []
        lines.append("Не удалось подтвердить маршруты по актуальному профилю.")
    for address in addresses[:2]:
        lines.extend(explain_ip(root, mode, cfg, address, nets, expected))
    if len(addresses) > 2:
        lines.append("Показаны первые два адреса. Остальные можно проверить отдельно.")
    return lines
