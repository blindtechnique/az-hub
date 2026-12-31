"""Read-only assessment of the addresses in locally available delivery artifacts."""
import ipaddress
import json
import re
from urllib.parse import urlsplit

import az_clients
import az_share
from az_diagnosis_route import Refused

PAGE = 5
NAMES = {"wg": "WG", "am": "AWG 1.5", "ovpn": "OpenVPN", "vless": "VLESS"}
KINDS = {"ip": "IP", "dns": "домен", "unknown": "проверить вручную"}


def kind(host):
    if not isinstance(host, str) or "%" in host:
        return "unknown"
    try:
        ipaddress.ip_address(host)
        return "ip"
    except ValueError:
        pass
    if (len(host) <= 253 and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                                          r"[a-z][a-z0-9-]{0,62}\.?", host, re.I | re.ASCII)):
        return "dns"
    return "unknown"


def url_kind(base):
    try:
        url = urlsplit(base)
        if url.scheme == "https" and not url.username and not url.password:
            return kind(url.hostname)
    except (AttributeError, TypeError, ValueError):
        pass
    return "unknown"


def endpoints(raw, fmt):
    """Only return categories. Never keep raw lines, keys or host names in a report."""
    text = raw.decode("utf-8-sig")
    if fmt == "ovpn":
        remotes = re.findall(r"(?im)^[ \t]*remote[ \t]+([^ \t\r\n]+)", text)
        return {kind(host.strip('"')) for host in remotes} or {"unknown"}
    values = re.findall(r"(?im)^[ \t]*Endpoint[ \t]*=[ \t]*([^ \t\r\n#;]+)", text)
    if len(values) != 1:
        return {"unknown"}
    match = re.fullmatch(r"(?:\[([0-9a-fA-F:]+)\]|([^:\[\]]+)):([0-9]{1,5})", values[0])
    if not match or not 1 <= int(match[3]) <= 65535:
        return {"unknown"}
    return {kind(match[1] or match[2])}


def local_file(root, row, fmt, mode):
    name = row["name"]
    if not name or not az_clients.SAFE_NAME.fullmatch(name):
        return {"unknown"}
    try:
        if fmt == "awg":
            service = row["service"]
            path = az_clients.STORE.parent / "clients" / service / f"{service}-{name}-am.conf"
            return endpoints(az_share.read(root, path), fmt)
        if fmt == "ovpn":
            kinds = set()
            for udp in (False, True):
                try:
                    raw = az_share.stock_file(root, "openvpn", mode, name, ".ovpn", udp=udp)
                    kinds.update(endpoints(raw, fmt))
                except az_share.ERRORS:
                    continue
            return kinds or {"unknown"}
        tree, suffix = ("wireguard", ".conf") if fmt == "wg" else ("amneziawg", "-am.conf")
        return endpoints(az_share.stock_file(root, tree, mode, name, suffix), fmt)
    except az_share.ERRORS:
        return {"unknown"}


def vless_hosts(root):
    try:
        state = json.loads(az_share.read(root, "etc/antizapret-vless/state.json", 32 * az_share.LIMIT))
        base = url_kind(state.get("base"))
        # TLS profiles use the subscription host. REALITY uses the connection host.
        hosts = {base} if state.get("tls_port") else set()
        if state.get("port") or state.get("xhttp_port") or not hosts:
            hosts.add(kind(state.get("host")))
        return hosts, base
    except az_share.ERRORS:
        return {"unknown"}, "unknown"


def page_uses_incy(card, group):
    """The mixed subscription shares the page base. Respect both policy ceilings."""
    grant = group["share"]
    allowed = group.get("wg_delivery", {})
    profiles = {r["ref"]: r for r in card["profiles"]}
    for item in grant.get("items", ()):
        row = profiles.get(item["ref"])
        if not row or not item.get("file") or item["fmt"] not in az_share.AWG_FORMATS:
            continue
        if item["mode"] in az_clients.disabled_modes(group, row):
            continue
        if "incy" in az_share.delivery_apps(item, bool(grant.get("standalone")), allowed.get(item["ref"])):
            return True
    return False


def report(root, page):
    if type(page) is not int or not 0 <= page <= 99999:
        raise ValueError
    try:
        inventory = az_clients.inspect(root)
        groups = az_clients.load(root / az_clients.STORE)
        cards = sorted(az_clients.cards(inventory, groups).values(), key=lambda c: (c["name"].casefold(), c["id"]))
    except az_share.ERRORS:
        raise Refused("Не удалось прочитать реестр. Проверьте общую диагностику.") from None
    start = page * PAGE
    if page and start >= len(cards):
        raise Refused("Список клиентов изменился. Откройте проверку заново.")
    lines = [f"Смена IP сервера · карточек {len(cards)} · стр. {page + 1}",
             "По текущим файлам на сервере. Сохранённые копии на устройствах могут отличаться."]
    if inventory["issues"]:
        lines.append("Часть источников недоступна. Список может быть неполным.")
    vless, feed = vless_hosts(root)
    bases = {}
    for card in cards[start:start + PAGE]:
        group = groups.get(card["id"], {})
        grant = group.get("share")
        modes = {k: set() for k in KINDS}
        for row in card["profiles"]:
            formats, options = az_share.formats(row)
            for fmt in formats:
                label = NAMES.get(fmt, "AWG " + row.get("version", ""))
                if fmt == "vless":
                    for k in vless:
                        modes[k].add(label)
                    modes[feed].add("подписка VLESS")
                    continue
                for mode in options:
                    for k in local_file(root, row, fmt, mode):
                        modes[k].add(label + (" AZ" if mode == "az" else " VPN"))
        if grant:
            standalone = bool(grant.get("standalone"))
            if standalone not in bases:
                try:
                    bases[standalone] = url_kind(az_share.settings(root, standalone)[0])
                except az_share.ERRORS:
                    bases[standalone] = "unknown"
            modes[bases[standalone]].add("страница")
            if page_uses_incy(card, group):
                modes[bases[standalone]].add("адрес INCY")
        if card.get("missing") or not card["profiles"]:
            modes["unknown"].add("отсутствующий профиль")
        lines.append("\n" + card["name"][:64])
        for kind_id, title in KINDS.items():
            if modes[kind_id]:
                lines.append(title + " · " + ", ".join(sorted(modes[kind_id])))
    lines.extend(["", "Если прежний IP перестанет работать, обновите адрес на сервере. Файлы и ключи "
                  "со старым IP импортируйте заново. Для страницы или подписки со старым IP нужна новая ссылка.",
                  "Если домен остаётся, обновите DNS и проверьте HTTPS. При прежних портах и ключах профиль "
                  "с доменом можно оставить. В Happ и INCY обновите подписку и сверьте состав.",
                  "У прокси Telegram отдельно проверьте адрес в выданной ссылке."])
    return dict(text="\n".join(lines), more=start + PAGE < len(cards))
