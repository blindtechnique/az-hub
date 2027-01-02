"""Extra entry addresses for one VLESS identity. No server or standby operations."""
import copy
import hashlib
import ipaddress
import json
import re
from urllib.parse import urlsplit

import profiles as p


# Only an explicitly selected Auto profile starts probes. No subscriber URL,
# path, client identifiers or keys are ever used as a probe.
PROBE = "https://www.gstatic.com/generate_204"
MAX_EXTRA = 3
TEST_NETS = tuple(ipaddress.ip_network(x) for x in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))


def check_host(host):
    p.require(isinstance(host, str) and host == host.lower(), "Проверьте адрес точки")
    try:
        addr = ipaddress.IPv4Address(host)
    except ValueError:
        p.hostname(host)
        p.require("." in host and re.fullmatch(r"[a-z]{2,63}", host.split(".")[-1])
                  and not host.endswith((".localhost", ".local", ".internal", ".onion", ".home.arpa")),
                  "Укажите публичный IPv4 или полное имя без порта и пути")
    else:
        p.require((addr.is_global and not addr.is_multicast and not addr.is_reserved)
                  or any(addr in net for net in TEST_NETS), "Нужен внешний адрес точки входа")


def validate(policy):
    p.require(isinstance(policy, dict) and set(policy) == {"via", "auto"}
              and type(policy["auto"]) is bool and isinstance(policy["via"], list)
              and 1 <= len(policy["via"]) <= MAX_EXTRA, "Нужны от одной до трёх дополнительных точек")
    labels = {"основной", "авто", "direct", "entry", "antizapret", "block", "proxy", "dns"}
    hosts = set()
    for item in policy["via"]:
        p.require(isinstance(item, dict) and set(item) == {"label", "host"}, "Некорректная точка входа")
        label, host = item["label"], item["host"]
        p.require(isinstance(label, str) and re.fullmatch(r"[A-Za-zА-Яа-яЁё0-9][A-Za-zА-Яа-яЁё0-9_-]{0,19}", label)
                  and label.casefold() not in labels, "Проверьте название точки. До 20 букв и цифр, без пробелов")
        check_host(host)
        p.require(host not in hosts, "Повтор адреса точки входа")
        labels.add(label.casefold())
        hosts.add(host)


def description(policy):
    if not policy:
        return "только основной вход"
    points = ["основной", *(x["label"] + " (" + x["host"] + ")" for x in policy["via"])]
    return ", ".join(points) + (" и «Авто» в общей подписке VLESS" if policy["auto"] else "")


def configure(c, args, apply):
    """Caller holds the VLESS lock. Require a preview tied to this user and current endpoints."""
    from access_policy import access_policy

    user = c["users"].get(args.name)
    p.require(user is not None, "Клиент не найден")
    old = user.get("subscription_points")
    apps, _ = p.effective_page_policy(user)
    modes = p.enabled_modes(user)
    sing = "singbox" in apps and c["port"] and "az" in modes
    available = []
    if "happ" in apps and modes:
        available.append("Happ" if user.get("device_binding") else "Happ и INCY")
    if sing:
        available.append("sing-box")
    p.require(not args.auto or args.via, "Для «Авто» укажите точки через --via")
    if not args.via and not args.clear:
        p.require(not args.confirm, "Повторите параметры плана вместе с --confirm")
        print(f'{args.name} · {description(old)}')
        print("По правам профиля доступны", ", ".join(available) or "нет")
        return
    new = None
    if args.via:
        p.require(c.get("base"), "Сначала настройте подписки VLESS")
        p.require(available, "В профиле нет подходящих подписок VLESS. Права не изменены.")
        p.require(not args.auto or "happ" in apps, "В sing-box доступен ручной выбор. Уберите --auto.")
        primary = {c["host"].lower(), urlsplit(c["base"]).hostname}
        extra = []
        for value in args.via:
            label, sep, host = value.partition("=")
            p.require(sep and host.lower() not in primary, "Нужна новая точка в виде имя=адрес")
            extra.append(dict(label=label, host=host.lower()))
        new = dict(via=extra, auto=args.auto)
        validate(new)
    p.require(old != new, "Эти настройки уже действуют")
    ports = p.inputs(p.advertised(c))
    revision = [args.name, access_policy(user), c["host"], c["base"], ports, p.primary(c), c["public"], new]
    digest = hashlib.sha256(json.dumps(revision, sort_keys=True).encode()).hexdigest()[:20]
    if not args.confirm:
        print(f'{args.name} · {description(old)} → {description(new)}')
        if new:
            print("По правам профиля доступны", ", ".join(available))
            print("Состав выданных ссылок и права сохраняются. Порты",
                  ", ".join(f"{key} {port}" for key, port in ports.items()))
            print("Подтверждайте только свои настроенные входы к одной активной карточке. "
                  "Вторая копия не запускается.")
            if args.auto:
                print("«Авто» доступно в полной подписке VLESS. Проверки через", PROBE,
                      "каждые 15 секунд расходуют трафик при выборе «Авто».")
        else:
            print("Уже загруженные настройки сохранятся до обновления подписки. Ключи не отзываются.")
        print("Для подтверждения повторите команду с --confirm", digest)
        return
    p.require(args.confirm == digest, "План устарел. Проверьте точки заново")
    updated = copy.deepcopy(c)
    if new:
        updated["users"][args.name]["subscription_points"] = new
    else:
        updated["users"][args.name].pop("subscription_points")
    apply(updated)
    print("Точки подписки обновлены.")


def alternate(profile, item):
    result = copy.deepcopy(profile)
    proxy = result["outbounds"][0]
    endpoint, = proxy["settings"]["vnext"]
    stream = proxy["streamSettings"]
    if stream["network"] == "xhttp":
        # The dial address can change, the HTTPS authority must not.
        tls = stream.get("tlsSettings") or stream["realitySettings"]
        stream["xhttpSettings"].setdefault("host", tls["serverName"])
    endpoint["address"] = item["host"]
    result["remarks"] += " · " + item["label"]
    return result


def automatic(profile, variants):
    """One mode, one transport, one UUID. Never send a failed selection direct."""
    result = copy.deepcopy(profile)
    result["remarks"] = "Авто · " + result["remarks"]
    routes = result.setdefault("routing", {"rules": [p.rule("proxy", network="tcp,udp")]})
    for rule in routes["rules"]:
        if rule.get("outboundTag") == "proxy":
            del rule["outboundTag"]
            rule["balancerTag"] = "az-pick"
    out = result["outbounds"]
    via = [out[0], *(copy.deepcopy(v["outbounds"][0]) for v in variants)]
    for index, proxy in enumerate(via):
        proxy["tag"] = f"az-via-{index}"
    out[:1] = via
    # Cold start or unreachable probe service: try the original tunnel.
    # Never fall back to the freedom outbound, even if every probe fails.
    routes["balancers"] = [dict(tag="az-pick", selector=["az-via-"], fallbackTag=via[0]["tag"],
                               strategy=dict(type="leastPing"))]
    result["observatory"] = dict(subjectSelector=["az-via-"], probeUrl=PROBE,
                                 probeInterval="15s", enableConcurrency=True)
    return result


def expand(result, item):
    policy = item.get("subscription_points")
    if not policy or item.get("target") not in ("happ", "singbox"):
        return result
    validate(policy)
    if item["target"] == "singbox":
        import singbox
        return singbox.with_selector(result, policy["via"])
    # Preserve the order, labels and contents of all existing manual profiles.
    # app_groups orders the enabled transports with the user's primary first.
    entries = list(result)
    selected = set()
    specs = item.get("profiles", [])
    for i, profile in enumerate(result):
        original = profile["outbounds"][0]["settings"]["vnext"][0]["address"].lower()
        variants = [alternate(profile, point) for point in policy["via"] if point["host"] != original]
        entries.extend(variants)
        # VLESS-only INCY and provider-managed clients share the same full
        # JSON URL as Happ. Do not select privileges by User-Agent.
        if specs and policy["auto"] and variants and specs[i]["mode"] not in selected:
            selected.add(specs[i]["mode"])
            entries.append(automatic(profile, variants))
    return entries
