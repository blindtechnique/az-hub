"""Profile-aware, read-only Doctor. Both frontends use the same findings."""
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import re
import subprocess
import time

import az_connections
import az_diagnosis_route as route
from az_diagnosis_route import Refused


CASES = {"address": "Куда идёт адрес?", "site": "Не открывается сайт",
         "calls": "Не работают звонки WhatsApp", "internet": "Подключено, но нет интернета",
         "unstable": "Связь прерывается", "subscription": "Не обновляется подписка",
         "repair": "Исправить"}
MODES = {"az": "AntiZapret", "vpn": "Полный VPN"}
UNITS = {"az": "kresd@1.service", "vpn": "kresd@2.service",
         "page": "az-hub-page.socket", "feed": "az-vless-feed.socket", "vless": "az-vless.service"}
FIELDS = ("key", "ref", "mode", "case")


def identifier(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{20}", value)


def validate(data):
    if (not all(isinstance(data.get(k), str) for k in FIELDS) or not identifier(data["key"])
            or not identifier(data["ref"]) or data["mode"] not in MODES or data["case"] not in CASES):
        raise Refused("Выберите клиента и подключение заново.")


def card_for(root, key):
    import az_clients
    if not identifier(key):
        raise ValueError
    try:
        return az_clients.request(root, "show", key)
    except (ValueError, OSError):
        raise Refused("Карточка недоступна. Откройте список заново.") from None


def label(row, mode):
    title = row["label"].partition(" · ")[0]
    return " · ".join(filter(None, (title, MODES[mode], row["name"])))


def profiles(root, key):
    card = card_for(root, key)
    options = []
    for row in card["profiles"]:
        for mode in az_connections.profile_modes(row):
            disabled = mode in az_connections.disabled_modes(card, row)
            options.append(dict(ref=row["ref"][:20], mode=mode,
                                title=("⛔ " if disabled else "") + label(row, mode)))
    return dict(name=card["name"][:100], options=options)


def selected(root, data):
    validate(data)
    card = card_for(root, data["key"])
    rows = [r for r in card["profiles"] if r["ref"][:20] == data["ref"]]
    if len(rows) != 1 or data["mode"] not in az_connections.profile_modes(rows[0]):
        raise Refused("Профиль изменился. Выберите подключение заново.")
    return card, rows[0]


def access_problem(card, row, mode):
    access = card.get("access") or {}
    budget = card.get("budget") or {}
    if card.get("deleting"):
        return "Удаление клиента не завершено."
    if access.get("paused"):
        return "Доступ приостановлен в карточке."
    if mode in az_connections.disabled_modes(card, row):
        return "Для этого профиля выбранный режим отключён в карточке."
    if (access.get("until") or 0) and access["until"] <= time.time():
        return "Закончился срок доступа в карточке."
    if row.get("exhausted") or (budget.get("exhausted") and not budget.get("slowed")):
        return "Квота исчерпана, доступ ограничен."
    expiry = row.get("expires") or 0
    if row["source"] == "openvpn":
        if row.get("certificate_record") != "V":
            return "Сертификат OpenVPN недействителен."
        try:
            expiry = datetime.strptime(expiry, "%y%m%d%H%M%SZ" if len(expiry) == 13 else
                                       "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc).timestamp()
        except (ValueError, TypeError):
            return "Не удалось проверить срок сертификата OpenVPN."
    if expiry and expiry <= time.time():
        return "Срок профиля истёк."
    if card.get("access_warning"):
        return "Применение прав на сервере не подтверждено. Проверьте раздел ограничений."
    return ""


def transports(root, row, mode):
    import az_calls_linux
    import az_clients
    kind = az_connections.origin(row)
    prefix = "antizapret" if mode == "az" else "vpn"
    if kind == "openvpn":
        devices = [prefix + suffix for suffix in ("-udp", "-tcp")]
    elif kind == "vless":
        devices = ["vless"]
    else:
        interfaces = {}
        az_clients.inspect(root, interfaces=interfaces)
        iface = interfaces.get(row["source"], ("",))[0]
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", iface):
            return {}
        unit = {"wg": "wg-quick@", "awg2": "awg-quick@", "awg3": "awg3@", "awg31": "awg3@"}.get(kind)
        return {iface: unit + iface + ".service"} if unit else {}
    return {dev: az_calls_linux.UNITS[dev][1] for dev in devices}


def service_info(root, unit):
    result = route.command(root, "systemctl", "show", "--property=ActiveState,LoadState,NRestarts", unit)
    if not result or result.returncode:
        return {}
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


def status(root, unit):
    props = service_info(root, unit)
    if props.get("LoadState") == "not-found":
        return "не установлена"
    return {"active": "работает", "inactive": "остановлена", "failed": "ошибка запуска",
            "activating": "запускается", "deactivating": "останавливается"}.get(props.get("ActiveState"), "неизвестно")


def subscription(root, card, row, mode):
    """Reconcile the current grant without opening its URL or claiming a HWID."""
    import az_clients
    import az_share
    lines = []
    vless = row["source"] == "vless"
    if row.get("hwid"):
        state = "уже привязано" if row["hwid"] == "bound" else "ожидает первой привязки"
        lines.append(f"Устройство {state}. Для HWID нужен Happ.")
    if not card.get("shared"):
        lines.append("Нет общей ссылки. Проверьте способ выдачи и срок отдельной подписки.")
        return lines, (["feed"] if vless else [])
    group = az_clients.load(root / az_clients.STORE).get(card["id"], {})
    grant = group.get("share", {})
    standalone = bool(grant.get("standalone"))
    items = [i for i in grant.get("items", ()) if i["ref"] == row["ref"] and i["mode"] in (mode, "both")]
    if not items or row["ref"] not in group.get("refs", ()):
        return lines + ["Этого подключения нет в выданной ссылке. Сравните с правами карточки."], []
    if not grant.get("follows_card"):
        lines.append("Ссылка с отдельными правами. Сравните состав в предпросмотре синхронизации.")
    try:
        snapshot, live = {}, {}
        _, _, pages = az_share.settings(root, standalone, snapshot=snapshot)
        inventory = az_clients.inspect(root)
        available = az_share.choices(root, dict(card, profiles=[row]), pages, inventory["issues"],
                                     live=live, snapshot=snapshot)
        relevant = [i for i in items if live.get((i["ref"], i["fmt"], i["mode"], i["digest"])) in (mode, "both")]
        visible, _, apps = az_share.published_selection(dict(grant, items=relevant), live,
                                                        group.get("wg_delivery", {}), available)
    except az_share.ERRORS:
        return lines + ["Состав подписки не удалось проверить. Проверьте настройки страницы и HTTPS."], []
    if not visible:
        return lines + ["Состав профиля или разрешения изменились. Сверьте выданную ссылку с карточкой."], []
    lines.append("Состав выданной ссылки подтверждён для этого режима.")
    if vless and snapshot.get("ready") is False:
        lines.append("Обновление подписки отложено до готовности VLESS.")
    if not vless and "incy" not in apps:
        lines.append("В этом варианте выдачи нет AWG для подписки INCY.")
    return lines, (["page"] if standalone else []) + (["feed"] if vless or not standalone else [])


def applicable(root, card, row, data):
    mode = data["mode"]
    if data["case"] == "subscription":
        return subscription(root, card, row, mode)[1]
    result = ["vless"] if row["source"] == "vless" else []
    if route.local_dns(mode, route.settings(root)):
        result.append(mode)
    if data["case"] == "repair":
        result.extend(subscription(root, card, row, mode)[1])
    return result


def calls(root, row, mode, devices):
    import az_calls
    import az_calls_linux
    if mode != "az":
        return ["Компонент звонков нужен для выборочной маршрутизации AntiZapret. Для полного VPN проверьте UDP."]
    if (root / az_calls.PENDING).exists():
        return ["Изменение компонента звонков не завершено. Проверьте журнал восстановления."]
    try:
        saved = az_calls.read(root, az_calls.STATE)
        selected_devices = set(saved["devices"]) if saved else set()
    except (ValueError, OSError, KeyError, TypeError, az_calls_linux.Refused):
        return ["Не удалось сверить настройки компонента звонков."]
    lines = []
    if saved and selected_devices.intersection(devices):
        try:
            _, nets = route.profile_routes(root, row, mode)
            relays = [ipaddress.ip_network(n) for n in saved["nets"]]
            outside = sum(not any(n.subnet_of(r) for r in nets if r.version == n.version) for n in relays)
            if outside:
                lines.append(f"Маршруты профиля не подтверждают полное покрытие сетей ретрансляторов · {outside} из {len(relays)}.")
            elif relays:
                lines.append("В профиле есть маршруты ко всем настроенным сетям ретрансляторов.")
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
            lines.append("Сверить сети ретрансляторов с профилем не удалось.")
    for dev in devices:
        if dev in selected_devices:
            evidence = "настроен"
            if root == Path("/") and dev in az_calls_linux.UNITS:
                try:
                    props = az_calls_linux.properties(az_calls_linux.UNITS[dev][1])
                    az_calls_linux.running(dev, props, True)
                    if az_calls_linux.UNITS[dev][0] == "ovpn" and not az_calls_linux.dco_ready(saved.get("module", "")):
                        evidence = "настроен, модуль звонков DCO не активен"
                    elif dev == "vless":
                        inputs = az_calls_linux.active_vless_transports()
                        evidence = ("работает · " + ", ".join(inputs) if inputs else
                                    "настроен, проверьте пакет и входы VLESS в разделе «Звонки WhatsApp»")
                    else:
                        evidence = "работает"
                except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                    evidence = "настроен, работа не подтверждена"
            lines.append(f"{dev} · компонент звонков {evidence}.")
        elif dev not in az_calls_linux.UNITS:
            lines.append(f"{dev} · компонент не управляет этим интерфейсом.")
        else:
            lines.append(f"{dev} · компонент звонков не настроен. Проверьте «Компоненты → Звонки WhatsApp».")
        if dev.endswith("-udp") and root == Path("/"):
            try:
                enabled, _ = az_calls_linux.dco_status(dev)
                lines.append("OpenVPN UDP · DCO " + ("включён." if enabled else "выключен."))
            except (OSError, ValueError, subprocess.SubprocessError):
                lines.append("Состояние DCO не подтверждено.")
    return lines + ["Проверьте IP ретранслятора через «Куда идёт адрес?». Для прямого пути компонент не применяется."]


def diagnosis(root, data):
    import az_diagnosis_repair as repair
    validate(data)
    case, mode = data["case"], data["mode"]
    address = route.target(data["target"]) if case in ("address", "site") else None
    card, row = selected(root, data)
    lines = [CASES[case], card["name"][:100], label(row, mode), ""]
    problem = access_problem(card, row, mode)
    if problem:
        lines.extend([problem, "Доктор не меняет права, сроки и квоты."])
    if card.get("missing"):
        lines.append("В карточке есть профили без записи на сервере.")
    if card.get("budget", {}).get("slowed"):
        lines.append("Квота исчерпана, действует пониженная скорость.")
    cfg = route.settings(root)
    if case == "subscription":
        details, fixes = subscription(root, card, row, mode)
        lines.extend(details)
        lines.append("HTTPS · nginx · " + status(root, "nginx.service"))
        lines.append("Доступность с устройства не проверялась. Ссылка и ключи не запрашиваются.")
    elif case == "repair":
        fixes = applicable(root, card, row, data)
        lines.append("Проверяю службы для выбранного подключения. Запуск возможен только для остановленных служб с автозапуском.")
    else:
        fixes = applicable(root, card, row, data)
        devices = transports(root, row, mode)
        if not devices:
            lines.append("Не удалось определить интерфейс профиля.")
        for dev, unit in devices.items():
            if unit != UNITS["vless"]:
                lines.append(f"{dev} · {status(root, unit)}")
            if case == "unstable":
                restarts = service_info(root, unit).get("NRestarts", "")
                if restarts.isdigit() and int(restarts):
                    lines.append(f"{dev} · автоперезапусков службы — {int(restarts)}. Проверьте журнал службы.")
        if case == "calls":
            lines.extend(calls(root, row, mode, devices))
        if case == "unstable":
            info = card.get("traffic", {}).get(row["ref"], {})
            lines.append("Активность · " + {True: "есть", False: "не видна", None: "неизвестна"}.get(info.get("online"), "неизвестна"))
            if card.get("speed"):
                speed = card["speed"]
                lines.append(f"Лимит скорости · приём {speed['down']}, отдача {speed['up']} Мбит/с.")
            if card.get("speed_warning"):
                lines.append("Применение ограничения скорости не подтверждено.")
            lines.append("Сравните Wi-Fi и мобильную сеть, проверьте MTU. Один снимок не измеряет потери пакетов.")
        # procfs may allocate the entire requested buffer even for a two-byte sysctl.
        try:
            forwarding = route.small(root / "proc/sys/net/ipv4/ip_forward", 64).strip()
        except OSError:
            forwarding = ""
        if forwarding == "0":
            lines.append("Пересылка IPv4 на сервере выключена.")
        elif forwarding != "1":
            lines.append("Не удалось проверить пересылку IPv4 на сервере.")
        if address is not None:
            lines.extend(route.report(root, row, mode, address, cfg))
        elif mode in fixes:
            lines.append("Локальная проверка DNS · " + ("есть ответ." if repair.dns_ok(root, mode) else "ответ не подтверждён."))
        else:
            lines.append("DNS полного VPN определяется профилем. Проверьте его на устройстве.")
        if case == "internet":
            lines.append("Если сайты по IP доступны, а по имени нет, проверьте домен через «Куда идёт адрес?».")
        if row["source"] == "vless":
            lines.append("DNS внутри VLESS · " + status(root, "az-vless-dns.service"))
        lines.append("Приложение может менять маршруты и DNS. Фактический путь с устройства и обратный трафик не проверены.")
    fix = ""
    for item in fixes:
        state = status(root, UNITS[item])
        title = {"az": "DNS AntiZapret", "vpn": "DNS полного VPN", "vless": "Xray",
                 "page": "Страница подключения", "feed": "Подписки VLESS"}[item]
        lines.append(f"{title} · {state}")
        if not problem and not fix and state == "остановлена":
            try:
                repair.stable(root, item)
                fix = item
            except Refused as exc:
                lines.append(str(exc))
    if fix:
        lines.append("Можно подготовить запуск " + UNITS[fix] + ". До подтверждения изменений не будет.")
    elif not problem:
        lines.append("Безопасного автоматического действия нет.")
    return dict(text="\n".join(lines), fix=fix)


def read(root, data):
    if data.keys() == {"op", "page"} and data["op"] == "ip_change":
        import az_diagnosis_ip
        return az_diagnosis_ip.report(root, data["page"])
    if data.keys() == {"op", "key"} and data["op"] == "doctor_profiles":
        return profiles(root, data["key"])
    fields = {"op", *FIELDS}
    if data.get("case") in ("address", "site"):
        fields.add("target")
    if data.keys() != fields or data["op"] != "diagnose":
        raise ValueError
    return diagnosis(root, data)
