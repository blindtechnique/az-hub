"""Private connection assistant. Buttons always return through the original delivery guards."""
from collections import OrderedDict
from hashlib import sha256
from html import escape
import json
import re
import time

from bot_keyboard import back
from client_card import access_hold, card_access

PLATFORMS = ("Android", "iOS", "Windows", "macOS", "Linux")
MODES = {"az": "AntiZapret", "vpn": "Полный VPN"}
NETWORKS = {"w": "Wi-Fi", "m": "Мобильная сеть"}
APPS = {"happ": "Happ", "singbox": "sing-box", "v2rayng": "v2rayNG", "incy": "INCY",
        "amnezia": "AmneziaVPN", "wg": "WireGuard", "awg": "AmneziaWG", "ovpn": "OpenVPN Connect",
        "unified": "Единая подписка INCY"}
PROTOCOLS = {"awg31": "AmneziaWG 3.1", "awg2": "AmneziaWG 2.0", "awg15": "AmneziaWG 1.5",
             "awg": "AmneziaWG", "wg": "WireGuard", "ovpn": "OpenVPN", "vless": "VLESS"}
KINDS = {"tls": "XHTTP TLS", "xhttp": "XHTTP", "tcp": "TCP"}
ACTION = re.compile(r"mine:g:([a-f0-9]{20})(?::([0-4])(?::(az|vpn)(?::([wm])(?::([psf])([0-9a-f]{12}))?)?)?)?")
# A bot cannot identify a handset. Keep only a temporary preference for this
# binding, platform and network. No URLs, file IDs, usernames or IP addresses.
_recent = OrderedDict()


def _remember(key, choice=None, *, forget=False):
    now = time.monotonic()
    while _recent and next(iter(_recent.values()))[0] <= now:
        _recent.popitem(last=False)
    if choice or forget:
        _recent.pop(key, None)
    if choice:
        _recent[key] = (now + 86400, choice)
        if len(_recent) > 1024:
            _recent.popitem(last=False)
    return _recent.get(key, (0, ""))[1]


def _options(data, platform, mode, network):
    # An index alone could pick another profile after a revocation or reordering.
    options = {}
    for item in sorted(data.get("guide", []), key=lambda x: x["mobile" if network == "m" else "wifi"]):
        if item["mode"] != mode or platform not in item.get("platforms", PLATFORMS):
            continue
        key = item["proto"], item["app"]
        if key not in options:
            proof = json.dumps([data["stamp"], platform, mode, network, item], sort_keys=True)
            options[key] = (sha256(proof.encode()).hexdigest()[:12], item)
    # Try a different protocol first, then other apps for the same protocol.
    ordered = {}
    seen = set()
    for (proto, _), (tag, item) in options.items():
        if proto not in seen:
            ordered[tag] = item
            seen.add(proto)
    ordered.update(options.values())
    return ordered


def _fallback(data, reason):
    key = data["handle"]
    rows = []
    if not reason and data.get("page_router"):
        reason = "На странице выберите «Роутер», модель и возможности вашей прошивки."
        rows.append([("🔗 Страница подключения", "mine:page:" + key)])
    if not reason and data.get("mtproxy"):
        reason = "Прокси работает только в Telegram. Откройте ссылку в приложении и подтвердите подключение."
        rows.append([("✈️ Прокси для Telegram", f"mine:mt:{key}:{data['mtproxy']}")])
    if not reason and data.get("page_proxy"):
        reason = "На странице откройте «Прокси для Telegram». Он работает только в Telegram."
        rows.append([("🔗 Страница подключения", "mine:page:" + key)])
    if not reason:
        blocked = {card_access(row, time.time())[0] for row in data["profiles"]}
        reason = (next(iter(blocked)) if len(blocked) == 1 else "") or "Нет доступных способов подключения."
    if not rows:
        rows.append([("📝 Заявки", "mine:q:m:" + key)])
    return reason[:1].upper() + reason[1:], rows


def _suggest(data, item, platform, mode):
    key = data["handle"]
    proto = PROTOCOLS[item["proto"]]
    app = "OpenVPN" if item["app"] == "ovpn" and platform == "Linux" else APPS[item["app"]]
    label = " · ".join(dict.fromkeys([proto, app, *([KINDS[item["kind"]]] if item["kind"] in KINDS else [])]))
    if "file" in item:
        tip = f"Скачайте файл и импортируйте его в {app}."
        button = ("📥 Скачать конфиг", f"mine:file:{key}:{item['file']}")
    else:
        tip = (f"Откройте на странице «{app}». В INCY выберите {proto} · {MODES[mode]}."
               if item["app"] == "unified" else
               f"На странице выберите {platform} → {label} и добавьте профиль.")
        if item.get("scope") == "both":
            tip += f" В подписке оба режима. Включите только {MODES[mode]}."
        button = ("🔗 Страница подключения", "mine:page:" + key)
    return f"<b>{label}</b>\n{tip}", button


def screen(data, uid, match):
    key, os_id, mode, net, action, target = match.groups()
    base = "mine:g:" + key
    previous = "mine:card:" + key
    title = "🧭 <b>Помочь подключиться</b> · " + escape(data["name"][:120])
    hold = access_hold(dict(access=data, budget=data["budget"]), time.time())
    rows = []
    if hold or not data.get("guide"):
        text, rows = _fallback(data, hold)
    elif os_id is None:
        text = "На чём будете подключаться?"
        buttons = [(name, f"{base}:{i}") for i, name in enumerate(PLATFORMS)]
        rows = [buttons[:2], buttons[2:]]
        if data.get("page_router"):
            rows.append([("Роутер · открыть страницу", "mine:page:" + key)])
    else:
        platform = PLATFORMS[int(os_id)]
        prefix = f"{base}:{os_id}"
        previous = base
        modes = [m for m in MODES if _options(data, platform, m, "w")]
        if mode and mode not in modes:
            raise ValueError
        if not modes:
            text = f"Для {platform} нет подходящего варианта. Выберите другую платформу или запросите доступ."
            rows = [[("📝 Заявки", "mine:q:m:" + key)]]
        elif not mode and len(modes) > 1:
            text = f"{platform} · Какой трафик направить через VPN?\nAntiZapret — выбранные сайты. Полный VPN — весь трафик."
            rows = [[(MODES[m], prefix + ":" + m)] for m in modes]
        else:
            mode = mode or modes[0]
            previous = prefix if len(modes) > 1 else base
            current = f"{prefix}:{mode}"
            text = f"{platform} · {MODES[mode]}"
            if not net:
                text += "\n\nКакую сеть используете?"
                rows = [[(name, f"{current}:{n}") for n, name in NETWORKS.items()]]
            else:
                previous = current
                current += ":" + net
                choices = _options(data, platform, mode, net)
                if target and target not in choices:
                    raise ValueError
                identity = (uid, key, platform, mode, net)
                saved = _remember(identity, target if action == "s" else None, forget=action == "f")
                pick = saved if saved in choices else next(iter(choices))
                if target and action != "f":
                    pick = target
                tip, button = _suggest(data, choices[pick], platform, mode)
                text += f" · {NETWORKS[net]}\n\n" + ("✅ Ранее получилось\n" if saved == pick else "") + tip
                text += "\n\nОставьте DNS и маршруты из профиля. Отключите другие VPN и проверьте нужный сайт."
                rows = [[button]]
                if len(choices) > 1:
                    keys = list(choices)
                    other = keys[(keys.index(pick) + 1) % len(keys)]
                    rows.append([("Попробовать другой вариант", current + ":p" + other)])
                if saved == pick:
                    rows.append([("Забыть выбор", current + ":f" + pick)])
                else:
                    rows.append([("Получилось · запомнить", current + ":s" + pick)])
    rows.extend([[("💬 Написать администратору", "mine:s:mine:" + key)], back(previous)])
    return title + "\n\n" + text, rows


async def client(bot, uid, action, message_id):
    import client_portal as portal
    match = ACTION.fullmatch(action)
    if not match:
        raise ValueError
    data = await portal._read(bot, uid, "card", match[1])
    text, rows = screen(data, uid, match)
    return await portal._reply_to(bot, uid, text, rows, message_id=message_id,
                                  proof=("card", match[1], data["stamp"]))
