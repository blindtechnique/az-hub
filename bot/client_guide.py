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
PURPOSES = {"az": "Только выбранные сайты", "vpn": "Весь интернет"}
NETWORKS = {"w": "Wi-Fi", "m": "Мобильная сеть"}
APPS = {"happ": "Happ", "singbox": "sing-box", "v2rayng": "v2rayNG", "incy": "INCY",
        "amnezia": "AmneziaVPN", "wg": "WireGuard", "awg": "AmneziaWG", "ovpn": "OpenVPN Connect",
        "unified": "Единая подписка INCY"}
PROTOCOLS = {"awg31": "AmneziaWG 3.1", "awg2": "AmneziaWG 2.0", "awg15": "AmneziaWG 1.5",
             "awg": "AmneziaWG", "wg": "WireGuard", "ovpn": "OpenVPN", "vless": "VLESS"}
ACTION = re.compile(r"mine:g:([a-f0-9]{20})(?::([0-4])(?::(az|vpn)(?::([wmn])"
                    r"(?::(p|s|f|open|help|issue[0-3]|ask[0-3])([0-9a-f]{12}))?)?)?)?")
ENTRY = re.compile(r"mine:(connect|ways|router|proxy|manual):([a-f0-9]{20})(?::(phone|pc))?")
ISSUES = (
    ("Не открывается приложение", "Проверьте установку приложения. Если переход не сработал, выберите ручной импорт."),
    ("Не удаётся добавить подключение", "Откройте настройки импорта в приложении и добавьте профиль вручную."),
    ("Подключено, но сайты не работают", "Отключите другие VPN. Проверьте нужный сайт с исходными настройками DNS."),
    ("Низкая скорость или обрывы", "Проверьте соединение в другой сети или выберите другой способ подключения."),
)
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
        reason = "Доступно подключение роутера."
        rows.append([("🌐 Роутер", "mine:router:" + key)])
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
        if not data.get("remote"):
            rows.append([("📝 Мои заявки", "mine:q:m:" + key)])
    return reason[:1].upper() + reason[1:], rows


def _app(item, platform):
    return "OpenVPN" if item["app"] == "ovpn" and platform == "Linux" else APPS[item["app"]]


def _entry(data, view, family):
    key = data["handle"]
    title = "🚀 <b>Подключиться</b> · " + escape(data["name"][:120])
    home = "mine:connect:" + key
    rows = []
    previous = "mine:card:" + key
    if view == "ways":
        title = "⚙️ <b>Все способы подключения</b> · " + escape(data["name"][:120])
        previous = home
        if data.get("page"):
            rows.append([("🔗 Выбрать приложение и протокол", "mine:manual:" + key)])
        if data.get("downloads"):
            rows.append([("📥 Скачать файлы настройки", f"mine:files:{key}:0")])
    elif family:
        previous = home
        title += "\n\nВыберите устройство."
        for i in ((0, 1) if family == "phone" else (2, 3, 4)):
            if any(PLATFORMS[i] in item.get("platforms", PLATFORMS) for item in data.get("guide", [])):
                label = "iPhone и iPad" if i == 1 else PLATFORMS[i]
                rows.append([(label, f"mine:g:{key}:{i}")])
    else:
        supported = {p for item in data.get("guide", []) for p in item.get("platforms", PLATFORMS)}
        for family, label, platforms in (("phone", "📱 Телефон или планшет", PLATFORMS[:2]),
                                         ("pc", "💻 Компьютер", PLATFORMS[2:])):
            if supported.intersection(platforms):
                rows.append([(label, home + ":" + family)])
        if data.get("page_router"):
            rows.append([("🌐 Роутер", "mine:router:" + key)])
        if data.get("page"):
            rows.append([("🔗 Страница подключения", "mine:page:" + key)])
        if data.get("downloads") or data.get("page") and data.get("guide"):
            rows.append([("⚙️ Все способы подключения", "mine:ways:" + key)])
    if not rows:
        tip, rows = _fallback(data, "")
        title += "\n\n" + tip
    return title, rows + [back(previous)]


def _current(data, platform, mode, net, tag):
    if access_hold(dict(access=data, budget=data["budget"]), time.time()):
        raise ValueError
    return _options(data, platform, mode, net)[tag]


def _fragment(item, platform, mode, net):
    # A non-secret fragment, never a URL, a card ID or a file handle.
    if "file" in item or item["app"] not in APPS or item["proto"] not in PROTOCOLS:
        raise ValueError
    parts = (platform, mode, net, str(item["slot"]), item["proto"], item["app"],
             item.get("kind") or "_", item.get("scope") or mode)
    if not all(re.fullmatch(r"[a-zA-Z0-9_]{1,12}", s) for s in parts):
        raise ValueError
    return ".".join(parts)


def _import(item, key, current, tag):
    if "file" in item:
        return ("📥 Скачать файл настройки", f"mine:file:{key}:{item['file']}")
    return ("🔗 Открыть на странице", current + ":open" + tag)


def _summary(item, platform, net, index):
    fields = (ISSUES[index][0], platform, NETWORKS.get(net), _app(item, platform),
              PROTOCOLS[item["proto"]], MODES[item["mode"]])
    return " · ".join(name for name in fields if name)


def _assist(data, uid, os_id, mode, net, action, target, previous):
    key, platform = data["handle"], PLATFORMS[int(os_id)]
    prefix = f"mine:g:{key}:{os_id}:{mode}"
    current = prefix + ":" + net
    choices = _options(data, platform, mode, net)
    if not choices or target and target not in choices:
        raise ValueError
    identity = (uid, key, platform, mode, net)
    # A pending request changes the proof on the buttons, not the preferred app.
    # Match the preference against today's allowed choices, never reuse an old callback.
    methods = {(o["proto"], o["app"], o.get("kind"), o.get("scope")): tag
               for tag, o in choices.items()}
    preference = next((method for method, tag in methods.items() if tag == target), None)
    saved = methods.get(_remember(identity, preference if action == "s" else None, forget=action == "f"))
    pick = target if target and action != "f" else saved or next(iter(choices))
    item = choices[pick]
    app = _app(item, platform)
    device = platform if net == "n" else f"{platform} · {NETWORKS[net]}"
    text = f"{device}\n{PURPOSES[mode]}\n\n"
    text += ("✅ Ранее получилось\n" if saved == pick else "") + "<b>" + app + "</b>"
    proto = PROTOCOLS[item["proto"]]
    if item["app"] == "unified" or item.get("scope") == "both":
        text += f"\nВ приложении выберите {proto} · {MODES[mode]}."
    elif "file" in item:
        text += f"\nОткройте скачанный файл в {app}."
    if len(choices) > 1:
        tags = list(choices)
        next_pick = tags[(tags.index(pick) + 1) % len(tags)]
        alternate = [("Другой способ", current + ":p" + next_pick)]
    else:
        alternate = []
    start = _import(item, key, current, pick)
    if action == "help":
        rows = [[(label, f"{current}:issue{i}{pick}")] for i, (label, _) in enumerate(ISSUES)]
        return text + "\n\nЧто не работает?", rows, current + ":p" + pick
    if action and action.startswith("issue"):
        i = int(action[-1])
        text += "\n\n" + ISSUES[i][1]
        if data["budget"].get("slowed"):
            text += "\nСейчас скорость ограничена по условиям доступа."
        rows = [[start]]
        if alternate:
            rows.append(alternate)
        if data.get("page") or data.get("downloads"):
            rows.append([("⚙️ Все способы подключения", "mine:ways:" + key)])
        if not data.get("remote"):
            text += "\n\nК вопросу можно приложить\n" + _summary(item, platform, net, i)
            rows.append([("💬 Задать вопрос с этими данными", current + ":ask" + str(i) + pick)])
        return text, rows, current + ":help" + pick
    rows = [[start]]
    if alternate:
        rows.append(alternate)
    if saved == pick:
        rows.append([("Забыть выбор", current + ":f" + pick)])
    else:
        rows.append([("Получилось · запомнить", current + ":s" + pick)])
    rows.append([("🛠 Не работает", current + ":help" + pick)])
    return text, rows, previous if net == "n" else prefix


def screen(data, uid, match):
    key, os_id, mode, net, action, target = match.groups()
    base = "mine:g:" + key
    previous = "mine:connect:" + key
    title = "🚀 <b>Подключиться</b> · " + escape(data["name"][:120])
    hold = access_hold(dict(access=data, budget=data["budget"]), time.time())
    if hold or not data.get("guide"):
        text, rows = _fallback(data, hold)
    elif os_id is None:
        return _entry(data, "connect", None)
    else:
        platform = PLATFORMS[int(os_id)]
        prefix = f"{base}:{os_id}"
        previous += ":phone" if int(os_id) < 2 else ":pc"
        modes = {m: count for m in MODES if (count := len(_options(data, platform, m, "w")))}
        if mode and mode not in modes:
            raise ValueError
        if not modes:
            text = f"Для {platform} нет подходящего варианта."
            rows = [] if data.get("remote") else [[("📝 Мои заявки", "mine:q:m:" + key)]]
        elif not mode and len(modes) > 1:
            text = f"{platform} · Что направлять через VPN?"
            rows = [[(PURPOSES[m], prefix + ":" + m)] for m in modes]
        else:
            mode = mode or next(iter(modes))
            if len(modes) > 1:
                previous = prefix
            # One possible import. No reason to ask about (or guess) the network.
            if not net and modes[mode] == 1:
                net = "n"
            if not net:
                text = f"{platform} · {PURPOSES[mode]}\n\nКакую сеть используете?"
                rows = [[(name, f"{prefix}:{mode}:{n}") for n, name in NETWORKS.items()]]
            else:
                text, rows, previous = _assist(data, uid, os_id, mode, net, action, target, previous)
    if not data.get("remote"):
        rows.append([("💬 Поддержка", "mine:s:mine:" + key)])
    rows.append(back(previous))
    return title + "\n\n" + text, rows


async def client(bot, uid, action, message_id):
    import client_portal as portal
    entry = ENTRY.fullmatch(action)
    match = entry or ACTION.fullmatch(action)
    if not match:
        raise ValueError
    key = match[2] if entry else match[1]
    data = await portal._read(bot, uid, "card", key)
    if entry:
        view, _, family = entry.groups()
        if access_hold(dict(access=data, budget=data["budget"]), time.time()):
            raise ValueError
        if view in ("router", "proxy", "manual"):
            if not data.get("page") or view != "manual" and not data.get("page_" + view):
                raise ValueError
            return await portal._page(bot, uid, key, view)
        text, rows = _entry(data, view, family)
    elif match[5] == "open" or (match[5] or "").startswith("ask"):
        _, os_id, mode, net, op, tag = match.groups()
        platform = PLATFORMS[int(os_id)]
        item = _current(data, platform, mode, net, tag)
        if op == "open":
            if not data.get("page"):
                raise ValueError
            return await portal._page(bot, uid, key, _fragment(item, platform, mode, net))
        if data.get("remote"):
            raise ValueError
        import client_support
        return await client_support.with_context(bot, uid, key, message_id,
                                                 _summary(item, platform, net, int(op[-1])))
    else:
        text, rows = screen(data, uid, match)
    return await portal._reply_to(bot, uid, text, rows, message_id=message_id,
                                  proof=("card", key, data["stamp"]))
