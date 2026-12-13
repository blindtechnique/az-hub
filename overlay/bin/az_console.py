"""Interactive SSH console. Existing noninteractive commands never enter the TUI."""
from contextlib import closing
import os
from pathlib import Path
import re
import select
import shutil
import sqlite3
import subprocess
import sys
import time

import az_clients as hub
from az_reports import volume
from az_schedule import BASE, HOURS, LABELS, MODES, configure, slot, status


def terminal():
    return sys.stdout.isatty() and sys.stdin.isatty() and os.environ.get("TERM") != "dumb"


def clean(text):
    return "".join(c if c.isprintable() else " " for c in str(text))


def paint(text, color):
    if terminal() and "NO_COLOR" not in os.environ:
        return f"\033[{color}m{text}\033[0m"
    return text


def keypress(fd):
    b = os.read(fd, 1)
    if not b or b in (b"\x03", b"\x04"):
        raise EOFError
    if b != b"\x1b":
        return b.decode("ascii", "ignore")
    seq = b""
    while len(seq) < 10 and select.select([fd], [], [], .08)[0]:
        seq += os.read(fd, 1)
        if len(seq) > 1 and (seq[-1:].isalpha() or seq.endswith(b"~")):
            break
    return {b"": "back", b"[A": "up", b"[B": "down", b"[C": "enter", b"[D": "back",
            b"OA": "up", b"OB": "down", b"OC": "enter", b"OD": "back",
            b"[H": "home", b"[F": "end"}.get(seq, "")


def choose(title, rows, hint="", exit_text="Назад", *, default=1, colors=None):
    """Numbers + Enter over pipes, arrow keys in an interactive terminal."""
    labels = [exit_text, *rows]
    active = default if rows and 0 <= default < len(labels) else 0
    order = [*range(1, len(labels)), 0]
    digits = ""

    def draw(interactive):
        width, height = shutil.get_terminal_size((80, 24))
        rule = "─" * max(12, min(width - 5, 58))
        lines = [paint("  AZ Hub   /   " + clean(title), "1;36"), "  " + rule]
        if hint:
            lines += ["  " + line for line in hint.splitlines()] + [""]
        visible = order
        if interactive:
            count = max(3, height - len(lines) - 4)
            first = max(0, min(len(order) - count, order.index(active) - count // 2))
            visible = order[first:first + count]
        for i in visible:
            line = f"{i:2}   {clean(labels[i])}"
            if colors and i in colors:
                line = paint(line, colors[i])
            if interactive and i == active:
                lines.append(paint(" › ", "1;36") + paint(line, "1;7"))
            else:
                lines.append("   " + line)
        if interactive:
            lines += ["  " + rule, paint("  ↑ ↓  Выбор    Enter  Открыть    ←  Назад    " + digits, "2")]
        print(("\033[2J\033[H" if interactive else "\n") + "\n".join(lines), flush=True)

    if not terminal():
        draw(False)
        while True:
            value = input("  › ").strip() or "0"
            if value in map(str, order):
                return int(value)
            print("  Введите номер пункта.")

    import termios
    import tty
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd, termios.TCSANOW)
        while True:
            draw(True)
            key = keypress(fd)
            if key in ("back", "q"):
                return 0
            if key in ("\n", "\r", "enter"):
                if not digits or digits in map(str, order):
                    return active
                digits = ""
                active = 0
                continue
            if key.isdigit() or key in ("\x7f", "\x08"):
                digits = digits[:-1] if not key.isdigit() else (digits + key)[:4]
                active = int(digits) if digits in map(str, order) else 0
                continue
            digits = ""
            if key in ("up", "down"):
                active = order[(order.index(active) + (1 if key == "down" else -1)) % len(order)]
            elif key in ("home", "end"):
                active = order[0 if key == "home" else -1]
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def when(seconds):
    return time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(seconds)) if seconds else "без срока"


def access(card):
    rule = card.get("access", {})
    end = rule.get("until", 0)
    if rule.get("paused"):
        return "Пауза", "33"
    if end and end <= time.time():
        return "Срок истёк", "31"
    if card.get("budget", {}).get("slowed"):
        return "Снижение скорости по квоте", "33"
    if card.get("budget", {}).get("exhausted"):
        return "Квота исчерпана", "31"
    if card.get("access_warning") or card.get("missing"):
        return "Нужна проверка", "33"
    return "Без общей блокировки", "32"


def speed_label(rate):
    if not rate["down"] and not rate["up"]:
        return "без ограничений"
    return f"↓ {rate['down'] or '∞'}  ↑ {rate['up'] or '∞'} Мбит/с"


def quota(q):
    limit, used = q.get("limit", 0), q.get("used", 0)
    if not limit:
        return "без лимита" + (f" · учтено {volume(used)}" if used else "")
    text = f"{volume(used)} из {volume(limit)} · осталось {volume(max(0, limit-used))}"
    if q.get("period"):
        text += " · сброс " + when(q["next_reset"]) + " до " + volume(q["base_limit"])
    if q.get("throttle"):
        text += f" · после исчерпания до {q['throttle']} Мбит/с"
    else:
        text += " · после исчерпания блокировка"
    return text


def recent_activity(root, card):
    """Supplement the WG status in the CLI without changing the public CLI JSON."""
    dbfile = root / hub.STORE.parent / "stats.db"
    if not dbfile.is_file():
        return {}
    seen = {}
    try:
        with closing(sqlite3.connect(dbfile.resolve().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for profile in card["profiles"]:
                ref = profile["ref"]
                if profile["source"] == "vless" and "vless_daily" in tables:
                    last, = db.execute("SELECT max(activity) FROM vless_daily WHERE identity=?",
                                       (profile["traffic_id"],)).fetchone()
                elif profile["source"] == "openvpn" and {"ovpn_owner", "totals"} <= tables:
                    last, = db.execute("SELECT max(last_handshake) FROM ovpn_owner JOIN totals USING(pubkey) "
                                       "WHERE ref=?", (ref,)).fetchone()
                else:
                    continue
                if last is not None:
                    seen[ref] = 0 <= time.time() - last < 180
    except sqlite3.Error:
        pass
    return seen


def details(card, recent=None):
    state, color = access(card)
    lines = [paint("● " + state, "1;" + color),
             "Срок    " + when(card.get("access", {}).get("until", 0)),
             "Квота   " + quota(card.get("budget", {}))]
    if card.get("speed_warning"):
        lines.append("Проверьте ограничитель скорости")
    elif card.get("speed"):
        lines.append("Скорость   " + speed_label(card["speed"]))
    if card.get("delete_at"):
        lines.append(paint("Автоудаление всей карточки " + when(card["delete_at"]), "31"))
    if card.get("description"):
        lines.append("Описание   " + clean(card["description"]))
    if card.get("missing"):
        lines.append(f"Не найдено профилей · {card['missing']}")
    if card.get("access_warning"):
        lines.append(paint(clean(card["access_warning"]), "33"))
    counters = card.get("traffic", {})
    if counters:
        lines.append("Трафик   " + "   ".join(arrow + " " + volume(sum(v.get(k, 0) or 0 for v in counters.values()))
                                               for k, arrow in (("down", "↓"), ("up", "↑"))))
    for profile in card["profiles"]:
        traffic = counters.get(profile["ref"], {})
        active = traffic.get("online", (recent or {}).get(profile["ref"]))
        dot = paint("●", "32") if active else ("○" if active is False else "·")
        label = clean(profile["label"])
        if profile.get("device"):
            label += " · " + clean(card["devices"][profile["device"]]["label"])
        if profile.get("certificate_record", "V") != "V":
            label += " · сертификат недействителен"
        elif isinstance(profile.get("expires"), int) and profile["expires"]:
            label += " · срок профиля " + when(profile["expires"])
        if profile.get("exhausted"):
            label += " · квота профиля исчерпана"
        lines.append(f"{dot} {label}")
    return "\n".join(lines)


def confirm(title, text):
    return choose(title, ["Подтвердить"], text, "Отмена", default=0) == 1


def edit(root, card, op, arg):
    key = card["id"]
    plan = hub.request(root, op, key, arg)
    lines = [f"Профилей в карточке · {len(plan['profiles'])}"]
    if op == "speed":
        lines.append("Общая скорость · " + speed_label(plan))
        lines.append("Переход займёт несколько секунд.")
    elif op == "budget":
        lines.append("Новая общая квота · " + quota(plan))
        if arg == "reset":
            lines.append("Расход квоты обнулится. История трафика сохранится.")
        if plan["exhausted"] and not plan.get("slowed"):
            lines.append("Квота исчерпана. Общий доступ закроется.")
    elif op == "access":
        rule = plan["access"]
        lines += ["Новый срок · " + when(rule["until"]), "Пауза · " + ("да" if rule["paused"] else "нет")]
        if plan["closed"]:
            lines.append("Общий доступ будет закрыт.")
        if plan.get("delete_at"):
            lines.append("Удаление всей карточки · " + when(plan["delete_at"]))
        lines.extend(clean(w) for w in plan["warnings"])
        lines.append("Личные ограничения профилей и сроки сертификатов сохраняются.")
    else:
        lines += ["Новое описание · " + (clean(arg) or "без описания"),
                  "Оно будет видно только администраторам."]
    if card["missing"]:
        lines.append("Часть профилей отсутствует. Проверьте применение.")
    started = time.monotonic()
    if not confirm(card["name"], "\n".join(lines)):
        return ""
    if time.monotonic() - started > 120:
        raise ValueError("Подтверждение устарело. Откройте план заново.")
    hub.request(root, op, key, arg, plan["confirm"])
    if op == "speed":
        return "Скорость изменена."
    return "Изменения сохранены." if op == "describe" else "Сохранено. Проверьте применение после синхронизации."


def policy(root, card, op):
    if op == "speed":
        if card.get("speed_unavailable"):
            return card["speed_unavailable"]
        choices = [(s + " Мбит/с", s) for s in ("5", "10", "20")]
        choices += [("Своя скорость", ""), ("Без ограничений", "0")]
        hint = "Обычная скорость всех устройств · " + speed_label(card.get("normal_speed",card["speed"]))
    elif op == "access":
        paused = card.get("access", {}).get("paused")
        choices = [("+7 дней", "7"), ("+30 дней", "30"), ("+90 дней", "90"),
                   ("Свой срок или дата", ""), ("Убрать общий срок", "unlimited"),
                   ("Снять паузу", "resume") if paused else ("Приостановить", "pause")]
        if card.get("temporary"):
            choices.append(("Оставить карточку после истечения", "retain"))
        hint = "Дни добавляются к оставшемуся сроку. Дата включительно, по UTC."
    else:
        q = card.get("budget", {})
        choices = [(s + " ГБ", s) for s in ("10", "50", "100")] + [("Свой объём", "")]
        if q.get("limit"):
            choices += [("Пополнить", "+"), ("Без лимита", "0")]
        if q.get("used") or q.get("limit"):
            choices.append(("Обнулить расход квоты", "reset"))
        if q.get("limit"):
            choices.extend([("Период квоты", "period"), ("После исчерпания", "action")])
        hint = "Одна квота на все протоколы и устройства. " + quota(q)
    index = choose(card["name"], [s for s, _ in choices], hint)
    if not index:
        return ""
    value = choices[index - 1][1]
    if value == "period":
        i = choose("Обновлять квоту в 00:00 UTC", ["Каждый день","По понедельникам","1-го числа месяца","Не обновлять"], "Текущий расход сохранится.")
        if not i:
            return ""
        value = "period-" + ("day","week","month","off")[i-1]
    elif value == "action":
        reason = card.get("speed_unavailable")
        choices = ["Закрыть доступ"] if reason else ["Закрыть доступ", "Снизить скорость"]
        i = choose("После исчерпания квоты", choices, reason or "Общее правило для всех устройств")
        if not i:
            return ""
        value = "block"
        if i == 2:
            raw = input("  Мбит/с в обоих направлениях › ").strip()
            if not raw:
                return ""
            value = "slow-" + raw
    elif op == "speed" and not value:
        value = input("  Мбит/с · 20 или 20/5 (скачивание/отдача) › ").strip()
        if not value:
            return ""
    elif value in ("", "+"):
        raw = input("  Дней или ДД.ММ.ГГГГ › " if op == "access" else "  Объём в ГБ › ").strip()
        if not raw:
            return ""
        if op == "access":
            if re.fullmatch(r"[0-9]{2}\.[0-9]{2}\.[0-9]{4}", raw):
                raw = "-".join(reversed(raw.split(".")))
            elif not re.fullmatch(r"[0-9]{1,5}|[0-9]{4}-[0-9]{2}-[0-9]{2}", raw):
                raise ValueError("Введите дни или дату.")
        else:
            from az_quota import amount
            if not amount(raw):
                raise ValueError("Укажите положительный объём.")
        value += raw
    return edit(root, card, op, value)


def protocols(root):
    """Offer only configured services with an installed client command."""
    binary = root / "usr/local/bin"
    stock = root / "root/antizapret/client.sh"
    choices = {}
    if os.access(binary / "awg-client", os.X_OK):
        interfaces = {}
        hub.inspect(root, interfaces=interfaces)
        directory = root / "etc/amnezia/amneziawg"
        primary = directory / "obfuscation3.env"
        settings = directory / "services.env"
        flags = settings.read_text() if settings.is_file() else ""
        version = "3.x"
        if primary.is_file():
            version = "3.1" if re.search(r"""(?m)^AWG_RandomTrailers=['"]?on['"]?\s*$""", primary.read_text()) else "3.0"
        for group, suffix, title in (("awg2", "", "2.0"), ("awg3", "3", version), ("awg31", "31", "3.1")):
            if re.search(rf"""(?m)^LAYER{group[3:]}=['"]?0['"]?\s*$""", flags):
                continue
            for mode, label in (("antizapret", "AntiZapret"), ("vpn", "Полный VPN")):
                if f"{group}/{mode}" in interfaces:
                    choices[mode + suffix] = f"AmneziaWG {title} · {label}"
    if os.access(stock, os.X_OK):
        if all((root / "etc/wireguard" / (name + ".conf")).is_file() for name in ("antizapret", "vpn")):
            choices["vanilla"] = "WireGuard / AWG 1.5 · оба режима"
        if any((root / "etc/openvpn/server").glob("antizapret-*.conf")) or any((root / "etc/openvpn/server").glob("vpn-*.conf")):
            choices["ovpn"] = "OpenVPN · сертификат на 3650 дней"
    if os.access(binary / "az-vless", os.X_OK) and (root / "etc/antizapret-vless/state.json").is_file():
        choices["vless"] = "VLESS"
    return choices


def create(root):
    kind = choose("Новый клиент", ["Постоянный", "Временный"])
    if not kind:
        return
    name = input("  Имя клиента › ").strip()
    if not name:
        return
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}", name):
        raise ValueError("Имя от 1 до 32 символов. Латиница, цифры, подчёркивание или дефис внутри имени.")
    if any((p["name"] or "").casefold() == name.casefold() for p in hub.inspect(root)["records"]):
        raise ValueError("Такое имя уже есть. Найдите существующую карточку.")
    options = protocols(root)
    if not options:
        raise ValueError("Не найден установленный протокол.")
    n = choose(name, list(options.values()))
    if not n:
        return
    service = list(options)[n - 1]
    description = options[service]
    if kind == 2:
        days = input("  Срок в днях › ").strip()
        if not days:
            return
        if not re.fullmatch(r"[0-9]{1,5}", days) or not 1 <= int(days) <= 36500:
            raise ValueError("Проверьте срок.")
        description += f"\nДней доступа · {days}\nЧерез 3 дня после истечения удалятся все профили карточки."
    if not confirm("Создать · " + name, description):
        return
    binary = root / "usr/local/bin"
    if service == "vless":
        cmd = [binary / "az-vless", "add", name, "--days", "0"]
    elif service in ("vanilla", "ovpn"):
        cmd = ["flock", "-w", "30", root / "run/antizapret-client.lock", root / "root/antizapret/client.sh"]
        cmd += ["4", name] if service == "vanilla" else ["1", name, "3650"]
    else:
        cmd = [binary / "awg-client", "add", name, service]
    before = hub.inspect(root)
    if before["issues"] or any((p["name"] or "").casefold() == name.casefold() for p in before["records"]):
        raise ValueError("Проверьте состав клиентов и состояние профилей перед созданием.")
    try:
        subprocess.run(cmd, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=180)
        cards = [c for c in hub.request(root, "list")["clients"] if any(p["name"] == name for p in c["profiles"])]
        expected = 2 if service == "vanilla" else 1
        if len(cards) != expected or any(len(c["profiles"]) != 1 or c["profiles"][0]["service"] != service
                                         or c.get("access") or c.get("devices") or c["missing"] for c in cards):
            raise ValueError
        key = cards[0]["id"]
        actions = []
        if service == "vanilla":
            actions.append(("merge", cards[1]["id"]))
        if kind == 2:
            actions.append(("access", "temporary:" + days))
        for op, arg in actions:
            plan = hub.request(root, op, key, arg)
            hub.request(root, op, key, arg, plan["confirm"])
        return key
    except (ValueError, OSError, subprocess.SubprocessError, sqlite3.Error) as exc:
        raise ValueError("Создание не подтверждено. Профиль мог появиться без общего срока. Проверьте карточку до выдачи.") from exc


ERRORS = (ValueError, OSError, sqlite3.Error, subprocess.SubprocessError)


def message(exc):
    return clean(exc) if type(exc) is ValueError else "Проверьте доступ и состояние служб."


def card_menu(root, key):
    note = ""
    pos = 1
    while True:
        card = hub.request(root, "show", key)
        actions = ["access", "budget"]
        options = ["Доступ и срок", "Общая квота"]
        if card.get("speed") or card.get("speed_unavailable"):
            actions.append("speed")
            options.append("Скорость")
        options += ["Описание", "Обновить"]
        pos = choose(card["name"], options,
                     details(card, recent_activity(root, card)) + ("\n" + note if note else ""), "К списку", default=pos)
        if not pos:
            return
        note = ""
        try:
            if pos <= len(actions):
                note = policy(root, card, actions[pos-1])
            elif pos == len(actions)+1:
                value = input("  Описание · минус для удаления, Enter для отмены › ").strip()
                if value:
                    note = edit(root, card, "describe", "" if value == "-" else value)
        except ERRORS as exc:
            note = paint(message(exc), "31")


def clients(root):
    query, page, pos = "", 0, 1
    while True:
        data = hub.request(root, "list")
        items = [c for c in data["clients"] if query in c["name"].casefold()]
        page = min(page, max(0, (len(items) - 1) // 10))
        section = items[page * 10:page * 10 + 10]
        rows = [c["name"] + "  ·  " + access(c)[0] for c in section]
        actions = ["Поиск", "Создать клиента"]
        if query:
            actions.append("Сбросить поиск")
        if (page + 1) * 10 < len(items):
            actions.append("Следующая страница")
        if page:
            actions.append("Предыдущая страница")
        hint = "Часть профилей недоступна" if data["issues"] else ("Нет клиентов" if not items else "")
        if query:
            hint += "\nПоиск · " + clean(query)
        pos = choose(f"Клиенты · {len(items)} · стр. {page + 1}", rows + actions, hint, default=pos,
                     colors={i: access(card)[1] for i, card in enumerate(section, 1)})
        if not pos:
            return
        if pos <= len(section):
            card_menu(root, section[pos - 1]["id"])
            continue
        action = actions[pos - len(section) - 1]
        pos = 1
        if action == "Создать клиента":
            key = create(root)
            if key:
                card_menu(root, key)
        elif action in ("Поиск", "Сбросить поиск"):
            query = input("  Имя или его часть › ").strip().casefold() if action == "Поиск" else ""
            page = 0
        else:
            page += 1 if action == "Следующая страница" else -1


def console(tasks, root=Path("/")):
    from az_reports import report
    base = root / BASE.relative_to("/")
    pos = 1
    while True:
        pos = choose("Управление", ["Клиенты", "Диагностика", "Создать полный бэкап",
                     "Расписание копий на VPS", "Отчёты владельцу", "Отчёт за вчера",
                     "Отчёт за прошлую неделю"], status(tasks, base), "Выход", default=pos)
        if not pos:
            return
        try:
            if pos == 1:
                clients(root)
                continue
            if pos == 2:
                subprocess.run([root / "usr/local/bin/awg-doctor"], check=True)
            elif pos == 3:
                if not confirm("Создать оба архива и restore.txt", "Архивы содержат приватные ключи."):
                    continue
                subprocess.run(["/usr/bin/python3", "-IB", base / "components.pyz", "hub-backup", "bundle"], check=True)
            elif pos in (4, 5):
                kind = "vps" if pos == 4 else "report"
                modes = ["daily", "weekly", "monthly" if pos == 4 else "both", "off"]
                note = "Хранить 7 последних комплектов на VPS" if pos == 4 else "Отправлять только владельцу в Telegram"
                n = choose(LABELS[kind], [MODES[m] for m in modes], f"{note} · {HOURS[kind]:02}:00 UTC", default=0)
                if n:
                    configure(tasks, base, kind, modes[n - 1])
                continue
            else:
                period = "daily" if pos == 6 else "weekly"
                stamp = slot("report", period, time.time() + HOURS["report"] * 3600)
                print(report(tasks, period, stamp, root))
        except ERRORS as exc:
            print(paint(message(exc), "31"))
        input("\n  Enter  ·  Главное меню ")
