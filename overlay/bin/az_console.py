"""Interactive SSH console. Existing noninteractive commands never enter the TUI."""
from contextlib import closing, contextmanager
import os
from pathlib import Path
import re
import select
import shutil
import sqlite3
import subprocess
import sys
import textwrap
import time
import unicodedata

import az_audit
import az_clients as hub
import az_console_info as info
from az_reports import volume
from az_schedule import BASE, HOURS, LABELS, MODES, bot_installed, configure, owner_id, slot, status


def terminal():
    return sys.stdout.isatty() and sys.stdin.isatty() and os.environ.get("TERM") != "dumb"


@contextmanager
def menu_screen(*, scroll=False):
    """One alternate buffer per SSH session. Keep long command output scrollable."""
    if not terminal():
        yield
        return
    enter, leave = "\033[?1049h", "\033[?1049l"
    if scroll:
        enter, leave = leave, enter
    try:
        print(enter, end="", flush=True)
        yield
    finally:
        print(leave, end="", flush=True)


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
            b"[H": "home", b"[F": "end", b"[5~": "prev", b"[6~": "next"}.get(seq, "")


def screen_lines(line, width):
    """Keep terminal colour across wraps and reset it at page boundaries."""
    row, style, used = "", "", 0
    for token in re.findall(r"\x1b\[[0-9;]*m|.", line):
        if token.startswith("\x1b"):
            style = "" if token in ("\x1b[m", "\x1b[0m") else style + token
        else:
            cells = 0 if unicodedata.combining(token) else 2 if unicodedata.east_asian_width(token) in "WF" else 1
            if used + cells > width:
                yield row + ("\033[0m" if style else "")
                row, used = style, 0
            used += cells
        row += token
    yield row + ("\033[0m" if style else "")


def viewport(lines, entries, selected, width, height, page):
    """Reserve the footer and newline. Fit whole actions around the cursor."""
    details = [row for line in lines for row in screen_lines(line, width)]
    sizes = [sum(1 for line in entry.splitlines() for _ in screen_lines(line, width)) for entry in entries]
    space = max(1, height - 3)
    capacity = max(1, space - min(sum(sizes), max(3, max(sizes))))
    if len(details) > capacity and not details[-1]:
        details.pop()
    pages = max(1, (len(details) + capacity - 1) // capacity)
    page = min(max(0, page), pages - 1)
    shown = details[page * capacity:(page + 1) * capacity]
    spare = space - len(shown) - sizes[selected]
    first = last = selected
    while spare > 0:
        left = first > 0 and sizes[first - 1] <= spare
        right = last + 1 < len(entries) and sizes[last + 1] <= spare
        if left and (not right or selected - first <= last - selected):
            first -= 1
            spare -= sizes[first]
        elif right:
            last += 1
            spare -= sizes[last]
        else:
            break
    return shown + entries[first:last + 1], page, pages


def choose(title, rows, hint="", exit_text="Назад", *, default=1, colors=None, toggles=(), paired=None,
           refresh_hint=None):
    """Numbers + Enter over pipes, arrow keys in an interactive terminal.

    paired=(count, left, right) lays out the first count pairs side by side.
    A narrow terminal keeps the same numbers with the column in each label.
    """
    # Installer numbers stay stable when an optional component is absent.
    numbered = isinstance(rows, dict)
    labels = dict(rows) if numbered else dict(enumerate(rows, 1))
    labels[0] = exit_text
    active = default if default in labels else 0
    order = list(labels)
    digits = ""
    page = 0

    def draw(interactive):
        nonlocal page
        width, height = shutil.get_terminal_size((80, 24))
        # During Bash command substitution stdout is a pipe. The installer
        # renders to stderr, whose terminal may be much smaller than 80×24.
        if interactive and sys.stdout is sys.stderr:
            try:
                cols, rows_available = os.get_terminal_size(sys.stderr.fileno())
                if cols and rows_available:
                    width, height = cols, rows_available
            except (OSError, ValueError, AttributeError):
                pass
        rule = "─" * max(12, min(width - 5, 58))
        heading = "  AZ Hub   /   " + clean(title)
        if interactive and len(heading) > width:
            heading = "AZ Hub  " + clean(title)
        titles = textwrap.wrap(heading, width, break_on_hyphens=False) if interactive else [heading]
        lines = [paint(line, "1;36") for line in titles] + ["  " + rule]
        if hint:
            lines += ["  " + line for line in hint.splitlines()] + [""]
        pairs, left, right = paired or (0, "", "")
        split = 2 * pairs
        columns = left, right
        cell_width = 10 + max(len(left), len(right), *(len(clean(labels[i])) for i in order[:split]))
        together = pairs and 2 * cell_width <= width
        if together:
            lines.append(" " * 8 + paint(left.ljust(cell_width) + right, "1;36"))
        entries = []
        selected = 0
        for index, i in enumerate(order):
            label = clean(labels[i])
            if index < split and not together:
                label += " · " + columns[index % 2]
            if interactive and width >= 20:
                label = "\n        ".join(textwrap.wrap(label, width - 8, break_on_hyphens=False))
            line = f"{i:2}   {label}"
            if colors and i in colors:
                line = paint(line, colors[i])
            if interactive and i == active:
                entry = paint(" › ", "1;36") + paint(line, "1;7")
            else:
                entry = "   " + line
            if together and index < split and index % 2:
                entries[-1] += entry
            else:
                if together and index < split:
                    entry += " " * (cell_width - 8 - len(label))
                entries.append(entry)
            if i == active:
                selected = len(entries) - 1
        if interactive:
            lines, page, pages = viewport(lines, entries, selected, width, height, page)
            nav = "  ↑ ↓  Выбор    Enter  Открыть    ←  Назад    " if width >= 52 else "  ↑↓  Enter  ← Назад  "
            if width < 27:
                nav = " ↑↓ Enter ← "
            footer = "  " + rule if pages == 1 else f"  [ ]  {page + 1}/{pages}   PgUp PgDn"
            lines += [footer[:width], paint((nav + digits)[:width], "2")]
        else:
            lines += entries
        # Some SSH clients push the entire viewport into history on ED 2.
        # Overwrite in place, clearing only stale line tails and unused rows.
        if interactive:
            frame = "\n".join(lines).replace("\n", "\033[K\n")
            print("\033[H" + frame + "\033[J", flush=True)
        else:
            print("\n" + "\n".join(lines), flush=True)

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
        # Match the bot's short watch window. Never poll on pipes, during numeric
        # input, in a confirmation dialog or after leaving the client card.
        until = time.monotonic() + 60 if refresh_hint else 0
        while True:
            draw(True)
            if refresh_hint and not digits and time.monotonic() < until and not select.select([fd], [], [], 3)[0]:
                try:
                    hint = refresh_hint()
                except ERRORS:
                    refresh_hint = None
                    hint += "\nНе удалось обновить карточку. Откройте её заново."
                continue
            key = keypress(fd)
            if key in ("back", "q"):
                return 0
            if key == " " and active in toggles:
                return active
            if key in ("prev", "next", "[", "]"):
                page += 1 if key in ("next", "]") else -1
                continue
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
            elif numbered:
                # A stray letter must not approve the suggested installation.
                active = 0
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


def when(seconds):
    return time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(seconds)) if seconds else "без срока"


def disabled_modes(card, row):
    if "disabled_modes" in row:
        return row["disabled_modes"]
    if card.get("connection_rules"):
        return hub.disabled_modes(card, row)
    return card.get("access", {}).get("disabled_modes", [])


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
    if card.get("profiles") and (card.get("connection_rules") or rule.get("disabled_modes")):
        enabled = [mode not in disabled_modes(card, row) for row in card["profiles"] for mode in hub.profile_modes(row)]
        if enabled and not all(enabled):
            return ("Доступ открыт частично", "33") if any(enabled) else ("Все подключения отключены", "33")
    elif disabled := rule.get("disabled_modes", []):
        return ("Оба режима отключены", "33") if len(disabled) == 2 else ("Доступ открыт частично", "33")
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


def confirm(title, text):
    return choose(title, ["Подтвердить"], text, "Отмена", default=0) == 1


def approve(title, lines):
    started = time.monotonic()
    if not confirm(title, "\n".join(lines)):
        return False
    if time.monotonic() - started > 120:
        raise ValueError("Подтверждение устарело. Откройте план заново.")
    return True


def edit(root, card, op, arg):
    key = card["id"]
    plan = hub.request(root, op, key, arg)
    lines = [f"Профилей в карточке · {len(plan['profiles'])}"]
    if op == "speed":
        lines.append("Общая скорость · " + speed_label(plan))
        lines.append("Переход займёт несколько секунд.")
        if plan.get("warning"):
            lines.append(plan["warning"])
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
    from az_console_common import apply
    if apply(root, card, op, arg, card["name"], lines, plan) is None:
        return ""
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
        choices = [("+7 дней", "7"), ("+30 дней", "30"), ("+90 дней", "90"),
                   ("Свой срок или дата", ""), ("Убрать общий срок", "unlimited")]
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
    while True:
        index = choose(card["name"], [s for s, _ in choices], hint)
        if not index:
            return ""
        result = policy_change(root, card, op, choices[index - 1][1])
        if result:
            return result


def policy_change(root, card, op, value):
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


def create_profile(root, name, service, duration="", preset="default"):
    binary = root / "usr/local/bin"
    if service == "vless":
        cmd = [binary / "az-vless", "add", name, "--days", duration or "0", "--initial-mode", "az"]
    elif service in ("vanilla", "ovpn"):
        cmd = ["flock", "-w", "30", root / "run/antizapret-client.lock", root / "root/antizapret/client.sh"]
        cmd += ["4", name] if service == "vanilla" else ["1", name, duration or "3650"]
    else:
        cmd = [binary / "awg-client", "add", name, service]
        if preset != "default":
            cmd.extend(["--client-preset", preset])
        if duration and duration != "0":
            cmd.extend(["--ttl", duration])
    subprocess.run(cmd, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=180)


def first_access(root):
    import az_template_menu
    import az_templates
    from az_bot_decisions import pending
    if not bot_installed(root):
        return
    items = pending(root)
    if not items:
        input("  Нет заявок на первый доступ. Enter · Назад ")
        return
    n = choose("Первый доступ", [f"№{r['id'][:6]} · Telegram ID {r['uid']}" for r in items])
    if n:
        try:
            return az_template_menu.console(root, request=items[n-1])
        except az_templates.Error as exc:
            raise ValueError(str(exc)) from None


def create(root):
    import az_template_menu
    import az_templates
    name = input("  Имя клиента › ").strip()
    if not name:
        return
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}", name):
        raise ValueError("Имя от 1 до 32 символов. Латиница, цифры, подчёркивание или дефис внутри имени.")
    if any((p["name"] or "").casefold() == name.casefold() for p in hub.inspect(root)["records"]):
        raise ValueError("Такое имя уже есть. Найдите существующую карточку.")
    try:
        return az_template_menu.console(root, name=name)
    except az_templates.Error as exc:
        raise ValueError(str(exc)) from None


def manual_create(root, name, *, temporary):
    options = protocols(root)
    if not options:
        raise ValueError("Не найден установленный протокол.")
    n = choose(name, list(options.values()))
    if not n:
        return
    service = list(options)[n - 1]
    description = options[service]
    if service == "vless":
        description += "\nТолько AntiZapret · Happ и INCY. Полный VPN можно включить в «Подключениях»."
    elif service not in ("vanilla", "ovpn") and "3.0" not in description:
        description += "\nAmneziaVPN и INCY · без выдачи .conf и файлов для роутера."
    if temporary:
        days = input("  Срок в днях › ").strip()
        if not days:
            return
        if not re.fullmatch(r"[0-9]{1,5}", days) or not 1 <= int(days) <= 36500:
            raise ValueError("Проверьте срок.")
        description += f"\nДней доступа · {days}\nЧерез 3 дня после истечения удалятся все профили карточки."
    if not confirm("Создать · " + name, description):
        return
    before = hub.inspect(root)
    if before["issues"] or any((p["name"] or "").casefold() == name.casefold() for p in before["records"]):
        raise ValueError("Проверьте состав клиентов и состояние профилей перед созданием.")
    try:
        with az_audit.console(root, "profile-new") as event:
            create_profile(root, name, service)
            cards = [c for c in hub.request(root, "list")["clients"] if any(p["name"] == name for p in c["profiles"])]
            expected = 2 if service == "vanilla" else 1
            if len(cards) != expected or any(len(c["profiles"]) != 1 or c["profiles"][0]["service"] != service
                                             or c.get("access") or c.get("devices") or c["missing"] for c in cards):
                raise ValueError
            key = cards[0]["id"]
            event.bind(key)
            hub.register_issued(root, cards[0])
        actions = []
        if service == "vanilla":
            actions.append(("merge", cards[1]["id"]))
        if temporary:
            actions.append(("access", "temporary:" + days))
        for op, arg in actions:
            plan = hub.request(root, op, key, arg)
            with az_audit.console(root, op, key, arg):
                hub.request(root, op, key, arg, plan["confirm"])
        return key
    except (ValueError, OSError, subprocess.SubprocessError, sqlite3.Error) as exc:
        raise ValueError("Создание не подтверждено. Профиль мог появиться без общего срока. Проверьте карточку до выдачи.") from exc


ERRORS = (ValueError, OSError, sqlite3.Error, subprocess.SubprocessError)


def message(exc):
    return clean(exc) if type(exc) is ValueError else "Проверьте доступ и состояние служб."


def card_menu(root, key):
    from az_console_card import show
    return show(root, key)


def clients(root):
    query, page, pos, online = "", 0, 1, False
    notice = ""
    while True:
        data = hub.request(root, "list", list_presence=True)
        items = [c for c in data["clients"] if (not online or c.get("online") is True)
                 and query in (c["name"] + " " + c.get("description", "")).casefold()]
        page = min(page, max(0, (len(items) - 1) // 10))
        section = items[page * 10:page * 10 + 10]
        rows = [("● " if c.get("online") is True else "") + c["name"] + "  ·  " + access(c)[0] for c in section]
        toggle = ("[x]" if online else "[ ]") + " Только онлайн"
        actions = ["Поиск", "Создать клиента"]
        if query:
            actions.append("Сбросить поиск")
        if (page + 1) * 10 < len(items):
            actions.append("Следующая страница")
        if page:
            actions.append("Предыдущая страница")
        actions.append(toggle)
        hint = "Часть профилей недоступна" if data["issues"] else ("Нет клиентов" if not items and not online else "")
        if online and not items:
            hint = (hint + "\nНет клиентов с подтверждённой активностью.").strip()
        if query:
            hint += "\nПоиск · " + clean(query)
        if notice:
            hint = (notice + "\n" + hint).strip()
            notice = ""
        pos = choose(f"Клиенты · {len(items)} · стр. {page + 1}", rows + actions, hint, default=pos,
                     colors={i: access(card)[1] for i, card in enumerate(section, 1)}, toggles=(len(rows) + len(actions),))
        if not pos:
            return
        if pos <= len(section):
            notice = card_menu(root, section[pos - 1]["id"])
            continue
        action = actions[pos - len(section) - 1]
        pos = 1
        if action == "Создать клиента":
            key = create(root)
            if key:
                notice = card_menu(root, key)
        elif action == toggle:
            online, page = not online, 0
        elif action in ("Поиск", "Сбросить поиск"):
            query = input("  Имя или описание › ").strip().casefold() if action == "Поиск" else ""
            page = 0
        else:
            page += 1 if action == "Следующая страница" else -1


def uninstall_menu(base):
    # Use the same entry point as az-hub --uninstall, including its TTY,
    # backup and confirmation checks. Never pass a confirmation on stdin.
    launcher = (Path(__file__).resolve().with_name("az_schedule.py")
                if base == BASE else base / "az_schedule.py")
    command = ["/usr/bin/python3", "-IB", launcher, "--uninstall"]
    while True:
        action = choose("Удаление AZ Hub", ["Посмотреть план", "Создать копии и перейти к подтверждению"],
                        "Штатный AntiZapret и его клиенты сохранятся.\n"
                        "Бот, страницы и туннели AZ Hub прекратят работу.\n"
                        "При перезапуске OpenVPN связь ненадолго прервётся.", colors={2: "31"})
        if not action:
            return False
        if action == 1:
            with menu_screen(scroll=True):
                subprocess.run([*command, "--plan"], check=True)
                input("\n  Enter  ·  К выбору действия ")
            continue
        if not sys.stdin.isatty():
            raise ValueError("Для удаления откройте интерактивный терминал.")
        installed = base / "az_schedule.py"
        was_installed = installed.is_file()
        with menu_screen(scroll=True):
            result = subprocess.run(command)
            # Do not redraw a console that has just been uninstalled.
            if was_installed and not installed.exists():
                return True
            if result.returncode:
                raise ValueError("Удаление остановлено. Проверьте сообщение выше.")
            input("\n  Enter  ·  Главное меню ")
            return False


def service_summary(groups):
    if not groups:
        return "Службы  ·  статус недоступен"
    shown = []
    for label, rows in groups.items():
        note, color = info.state(rows)
        if label not in ("AntiZapret", "VLESS", "WG / AWG 1.5", "OpenVPN") and not label.startswith("AWG ") and color == "32":
            continue
        shown.append(("● " + label + (" · " + note if color != "32" else ""), color))
    if not shown:
        return paint("● Службы работают", "32")
    width = max(20, shutil.get_terminal_size((80, 24)).columns - 5)
    lines = []
    size = 0
    for part, color in shown:
        if not lines or size + 3 + len(part) > width:
            lines.append("")
            size = 0
        if size:
            lines[-1] += "   "
            size += 3
        lines[-1] += paint(part, color)
        size += len(part)
    return "\n".join(lines)


def dashboard(root):
    return "\n".join((service_summary(info.units(root)), info.clients(root)))


def components(root):
    from az_console_components import show
    show(root)


def information(root):
    pos = 1
    while True:
        lines = [clean(line) for line in info.server(root)]
        lines.extend(("", info.clients(root), "Активность за последние 3 минуты"))
        pos = choose("Сервер · " + info.version(root), ["Обновить", "Компоненты"],
                     "\n".join(lines), default=pos)
        if not pos:
            return
        if pos == 2:
            components(root)


def schedule_menu(tasks, base, kind, root):
    if kind == "report":
        if not bot_installed(root):
            return
        owner = owner_id(base)
    modes = ["daily", "weekly", "monthly" if kind == "vps" else "both", "off"]
    note = "Хранить 7 последних комплектов на VPS" if kind == "vps" else "Отправлять только владельцу в Telegram"
    n = choose(LABELS[kind], [MODES[m] for m in modes],
               f"{tasks.describe(kind, 0) if kind == 'vps' else status(tasks, base)}\n{note} · {HOURS[kind]:02}:00 UTC", default=0)
    if n:
        if kind == "report" and (not bot_installed(root) or owner_id(base) != owner):
            raise ValueError("Настройки бота изменились. Откройте меню заново.")
        with az_audit.console(root, kind, value=modes[n-1]):
            configure(tasks, base, kind, modes[n-1])


def traffic_top(root):
    """Match the Telegram ranking, including merged clients and archived profiles."""
    from awg_stats_views import telegram_inventory, traffic_totals
    db = root / hub.STORE.parent / "stats.db"
    if not db.is_file():
        return "Нет данных о трафике."
    try:
        with hub.stats_reader(db) as connection:
            now = int(time.time())
            _, top = telegram_inventory(connection, now, root, 180)
            today, total, vl = traffic_totals(connection, now)
    except (OSError, sqlite3.Error, ValueError):
        return "Статистика временно недоступна."
    lines = [f"{i}. {clean(name)} · {clean(label)} · {volume(total)}"
             for i, (name, label, total) in enumerate(top, 1)]
    if total is None and not lines:
        return "Нет данных о трафике."
    summary = [f"Сегодня (UTC) {volume(today or 0)} · всего {volume(total or 0)}"]
    if vl:
        summary.append(f"Из них VLESS · сегодня {volume(vl[0])} · всего {volume(vl[1])}")
    if lines:
        summary.extend(["Топ-5 по трафику за всё время", *lines])
    return "\n".join(summary)


def reports(tasks, base, root):
    from az_reports import report
    pos = 1
    while True:
        installed = bot_installed(root)
        rows = ["За вчера", "За прошлую неделю"]
        if installed:
            rows.append("Расписание владельца")
        hint = traffic_top(root)
        if installed:
            hint += "\n" + status(tasks, base)
        pos = choose("Отчёты", rows, hint, default=pos)
        if not pos:
            return
        if pos == 3:
            schedule_menu(tasks, base, "report", root)
        else:
            period = "daily" if pos == 1 else "weekly"
            stamp = slot("report", period, time.time() + HOURS["report"] * 3600)
            with menu_screen(scroll=True):
                print(report(tasks, period, stamp, root))
                input("\n  Enter  ·  К отчётам ")


def bundle_menu(root, tasks, base, action):
    # Keep one input buffer for arrow keys and numbered input over SSH.
    package = base / "components.pyz"
    modules = [str(package / d) for d in ("overlay/bin", "bot")]
    sys.path[:0] = modules
    try:
        if action == "settings":
            if bot_installed(root):
                import az_console_telegram
                az_console_telegram.menu(root, tasks)
            return False
        import az_console_maintenance
        if az_console_maintenance.main([action]) == 10:
            if terminal():
                input("\n  Enter  ·  Выход ")
            return True
        return False
    except ImportError as exc:
        raise ValueError("Проверьте установку компонентов AZ Hub.") from exc
    finally:
        del sys.path[:len(modules)]


def maintenance(tasks, base, root):
    pos = 1
    while True:
        rows = ["Информация о сервере", "Обновление и канал", "Создать резервные копии",
                "Расписание копий на VPS", "Восстановить из архива", "Удалить AZ Hub"]
        if any((root / "var/lib/az-hub" / file).is_file() for file in (
                "nodes.json", "node-control/nodes.json", "nodes.enabled", "managed-by.json")):
            rows.append("Серверы и резервирование")
        pos = choose("Обслуживание", rows, exit_text="Главное меню", default=pos, colors={6: "31"})
        if not pos:
            return False
        if pos == 1:
            information(root)
        elif pos in (2, 5):
            if bundle_menu(root, tasks, base, "update" if pos == 2 else "restore"):
                return True
        elif pos == 3:
            if not confirm("Создать оба архива и restore.txt", "Архивы содержат приватные ключи."):
                continue
            with menu_screen(scroll=True):
                with az_audit.console(root, "pair"):
                    subprocess.run(["/usr/bin/python3", "-IB", base / "components.pyz", "hub-backup", "bundle"], check=True)
                input("\n  Enter  ·  Обслуживание ")
        elif pos == 4:
            schedule_menu(tasks, base, "vps", root)
        elif pos == 6 and uninstall_menu(base):
            return True
        elif pos == 7:
            import az_nodes_console
            az_nodes_console.main(root, "menu")


@menu_screen()
def console(tasks, root=Path("/")):
    base = root / BASE.relative_to("/")
    pos = 1
    while True:
        rows = {1: "Клиенты"}
        installed = bot_installed(root)
        if installed:
            from az_console_card import telegram_enabled
            if telegram_enabled(root):
                rows[2] = "Заявки"
        rows.update({3: "Диагностика", 4: "Отчёты", 5: "Компоненты"})
        if installed:
            rows[6] = "Настройки Telegram"
        rows[7] = "Обслуживание"
        pos = choose(info.version(root), rows, dashboard(root), "Выход", default=pos)
        if not pos:
            return
        try:
            if pos == 1:
                clients(root)
            elif pos == 2:
                try:
                    import az_console_requests
                except ImportError:
                    raise ValueError("Проверьте установку модулей Telegram-бота.") from None
                az_console_requests.menu(root)
            elif pos == 3:
                import az_console_doctor
                az_console_doctor.menu(root)
            elif pos == 4:
                reports(tasks, base, root)
            elif pos == 5:
                components(root)
            elif pos == 6:
                bundle_menu(root, tasks, base, "settings")
            elif pos == 7 and maintenance(tasks, base, root):
                return
        except ERRORS as exc:
            print(paint(message(exc), "31"))
            input("\n  Enter  ·  Главное меню ")
