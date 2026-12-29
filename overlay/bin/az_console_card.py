"""Client card navigation. All policy changes go through the shared registry."""
from datetime import datetime, timezone
import json
import re
import time

import az_audit
import az_clients as hub
import az_console as ui
from az_connections import MODES
from az_reports import volume

PRESETS = {"default": "Стандартный", "testa": "Имитация QUIC", "testb": "Имитация DNS",
           "testc": "Случайный пакет"}


def profile_label(card, row):
    prefix = ""
    if row.get("device"):
        prefix = card["devices"][row["device"]]["label"]
    elif len(card["names"]) > 1:
        prefix = row["name"]
    return ui.clean((prefix + " · " if prefix else "") + row["label"].replace(" · VPN", " · Полный VPN"))


def traffic_lines(counters):
    lines = []
    for prefix, title in (("", "Всего"), ("today_", "Сегодня")):
        if any(prefix+"down" in value or prefix+"up" in value for value in counters):
            down, up = (sum(value.get(prefix+k) or 0 for value in counters) for k in ("down", "up"))
            lines.append(f"{title}   ↓ {volume(down)}   ↑ {volume(up)}")
    return lines


def addresses(counters, limit):
    rows = sorted((item for value in counters for item in value.get("recent", []) if item.get("ip")),
                  key=lambda item: item.get("seen", 0), reverse=True)
    by_ip = {}
    for item in rows:
        ip = item["ip"]
        stamp = item.get("seen", 0)
        age = max(0, int(time.time()-stamp)) if stamp else None
        seen = ("" if age is None else "сейчас" if age < 60 else f"{age//60} мин назад" if age < 3600
                else f"{age//3600} ч назад" if age < 86400 else ui.when(stamp))
        by_ip.setdefault(ip, ui.clean(" · ".join(filter(None, (ip, item.get("location"), seen)))))
    return list(by_ip.values())[:limit]


def activity(card, row, recent):
    return card.get("traffic", {}).get(row["ref"], {}).get("online", recent.get(row["ref"]))


def overview(card, recent):
    state, color = ui.access(card)
    flags = [activity(card, row, recent) for row in card["profiles"]]
    live = ui.paint("● Онлайн", "32") if any(flags) else "○ Офлайн" if False in flags else ""
    lines = [ui.paint(state, color) + ("   " + live if live else ""),
             "Срок   " + ui.when(card.get("access", {}).get("until", 0)),
             "Квота   " + ui.quota(card.get("budget", {}))]
    if "connections" in card:
        from az_console_connections import summary
        lines.extend(summary(card["connections"]["rows"]))
    elif disabled := card.get("access", {}).get("disabled_modes", []):
        lines.append("Отключено   " + ", ".join(MODES[m] for m in disabled))
    if card.get("speed_warning"):
        lines.append(ui.paint("Проверьте ограничитель скорости", "33"))
    elif card.get("speed"):
        lines.append("Скорость   " + ui.speed_label(card["speed"]))
    if card.get("delete_pending"):
        lines.append(ui.paint("Удаление не завершено. Проверьте оставшиеся профили.", "31"))
    elif card.get("delete_at"):
        lines.append(ui.paint("Автоудаление всей карточки " + ui.when(card["delete_at"]), "31"))
    if card.get("missing"):
        lines.append(ui.paint(f"Не найдено профилей · {card['missing']}", "33"))
    if card.get("access_warning"):
        lines.append(ui.paint(ui.clean(card["access_warning"]), "33"))
    if card["description"]:
        text = ui.clean(card["description"])
        lines.append("Описание   " + (text[:55] + "…" if len(text) > 56 else text))
    counters = card.get("traffic", {}).values()
    lines.extend(traffic_lines(counters))
    lines.extend("IP   " + item for item in addresses(counters, 1))
    return "\n".join(lines)


def profile_problem(row):
    end = row.get("expires", 0)
    if row["service"] == "ovpn":
        if row.get("certificate_record") != "V":
            return "Сертификат недействителен"
        try:
            fmt = "%Y%m%d%H%M%SZ" if len(end) == 15 else "%y%m%d%H%M%SZ"
            end = datetime.strptime(end, fmt).replace(tzinfo=timezone.utc).timestamp()
        except (ValueError, TypeError, OverflowError):
            return "Проверьте сертификат"
    if end and end <= time.time():
        return "Сертификат истёк" if row["service"] == "ovpn" else "Срок профиля истёк"
    if row.get("exhausted"):
        return "Квота профиля исчерпана"
    return ""


def profile_info(root, card, row, recent, *, manage=False):
    lines = [ui.clean(row["name"])]
    disabled = ui.disabled_modes(card, row)
    lines += [MODES[m] + (" · выключен" if m in disabled else " · включён") for m in hub.profile_modes(row)]
    if hub.closed(card):
        lines.append("Действует общая блокировка")
    reason = profile_problem(row)
    if reason:
        lines.append(ui.paint(reason, "31"))
    if isinstance(row.get("expires"), int) and row["expires"]:
        lines.append("Срок профиля   " + ui.when(row["expires"]))
    if row.get("limit_bytes"):
        lines.append("Квота профиля   " + volume(row["limit_bytes"]))
    active = activity(card, row, recent)
    if active is not None:
        lines.append("● Онлайн" if active else "○ Офлайн")
    counters = [card.get("traffic", {}).get(row["ref"], {})]
    lines += traffic_lines(counters) + addresses(counters, 3)
    from az_console_files import profile
    can_remove = (manage and not card.get("deleting") and not card.get("missing")
                  and not row.get("device") and row.get("certificate_record", "V") == "V")
    return profile(root, card, row, profile_label(card, row), "\n".join(lines), can_remove=can_remove)


def fresh(root, card):
    current = hub.request(root, "show", card["id"])
    if (current["revision"] != card["revision"]
            or card.get("client_id") and current.get("client_id") != card["client_id"]):
        raise ValueError("Карточка изменилась. Проверьте её заново.")
    return current


def apply(root, card, op, arg, title, lines=None, plan=None):
    if plan is None:
        plan = hub.request(root, op, card["id"], arg)
    if lines is None:
        lines = [ui.clean(line) for line in plan["title"].splitlines()]
    fresh(root, card)
    if not ui.approve(title, lines):
        return None
    with az_audit.console(root, op, card["id"], arg):
        return hub.request(root, op, card["id"], arg, plan["confirm"])


def result_note(result):
    return "\n".join(["Сохранено.", *(ui.clean(w) for w in result.get("speed_warnings", []))])


def modes(root, key):
    while True:
        card = hub.request(root, "show", key)
        disabled = card.get("access", {}).get("disabled_modes", [])
        actions = [("Включить " if mode in disabled else "Отключить ") + label for mode, label in MODES.items()]
        hint = "\n".join(label + (" · выключен" if mode in disabled else " · включён")
                         for mode, label in MODES.items())
        hint += "\nДля всех протоколов и устройств. Ссылка сохранится."
        if hub.closed(card):
            hint += "\nДействует общая блокировка."
        n = ui.choose("Режимы доступа · " + card["name"], actions, hint)
        if not n:
            return ""
        mode = list(MODES)[n-1]
        on = mode in disabled
        arg = "mode-" + mode + ("-on" if on else "-off")
        plan = hub.request(root, "access", key, arg)
        lines = [actions[n-1] + " для всех устройств клиента.",
                 "Второй режим и ссылка останутся прежними.",
                 "Обновите подписку, чтобы вернуть режим." if on else
                 "После применения старые конфиги режима перестанут работать.\nПри обновлении режим исчезнет из подписки."]
        if plan["closed"]:
            lines.append("Общая блокировка сохранится.")
        if not on and not plan["selective_disconnect"] and any(p["source"] == "vless" for p in plan["profiles"]):
            lines.append("Открытые соединения VLESS могут сохраниться до разрыва.")
        if plan["missing"]:
            lines.append("Часть профилей отсутствует. Проверьте применение.")
        lines.extend(ui.clean(w) for w in plan["warnings"])
        if apply(root, card, "access", arg, card["name"], lines, plan):
            return "Сохранено. Проверьте применение после синхронизации."


def grouping(root, card, op):
    key = card["id"]
    if op == "merge":
        others = [c for c in hub.request(root, "list")["clients"] if c["id"] != key and not c["missing"]]
        common = set(card["names"])
        def same(candidate):
            return bool(common.intersection(candidate["names"]))
        others.sort(key=lambda c: not same(c))
        labels = [("★ " if same(c) else "") + c["name"] + " · " +
                  ", ".join(dict.fromkeys(r["label"] for r in c["profiles"])) for c in others]
        n = ui.choose("Объединить с " + card["name"], labels,
                      "★ Совпадает имя" if any(map(same, others)) else "" if others else "Нет доступных карточек",
                      colors={i: "32" for i, c in enumerate(others, 1) if same(c)})
        if not n:
            return ""
        target = others[n-1]
        arg = target["id"]
        lines = ["Объединить с " + ui.clean(target["name"]), "Присоединятся профили"]
        lines += ["  " + profile_label(target, row) for row in target["profiles"]]
    elif op == "detach":
        rows = [r for r in card["profiles"] if not r.get("device")]
        n = ui.choose("Отделить профиль", [profile_label(card, row) for row in rows],
                      "Ключи устройств управляются в разделе «Устройства».")
        if not n:
            return ""
        row = rows[n-1]
        arg = row["ref"]
        lines = ["В отдельную карточку · " + profile_label(card, row), "Ключ сохранится."]
    else:
        arg = ""
        lines = ["Отвязать отсутствующие профили · " + str(card["missing"]),
                 "Доступ по ранее выданным ключам не отзывается."]
    plan = hub.request(root, op, key, arg)
    if op == "merge":
        fresh(root, target)
    if plan["revoke_shared"]:
        lines.append("Общие ссылки на страницы подключения перестанут работать.")
    if plan.get("relink_telegram"):
        lines.append("Прежний доступ через /my закроется. Понадобится новая привязка Telegram.")
    if plan["description"]:
        lines.append("Описание будет видно только администраторам.")
    if plan.get("delete_at"):
        lines.append("Автоудаление с профилями · " + ui.when(plan["delete_at"]))
    if plan.get("speed_policy"):
        lines.append("Скорость · " + ui.speed_label(plan["speed_policy"]))
    if plan.get("budget_merge"):
        lines.append("Общая квота · " + ui.quota(plan["budget_merge"]))
    if plan.get("pause_detached"):
        lines.append("Новая карточка будет на паузе. Расход останется в исходной.")
    result = apply(root, card, op, arg, card["name"], lines, plan)
    return result_note(result) if result else ""


def add_profile(root, card, did="", *, service_only=""):
    key = card["id"]
    if card["missing"] or hub.closed(card):
        raise ValueError("Сначала проверьте доступ и отсутствующие профили.")
    if did:
        name = "azd" + did
        display = card["devices"][did]["label"]
    else:
        names = [name for name in card["names"] if re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}", name)]
        if not names:
            raise ValueError("Нет подходящего имени для нового профиля.")
        n = ui.choose("Имя для нового профиля", names) if len(names) > 1 else 1
        if not n:
            return ""
        display = name = names[n-1]
    data = hub.request(root, "list")
    if data["issues"]:
        raise ValueError("Проверьте реестр клиентов перед выпуском.")
    used = {p["service"] for c in data["clients"] for p in c["profiles"]
            if p["name"] == name and p.get("certificate_record", "V") == "V"}
    options = {k: v for k, v in ui.protocols(root).items()
               if k not in used and (not did or k in hub.DEVICE_SERVICES) and (not service_only or k == service_only)}
    if did and "ovpn" in options:
        options["ovpn"] = "OpenVPN UDP · роутер"
    n = ui.choose("Добавить протокол · " + display, list(options.values()),
                  "" if options else "Свободных установленных протоколов нет.")
    if not n:
        return ""
    service = list(options)[n-1]
    label = options[service]
    preset = "default"
    lines = [ui.clean(display) + " · " + label]
    if service not in ("vless", "ovpn", "vanilla") and "3.0" not in label:
        n = ui.choose("Вариант AWG", list(PRESETS.values()))
        if not n:
            return ""
        preset = list(PRESETS)[n-1]
        lines.append(PRESETS[preset])
    duration = "3650" if service == "ovpn" else "0"
    if did and service == "ovpn":
        lines.append("Отдельный сертификат на 3650 дней. Общая скорость и срок доступа задаются в карточке.")
    if service not in ("ovpn", "vanilla") and not card.get("temporary"):
        durations = {"0": "По сроку карточки", "1": "1 день", "7": "7 дней", "30": "30 дней"}
        n = ui.choose("Срок профиля", list(durations.values()),
                      "Общий срок действует всегда." if service == "vless" else
                      "По истечении отдельного срока AWG удалит ключ.")
        if not n:
            return ""
        duration = list(durations)[n-1]
        lines.append(durations[duration])
        if service != "vless" and duration != "0":
            duration += "d"
    if card.get("delete_at"):
        lines.append("Автоудаление вместе с карточкой · " + ui.when(card["delete_at"]))
    lines.append("Срок, квота и режимы карточки сохранятся.")
    if card.get("follows_card") and not did:
        lines.append("Новый профиль станет доступен всем, у кого есть действующая ссылка на страницу подключения.")
    else:
        lines.append("Состав ранее выданных ссылок не изменится.")
    if did:
        arg = f"{did} {service} {duration} {preset}"
        result = apply(root, card, "device-issue", arg, "Новый ключ устройства", lines)
        return result_note(result) if result else ""
    arg = json.dumps([name, service])
    plan = hub.request(root, "attach", key, arg)
    fresh(root, card)
    if not ui.approve("Добавить протокол", lines):
        return ""
    if (hub.request(root, "attach", key, arg)["confirm"] != plan["confirm"]
            or ui.protocols(root).get(service) != label):
        raise ValueError("План изменился. Выберите протокол заново.")
    try:
        with az_audit.console(root, "attach", key):
            ui.create_profile(root, name, service, duration, preset)
            result = hub.request(root, "attach", key, arg, plan["confirm"])
    except ui.ERRORS as exc:
        raise ValueError("Проверьте список клиентов. Если профиль создан отдельно, используйте «Объединить».") from exc
    return result_note(result)


def profile_title(card):
    return "Профили и файлы" if "connections" in card else "Протоколы"


def delete_profile(root, card, row):
    """Return whether the entire card was removed and the message for the next screen."""
    import az_registry_delete as deletion
    key, svc, name = card["id"], row["service"], row["name"]
    digest, targets = deletion.profile_plan(root, name, svc, preview_card=True)
    refs = {item["ref"] for owner, item in targets if owner == key}
    if (row["ref"] not in refs or card["missing"] or card.get("deleting")
            or any(owner != key or item.get("device") for owner, item in targets)):
        raise ValueError(deletion.CHANGED)
    fresh(root, card)
    left = [p for p in card["profiles"] if p["ref"] not in refs and p.get("certificate_record", "V") == "V"]
    if not left:
        removed = delete_client(root, card, last=True)
        return removed, "Клиент удалён · " + ui.clean(card["name"]) if removed else ""
    scope = {"vanilla": "WireGuard / AWG 1.5 · оба режима",
             "vless": "VLESS · оба режима и подписки", "ovpn": "OpenVPN · сертификат и все режимы"}
    lines = ["Клиент · " + ui.clean(card["name"]), "Профиль · " + ui.clean(name),
             scope.get(svc, ui.clean(row["label"])), "Прежние ключи этого профиля перестанут работать.",
             "Останутся · " + ", ".join(dict.fromkeys(profile_label(card, p) for p in left))]
    if card.get("shared"):
        lines.append("Профиль исчезнет со страницы. Адрес страницы сохранится.")
    lines.append("Отменить удаление нельзя.")
    if not ui.approve("Удалить профиль", lines):
        return False, ""
    with az_audit.console(root, "profile-delete", key, svc):
        if deletion.remove_profile(root, name, svc, digest) != key:
            raise ValueError("Проверьте результат удаления в списке клиентов.")
    return False, "Профиль удалён · " + ui.clean(name) + " · " + ui.clean(row["label"])


def profiles(root, key, stats=False, *, back="К карточке", files_only=False):
    pos, note = 1, ""
    while True:
        card = hub.request(root, "show", key)
        recent = ui.recent_activity(root, card)
        rows = card["profiles"]
        labels = []
        for row in rows:
            off = ui.disabled_modes(card, row)
            live = activity(card, row, recent)
            dot = "● " if live else "○ " if live is False else "· "
            counters = card["traffic"].get(row["ref"], {})
            suffix = " · " + volume(counters["total"]) if stats and "total" in counters else ""
            if hub.closed(card) or all(mode in off for mode in hub.profile_modes(row)):
                dot = "Пауза · "
            reason = profile_problem(row)
            if reason:
                suffix += " · " + reason
            labels.append(dot + profile_label(card, row) + suffix)
        can_add = (not stats and not files_only and not card.get("connections", {}).get("rows")
                   and not card["missing"] and not hub.closed(card))
        if stats:
            counters = card["traffic"].values()
            hint = traffic_lines(counters) + addresses(counters, 3)
            hint.append("Сегодня по UTC · ↓ скачано   ↑ отправлено")
            labels.append("Обновить")
        else:
            hint = ["Выберите профиль для просмотра." if rows else "Нет доступных профилей. Проверьте устройства."]
            if can_add:
                labels.append("Добавить протокол")
        if note:
            hint.append(note)
        pos = ui.choose(("Статистика" if stats else profile_title(card)) + " · " + card["name"],
                        labels, "\n".join(hint), back, default=pos)
        if not pos:
            return
        note = ""
        if pos <= len(rows):
            row = rows[pos-1]
            if profile_info(root, card, row, recent, manage=not stats and not files_only) == "delete":
                removed, note = delete_profile(root, card, row)
                if removed:
                    return note
                if note:
                    pos = 1
        elif can_add:
            note = add_profile(root, card)
            pos = 1


def device_menu(root, key, did):
    note = ""
    while True:
        card = hub.request(root, "show", key)
        device = card["devices"].get(did)
        if not device:
            return
        rows = [r for r in card["profiles"] if r.get("device") == did]
        items = [(profile_label(card, r), "profile", r) for r in rows]
        hint = [ui.clean(card["name"])]
        if device.get("pending"):
            items.append(("Проверить незавершённый выпуск", "device-recover", ""))
        else:
            if len(rows) < len(device["refs"]):
                items.append(("Отвязать отсутствующие ключи", "device-clean", ""))
            elif not card["missing"] and not hub.closed(card):
                items.append(("Добавить протокол устройству", "add", ""))
            for row in rows:
                if row["service"] == "vless":
                    mode = row.get("hwid")
                    hint.append("HWID · " + {"bound": "привязан", "waiting": "ожидается первый запрос"}.get(mode, "выключен"))
                    if mode:
                        items.extend([("Сбросить HWID", "device-hwid", "reset"),
                                      ("Отключить HWID", "device-hwid", "off")])
                    else:
                        items.append(("Включить HWID", "device-hwid", "bind"))
                    break
            items.append(("Переименовать", "device-rename", ""))
            if len(rows) == len(device["refs"]):
                items.append(("Отозвать устройство", "device-revoke", ""))
        if note:
            hint.append(note)
        n = ui.choose(device["label"], [i[0] for i in items], "\n".join(hint), "К устройствам",
                      colors={i: "31" for i, item in enumerate(items, 1) if item[1] == "device-revoke"})
        if not n:
            return
        title, op, value = items[n-1]
        note = ""
        try:
            if op == "profile":
                profile_info(root, card, value, ui.recent_activity(root, card))
            elif op == "add":
                note = add_profile(root, card, did)
            else:
                if op == "device-rename":
                    value = input("  Новое название › ").strip()
                    if not value:
                        continue
                result = apply(root, card, op, (did + " " + value).strip(), title)
                if result:
                    if op == "device-revoke":
                        return result_note(result)
                    note = result_note(result)
        except ui.ERRORS as exc:
            note = ui.paint(ui.message(exc), "31")


def devices(root, key):
    note = ""
    while True:
        card = hub.request(root, "show", key)
        devices = card["devices"]
        cap = card["device_limit"]
        hint = f"Устройств · {len(devices)}    Лимит · {cap or 'без ограничений'}"
        items = [(d["label"], did) for did, d in devices.items()]
        if not cap or len(devices) < cap:
            items.append(("Добавить устройство", "device-add"))
        items.append(("Лимит устройств", "device-limit"))
        n = ui.choose("Устройства · " + card["name"], [i[0] for i in items],
                      hint + ("\n" + note if note else ""), "К карточке")
        if not n:
            return
        title, op = items[n-1]
        note = ""
        try:
            if op in devices:
                note = device_menu(root, key, op)
                continue
            arg = input("  Название устройства › " if op == "device-add" else "  Лимит от 0 до 999 · 0 без ограничений › ").strip()
            if arg:
                result = apply(root, card, op, arg, title)
                if result:
                    note = result_note(result)
        except ui.ERRORS as exc:
            note = ui.paint(ui.message(exc), "31")


def mt_delivery(link, *, qr):
    """Only show the selected credential in the terminal, without saving it."""
    match = isinstance(link, str) and re.fullmatch(
        r"https://t\.me/proxy\?server=[A-Za-z0-9.:-]{1,253}&port=([0-9]{1,5})&secret=[a-fA-F0-9]{32,540}", link)
    if not match or not 1 <= int(match[1]) <= 65535:
        raise ValueError("Нет действующей ссылки MTProxyL.")
    if not qr:
        print("\n" + link + "\n", flush=True)
        input("  Enter · Назад ")
        return ""
    import az_console_files as files
    try:
        encoded = files.qr(link)
    except ui.ERRORS:
        raise ValueError("Не удалось создать QR. Проверьте установку python3-segno.") from None
    if not encoded:
        raise ValueError("Ссылка слишком длинная для QR.")
    return files.display(encoded[0], allow_save=False)


def mtproxyl(root, card):
    import az_mt_users as mt

    def request(command, user="", confirm=""):
        if fresh(root, card).get("client_id") != card.get("client_id"):
            raise ValueError("Карточка изменилась. Проверьте её заново.")
        try:
            return mt.console(root, card["id"], command, user, confirm)
        except mt.Refused as exc:
            raise ValueError(ui.clean(exc)) from None
        except Exception:
            # Low-level errors can contain the API response or generated link.
            raise ValueError("Проверьте доступ и состояние MTProxyL.") from None

    labels = {"create": "Создать пользователя", "bind": "Привязать существующего",
              "link": "Показать ссылку", "qr": "Показать QR",
              "card-on": "В доступе клиента · выкл.", "card-off": "В доступе клиента · вкл.",
              "policy-on": "Срок и блокировки карточки · выкл.", "policy-off": "Срок и блокировки карточки · вкл.",
              "enable": "Возобновить доступ", "disable": "Приостановить доступ",
              "unbind": "Отвязать от карточки", "delete": "Удалить пользователя"}
    changes = {"card-on": "Добавить в доступ клиента", "card-off": "Скрыть прокси"}
    name = ui.clean(card["name"])
    view = request("view")
    note = ""
    while True:
        options = [op for op in labels if ("link" if op == "qr" else op) in view["actions"]
                   and (op != "bind" or view["choices"])]
        hint = [ui.clean(line) for line in view["text"].splitlines()]
        if "link" in options:
            hint.append("Ссылка и QR дают доступ к прокси. Показывайте их только в личном терминале.")
        if note:
            hint.append(note)
        rows = [(changes.get(op, labels[op]) if view.get("legacy") else labels[op])
                for op in options] + ["Обновить"]
        pos = ui.choose("MTProxyL · " + name, rows, "\n".join(hint), "К карточке", default=0,
                        colors={i: "31" for i, op in enumerate(options, 1) if op == "delete"})
        if not pos:
            return
        note = ""
        if pos == len(rows):
            view = request("view")
            continue
        op = options[pos-1]
        user = view["binding"]
        if op == "bind":
            choices = view["choices"]
            n = ui.choose("Привязать · " + name, [ui.clean(c["name"]) for c in choices],
                          "Выберите свободного пользователя MTProxyL.", "К MTProxyL")
            if not n:
                continue
            user = choices[n-1]["id"]
        if op in ("link", "qr"):
            note = mt_delivery(request("link", user).get("link"), qr=op == "qr")
            continue
        plan = request(op, user)
        ticket = plan.get("confirm")
        if not isinstance(ticket, str) or not re.fullmatch("[0-9a-f]{64}", ticket):
            raise ValueError("План недоступен. Откройте карточку заново.")
        lines = [ui.clean(line) for line in plan["text"].splitlines()]
        lines += ["", "Подтверждение действует 2 минуты."]
        try:
            if ui.approve(changes.get(op, labels[op]) + " · " + name, lines):
                view = request(op, user, ticket)
        finally:
            mt.discard_plan(root)


def delete_client(root, card, *, last=False):
    key = card["id"]
    plan = hub.request(root, "client-delete", key)
    fresh(root, card)
    if plan.get("proxy"):
        return delete_with_proxy(root, card, plan["proxy"], last)
    return confirm_delete(root, card, plan, last)


def delete_with_proxy(root, card, binding, last):
    import az_mt_users as mt

    def request(command, ticket=""):
        fresh(root, card)
        try:
            return mt.console(root, card["id"], command, "" if command == "view" else binding, ticket)
        except mt.Refused as exc:
            raise ValueError(ui.clean(exc)) from None
        except Exception:
            raise ValueError("Проверьте состояние MTProxyL перед повтором.") from None

    view = request("view")
    if view.get("binding") != binding or "unbind" not in view["actions"]:
        raise ValueError(mt.REOPEN)
    choices = ["Сохранить прокси"]
    if "delete" in view["actions"]:
        choices.append("Удалить вместе с MTProxyL")
    pos = ui.choose("Удаление клиента · " + ui.clean(card["name"]), choices,
                    "\n".join(ui.clean(s) for s in view["removal"].splitlines()),
                    "Отмена", default=0)
    if not pos:
        return False
    command = ("unbind", "delete")[pos - 1]
    try:
        proxy = request(command)
        plan = hub.request(root, "client-delete", card["id"])
        if plan.get("proxy") != binding:
            raise ValueError(mt.REOPEN)
        plan["text"] += "\n\n" + proxy["effect"]
        return confirm_delete(root, card, plan, last, lambda: request(command, proxy["confirm"]))
    finally:
        mt.discard_plan(root)


def confirm_delete(root, card, plan, last, proxy_action=None):
    key = card["id"]
    lines = [ui.clean(line) for line in plan["text"].splitlines()]
    if last:
        lines.insert(0, "Это последний профиль. Вместе с ним будет удалена вся карточка.")
    if not ui.approve("Удаление клиента", lines):
        return False
    if proxy_action and proxy_action().get("binding") != "":
        raise ValueError("MTProxyL не подтвердил снятие привязки. Карточка сохранена.")
    try:
        with az_audit.console(root, "client-delete", key):
            result = hub.request(root, "client-delete", key, confirm=plan["confirm"])
            if result.get("deleted") is not True or result.get("id") != key:
                raise ValueError("Удаление не подтверждено. Проверьте список клиентов.")
    except (ValueError, OSError) as exc:
        if proxy_action:
            raise ValueError("MTProxyL уже обработан. Проверьте карточку и оставшиеся профили.") from exc
        raise
    return True


def description_menu(root, card):
    while True:
        note = card["description"]
        public = bool(card["public"])
        text = [ui.clean(line) for line in note.splitlines()]
        lines = text.copy() if note else ["Описания пока нет."]
        options = ["Изменить описание" if note else "Добавить описание"]
        if note:
            lines.append("Видно на странице подключения." if public else "Видно только администраторам.")
        if public or (note and not card["missing"] and
                      (card.get("shared") or any(r["service"] == "vless" for r in card["profiles"]))):
            options.append(("☑" if public else "☐") + " Показывать описание на странице")
        elif note:
            lines.append("Для публикации проверьте отсутствующие профили." if card["missing"] else
                         "Для публикации нужна страница подключения.")
        pos = ui.choose("Описание · " + card["name"], options, "\n".join(lines), toggles=(2,))
        if not pos:
            return card
        if pos == 1:
            value = input("  Описание до 400 символов · минус для удаления, Enter для отмены › ").strip()
            if not value:
                continue
            ui.edit(root, fresh(root, card), "describe", "" if value == "-" else value)
        else:
            title = "Скрыть описание?" if public else "Опубликовать описание?"
            effect = ("Описание останется видно только администраторам." if public else
                      "Текст увидят все, у кого есть ссылка на общую страницу или страницу VLESS этого клиента.")
            apply(root, card, "hide" if public else "publish", "", title, text + [effect])
        card = hub.request(root, "show", card["id"])


def additional(root, card):
    pos = 1
    while True:
        options = {"describe": "Описание"}
        if card["missing"]:
            options["forget"] = "Отвязать отсутствующие профили"
        else:
            options["merge"] = "Объединить"
            if sum(not r.get("device") for r in card["profiles"]) > 1:
                options["detach"] = "Отделить профиль"
        if not card.get("deleting"):
            options["client-delete"] = "Удалить клиента"
        pos = ui.choose("Дополнительно · " + card["name"], list(options.values()),
                        exit_text="К карточке", default=pos)
        if not pos:
            return ""
        op = list(options)[pos-1]
        if op == "client-delete":
            if delete_client(root, card):
                return None
            continue
        if op == "describe":
            card = description_menu(root, card)
            continue
        result = grouping(root, card, op)
        if result:
            return result


def issue(root, card):
    import az_console_delivery as delivery
    while True:
        options = {}
        if card.get("shared") or delivery.enabled(root):
            options["page"] = "Страница подключения"
        if card["profiles"]:
            options["files"] = "Конфиги и QR для администратора"
        if not options:
            return ""
        hint = ["В боте привяжите аккаунт в разделе «Telegram». Страница и /my используют настройки карточки."]
        if card.get("shared"):
            hint.insert(0, "У клиента уже есть страница подключения.")
        elif "page" not in options:
            hint.insert(0, "Выдача страниц на сервере отключена.")
        pos = ui.choose("Выдать доступ · " + card["name"], list(options.values()), "\n".join(hint), "К карточке")
        if not pos:
            return ""
        if list(options)[pos-1] == "page":
            saved = delivery.page(root, card, back="К выдаче")
            if saved:
                return saved
        else:
            profiles(root, card["id"], back="К выдаче", files_only=True)
        card = hub.request(root, "show", card["id"])


def show(root, key):
    import az_console_delivery as delivery
    import az_mt_users as mt
    note, previous = "", ""
    while True:
        card = hub.request(root, "show", key)
        options = {}
        if card.get("connections", {}).get("rows"):
            options["connections"] = "Подключения"
        if card.get("router_capable") or any(delivery.configurable(row) for row in card["profiles"]):
            options["apps"] = "Приложения"
        if card["profiles"] or card.get("shared"):
            options["issue"] = "Выдать доступ"
        options.update(profiles=f"{profile_title(card)} · {len(card['profiles'])}",
                       devices=f"Устройства · {len(card['devices'])}")
        if "connections" not in card and card.get("mode_access"):
            options["modes"] = "Режимы доступа"
        options.update(access="Доступ и срок", stats="Статистика", budget="Общая квота")
        if card.get("speed") or card.get("speed_unavailable"):
            options["speed"] = "Скорость"
        if mt.available(root):
            options["mtproxyl"] = "MTProxyL"
        options.update(more="Дополнительно", refresh="Обновить")
        if card.get("delete_pending"):
            options = {"client-delete": "Продолжить удаление"}
        hint = overview(card, ui.recent_activity(root, card))
        pos = ui.choose(card["name"], list(options.values()), hint + ("\n" + note if note else ""),
                        "К списку", default=list(options).index(previous)+1 if previous in options else 1)
        if not pos:
            return
        previous = op = list(options)[pos-1]
        note = ""
        try:
            if op in ("access", "budget", "speed"):
                note = ui.policy(root, card, op)
            elif op == "connections":
                import az_console_connections
                deleted = az_console_connections.edit(root, card)
                if deleted:
                    return deleted
            elif op == "apps":
                note = delivery.applications(root, card)
            elif op == "issue":
                note = issue(root, card)
            elif op == "mtproxyl":
                mtproxyl(root, card)
            elif op == "more":
                note = additional(root, card)
                if note is None:
                    return "Клиент удалён · " + ui.clean(card["name"])
            elif op == "client-delete":
                if delete_client(root, card):
                    return "Клиент удалён · " + ui.clean(card["name"])
            elif op in ("profiles", "stats"):
                deleted = profiles(root, key, op == "stats")
                if deleted:
                    return deleted
            elif op == "devices":
                devices(root, key)
            elif op == "modes":
                note = modes(root, key)
        except ui.ERRORS as exc:
            note = ui.paint(ui.message(exc), "31")
