"""Client-facing grants. Use the same plans, revisions and policy checks as Telegram."""
import json
import subprocess

import az_clients as hub
import az_console as ui
import az_share as share
from az_console_common import apply, fresh, profile_label

APPS = {"wg": "WireGuard", "awg": "AmneziaWG", "amnezia": "AmneziaVPN",
        "happ": "Happ", "v2rayng": "v2rayNG", "singbox": "sing-box", "incy": "INCY"}
AWG = {"both": "Оба приложения", "awg": "AmneziaWG", "amnezia": "AmneziaVPN"}
VL = ("happ", "v2rayng", "singbox")
ADD_AWG_INCY = "Добавить AWG в подписку INCY"
PROXY_UNAVAILABLE = "Не удалось проверить прокси. Повторите выдачу позже."


def enabled(root):
    try:
        config = share.preferences(root)
        return bool(config.get("enabled") and config.get("base"))
    except share.ERRORS:
        return False


def pick(title, entries, selected, submit, hint="", *, groups=(), recommended=None, back="Назад"):
    """Local draft. Back discards all check marks."""
    pos = 1
    draft = set(selected)
    keys = list(entries)
    defaults = (recommended,) if isinstance(recommended, str) else recommended or ()
    while True:
        rows = [("✓  " if k in draft else "·  ") + label for k, label in entries.items()]
        rows.append(submit)
        details = hint
        if defaults and draft != set(defaults):
            rows.append("Рекомендуемые · " + " и ".join(entries[k] for k in defaults))
            details += "\nНабор «Рекомендуемые» снимет в черновике остальные отметки, включая скачивание."
        pos = ui.choose(title, rows, details, back, default=pos)
        if not pos:
            return None
        if pos == len(keys) + 1:
            return [k for k in keys if k in draft]
        if defaults and pos == len(keys) + 2:
            draft = set(defaults)
            pos = len(keys) + 1
            continue
        key = keys[pos-1]
        if key in draft:
            draft.remove(key)
        else:
            for group in groups:
                if key in group:
                    draft.difference_update(group)
                    break
            draft.add(key)


def configurable(row):
    return bool(row.get("name") and (row.get("wg_delivery") or row["source"] == "vless"))


def grants(data):
    # Labels can coincide. Never infer a grant from the display name.
    return [k for k in data.get("selected", []) if k in data["options"]] if data["shared"] else []


def can_enable_incy(data) -> bool:
    # Older plans would also enable AmneziaWG and file downloads.
    return (not data.get("proxy_unavailable") and data.get("incy_independent") is True
            and bool(data.get("enable_incy")))


def page_summary(data, *, card_apps=False):
    if data.get("blocked_reason"):
        return data["blocked_reason"]
    if not data["shared"]:
        return "Страница ещё не создана."
    rows = data.get("summary")
    if rows is None:
        rows = data.get("visible")
    if rows is None:
        rows = data["current"]
    lines = [ui.clean(label) for label in rows] or ["Сейчас на странице нет доступных подключений."]
    if rows:
        lines.insert(0, "Что получит клиент")
    if data.get("delivery_note"):
        lines.append(ui.clean(data["delivery_note"]))
    if data.get("incy_hint"):
        lines.append(ui.clean(data["incy_hint"]))
    if data.get("card_page"):
        if data.get("needs_sync"):
            lines.append("У этой ссылки свои права. Проверьте изменения перед синхронизацией.")
        elif data.get("follows_card"):
            lines.append("Страница обновляется вместе с карточкой клиента.")
        if can_enable_incy(data):
            lines.append(ADD_AWG_INCY + " можно в настройках приложений в «Подключениях».")
    elif card_apps and (can_enable_incy(data) or data.get("sync_apps") or data.get("restrict_apps")):
        if data["options"]:
            action = ADD_AWG_INCY if can_enable_incy(data) else "Изменить права ссылки"
            lines.append(action + " можно в настройках приложений в «Подключениях».")
    elif data.get("sync_apps") and not can_enable_incy(data):
        lines.append("На странице доступны не все приложения профилей. Проверьте приложения в «Подключениях».")
    return "\n".join(lines)


def applications(root, card):
    # Never skip the actions for a previously issued link.
    data = hub.request(root, "options", card["id"]) if card.get("shared") else {}
    rows = [r for r in card["profiles"] if configurable(r)]
    separate_rules = not data.get("card_page") and (data.get("sync_apps") or data.get("restrict_apps"))
    if (len(rows) == 1 and not rows[0].get("app_scope") and not card.get("router_capable")
            and not can_enable_incy(data) and not separate_rules):
        fresh(root, card)
        return policy(root, card, rows[0], back="К подключениям" if card.get("connections", {}).get("rows") else "К карточке")
    application_list(root, card, data, from_card=True)
    return ""


def reload_apps(root, card, *, options=True):
    current = hub.request(root, "show", card["id"])
    if card.get("client_id") and current.get("client_id") != card["client_id"]:
        raise ValueError("Карточка изменилась. Откройте её заново.")
    return current, hub.request(root, "options", card["id"]) if options else {}


def application_list(root, card, data, *, from_card=False):
    back = "К подключениям" if from_card and card.get("connections", {}).get("rows") else "К карточке" if from_card else "К странице"
    note, previous = "", ""
    while True:
        # A profile with every app disabled has no page options but must stay editable here.
        profiles = [r for r in card.get("profiles", []) if configurable(r)]
        rows = [r for r in profiles if r.get("app_scope") != "off"]
        suffix = {"az": " · только AntiZapret", "vpn": " · только полный VPN"}
        choices = [profile_label(card, r) + suffix.get(r.get("app_scope"), "") for r in rows]
        router = from_card and card.get("router_capable") and not card.get("router_disabled")
        hint = ["Запреты действуют и на старые ссылки." if profiles or router else "Нет профилей с настройками приложений."]
        disabled = [profile_label(card, r) for r in profiles if r.get("app_scope") == "off"]
        if from_card and card.get("router_disabled"):
            disabled.append("Роутер")
        if disabled:
            hint.append("Выключено в «Подключениях» · " + ", ".join(disabled))
        current = grants(data) if data else []
        selected = data.get("sync_selection") or current
        actions = []
        if from_card and can_enable_incy(data) and current:
            choices.append(ADD_AWG_INCY)
            actions.append(":incy")
        if data.get("proxy_unavailable"):
            hint.append(PROXY_UNAVAILABLE)
        elif not data.get("card_page"):
            if data.get("sync_apps") and selected:
                choices.append("Обновить права ссылки")
                actions.append(":both")
                hint.append("Обновление прав откроет по ссылке все разрешённые приложения.")
            for app in data.get("restrict_apps", ()):
                choices.append("AWG по ссылке · только " + APPS[app])
                actions.append(":only-" + app)
        if router:
            choices.append("Роутер")
            hint.append("Файлы для роутеров · " + ("разрешены" if card.get("router_files", True) else "запрещены"))
        if note:
            hint.append(note)
        # A saved change can reorder profiles or remove the shortcut entirely.
        targets = [row["ref"] for row in rows] + actions + ([":router"] if router else [])
        default = targets.index(previous) + 1 if previous in targets else (0 if previous else 1)
        pos = ui.choose("Приложения · " + card["name"], choices, "\n".join(hint), back, default=default)
        if not pos:
            return card, data
        previous = targets[pos-1]
        if router and pos == len(choices):
            note = router_policy(root, card)
        elif pos > len(rows):
            suffix = actions[pos-len(rows)-1]
            targets = selected if suffix == ":both" else current
            note = publish(root, card, data, targets, ",".join(targets) + suffix, sync=True)
        else:
            fresh(root, card)
            note = policy(root, card, rows[pos-1], back="К приложениям")
        if note:
            card, data = reload_apps(root, card, options=bool(data))


def router_policy(root, card):
    title = "Роутер · " + card["name"]
    state = hub.request(root, "router-policy", card["id"])
    options = state["router_options"]
    allowed = state["router_files"]
    draft = set(state["router_selected"])
    pos = 1
    while True:
        rows = [("✓  " if allowed else "·  ") + "Файлы для роутеров"]
        hint = ["Обычные .conf и .ovpn настраиваются отдельно."]
        if allowed:
            rows.extend(("✓  " if key in draft else "·  ") + ui.clean(label) for key, label in options.items())
            hint.append("Совместимые профили появятся в «Платформа → Роутер».")
            if options:
                hint.append("Отметьте отдельные ключи устройств, которые можно выдать по ссылке.")
        elif draft:
            hint.append("Сохранение запрета снимет отметки с отдельных ключей.")
        rows.append("Сохранить")
        pos = ui.choose(title, rows, "\n".join(hint), "К приложениям", default=pos)
        if not pos:
            return ""
        if pos == len(rows):
            break
        if pos == 1:
            allowed = not allowed
        else:
            draft.symmetric_difference_update([list(options)[pos-2]])
    selected = [k for k in options if k in draft] if allowed else []
    if allowed == state["router_files"] and set(selected) == set(state["router_selected"]):
        return "Без изменений."
    arg = ("on" if allowed else "off") + (":" + ",".join(selected) if selected else "")
    plan = hub.request(root, "router-policy", card["id"], arg)
    lines = ["Файлы для роутеров · " + ("разрешены" if plan["router_files"] else "запрещены"),
             "Отдельные ключи · " + (", ".join(ui.clean(label) for label in plan["labels"]) or "нет"),
             "Обычные .conf и .ovpn сохранят свои права."]
    if plan["shared"]:
        lines.append("Изменения увидят все, у кого есть ссылка на страницу подключения." if plan["follows_card"] else
                     "Запреты вступят в силу сразу. Для новых ключей синхронизируйте страницу с карточкой.")
    saved = apply(root, card, "router-policy", arg, title, lines, plan)
    return "Права роутеров сохранены." if saved else ""


def unavailable_page(data):
    choices = {"revoke": "Отозвать ссылку"} if data["shared"] else {}
    summary = [ui.clean(label) for label in data.get("summary", ())] if data["shared"] else []
    return choices, "\n".join([*summary, PROXY_UNAVAILABLE])


def card_page_menu(data):
    if data.get("proxy_unavailable"):
        return unavailable_page(data)
    choices = {}
    preview = page_summary(data)
    if data["shared"] and data.get("summary", True):
        choices["link"] = "Ссылка и QR"
    if not data["shared"] and data["card_ready"]:
        choices["create"] = "Создать страницу"
    if data["shared"] and data["needs_sync"] and data["card_ready"]:
        choices["sync"] = "Применить настройки клиента"
    if data["shared"]:
        if data["card_ready"]:
            choices["replace"] = "Заменить ссылку"
        choices["revoke"] = "Отозвать ссылку"
    if not data["card_ready"] and not data.get("blocked_reason"):
        preview += "\nПроверьте доступ, сроки и настройки приложений в «Подключениях»."
    elif data["card_ready"] and not data["shared"]:
        preview += "\nСтраница получит подключения и приложения из карточки клиента."
    return choices, preview


def legacy_page_menu(card, data):
    if data.get("proxy_unavailable"):
        return unavailable_page(data)
    choices = {}
    if data["shared"] and data.get("summary", True):
        choices["link"] = "Ссылка и QR"
    if data["options"]:
        choices["edit"] = "Изменить подключения" if data["shared"] else "Создать страницу"
    if data["shared"]:
        choices["revoke"] = "Отозвать ссылку"
    card_apps = card.get("router_capable") or ("connections" in card and any(configurable(row) for row in card.get("profiles", ())))
    if not card_apps:
        if data.get("configurable", True) or data.get("sync_apps") or data.get("restrict_apps"):
            choices["apps"] = "Приложения"
        if can_enable_incy(data) and grants(data):
            choices["incy"] = ADD_AWG_INCY
    preview = page_summary(data, card_apps=card_apps)
    if not data["options"]:
        preview += ("\nПроверьте доступ, сроки и настройки приложений в «Подключениях»." if card_apps
                    else "\nПроверьте доступ, сроки и права приложений в профилях.")
    return choices, preview


def page(root, card, *, back="К карточке"):
    from az_console_files import link
    key, name = card["id"], card["name"]
    data = hub.request(root, "options", key)
    if (not data.get("proxy_unavailable") and not data.get("card_page") and not data.get("retain_grants")
            and not data["shared"] and data["options"]):
        return edit_page(root, card, data)
    note, previous = "", ""
    while True:
        choices, preview = card_page_menu(data) if data.get("card_page") else legacy_page_menu(card, data)
        if note:
            preview += "\n" + note
        default = 0 if not choices or next(iter(choices)) in ("replace", "revoke") else 1
        if previous in ("apps", "incy"):
            default = list(choices).index(previous) + 1 if previous in choices else 0
        pos = ui.choose("Страница подключения · " + name, list(choices.values()), preview, back, default=default)
        if not pos:
            return ""
        previous = action = list(choices)[pos-1]
        note = ""
        if action == "apps":
            card, data = application_list(root, card, data)
        elif action == "incy":
            selected = grants(data)
            note = publish(root, card, data, selected, ",".join(selected) + ":incy", sync=True)
            if note:
                card, data = reload_apps(root, card)
        elif action == "link":
            with ui.az_audit.console(root, "link", key):
                address = hub.request(root, "link", key)["url"]
                fresh(root, card)
            link(root, name, address)
        elif action == "revoke":
            lines = ["Старая страница и ссылки на её файлы перестанут работать.",
                     "Выданные ключи и подписки сохранятся."]
            if apply(root, card, "unshare", "", name, lines):
                return "Ссылка отозвана."
        elif data.get("card_page"):
            result = publish_card(root, card, data, action)
            if result:
                return result
        else:
            result = edit_page(root, card, data)
            if result or not data.get("retain_grants"):
                return result


def edit_page(root, card, data):
    groups = data.get("vless_groups", [])
    hints = ["Отметьте, что получит клиент."]
    if groups:
        hints.append("VLESS · один вариант на профиль.")
    if len(data.get("awg_options", [])) > 1:
        hints.append("AWG · AntiZapret и полный VPN выбираются отдельно.")
    if data.get("hidden"):
        hints.append("Недоступные подключения не отмечены и будут исключены при сохранении.")
    selected = pick("Подключения · " + card["name"], data["options"], grants(data), "Проверить выбор",
                    "\n".join(hints), groups=groups)
    if selected is None:
        return ""
    if not selected:
        raise ValueError("Выберите хотя бы один профиль.")
    arg = ",".join(selected)
    if data.get("retain_grants"):
        arg += ":retain"
    elif awg := set(selected).intersection(data["awg_options"]):
        rules = [data["awg_allowed"].get(k, ("awg", "amnezia")) for k in awg]
        allowed = set.intersection(*(set(rule) for rule in rules))
        apps = [k for k in AWG if k == "both" or k in allowed]
        if len(apps) > 1 and any(len(rule) > 1 for rule in rules):
            old = data["awg_apps"]
            pos = ui.choose("Приложения AWG для этой ссылки", ["Все разрешённые"] + [AWG[k] for k in apps[1:]],
                            "Права профилей сохраняются. Только AmneziaVPN скрывает .conf и копии AWG для роутера.",
                            default=apps.index(old)+1 if old in apps else 1)
            if not pos:
                return ""
            arg += ":" + apps[pos-1]
    return publish(root, card, data, selected, arg)


def legacy_summary(data, selected, plan):
    lines = [ui.clean(label) for label in plan["labels"]]
    if plan["awg_apps"]:
        lines.append("AWG · " + ("Все разрешённые" if plan["awg_apps"] == "both" else AWG[plan["awg_apps"]]))
    incy_awg = set(selected).intersection(data.get("incy_awg", []))
    incy_vless = set(selected).intersection(data.get("incy_vless", []))
    if incy_awg and plan["awg_apps"] != "amnezia":
        lines.append("INCY · единая подписка VLESS и AWG." if incy_vless else "INCY · подписка AWG.")
    elif incy_vless:
        lines.append("INCY · подписка VLESS.")
    if incy_awg and plan["awg_apps"] == "amnezia":
        lines.append("При выборе только AmneziaVPN профили AWG не попадут в INCY.")
    if plan["profile_rules"]:
        lines.append("Для WG и AWG действуют ограничения приложений и скачивания.")
    return lines


def confirm_incy(root, card, arg, plan):
    changes = plan.get("enable_incy")
    if not isinstance(changes, list) or not can_enable_incy(plan):
        raise ValueError("Состав подписки изменился. Откройте страницу заново.")
    lines = ["В подписку INCY войдут профили AWG"]
    lines.extend("  • " + ui.clean(label) for label in changes)
    lines.extend(["Подписка содержит ключи подключения. Доступ получат все, у кого есть ссылка.",
                  "Права на AmneziaWG, .conf, QR и файлы для роутеров на странице и в /my не изменятся.",
                  "Ключи и адрес страницы останутся прежними."])
    saved = apply(root, card, "share-keep", arg, ADD_AWG_INCY + " · " + card["name"], lines,
                  dict(plan, confirm=plan["keep_confirm"]))
    return "AWG добавлен в подписку INCY. Адрес страницы сохранён." if saved else ""


def plan_lines(data, selected, plan):
    if "summary" in plan:
        lines = [ui.clean(label) for label in plan["summary"]]
        if plan.get("incy_hint"):
            lines.append(ui.clean(plan["incy_hint"]))
    else:
        lines = legacy_summary(data, selected, plan)
    if plan.get("description"):
        lines.append("Видимое описание · " + ui.clean(plan["description"]))
    return lines


def publish_card(root, card, data, action):
    from az_console_files import link
    name = card["name"]
    plan = hub.request(root, "share", card["id"], "card")
    if plan["replacing"] != data["shared"] or "summary" not in plan:
        raise ValueError("Страница изменилась. Откройте её заново.")
    lines = plan_lines(data, [], plan)
    lines.append("Страница будет обновляться вместе с подключениями и приложениями карточки.")
    keep = action == "sync"
    if plan.get("legacy_proxy"):
        lines.append("Прокси для Telegram останется на прежней странице." if keep else
                     "Прокси для Telegram по новому адресу доступен не будет.")
    if keep:
        if not plan.get("keep_confirm"):
            raise ValueError("Не удалось сохранить адрес страницы. Проверьте её заново.")
        plan = dict(plan, confirm=plan["keep_confirm"])
        lines.append("Адрес сохранится. Все, у кого есть ссылка, получат указанные права.")
        lines.append("Ссылки на исключённые файлы перестанут работать.")
    elif action == "replace":
        lines.append("Прежняя ссылка и ссылки на её файлы перестанут работать. Передайте клиенту новый адрес.")
    else:
        lines.append("Создать страницу с этими правами?")
    saved = apply(root, card, "share-keep" if keep else "share", "card", name, lines, plan)
    if not saved:
        return ""
    if keep:
        return "Страница синхронизирована. Адрес сохранён."
    link(root, name, saved["url"])
    return "Ссылка заменена." if action == "replace" else "Страница сохранена."


def publish(root, card, data, selected, arg, *, sync=False):
    from az_console_files import link
    name = card["name"]
    plan = hub.request(root, "share", card["id"], arg)
    if sync and not plan.get("keep_confirm"):
        raise ValueError("Не удалось сохранить адрес страницы. Проверьте её заново.")
    if sync and arg.endswith(":incy"):
        return confirm_incy(root, card, arg, plan)
    op = "share"
    lines = plan_lines(data, selected, plan)
    if sync:
        op = "share-keep"
        if ":only-" in arg:
            lines.append("Изменится только выдача AWG по этой ссылке. Права профилей и адрес сохранятся.")
        else:
            lines.append("Адрес сохранится. Права ссылки расширятся до прав профилей.")
        lines.append("Прежние ссылки на изменённые файлы могут перестать работать.")
    elif plan["keep_confirm"]:
        pos = ui.choose("Адрес страницы", ["Сохранить прежнюю ссылку", "Создать новую ссылку"],
                        "При сохранении адреса изменения увидят все, у кого есть ссылка.", default=0)
        if not pos:
            return ""
        if pos == 1:
            op = "share-keep"
    if op == "share-keep":
        plan = dict(plan, confirm=plan["keep_confirm"])
        lines.append("Все, у кого есть ссылка, получат выбранные профили.")
    elif plan["replacing"]:
        lines.append("Прежняя ссылка перестанет работать.")
    else:
        lines.append("Создать страницу с выбранными профилями?")
    result = apply(root, card, op, arg, name, lines, plan)
    if result:
        if sync:
            return "Права ссылки обновлены."
        link(root, name, result["url"])
        return "Страница сохранена."
    return ""


def vless(root, *args):
    result = subprocess.run([root / "usr/local/bin/az-vless", *args], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=120)
    if result.returncode:
        raise ValueError("VLESS не выполнил операцию. Проверьте доступ и откройте профиль заново.")
    if args[0] != "confirm":
        return json.loads(result.stdout)


def info(root, name):
    item = vless(root, "list", "--all").get(name)
    if not item:
        raise ValueError("Профиль VLESS недоступен.")
    return item


def names(items):
    return ", ".join(APPS[k] for k in items) or "нет"


def policy(root, card, row, *, back="К карточке"):
    if row.get("app_scope") == "off":
        raise ValueError("Профиль выключен в «Подключениях».")
    vl = row["source"] == "vless"
    key, ref, name = card["id"], row["ref"], row["name"]
    separate_key = False
    saved_key = None
    if vl:
        state = info(root, name)
        current, files = state["page_policy"]
        supported = VL
        if "page_amnezia" in state:
            saved_key = state["page_amnezia"]
            if type(saved_key) is not bool:
                raise ValueError("Проверьте права AmneziaVPN.")
        separate_key = saved_key is not None and state.get("native_apps") is True and state["hwid"] is False
        if separate_key:
            supported = (*VL, "amnezia")
            if saved_key:
                current = [*current, "amnezia"]
    else:
        state = hub.request(root, "wg-policy", key, ref)
        supported, current, files = state["supported"], state["apps"], state["conf"]
        if not supported:
            raise ValueError("Нет готовых файлов для этого профиля.")
    label = "Скачивание JSON" if vl else "Скачивание .conf и QR"
    entries = {k: APPS[k] for k in supported}
    entries["files"] = label
    recommended = None
    hint = "Права клиента по ссылке и в /my. Администратор может сохранить файлы отдельно."
    if vl and state["hwid"]:
        hint += "\nПри HWID доступен только Happ без скачивания JSON."
        if state.get("native_apps"):
            hint += " AmneziaVPN недоступен."
    elif vl and state.get("native_apps"):
        recommended = "happ"
        entries["happ"] = "Happ и INCY"
        if separate_key:
            hint += "\nAmneziaVPN · отдельный ключ для импорта. Happ и скачивание JSON не требуются."
        else:
            missing = [key for key, ok in (("Happ", "happ" in current), ("«Скачивание JSON»", files)) if not ok]
            hint += ("\nСейчас AmneziaVPN скрыт. Включите " + " и ".join(missing) + "." if missing else
                     "\nСейчас AmneziaVPN доступен, пока включены Happ и скачивание JSON.")
    elif "incy" in supported:
        hint += "\nINCY получает ключ по подписке даже без .conf. Для AmneziaWG нужен файл .conf."
    if row["source"].partition("/")[0] in ("awg2", "awg3", "awg31") and "amnezia" in supported:
        recommended = tuple(a for a in ("amnezia", "incy") if a in supported)
    saved = current + (["files"] if files else [])
    hint += "\nСохранено · " + (", ".join(entries.get(k) or APPS[k] for k in current) or "нет")
    hint += " · " + label + (" разрешено" if files else " запрещено")
    if not vl and card.get("shared") and "published" in state:
        hint += "\nПо действующей ссылке · " + names(state["published"])
    title = name + " · " + row.get("label", "VLESS" if vl else "WG / AWG")
    selected = pick(title, entries, saved, "Сохранить", hint, recommended=recommended, back=back)
    if selected is None:
        return ""
    download = "files" in selected
    apps = [k for k in selected if k != "files"]
    if set(current).intersection(supported) == set(apps) and files == download:
        return "Без изменений."
    base_apps = [k for k in apps if k in VL] if vl else apps
    arg = ",".join(base_apps) + (":on" if download else ":off")
    lines = ["Приложения · " + (", ".join(entries[k] for k in apps) or "нет"),
             label + (" разрешено" if download else " запрещено")]
    if card.get("follows_card"):
        lines.append("Изменения увидят все, у кого есть ссылка на страницу подключения.")
    if vl:
        if not apps or (state["hwid"] and "happ" not in apps):
            raise ValueError("Оставьте Happ для HWID." if state["hwid"] else "Оставьте хотя бы одно приложение.")
        if download and not base_apps:
            raise ValueError("Для JSON выберите ещё одно приложение или отключите скачивание JSON.")
        if saved_key is not None:
            allow_key = "amnezia" in apps if separate_key else saved_key
            arg += ":amnezia=" + ("on" if allow_key else "off")
        nonce = vless(root, "prepare", "page-policy", name, "0", arg)
        latest = info(root, name)
        if any(latest.get(k) != state.get(k) for k in ("page_policy", "hwid", "native_apps", "page_amnezia")):
            raise ValueError("Права изменились. Откройте настройки заново.")
        fresh(root, card)
        if state.get("native_apps") and not separate_key:
            lines.append("AmneziaVPN · " + ("разрешён импорт по ключу" if download and "happ" in apps
                                             and not state["hwid"] else "скрыт"))
        lines.append("Прежние ссылки на исключённые форматы перестанут работать.")
        if not ui.approve(title, lines):
            return ""
        fresh(root, card)
        with ui.az_audit.console(root, "page-policy", key):
            vless(root, "confirm", nonce, "0")
    else:
        arg = ref + ":" + arg + (":v2" if "incy" in supported else "")
        plan = hub.request(root, "wg-policy", key, arg)
        lines.extend(["На текущей странице · " + names(plan["before"]), "После изменения · " + names(plan["after"])])
        if "incy" in apps and "incy" not in current:
            lines.append("Подписка INCY содержит ключ подключения.")
        if card.get("shared"):
            lines.append("Адрес страницы и ранее выданные ключи сохранятся.")
            if not plan.get("follows_card") and "incy" in apps and "incy" not in plan["after"]:
                lines.append("Для INCY по прежней ссылке выберите «Выдать доступ → Ссылка и QR-код → Применить настройки клиента».")
        if not apps or (not download and not {"amnezia", "incy"}.intersection(apps)):
            lines.append("Этот профиль станет недоступен на странице.")
        if not apply(root, card, "wg-policy", arg, title, lines, plan):
            return ""
    return "Права выдачи сохранены."
