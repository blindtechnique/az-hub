"""Client-facing grants. Use the same plans, revisions and policy checks as Telegram."""
import json
import subprocess

import az_clients as hub
import az_console as ui
import az_share as share
from az_console_card import apply, fresh, profile_label

APPS = {"wg": "WireGuard", "awg": "AmneziaWG", "amnezia": "AmneziaVPN",
        "happ": "Happ", "v2rayng": "v2rayNG", "singbox": "sing-box", "incy": "INCY"}
AWG = {"both": "Оба приложения", "awg": "AmneziaWG", "amnezia": "AmneziaVPN"}
VL = ("happ", "v2rayng", "singbox")


def enabled(root):
    try:
        config = share.preferences(root)
        return bool(config.get("enabled") and config.get("base"))
    except share.ERRORS:
        return False


def pick(title, entries, selected, submit, hint="", *, groups=(), recommended=None):
    """Local draft. Back discards all check marks."""
    pos = 1
    draft = set(selected)
    keys = list(entries)
    while True:
        rows = [("✓  " if k in draft else "·  ") + label for k, label in entries.items()]
        rows.append(submit)
        details = hint
        if recommended and draft != {recommended}:
            rows.append("Рекомендуемые · " + entries[recommended])
            details += "\nНабор «Рекомендуемые» снимет в черновике остальные отметки, включая скачивание."
        pos = ui.choose(title, rows, details, default=pos)
        if not pos:
            return None
        if pos == len(keys) + 1:
            return [k for k in keys if k in draft]
        if recommended and pos == len(keys) + 2:
            draft = {recommended}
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


def page_summary(data):
    if not data["shared"]:
        return "Страница ещё не создана."
    rows = data.get("summary")
    if rows is None:
        rows = data.get("visible")
    if rows is None:
        rows = data["current"]
    lines = [ui.clean(label) for label in rows] or ["Сейчас на странице нет доступных подключений."]
    if data.get("incy_hint"):
        lines.append(ui.clean(data["incy_hint"]))
    if data.get("sync_apps") and not data.get("enable_incy"):
        lines.append("На странице доступны не все приложения профилей. Права можно обновить в «Приложениях».")
    return "\n".join(lines)


def applications(root, card):
    # Never skip the actions for a previously issued link.
    data = hub.request(root, "options", card["id"]) if card.get("shared") else {}
    rows = [r for r in card["profiles"] if configurable(r)]
    if len(rows) == 1 and not any(data.get(k) for k in ("enable_incy", "sync_apps", "restrict_apps")):
        fresh(root, card)
        return policy(root, card, rows[0])
    application_list(root, card, data, from_card=True)
    return ""


def application_list(root, card, data, *, from_card=False):
    back = "К карточке" if from_card else "К странице"
    note = ""
    while True:
        # A profile with every app disabled has no page options but must stay editable here.
        rows = [r for r in card.get("profiles", []) if configurable(r)]
        choices = [profile_label(card, r) for r in rows]
        hint = ["Выберите профиль. Запреты действуют и на старые ссылки." if rows
                else "Нет профилей с настройками приложений."]
        current = grants(data) if data else []
        selected = data.get("sync_selection") or current
        actions = []
        if from_card and data.get("enable_incy") and current:
            choices.append("Подключить INCY")
            actions.append(":incy")
        if data.get("sync_apps") and selected:
            choices.append("Обновить права ссылки")
            actions.append(":both")
            hint.append("Обновление прав откроет по ссылке все разрешённые приложения.")
        for app in data.get("restrict_apps", ()):
            choices.append("AWG по ссылке · только " + APPS[app])
            actions.append(":only-" + app)
        if note:
            hint.append(note)
        pos = ui.choose("Приложения · " + card["name"], choices, "\n".join(hint), back)
        if not pos:
            return card, data
        if pos > len(rows):
            suffix = actions[pos-len(rows)-1]
            targets = selected if suffix == ":both" else current
            note = publish(root, card, data, targets, ",".join(targets) + suffix, sync=True)
        else:
            fresh(root, card)
            note = policy(root, card, rows[pos-1])
        if note:
            card = hub.request(root, "show", card["id"])
            if data:
                data = hub.request(root, "options", card["id"])


def page(root, card, *, back="К карточке"):
    from az_console_files import link
    key, name = card["id"], card["name"]
    data = hub.request(root, "options", key)
    if not data.get("retain_grants") and not data["shared"] and data["options"]:
        return edit_page(root, card, data)
    while True:
        choices = {}
        if data["shared"] and data.get("summary", True):
            choices["link"] = "Ссылка и QR"
        if data["options"]:
            choices["edit"] = "Изменить подключения" if data["shared"] else "Создать страницу"
        if data["shared"]:
            choices["revoke"] = "Отозвать ссылку"
        if data.get("configurable", True) or data.get("sync_apps") or data.get("restrict_apps"):
            choices["apps"] = "Приложения"
        selected = grants(data)
        if data.get("enable_incy") and selected:
            choices["incy"] = "Подключить INCY"
        preview = page_summary(data)
        if not data["options"]:
            preview += "\nПроверьте доступ, сроки и права приложений в профилях."
        pos = ui.choose("Страница подключения · " + name, list(choices.values()), preview, back,
                        default=0 if next(iter(choices), None) == "revoke" else 1)
        if not pos:
            return ""
        action = list(choices)[pos-1]
        if action == "apps":
            card, data = application_list(root, card, data)
        elif action == "incy":
            result = publish(root, card, data, selected, ",".join(selected) + ":incy", sync=True)
            if result:
                return result
        elif action == "link":
            address = hub.request(root, "link", key)["url"]
            fresh(root, card)
            link(root, name, address)
        elif action == "revoke":
            lines = ["Старая страница и ссылки на её файлы перестанут работать.",
                     "Выданные ключи и подписки сохранятся."]
            if apply(root, card, "unshare", "", name, lines):
                return "Ссылка отозвана."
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
    if not isinstance(changes, list) or not changes:
        raise ValueError("Состав подписки изменился. Откройте страницу заново.")
    lines = ["В INCY появится единая подписка VLESS и AWG.",
             "В профилях и по прежней ссылке откроются AmneziaWG, скачивание .conf и QR."]
    lines.extend("  • " + ui.clean(label) for label in changes)
    lines.extend(["Доступ получат все, у кого есть ссылка, включая совместимые файлы для роутеров.",
                  "Если скачивание в /my уже разрешено, клиент сможет получить файлы и там.",
                  "Ключи и адрес страницы останутся прежними."])
    saved = apply(root, card, "share-keep", arg, "Подключить INCY · " + card["name"], lines,
                  dict(plan, confirm=plan["keep_confirm"]))
    return "INCY подключён. Адрес страницы сохранён." if saved else ""


def publish(root, card, data, selected, arg, *, sync=False):
    from az_console_files import link
    name = card["name"]
    plan = hub.request(root, "share", card["id"], arg)
    if sync and not plan.get("keep_confirm"):
        raise ValueError("Не удалось сохранить адрес страницы. Проверьте её заново.")
    if sync and arg.endswith(":incy"):
        return confirm_incy(root, card, arg, plan)
    op = "share"
    if "summary" in plan:
        lines = [ui.clean(label) for label in plan["summary"]]
        if plan.get("incy_hint"):
            lines.append(ui.clean(plan["incy_hint"]))
    else:
        lines = legacy_summary(data, selected, plan)
    if plan.get("description"):
        lines.append("Видимое описание · " + ui.clean(plan["description"]))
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


def policy(root, card, row):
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
    elif "awg" in supported:
        hint += "\nДля INCY нужны AmneziaWG и скачивание .conf."
    if row["source"].partition("/")[0] in ("awg2", "awg3", "awg31") and "amnezia" in supported:
        recommended = "amnezia"
    saved = current + (["files"] if files else [])
    hint += "\nСохранено · " + (", ".join(entries.get(k) or APPS[k] for k in current) or "нет")
    hint += " · " + label + (" разрешено" if files else " запрещено")
    if not vl and card.get("shared") and "published" in state:
        hint += "\nПо действующей ссылке · " + names(state["published"])
    title = name + " · " + row.get("label", "VLESS" if vl else "WG / AWG")
    selected = pick(title, entries, saved, "Сохранить", hint, recommended=recommended)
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
        vless(root, "confirm", nonce, "0")
    else:
        arg = ref + ":" + arg
        plan = hub.request(root, "wg-policy", key, arg)
        if not download:
            lines.append("Без .conf и QR возможен только импорт в AmneziaVPN.")
        lines.extend(["На текущей странице · " + names(plan["before"]), "После изменения · " + names(plan["after"])])
        if card.get("shared"):
            lines.append("Адрес страницы и ранее выданные ключи сохранятся.")
        if not apps or (not download and "amnezia" not in apps):
            lines.append("Этот профиль станет недоступен на странице.")
        if not apply(root, card, "wg-policy", arg, title, lines, plan):
            return ""
    return "Права выдачи сохранены."
