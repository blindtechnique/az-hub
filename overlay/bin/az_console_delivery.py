"""Client-facing grants. Use the same plans, revisions and policy checks as Telegram."""
import json
import subprocess

import az_clients as hub
import az_console as ui
import az_share as share
from az_console_card import apply, fresh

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


def pick(title, entries, selected, submit, hint=""):
    """Local draft. Back discards all check marks."""
    pos = 1
    draft = set(selected)
    keys = list(entries)
    while True:
        rows = [("✓  " if k in draft else "·  ") + label for k, label in entries.items()]
        pos = ui.choose(title, rows + [submit], hint, default=pos)
        if not pos:
            return None
        if pos > len(keys):
            return [k for k in keys if k in draft]
        draft.symmetric_difference_update([keys[pos-1]])


def page(root, card):
    from az_console_files import link
    key, name = card["id"], card["name"]
    data = hub.request(root, "options", key)
    if data["shared"]:
        choices = ["Ссылка и QR", "Выбрать протоколы для страницы", "Отозвать ссылку"]
        pos = ui.choose("Страница · " + name, choices, "\n".join(map(ui.clean, data["current"])))
        if not pos:
            return ""
        if pos == 1:
            address = hub.request(root, "link", key)["url"]
            fresh(root, card)
            link(root, name, address)
            return ""
        if pos == 3:
            lines = ["Старая страница и ссылки на её файлы перестанут работать.",
                     "Выданные ключи и подписки сохранятся."]
            return "Ссылка отозвана." if apply(root, card, "unshare", "", name, lines) else ""
    if not data["options"]:
        raise ValueError("Нет готовых профилей для общей страницы. Проверьте доступ и настройки страницы.")
    # Labels can coincide. Never infer a grant from the display name.
    selected = pick("Протоколы · " + name, data["options"], [], "Проверить выбор",
                    "Отметьте весь состав страницы. Для VLESS выберите один вариант на профиль.")
    if selected is None:
        return ""
    if not selected:
        raise ValueError("Выберите хотя бы один профиль.")
    arg = ",".join(selected)
    awg = set(selected).intersection(data["awg_options"])
    if awg:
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
    plan = hub.request(root, "share", key, arg)
    op = "share"
    lines = [ui.clean(label) for label in plan["labels"]]
    if plan["awg_apps"]:
        lines.append("AWG · " + ("Все разрешённые" if plan["awg_apps"] == "both" else AWG[plan["awg_apps"]]))
    if plan["profile_rules"]:
        lines.append("Для WG и AWG действуют ограничения приложений и скачивания.")
    if plan["description"]:
        lines.append("Видимое описание · " + ui.clean(plan["description"]))
    if plan["keep_confirm"]:
        pos = ui.choose("Адрес страницы", ["Сохранить прежнюю ссылку", "Создать новую ссылку"],
                        "Если сохранить адрес, новый состав увидят все, у кого уже есть ссылка.", default=0)
        if not pos:
            return ""
        if pos == 1:
            op = "share-keep"
            plan = dict(plan, confirm=plan["keep_confirm"])
    if op == "share-keep":
        lines.append("Все обладатели прежней ссылки получат выбранные профили.")
    elif plan["replacing"]:
        lines.append("Прежняя ссылка перестанет работать.")
    else:
        lines.append("Создать страницу с выбранными профилями?")
    result = apply(root, card, op, arg, name, lines, plan)
    if result:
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
    if vl:
        state = info(root, name)
        current, files = state["page_policy"]
        supported = VL
    else:
        state = hub.request(root, "wg-policy", key, ref)
        supported, current, files = state["supported"], state["apps"], state["conf"]
        if not supported:
            raise ValueError("Нет готовых файлов для этого профиля.")
    label = "Скачивание JSON" if vl else "Скачивание .conf и QR"
    entries = {k: APPS[k] for k in supported}
    entries["files"] = label
    hint = "Права клиента по ссылке. Администратор сможет сохранить файлы отдельно."
    if vl and state["hwid"]:
        hint += "\nПри HWID доступен только Happ без скачивания JSON."
    elif vl and state.get("native_apps"):
        hint += "\nHapp разрешает подписку INCY. Для ключа AmneziaVPN также разрешите скачивание JSON."
    selected = pick(name, entries, current + (["files"] if files else []), "Сохранить", hint)
    if selected is None:
        return ""
    download = "files" in selected
    apps = [k for k in selected if k != "files"]
    if set(current) == set(apps) and files == download:
        return "Без изменений."
    arg = ",".join(apps) + (":on" if download else ":off")
    lines = ["Приложения · " + names(apps), label + (" разрешено" if download else " запрещено")]
    if vl:
        if not apps or (state["hwid"] and "happ" not in apps):
            raise ValueError("Оставьте Happ для HWID." if state["hwid"] else "Оставьте хотя бы одно приложение.")
        nonce = vless(root, "prepare", "page-policy", name, "0", arg)
        if info(root, name)["page_policy"] != state["page_policy"]:
            raise ValueError("Права изменились. Откройте настройки заново.")
        fresh(root, card)
        lines.append("Прежние ссылки на исключённые форматы перестанут работать.")
        if not ui.approve(name, lines):
            return ""
        vless(root, "confirm", nonce, "0")
    else:
        arg = ref + ":" + arg
        plan = hub.request(root, "wg-policy", key, arg)
        if not download:
            lines.append("Без .conf и QR возможен только импорт в AmneziaVPN.")
        lines.extend(["На текущей странице · " + names(plan["before"]), "После изменения · " + names(plan["after"])])
        if not apps or (not download and "amnezia" not in apps):
            lines.append("Этот профиль станет недоступен на странице.")
        if not apply(root, card, "wg-policy", arg, name, lines, plan):
            return ""
    return "Права выдачи сохранены."
