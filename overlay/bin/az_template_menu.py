"""Shared, credential-free template editor for the interactive console and Telegram."""
from pathlib import Path
import re
import time

import az_templates as t
from az_templates import Data, check
import az_template_issue as issuance

PROMPTS = {
    "name": "Имя нового клиента, например ivan",
    "title": "Название нового шаблона, до 40 символов",
    "days": "Срок в днях, 0 — бессрочно",
    "quota": "Общая квота в ГБ, 0 — без квоты",
    "speed": "Скорость в Мбит/с, например 20 или 20/5, 0 — без ограничения",
}
PAGE = 8


def flag(value: bool) -> str:
    return "✅ " if value else "▫️ "


def screen(root: Path, data: Data, action: str, value: str | None = None, *,
           manager: bool = True, request: bool = False) -> Data:
    import az_console
    items = t.saved(root)
    catalog = {**t.BUILTINS, **items}
    rows: list[list[str]] = []
    check(type(action) is str and type(data) is dict and type(request) is bool)
    check(value is None or (type(value) is str and action in PROMPTS and len(value) <= 64))
    if re.fullmatch("list[0-9]?", action):
        page = int(action[4:] or 0)
        start = page * PAGE
        check(start < len(catalog), t.STALE)
        for key in list(catalog)[start:start + PAGE]:
            rows.append([catalog[key]["title"], "pick." + key])
        if start:
            rows.append(["Предыдущие", "list" + str(page - 1)])
        if len(catalog) > start + PAGE:
            rows.append(["Следующие", "list" + str(page + 1)])
        return dict(draft={}, rows=rows, back="", text="Шаблоны подключений\nВыберите основу. Настройки можно изменить до создания.")
    if action.startswith("pick."):
        key = action[5:]
        check(key in catalog, t.STALE)
        data = t.draft(key, catalog[key])
        action = "show"
    else:
        # A rejected value must not corrupt the current console draft in memory.
        data = t.unpack(t.packed(data))
    spec = t.resolve(items, data, editing=True)
    source = data["source"]
    modes = spec["modes"]
    home = "list" + str(list(catalog).index(source) // PAGE)
    if action in PROMPTS and value is None:
        return dict(draft=data, rows=[], text=PROMPTS[action], back="show", prompt=action)
    if action in ("name", "use", "replace", "title", "delete"):
        if action == "delete":
            check(manager and source in items)
            return dict(op="template-delete", arg=t.packed(dict(draft=t.draft(source, items[source]), title="")))
        t.validate(spec)
        if action in ("title", "replace"):
            check(manager)
            if action == "title":
                t.valid_title(value or "")
            else:
                check(source in items)
            return dict(op="template-save", arg=t.packed(dict(draft=data, title=value or "")))
        if action == "use" and not request:
            return dict(draft=data, rows=[], text=PROMPTS["name"], back="show", prompt="name")
        return dict(op="template-new", arg=t.packed(dict(name=value or "", draft=data)))
    if action == "days":
        check(value and re.fullmatch("[0-9]{1,5}", value), "Введите число дней от 0 до 36500.")
        spec["days"] = int(value or 0)
        if not spec["days"]:
            spec["temporary"] = False
        action = "limits"
    elif action in ("speed", "quota"):
        spec[action] = value
        action = "limits"
    elif action in ("mobile", "temporary", "router", "proxy"):
        spec[action] = not spec[action]
        action = {"router": "apps", "temporary": "limits"}.get(action, "show")
    elif action.startswith("mode."):
        _, proto, mode = action.split(".")
        check(proto in t.PROTOCOLS and mode in ("az", "vpn"))
        flags = {s for s in ("az", "vpn") if modes.get(proto) in (s, "both")} ^ {mode}
        if flags:
            modes[proto] = "both" if len(flags) == 2 else flags.pop()
        else:
            modes.pop(proto, None)
        action = "modes"
    elif action.startswith("app."):
        _, family, app = action.split(".")
        check(family in t.APPS and app in t.APPS[family])
        chosen = set(spec[family]) ^ {app}
        spec[family] = [a for a in t.APPS[family] if a in chosen]
        action = "apps"
    else:
        check(action in ("show", "apps", "modes", "limits"))
    t.validate(spec, editing=True)
    options = az_console.protocols(root)
    _, missing = issuance.services(options, spec)
    text = t.describe(spec)
    if missing:
        text += "\nНет на сервере · " + ", ".join(missing)
    result: Data = dict(text=text, draft=data, rows=rows, back="show")
    if action == "modes":
        for key, label in t.PROTOCOLS.items():
            for mode in ("az", "vpn"):
                selected = modes.get(key) in (mode, "both")
                _, unavailable = issuance.services(options, dict(modes={key: mode}))
                if selected or not unavailable:
                    rows.append([flag(selected) + label + (" · AZ" if mode == "az" else " · VPN"),
                                 "mode." + key + "." + mode])
        result["paired"] = True
    elif action == "apps":
        for family, apps in t.APPS.items():
            if t.enabled(spec, family):
                for app, label in apps.items():
                    rows.append([flag(app in spec[family]) + family.upper() + " · " + label, "app." + family + "." + app])
        rows.append([flag(spec["router"]) + "Файлы для роутера", "router"])
    elif action == "limits":
        rows.extend([["Срок", "days"], ["Квота", "quota"], ["Скорость", "speed"]])
        if spec["days"]:
            rows.append([flag(spec["temporary"]) + "Автоудаление через 3 дня после срока", "temporary"])
    else:
        result["back"] = home
        if modes and not missing:
            rows.append(["Проверить выдачу" if request else "Создать клиента", "use"])
        rows.extend([["Подключения", "modes"], ["Приложения и файлы", "apps"], ["Срок и лимиты", "limits"]])
        if t.enabled(spec, "awg"):
            rows.append([flag(spec["mobile"]) + "Мобильный MTU", "mobile"])
        if manager:
            rows.append([flag(spec["proxy"]) + "Предложить MTProxyL", "proxy"])
            if source in items and spec != items[source]:
                rows.append(["Сохранить изменения", "replace"])
            rows.append(["Сохранить как…", "title"])
            if source in items:
                rows.append(["Удалить шаблон", "delete"])
    return result


def view(root: Path, raw: str, manager: bool) -> Data:
    body = t.unpack(raw)
    check(body.keys() == {"draft", "action", "value", "request"})
    return screen(root, body["draft"], body["action"], body["value"], manager=manager, request=body["request"])


def console(root: Path, *, request: Data | None = None, name: str = "") -> str | None:
    import az_audit
    from az_console import choose, confirm
    data: Data = {}
    action = "list"
    value = None
    warning = ""
    while action:
        try:
            if name and not request and action == "use":
                action, value = "name", name
            current = screen(root, data, action, value, request=bool(request))
        except t.Error as exc:
            if not data or action == "show" or str(exc) == t.STALE:
                raise
            warning = str(exc)
            action, value = "show", None
            continue
        value = None
        if current.get("op"):
            op, arg = current["op"], current["arg"]
            if request and op == "template-new":
                import az_bot_decisions
                key = az_bot_decisions.console(root, request, data, confirm)
                if key:
                    return finish(root, key, data)
                action = "show"
                continue
            try:
                preview, token = (issuance.create(root, arg, "", None) if op == "template-new"
                                  else t.edit(root, op, arg, "", None))
            except t.Error as exc:
                if str(exc) == t.STALE:
                    raise
                warning = str(exc)
                action = "show"
                continue
            deadline = time.monotonic() + 120
            if not confirm("Проверьте параметры", preview["text"]):
                action = "show"
                continue
            check(time.monotonic() < deadline, "Время подтверждения истекло. Откройте шаблон заново.")
            with az_audit.console(root, op) as event:
                saved = (issuance.create(root, arg, token, lambda: None) if op == "template-new"
                         else t.edit(root, op, arg, token, lambda: None))
                if op == "template-new":
                    event.bind(saved["id"])
            if op == "template-new":
                return finish(root, str(saved["id"]), data)
            action = "list" if op == "template-delete" else "pick." + saved["id"]
            continue
        data = current["draft"]
        if current.get("prompt"):
            value = input("  " + current["text"] + " › ").strip()
            action = current["prompt"] if value else current["back"]
            value = value or None
            continue
        title, _, hint = current["text"].partition("\n")
        if warning:
            hint, warning = warning + "\n\n" + hint, ""
        rows = current["rows"]
        if name and not request:
            hint = "Клиент · " + name + "\n" + hint
            if not current["back"]:
                rows.extend([["Один протокол · бессрочно", "permanent"], ["Один протокол · на время", "temporary"]])
        index = choose(title, [label for label, _ in rows], hint)
        action = rows[index - 1][1] if index else current["back"]
        if name and not request and action in ("permanent", "temporary"):
            from az_console import manual_create
            return manual_create(root, name, temporary=action == "temporary")
    return None


def finish(root: Path, key: str, data: Data) -> str:
    if data["spec"]["proxy"]:
        import az_mt_users
        import az_console
        if az_mt_users.available(root) and az_console.choose("Карточка создана", ["Перейти к MTProxyL"],
                                                            exit_text="Открыть карточку", default=0):
            import az_console_card
            import az_clients
            az_console_card.mtproxyl(root, az_clients.request(root, "show", key))
    return key
