"""Local component manager. Plans and confirmations use the installed AZ Hub bundle."""
import base64
import json
import os
from pathlib import Path
import stat
import subprocess
import time

import az_console as ui
import az_console_info as info
import az_mtproxyl as proxy

LABELS = {"awg2": "AmneziaWG 2.0", "awg31": "AmneziaWG 3.1", "vless": "VLESS",
          "page": "Страница подключения", "home": "Заглушка"}
STYLE = {"heading": "Заголовок", "tab": "Название вкладки", "accent": "Цвет", "icon": "Иконка"}
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def bundle(root):
    return root / ui.BASE.relative_to("/") / "components.pyz"


def call(root, op, **args):
    try:
        proc = subprocess.run(["/usr/bin/python3", "-IB", bundle(root)],
                              input=json.dumps(dict(args, op=op)), text=True, capture_output=True,
                              env={"PATH": PATH}, check=True, timeout=195)
        result = json.loads(proc.stdout)
        if not isinstance(result, dict):
            raise ValueError
    except (OSError, ValueError, subprocess.SubprocessError):
        raise ValueError("Нет ответа от установщика. Проверьте результат установки и версию инструментов.") from None
    if result.get("error"):
        raise ValueError(ui.clean(result["error"]))
    return result


def status(root):
    while True:
        result = call(root, "status")
        state = result["state"]
        text = {"running": "Выполняется", "ok": "Завершено", "error": "Ошибка", "idle": "Нет запусков"}[state]
        lines = [ui.paint(text, {"error":"31", "ok":"32"}.get(state, "33"))]
        if state != "idle":
            lines.extend(ui.clean(s) for s in result["message"].splitlines())
        if not ui.choose("Результат установки", ["Обновить"], "\n".join(lines)):
            return


def install(root, kind, existing_https):
    value = ""
    if kind not in ("home", "page") or not existing_https:
        prompt = {"home": "Домен сайта на HTTPS 443",
                  "page": "Домен и необязательный HTTPS-порт · по умолчанию 8443",
                  "vless": "Домен или IPv4 и порт REALITY · по умолчанию 443",
                  }.get(kind, "Домен или IPv4 · можно добавить два UDP-порта для AntiZapret и полного VPN")
        print("\n  " + LABELS[kind] + "\n  " + prompt)
        if kind == "vless" and not existing_https:
            print("  Для новых HTTPS-подписок добавьте порт третьим параметром, например vpn.example.org 443 8443")
        value = input("  Параметры через пробел · Enter для отмены › ").strip()
        if not value:
            return
    if kind == "vless":
        choice = ui.choose("Отзыв доступа VLESS", ["Штатная сборка", "Адресное отключение"],
                           "Штатная сборка запрещает новые подключения. Открытые потоки могут остаться.\n"
                           "Адресная завершает и потоки отозванного клиента. "
                           "Это предварительная версия, для сборки нужны время и место в /tmp.")
        if not choice:
            return
        if "--disconnect" in value.lower().split():
            raise ValueError("Укажите только адрес и порты. Сборка выбирается отдельно.")
        if choice == 2:
            value += " --disconnect"
    print("  Проверяю параметры установки…", flush=True)
    plan = call(root, "plan", kind=kind, value=value)
    lines = [ui.clean(s) for s in plan["text"].splitlines()]
    lines.append("При ошибке пакеты и выпущенный сертификат могут остаться.")
    issued = int(time.time())
    if ui.approve("План установки", lines):
        call(root, "start", issued=issued, kind=kind, value=plan["value"], digest=plan["digest"])
        status(root)


def icon(root, value):
    path = Path(value)
    if not path.is_absolute():
        raise ValueError("Укажите полный путь на сервере.")
    path = root / path.relative_to("/")
    if ".." in path.parts or path.resolve() != path or not path.is_file():
        raise ValueError("Нужен обычный файл без символических ссылок.")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Выберите файл изображения.")
        raw = stream.read(5*1024**2+1)
    if not 0 < len(raw) <= 5*1024**2:
        raise ValueError("Нужно изображение до 5 МБ.")
    return call(root, "icon", value=base64.b64encode(raw).decode("ascii"))["icon"]


def style_lines(settings):
    values = [settings["heading"] or "Из подписки", settings["tab"] or "Подключение VPN",
              settings["accent"] or "Стандартный", "Своя" if settings["icon"] else "Стандартная"]
    return [label + " · " + ui.clean(value) for label, value in zip(STYLE.values(), values)]


def style(root, home=False):
    pos, note = 1, ""
    title = "Заглушка" if home else "Оформление страницы"
    while True:
        old = call(root, "appearance")
        settings = old["settings"]
        if home:
            state = settings["public"]
            rows = ["Выключить" if state else "Включить"]
            lines = [ui.clean(old["root"]), "Включена" if state else "Выключена"]
            if not old["managed"]:
                lines.append("Для внешнего nginx требуется отдельно настроить корень сайта на 443.")
        else:
            rows = [*style_lines(settings), "Сбросить оформление"]
            lines = ["Изменения увидят все клиенты."]
        pos = ui.choose(title, rows, "\n".join(lines + [note]), default=pos)
        if not pos:
            return
        note = ""
        try:
            if home:
                key, value = "public", not state
            elif pos > len(STYLE):
                key, value = "reset", False
            else:
                key = list(STYLE)[pos-1]
                prompt = {"accent":"Цвет в формате #2563EB", "icon":"Путь к PNG, JPEG или WebP на сервере"}
                print("  " + prompt.get(key, STYLE[key]))
                value = input("  Новое значение · минус для сброса, Enter для отмены › ").strip()
                if not value:
                    continue
                if key == "icon" and value != "-":
                    value = icon(root, value)
            preview = call(root, "appearance", key=key, value=value)
            if old["revision"] != preview["revision"]:
                raise ValueError("Настройки изменились. Повторите выбор.")
            lines = [rows[0] + " заглушку на HTTPS 443?", ui.clean(old["root"])] if home else style_lines(preview["settings"])
            if home and not value:
                lines.append("Если порт 443 используется VLESS, он останется открыт.")
            if key == "reset":
                lines.append("Сбросится только оформление. Заглушка сохранится.")
            if ui.approve(title, lines):
                call(root, "appearance", key=key, value=value, revision=preview["revision"], apply=True)
                note = "Сохранено."
        except ui.ERRORS as exc:
            note = ui.paint(ui.message(exc), "31")


def support(root):
    note = ""
    while True:
        old = call(root, "appearance", key="support", value="")
        current = ui.clean(old["support"])
        rows = ["Изменить", "Убрать"] if current else ["Задать ссылку"]
        hint = ("Ссылка · " + (current or "не задана") + "\nОдна кнопка для всех клиентов сервера."
                "\nБез ссылки кнопка скрыта. Обращения в /my работают отдельно.")
        pos = ui.choose("Поддержка на странице подключения", rows, hint + "\n" + note)
        if not pos:
            return
        note = ""
        value = "-"
        if pos == 1:
            print("  Укажите публичный адрес. Не вводите ссылку подключения, приглашение или ключ.")
            value = input("  @username или HTTPS-ссылка · Enter для отмены › ").strip()
            if value in ("", "-"):
                continue
        try:
            plan = call(root, "appearance", key="support", value=value)
            if plan["revision"] != old["revision"]:
                raise ValueError("Настройки изменились. Откройте меню заново.")
            lines = ["Сейчас · " + (current or "не задана"),
                     "Новая ссылка · " + ui.clean(plan["support"]) if plan["support"] else "Кнопка будет скрыта.",
                     "Применить для всех клиентов сервера?"]
            if ui.approve("Поддержка", lines):
                with ui.az_audit.console(root, "appearance"):
                    call(root, "appearance", key="support", value=value, revision=plan["revision"], apply=True)
                note = "Сохранено. Обновите страницу в браузере."
        except ui.ERRORS as exc:
            note = ui.paint(ui.message(exc), "31")


def page(root):
    while True:
        state = call(root, "issuance")
        enabled = state["enabled"]
        pos = ui.choose(LABELS["page"], ["Оформление", "Поддержка",
                                        ("Отключить" if enabled else "Включить") + " новую выдачу"],
                        "Новая выдача " + ("включена" if enabled else "выключена") +
                        "\nДля выбора профилей откройте карточку клиента.")
        if not pos:
            return
        if pos == 1:
            style(root)
        elif pos == 2:
            support(root)
        elif ui.approve("Новая выдача", ["Выключить выдачу?" if enabled else "Включить выдачу?",
                                       "Ранее выданные ссылки и подписки сохранятся."]):
            call(root, "issuance", enabled=not enabled, revision=state["revision"])


def metadata(root, filename):
    path = root / "etc/az-hub" / filename
    if not path.exists():
        return {}
    if path.is_symlink() or not path.is_file():
        raise ValueError("Проверьте " + filename)
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict):
        raise ValueError("Проверьте " + filename)
    return data


def portal_installed(root):
    base = root / ui.BASE.relative_to("/")
    unit = root / "etc/systemd/system/awg-bot.service"
    if not ui.bot_installed(root):
        return False
    try:
        lines = unit.read_text().splitlines()
        return ("User=az-hub-bot" in lines and "Environment=AZ_HUB_BOT_ISOLATED=1" in lines
                and all(p.is_file() and not p.is_symlink() for p in
                        (base / "az_bot_clients.py", base / "bot/client_portal.py")))
    except (OSError, UnicodeError):
        return False


def portal_policy(root, op="settings", revision=""):
    if not portal_installed(root):
        raise ValueError("Проверьте установку изолированного Telegram-бота.")
    try:
        import az_bot_clients
        return az_bot_clients.console_settings(root, op, revision)
    except ImportError:
        raise ValueError("Обновите модули Telegram-бота.") from None
    except PermissionError:
        raise ValueError("Настройки или права изменились. Откройте клиентское меню заново.") from None


def portal(root):
    import az_approval

    note = ""
    while True:
        policy = portal_policy(root)
        enabled, intake = policy["enabled"], policy["intake"]
        missing = policy.get("approval_missing")
        rows = ["Выключить клиентское меню" if enabled else "Включить клиентское меню"]
        lines = [ui.paint("Включено" if enabled else "Выключено", "32" if enabled else "33"),
                 "В /my клиент видит только свои подтверждённые карточки."]
        if enabled:
            lines.append("Первый доступ без приглашения · " + ("включён" if intake else "выключен"))
            rows.append(("Закрыть" if intake else "Открыть") + " приём заявок на первый доступ")
            if missing is None:
                lines.append("Проверьте настройки через az-hub --approval status.")
            elif missing:
                rows.append("Настроить подтверждение через SSH")
                lines.append("Для важных действий из Telegram рекомендуем подтверждение через SSH.")
            else:
                lines.append("Подтверждение через SSH включено для всех категорий.")
        if note:
            lines.append(note)
        pos = ui.choose("Клиентское меню", rows, "\n".join(lines))
        if not pos:
            return
        if pos == 3 and enabled and missing:
            options = [("Добавить обновления и установку компонентов", "on")]
            if {"roles", "restore"}.intersection(missing):
                options = [("Добавить смену ролей и восстановление", "add-core"),
                           ("Включить все категории, включая обновления и установку компонентов", "on")]
            pick = ui.choose("Подтверждение через SSH", [name for name, _ in options],
                             "Понадобится консоль root. Действующие настройки защиты сохранятся.")
            if pick:
                name, mode = options[pick-1]
                if ui.approve(name + "?", ["Запросы подтверждения, открытые ранее, потребуется создать заново.",
                                          "Локальные команды и заявки клиентов останутся доступны."]):
                    az_approval.configure(root, mode)
                    note = "Подтверждение через SSH настроено."
            continue
        if pos == 1:
            op = "disable" if enabled else "enable"
            changes = [("Приглашения отменятся. Подтверждённые привязки сохранятся." if enabled else
                        "Приглашения выдаются в карточках клиентов в Telegram."),
                       "Работающий бот ненадолго перезапустится для обновления команд. VPN продолжат работать."]
            if not enabled and intake:
                changes.append("Возобновится приём заявок без приглашения.")
            if not enabled and missing:
                changes.append("После включения можно отдельно настроить подтверждение важных действий через SSH.")
        else:
            op = "intake-off" if intake else "intake-on"
            changes = [("Новые заявки без приглашения будут закрыты." if intake else
                        "Любой пользователь сможет запросить доступ в личном чате через /start."),
                       "Решение принимает администратор. Заявки привязанных клиентов доступны отдельно."]
        if not ui.approve(rows[pos-1] + "?", changes):
            continue
        portal_policy(root, op, policy["revision"])
        note = "Настройки сохранены."
        if pos == 1 and root == Path("/"):
            try:
                subprocess.run(["systemctl", "try-restart", "awg-bot.service"], timeout=35,
                               check=True, capture_output=True)
            except (OSError, subprocess.SubprocessError):
                note += " Проверьте awg-bot.service и обновите команды перезапуском бота."


def mtproxyl(root):
    def request(operation, *args):
        try:
            return operation(root, *args)
        except proxy.Refused as exc:
            raise ValueError(ui.clean(exc)) from None
        except ui.ERRORS:
            raise ValueError("Проверьте доступ и состояние MTProxyL.") from None

    current = request(proxy.status)
    note = ""
    while True:
        rows = ["Обновить статус"]
        if current["can_adopt"]:
            rows.insert(0, "Подключить к AZ Hub")
        elif current["state"] == "managed":
            rows.insert(0, "Selfmask · заглушка AZ Hub")
        lines = [ui.clean(line) for line in current["text"].splitlines()]
        if note:
            lines.append(note)
        pos = ui.choose("MTProxyL", rows, "\n".join(lines))
        if not pos:
            return
        note = ""
        if pos == 1 and current["state"] == "managed":
            import az_mt_selfmask
            try:
                request(az_mt_selfmask.console)
            except ValueError as exc:
                note = ui.paint(ui.message(exc), "31")
        elif pos == 1 and current["can_adopt"]:
            try:
                preview, stamp = request(proxy.plan)
                lines = [ui.clean(line) for line in preview["text"].splitlines()]
                if ui.approve("Подключить MTProxyL к AZ Hub?", lines):
                    current = request(proxy.adopt, stamp)
                    continue
            except ValueError as exc:
                note = ui.paint(ui.message(exc), "31")
        current = request(proxy.status)


def inventory(root, units):
    choices = ui.protocols(root)
    entries = {}
    if (root / "root/antizapret/doall.sh").is_file() or "AntiZapret" in units:
        entries["stock"] = "AntiZapret"
    if "ovpn" in choices or "OpenVPN" in units:
        entries["ovpn"] = "OpenVPN"
    if "vanilla" in choices or "WG / AWG 1.5" in units:
        entries["wg"] = "WG / AWG 1.5"
    for suffix in ("", "3", "31"):
        title = choices.get("antizapret"+suffix) or choices.get("vpn"+suffix)
        if title:
            entries["awg"+(suffix or "2")] = title.split(" · ")[0].replace("AmneziaWG", "AWG")
    if "vless" in choices or "VLESS" in units:
        entries["vless"] = "VLESS"
    if proxy.present(root):
        entries["mtproxyl"] = "MTProxyL"
    if (root / ui.BASE.relative_to("/") / "az_calls.py").is_file():
        entries["whatsapp"] = "Звонки WhatsApp"
    if (root / ui.BASE.relative_to("/") / "az_ingress.py").is_file():
        import az_ingress
        entries["ingress"] = az_ingress.TITLE
    page_config = metadata(root, "page.json")
    appearance = metadata(root, "appearance.json")
    if page_config.get("base"):
        entries["page"] = LABELS["page"]
    if appearance.get("site") or appearance.get("public"):
        entries["home"] = LABELS["home"]
    if portal_installed(root):
        entries["portal"] = "Клиентское меню"
    for name in units:
        if name not in entries.values():
            entries["unit:"+name] = name
    if bundle(root).is_file():
        for key, name in LABELS.items():
            if key not in entries and name.replace("AmneziaWG", "AWG") not in entries.values():
                entries["add:"+key] = "+ Установить · " + name
        entries["status"] = "Результат установки"
    if units:
        entries["services"] = "Состояние служб"
    entries["refresh"] = "Обновить"
    return entries, page_config, appearance


def services(name, rows):
    lines = []
    for unit, state in rows:
        text, color = info.state([(unit, state)])
        lines.append(f"{ui.clean(unit)}\n  {ui.paint(text, color)}")
    ui.choose(name, [], "\n".join(lines) or "Нет сведений от systemd.")


def show(root):
    import az_console_protocols as protocols
    previous, note = "", ""
    while True:
        units = info.units(root)
        entries, policy, appearance = inventory(root, units)
        labels, colors = [], {}
        for op, name in entries.items():
            label = name
            if op in ("home", "page"):
                on = appearance.get("public") if op == "home" else policy.get("enabled")
                label += " · " + ("включена" if on else "выключена")
                colors[len(labels)+1] = "32" if on else "33"
            if name in units:
                state, color = info.state(units[name])
                if op != "page" or color != "32":
                    colors[len(labels)+1] = color
                    label += " · " + state
            labels.append(label)
        hint = "Выберите компонент для настройки или просмотра служб."
        if not bundle(root).is_file():
            hint += "\nДля доустановки обновите инструменты AZ Hub."
        pos = ui.choose("Компоненты", labels, hint + ("\n" + note if note else ""),
                        default=list(entries).index(previous)+1 if previous in entries else 1, colors=colors)
        if not pos:
            return
        previous = op = list(entries)[pos-1]
        name = entries[op]
        note = ""
        try:
            if op == "refresh":
                continue
            if op == "services":
                while True:
                    k = ui.choose("Состояние служб", list(units))
                    if not k:
                        break
                    label = list(units)[k-1]
                    services(label, units[label])
            elif op == "status":
                status(root)
            elif op.startswith("add:"):
                install(root, op[4:], bool(policy.get("base") or (root / "etc/az-subscription/base").is_file()))
            elif op == "page" and bundle(root).is_file():
                page(root)
            elif op == "home" and bundle(root).is_file():
                style(root, home=True)
            elif op == "stock":
                protocols.stock(root)
            elif op == "portal":
                portal(root)
            elif op == "mtproxyl":
                mtproxyl(root)
            elif op == "ingress":
                import az_ingress
                az_ingress.console(root)
            elif op == "whatsapp":
                import az_calls
                try:
                    az_calls.console(root)
                except az_calls.Refused as exc:
                    note = ui.paint(str(exc), "31")
            elif op == "ovpn":
                protocols.openvpn(root)
            elif op.startswith("awg"):
                protocols.awg(root, op, name)
            elif op == "vless" and (root / "usr/local/bin/az-vless").is_file():
                protocols.vless(root)
            else:
                services(name, units.get(name, []))
        except ui.ERRORS as exc:
            note = ui.paint(ui.message(exc), "31")
