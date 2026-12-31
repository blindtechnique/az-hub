"""Console controls for installed protocols. Keep the existing command interfaces."""
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import az_console as ui
from az_console_components import PATH

TRANSPORTS = {"tcp": "TCP REALITY", "xhttp": "XHTTP REALITY", "tls": "XHTTP TLS"}
SHARED = {"on": "Выдача на 443, сохранить прежние порты", "keep": "Раздельная выдача, сохранить 443",
          "only": "Только 443, закрыть прежние HTTPS-порты", "off": "Убрать HTTPS-выдачу с 443"}
SHARED_STATE = {"on": "Общий HTTPS 443 и прежние порты", "keep": "Раздельная выдача с поддержкой 443",
                "only": "Только HTTPS 443", "off": "Раздельные порты"}
FP = ("chrome", "firefox", "safari", "ios", "android", "edge")
ADMIN = "-1"  # Reserved for the local root console, outside Telegram user IDs.


def select(title, values, hint=""):
    pos = ui.choose(title, list(values.values()), hint)
    return list(values)[pos-1] if pos else None


def settings(root, *args):
    cmd = [root / "usr/local/bin/az-vless", "settings", *args]
    proc = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=180, env={"PATH": PATH})
    if proc.returncode:
        raise ValueError("VLESS отклонил изменение. Проверьте параметры, порты и актуальность плана.")
    return json.loads(proc.stdout)


def overview(s):
    ports = (s["port"], s["xhttp_port"], s["tls_port"])
    rows = [f'{s["host"]} · клиентов {s["clients"]}']
    rows.extend(f'{name} · {port or "выключен"}' + (" · основной" if k == s["primary"] else "")
                for (k,name),port in zip(TRANSPORTS.items(),ports))
    if s["port"] or s["xhttp_port"]:
        rows.append("SNI · " + s["sni"])
    if s["base"]:
        rows += [s["base"], SHARED_STATE[s["shared_443"]], f'{s["titles"]["az"]} · каждые {s["update_hours"]} ч']
    return [ui.clean(row) for row in rows]


def preview(root, title, args):
    plan = settings(root, *args, "--prepare", ADMIN)
    if not plan.get("nonce"):
        return "Изменений нет."
    lines = overview(plan) + [ui.clean(note) for note in plan["notes"]]
    if not ui.approve(title, lines):
        return ""
    return ui.clean(settings(root, "--confirm", plan["nonce"], "--admin", ADMIN)["result"])


def fields(s, group):
    if group == "inputs":
        result = {"primary": "Основной транспорт", "host": "Адрес сервера", "port": "Порт TCP REALITY",
                  "xhttp-port": "Порт XHTTP REALITY", "sni": "SNI REALITY"}
        if s["base"]:
            result.update({"xhttp-tls-port": "Порт XHTTP TLS", "subscription-port": "Порт HTTPS-подписки",
                           "shared-443": "Общий порт 443"})
            if s["tls_port"] and (s["port"] or s["xhttp_port"]):
                result["disable-reality"] = "Отключить REALITY, оставить XHTTP TLS"
        return result
    if group == "feed":
        return {"title": "Название сервера", "update-hours": "Интервал обновления, ч",
                "happ-az-flag": "Значок AntiZapret", "happ-vpn-flag": "Значок полного VPN"}
    if group == "defaults":
        return {"fingerprint":"uTLS", "happ-fingerprint":"uTLS Happ", "sniffing":"Sniffing"}
    return {"sid-days":"Автосмена Short ID, дней", "key-days":"Автосмена ключей, дней",
            "rotate-sid":"Сменить Short ID", "rotate-keys":"Заменить ключи REALITY",
            "retire":"Отключить прежние значения"}


def subscription_hint(s):
    titles = s.get("titles", {})
    current = titles.get("current") or titles.get("az")
    if not current:
        return ""
    text = "  Сейчас · " + ui.clean(current) + (" (авто)" if s.get("automatic_title") else "")
    if titles.get("example"):
        text += "\n  Пример в Happ и INCY · " + ui.clean(titles["example"])
    return text


def current_hint(s, key):
    if key == "primary":
        value = TRANSPORTS.get(s.get("primary"))
    elif key == "shared-443":
        value = SHARED_STATE.get(s.get("shared_443"))
    elif key == "sniffing":
        value = {"auto":"Штатный режим", "on":"Включено", "route":"Только маршрутизация",
                 "off":"Выключено"}.get(s.get("sniffing"))
    elif key == "retire":
        value = (f'прежние порты · {len(s.get("old_ports", []))}, SNI · {len(s.get("old_sni", []))}, '
                 f'Short ID · {s.get("old_ids", 0)}')
    elif key.endswith("-flag"):
        value = s.get("happ_flags", {}).get(key.split("-")[1]) or "нет"
    elif key == "subscription-port":
        value = (urlsplit(s["base"]).port or 443) if s.get("base") else "не настроен"
    else:
        value = s.get("tls_port" if key == "xhttp-tls-port" else key.replace("-", "_"))
        if value == 0:
            value = "автосмена выключена" if key.endswith("-days") else "выключен"
        elif value and key.endswith("-days"):
            value = f"каждые {value} дн."
        elif value and key == "update-hours":
            value = f"каждые {value} ч"
    return "Сейчас · " + ui.clean(value) if value is not None else ""


def arguments(s, key, title):
    if key in ("disable-reality", "rotate-keys", "rotate-sid"):
        return ["--"+key]
    options = {"primary": {k:v for (k,v),port in zip(TRANSPORTS.items(), (s["port"],s["xhttp_port"],s["tls_port"])) if port},
               "shared-443": SHARED, "retire": {"ports":"Порты", "sni":"SNI", "ids":"Short ID"},
               "fingerprint":dict(zip(FP,FP)), "happ-fingerprint":dict(zip(FP,FP)),
               "sniffing":{"auto":"Автоматически", "on":"Включить", "route":"Только маршрутизация", "off":"Выключить"}}
    if key in options:
        value = select(title, options[key], current_hint(s, key))
    else:
        hint = "0 отключает вход" if key.endswith("port") and key != "subscription-port" else ""
        if key.endswith("days"):
            hint = "0 отключает автосмену"
        if key == "title":
            if details := subscription_hint(s):
                print(details)
            hint = "до 25 символов, «-» для домена"
        elif key.endswith("flag"):
            hint = "минус для сброса"
        if key != "title" and (current := current_hint(s, key)):
            print("  " + current)
        value = input("  " + title + (" · " + hint if hint else "") + " · Enter для отмены › ").strip()
    if not value:
        return []
    args = ["--" + key + "=" + ("" if key == "title" and value == "-" else value)]
    if key in ("fingerprint", "happ-fingerprint", "sniffing"):
        scope = ui.choose("Для каких профилей", ["Только новые", "Новые и существующие"])
        if not scope:
            return []
        if scope == 2:
            args.append("--existing")
    return args


def vless(root):
    note, pos = "", 1
    while True:
        s = settings(root)
        groups = {"inputs":"Входы и порты", "feed":"Подписки и значки", "defaults":"Параметры профилей",
                  "keys":"Ключи и прежние значения"}
        if not s["base"]:
            del groups["feed"]
        pos = ui.choose("VLESS", list(groups.values()), "\n".join(overview(s)+[note]), default=pos)
        if not pos:
            return
        group = list(groups)[pos-1]
        rows = fields(s, group)
        flags = s["happ_flags"]
        hint = {"inputs":overview(s), "feed":["Happ и INCY · " + s["titles"]["az"] + " · имя клиента",
                     f'Обновление подписок · каждые {s["update_hours"]} ч',
                     "v2rayNG с полным VPN · " + s["titles"]["both"],
                     "Значки · " + (flags.get("az") or "—") + " / " + (flags.get("vpn") or "—")],
                "defaults":[f'uTLS · {s["fingerprint"]}   Happ · {s["happ_fingerprint"]}', "Sniffing · " + s["sniffing"]],
                "keys":[f'Автосмена через каждые N дней · Short ID {s["sid_days"]}, ключи {s["key_days"]}',
                        f'Прежние порты {len(s["old_ports"])} · SNI {len(s["old_sni"])} · ID {s["old_ids"]}']}[group]
        key = select(groups[group], rows, "\n".join(map(ui.clean, hint)))
        note = ""
        if key:
            try:
                args = arguments(s, key, rows[key])
                if args:
                    value = args[0].partition("=")[2]
                    if key == "shared-443":
                        value = SHARED[value]
                    note = preview(root, rows[key] + (" · " + value if value else ""), args)
            except ui.ERRORS as exc:
                note = ui.paint(ui.message(exc), "31")


def job(unit, command):
    import az_job_limits
    action = {"az-patch-openvpn": "patch", "az-dco": "dco", "az-doall": "refresh",
              "az-hub-awg-profile": "awg"}[unit]
    # The worker finishes even if the SSH session goes away.
    print("  Выполняется…", flush=True)
    outputs = ["--pipe"] if action == "refresh" else ["--property=StandardOutput=null", "--property=StandardError=null"]
    proc = subprocess.run(["/usr/bin/systemd-run", "--quiet", "--wait", "--collect", "--unit=" + unit,
                           *az_job_limits.properties(action), *outputs, *command],
                          stdin=subprocess.DEVNULL, capture_output=True, env={"PATH": PATH})
    if action == "refresh":
        outcome = az_job_limits.list_outcome(proc.returncode, proc.stdout + proc.stderr)
        if outcome.get("cached"):
            return "Использована предыдущая копия antifilter.download. Проверьте источник позже."
        if outcome.get("download_failed"):
            raise ValueError("Не удалось подготовить полный набор списков. Пересборка не запускалась.")
        if outcome.get("dns_rollback_failed"):
            raise ValueError("Откат правил DNS не подтверждён. До повтора проверьте зоны в /etc/knot-resolver.")
        if outcome.get("dns_failed"):
            raise ValueError("Загрузка правил DNS не подтверждена. Проверьте файлы RPZ и журнал Knot Resolver.")
    if proc.returncode:
        raise ValueError("Операция не подтверждена. Проверьте службы и журнал " + unit + ".")
    return "Готово."


def openvpn(root):
    import az_openvpn_status
    base = root / "root/antizapret"
    actions = [("Патч OpenVPN · UDP", "patch-openvpn.sh", "az-patch-openvpn",
                {"0":"Снять патч", "1":"Strong", "2":"Error-Free"}),
               ("OpenVPN DCO · версия от 2.7", "openvpn-dco.sh", "az-dco", {"y":"Включить", "n":"Выключить"})]
    installed = [a for a in actions if (base/a[1]).is_file()]
    note = "" if installed else "В этой версии AntiZapret нет скриптов настройки."
    while True:
        status = az_openvpn_status.snapshot(root)
        current = status["text"]
        available = [a for a in installed if a[2] != "az-dco" or not status["calls_guard"]]
        pos = ui.choose("OpenVPN", [a[0] for a in available], "\n".join(filter(None, (current, note))))
        if not pos or not available:
            return
        title, script, unit, options = available[pos-1]
        value = select(title, options, current)
        if value and ui.approve(title, [current, options[value], "Запустится штатный скрипт AntiZapret.",
                                        "Возможен короткий перерыв соединений OpenVPN."]):
            cmd = (["/usr/bin/python3", "-IB", str(Path(__file__).with_name("az_job_limits.py")),
                    "--openvpn-patch", value] if unit == "az-patch-openvpn"
                   else ["/bin/bash", str(base/script), value])
            if unit == "az-dco":
                import az_calls_linux
                with az_calls_linux.manual_dco(root) as allowed:
                    note = job(unit, cmd) if allowed else "Проверьте «Звонки WhatsApp» и другие операции с компонентами."
            else:
                note = job(unit, cmd)


LISTS = {"include-hosts":"Домены через туннель", "exclude-hosts":"Домены мимо туннеля",
         "include-ips":"IP и сети через туннель",
         "include-warp-hosts":"WARP · направлять домены через WARP",
         "exclude-warp-hosts":"WARP · исключения для доменов"}


def base_settings(root):
    # Never source setup or echo its contents. It also contains private keys.
    path = root/"root/antizapret/setup"
    rules = {"CLIENT_ISOLATION": "[yn]", "OPENVPN_UDP_ENABLE": "[yn]", "OPENVPN_TCP_ENABLE": "[yn]", "WIREGUARD_ENABLE": "[yn]",
             "ANTIZAPRET_WARP": "[1-4]", "VPN_WARP": "[1-3]", "DNS_WARP": "[yn]",
             "ALTERNATIVE_CLIENT_IP": "[yn]", "ALTERNATIVE_FAKE_IP": "[yn]",
             "CLIENT_IP": "[0-9]{1,3}", "FAKE_IP": r"[0-9]{1,3}\.[0-9]{1,3}",
             "WARP_MTU": "[0-9]{4}", "MTU": "[0-9]{4}"}
    result = {}
    if path.resolve() == path and path.is_file() and path.stat().st_size <= 262144:
        for line in path.read_text(errors="replace").splitlines():
            key, _, value = line.partition("=")
            if key in rules:
                value = value.strip().strip("\"'")
                result[key] = value if key not in result and re.fullmatch(rules[key], value) else ""
    return result


def warp_modes(values):
    modes = {"1":"выкл.", "2":"весь трафик", "3":"по спискам"}
    az = {**modes, "3":"домены AntiZapret и списки", "4":"по спискам"}
    return ("WARP · AntiZapret — " + az.get(values.get("ANTIZAPRET_WARP"), "нет данных") +
            "\nWARP · полный VPN — " + modes.get(values.get("VPN_WARP"), "нет данных"))


def blocked_client_pool(root, prefix):
    """Report coverage in the parsed stock list, not the live firewall."""
    path = root/"root/antizapret/result/drop-ips.txt"
    try:
        pool = ipaddress.IPv4Network(prefix+".28.0.0/15")
        if path.resolve() != path or not path.is_file() or path.stat().st_size > 4*1024*1024:
            return "нет данных"
        with path.open() as src:
            for line in src:
                value = line.partition("#")[0].strip()
                if value and pool.subnet_of(ipaddress.IPv4Network(value, strict=False)):
                    return f"{pool} входит в запрет"
    except (OSError,ValueError):
        return "нет данных"
    return f"нет единого запрета для {pool}"


def base_summary(root):
    values = base_settings(root)
    lines = ["По файлам конфигурации. Работа служб не проверяется."]
    if not values:
        lines.append("Настройки setup недоступны.")
    client = values.get("ALTERNATIVE_CLIENT_IP")
    prefix = "10" if client == "n" else (values.get("CLIENT_IP") or "172") if client == "y" else ""
    fake = values.get("ALTERNATIVE_FAKE_IP")
    subnet = ((values.get("FAKE_IP") or "198.18") if fake == "y" else
              prefix + ".30" if prefix and fake == "n" else "")
    try:
        network = ipaddress.IPv4Network(subnet + ".0.0/15")
    except ValueError:
        network = "нет данных"
    lines.append(f"Fake IP · {network}")
    flags = [("UDP", "OPENVPN_UDP_ENABLE"), ("TCP", "OPENVPN_TCP_ENABLE"), ("WG", "WIREGUARD_ENABLE")]
    states = {"y":"вкл.", "n":"выкл."}
    lines.append("OpenVPN " + "   ".join(f"{name} {states.get(values.get(key), '—')}" for name, key in flags))
    isolation = states.get(values.get("CLIENT_ISOLATION"), "нет данных")
    lines.append("Изоляция клиентов от сервера · " + isolation)
    lines.append("Пересылка · drop-ips.txt · " + blocked_client_pool(root, prefix))
    lines.append(warp_modes(values))
    dns = {"y":"вкл.", "n":"выкл."}.get(values.get("DNS_WARP"), "нет данных")
    lines.append(f"DNS через WARP · {dns}")
    lines.append("MTU · " + (values.get("MTU") or "—") + "   WARP · " + (values.get("WARP_MTU") or "—"))
    for mode, title in (("antizapret", "AntiZapret"), ("vpn", "Полный VPN")):
        lines.extend(("", title))
        profiles = []
        for proto in ("udp", "tcp", "wg"):
            wg = proto == "wg"
            path = (root/f"etc/wireguard/{mode}.conf" if wg else
                    root/f"etc/openvpn/server/{mode}-{proto}.conf")
            if not path.is_file() or path.resolve() != path:
                continue
            label = "WG / AWG 1.5" if wg else "OpenVPN "+proto.upper()
            flag = "WIREGUARD_ENABLE" if wg else "OPENVPN_"+proto.upper()+"_ENABLE"
            if values.get(flag) == "n":
                label += " (выкл.)"
            try:
                with path.open(errors="replace") as src:
                    text = src.read(65536)
                match = re.search(r"(?im)^[ \t]*Address\s*=\s*([0-9./]+)" if wg else
                                  r"(?m)^[ \t]*server[ \t]+([0-9.]+)[ \t]+([0-9.]+)",text)
                port = re.search(r"(?im)^[ \t]*ListenPort\s*=\s*(\d{1,5})\b" if wg else
                                 r"(?m)^[ \t]*port[ \t]+(\d{1,5})\b", text)
                net = ipaddress.IPv4Network("/".join(match.groups()), strict=False) if match else "нет данных"
                suffix = f" · порт {int(port[1])}" if port and 0 < int(port[1]) <= 65535 else ""
                profiles.append(f"{label} · {net}{suffix}")
            except (ValueError, OSError):
                profiles.append(label + " · проверьте конфигурацию")
        lines.extend(profiles or ["Конфигураций OpenVPN и WG не найдено."])
    return "\n".join(lines)


def stock(root):
    import az_warp

    base = root/"root/antizapret"
    entries = {**LISTS, "info":"Параметры AntiZapret"}
    script = base/"doall.sh"
    if script.is_file() and script.resolve() == script:
        entries["refresh"] = "Обновить списки"
    note = ""
    while True:
        options = entries.copy()
        info = az_warp.status(root)
        current = info.get("reconnect")
        hint = warp_modes(base_settings(root))
        if info.get("protected"):
            hint += "\nЗащита загрузки списков включена."
        elif info:
            hint += "\nДля защиты списков проверьте план обновления AntiZapret."
        if current in ("y", "n"):
            options["warp"] = "Переподключение WARP при пересборке · " + ("вкл." if current == "y" else "выкл.")
        action = select("AntiZapret", options, hint+"\n"+note)
        if not action:
            return
        note = ""
        if action in LISTS:
            note = edit_list(root,action)
        elif action == "info":
            ui.choose("Параметры AntiZapret", [], base_summary(root))
        elif action == "warp" and current in ("y", "n"):
            import az_audit
            value, verb = ("n", "Выключить") if current == "y" else ("y", "Включить")
            stamp = az_warp.plan(root, value)
            effect = ("Все туннели WARP переподключатся. Возможен короткий перерыв связи." if value == "y"
                      else "Туннели WARP останутся подключёнными.")
            if ui.approve(verb + " переподключение WARP", [
                    "Действует со следующей пересборки, в том числе ночной.", effect,
                    "Сейчас соединения не изменятся."]):
                with az_audit.console(root, "warp-reconnect"):
                    az_warp.apply(root, value, stamp, lambda: None)
                note = "Настройка сохранена. Текущие подключения не изменились."
        elif action == "refresh" and ui.approve("Обновить списки", [
                "Штатный doall.sh скачает списки и применит правила.",
                *(["WARP переподключится. Возможен короткий перерыв связи."] if current == "y" else [])]):
            note = job("az-doall", ["/usr/bin/flock","-n","/run/az-hub-components.lock",
                                    "/usr/bin/python3", "-IB", str(Path(__file__).with_name("az_job_limits.py")),
                                    "--refresh-lists"])


def list_value(key, text):
    if key == "include-ips":
        try:
            return str(ipaddress.ip_network(text, strict=True)) if "/" in text else str(ipaddress.ip_address(text))
        except ValueError:
            raise ValueError("Укажите один IP или адрес сети с префиксом.") from None
    if key == "include-warp-hosts" and text == ".":
        return text
    domain = text.removesuffix(".").encode("idna").decode().lower()
    if len(domain) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                                    for s in domain.split(".")):
        raise ValueError("Проверьте доменное имя. Введите его без https и пути.")
    return domain


def edit_list(root, key):
    while True:
        result = _list_action(root, key)
        if result is not None:
            return result


def _list_action(root, key):
    """Reload the list before reopening its menu after a preview or cancellation."""
    if key not in LISTS:
        raise ValueError("Список недоступен.")
    directory = root / "root/antizapret/config"
    path = directory / (key+".txt")
    if path.resolve() != path or (path.exists() and not path.is_file()):
        raise ValueError("Проверьте путь списка.")
    raw = path.read_bytes() if path.exists() else b""
    lines = raw.decode("utf8").splitlines(keepends=True)
    pos = ui.choose(LISTS[key], ["Добавить запись", "Удалить запись", "Посмотреть список", "Очистить файл"],
                    f"{path.name} · строк {len(lines)}")
    if not pos:
        return ""
    if pos == 3:
        page = 0
        while True:
            options = {}
            if page+10 < len(lines):
                options[10] = "Далее"
            if page:
                options[-10] = "Предыдущие"
            step = select(path.name, options, "\n".join(ui.clean(v.rstrip()) for v in lines[page:page+10]) or "Пусто")
            if not step:
                return None
            page += step
    if pos == 4:
        if not raw:
            return "Файл уже пуст."
        new = b""
        change = f"Очистить файл целиком? Будут удалены все строки · {len(lines)}"
    else:
        value = input("  Одна запись · Enter для отмены › ").strip()
        if not value:
            return None
        if pos == 1:
            value = list_value(key, value)
            if any(s.strip() == value for s in lines):
                return "Запись уже есть."
            new = raw + (b"\n" if raw and not raw.endswith(b"\n") else b"") + (value + "\n").encode()
        else:
            new = "".join(v for v in lines if v.strip() != value).encode()
            if new == raw:
                return "Запись не найдена."
        change = ("Добавить " if pos == 1 else "Удалить ") + ui.clean(value)
        if key == "include-warp-hosts" and pos == 1 and value == ".":
            change = "Направлять все домены через WARP, кроме исключений?"
    if not ui.approve(path.name, [change, "Для применения отдельно выберите «Обновить списки»."]):
        return None
    # Cooperate with the bot without creating a lockfile in AntiZapret.
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _save_list(path, new, raw)
    finally:
        os.close(fd)
    return "Сохранено. Для применения обновите списки."


def _save_list(path, new, raw):
    if path.resolve() != path or (path.read_bytes() if path.exists() else b"") != raw:
        raise ValueError("Список изменился. Откройте его заново.")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        temp = Path(tmp.name)
        try:
            tmp.write(new)
            tmp.flush()
            if path.exists():
                meta = path.stat()
                if meta.st_nlink != 1:
                    raise ValueError("Проверьте тип файла списка.")
                os.fchown(tmp.fileno(), meta.st_uid, meta.st_gid)
                os.fchmod(tmp.fileno(), meta.st_mode & 0o777)
            else:
                os.fchmod(tmp.fileno(), 0o644)
            os.fsync(tmp.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


LAYERS = {"awg2": ("", "antizapret-awg", "vpn-awg"),
          "awg3": ("3", "antizapret-awg3", "vpn-awg3"), "awg31": ("31", "az-awg31", "vpn-awg31")}
PRESETS = ("router", "low", "medium", "high", "paranoid")


def env_values(path):
    result = {}
    for line in path.read_text().splitlines():
        key, sep, value = line.partition("=")
        if sep:
            result[key.strip()] = value.strip().strip("'\"")
    return result


def awg_plan(root, layer):
    suffix, az, vpn = LAYERS[layer]
    folder = root / "etc/amnezia/amneziawg"
    services = folder / "services.env"
    values = env_values(services)
    files = [services, folder / f"obfuscation{suffix}.meta", folder / f"obfuscation{suffix}.env"]
    for prefix, iface in (("AZ", az), ("VPN", vpn)):
        if values.get(prefix+suffix+"_IFACE") != iface or values.get("LAYER"+layer[3:]) != "1":
            raise ValueError("Нестандартные интерфейсы AWG. Автоматическая смена профиля недоступна.")
        files.append(folder / (iface+".conf"))
    digest = hashlib.sha256()
    for path in files:
        if path.resolve() != path or not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError("Проверьте файлы AWG.")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    meta = env_values(files[1])
    clients = sum(p.read_text().count("[Peer]") for p in files[3:])
    return digest.hexdigest(), meta, clients


def regenerate(layer, preset, expected):
    root = Path("/")
    with (root / "run/az-hub-components.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        pending = root / "var/lib/az-hub/update/pending.json"
        if pending.exists() or preset not in (*PRESETS, "same") or awg_plan(root, layer)[0] != expected:
            return 1
        suffix, az, vpn = LAYERS[layer]
        folder = "/etc/amnezia/amneziawg/"
        env = {"PATH":PATH, "HOME":"/root"}
        if layer != "awg31":
            env["AWG"+suffix+"_AZ_CONF"] = folder+az+".conf"
            env["AWG"+suffix+"_VPN_CONF"] = folder+vpn+".conf"
        args = ["/usr/local/bin/awg-obfuscation"]
        if suffix:
            args.append("--v"+suffix)
        if preset != "same":
            args.extend(["--preset", preset])
        result = subprocess.run([*args, "--regenerate", "--apply"], env=env, stdin=subprocess.DEVNULL)
        if result.returncode not in (0, 3):
            return 1
        refreshed = subprocess.run(["/usr/local/bin/awg-client", "regen-all", layer],
                                   stdin=subprocess.DEVNULL, env=env)
        return refreshed.returncode or result.returncode


def awg(root, layer, title):
    note = ""
    while True:
        digest, meta, clients = awg_plan(root, layer)
        lines = [f"Профилей · {clients}", "Пресет · " + ui.clean(meta.get("META_PRESET","—")),
                 "Шаблон · " + ui.clean(meta.get("META_TEMPLATE") or "авто"), note]
        n = ui.choose(title, ["Текущая обфускация", "Сменить пресет", "Новые сигнатуры"], "\n".join(lines))
        if not n:
            return
        if n == 1:
            suffix = LAYERS[layer][0]
            current = env_values(root / f"etc/amnezia/amneziawg/obfuscation{suffix}.env")
            fields = ["Jc","Jmin","Jmax","S1","S2","S3","S4","H1","H2","H3","H4","RandomTrailers","DisableCookies"]
            public = [f"{k} · {ui.clean(current['AWG_'+k])}" for k in fields if "AWG_"+k in current]
            ui.choose(title, [], "\n".join(lines[:-1]+public))
            continue
        preset = "same"
        if n == 2:
            hint = "\n".join(lines[1:3])
            if layer != "awg2":
                hint += "\nДля AWG 3.x выбирайте medium или выше."
            preset = select("Пресет", {k:k for k in PRESETS}, hint)
            if not preset or preset == meta.get("META_PRESET"):
                continue
        if ui.approve(title, ["Новые сигнатуры" if n == 3 else "Пресет · " + preset,
                              f"Изменятся оба режима {title}. Профилей · {clients}.",
                              "Соединения прервутся. Всем клиентам этой версии потребуется новый импорт."]):
            note = job("az-hub-awg-profile", ["/usr/bin/python3", "-IB", str(Path(__file__).resolve()),
                                             layer, preset, digest])


if __name__ == "__main__":
    if os.geteuid() != 0 or len(sys.argv) != 4 or sys.argv[1] not in LAYERS:
        sys.exit(2)
    sys.exit(regenerate(*sys.argv[1:]))
