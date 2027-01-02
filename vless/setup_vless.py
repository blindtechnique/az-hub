"""Interactive setup outside the management lock. All writes go through the CLI."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import zipfile

import options
import site_certificate
import profiles as p

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "overlay/bin"))
import host_guard
import az_prompt
import az_install_report as report
URL = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"
ARCHIVE = "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
BINARY = "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"


def download(folder):
    p.require(platform.system() == "Linux" and platform.machine() == "x86_64",
              "Автозагрузка доступна на Linux amd64. Используйте --xray и --sha256")
    archive = folder / "xray.zip"
    subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--max-time", "180",
                    "--max-filesize", "134217728", "-o", str(archive), URL], check=True)
    p.require(hashlib.sha256(archive.read_bytes()).hexdigest() == ARCHIVE, "Не совпал SHA-256 архива Xray")
    with zipfile.ZipFile(archive) as z:
        binary = z.read("xray")
    p.require(hashlib.sha256(binary).hexdigest() == BINARY, "Не совпал SHA-256 Xray")
    path = folder / "xray"
    path.write_bytes(binary)
    return path


def ask(label, default=""):
    if az_prompt.interactive():
        return az_prompt.field(label, default)
    if str(default).isdigit():
        return az_prompt.choice(label, default)
    return input(label + (f" [{default}]" if default else "") + " ").strip() or default


def yes(label, default=False):
    return az_prompt.confirm(label, default)


def select_option(label, values, default):
    values = tuple(values)
    if az_prompt.interactive():
        return az_prompt.select_value(label, values, default)
    print(label)
    print("   ".join(f"{i}) {name}" for i, name in enumerate(values, 1)))
    for _ in range(5):
        answer = ask("Выбор", str(values.index(default) + 1)).lower()
        if answer in values:
            return answer
        if answer in map(str, range(1, len(values) + 1)):
            return values[int(answer) - 1]
        print("Введите номер или название из списка.")
    raise ValueError("Пять неверных ответов. Установка остановлена.")


def flag_input(label, default=""):
    for _ in range(5):
        value = ask(label, default)
        try:
            p.happ_flag(value)
            return value
        except ValueError as exc:
            print(exc)
    raise ValueError("Проверьте код страны.")


def advanced_mode():
    if az_prompt.interactive():
        return az_prompt.select_value("VLESS", (False, True), False,
                                      "Быстрая настройка · TCP REALITY на порту 443.\n"
                                      "Расширенная · выбор транспортов, SNI и uTLS.",
                                      labels=("Быстрая настройка", "Расширенные настройки"))
    print("1) Быстрая настройка VLESS    2) Расширенные настройки")
    for _ in range(5):
        answer = ask("Выбор", "1").lower()
        # Also accept replies to the previous advanced-mode question.
        if answer in ("1", *az_prompt.NO):
            return False
        if answer in ("2", *az_prompt.YES):
            return True
        print("Выберите 1 или 2.")
    raise ValueError("Пять неверных ответов. Установка остановлена.")


def transports(current=None):
    if current is None:
        print("Для общего порта выберите TCP Reality на 443. Совместный XHTTP TLS можно включить при настройке HTTPS.")
    current = current or {"port": 443}
    tcp, xhttp = current["port"], current.get("xhttp_port", 0)
    default = "3" if tcp and xhttp else "1" if tcp else "2" if xhttp else "4"
    if az_prompt.interactive():
        mode = az_prompt.select_value("Транспорты VLESS", ("1", "2", "3", "4"), default,
                                      "Общий HTTPS 443 настраивается после выбора TCP REALITY.",
                                      labels=("TCP REALITY", "XHTTP REALITY", "Оба REALITY",
                                              "Только XHTTP TLS на своём домене"))
    else:
        mode = ask("Входы (1 TCP Reality, 2 XHTTP Reality, 3 оба REALITY, 4 только XHTTP TLS на своём домене)",
                   default)
    if mode == "4":
        port = int(ask("Порт XHTTP TLS", str(current.get("tls_port") or 443)))
        p.require(1 <= port <= 65535 and port not in (80, 18089), "Проверьте порт XHTTP TLS")
        return ["--port", "0", "--xhttp-port", "0", "--primary", "tls", "--xhttp-tls-port", str(port)]
    p.require(mode in ("1", "2", "3"), "Выберите 1, 2, 3 или 4")
    primary = "tcp" if mode == "1" else "xhttp"
    if mode == "3":
        primary = select_option("Основной для выдачи", ("tcp", "xhttp"), "xhttp" if current.get("primary") == "xhttp" else "tcp").lower()
        p.require(primary in ("tcp", "xhttp"), "Выберите tcp или xhttp")
    ports = {"tcp": 0, "xhttp": 0}
    for key in (primary, "tcp" if primary == "xhttp" else "xhttp"):
        if key != primary and mode != "3":
            break
        default = (tcp if key == "tcp" else xhttp) or (443 if key == primary else 24443)
        if default in ports.values():
            default = 24443 if default == 443 else 443
        ports[key] = int(ask("Порт " + key.upper() + " Reality", str(default)))
        p.require(1 <= ports[key] <= 65535, "Введите порт от 1 до 65535")
    return ["--port", str(ports["tcp"]), "--xhttp-port", str(ports["xhttp"]), "--primary", primary]


def choose_xray():
    hint = ("Штатная сборка запрещает новые подключения. Уже открытые потоки могут остаться.\n"
            "Адресная завершает и текущие потоки отозванного клиента. Это предварительная версия. "
            "Для сборки нужны доступ к GitHub, go.dev и прокси Go, время и место в /tmp.")
    if az_prompt.interactive():
        return az_prompt.select_value("Отзыв доступа VLESS", (False, True), False, hint,
                                      labels=("Штатная сборка", "Адресное отключение"))
    if sys.stdin.isatty():
        print(hint)
        return yes("Собрать Xray с адресным отключением?")
    # Keep existing scripted answers and unattended installs on the stable build.
    return False


def install():
    first_service = (sys.stdin.isatty() and not Path("/usr/local/bin/az-vless").exists()
                     and (os.environ.get("AZ_VLESS_TOOLS_INSTALLED") == "1"
                          or not Path("/opt/antizapret-awg/az_console.py").exists()))
    if os.environ.get("AZ_VLESS_TOOLS_INSTALLED") != "1":
        report.mark("vless")
    host = p.hostname(ask("Публичный домен или IPv4 сервера")).lower()
    port, sni, extra = "443", options.DEFAULT_SNI, []
    xhttp = 0
    own = 0
    advanced = advanced_mode()
    print("Если установлен Telegram-бот, флаги можно задать позже в разделе «Компоненты → VLESS → Настройки VLESS».")
    shared = "0"
    if advanced:
        extra.extend(["--update-hours", ask("Интервал обновления подписки в часах", "6")])
        az_flag = flag_input("Флаг AntiZapret в Happ (например CZ). Нажмите Enter, чтобы пропустить →")
        extra.extend(["--happ-az-flag", az_flag, "--happ-vpn-flag",
                      flag_input("Флаг VPN (full) в Happ. Enter сохраняет выбор выше, минус убирает флаг →", az_flag)])
        extra.extend(["--title", ask("Название сервера для подписок, до 25 символов, Enter для домена")])
        _, port, _, xp, *selection = transports()
        xhttp = int(xp)
        extra.extend(["--xhttp-port", xp, *selection])
        if "--xhttp-tls-port" in selection:
            own = int(selection[-1])
        else:
            sni = ask("SNI REALITY", sni)
        for key, label in (("fingerprint", "uTLS обычных профилей"), ("happ_fingerprint", "uTLS Happ"),
                           ("sniffing", "Анализ трафика")):
            choices = p.SNIFFING if key == "sniffing" else p.FINGERPRINTS
            extra.extend(["--" + key.replace("_", "-"), select_option(label, choices, p.DEFAULTS[key])])
        if not own:
            extra.extend(["--key-days", ask("Смена пары REALITY в днях. Каждый раз потребуется обновить все профили. 0 выключает", "0")])
            extra.extend(["--sid-days", ask("Смена Short ID в днях, 0 выключает. Пополнение запаса перезапускает VLESS", "0")])
    cmd = [sys.executable, str(ROOT / "manage.py"), "install", "--download",
           "--host", host, "--port", port, "--sni", sni, *extra]
    try:
        ipaddress.ip_address(host)
        domain = ""
    except ValueError:
        domain = host
    https = None
    if own or yes("Настроить HTTPS-подписку на сервере без nginx?", bool(domain) and not Path("/etc/nginx").exists()):
        from urllib.parse import urlsplit
        existing = urlsplit(options.MANAGED.read_text().strip()) if options.MANAGED.is_file() else None
        name = ask("Домен подписки", existing.hostname if existing else domain).lower()
        tls = ask("TCP-порт подписки", str(existing.port if existing else own or 8443))
        if advanced and port == "443" and not own:
            if az_prompt.interactive():
                shared = az_prompt.select_value("HTTPS и XHTTP TLS", ("0", "1", "2"), "0",
                                                "При объединении HTTPS и REALITY используют TCP 443.",
                                                labels=("Раздельные порты", "Общий 443 и порт подписки",
                                                        "Только общий 443"))
            else:
                shared = ask("Общий HTTPS и XHTTP TLS на TCP 443 (0 оставить раздельно, 1 сохранить также порт подписки, 2 только 443 для HTTPS)", "0")
            p.require(shared in ("0", "1", "2"), "Выберите 0, 1 или 2")
            if shared != "0":
                p.require(name != sni.lower().rstrip("."), "Домен подписки должен отличаться от SNI REALITY")
                print("После настройки HTTPS включится XHTTP TLS.")
        if own:
            cmd.extend(["--base", f"https://{name}:{tls}/az"])
        p.require(not {int(port), xhttp}.intersection({80, int(tls)}), "Для ACME, подписки и входов REALITY нужны разные TCP-порты")
        certificate = site_certificate.plan(name)
        https = ["bash", str(ROOT / "https.sh"), "--host", name, "--port", tls, "--expected-cert", certificate.token]
        subprocess.run([*https, "--plan"], check=True, stdout=subprocess.DEVNULL)
        resume = options.MANAGED.is_file() and options.MANAGED.read_text().strip() == f"https://{name}:{tls}/az"
        p.require(resume or not Path("/etc/nginx").exists(), "Для существующего nginx используйте --vless-https --plan")
        for n in ([] if resume else ["80", tls]) + ([str(own)] if own and own != int(tls) else []):
            p.require(not subprocess.check_output(["ss", "-Hlnt", "sport = :" + n]).strip(), "Занят TCP " + n)
        print(f"Подписка https://{name}:{tls}/az/ требует публичной DNS-записи и TCP 80.")
        print(certificate.text)
    selective = choose_xray()
    if selective:
        cmd.append("--disconnect")
    subprocess.run([*cmd, "--plan"], check=True)
    build = ("Xray · предварительная сборка из исходников, адресное отключение" if selective else
             "Xray 26.11.9 · штатная сборка, запрет новых подключений")
    print(build + ". Проверка SHA-256. AWG не перенастраивается.")
    if az_prompt.interactive():
        summary = [f"Сервер · {host}", "AWG и его клиенты сохраняются."]
        if int(port):
            summary.append(f"TCP REALITY · {port}")
        if xhttp:
            summary.append(f"XHTTP REALITY · {xhttp}")
        if not own:
            summary.append(f"SNI · {sni}")
        if own or shared != "0":
            summary.append(f"XHTTP TLS · {own or 443}")
        if https:
            endpoint = "443" if shared == "2" else f"443 и {tls}" if shared == "1" else tls
            summary.extend([f"HTTPS · {name} · TCP {endpoint}",
                            certificate.text])
        else:
            summary.append("HTTPS-подписка · не настраивается")
        labels = {"--fingerprint": "uTLS", "--happ-fingerprint": "uTLS Happ", "--sniffing": "Анализ",
                  "--update-hours": "Обновление, ч", "--title": "Подписка", "--primary": "Основной",
                  "--key-days": "Смена ключей, дни", "--sid-days": "Смена Short ID, дни",
                  "--happ-az-flag": "Happ · AntiZapret", "--happ-vpn-flag": "Happ · VPN"}
        summary.extend(f"{labels[k]} · {v}" for k, v in zip(extra[::2], extra[1::2]) if k in labels and v)
        summary.append(build)
        if not az_prompt.review("Проверка VLESS", summary, "Установить VLESS"):
            return
    elif not yes("Начать установку?", True):
        return
    protected = host_guard.snapshot()
    if own and not resume:
        report.mark("https")
        subprocess.run([*https, "--prepare-site"], check=True)
        report.mark("https", "ok")
    elif own:
        report.mark("https", "keep")
    elif not https:
        report.mark("https", "skip")
    subprocess.run(cmd, check=True)
    report.mark("vless", "ok")
    if https and not own:
        print("VLESS установлен. Если настройка HTTPS прервётся, повторите только", *https[:-2])
        print("Для отдельной настройки бота, статистики и Доктора используйте bash install.sh --vless-tools.")
        report.mark("https")
        subprocess.run(https, check=True)
        report.mark("https", "ok")
    if shared != "0":
        report.mark("share")
        subprocess.run(["az-vless", "settings", "--shared-443", "on", "--yes"], check=True)
        if shared == "2":
            subprocess.run(["az-vless", "settings", "--shared-443", "only", "--yes"], check=True)
        report.mark("share", "ok")
    if os.environ.get("AZ_VLESS_TOOLS_INSTALLED") != "1":
        if os.environ.get("AZ_HUB_NODE_INSTALL") == "1":
            print("VLESS установлен. Для подключения к управляющему серверу нужны статистика и Доктор.")
        else:
            print("VLESS установлен. Теперь можно добавить общую статистику, Доктор и Telegram-бота.")
            print("Этот шаг можно повторить отдельно через bash install.sh --vless-tools.")
        report.mark("tools")
        subprocess.run([sys.executable, str(ROOT / "management.py")], check=True)
        report.mark("tools", "ok")
    report.mark("doctor")
    subprocess.run(["az-vless", "doctor"], check=True)
    report.mark("doctor", "ok")
    if sys.stdin.isatty() and (ROOT / "page_setup.py").is_file():
        subprocess.run([sys.executable, str(ROOT / "page_setup.py"), "--first"], check=True)
    report.mark("guard")
    host_guard.verify(protected)
    report.mark("guard", "ok")
    if first_service and Path("/opt/antizapret-awg/az_calls.py").is_file():
        result = subprocess.run([sys.executable, "-IB", str(ROOT.parent / "overlay/bin/az_calls.py"), "--first"])
        if result.returncode:
            print("Звонки WhatsApp не настроены. Проверьте раздел «Компоненты».")
    if os.environ.get("AZ_HUB_NODE_INSTALL") == "1":
        print("Для подключения выполните команду приглашения из раздела «Серверы» управляющего бота.")
    else:
        print("Готово. Создайте клиента в боте или командой az-vless add ИМЯ.")


def configure():
    cmd = ["az-vless", "settings"]
    current = json.loads(subprocess.check_output(cmd))
    if not az_prompt.interactive():
        print(json.dumps(current, ensure_ascii=False, indent=2))
    choices = [("Интервал обновления подписки в часах", "update-hours"),
               ("Значок AntiZapret в Happ, код страны, флаг или минус", "happ-az-flag"),
               ("Значок VPN (full) в Happ, код страны, флаг или минус", "happ-vpn-flag"),
               ("Название сервера для подписок, Enter для домена", "title"), ("Адрес выдачи", "host"), ("TCP-порт", "port"), ("SNI", "sni"),
               ("uTLS обычных профилей", "fingerprint"),
               ("uTLS Happ", "happ-fingerprint"),
               ("Sniffing", "sniffing"), ("Новый Short ID", "rotate-sid"),
               ("Смена Short ID в днях, 0 выключает", "sid-days"),
               ("Отключить прежние значения ports/sni/ids", "retire"),
               ("Создать новую пару ключей REALITY", "rotate-keys"),
               ("Смена ключей REALITY в днях, 0 выключает", "key-days"),
               ("Проверить HTTPS подписки", "certificate"),
               ("TCP-порт XHTTP Reality (0 выключает)", "xhttp-port"),
               ("Входы VLESS и основной транспорт", "transports"),
               ("Порт XHTTP TLS на домене подписки, 0 выключает", "xhttp-tls-port"),
               ("Основной транспорт tcp/xhttp/tls", "primary"),
               ("HTTPS-порт штатной подписки", "subscription-port"),
               ("Общий 443 (on — выдавать 443 и сохранить порты, keep — разнести с сохранением 443, only — закрыть прежние HTTPS-порты, off — снять HTTPS с 443)", "shared-443"),
               ("Отключить REALITY и оставить настроенный XHTTP TLS", "disable-reality")]
    if az_prompt.interactive():
        number = az_prompt.menu("Настройки VLESS", {i: row[0] for i, row in enumerate(choices, 1)},
                                f"Сервер · {current.get('host', 'VLESS')}", exit_text="Выход")
    else:
        for i, (label, _) in enumerate(choices, 1):
            print(i, label)
        number = int(ask("Выберите пункт, 0 для выхода", "0"))
    if not number:
        return
    p.require(1 <= number <= len(choices), "Нет такого пункта")
    label, flag = choices[number - 1]
    if flag == "title" and az_prompt.interactive():
        from az_console_protocols import subscription_hint
        if hint := subscription_hint(current):
            print(hint, file=sys.stderr)
    if flag == "transports":
        cmd.extend(transports(current))
    else:
        cmd.append("--" + flag)
    if flag == "certificate":
        cmd.append("status")
    elif flag in ("fingerprint", "happ-fingerprint", "sniffing"):
        key = flag.replace("-", "_")
        values = p.SNIFFING if key == "sniffing" else p.FINGERPRINTS
        cmd.append(select_option(label, values, current.get(key, p.DEFAULTS[key])))
    elif az_prompt.interactive() and flag == "retire":
        cmd.append(az_prompt.select_value("Отключить прежние значения", ("ports", "sni", "ids"), "ports",
                                         labels=("Порты", "SNI", "Short ID")))
    elif az_prompt.interactive() and flag in ("primary", "shared-443"):
        if flag == "primary":
            cmd.append(select_option(label, ("tcp", "xhttp", "tls"), current.get("primary", "tcp")))
        else:
            cmd.append(az_prompt.select_value("Общий 443", ("on", "keep", "only", "off"),
                                             current.get("shared_443", "off"),
                                             labels=("Выдавать 443 и сохранить порты", "Разнести с сохранением 443",
                                                     "Закрыть прежние HTTPS-порты", "Снять HTTPS с 443")))
    elif flag not in ("rotate-sid", "rotate-keys", "transports", "disable-reality"):
        cmd.append(ask(label))
    if flag in ("fingerprint", "happ-fingerprint", "sniffing") and yes("Применить и к существующим клиентам?"):
        cmd.append("--existing")
    report = json.loads(subprocess.check_output([*cmd, "--plan"]))
    visual = az_prompt.interactive()
    if not visual:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif flag == "certificate":
        cert = report.get("certificate", {})
        print("  HTTPS ·", cert.get("domain") or "домен не настроен")
        print("  Сертификат ·", cert.get("expires") or "нет данных о сроке")
        print("  Автопродление ·", "включено" if cert.get("automatic") else "не подтверждено")
    elif "confirm" not in report:
        print("Настройки VLESS остались прежними.")
    if "confirm" in report and flag != "certificate":
        if visual:
            details = [label, f"Сервер · {report.get('host', '')}"]
            if flag == "transports":
                for key, name in (("port", "TCP REALITY"), ("xhttp_port", "XHTTP REALITY"), ("tls_port", "XHTTP TLS")):
                    details.append(f"{name} · {report.get(key) or 'выключен'}")
                details.append(f"Основной · {report.get('primary', '')}")
            elif flag not in ("rotate-keys", "rotate-sid", "disable-reality"):
                details.append("Новое значение · " + (cmd[3] or "автоматически"))
            if "--existing" in cmd:
                details.append("Изменения затронут действующих клиентов.")
            if report.get("restart"):
                details.append("VLESS перезапустится. Подключения могут прерваться.")
            details.extend(report.get("notes", ()))
            approved = az_prompt.review("Изменения VLESS", details)
        else:
            approved = yes("Применить?")
        if approved:
            subprocess.run([*cmd, "--yes"], check=True)


if __name__ == "__main__":
    try:
        p.require(os.geteuid() == 0, "Нужен root")
        if sys.argv[1:] == ["settings"]:
            configure()
        else:
            with report.session(az_prompt.interactive()):
                try:
                    install()
                except az_prompt.Cancelled:
                    print("Настройка отменена.")
    except az_prompt.Cancelled:
        print("Настройка отменена.")
    except (KeyboardInterrupt, EOFError):
        sys.exit("Ввод прерван")
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
