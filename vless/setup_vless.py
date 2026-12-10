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
import profiles as p

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "overlay/bin"))
import host_guard
import az_prompt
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
    if str(default).isdigit():
        return az_prompt.choice(label, default)
    return input(label + (f" [{default}]" if default else "") + " ").strip() or default


def yes(label, default=False):
    return az_prompt.confirm(label, default)


def select_option(label, values, default):
    values = tuple(values)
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
    mode = ask("Входы (1 TCP Reality, 2 XHTTP Reality, 3 оба REALITY, 4 только XHTTP TLS на своём домене)",
               "3" if tcp and xhttp else "1" if tcp else "2" if xhttp else "4")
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


def install():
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
        extra.extend(["--title", ask("Название подписки до 25 символов, Enter для домена")])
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
    if own or yes("Настроить HTTPS-подписку с автопродлением на сервере без nginx?", bool(domain) and not Path("/etc/nginx").exists()):
        from urllib.parse import urlsplit
        existing = urlsplit(options.MANAGED.read_text().strip()) if options.MANAGED.is_file() else None
        name = ask("Домен подписки", existing.hostname if existing else domain).lower()
        tls = ask("TCP-порт подписки", str(existing.port if existing else own or 8443))
        if advanced and port == "443" and not own:
            shared = ask("Общий HTTPS и XHTTP TLS на TCP 443 (0 оставить раздельно, 1 сохранить также порт подписки, 2 только 443 для HTTPS)", "0")
            p.require(shared in ("0", "1", "2"), "Выберите 0, 1 или 2")
            if shared != "0":
                p.require(name != sni.lower().rstrip("."), "Домен подписки должен отличаться от SNI REALITY")
                print("После выпуска сертификата включится XHTTP TLS. Для ACME оставьте TCP 80.")
        if own:
            cmd.extend(["--base", f"https://{name}:{tls}/az"])
        p.require(not {int(port), xhttp}.intersection({80, int(tls)}), "Для ACME, подписки и входов REALITY нужны разные TCP-порты")
        https = ["bash", str(ROOT / "https.sh"), "--host", name, "--port", tls]
        subprocess.run([*https, "--plan"], check=True, stdout=subprocess.DEVNULL)
        resume = options.MANAGED.is_file() and options.MANAGED.read_text().strip() == f"https://{name}:{tls}/az"
        p.require(resume or not Path("/etc/nginx").exists(), "Для существующего nginx используйте --vless-https --plan")
        for n in ([] if resume else ["80", tls]) + ([str(own)] if own and own != int(tls) else []):
            p.require(not subprocess.check_output(["ss", "-Hlnt", "sport = :" + n]).strip(), "Занят TCP " + n)
        print(f"Подписка https://{name}:{tls}/az/ требует публичной DNS-записи и TCP 80.")
        print("Будут установлены nginx и Certbot. Подтверждение означает согласие с условиями Let's Encrypt.")
    subprocess.run([*cmd, "--plan"], check=True)
    print("Будет загружен Xray 26.11.9 для Linux amd64 с проверкой SHA-256. AWG не перенастраивается.")
    if not yes("Начать установку?", True):
        return
    protected = host_guard.snapshot()
    if own and not resume:
        subprocess.run([*https, "--prepare-site"], check=True)
    subprocess.run(cmd, check=True)
    if https and not own:
        print("VLESS установлен. Если выпуск сертификата прервётся, повторите только", *https)
        print("Для отдельной настройки бота, статистики и Доктора используйте bash install.sh --vless-tools.")
        subprocess.run(https, check=True)
    if shared != "0":
        subprocess.run(["az-vless", "settings", "--shared-443", "on", "--yes"], check=True)
        if shared == "2":
            subprocess.run(["az-vless", "settings", "--shared-443", "only", "--yes"], check=True)
    if os.environ.get("AZ_VLESS_TOOLS_INSTALLED") != "1":
        print("VLESS установлен. Теперь можно добавить общую статистику, Доктор и Telegram-бота.")
        print("Этот шаг можно повторить отдельно через bash install.sh --vless-tools.")
        subprocess.run([sys.executable, str(ROOT / "management.py")], check=True)
    subprocess.run(["az-vless", "doctor"], check=True)
    if sys.stdin.isatty() and (ROOT / "page_setup.py").is_file():
        subprocess.run([sys.executable, str(ROOT / "page_setup.py"), "--first"], check=True)
    host_guard.verify(protected)
    print("Готово. Создайте клиента в боте или командой az-vless add ИМЯ.")


def configure():
    cmd = ["az-vless", "settings"]
    current = json.loads(subprocess.check_output(cmd))
    print(json.dumps(current, ensure_ascii=False, indent=2))
    choices = [("Интервал обновления подписки в часах", "update-hours"),
               ("Значок AntiZapret в Happ, код страны, флаг или минус", "happ-az-flag"),
               ("Значок VPN (full) в Happ, код страны, флаг или минус", "happ-vpn-flag"),
               ("Название подписки, Enter для домена", "title"), ("Адрес выдачи", "host"), ("TCP-порт", "port"), ("SNI", "sni"),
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
    for i, (label, _) in enumerate(choices, 1):
        print(i, label)
    number = int(ask("Выберите пункт, 0 для выхода", "0"))
    if not number:
        return
    p.require(1 <= number <= len(choices), "Нет такого пункта")
    label, flag = choices[number - 1]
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
    elif flag not in ("rotate-sid", "rotate-keys", "transports", "disable-reality"):
        cmd.append(ask(label))
    if flag in ("fingerprint", "happ-fingerprint", "sniffing") and yes("Применить и к существующим клиентам?"):
        cmd.append("--existing")
    report = json.loads(subprocess.check_output([*cmd, "--plan"]))
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if "confirm" in report and cmd[-1] != "status" and yes("Применить?"):
        subprocess.run([*cmd, "--yes"], check=True)


if __name__ == "__main__":
    try:
        p.require(os.geteuid() == 0, "Нужен root")
        (configure if sys.argv[1:] == ["settings"] else install)()
    except (KeyboardInterrupt, EOFError):
        sys.exit("Ввод прерван")
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
