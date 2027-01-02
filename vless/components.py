"""Owner-confirmed additive installs. No general command execution from Telegram."""

import fcntl
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import subprocess as sp
import sys
import time
from contextlib import ExitStack
from pathlib import Path

import component_awg as awg
import management
import profiles
import site_certificate

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bot"))
import hub_update
import az_job_limits
import az_paths

STORE = Path("/var/lib/az-hub/components")
LOCK = Path("/run/az-hub-components.lock")
WEB_LOCK = Path("/run/az-hub-web-install.lock")
BASE = Path("/etc/az-subscription/base")
PAGE = Path("/etc/az-hub/page.json")
STATE = Path("/etc/antizapret-vless/state.json")
UNIT = "az-hub-component"
LABEL = {
    "awg2": "AmneziaWG 2.0",
    "awg31": "AmneziaWG 3.1",
    "vless": "VLESS Reality",
    "page": "Страница подключения",
    "home": "Заглушка",
}


class Refused(ValueError):
    pass


def check(ok, message):
    if not ok:
        raise Refused(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def port(value):
    check(re.fullmatch("[0-9]{1,5}", value) and 1 <= int(value) <= 65535, "Проверьте номер порта.")
    return str(int(value))


def run(args, *, preview=False):
    proc = sp.run(
        args,
        stdin=sp.DEVNULL,
        stdout=sp.PIPE if preview else None,
        stderr=sp.STDOUT,
        text=True,
        timeout=90 if preview else None,
    )
    if proc.returncode:
        if preview and proc.stdout:
            # Only known failure classes may be included in Telegram replies.
            text = proc.stdout.lower()
            for word, hint in (
                ("nginx", "Проверьте конфигурацию nginx и действующий HTTPS."),
                ("порт", "Проверьте свободные порты."),
                ("port", "Проверьте свободные порты."),
                ("sni", "Проверьте доступность цели REALITY."),
                ("dns", "Проверьте DNS и настройки домена."),
            ):
                if word in text:
                    raise Refused(hint)
        raise Refused("Проверка установщика не прошла. Проверьте параметры и состояние компонента.")
    return proc.stdout


def free_tcp(n):
    check(not run(["ss", "-Hlnt", "sport = :" + n], preview=True).strip(), "Занят TCP " + n)


def certificate_args(host, lines):
    try:
        cert = site_certificate.plan(host)
    except ValueError as exc:
        raise Refused(str(exc)) from None
    lines.append(cert.text)
    return ["--expected-cert", cert.token]


def web_plan(host, tls, page, lines):
    check("." in host and not host.replace(".", "").isdigit(), "Для HTTPS нужен домен.")
    check(tls not in ("80", "22", "18089"), "Выберите другой порт HTTPS.")
    check(
        not Path("/etc/nginx").exists() and not BASE.parent.exists(),
        "Обнаружен существующий сайт. Для своего nginx используйте мастер в CLI.",
    )
    free_tcp("80")
    free_tcp(tls)
    check(run(["getent", "ahostsv4", host], preview=True).strip(), "Нет A-записи домена.")
    if not page:
        cmd = ["bash", str(ROOT / "vless/https.sh"), "--prepare-site", "--host", host, "--port", tls]
        cmd.extend(certificate_args(host, lines))
        run(cmd + ["--plan"], preview=True)
        return cmd


def plan(bundle, kind, value):
    check(kind in LABEL and isinstance(value, str) and len(value) <= 300, "Проверьте параметры.")
    args = value.lower().split()
    base = BASE.read_text().strip() if BASE.exists() else ""
    lines = [LABEL[kind]]
    result = dict(kind=kind, commands=[])
    if kind == "home":
        old = json.loads(PAGE.read_text()) if PAGE.exists() else {}
        cmd = ["bash", str(ROOT / "install.sh"), "--home", "--on"]
        if base or old.get("base"):
            check(not args, "Используйте действующий домен HTTPS.")
            lines.append("Сохранится действующий домен HTTPS.")
        else:
            check(len(args) == 1, "Введите домен заглушки.")
            host = profiles.hostname(args[0])
            check("." in host and not host.replace(".", "").isdigit(), "Для HTTPS нужен домен.")
            check(run(["getent","ahostsv4",host],preview=True).strip(), "Нет A-записи домена.")
            cmd += ["--host", host]
            lines.append(f"https://{host}/")
            cmd.extend(certificate_args(host, lines))
        lines.append(run(cmd + ["--plan"], preview=True).strip())
        lines.append("Заглушка включится на HTTPS 443. Шаблон выбирается один раз. Доступ клиентам не выдаётся.")
        result["commands"].append(cmd)
    elif kind == "page":
        old = json.loads(PAGE.read_text()) if PAGE.exists() else {}
        check(not (old.get("enabled") and old.get("base")), "Выдача уже включена.")
        cmd = ["bash", str(ROOT / "install.sh"), "--page"]
        if base or old.get("base"):
            check(not args, "Сохраните действующий адрес.")
            check(old.get("managed") is not False, "Для внешнего nginx используйте мастер в CLI.")
            lines.append("Сохранится действующий адрес HTTPS. Nginx перечитает конфигурацию.")
        else:
            check(len(args) in (1, 2), "Введите домен и, при необходимости, порт HTTPS.")
            host = profiles.hostname(args[0])
            tls = port(args[1] if len(args) > 1 else "8443")
            web_plan(host, tls, True, lines)
            cmd += ["--host", host, "--port", tls]
            lines.append(f"https://{host}:{tls}/connect/")
            cmd.extend(certificate_args(host, lines))
        run(cmd + ["--plan"], preview=True)
        result["commands"].append(cmd + ["--yes", "--no-home"])
        lines.append("Заглушка управляется отдельно в меню компонентов.")
        lines.append("Откроется выдача новых страниц. Состав старых ссылок сохранится.")
    elif kind == "vless":
        check(
            not STATE.exists()
            and not shutil.which("az-vless")
            and not Path("/opt/antizapret-vless/current").exists(),
            "Найден VLESS или его сохранённое состояние. Повторная установка запрещена.",
        )
        check(platform.machine() == "x86_64", "Для этой архитектуры установите Xray через CLI.")
        selective = args[-1:] == ["--disconnect"]
        if selective:
            args.pop()
        check(1 <= len(args) <= 3, "Введите адрес, порт REALITY и при необходимости порт HTTPS.")
        host = profiles.hostname(args[0])
        tcp = port(args[1] if len(args) > 1 else "443")
        free_tcp(tcp)
        lines.append(f"Вход TCP REALITY · {host}:{tcp}. Проверка SHA-256.")
        if selective:
            lines.append("Xray · адресное отключение. Предварительная сборка из исходников. "
                         "Нужны доступ к GitHub, go.dev и прокси Go, время и место в /tmp.")
        else:
            lines.append("Xray · штатная сборка. При отзыве уже открытые потоки могут сохраниться.")
        if len(args) == 3:
            check(not base, "Уже есть HTTPS. Укажите только адрес и порт REALITY.")
            tls = port(args[2])
            check(tcp not in ("80", tls), "Для REALITY и HTTPS нужны разные порты.")
            result["commands"].append(web_plan(host, tls, False, lines))
            base = f"https://{host}:{tls}/az"
        cmd = [
            sys.executable,
            str(ROOT / "vless/manage.py"),
            "install",
            "--download",
            "--host",
            host,
            "--port",
            tcp,
        ]
        if selective:
            # Bind the build to the canonical request, including worker revalidation.
            args.append("--disconnect")
            cmd.append("--disconnect")
        if base:
            cmd += ["--base", base]
            lines.append("Подписки · " + base)
        else:
            lines.append("Без HTTPS-подписок. Доступны файлы и ключи.")
        report = json.loads(run(cmd + ["--plan"], preview=True))
        result["networks"] = [report[k] for k in ("az", "vpn", "transit", "fake")]
        lines.append("Подсети · " + ", ".join(map(str, result["networks"])))
        result["commands"].append(cmd)
    else:
        check(len(args) in (1, 3), "Введите адрес входа и, при необходимости, два UDP-порта.")
        host = profiles.hostname(args[0])
        ports = ",".join(port(x) for x in args[1:])
        try:
            new = awg.inspect(kind, host, ports)
        except ValueError as exc:
            # Never echo file contents, commands, or arbitrary parser errors.
            if str(exc) in (
                "Эта версия уже установлена",
                "Остались файлы этой версии. Перезапись запрещена.",
                "Нет маршрутов AntiZapret в wireguard/ips",
                "Не удалось определить штатный DNS полного VPN",
            ):
                raise Refused(str(exc)) from None
            raise Refused("Проверьте свободные UDP-порты, подсети и файлы действующего AWG.") from None
        result["awg"] = new
        args = [host] + [str(i["port"]) for i in new["services"]]
        lines.append("Адрес входа · " + host)
        for name, item in zip(("AntiZapret", "Полный VPN"), new["services"]):
            lines.append(f"{name} · UDP {item['port']} · {item['net']} · DNS {item['dns']}")
        lines.append("Два новых интерфейса, пресет medium. Откройте эти UDP-порты у хостера.")
        lines.append(
            "Может понадобиться установка пакетов и "
            + ("модуля DKMS." if kind == "awg2" else "amneziawg-go.")
        )
    result["value"] = " ".join(args)
    result["text"] = "\n".join(lines)
    # Temporary extraction directories differ between preview and execution.
    paths = [PAGE, PAGE.with_name("appearance.json"), BASE, awg.aw.ETC / "services.env", awg.WG / "antizapret.conf", awg.WG / "vpn.conf"]
    stamp = [digest(bundle.read_bytes())] + [
        digest(p.read_bytes()) if p.exists() else None for p in paths
    ]
    result["digest"] = digest(
        json.dumps([result, stamp], sort_keys=True).replace(str(ROOT), "$ROOT").encode()
    )
    return result


def status(state, message, job):
    management.replace(
        STORE / "result.json",
        json.dumps(
            dict(state=state, message=message, job=job, time=int(time.time())), ensure_ascii=False
        ).encode(),
        0o600,
    )


def active():
    return sp.run(["systemctl", "is-active", "--quiet", UNIT], capture_output=True).returncode == 0


def start(bundle, request):
    check(request.get("kind") in LABEL, "Неизвестный компонент.")
    check(not active(), "Установка уже выполняется.")
    check(0 <= time.time() - request["issued"] <= 120, "Подтверждение устарело. Откройте план заново.")
    job = secrets.token_hex(10)
    folder = STORE / job
    folder.mkdir(mode=0o700)
    (folder / "request.json").write_text(json.dumps(request))
    status("running", "Повторная проверка плана", job)
    try:
        sp.run(
            [
                "systemd-run",
                "--quiet",
                "--collect",
                "--unit=" + UNIT,
                *hub_update.job_properties(request["kind"]),
                "--property=Type=exec",
                "--property=StandardOutput=append:" + str(folder / "install.log"),
                "--property=StandardError=inherit",
                "--setenv=NEEDRESTART_MODE=l",
                "--setenv=DEBIAN_FRONTEND=noninteractive",
                "/usr/bin/python3",
                "-IB",
                str(bundle),
                "worker",
                job,
            ],
            check=True,
            stdout=sp.DEVNULL,
        )
    except (OSError, sp.SubprocessError):
        status("error", "Не удалось запустить установщик.", job)
        raise
    return dict(job=job)


def worker(bundle, job):
    check(re.fullmatch("[a-f0-9]{20}", job), "Неверная операция.")
    folder = STORE / job
    try:
        request = json.loads((folder / "request.json").read_text())
        if "role" in request:
            os.environ["AZ_HUB_JOB_ROLE"] = request["role"]
        az_job_limits.check_manager()
        with ExitStack() as stack:
            if request["kind"].startswith("awg"):
                lock = stack.enter_context(awg.aw.LOCK.open("a"))
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            current = plan(bundle, request["kind"], request["value"])
            check(current["digest"] == request["digest"], "План изменился. Запросите новый.")
            for path in (
                PAGE,
                PAGE.with_name("appearance.json"),
                BASE,
                awg.aw.ETC / "services.env",
                az_paths.data(awg.aw.DEST) / "install-state.env",
                az_paths.data(awg.aw.DEST) / "client-registry.json",
            ):
                if path.is_file():
                    target = folder / "before" / path.relative_to("/")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(path, target)
            title = LABEL[current["kind"]]
            status("running", "Устанавливается " + title, job)
            az_job_limits.check_manager()
            if "awg" in current:
                awg.install(current["awg"])
            else:
                for cmd in current["commands"]:
                    az_job_limits.check_manager()
                    try:
                        run(cmd)
                    finally:
                        az_job_limits.check_manager()
                if current["kind"] == "home":
                    import page_style
                    check(page_style.read()["public"], "Заглушка не включена.")
                else:
                    unit = "az-vless.service" if current["kind"] == "vless" else "az-hub-page.socket"
                    run(["systemctl", "is-active", "--quiet", unit])
            status("ok", title + " · установка завершена. Откройте главное меню.", job)
    except Exception as exc:
        import traceback

        traceback.print_exc()
        hint = str(exc) if isinstance(exc, Refused) else "Установка прервана."
        if isinstance(exc, az_job_limits.Revoked):
            hint = "Права изменились. Проверьте состояние компонента и запросите новый план."
        status("error", hint + "\nПроверьте журнал на сервере " + str(folder / "install.log"), job)
        raise


def issuance(data):
    """Gate creation of grants only. Never rewrite a URL or redeploy nginx."""
    with LOCK.open("a") as lock, WEB_LOCK.open("a") as web:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(web, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check(PAGE.is_file() and not PAGE.is_symlink(), "Сначала настройте страницу.")
        source = PAGE.read_bytes()
        current = json.loads(source)
        check(current.get("base") and type(current.get("enabled")) is bool, "Проверьте настройки страницы.")
        if "enabled" not in data:
            return dict(enabled=current["enabled"], revision=digest(source))
        check(type(data["enabled"]) is bool and data.get("revision") == digest(source),
              "Настройки страницы изменились. Откройте меню заново.")
        check(not active() and not Path("/var/lib/az-hub/update/pending.json").exists(),
              "Дождитесь завершения установки или восстановления.")
        if data["enabled"]:
            run(["systemctl", "is-active", "--quiet", "az-hub-page.socket"])
        check(PAGE.read_bytes() == source, "Настройки страницы изменились.")
        current["enabled"] = data["enabled"]
        import page_setup
        management.replace(PAGE, page_setup.encode(current), 0o600)
        return dict(enabled=current["enabled"])


def request(bundle, data):
    op = data["op"]
    if op == "issuance":
        return issuance(data)
    if op in ("appearance", "icon"):
        import page_style
        try:
            if op == "icon":
                return dict(icon=page_style.make_icon(data["value"]))
            return page_style.action(data)
        except ValueError as exc:
            raise Refused(str(exc)) from None
    if op == "status":
        path = STORE / "result.json"
        if not path.exists():
            return dict(state="idle", message="Установок пока не было.")
        result = json.loads(path.read_text())
        if result["state"] == "running" and not active() and time.time() - result["time"] > 10:
            result.update(state="error", message="Служба остановлена. Проверьте журнал на сервере.")
        return result
    if op == "plan":
        item = plan(bundle, data["kind"], data["value"])
        return {k: item[k] for k in ("kind", "value", "digest", "text")}
    check(op == "start", "Неизвестное действие.")
    STORE.mkdir(parents=True, mode=0o700, exist_ok=True)
    with LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check(not Path("/var/lib/az-hub/update/pending.json").exists(),
              "Дождитесь восстановления AZ Hub. Проверьте результат обновления.")
        return start(bundle, data)


if __name__ == "__main__":
    os.umask(0o077)
    os.environ.update(NEEDRESTART_MODE="l", DEBIAN_FRONTEND="noninteractive")
    bundle = Path(sys.argv[1])
    if len(sys.argv) > 2:
        worker(bundle, sys.argv[3])
    else:
        try:
            print(json.dumps(request(bundle, json.load(sys.stdin)), ensure_ascii=False))
        except Exception as exc:
            print(
                json.dumps(
                    dict(
                        error=str(exc)
                        if isinstance(exc, Refused)
                        else "Проверьте параметры, зависимости и состояние сервера."
                    ),
                    ensure_ascii=False,
                )
            )
