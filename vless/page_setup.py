"""Install the independent AZ Hub page. No changes to VPN peers or tunnels."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile
import time
from urllib.parse import urlsplit

import management
import home_site
import page_style
import subscription_port as https
import site_certificate

SRC = Path(__file__).resolve().parent
sys.path.insert(0, str(SRC.parent / "overlay/bin"))
import host_guard
from management import az_paths
import az_prompt
import az_install_report as report

# The installed 1.8 updater imports this checkout before calling its own
# preflight. Newer updaters call the preflight API directly.
if __name__ == "page_setup" and (SRC / "update_preflight.py").is_file():
    import update_preflight
    update_preflight.attach_180()

APP = Path("/opt/az-hub-page")
TOOLS = Path("/opt/antizapret-awg")
POLICY = Path("/etc/az-hub/page.json")
BASE = Path("/etc/az-subscription/base")
LOCATION = BASE.parent / "pages/az-hub.conf"
GUIDE_INCLUDE = b"    include /opt/az-hub-page/[r]eading-unix.conf;\n"
UNITS = Path("/etc/systemd/system")
TEMPLATE = Path("/opt/antizapret-vless/current/subscription-tls.conf.in")
SOCKET = "az-hub-page.socket"
SOCKET_UNIT = b"""[Unit]
Description=AZ Hub connection pages
[Socket]
ListenStream=/run/az-hub-page.sock
SocketGroup=www-data
SocketMode=0660
Accept=yes
MaxConnections=16
RemoveOnStop=yes
[Install]
WantedBy=sockets.target
"""
SERVICE = b"""[Unit]
Description=AZ Hub single connection page request
[Service]
ExecStart=/usr/bin/python3 -IB /opt/az-hub-page/page_server.py
StandardInput=socket
StandardOutput=socket
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=tmpfs
BindReadOnlyPaths=-/root/antizapret/client/wireguard -/root/antizapret/client/amneziawg -/root/antizapret/client/openvpn
BindReadOnlyPaths=-/root/antizapret/setup -/root/antizapret/result/mikrotik-wireguard-routes.txt -/root/antizapret/result/tp-link-openvpn-routes.txt
PrivateTmp=yes
UMask=0077
RuntimeMaxSec=12
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def run(*args):
    sp.run(args, check=True)


def config():
    return json.loads(POLICY.read_bytes()) if POLICY.exists() else {}


def encode(data):
    return (json.dumps(data, ensure_ascii=False, indent=2)+"\n").encode()


def managed_site(base, body):
    # Only upgrade known templates. Keep every listener, TLS transport and legacy header.
    host = urlsplit(base).hostname
    plain, mode = https.unpack(body)
    ports = [int(p) for p in re.findall(rb"(?m)^    listen (\d+) ssl(?: http2)? default_server;$", plain)]
    tls = re.search(rb"if \(\$server_port != (\d+)\)", plain)
    backend = re.search(rb"grpc_pass grpc://([0-9.]+:14445);", plain)
    require(urlsplit(base).port in ports, "Проверьте HTTPS-порт")
    expected = https.render(host, ports, int(tls[1]) if tls else 0, backend[1].decode() if backend else "")
    expected = https.shared_config(expected, host, backend[1].decode() if backend else "", mode)
    for version in (expected, expected.replace(b"        grpc_set_header X-Forwarded-For $remote_addr;\n", b"")):
        for variant in (version, page_style.legacy_home(version)):
            if body in (variant, https.without_page_includes(variant)):
                return variant
    raise ValueError("Сайт nginx изменён вручную. Для своего nginx используйте --external-base")


HTTP_GUIDE = b"    include /opt/az-hub-page/[r]eading.conf;\n"


def http_sites(host: str) -> tuple[bytes, bytes]:
    site = (SRC/"subscription-http.conf.in").read_bytes().replace(b"HOST_NAME", host.encode("ascii"))
    return site, site.replace(HTTP_GUIDE, b"")


def managed_http(base: str) -> dict[Path, bytes]:
    """Migrate only the exact old AZ Hub ACME listener, never a custom site."""
    path = https.SITE.with_name("az-http.conf")
    host = urlsplit(base).hostname
    if not host or path.is_symlink() or not path.is_file():
        return {}
    site, legacy = http_sites(host)
    return {path: site} if path.read_bytes() == legacy else {}


def guide_assets():
    return {APP/"reading.conf": home_site.routes(),
            APP/"reading-unix.conf": home_site.routes(private=True),
            APP/"home_site.py": (SRC/"home_site.py").read_bytes(),
            APP/"home-nginx.conf": (SRC/"home-nginx.conf").read_bytes()}


def files(policy):
    result = {UNITS / SOCKET: (SOCKET_UNIT, 0o644),
              UNITS / "az-hub-page@.service": (SERVICE, 0o644)}
    for name in ("page_server.py", "feed.py", "profiles.py", *page_style.SITES, "connect.html", "lean-qr.js", "page_style.py"):
        # Retain the baseline for --home --on to detect a hand-edited public.html.
        if name in page_style.SITES and (APP/name).exists() and page_style.HOME.is_file() and page_style.read()["site"] == name:
            continue
        result[APP/name] = ((SRC/name).read_bytes(), 0o644)
    shared = ("az_paths.py", "az_identity.py", *az_paths.REGISTRY_MODULES, *az_paths.MT_DELIVERY_MODULES,
              "az_clients.py", "az_access.py", "az_quota.py",
              "az_speed.py", "az_queues.py", "az_ovpn_speed.py", "az_vless_speed.py", "az_share.py", "az_incy.py", "az_router.py")
    for name in (*shared, "client_testa.py", "awg-export.py"):
        data = (SRC.parent/"overlay/bin"/name).read_bytes()
        result[APP/name] = (data, 0o644)
        if name in shared:
            result[TOOLS/name] = (data, 0o755)
    # Confirmed CLI writes use the audit journal even without the Telegram bot.
    result[TOOLS/"az_job_limits.py"] = ((SRC.parent/"overlay/bin/az_job_limits.py").read_bytes(), 0o644)
    result[TOOLS/"az_state_readers.py"] = ((SRC.parent/"overlay/bin/az_state_readers.py").read_bytes(), 0o644)
    result[TOOLS/"az_audit.py"] = ((SRC.parent/"overlay/bin/az_audit.py").read_bytes(), 0o644)
    result[TOOLS/"az_approval.py"] = ((SRC.parent/"overlay/bin/az_approval.py").read_bytes(), 0o644)
    result[APP/"nginx.conf"] = ((SRC/"page-nginx.conf").read_bytes(), 0o644)
    result.update({k: (v, 0o644) for k, v in guide_assets().items()})
    home = result[APP/"home-nginx.conf"][0]
    if policy["managed"]:
        result.update({k: (v, 0o644) for k, v in managed_http(policy["base"]).items()})
        result[LOCATION] = (result[APP/"nginx.conf"][0] + b"\n" + home, 0o644)
        result[APP/"nginx.conf"] = (result[APP/"nginx.conf"][0] + b"\n" + GUIDE_INCLUDE, 0o644)
        result[https.SITE] = (managed_site(policy["base"], https.SITE.read_bytes()), 0o644)
        if TEMPLATE.exists():
            new = (SRC/"subscription-tls.conf.in").read_bytes()
            require(TEMPLATE.read_bytes() in (new, https.without_page_includes(new)),
                    "Проверьте шаблон nginx установленного VLESS")
            result[TEMPLATE] = (new, TEMPLATE.stat().st_mode & 0o777)
    return result


def check(base):
    # A nonexistent token must reach our own handler, not nginx's default 404.
    url = urlsplit(base)
    for attempt in range(5):
        if attempt:
            time.sleep(.5)
        response = sp.run(["curl","-q","-sS","--noproxy","*","--max-time","10",
                           "--resolve",f"{url.hostname}:{url.port}:127.0.0.1",
                           "-D","-","-o","/dev/null",base+"/"+"0"*64], capture_output=True)
        if (not response.returncode and b" 404" in response.stdout and
                b"x-az-page: 1" in response.stdout.lower()):
            return
    raise ValueError("Проверка HTTPS страницы не прошла")


def prepare_data():
    # Called only by the direct installer. The combined updater deploys the
    # web files first and performs the switch later, under its own journal.
    if (TOOLS.parts[-2:] != ("opt", "antizapret-awg") or az_paths.data(TOOLS) != TOOLS
            or management.AWG.exists()
            or any((UNITS / name).exists() for name in (management.BOT, "awg-stats.service"))
            or any((TOOLS / name).exists() for name in (".layer-rev", ".layer-branch"))):
        return
    import fcntl
    with management.LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not management.existing_layout(TOOLS):
            az_paths.activate(TOOLS)
        elif TOOLS == az_paths.PROGRAM:
            az_paths.deploy()


def deploy(policy):
    protected = host_guard.snapshot()
    desired = files(policy)
    APP.mkdir(parents=True,exist_ok=True)
    APP.chmod(0o755)
    desired[POLICY] = (encode(policy), 0o600)
    for path in desired:
        require(not path.is_symlink() and (not path.exists() or path.is_file()), f"Проверьте {path}")
    previous = {p:(p.read_bytes(),p.stat().st_mode & 0o777) if p.exists() else None for p in desired}
    active = sp.run(["systemctl","is-active","--quiet",SOCKET]).returncode == 0
    enabled = sp.run(["systemctl","is-enabled","--quiet",SOCKET]).returncode == 0
    backup = Path(tempfile.mkdtemp(prefix="az-page-",dir="/root"))
    for path, old in previous.items():
        if old:
            copy = backup / path.relative_to("/")
            copy.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(path,copy)
    print("Копия прежних файлов",backup)
    changed = []
    try:
        for path, data in desired.items():
            if path != POLICY and previous[path] != data:
                management.replace(path,*data)
                changed.append(path)
        run("systemctl","daemon-reload")
        run("systemctl","enable","--now",SOCKET)
        if policy["managed"]:
            run("nginx","-t")
            run("systemctl","reload","nginx")
            base = policy["base"]
            if https.SITE in desired and https.unpack(desired[https.SITE][0])[1] == "only":
                base = "https://" + urlsplit(base).hostname + ":443/connect"
            check(base)
        host_guard.verify(protected)
        if previous[POLICY] != desired[POLICY]:
            management.replace(POLICY,*desired[POLICY])
    except BaseException:
        # Stop and disable before removing the unit that systemctl needs to find.
        if not active:
            sp.run(["systemctl","stop",SOCKET],check=False)
        if not enabled:
            sp.run(["systemctl","disable",SOCKET],check=False)
        for path in reversed(changed):
            if previous[path]:
                management.replace(path,*previous[path])
            else:
                path.unlink(missing_ok=True)
        run("systemctl","daemon-reload")
        if policy["managed"]:
            run("nginx","-t")
            run("systemctl","reload","nginx")
        raise


def yes(label, default=True):
    return az_prompt.confirm(label, default)


def home_install(host="", *, plan=False, expected=""):
    """Provision just the public root. Do not start a client page or issue access."""
    policy = page_style.home_policy()
    if policy.get("base"):
        domain = urlsplit(policy["base"]).hostname
        require(not host or host == domain, "Используйте действующий домен HTTPS.")
        if not policy.get("managed"):
            require((APP/"page_style.py").is_file(), "Подготовьте файлы для своего nginx через --page.")
            return
        if not https.SITE.exists() and (BASE.parent/"guard/standalone.conf").is_file():
            url = urlsplit(policy["base"])
            require(url.port and BASE.read_text().strip() == f"https://{domain}:{url.port}/az",
                    "Проверьте адрес незавершённой установки HTTPS.")
            certificate = site_certificate.plan(domain, expected)
            print(certificate.text)
            if plan:
                return certificate
            run("bash", str(SRC/"https.sh"), "--page-site", "--host", domain, "--port", str(url.port),
                "--expected-cert", certificate.token)
    else:
        require(host and re.fullmatch(r"[a-z0-9.-]+", host) and "." in host, "Введите домен заглушки.")
        require(not Path("/etc/nginx").exists() and not BASE.parent.exists(),
                "Найден другой HTTPS. Автоматическая замена запрещена.")
        state = json.loads(page_style.VLESS.read_bytes()) if page_style.VLESS.exists() else {}
        shared = 443 in page_style.reality_ports(state)
        if shared:
            page_style.check_shared(state, host)
        port = 8443 if shared else 443
        for n in (80, port):
            require(not page_style.command("ss", "-Hlnt", "sport = :"+str(n)).strip(), f"TCP {n} занят.")
        certificate = site_certificate.plan(host, expected)
        print(f"HTTPS · {host} · TCP 443.")
        if shared:
            print("REALITY останется на 443. Базовый HTTPS займёт также TCP 8443.")
        print(certificate.text)
        if plan:
            return certificate
        run("bash", str(SRC/"https.sh"), "--page-site", "--host", host, "--port", str(port),
            "--expected-cert", certificate.token)
        policy = page_style.home_policy()
    assets = managed_guide(policy)
    assets.update({APP/name:(SRC/name).read_bytes() for name in page_style.SITES})
    install_guide(assets, lambda: set_home(True), plan=plan)


def managed_guide(policy):
    require(https.SITE.is_file(), "Проверьте управляемый HTTPS.")
    # A connection page already supplies the exact root location, even when
    # new links are disabled. Keep its include and its running socket intact.
    snippet = (SRC/"home-nginx.conf").read_bytes()
    combined = (SRC/"page-nginx.conf").read_bytes() + b"\n" + snippet
    require(not LOCATION.is_symlink() and (not LOCATION.exists() or
            LOCATION.read_bytes() in (snippet, combined, page_style.legacy_home(snippet),
                                      page_style.legacy_home(combined))), "Проверьте файл nginx для страниц AZ Hub.")
    site = https.SITE.read_bytes()
    updated = managed_site(policy["base"], site)
    host = urlsplit(policy["base"]).hostname
    before, after = page_style.front_plan(host, True, installing=True)
    assets = guide_assets()
    assets.update(managed_http(policy["base"]))
    # On a shared port, even old VLESS versions already include this file.
    # Home-only installations must not implicitly enable /connect/.
    extra = APP/"nginx.conf"
    page = (SRC/"page-nginx.conf").read_bytes()
    current = extra.read_bytes() if extra.is_file() and not extra.is_symlink() else b""
    require(current in (b"", GUIDE_INCLUDE, page, page + b"\n" + GUIDE_INCLUDE),
            "Проверьте конфигурацию страницы подключения.")
    assets[extra] = (page + b"\n" if current.startswith(page) else b"") + GUIDE_INCLUDE
    if before and before != after and after and before == page_style.legacy_home(after):
        assets[page_style.FRONT] = after
    assets[LOCATION] = combined if LOCATION.exists() and LOCATION.read_bytes() in (
        combined, page_style.legacy_home(combined)) else snippet
    if updated != site:
        assets[https.SITE] = updated
    return assets


def install_guide(assets, finish, *, plan=False):
    require(all(not path.is_symlink() and (not path.exists() or path.is_file()) for path in assets),
            "Проверьте файлы заглушки.")
    require(not APP.is_symlink() and (not APP.exists() or APP.is_dir()), "Проверьте каталог заглушки.")
    if not (APP/"page_style.py").exists() and not (APP/"home-nginx.conf").exists():
        require(all(not path.exists() or path.read_bytes() == data for path, data in assets.items()
                    if path.parent == APP), "Шаблоны заглушки изменены вручную.")
    if plan:
        return
    APP.mkdir(mode=0o755, parents=True, exist_ok=True)
    APP.chmod(0o755)
    previous = {path:(path.read_bytes(),path.stat().st_mode & 0o777) if path.exists() else None
                for path in assets}
    changed = []
    try:
        for path, data in assets.items():
            if previous[path] is None or previous[path][0] != data:
                management.replace(path,data,0o644)
                changed.append(path)
        if any(path.suffix == ".conf" for path in changed) and LOCATION in assets:
            run("nginx","-t")
            run("systemctl","reload","nginx")
        finish()
    except BaseException:
        for path in reversed(changed):
            if previous[path] is None:
                path.unlink(missing_ok=True)
            else:
                management.replace(path,*previous[path])
        if any(path.suffix == ".conf" for path in changed) and LOCATION in assets:
            run("nginx","-t")
            run("systemctl","reload","nginx")
        raise


def set_home(enabled, current=None):
    current = current or page_style.action({})
    if current["settings"]["public"] != enabled:
        request = dict(key="public", value=enabled)
        page_style.action(request)
        page_style.action(dict(request, apply=True, revision=current["revision"]))


def refresh_home(policy):
    """Refresh only an enabled, unmodified copy of the selected template."""
    import fcntl
    with page_style.CONFIG.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        settings = page_style.read()
        require(settings["public"] and settings["site"] in page_style.SITES,
                "Состояние заглушки изменилось. Повторите команду.")
        template = APP / settings["site"]
        public = page_style.HOME
        require(not APP.is_symlink() and all(p.is_file() and not p.is_symlink() for p in (template, public)),
                "Проверьте файлы заглушки.")
        previous = template.read_bytes()
        content = page_style.landing(settings)
        if public.read_bytes() != previous:
            print("Файл public.html отличается от шаблона. Оставлен без изменений.")
            return

        def finish():
            undo = []
            try:
                page_style.update_public(content, undo)
                if content != previous:
                    management.replace(template, content, 0o644)
            except BaseException:
                page_style.restore_public(undo)
                raise

        if policy.get("managed"):
            with open("/run/az-vless.lock", "a") as vless_lock:
                fcntl.flock(vless_lock, fcntl.LOCK_EX)
                install_guide(managed_guide(policy), finish)
        else:
            install_guide(guide_assets(), finish)
            print("Для своего nginx проверьте настройки и перечитайте конфигурацию.")


def home_main(argv):
    parser = argparse.ArgumentParser(description="Заглушка на HTTPS 443")
    parser.add_argument("--host", default="")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--on", action="store_true", help="Установить и включить")
    group.add_argument("--off", action="store_true", help="Выключить, сохранив шаблон")
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--expected-cert", default="", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    expected = args.expected_cert
    require(args.plan or os.geteuid()==0, "Нужен root")
    policy = page_style.home_policy()
    old = page_style.read()
    active = old["public"]
    installed = bool(old["site"])
    host = args.host.strip().lower()
    require(not (args.off and host), "Для выключения используйте --home --off без домена.")
    print("Заглушка на HTTPS 443 ·", "включена" if active else "выключена" if installed else "не установлена")
    print("Обычный сайт без ссылок и данных клиентов. При первом включении шаблон выбирается случайно.")
    visual = az_prompt.interactive() and not (args.plan or args.on or args.off)
    if visual:
        wanted = az_prompt.select_value("Публичная главная", (True, False), active or not installed,
                                        "HTTPS · TCP 443. Страницы клиентов и подписки сохраняются.",
                                        labels=("Включить заглушку", "Выключить заглушку"))
    else:
        wanted = args.on or (not args.off and (args.plan or yes("Включить заглушку?", active or not installed)))
    if not wanted:
        if active and not args.plan:
            if visual and not az_prompt.review("Публичная главная", [
                    "Отключить только публичный сайт. VLESS и подписки продолжат работу."], "Выключить"):
                return
            set_home(False)
        print("Заглушка выключена." if not args.plan else "План отключения заглушки.")
        return
    if not policy.get("base") and not host and not (args.plan or args.on):
        host = az_prompt.field("Домен заглушки (Enter — отложить)").lower()
        if not host:
            print("Установку можно продолжить через bash install.sh --home")
            return
    if visual:
        domain = urlsplit(policy["base"]).hostname if policy.get("base") else host
        lines = [f"Публичный сайт · https://{domain}/", "TCP 443 · без данных клиентов"]
        if not policy.get("base") or (policy.get("managed") and not https.SITE.exists()):
            certificate = home_install(host, plan=True, expected=expected)
            if certificate:
                expected = certificate.token
                lines.append(certificate.text)
            if not policy.get("base") and page_style.VLESS.exists():
                if 443 in page_style.reality_ports(json.loads(page_style.VLESS.read_bytes())):
                    lines.append("REALITY остаётся на 443. HTTPS также займёт 8443.")
        if policy.get("managed") is False:
            lines.append("Конфигурацию внешнего nginx нужно подключить вручную.")
        if not az_prompt.review("Проверка сайта", lines, "Включить заглушку"):
            return
    if installed and policy.get("base"):
        print("Адрес · https://" + urlsplit(policy["base"]).hostname + "/")
        require(not host or host == urlsplit(policy["base"]).hostname, "Используйте действующий домен HTTPS.")
        if not active:
            page_style.action(dict(key="public",value=True))
        if not args.plan:
            if active and args.on:
                refresh_home(policy)
            elif not active and policy.get("managed"):
                home_install(host, expected=expected)
            elif not active:
                install_guide(guide_assets(), lambda: set_home(True))
                print("Для своего nginx проверьте настройки и перечитайте конфигурацию.")
            else:
                set_home(True)
            print("Заглушка включена ·", page_style.action({})["root"])
        return
    if args.plan or (not visual and not args.on and (not policy.get("base") or (policy.get("managed") and not https.SITE.exists()))):
        certificate = home_install(host, plan=True, expected=expected)
        if certificate:
            expected = certificate.token
        if args.plan or not yes("Настроить HTTPS и включить заглушку?"):
            return
    if policy.get("managed") is False:
        home_install(host, plan=True)
        set_home(True)
        print("Подключите /opt/az-hub-page/home-nginx.conf в свободном корне HTTPS-сайта на 443.")
    else:
        home_install(host, expected=expected)
    print("Заглушка включена ·", page_style.action({})["root"])


def public_home(first=False):
    current = page_style.action({})
    enabled = current["settings"]["public"]
    print("Публичная главная (заглушка) ·", current["root"])
    print("Обычный сайт только на HTTPS 443. При первом включении AZ Hub выберет шаблон.")
    print("На главной нет имён клиентов и ссылок. Личные страницы и подписки останутся по своим адресам.")
    if not current["managed"]:
        print("Для своего nginx потребуется вручную подключить home-nginx.conf.")
    wanted = yes("Установить и включить заглушку?", enabled or (first and current["managed"]))
    set_home(wanted, current)
    print("Публичная главная включена." if wanted else "Публичная главная выключена.")
    if wanted and not current["managed"]:
        print("Подключите /opt/az-hub-page/home-nginx.conf в свободном корне HTTPS-сайта на 443.")


def main():
    if sys.argv[1:2] == ["--home"]:
        return home_main(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host")
    parser.add_argument("--port",type=int)
    parser.add_argument("--expected-cert", default="", help=argparse.SUPPRESS)
    parser.add_argument("--external-base",help="https://example.org/connect для своего nginx")
    parser.add_argument("--yes",action="store_true")
    parser.add_argument("--no-home",action="store_true",help="Пропустить установку заглушки")
    parser.add_argument("--off",action="store_true",help="Отключить новую выдачу, сохранить выданные адреса")
    parser.add_argument("--first",action="store_true",help=argparse.SUPPRESS)
    parser.add_argument("--plan",action="store_true")
    args = parser.parse_args()
    old = config()
    report.mark("page")
    if args.first and old:
        report.mark("page", "keep")
        print("Сохранён прежний выбор страницы подключения.")
        return
    require(args.plan or os.geteuid()==0,"Нужен root")
    visual = az_prompt.interactive() and not (args.yes or args.plan or args.off)
    if visual:
        enabled = az_prompt.select_value("Страница подключения", (True, False), old.get("enabled", True),
                                         "Ранее выданные ссылки и подписки сохранятся.",
                                         labels=("Включить выдачу по HTTPS", "Отключить новую выдачу"))
    else:
        enabled = not args.off and (args.yes or args.plan or yes(
            "Включить выдачу страниц подключения по HTTPS?", old.get("enabled", True)))
    if not enabled:
        if visual and not az_prompt.review("Страница подключения",
                                          ["Новые страницы не выдаются. Прежние ссылки сохранятся."],
                                          "Отключить выдачу"):
            return
        if not args.plan:
            management.replace(POLICY,encode(dict(old,enabled=False)),0o600)
        report.mark("page", "off")
        print("Новые страницы отключены. Ранее выданные ссылки и подписки сохраняются.")
        if not (args.off or args.plan or args.no_home or old) and sys.stdin.isatty():
            home_main([])
        return
    external = args.external_base or (old.get("base") if old.get("managed") is False else None)
    fresh = False
    if external:
        require(not (BASE.exists() and not old.get("base") and page_style.read()["site"]),
                "Для установленной заглушки сохраните управляемый HTTPS.")
        require(not https.SITE.exists() or https.unpack(https.SITE.read_bytes())[1] == "off",
                "Сначала отключите общий HTTPS 443")
        require(not args.host and not args.port and re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]+)?/connect",external),
                "Укажите HTTPS-адрес с путём /connect")
        base = external
    elif BASE.exists():
        site = BASE.read_text().strip()
        url = urlsplit(site)
        require(site == f"https://{url.hostname}:{url.port}/az" and
                args.host in (None,url.hostname) and args.port in (None,url.port),
                "Используйте домен и порт действующей HTTPS-подписки")
        base = site.removesuffix("/az")+"/connect"
        if not https.SITE.exists() and not old.get("base") and (BASE.parent/"guard/standalone.conf").exists():
            fresh, host, port = True, url.hostname, url.port
            print("Продолжение настройки HTTPS.")
    else:
        fresh = True
        host = args.host or ("" if args.yes or args.plan else az_prompt.field(
            "Домен страницы (Enter — отложить до появления домена)").lower())
        if not host:
            require(not args.yes and not args.plan,"Укажите --host или --external-base")
            if not visual:
                management.replace(POLICY,encode(dict(enabled=False)),0o600)
            print("Когда появится домен, выполните bash install.sh --page")
            return
        port = args.port or (8443 if args.yes or args.plan else int(az_prompt.choice("TCP-порт HTTPS", "8443")))
        base = f"https://{host}:{port}/connect"
    if fresh:
        certificate = site_certificate.plan(host, args.expected_cert)
        provision = ("bash", str(SRC/"https.sh"), "--page-site", "--host", host, "--port", str(port),
                     "--expected-cert", certificate.token)
        print(certificate.text)
    require(not old.get("base") or (old.get("managed") and not external and not fresh) or old["base"]==base,
            "Сначала сохраните доступ по прежнему адресу")
    display = base
    if not external and https.SITE.exists() and https.unpack(https.SITE.read_bytes())[1] != "off":
        state = Path("/etc/antizapret-vless/state.json")
        if state.exists() and json.loads(state.read_bytes()).get("shared_443") in ("on", "only"):
            display = "https://" + urlsplit(base).hostname + "/connect"
    print("Страница подключения",display)
    print("Для своих иконок установщик при необходимости добавит пакет python3-pil.")
    policy = dict(base=base,managed=not bool(external),enabled=True)
    if args.plan:
        if fresh:
            run(*provision, "--plan")
        else:
            files(policy)
        print((SRC/"page-nginx.conf").read_text() if external else "Без изменения VPN и клиентов")
        return
    home_choice = None
    if visual:
        if fresh:
            run(*provision, "--plan")
        preview = [f"Адрес · {display}", "Ссылки и профили клиентов сохраняются."]
        if fresh:
            preview.extend([f"HTTPS · TCP {port}", certificate.text])
        if external:
            preview.append("Свой nginx · подключите nginx.conf вручную.")
        if not args.no_home and not old.get("base") and not page_style.CONFIG.exists():
            home_choice = az_prompt.select_value("Публичная главная", (True, False), not external,
                                                "Отдельный сайт на HTTPS 443. Данные клиентов останутся закрыты.",
                                                labels=("Включить заглушку", "Пропустить"))
            preview.append("Заглушка · " + ("включить на 443" if home_choice else "пропустить"))
            if home_choice and external:
                preview.append("Для главной подключите также home-nginx.conf.")
        preview.append("Для загрузки иконок может потребоваться пакет python3-pil.")
        if not az_prompt.review("Проверка страницы", preview, "Настроить страницу"):
            return
    if fresh:
        if not visual and not args.yes and not yes("Настроить HTTPS?"):
            management.replace(POLICY,encode(dict(old,enabled=False)),0o600)
            return
        report.mark("https")
        run(*provision)
        report.mark("https", "ok")
    page_result = "warn" if external else "ok"
    from az_job_limits import check_manager
    check_manager()
    # An optional image codec must never block existing pages or VPN access.
    if sp.run(["/usr/bin/python3", "-IB", "-c", "import PIL.Image"], capture_output=True).returncode:
        result = sp.run(["apt-get", "install", "-y", "--no-upgrade", "--no-install-recommends", "python3-pil"],
                        env=dict(os.environ, NEEDRESTART_MODE="l", DEBIAN_FRONTEND="noninteractive"))
        if result.returncode:
            page_result = "warn"
            print("Загрузка иконок недоступна. Для неё установите python3-pil.")
    check_manager()
    prepare_data()
    deploy(policy)
    report.mark("page", page_result)
    if not args.no_home and not old.get("base") and not page_style.CONFIG.exists():
        try:
            if home_choice is not None:
                if home_choice:
                    report.mark("home")
                    set_home(True)
                    report.mark("home", "ok")
                else:
                    report.mark("home", "skip")
            elif args.yes:
                if not external:
                    set_home(True)
            else:
                public_home(first=True)
        except (ValueError, OSError, sp.SubprocessError) as exc:
            report.mark("home", "warn")
            print("Личная страница установлена. Проверьте публичную главную отдельно.", exc, file=sys.stderr)
            print("Повторить настройку можно через bash install.sh --home", file=sys.stderr)
    if external:
        print("Подключите /opt/az-hub-page/nginx.conf внутри HTTPS server. См. инструкцию для своего nginx.")
    print("Выдача через карточку клиента или python3 /opt/antizapret-awg/az_clients.py options ID")
    if not args.first and not args.yes and yes("Настроить также управление клиентами, статистику и Telegram-бота?"):
        run(sys.executable,str(SRC/"management.py"),"--page-tools")


if __name__ == "__main__":
    try:
        import fcntl
        # Serialize provisioning across Telegram and CLI. Appearance changes have their own lock.
        if "--plan" in sys.argv or os.geteuid() != 0:
            main()
        else:
            with open("/run/az-hub-web-install.lock", "a") as lock:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise ValueError("Уже выполняется настройка HTTPS. Повторите позже.") from None
                with report.session(az_prompt.interactive() and not sys.argv[1:]):
                    try:
                        main()
                    except az_prompt.Cancelled:
                        print("Настройка отменена.")
    except az_prompt.Cancelled:
        print("Настройка отменена.")
    except (KeyboardInterrupt,EOFError,ValueError,OSError,sp.SubprocessError) as exc:
        label = "Заглушка" if "--home" in sys.argv else "Страница подключения"
        sys.exit(f"{label}: {exc}")
