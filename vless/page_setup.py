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
import page_style
import subscription_port as https

SRC = Path(__file__).resolve().parent
sys.path.insert(0, str(SRC.parent / "overlay/bin"))
import host_guard
import az_prompt
APP = Path("/opt/az-hub-page")
TOOLS = Path("/opt/antizapret-awg")
POLICY = Path("/etc/az-hub/page.json")
BASE = Path("/etc/az-subscription/base")
LOCATION = BASE.parent / "pages/az-hub.conf"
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
        if body in (version, https.without_page_includes(version)):
            return version
    raise ValueError("Сайт nginx изменён вручную. Для своего nginx используйте --external-base")


def files(policy):
    result = {UNITS / SOCKET: (SOCKET_UNIT, 0o644),
              UNITS / "az-hub-page@.service": (SERVICE, 0o644)}
    for name in ("page_server.py", "feed.py", "home.html", "home-stars.html", "home-clouds.html", "home-coffee.html", "connect.html", "lean-qr.js", "page_style.py"):
        result[APP/name] = ((SRC/name).read_bytes(), 0o644)
    for name in ("az_clients.py", "az_share.py", "client_testa.py", "awg-export.py"):
        data = (SRC.parent/"overlay/bin"/name).read_bytes()
        result[APP/name] = (data, 0o644)
        if name in ("az_clients.py", "az_share.py"):
            result[TOOLS/name] = (data, 0o755)
    result[APP/"nginx.conf"] = ((SRC/"page-nginx.conf").read_bytes(), 0o644)
    home = (SRC/"home-nginx.conf").read_bytes()
    result[APP/"home-nginx.conf"] = (home, 0o644)
    if policy["managed"]:
        result[LOCATION] = (result[APP/"nginx.conf"][0] + b"\n" + home, 0o644)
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


def public_home(first=False):
    current = page_style.action({})
    enabled = current["settings"]["public"]
    print("Публичная главная (заглушка) ·", current["root"])
    print("Обычный сайт только на HTTPS 443. При первом включении AZ Hub выберет шаблон.")
    print("На главной нет имён клиентов и ссылок. Личные страницы и подписки останутся по своим адресам.")
    if not current["managed"]:
        print("Для своего nginx потребуется вручную подключить home-nginx.conf.")
    wanted = yes("Включить публичную главную?", enabled or (first and current["managed"]))
    if wanted != enabled:
        request = dict(key="public", value=wanted)
        page_style.action(request)  # Check port ownership before publishing.
        page_style.action(dict(request, apply=True, revision=current["revision"]))
    print("Публичная главная включена." if wanted else "Публичная главная выключена.")
    if wanted and not current["managed"]:
        print("Подключите /opt/az-hub-page/home-nginx.conf в свободном корне HTTPS-сайта на 443.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host")
    parser.add_argument("--port",type=int)
    parser.add_argument("--external-base",help="https://example.org/connect для своего nginx")
    parser.add_argument("--yes",action="store_true")
    parser.add_argument("--home", action="store_true", help="Настроить только публичную главную на 443")
    parser.add_argument("--off",action="store_true",help="Отключить новую выдачу, сохранить выданные адреса")
    parser.add_argument("--first",action="store_true",help=argparse.SUPPRESS)
    parser.add_argument("--plan",action="store_true")
    args = parser.parse_args()
    old = config()
    if args.home:
        require(len(sys.argv) == 2, "Используйте --page --home отдельно от остальных параметров")
        require(os.geteuid() == 0, "Нужен root")
        require(old.get("base"), "Сначала установите страницу подключения через bash install.sh --page")
        return public_home()
    if args.first and old:
        print("Сохранён прежний выбор страницы подключения.")
        return
    require(args.plan or os.geteuid()==0,"Нужен root")
    if args.off or (not args.yes and not args.plan and not yes(
            "Включить выдачу страниц подключения по HTTPS?", old.get("enabled",True))):
        if not args.plan:
            management.replace(POLICY,encode(dict(old,enabled=False)),0o600)
        print("Новые страницы отключены. Ранее выданные ссылки и подписки сохраняются.")
        return
    external = args.external_base or (old.get("base") if old.get("managed") is False else None)
    fresh = False
    if external:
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
            print("Продолжение настройки HTTPS с подтверждением условий Let's Encrypt.")
    else:
        fresh = True
        host = args.host or ("" if args.yes or args.plan else input(
            "Домен страницы (Enter — отложить до появления домена) ").strip().lower())
        if not host:
            require(not args.yes and not args.plan,"Укажите --host или --external-base")
            management.replace(POLICY,encode(dict(enabled=False)),0o600)
            print("Когда появится домен, выполните bash install.sh --page")
            return
        port = args.port or (8443 if args.yes or args.plan else int(az_prompt.choice("TCP-порт HTTPS", "8443")))
        base = f"https://{host}:{port}/connect"
        print("Для выпуска сертификата Let's Encrypt нужны DNS-запись домена и TCP 80.")
        print("Будут настроены nginx и Certbot. Установка означает согласие с условиями Let's Encrypt.")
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
            run("bash",str(SRC/"https.sh"),"--page-site","--host",host,"--port",str(port),"--plan")
        else:
            files(policy)
        print((SRC/"page-nginx.conf").read_text() if external else "Без изменения VPN и клиентов")
        return
    if fresh:
        if not args.yes and not yes("Настроить HTTPS?"):
            management.replace(POLICY,encode(dict(old,enabled=False)),0o600)
            return
        run("bash",str(SRC/"https.sh"),"--page-site","--host",host,"--port",str(port))
    # An optional image codec must never block existing pages or VPN access.
    if sp.run(["/usr/bin/python3", "-IB", "-c", "import PIL.Image"], capture_output=True).returncode:
        result = sp.run(["apt-get", "install", "-y", "--no-upgrade", "--no-install-recommends", "python3-pil"],
                        env=dict(os.environ, NEEDRESTART_MODE="l", DEBIAN_FRONTEND="noninteractive"))
        if result.returncode:
            print("Загрузка иконок недоступна. Для неё установите python3-pil.")
    deploy(policy)
    if not args.yes:
        try:
            public_home(first=not old.get("base") and not page_style.CONFIG.exists())
        except (ValueError, OSError, sp.SubprocessError) as exc:
            print("Личная страница установлена. Проверьте публичную главную отдельно.", exc, file=sys.stderr)
            print("Повторить настройку можно через bash install.sh --page --home", file=sys.stderr)
    if external:
        print("Подключите /opt/az-hub-page/nginx.conf внутри HTTPS server. См. инструкцию для своего nginx.")
    print("Выдача через карточку клиента или python3 /opt/antizapret-awg/az_clients.py options ID")
    if not args.first and not args.yes and yes("Настроить также управление клиентами, статистику и Telegram-бота?"):
        run(sys.executable,str(SRC/"management.py"),"--page-tools")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt,EOFError,ValueError,OSError,sp.SubprocessError) as exc:
        sys.exit(f"Страница подключения: {exc}")
