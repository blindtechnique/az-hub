"""Add a listener to the installer-owned HTTPS site before advertising it."""
import json
import re
import entry
import page_style
import socket
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit

import network
import options
import profiles as p

SITE = Path("/etc/nginx/conf.d/az-tls.conf")
TEMPLATE = Path(__file__).with_name("subscription-tls.conf.in")


def render(host, ports, tls=0, backend=""):
    template = TEMPLATE.read_text().replace("HOST_NAME", host)
    line = "    listen HTTPS_PORT ssl default_server;"
    protocol = "ssl http2" if tls else "ssl"
    listeners = [f"    listen {n} {protocol} default_server;" for n in ports]
    if tls:
        if tls not in ports:
            listeners.append(f"    listen {tls} {protocol} default_server; # XHTTP only")
            template = template.replace("        limit_except GET", f"        if ($server_port = {tls}) {{ return 404; }}\n        limit_except GET")
        location = f"""    location ^~ /az-stream/ {{
        if ($server_port != {tls}) {{ return 404; }}
        client_max_body_size 0;
        client_body_timeout 5m;
        grpc_read_timeout 5m;
        grpc_send_timeout 5m;
        grpc_set_header Host $host;
        grpc_set_header X-Forwarded-For $remote_addr;
        grpc_pass grpc://{backend};
    }}
"""
        template = template.replace("    location / {", location + "    location / {")
    return template.replace(line, "\n".join(listeners)).encode()


def without_page_includes(body):
    return body.replace(b"    include /etc/az-subscription/pages/*.conf;\n", b"").replace(
        b"        include /etc/az-subscription/guard/*.conf;\n", b"")


DIVIDER = b"# End of original AZ-Hub listeners\n"


def prepare_private():
    # Only root and the entry service (via its private bind mount) may submit
    # PROXY headers. Never trust a PROXY header on a public TCP listener.
    for path, mode in ((entry.PRIVATE, 0o700), (entry.SOCKET_DIR, 0o755)):
        if not path.exists():
            path.mkdir(mode=mode)
            path.chmod(mode)
        p.require(not path.is_symlink() and path.is_dir() and path.stat().st_uid == 0
                  and path.stat().st_mode & 0o777 == mode, "Проверьте права " + str(path))


def shared_config(original, host, backend, mode):
    if mode == "off":
        return original
    p.require(backend and re.fullmatch(r"[a-z0-9.-]+", host), "Нужен управляемый XHTTP TLS")
    # Reuse the exact token, guard, rate limit and gRPC rules of the managed site.
    web = render(host, [443], 443, backend).decode().split("\n", 1)[1]
    web = web.replace("    listen 443 ssl http2 default_server;",
                      f"    listen unix:{entry.SOCKET_DIR}/https.sock ssl http2 proxy_protocol;\n"
                      "    set_real_ip_from unix:;\n    real_ip_header proxy_protocol;")
    web = web.replace("        if ($server_port != 443) { return 404; }\n", "")
    web = web.replace("    include /etc/az-subscription/pages/*.conf;",
                      "    include /opt/az-hub-page/[n]ginx.conf;\n" + page_style.home_location(standalone=False))
    p.require(web.count("    listen ") == 1 and "listen unix:" in web and
              "real_ip_header proxy_protocol;" in web and "location ^~ /az-stream/" in web
              and "location = / {" in web and "$server_port" not in web,
              "Шаблон nginx несовместим с общим HTTPS")
    if mode == "only":
        # Keep a reversible copy of the alternate listeners, with just the
        # shared rate-limit zone active. No extra public TCP socket is opened.
        first, rest = original.split(b"\n", 1)
        original = first + b"\n" + b"".join(b"# saved " + line for line in rest.splitlines(True))
    return entry.HTTPS_MARKER + host.encode() + b"\n" + original + DIVIDER + web.encode()


def unpack(body):
    if not body.startswith(entry.HTTPS_MARKER):
        return body, "off"
    saved, sep, _ = body.partition(b"\n")[2].partition(DIVIDER)
    p.require(sep, "Повреждена конфигурация общего HTTPS")
    if b"\n# saved " in saved:
        return re.sub(rb"(?m)^# saved ", b"", saved), "only"
    return saved, "on"


def validate_page(host):
    policy = Path("/etc/az-hub/page.json")
    if policy.exists():
        data = json.loads(policy.read_bytes())
        if data.get("base"):
            p.require(data.get("managed") and urlsplit(data["base"]).hostname == host,
                      "Для общего порта нужна управляемая страница на домене подписки")


def current(c):
    base = c["base"]
    url = urlsplit(base)
    host = url.hostname or ""
    marker = options.MANAGED
    p.require(re.fullmatch(r"[a-z0-9.-]+", host) and base == f"https://{host}:{url.port}/az"
              and marker.is_file() and not marker.is_symlink() and marker.read_text().strip() == base,
              "Автосмена порта доступна для штатной HTTPS-подписки")
    p.require(SITE.is_file() and not SITE.is_symlink(), "Не найден штатный сайт nginx")
    original = SITE.read_bytes()
    plain, mode = unpack(original)
    ports = [int(n) for n in re.findall(rb"(?m)^    listen ([0-9]+) ssl(?: http2)? default_server;$", plain)]
    match = re.search(rb"if \(\$server_port != ([0-9]+)\)", plain)
    tls = int(match[1]) if match else 0
    expected = config(dict(c, shared_443=mode), ports, tls)
    legacy = expected.replace(b"        grpc_set_header X-Forwarded-For $remote_addr;\n", b"")
    # Sites installed before independent connection pages have no optional includes.
    accepted = [expected, legacy]
    accepted += [without_page_includes(body) for body in (expected, legacy)]
    accepted += [page_style.legacy_home(body) for body in accepted]
    p.require(url.port in ports and original in accepted,
              "Конфигурация nginx изменена вручную. Автоматическая смена отключена")
    return host, original, ports, tls


def config(c, ports, tls):
    backend = p.addr(c, "transit") + ":14445" if tls else ""
    host = urlsplit(c["base"]).hostname
    mode = c.get("shared_443", "off")
    if mode != "off":
        validate_page(host)
    return shared_config(render(host, ports, tls, backend), host, backend, mode)


def transport(c, releasing=()):
    _, original, ports, previous = current(c)
    tls = c.get("tls_port", 0)
    if unpack(original)[1] == "only" and c.get("shared_443") != "only":
        for port in set(ports) | {previous}:
            p.require(not network.run("ss", "-H", "-ltn", "sport", "=", f":{port}").strip(),
                      f"Нельзя вернуть HTTPS, TCP {port} уже занят")
    if tls and tls != previous and tls not in ports and tls not in releasing:
        p.require(not network.run("ss", "-H", "-ltn", "sport", "=", f":{tls}").strip(), f"TCP {tls} занят")
    return original, config(c, ports, tls)


def plan(c, port):
    p.require(not c.get("shared_443"), "Сначала отключите общий HTTPS для смены резервного порта подписки")
    host, original, ports, tls = current(c)
    p.require(tls == c.get("tls_port", 0), "Проверьте вход XHTTP TLS")
    p.require(1 <= port <= 65535 and port not in (80, 18089) and port not in p.public_ports(c),
              "Нужен отдельный свободный HTTPS-порт")
    if port not in ports and port != tls:
        p.require(not network.run("ss", "-H", "-ltn", "sport", "=", f":{port}").strip(), f"TCP {port} занят")
    if port not in ports:
        ports.append(port)
    return f"https://{host}:{port}/az", original, config(c, ports, tls), ports


def probe(host, port):
    # A synthetic, invalid token checks TLS, nginx and the local feed without disclosing credentials.
    for _ in range(8):
        try:
            status = network.run("curl", "-q", "-sS", "--noproxy", "*", "--max-time", "2",
                                 "--resolve", f"{host}:{port}:127.0.0.1", "-o", "/dev/null",
                                 "-w", "%{http_code}", f"https://{host}:{port}/az/" + "0"*64)
            if status.strip() == "404":
                return
        except (OSError, ValueError, RuntimeError):
            pass
        time.sleep(.25)
    raise ValueError(f"Не подтверждена работа HTTPS на TCP {port}")


def reload_site():
    network.run("nginx", "-t")
    network.run("systemctl", "reload", "nginx")


def check_tls(c):
    host = urlsplit(c["base"]).hostname
    if c.get("shared_443"):
        check_h2(host, 443)
        probe(host, 443)
    if c.get("shared_443") != "only":
        check_h2(host, c["tls_port"])


def check_h2(host, port):
    context = ssl.create_default_context()
    context.set_alpn_protocols(["h2"])
    # nginx reload is asynchronous. Wait for a worker with HTTP/2 enabled.
    for _ in range(12):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as conn:
                with context.wrap_socket(conn, server_hostname=host) as tls:
                    if tls.selected_alpn_protocol() == "h2":
                        return
        except OSError:
            pass
        time.sleep(.25)
    raise ValueError(f"Проверьте сертификат и HTTP/2 на TCP {port}")


def verify_switch(c):
    check_tls(c)
    host, original, ports, _ = current(c)
    p.require(original == config(c, ports, c["tls_port"]), "Проверьте общий HTTPS")
    if c.get("shared_443") != "only":
        for port in ports:
            probe(host, port)


def publish(c, port, write, commit):
    base, original, updated, ports = plan(c, port)
    marker = options.MANAGED
    previous = marker.read_bytes()
    try:
        if updated != original:
            write(SITE, updated, 0o644)
            reload_site()
        for n in ports:
            probe(urlsplit(base).hostname, n)
        write(marker, (base + "\n").encode())
        commit()
    except BaseException:
        write(marker, previous)
        if updated != original:
            write(SITE, original, 0o644)
            reload_site()
        raise
