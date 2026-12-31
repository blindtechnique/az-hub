"""Connection page preferences. The public root is a separate static document."""

import base64
import os
import hashlib
import html
import json
import re
import secrets
import stat
import subprocess as sp
import time
from urllib.parse import urlsplit
from pathlib import Path

CONFIG = Path("/etc/az-hub/appearance.json")
HOME = Path("/opt/az-hub-page/public.html")
SITES = ("home.html", "home-stars.html", "home-clouds.html", "home-coffee.html")
DEFAULT = dict(heading="", tab="", accent="", icon="", public=False, site="")
LIMIT = dict(heading=80, tab=80)


# The decoder receives only image bytes on stdin. No bot token, client files or
# inherited privileges. Re-encode fresh pixels so EXIF, comments and trailing
# data cannot reach the connection page.
DECODER = r"""
import io, resource, sys
resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
resource.setrlimit(resource.RLIMIT_CPU, (6, 6))
from PIL import Image, ImageOps, ImageDraw, ImageChops
with Image.open(io.BytesIO(sys.stdin.buffer.read()), formats=["PNG", "JPEG", "WEBP"]) as src:
    if src.width * src.height > 16000000 or getattr(src, "is_animated", False):
        raise ValueError()
    src.load()
    icon = ImageOps.fit(ImageOps.exif_transpose(src).convert("RGBA"), (128,128),
                        method=Image.Resampling.LANCZOS)
mask = Image.new("L", (512,512))
ImageDraw.Draw(mask).rounded_rectangle((0,0,511,511), radius=152, fill=255)
icon.putalpha(ImageChops.multiply(icon.getchannel("A"), mask.resize(icon.size, Image.Resampling.LANCZOS)))
icon.info.clear()
icon.save(sys.stdout.buffer, format="PNG")
"""


def make_icon(value):
    if not isinstance(value, str) or len(value) > 7000000:
        raise ValueError("Отправьте изображение до 5 МБ.")
    raw = base64.b64decode(value, validate=True)
    if not raw or len(raw) > 5 * 1024**2:
        raise ValueError("Отправьте изображение до 5 МБ.")
    cmd = ["/usr/bin/python3", "-IB", "-c", DECODER]
    if os.geteuid() == 0:
        cmd = ["/usr/bin/setpriv", "--reuid=nobody", "--regid=nogroup", "--clear-groups",
               "--no-new-privs", *cmd]
    try:
        result = sp.run(cmd, input=raw, capture_output=True, timeout=10, cwd="/",
                        env={"PATH": "/usr/bin:/bin"})
    except (OSError, sp.TimeoutExpired):
        raise ValueError("Не удалось обработать изображение.") from None
    if b"No module named 'PIL'" in result.stderr:
        raise ValueError("Для иконок установите python3-pil на сервере и повторите загрузку.")
    if result.returncode:
        raise ValueError("Нужен обычный PNG, JPEG или WebP без анимации, до 16 мегапикселей.")
    return base64.b64encode(result.stdout).decode("ascii")


def validate(values):
    if not isinstance(values, dict) or set(values) - DEFAULT.keys():
        raise ValueError("Неизвестное поле оформления.")
    result = {**DEFAULT, **values}
    if type(result["public"]) is not bool:
        raise ValueError("Проверьте переключатель главной.")
    if result["site"] not in ("", *SITES):
        raise ValueError("Неизвестная главная страница.")
    icon = result["icon"]
    if not isinstance(icon, str) or len(icon) > 100000:
        raise ValueError("Некорректная иконка.")
    if icon:
        png = base64.b64decode(icon, validate=True)
        if not png.startswith(bytes.fromhex("89504e470d0a1a0a0000000d494844520000008000000080")):
            raise ValueError("Нужна обработанная иконка PNG.")
    color = result["accent"]
    if not isinstance(color, str) or (color and not re.fullmatch(r"#[0-9a-fA-F]{6}", color)):
        raise ValueError("Введите цвет в формате #2563EB.")
    for key, limit in LIMIT.items():
        text = result[key]
        if (
            not isinstance(text, str)
            or len(text) > limit
            or any(not ch.isprintable() and ch not in "\u200d\ufe0f" for ch in text)
        ):
            raise ValueError(f"Нужна одна строка до {limit} символов.")
        result[key] = text.strip() or DEFAULT[key]
    return result


def read():
    try:
        saved = json.loads(CONFIG.read_bytes())
        if isinstance(saved, dict):
            # Earlier versions shared the accent and allowed custom public text.
            saved.pop("welcome", None)
            saved.pop("message", None)
            if saved.get("public"):
                saved.setdefault("site", SITES[0])
        return validate(saved)
    except FileNotFoundError:
        return DEFAULT.copy()


SUPPORT_ERROR = "Укажите публичный @username или HTTPS-ссылку на поддержку без логина, пароля и ключей."
SUPPORT_FILE_ERROR = "Проверьте файл support-url. Нужен обычный файл с одной публичной HTTPS-ссылкой."


def public_contact(value):
    """Keep reading the HTTPS contacts that were set manually before the editor."""
    if not value or len(value) > 1024 or any(c.isspace() or not c.isprintable() or c == "\\" for c in value):
        return False
    url = urlsplit(value)
    return bool(url.scheme == "https" and url.hostname and url.username is None and url.password is None)


def normalize_contact(value):
    if not isinstance(value, str):
        raise ValueError(SUPPORT_ERROR)
    value = value.strip()
    if value.startswith("@"):
        value = "https://t.me/" + value[1:]
    try:
        if not public_contact(value):
            raise ValueError
        url = urlsplit(value)
        host = url.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        if (len(host) > 253 or not re.fullmatch(
                r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", host)
                or url.port == 0 or url.netloc.endswith(":")):
            raise ValueError
        if host in ("t.me", "telegram.me", "www.t.me", "www.telegram.me"):
            if (not re.fullmatch(r"/[A-Za-z][A-Za-z0-9_]{3,31}/?", url.path)
                    or url.query or url.fragment or url.port or url.path.strip("/").lower() in
                    ("proxy", "socks", "joinchat", "share", "login", "addstickers")):
                raise ValueError
            return "https://t.me/" + url.path.strip("/")
        if (re.search(r"(?i)(?:^|[?&#/])(secret|key|token|password|access_token)=", value)
                or re.search(r"(?i)(?:/connect/|/az/|[0-9a-f]{48,})", url.path)):
            raise ValueError
        return value
    except (ValueError, UnicodeError):
        raise ValueError(SUPPORT_ERROR) from None


def contact_file(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_size > 8192 or info.st_nlink != 1
            or info.st_uid != os.geteuid() or info.st_mode & 0o022):
        raise ValueError(SUPPORT_FILE_ERROR)
    value = path.read_text(encoding="utf-8").strip()
    if value and not public_contact(value):
        raise ValueError(SUPPORT_FILE_ERROR)
    return value


def support_url():
    """Optional public contact, independent of stored branding and bot credentials."""
    try:
        return contact_file(CONFIG.with_name("support-url"))
    except (OSError, ValueError):
        return ""


def support_action(data):
    """Called under the appearance lock. Never publish or reload the public home."""
    path = CONFIG.with_name("support-url")
    try:
        old = contact_file(path) if os.path.lexists(path) else ""
    except (OSError, ValueError):
        raise ValueError(SUPPORT_FILE_ERROR) from None
    value = data.get("value", "")
    if value == "" and not data.get("apply"):
        return dict(support=old, revision=revision(old))
    new = "" if value == "-" else normalize_contact(value)
    if data.get("apply"):
        if data.get("revision") != revision(old):
            raise ValueError("Настройки изменились. Откройте меню заново.")
        if new != old:
            if new:
                import management
                management.replace(path, (new + "\n").encode(), 0o600)
            else:
                path.unlink()
    return dict(support=new, previous=old, revision=revision(old))


def for_request():
    try:
        settings = read()
    except (OSError, ValueError, TypeError):
        settings = DEFAULT.copy()
    contact = support_url()
    if contact:
        settings["support"] = contact
    return settings


def luminance(rgb):
    def linear(n):
        x = n / 255
        return x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4

    return sum(w * linear(n) for w, n in zip((0.2126, 0.7152, 0.0722), rgb))


def palette(color):
    if not color:
        return ""
    rgb = bytes.fromhex(color[1:])
    ink = "#000" if luminance(rgb) > 0.179 else "#fff"

    def theme(dark):
        paper = (25, 35, 49) if dark else (255, 255, 255)

        def blend(target, percent):
            return bytes(round(a + (b - a) * percent / 100) for a, b in zip(rgb, target))

        soft = blend(paper, 88)
        for amount in range(101):
            brand = blend([255 if dark else 0] * 3, amount)
            a, b = sorted((luminance(brand), luminance(soft)))
            if (b + 0.05) / (a + 0.05) >= 4.5:
                break
        return ":root{--button:%s;--brand:#%s;--soft:#%s}" % (color, brand.hex(), soft.hex())

    return (
        theme(False)
        + "@media(prefers-color-scheme:dark){"
        + theme(True)
        + "}.mark,.open{color:"
        + ink
        + "}progress{accent-color:var(--button)}"
    )


def decorate(template, public, settings):
    if settings.get("support"):
        public["support"] = settings["support"]
    if settings.get("icon"):
        image = "data:image/png;base64," + settings["icon"]
        template = template.replace("</title>", '</title><link rel="icon" type="image/png" href="' + image + '">', 1)
        template = re.sub(r'<div class="mark"><svg .*?</svg></div>',
                          '<img class="page-icon" width="54" height="54" alt="" src="' + image + '">',
                          template, count=1)
    if settings["heading"]:
        public["title"] = settings["heading"]
    if settings["tab"]:
        # Template substitutions follow. Keep user data out of all placeholders.
        tab = html.escape(settings["tab"]).replace("@", "&#64;")
        template = re.sub(
            r"<title>[^<]*</title>", lambda _: "<title>" + tab + "</title>", template, count=1
        )
    return template.replace("</style>", palette(settings["accent"]) + "</style>", 1)


def landing(s):
    name = s["site"] or SITES[0]
    if name not in SITES:
        raise ValueError("Неизвестная главная страница.")
    return Path(__file__).with_name(name).read_bytes()


SITE = Path("/etc/nginx/conf.d/az-tls.conf")
FRONT = SITE.with_name("az-hub-public.conf")
VLESS = Path("/etc/antizapret-vless/state.json")


def command(*args):
    proc = sp.run(args, capture_output=True, timeout=15)
    if proc.returncode:
        raise ValueError("Не удалось проверить HTTPS на 443. Проверьте nginx и занятость порта.")
    return proc.stdout


def reality_ports(state):
    return [state.get("port"), state.get("xhttp_port"), *state.get("old_ports", [])]


def check_shared(state, host=None):
    # Also called before VLESS setting changes, restore and activation.
    if host is None:
        if not FRONT.exists():
            return
        from entry import MARKER

        line = FRONT.read_bytes().partition(b"\n")[0]
        if not line.startswith(MARKER):
            return
        host = line[len(MARKER):].decode("ascii")
    if state.get("shared_443") in ("on", "only", "keep") and not state.get("port"):
        return
    if 443 not in reality_ports(state) or not state.get("sni"):
        raise ValueError("Сначала выключите общую с REALITY главную на 443.")
    names = [state["sni"], *state.get("old_sni", [])]
    if host in {name.lower().rstrip(".") for name in names}:
        raise ValueError("Домен главной совпадает с текущим или прежним SNI REALITY. Выберите другой домен.")


def legacy_home(body):
    """Exact pre-guide variant of a managed root, for in-place upgrades."""
    return (body.replace(b"    include /opt/az-hub-page/[r]eading-unix.conf;\n", b"")
                .replace(b"    include /opt/az-hub-page/[r]eading.conf;\n", b"")
                .replace(b"default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors",
                         b"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors"))


def home_location(*, standalone=True):
    # The combined listener loads the guide via the optional nginx.conf.
    # This keeps the original VLESS site's port-management checks valid.
    extra = "\n    include /opt/az-hub-page/[r]eading-unix.conf;" if standalone else ""
    return """    location = / {
        root /opt/az-hub-page;
        try_files /public.html =404;
        limit_except GET { deny all; }
        open_file_cache off;
        etag off;
        if_modified_since off;
        default_type text/html;
        charset utf-8;
        add_header Cache-Control "no-store" always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy no-referrer always;
        add_header Content-Security-Policy "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" always;
    }""" + extra


def shared_site(host):
    from entry import MARKER, WEB

    # Private TLS endpoint. No subscription, download or XHTTP locations here.
    return MARKER + host.encode("ascii") + f"""
server {{
    listen unix:{WEB} ssl;
    server_name {host};
    ssl_certificate /etc/letsencrypt/live/{host}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{host}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    access_log off;
    error_log /dev/null crit;
    if ($host != {host}) {{ return 404; }}
{home_location()}
    location / {{ return 404; }}
}}
""".encode()


def front_plan(host, enabled, *, installing=False):
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        raise ValueError("Проверьте домен страницы.")
    body = f"""# Managed by AZ-Hub
server {{
    listen 443 ssl;
    server_name {host};
    ssl_certificate /etc/letsencrypt/live/{host}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{host}/privkey.pem;
    server_tokens off;
    access_log off;
    if ($host != {host}) {{ return 404; }}
    include /opt/az-hub-page/home-nginx.conf;
    location / {{ return 404; }}
}}
""".encode()
    existing = FRONT.read_bytes() if FRONT.exists() else None
    if FRONT.is_symlink() or existing not in (None, body, shared_site(host), legacy_home(shared_site(host))):
        raise ValueError("Файл az-hub-public.conf занят или изменён вручную.")
    if not enabled:
        return existing, None
    snippet = HOME.parent / "home-nginx.conf"
    guard = b"if ($server_port != 443)"
    if not installing and (
        not snippet.is_file()
        or guard not in snippet.read_bytes()
        or guard not in Path("/etc/az-subscription/pages/az-hub.conf").read_bytes()
    ):
        raise ValueError("Сначала обновите страницу через bash install.sh --page.")
    if re.search(rb"(?m)^    listen 443 ssl(?: http2)? default_server;", SITE.read_bytes()):
        return existing, None
    if VLESS.exists():
        state = json.loads(VLESS.read_bytes())
        if state.get("shared_443") in ("on", "only", "keep") or 443 in reality_ports(state):
            check_shared(state, host)
            return existing, shared_site(host)
    if not existing and command("ss", "-Hlnt", "sport = :443").strip():
        raise ValueError(
            "TCP 443 занят другим сервисом. Главная выключена. Вход VLESS и настройки панели сохранены."
        )
    return existing, body


def update_public(content, undo):
    import home_site
    import management

    changes = home_site.changes(HOME, content)
    if any(path.is_symlink() or (path.exists() and not path.is_file()) for path in changes):
        raise ValueError("Проверьте файлы публичного сайта.")
    for path, data in changes.items():
        old = path.read_bytes() if path.exists() else None
        if path != HOME and old is not None and not old.endswith(home_site.MARK):
            raise ValueError(f"Файл {path.name} создан вручную. Публикация отменена.")
        if data == old:
            continue
        if data is None:
            path.unlink()
        else:
            management.replace(path, data, 0o644)
        undo.append((path, old))


def restore_public(undo):
    import management

    for path, data in reversed(undo):
        if data is None:
            path.unlink(missing_ok=True)
        else:
            management.replace(path, data, 0o644)


def publish(policy, host, old, new):
    import management

    if (old["public"], old["site"]) == (new["public"], new["site"]):
        management.replace(CONFIG, encode(new), 0o600)
        return

    managed = policy.get("managed", False)
    before, after = (
        front_plan(host, new["public"])
        if managed and (old["public"] or new["public"] or FRONT.exists())
        else (None, None)
    )
    undo = []

    def put(path, content):
        if content is None:
            path.unlink(missing_ok=True)
        else:
            management.replace(path, content, 0o644)

    def reload(site):
        put(FRONT, site)
        command("nginx", "-t")
        command("systemctl", "reload", "nginx")

    try:
        content = landing(new) if new["public"] else None
        update_public(content, undo)
        if before != after:
            reload(after)
        if managed and content:
            for attempt in range(10):
                try:
                    actual = command(
                        "curl",
                        "-qfsS",
                        "--noproxy",
                        "*",
                        "--max-time",
                        "2",
                        "--resolve",
                        host + ":443:127.0.0.1",
                        "https://" + host + "/",
                    )
                    if actual == content:
                        break
                except ValueError:
                    pass
                time.sleep(0.2)
            else:
                raise ValueError("Главная не ответила на HTTPS 443. Проверьте сертификат и версию входа REALITY. Изменение отменено.")
        management.replace(CONFIG, encode(new), 0o600)
    except BaseException:
        try:
            restore_public(undo)
        finally:
            if before != after:
                reload(before)
        raise


def encode(s):
    return json.dumps(s, ensure_ascii=False, sort_keys=True).encode()


def revision(s):
    return hashlib.sha256(encode(s)).hexdigest()


def home_policy():
    # Keep external nginx and earlier installations on their original domain.
    page = CONFIG.parent / "page.json"
    old = json.loads(page.read_bytes()) if page.exists() else {}
    if old.get("base"):
        return old
    base = Path("/etc/az-subscription/base")
    return dict(managed=True, base=base.read_text().strip()) if base.is_file() else {}


def action(data):
    import fcntl

    if not (HOME.parent / "page_style.py").is_file() and not (HOME.parent / "home-nginx.conf").is_file():
        raise ValueError("Обновите страницу командой bash install.sh --page.")
    CONFIG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with CONFIG.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if data.get("key") == "support":
            return support_action(data)
        policy = home_policy()
        if not policy.get("base"):
            raise ValueError("Сначала настройте HTTPS для заглушки или страницы подключения.")
        host = urlsplit(policy.get("base", "")).hostname or ""
        old = read()
        key = data.get("key")
        new = old
        if key is not None:
            if key == "reset":
                new = dict(DEFAULT, public=old["public"], site=old["site"])
            elif key in ("heading", "tab", "accent", "icon", "public"):
                value = data["value"]
                new = validate({**old, key: DEFAULT[key] if value == "-" else value})
            else:
                raise ValueError("Неизвестная настройка.")
        if data.get("apply"):
            if data.get("revision") != revision(old):
                raise ValueError("Настройки изменились. Откройте меню заново.")
            if HOME.is_symlink() or CONFIG.is_symlink():
                raise ValueError("Проверьте файлы оформления.")
            if new["public"] and not new["site"]:
                new = dict(new, site=secrets.choice(SITES))
            if key == "public" and policy.get("managed"):
                # Serialize with VLESS port, restore and SNI changes.
                with open("/run/az-vless.lock", "a") as vless_lock:
                    fcntl.flock(vless_lock, fcntl.LOCK_EX)
                    publish(policy, host, old, new)
            else:
                publish(policy, host, old, new)
        elif key == "public" and new["public"] and policy.get("managed"):
            front_plan(host, True)
        return dict(
            settings=dict(new, icon=bool(new["icon"])),
            revision=revision(old),
            managed=policy.get("managed", False),
            root="https://" + host + "/",
        )
