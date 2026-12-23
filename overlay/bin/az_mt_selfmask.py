"""Explicit, confirmed Selfmask on/off using the current public AZ Hub home."""
from collections.abc import Callable, Iterator
from contextlib import contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import tomllib
from typing import Any
from urllib.parse import urlsplit
import zipfile
import zlib

import az_mtproxyl as proxy
from az_mtproxyl import Refused
import az_mt_store as store
import az_mt_telemt as engine

THEMES = {"home": "Деревья нашего города", "home-stars": "Ночной атлас",
          "home-clouds": "Линия горизонта", "home-coffee": "Первая чашка"}
BUNDLE = Path("opt/antizapret-awg/components.pyz")
HOME = Path("opt/az-hub-page/public.html")
EXPORT = proxy.MARKER.parent / "selfmask"
INVALID = "Проверьте комплект заглушек AZ Hub. Обновите установленную версию."
CONFLICT = "В каталоге есть сторонние изменения. Файлы сохранены."
Payload = dict[str, Any]


@contextmanager
def _bundle(root: Path) -> Iterator[zipfile.ZipFile]:
    try:
        with zipfile.ZipFile(io.BytesIO(proxy._read(root / BUNDLE, 32 << 20))) as bundle:
            yield bundle
    except Refused:
        raise
    except (OSError, ValueError, KeyError, EOFError, RuntimeError, zipfile.BadZipFile, zlib.error):
        raise Refused(INVALID) from None


def _files(bundle: zipfile.ZipFile, theme: str) -> dict[str, bytes]:
    if theme not in THEMES:
        raise Refused(INVALID)
    prefix = f"selfmask/{theme}/"
    result: dict[str, bytes] = {}
    for entry in bundle.infolist():
        if not entry.filename.startswith(prefix):
            continue
        name = entry.filename[len(prefix):]
        if (not re.fullmatch(r"index\.html|404\.html|favicon\.svg|read/[a-z-]{1,48}\.html", name)
                or name in result or not 0 < entry.file_size <= 256 << 10 or len(result) >= 6):
            raise Refused(INVALID)
        result[name] = bundle.read(entry)
    if len(result) != 6 or not {"index.html", "404.html", "favicon.svg"} <= result.keys():
        raise Refused(INVALID)
    return result


def _manager(root: Path) -> proxy.Snapshot:
    if os.path.lexists(root / store.PENDING):
        raise Refused(store.RECOVER)
    info, stamp = proxy._verified_manager(root)
    if stamp != info.revision:
        raise Refused("Сначала подключите текущую установку MTProxyL к AZ Hub.")
    return info


def _listeners(root: Path, number: int) -> tuple[str, bool]:
    # Display only known products. Never send process arguments, cgroup
    # paths, local addresses or arbitrary service names to Telegram.
    labels = {"nginx.service": "nginx", "mtproxyl-pq-nginx.service": "nginx Selfmask",
              "az-vless.service": "Xray", "xray.service": "Xray"}
    try:
        rows = proxy._query(root, "/usr/bin/ss", "-Hltn", "--cgroup", f"sport = :{number}").splitlines()
    except (OSError, ValueError, subprocess.SubprocessError):
        return "проверка недоступна", False
    if not rows:
        return "слушателей не найдено", True
    owners = set()
    for row in rows:
        group = next((token for token in row.split() if token.startswith("cgroup:")), "")
        owners.add(labels.get(group.rsplit("/", 1)[-1], "другая служба"))
    return "есть слушатель · " + ", ".join(sorted(owners)), False


SITE = "/var/www/mtproxyl-selfmask"
SCRIPT = proxy.BASE / "mtproxyl.sh"
PQ = Path("opt/mtproxyl-nginx")
CONF = proxy.BASE / "selfmask-manager.conf"
PANEL = proxy.BASE / "panel-selfmask.conf"
PUBLIC = "Выберите и включите заглушку в разделе «Компоненты → Заглушка»."
PREVIOUS = "MTProxyL не сохранил прежний домен. Проверьте Selfmask в самом MTProxyL."
PORTS = "Проверьте порты. Для MTProxyL нужен отдельный вход, для Selfmask — свободный локальный порт."
UNSUPPORTED = "Проверьте конфигурацию Selfmask в MTProxyL. Нужен отдельный PQ nginx без WEB, панели и стороннего сайта."
FAILED = "Не удалось подтвердить переключение. Проверьте MTProxyL и его статус в AZ Hub перед повтором."
BUSY = "Есть подключения к MTProxyL. Переключение перезапускает прокси. Повторите после отключения клиентов."


def _settings(root: Path) -> dict[str, str]:
    keys = {"PROXY_DOMAIN", "CUSTOM_IP", "FRONT_SERVER", "WEB_ENABLED", "NGINX_CUSTOM_ENABLED",
            "PANEL_SELFMASK_ENABLED", "SELFMASK_ENABLED", "SELFMASK_DOMAIN", "SELFMASK_CERT_MODE",
            "SELFMASK_NGINX_BACKEND_PORT", "SELFMASK_SITE_SOURCE", "SELFMASK_SITE_DIR",
            "SELFMASK_PREV_SAVED", "SELFMASK_PREV_DOMAIN"}
    result: dict[str, str] = {}
    for path in (proxy.BASE / "settings.conf", CONF, PANEL):
        if path in (CONF, PANEL) and not os.path.lexists(root / path):
            continue
        seen: set[str] = set()
        for line in proxy._read(root / path).decode().splitlines():
            key, _, raw = line.partition("=")
            if key not in keys or (path == PANEL and key != "PANEL_SELFMASK_ENABLED"):
                continue
            if key in seen or not re.fullmatch(r"""'[^']*'|"[a-zA-Z0-9._/-]*"|[a-zA-Z0-9._/-]*""", raw):
                raise Refused(UNSUPPORTED)
            seen.add(key)
            result[key] = raw.strip("'\"")
    return result


def _home(root: Path) -> tuple[str, str]:
    appearance = root / "etc/az-hub/appearance.json"
    if not os.path.lexists(root / HOME) or (appearance.exists() and
            json.loads(proxy._read(appearance)).get("public") is not True):
        raise Refused(PUBLIC)
    current = proxy._read(root / HOME)
    with _bundle(root) as bundle:
        theme = next((name for name in THEMES if bundle.read(f"vless/{name}.html") == current), "")
    if not theme:
        raise Refused(PUBLIC)
    page = root / "etc/az-hub/page.json"
    base = json.loads(proxy._read(page)).get("base") if page.exists() else None
    if not base and (root / "etc/az-subscription/base").exists():
        base = proxy._read(root / "etc/az-subscription/base").decode().strip()
    url = urlsplit(base or "")
    host = url.hostname or ""
    if url.scheme != "https" or url.username is not None or not engine._domain(host):
        raise Refused("Проверьте HTTPS-домен страницы подключения AZ Hub.")
    return theme, host


def _environment(root: Path, info: proxy.Snapshot, settings: dict[str, str], doc: Payload) -> tuple[str, int, bool]:
    value = settings.get("SELFMASK_NGINX_BACKEND_PORT", "8444")
    if not re.fullmatch("[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
        raise Refused(PORTS)
    backend = int(value)
    lines = [f"Вход MTProxyL · TCP {info.port}"]
    public = doc["general"].get("links", {}).get("public_port", info.port)
    if type(public) is int and public != info.port and 1 <= public <= 65535:
        lines.append(f"Порт в ссылках · TCP {public}")
    listener, free = _listeners(root, backend)
    for number in dict.fromkeys((80, 443, backend)):
        text = listener if number == backend else _listeners(root, number)[0]
        lines.append(f"TCP {number} · {text}")
    return "\n".join(lines), backend, free


def _site(root: Path, theme: str) -> tuple[dict[str, bytes], Path]:
    with _bundle(root) as bundle:
        files = _files(bundle, theme)
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(name.encode() + b"\0" + hashlib.sha256(files[name]).digest())
    return files, EXPORT / (theme + "-" + digest.hexdigest()[:16])


def _requirements(root: Path, settings: dict[str, str]) -> list[str]:
    problems = []
    if (settings.get("FRONT_SERVER", "nginx") != "nginx" or
            any(settings.get(k, "false") != "false" for k in ("NGINX_CUSTOM_ENABLED", "PANEL_SELFMASK_ENABLED", "WEB_ENABLED"))
            or settings.get("SELFMASK_SITE_DIR", SITE) != SITE):
        problems.append(UNSUPPORTED)
    if settings.get("SELFMASK_CERT_MODE") not in ("external", "selfsigned"):
        problems.append("Автовыпуск может занять TCP 80. Для сайта настройте сертификат external в MTProxyL.")
    if not all((root / PQ / path).is_file() for path in ("sbin/nginx", "bin/openssl")):
        problems.append("Установите отдельный PQ nginx средствами MTProxyL.")
    return problems


def _installed(root: Path, settings: dict[str, str]) -> str:
    if problems := _requirements(root, settings):
        raise Refused("\n".join(problems))
    library = root / proxy.BASE / "lib"
    proxy._trusted(library, directory=True)
    digest = hashlib.sha256()
    for path in [root / SCRIPT, *sorted(library.glob("*.sh"))]:
        digest.update(path.name.encode() + hashlib.sha256(proxy._read(path, 4 << 20)).digest())
    if not (library / "selfmask.sh").exists():
        raise Refused(UNSUPPORTED)
    prefix = proxy._trusted(root / PQ, directory=True)
    for relative in ("sbin/nginx", "bin/openssl"):
        binary = root / PQ / relative
        # Tar may preserve the builder's uid. Accept such a file only
        # behind two root-only directories and without another hard link.
        directory = proxy._trusted(binary.parent, directory=True)
        entry = binary.lstat()
        if (not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1 or entry.st_mode & 0o6022
                or not entry.st_mode & 0o100 or (entry.st_uid != os.geteuid()
                and ((prefix.st_mode | directory.st_mode) & 0o077 or not entry.st_mode & 0o001))):
            raise Refused(proxy.UNSAFE)
        digest.update(f"{entry.st_ino}:{entry.st_size}:{entry.st_ctime_ns}".encode())
    return digest.hexdigest()


def _destination(root: Path, settings: dict[str, str]) -> None:
    target = root / SITE[1:]
    proxy._trusted(target.parent, directory=True)
    if not os.path.lexists(target):
        return
    if target.is_symlink() or not target.is_dir() or target.is_mount() or target.samefile((root / HOME).parent):
        raise Refused(CONFLICT)
    if not any(target.iterdir()):
        return
    # The manager replaces its web root. Only reuse a previous, unmodified
    # export, never a user's own site, even when it uses the default path.
    source = settings.get("SELFMASK_SITE_SOURCE", "")
    if not re.fullmatch(f"/{EXPORT}/[a-z-]+-[0-9a-f]{{16}}", source):
        raise Refused(CONFLICT)
    origin = root / source[1:]
    proxy._trusted(origin.parent, directory=True)
    proxy._trusted(origin, directory=True)
    for item in target.rglob("*"):
        name = item.relative_to(target).as_posix()
        if item.is_symlink() or not (item.is_file() or name == "read" and item.is_dir()):
            raise Refused(CONFLICT)
        if name not in ("read", "favicon.ico", "robots.txt"):
            if not (origin / name).is_file() or item.stat().st_size > 256 << 10 or item.read_bytes() != proxy._read(origin / name):
                raise Refused(CONFLICT)


def _idle(root: Path, info: proxy.Snapshot, doc: Payload) -> None:
    users = engine.users(root, info, doc)
    if any(row["connections"] for row in users.values()) or proxy._query(
            root, "/usr/bin/ss", "-Htn", "state", "established", f"sport = :{info.port}").strip():
        raise Refused(BUSY)


def _accounts(root: Path, doc: Payload) -> str:
    raw = proxy._read(root / store.DB)
    store.parse(raw.decode(), doc)
    return hashlib.sha256(raw).hexdigest()


def _plan(root: Path, mode: str = "") -> Payload:
    info = _manager(root)
    settings = _settings(root)
    doc = tomllib.loads(proxy._read(root / info.config).decode())
    enabled = settings.get("SELFMASK_ENABLED", "false") == "true"
    direction = "off" if enabled else "on"
    if mode and mode != direction:
        raise Refused(proxy.STALE)
    ports, backend, free = _environment(root, info, settings, doc)
    current = doc.get("censorship", {}).get("tls_domain", "")
    modes = doc["general"]["modes"]
    if (not modes.get("tls") or not engine._domain(current) or settings.get("PROXY_DOMAIN") != current):
        raise Refused("Проверьте домен FakeTLS в MTProxyL и Telemt.")
    button = "Выключить Selfmask" if enabled else "Включить Selfmask"
    state = "включён" if enabled else "выключен"
    files: dict[str, bytes] = {}
    path = Path()
    if enabled:
        target = settings.get("SELFMASK_PREV_DOMAIN", "")
        if settings.get("SELFMASK_PREV_SAVED") != "true" or not engine._domain(target):
            raise Refused(PREVIOUS)
        details = f"Вернётся домен · {target}"
    else:
        theme, target = _home(root)
        files, path = _site(root, theme)
        details = f"Заглушка AZ Hub · {THEMES[theme]}\nДомен Selfmask · {target}"
    text = f"Selfmask · {state}\nFakeTLS · {current}\n{details}\n\n{ports}"
    warnings = ["MTProxyL перезапустит прокси. Основной сайт AZ Hub останется на своих портах."]
    if target != current:
        warnings.append("⚠️ Сменится домен FakeTLS. Старые ссылки могут перестать работать. Проверьте выдачу клиентам.")
    legacy = [label for key, label in (("secure", "Secure (dd)"), ("classic", "Classic")) if modes.get(key)]
    if not enabled and legacy:
        warnings.append("⚠️ Перестанут работать ссылки " + " и ".join(legacy) + ". Сначала перейдите на FakeTLS (ee).")
    text += "\n\n" + "\n".join(warnings)
    conflict = not enabled and (info.port in (80, 443) or backend in (80, 443, info.port) or not free)
    if not mode:
        # This is read-only, even for an unprepared manager or a busy proxy.
        # Do not issue a ticket, invalidate a pending plan or export any files.
        reasons = _requirements(root, settings)
        if conflict:
            reasons.append(PORTS)
        try:
            _idle(root, info, doc)
        except Refused as exc:
            reasons.append(str(exc))
        if reasons:
            text += "\n\nПереключение недоступно\n" + "\n".join("• " + item for item in reasons)
            return dict(text=text, mode="", button="Обновить статус")
        return dict(text=text, mode=direction, button=button)
    code = _installed(root, settings)
    accounts = _accounts(root, doc)
    if conflict:
        raise Refused(PORTS)
    if not enabled:
        if settings.get("SELFMASK_PREV_SAVED") == "true" or settings.get("CUSTOM_IP") == target:
            raise Refused(UNSUPPORTED)
        _destination(root, settings)
    _idle(root, info, doc)
    text = f"{button}?\n\n{text}"
    digest = hashlib.sha256(f"{mode}:{info.revision}:{info.invocation}:{path}:{text}:{code}:{accounts}".encode()).hexdigest()
    return dict(text=text, digest=digest, info=info, doc=doc, settings=settings, files=files, path=path,
                current=current, target=target, backend=backend, code=code, accounts=accounts)


def menu(root: Path) -> Payload:
    return _plan(root)


def preview(root: Path, mode: str) -> Payload:
    plan = _plan(root, mode)
    # No settings, links or user secrets in the confirmation ticket.
    return dict(text=plan["text"], digest=plan["digest"])


def _verify(target: Path, files: dict[str, bytes]) -> None:
    for folder in (target, target / "read"):
        proxy._trusted(folder, directory=True)
    names = {path.relative_to(target).as_posix() for folder in (target, target / "read") for path in folder.iterdir()}
    if names != {"read", *files} or any(proxy._read(target / k) != v for k, v in files.items()):
        raise Refused(CONFLICT)


def _prepare(root: Path, plan: Payload, authorize: Callable[[], None]) -> None:
    target, files = root / plan["path"], plan["files"]
    target.parent.mkdir(mode=0o700, exist_ok=True)
    proxy._trusted(target.parent, directory=True)
    if not os.path.lexists(target):
        with tempfile.TemporaryDirectory(dir=target.parent, prefix=".prepare-") as tmp:
            stage = Path(tmp) / "site"
            (stage / "read").mkdir(parents=True, mode=0o755)
            for name, body in files.items():
                item = stage / name
                item.write_bytes(body)
                item.chmod(0o644)
            for folder in (stage, stage / "read"):
                folder.chmod(0o755)
            _verify(stage, files)
            authorize()
            stage.rename(target)
    _verify(target, files)


def _invoke(root: Path, *args: str) -> None:
    if root != Path("/"):
        raise Refused(UNSUPPORTED)
    # No shell, no paths from the caller and no affirmative answer to
    # installation, port takeover or certificate prompts.
    rules = ("ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=yes", "RuntimeMaxSec=85s",
             "ReadWritePaths=/opt/mtproxyl /opt/mtproxyl-nginx /run /var/log /var/www "
             "/etc/systemd/system -/var/lib/mtproxyl-nginx",
             "ReadOnlyPaths=/opt/mtproxyl/lib /opt/mtproxyl/mtproxyl.sh /opt/mtproxyl-nginx/sbin "
             "/opt/mtproxyl-nginx/bin -/etc/nginx -/opt/az-hub-page "
             "-/etc/az-hub -/opt/antizapret-awg")
    try:
        subprocess.run(["/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--pipe",
                        *("--property=" + rule for rule in rules), "--", "/" + str(SCRIPT), "selfmask", *args],
                       input=b"y\n" if args == ("disable",) else b"", check=True, timeout=92,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C.UTF-8"})
    except (OSError, subprocess.SubprocessError):
        raise Refused(FAILED) from None


def _finish(root: Path, plan: Payload, enabled: bool) -> None:
    import az_approval
    info, stamp = proxy._verified_manager(root)
    old = plan["info"]
    settings = _settings(root)
    doc = tomllib.loads(proxy._read(root / info.config).decode())
    tls = doc["censorship"]
    if ((info.port, info.service, stamp) != (old.port, old.service, old.revision)
            or settings.get("SELFMASK_ENABLED") != str(enabled).lower()
            or settings.get("PROXY_DOMAIN") != plan["target"] or tls.get("tls_domain") != plan["target"]
            or doc["access"] != plan["doc"]["access"]
            or doc["general"].get("links") != plan["doc"]["general"].get("links")
            or settings.get("CUSTOM_IP", "") != plan["settings"].get("CUSTOM_IP", "")):
        raise Refused(FAILED)
    if enabled and (settings.get("SELFMASK_PREV_SAVED") != "true" or settings.get("SELFMASK_PREV_DOMAIN") != plan["current"]
                    or tls.get("mask") is not True or tls.get("mask_host") != "127.0.0.1"
                    or tls.get("mask_port") != plan["backend"]):
        raise Refused(FAILED)
    if _accounts(root, doc) != plan["accounts"]:
        raise Refused(FAILED)
    engine.users(root, info, doc)
    if proxy._inspect(root).revision != info.revision:
        raise Refused(proxy.STALE)
    az_approval.store(root / proxy.MARKER, json.dumps(dict(format=1, revision=info.revision)))


def apply(root: Path, mode: str, digest: str, authorize: Callable[[], None]) -> Payload:
    with store.locked(root, vendor=False):
        plan = _plan(root, mode)
        if not mode or digest != plan["digest"]:
            raise Refused(proxy.STALE)
        authorize()
        if mode == "on":
            _prepare(root, plan, authorize)
            if preview(root, mode)["digest"] != digest:
                raise Refused(proxy.STALE)
            for key, value in (("SELFMASK_DOMAIN", plan["target"]), ("SELFMASK_SITE_SOURCE", "/" + str(plan["path"]))):
                if plan["settings"].get(key) != value:
                    authorize()
                    _invoke(root, "set", key, value)
            settings = _settings(root)
            if (settings.get("SELFMASK_DOMAIN") != plan["target"] or
                    settings.get("SELFMASK_SITE_SOURCE") != "/" + str(plan["path"]) or
                    settings.get("PROXY_DOMAIN") != plan["current"] or settings.get("SELFMASK_ENABLED") == "true"
                    or settings.get("SELFMASK_PREV_SAVED") == "true"):
                raise Refused(FAILED)
            # Each 'set' takes and releases the manager's own lock. Check the
            # running service and the actual destination again before apply.
            if (_installed(root, settings) != plan["code"] or _accounts(root, plan["doc"]) != plan["accounts"]
                    or settings.get("SELFMASK_CERT_MODE") != plan["settings"].get("SELFMASK_CERT_MODE")
                    or settings.get("SELFMASK_NGINX_BACKEND_PORT", "8444") != str(plan["backend"])
                    or not _listeners(root, plan["backend"])[1]
                    or tomllib.loads(proxy._read(root / plan["info"].config).decode()) != plan["doc"]):
                raise Refused(proxy.STALE)
            _destination(root, plan["settings"])
            _verify(root / plan["path"], plan["files"])
            _idle(root, plan["info"], plan["doc"])
            authorize()
            _invoke(root, "apply")
        else:
            _invoke(root, "disable")
        _finish(root, plan, mode == "on")
    state = "включён" if mode == "on" else "выключен"
    return dict(text=f"Selfmask {state}.\nДомен FakeTLS · {plan['target']}")


def console(root: Path) -> None:
    import az_audit
    import az_console as ui
    while True:
        data = menu(root)
        if not ui.choose("MTProxyL / Selfmask", [data["button"]], data["text"]):
            return
        if mode := data["mode"]:
            break
    plan = preview(root, mode)
    if ui.approve("MTProxyL / Selfmask", plan["text"].splitlines()):
        with az_audit.console(root, "mt_selfmask"):
            result = apply(root, mode, plan["digest"], lambda: None)
        ui.choose("MTProxyL / Selfmask", [], result["text"], exit_text="К MTProxyL")
