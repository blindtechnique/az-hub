"""Prepare immutable, public-only site snapshots. All Selfmask settings belong to MTProxyL."""
from collections.abc import Callable, Iterator
from contextlib import contextmanager
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
from typing import Any
import zipfile
import zlib

import az_mtproxyl as proxy
from az_mtproxyl import Refused
import az_mt_store as store

THEMES = {"home": "Деревья нашего города", "home-stars": "Ночной атлас",
          "home-clouds": "Линия горизонта", "home-coffee": "Первая чашка"}
BUNDLE = Path("opt/antizapret-awg/components.pyz")
HOME = Path("opt/az-hub-page/public.html")
EXPORT = proxy.MARKER.parent / "selfmask"
INVALID = "Проверьте комплект заглушек AZ Hub. Обновите установленную версию."
CONFLICT = "В каталоге есть сторонние изменения. Файлы сохранены."
NOTICE = ("MTProxyL перезапустит прокси при применении Selfmask. Для прежних ссылок FakeTLS "
          "сохраните домен, адрес и порт. Не останавливайте nginx AZ Hub.")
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


def _listeners(root: Path, number: int) -> str:
    # Display only known products. Never send process arguments, cgroup
    # paths, local addresses or arbitrary service names to Telegram.
    labels = {"nginx.service": "nginx", "mtproxyl-pq-nginx.service": "nginx Selfmask",
              "az-vless.service": "Xray", "xray.service": "Xray"}
    try:
        rows = proxy._query(root, "/usr/bin/ss", "-Hltn", "--cgroup", f"sport = :{number}").splitlines()
    except (OSError, ValueError, subprocess.SubprocessError):
        return "проверка недоступна"
    if not rows:
        return "слушателей не найдено"
    owners = set()
    for row in rows:
        group = next((token for token in row.split() if token.startswith("cgroup:")), "")
        owners.add(labels.get(group.rsplit("/", 1)[-1], "другая служба"))
    return "есть слушатель · " + ", ".join(sorted(owners))


def _environment(root: Path, info: proxy.Snapshot) -> tuple[str, str]:
    doc = tomllib.loads(proxy._read(root / info.config).decode())
    tls = doc.get("censorship", {})
    local = tls.get("mask_host") in ("127.0.0.1", "::1") and tls.get("mask") is True
    backend = tls.get("mask_port") if local else 8444
    if type(backend) is not int or not 1 <= backend <= 65535:
        backend = 8444
    lines = [f"Вход MTProxyL · TCP {info.port}"]
    public = doc["general"].get("links", {}).get("public_port", info.port)
    if type(public) is int and public != info.port and 1 <= public <= 65535:
        lines.append(f"Порт в ссылках · TCP {public}")
    for number in dict.fromkeys((80, 443, backend)):
        text = "уже занят прокси" if number == info.port else _listeners(root, number)
        lines.append(f"TCP {number} · {text}")
    modes = doc["general"]["modes"]
    legacy = [label for key, label in (("secure", "Secure (dd)"), ("classic", "Classic")) if modes.get(key)]
    notice = NOTICE
    if legacy:
        # Stock MTProxyL regenerates [general.modes] on selfmask apply.
        notice = ("⚠️ При включении Selfmask перестанут работать ссылки " + " и ".join(legacy) + ". "
                  "Сначала переведите этих пользователей на FakeTLS (ee).\n\n" + NOTICE)
    return "\n".join(lines), notice


def menu(root: Path) -> Payload:
    info = _manager(root)
    chosen = ""
    if os.path.lexists(root / HOME):
        current = proxy._read(root / HOME)
        with _bundle(root) as bundle:
            for name in THEMES:
                if bundle.read(f"vless/{name}.html") == current:
                    chosen = name
                    break
    choices = [dict(theme=k, title=v, selected=k == chosen) for k, v in THEMES.items()]
    choices.sort(key=lambda t: not t["selected"])
    title = THEMES.get(chosen, "встроенная тема не выбрана")
    ports, notice = _environment(root, info)
    return dict(text=f"Заглушка AZ Hub · {title}\n{ports}\n\n"
                "Выберите тему для отдельной копии. Настройки сайта и прокси сохранятся.\n\n" + notice,
                choices=choices)


def _plan(root: Path, theme: str) -> tuple[Payload, dict[str, bytes], Path]:
    info = _manager(root)
    with _bundle(root) as bundle:
        files = _files(bundle, theme)
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(name.encode() + b"\0" + hashlib.sha256(files[name]).digest())
    path = EXPORT / (theme + "-" + digest.hexdigest()[:16])
    ports, notice = _environment(root, info)
    digest.update(f"{theme}:{info.revision}:{info.invocation}:{ports}".encode())
    text = (f"Подготовить «{THEMES[theme]}» для Selfmask?\n\n{ports}\n\n"
            "Только главная, три статьи, значок и страница 404. Публикация и перезапуск не выполняются.\n\n" + notice)
    return dict(text=text, digest=digest.hexdigest(), notice=notice), files, path


def preview(root: Path, theme: str) -> Payload:
    return _plan(root, theme)[0]


def _verify(target: Path, files: dict[str, bytes]) -> None:
    for folder in (target, target / "read"):
        proxy._trusted(folder, directory=True)
    names = {path.relative_to(target).as_posix() for folder in (target, target / "read") for path in folder.iterdir()}
    if names != {"read", *files} or any(proxy._read(target / k) != v for k, v in files.items()):
        raise Refused(CONFLICT)


def export(root: Path, theme: str, digest: str, authorize: Callable[[], None]) -> Payload:
    with store.locked(root, vendor=False):
        plan, files, path = _plan(root, theme)
        if digest != plan["digest"]:
            raise Refused(proxy.STALE)
        target = root / path
        authorize()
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
                if preview(root, theme)["digest"] != digest or os.path.lexists(target):
                    raise Refused(proxy.STALE)
                authorize()
                stage.rename(target)
        _verify(target, files)
    return dict(text=f"Готово · {THEMES[theme]}\n\n"
                "В меню MTProxyL откройте Selfmask и выберите локальную папку сайта.\n"
                f"/{path}\n\n{plan['notice']}\n\nПроверка сайта и PQ TLS на сервере · mtproxyl selfmask verify\n"
                "После настройки обновите статус в AZ Hub и проверьте план подключения.",
                path="/" + str(path))


def console(root: Path) -> None:
    import az_audit
    import az_console as ui
    while True:
        data = menu(root)
        choices = data["choices"]
        rows = [c["title"] + (" · текущая" if c["selected"] else "") for c in choices]
        pos = ui.choose("MTProxyL / Selfmask", rows, data["text"])
        if not pos:
            return
        theme = choices[pos-1]["theme"]
        plan = preview(root, theme)
        if ui.approve("MTProxyL / Selfmask", plan["text"].splitlines()):
            with az_audit.console(root, "mt_selfmask"):
                result = export(root, theme, plan["digest"], lambda: None)
            ui.choose("MTProxyL / Selfmask", [], result["text"], exit_text="К темам")
