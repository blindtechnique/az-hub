"""Named connection policies. Only defaults for future issues, never client identities."""
import json
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any, Callable

import az_clients as hub
import az_paths

Data = dict[str, Any]
Permit = Callable[[], None]
PROTOCOLS = {"vless": "VLESS", "awg31": "AWG 3.1", "awg2": "AWG 2.0", "awg3": "AWG 3.0",
             "wg": "WireGuard / AWG 1.5", "openvpn": "OpenVPN"}
MODES = {"az": "AntiZapret", "vpn": "Полный VPN", "both": "AZ + VPN"}
APPS = {"vless": {"happ": "Happ и INCY", "amnezia": "AmneziaVPN", "v2rayng": "v2rayNG",
                  "singbox": "sing-box", "json": ".json"},
        "awg": {"amnezia": "AmneziaVPN", "incy": "INCY", "conf": "AmneziaWG (.conf)"}}
LIMIT = 32
STALE = "Шаблон изменился. Откройте список заново."
INVALID = "Проверьте параметры шаблона."


class Error(ValueError):
    """Only fixed operator-facing errors, safe to show in Telegram."""


def check(ok: object, message: str = INVALID) -> None:
    if not ok:
        raise Error(message)


def preset(title: str, modes: dict[str, str], days: int = 0, quota: str = "0", *,
           mobile: bool = False, router: bool = False, proxy: bool = False, temporary: bool = False) -> Data:
    return dict(title=title, modes=modes, days=days, quota=quota, speed="0", temporary=temporary,
                awg=["conf"] if router else ["amnezia", "incy"],
                vless=["happ", "amnezia"] if mobile else ["happ"],
                mobile=mobile, router=router, proxy=proxy)


BUILTINS = {
    "basic": preset("Базовый", {"vless": "az", "awg31": "az"}, 30, "100"),
    "mobile": preset("Мобильный", {"vless": "az", "awg31": "az"}, mobile=True),
    "full": preset("Полный", {"vless": "both", "awg31": "both"}, proxy=True),
    "temporary": preset("Временный", {"vless": "az"}, 7, "5", temporary=True),
    "router": preset("Роутер", {"awg31": "az", "openvpn": "az"}, router=True),
}


def valid_title(title: str) -> None:
    check(isinstance(title, str) and re.fullmatch(r"[а-яА-ЯёЁa-zA-Z0-9][а-яА-ЯёЁa-zA-Z0-9 _().+-]{0,39}", title)
          and title == title.strip(), "Название шаблона от 1 до 40 символов. Начните с буквы или цифры.")


def validate(spec: Data, *, editing: bool = False) -> None:
    check(type(spec) is dict and spec.keys() == BUILTINS["basic"].keys())
    valid_title(spec["title"])
    modes = spec["modes"]
    check(type(modes) is dict and modes.keys() <= PROTOCOLS.keys()
          and all(type(m) is str and m in MODES for m in modes.values()))
    check(editing or modes, "Выберите хотя бы одно подключение.")
    check(all(type(spec[k]) is bool for k in ("mobile", "router", "proxy", "temporary")))
    check(type(spec["days"]) is int and 0 <= spec["days"] <= 36500 and (spec["days"] or not spec["temporary"]),
          "Введите срок от 0 до 36500 дней.")
    check(type(spec["quota"]) is str and type(spec["speed"]) is str)
    try:
        check(spec["quota"] == spec["quota"].strip() and
              (hub.quota_module().amount(spec["quota"]) > 0 or spec["quota"] == "0"))
        hub.speed_module().parse(spec["speed"])
    except ValueError:
        raise Error("Укажите квоту в ГБ и скорость до 10000 Мбит/с, например 20/5. Без ограничений — 0.") from None
    for name, available in APPS.items():
        apps = spec[name]
        check(type(apps) is list and all(type(v) is str and v in available for v in apps)
              and len(set(apps)) == len(apps))
        if not editing and enabled(spec, name):
            check(apps and apps != ["json"], "Оставьте хотя бы одно приложение для каждого протокола.")
    if not editing and enabled(spec, "vless"):
        check("json" not in spec["vless"] or set(spec["vless"]) - {"amnezia", "json"},
              "Скачивание JSON требует Happ, v2rayNG или sing-box.")


def packed(data: object) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def unique(pairs: list[tuple[str, Any]]) -> Data:
    result: Data = {}
    for key, value in pairs:
        check(key not in result)
        result[key] = value
    return result


def unpack(raw: str) -> Data:
    item = json.loads(raw, object_pairs_hook=unique)
    check(type(item) is dict)
    return item


def file(root: Path) -> Path:
    return (root / hub.STORE).with_name("connection-templates.json")


def saved(root: Path) -> Data:
    return read_items(file(root))


def read_items(path: Path) -> Data:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, encoding="utf-8") as stream:
        info = os.fstat(fd)
        check(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077
              and info.st_nlink == 1 and info.st_size <= 65536)
        data = unpack(stream.read(65537))
    check(data.keys() == {"version", "items"} and type(data["version"]) is int and data["version"] == 1)
    items = data["items"]
    check(type(items) is dict and len(items) <= LIMIT)
    names = {item["title"].casefold() for item in BUILTINS.values()}
    for key, spec in items.items():
        check(re.fullmatch("[0-9a-f]{16}", key))
        validate(spec)
        name = spec["title"].casefold()
        check(name not in names)
        names.add(name)
    return items


def draft(key: str, spec: Data) -> Data:
    return dict(source=key, revision=hub.fingerprint(key, packed(spec))[:24], spec=json.loads(packed(spec)))


def resolve(items: Data, data: Data, *, editing: bool = False) -> Data:
    check(type(data) is dict and data.keys() == {"source", "revision", "spec"} and type(data["source"]) is str)
    key = data["source"]
    original = BUILTINS.get(key) or items.get(key)
    if not original or data["revision"] != draft(key, original)["revision"]:
        raise Error(STALE)
    spec = data["spec"]
    validate(spec, editing=editing)
    check(spec["title"] == original["title"])
    return spec


def enabled(spec: Data, key: str) -> bool:
    return any(k.startswith(key) for k in spec["modes"])


def describe(spec: Data) -> str:
    modes = spec["modes"]
    lines = [spec["title"]]
    for proto, label in PROTOCOLS.items():
        if proto in modes:
            lines.append(label + " · " + MODES[modes[proto]])
    for proto, title in (("vless", "VLESS"), ("awg", "AWG")):
        if enabled(spec, proto):
            apps = [label for key, label in APPS[proto].items() if key in spec[proto]]
            lines.append(title + " · " + (", ".join(apps) or "выберите приложение"))
    if enabled(spec, "awg") and spec["mobile"]:
        lines.append("Мобильный AWG · MTU до 1280")
    if "openvpn" in modes:
        lines.append("OpenVPN · .ovpn, сертификат на 3650 дней")
    if "wg" in modes:
        lines.append("WG / AWG 1.5 · стандартные файлы")
    lines.append("Файлы для роутера · " + ("да" if spec["router"] else "нет"))
    lines.append(" · ".join([str(spec["days"]) + " дн." if spec["days"] else "Без срока",
                             spec["quota"] + " ГБ" if spec["quota"] != "0" else "без квоты",
                             spec["speed"] + " Мбит/с" if spec["speed"] != "0" else "без лимита скорости"]))
    if spec["temporary"]:
        lines.append("Автоудаление через 3 дня после истечения срока")
    if spec["proxy"]:
        lines.append("MTProxyL · отдельное подтверждение после создания карточки")
    return "\n".join(lines)


def edit(root: Path, op: str, arg: str, digest: str, authorize: Permit | None) -> Any:
    """Compare again under the same lock as profile creation. Never touch the registry."""
    body = unpack(arg)
    check(body.keys() == {"draft", "title"})
    data, title = body["draft"], body["title"]
    with hub.writer(root / hub.STORE):
        items = saved(root)
        spec = resolve(items, data)
        source = data["source"]
        if op == "template-delete":
            check(source in items and title == "")
            spec = items.pop(source)
            action = "Удалить шаблон"
        else:
            check(op == "template-save")
            if title:
                valid_title(title)
                check(len(items) < LIMIT, "Сохранено 32 шаблона. Удалите ненужный шаблон.")
                check(all(title.casefold() != v["title"].casefold() for v in {**BUILTINS, **items}.values()),
                      "Шаблон с таким названием уже есть.")
                action = "Сохранить новый шаблон"
                spec = dict(spec, title=title)
            else:
                check(title == "" and source in items)
                action = "Заменить шаблон"
        stamp = hub.fingerprint(op, packed(body), packed(items))
        if not digest:
            return dict(text=action + "\n" + describe(spec) + "\nДействующие карточки сохранят свои настройки."), stamp
        check(digest == stamp and authorize is not None, STALE)
        if op == "template-save":
            if title:
                source = secrets.token_hex(8)
                check(source not in items)
            items[source] = spec
        if authorize is None:
            raise PermissionError
        authorize()
        az_paths._publish(file(root), packed(dict(version=1, items=items)).encode())
        return dict(saved=True, id=source)
