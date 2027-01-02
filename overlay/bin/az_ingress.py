"""Host-local entry settings, shared by SSH console, isolated owner and managed VPS."""
from __future__ import annotations

import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import time
from typing import Any, Callable

import az_entrypoints as entry
import az_scan_watch

Data = dict[str, Any]
TITLE = "Ретранслятор и антисканер"
PROMPTS = {
    "relay": "Введите публичный IPv4 готового ретранслятора nginx-stream. "
             "Вторым адресом через пробел можно указать IP этого VPN (IPv4 или IPv6).",
    "exclude": "Введите IP, который не нужно учитывать в отчёте. Он заменит прежнее исключение.",
}
LABELS = {
    "relay": "Добавить готовый nginx-stream",
    "ports": "Порты nginx-stream",
    "refresh": "Обновить список портов",
    "remove": "Убрать ретранслятор из выдачи",
    "direct": "WG/AWG напрямую",
    "via": "WG/AWG через ретранслятор",
    "watch": "Включить отчёт антисканера",
    "stop": "Выключить отчёт антисканера",
    "report": "Отчёт антисканера",
    "exclude": "Исключить адрес",
    "clear": "Убрать исключение",
    "undo": "Вернуть предыдущие настройки",
}
EDIT = "Изменить адрес ретранслятора"
VIEWS = {"", "report", "ports"}
MODES = set(LABELS) - VIEWS


class Refused(ValueError):
    """Fixed messages only. The caller must not show raw configuration errors."""


def need(ok: object, text: str = "Настройки изменились. Откройте раздел заново.") -> None:
    if not ok:
        raise Refused(text)


def config(root: Path, path: str) -> str:
    file = root / path
    try:
        if file.resolve() != file or not file.is_file() or file.stat().st_size > 8 * 1024**2:
            return ""
        return file.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError, RuntimeError):
        return ""


def tunnels(root: Path, mode: str) -> list[str]:
    folder = "etc/amnezia/amneziawg/"
    prefix = "AZ" if mode == "antizapret" else "VPN"
    settings = {}
    for line in config(root, folder + "services.env").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            settings[key.strip()] = value.strip().strip("'\"")
    files = ["etc/wireguard/" + mode + ".conf"]
    defaults = {"": mode+"-awg", "3": mode+"-awg3", "31": prefix.lower()+"-awg31"}
    for suffix, default in defaults.items():
        name = settings.get(prefix + suffix + "_IFACE", default)
        if re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name):
            files.append(folder + name + ".conf")
    return files


def socket_ports(output: str, ipv6: bool) -> set[tuple[str, int]]:
    """Local, listening sockets only. ss prints dual-stack wildcard binds as *."""
    result = set()
    for row in output.splitlines():
        fields = row.split()
        if len(fields) < 6 or fields[:2] not in (["tcp", "LISTEN"], ["udp", "UNCONN"]):
            continue
        host, _, number = fields[4].rpartition(":")
        if not number.isdecimal() or len(number) > 5:
            continue
        if host == "*":
            if not ipv6 and "v6only:1" in fields:
                continue
        else:
            try:
                ip = ipaddress.ip_address(host.split("%", 1)[0].strip("[]"))
            except ValueError:
                continue
            if ip.is_loopback or ip.is_link_local or ip.is_multicast:
                continue
            if ip.version != (6 if ipv6 else 4) and not (
                    not ipv6 and ip.version == 6 and ip.is_unspecified and "v6only:0" in fields):
                continue
        result.add((fields[0], int(number)))
    return result


def listeners(ipv6: bool) -> tuple[set[tuple[str, int]], set[str]]:
    """Read the selected VPS only. A different process may own a stopped OpenVPN port."""
    try:
        sockets = subprocess.check_output(["/usr/bin/ss", "-Hlnute"], timeout=3, text=True,
                                          stderr=subprocess.DEVNULL)
        units = subprocess.check_output(
            ["/usr/bin/systemctl", "list-units", "--state=active", "--plain", "--no-legend",
             "--no-pager", "openvpn-server@*.service"], timeout=3, text=True, stderr=subprocess.DEVNULL)
    except (OSError, UnicodeError, subprocess.SubprocessError):
        raise Refused("Не удалось проверить порты VPN. Проверьте ss и systemd. Настройки не изменились.") from None
    return socket_ports(sockets, ipv6), {line.split()[0] for line in units.splitlines() if line.strip()}


def inventory(root: Path, ipv6: bool) -> tuple[dict[str, list[int]], list[str]]:
    """Only direct listener ports. No IPv4 DNAT aliases or unrelated services."""
    found: dict[str, set[int]] = {k:set() for k in ("wg", "udp", "tcp", "vless")}
    notes = []
    # Offline fixture trees must never inspect the machine running the test.
    live = listeners(ipv6) if root == Path("/") else None
    skipped = []

    def include(kind: str, number: int, unit: str = "") -> None:
        proto = {"wg": "udp", "vless": "tcp"}.get(kind, kind)
        if live is not None and ((proto, number) not in live[0] or (unit and unit not in live[1])):
            name = {"wg": "WG/AWG", "vless": "VLESS"}.get(kind, "OpenVPN")
            skipped.append(f"{name} {proto.upper()} {number}")
        else:
            found[kind].add(number)

    for mode in ("antizapret", "vpn"):
        for file in tunnels(root, mode):
            text = config(root, file).split("[Peer]", 1)[0]
            match = re.findall(r"(?im)^[ \t]*ListenPort[ \t]*=[ \t]*(\d{1,5})[ \t]*(?:[#;].*)?$", text)
            if len(match) == 1 and 1 <= int(match[0]) <= 65535:
                include("wg", int(match[0]))
        for proto in ("udp", "tcp"):
            text = config(root, f"etc/openvpn/server/{mode}-{proto}.conf")
            port = re.findall(r"(?im)^[ \t]*(?:port|lport)[ \t]+(\d{1,5})[ \t]*(?:[#;].*)?$", text)
            proto_lines = re.findall(r"(?im)^[ \t]*proto[ \t]+([a-z0-9-]+)", text)
            if not text:
                continue
            if (len(port) != 1 or not 1 <= int(port[0]) <= 65535 or len(proto_lines) != 1
                    or not re.fullmatch(proto + r"[46]?(?:-server)?", proto_lines[0])):
                notes.append(f"{mode} {proto.upper()} · параметры OpenVPN неоднозначны, пропущено.")
                continue
            if ipv6 and not proto_lines[0].startswith(proto+"6"):
                notes.append(f"{mode} {proto.upper()} · нет подтверждения IPv6, OpenVPN пропущен.")
                continue
            include(proto, int(port[0]), f"openvpn-server@{mode}-{proto}.service")
    text = config(root, "etc/antizapret-vless/state.json")
    if text:
        try:
            state = json.loads(text)
            tls = 443 if state.get("shared_443") in ("on","only") else state.get("tls_port")
            ports = {p for p in (state.get("port"),state.get("xhttp_port"),tls)
                     if type(p) is int and 1 <= p <= 65535}
            for number in sorted(ports):
                include("vless", number)
        except (ValueError, AttributeError, RecursionError):
            notes.append("VLESS · состояние недоступно.")
    if skipped:
        notes.append("Пропущены неактивные порты · " + ", ".join(sorted(set(skipped))))
    if {80,443} & (found["vless"] | found["tcp"]):
        notes.append("Сверьте TCP 80/443 на входе с сайтами, HTTPS и Selfmask.")
    return {k:sorted(v) for k,v in found.items()}, notes


def rules(via: Data) -> str:
    ports = via["ports"]
    parts = [proto + ":" + str(p) for proto, keys in (("tcp", ("tcp","vless")), ("udp", ("wg","udp")))
             for p in sorted(ports[keys[0]] + ports[keys[1]])]
    target = "--target " + via["target"] + " " if via["target"] else ""
    return target + "--ports '" + ",".join(parts) + "'"


def describe(via: Data, *, plan: bool = True) -> list[str]:
    ports = via["ports"]
    lines = ["Ретранслятор nginx-stream · " + via["host"]]
    if ports["tcp"] or ports["udp"]:
        lines.append("OpenVPN · сначала напрямую, затем через ретранслятор в стандартном файле.")
    if ports["vless"]:
        lines.append("VLESS · вариант «Через ретранслятор» в Happ и INCY.")
    if ports["wg"]:
        lines.append("WG/AWG · " + ("через ретранслятор на выбранных портах" if via["wireguard"] else "напрямую"))
    if plan:
        lines.extend(["Параметры для nginx-stream на ретрансляторе", rules(via)])
        if not via["target"]:
            lines.append("На ретрансляторе укажите IPv4 этого VPN.")
    return lines


def actions(current: Data, undo: bool, *, stale: bool = False) -> list[list[str]]:
    via = current["relay"]
    keys = ["relay"]
    if via:
        keys.insert(0, "refresh" if stale and not via.get("managed") else "ports")
        if via["ports"]["wg"] and (via["wireguard"] or not stale):
            keys.append("direct" if via["wireguard"] else "via")
        keys.append("remove")
    if current["since"]:
        keys.extend(("report", "exclude"))
    if current["exclude"]:
        keys.append("clear")
    keys.append("stop" if current["since"] else "watch")
    if undo:
        keys.append("undo")
    return [[key, EDIT if key == "relay" and via else LABELS[key]] for key in keys]


def policy(root: Path) -> Data:
    try:
        return entry.read(root)
    except (OSError, ValueError, TypeError, RecursionError, RuntimeError):
        raise Refused("Проверьте файл настроек входа и его права. Сохранение отключено.") from None


def show(root: Path, *, report: bool = False, ports: bool = False) -> Data:
    data = policy(root)
    current = data["current"]
    if report:
        return dict(lines=az_scan_watch.report(root, current), choices=[])
    via = current["relay"]
    if ports:
        need(via)
    stale = False
    if via:
        lines = ["Сохранённые порты nginx-stream", rules(via)] if ports else describe(via, plan=False)
        try:
            actual, notes = inventory(root, ":" in via["target"])
        except Refused as exc:
            lines.append(str(exc))
        else:
            stale = not matches(via, actual)
            if stale:
                lines.append("Порты VPN изменились. Откройте «Серверы → Ретрансляторы» и проверьте настройки."
                             if via.get("managed") else
                             "Порты VPN изменились. Обновите список после сверки с ретранслятором.")
            if ports or stale:
                lines.extend(notes)
        if ports:
            lines.append("Проверка на ретрансляторе · " + ("az-hub" if via.get("managed") else "nginx-stream") + " --status")
            return dict(lines=lines, choices=[])
    else:
        lines = ["Ретранслятор nginx-stream · не добавлен",
                 "Нужен готовый ретранслятор. Он даёт второй путь к тому же VPN. "
                 "При отказе VPN нужен резервный сервер."]
    lines.extend(["", "Антисканер · " + ("включён" if current["since"] else "выключен"),
                  "Отчёт за 15 минут по запросу, без блокировок."])
    if current["exclude"]:
        lines.append("Исключение из отчёта · " + current["exclude"])
    return dict(lines=lines, choices=actions(current, bool(data["previous"]), stale=stale))


def validate(mode: str, value: str, confirm: str) -> None:
    need(type(mode) is str and mode in MODES | VIEWS and type(value) is str
         and (bool(value) == (mode in PROMPTS)) and len(value) <= 64 and (not value or value.isprintable())
         and type(confirm) is str and (not confirm or mode in MODES and re.fullmatch("[a-f0-9]{64}",confirm)),
         "Проверьте выбранное действие и адрес.")


def matches(via: Data, actual: Data) -> bool:
    if via.get("managed"):
        return all(not values or values == actual[k] for k, values in via["ports"].items())
    return via["ports"] == actual


def change(root: Path, data: Data, mode: str, value: str, selection: Data | None = None) -> tuple[Data, list[str]]:
    old = data["current"]
    need(mode in MODES and mode in {k for k,_ in actions(old, bool(data["previous"]), stale=mode=="refresh")})
    new = dict(old)
    notes = []
    if mode in ("relay", "refresh"):
        previous = old["relay"] or {}
        if mode == "refresh":
            host, target = previous["host"], previous["target"]
        else:
            fields = value.split()
            need(len(fields) in (1,2), PROMPTS["relay"])
            host = entry.address(fields[0], v4=True)
            target = entry.address(fields[1]) if len(fields) == 2 else ""
        need(host != target, "Вход и VPN должны иметь разные адреса.")
        ports, notes = inventory(root, ":" in target)
        if selection is not None:
            need(mode == "relay" and type(selection) is dict and selection.keys() == ports.keys() and target
                 and all(v == [] or v == ports[k] for k, v in selection.items()))
            need(not previous or previous.get("managed") and previous["host"] == host and previous["target"] == target,
                 "Сначала проверьте действующий вход в настройках VPN. Он сохранён.")
            ports = selection
        need(any(ports.values()), "Нет активных портов для этого адреса. Проверьте службы VPN и версию IP.")
        need(not (set(ports["wg"]) & set(ports["udp"]) or set(ports["vless"]) & set(ports["tcp"])),
             "Конфликт портов VPN. Сверьте слушатели до подключения входа.")
        keep = (previous.get("host") == host and previous.get("target") == target and previous["wireguard"])
        need(not keep or ports["wg"], "Нет активных портов WG/AWG. Проверьте службы или сначала выберите «WG/AWG напрямую».")
        new["relay"] = dict(host=host, target=target, wireguard=keep, ports=ports)
        if selection is not None:
            new["relay"]["managed"] = True
    elif mode == "remove":
        new["relay"] = None
    elif mode in ("via", "direct"):
        new["relay"] = dict(old["relay"], wireguard=mode=="via")
    elif mode in ("watch", "stop"):
        new["since"] = int(mode=="watch")
    elif mode in ("exclude", "clear"):
        new["exclude"] = entry.address(value, local=True) if value else ""
    elif mode == "undo":
        new = dict(data["previous"])
        if new["since"] != old["since"] and new["since"]:
            new["since"] = 1
    entry.validate(new)
    need(new != old, "Эти настройки уже действуют.")
    lines = ["Подтвердите изменения для этого VPN"]
    via = new["relay"]
    if via != old["relay"]:
        if via:
            if mode not in ("relay", "refresh", "direct"):
                ports, notes = inventory(root, ":" in via["target"])
                need(matches(via, ports), "Порты изменились. Сначала обновите список портов.")
            lines += describe(via, plan=mode!="direct" and not via.get("managed")) + notes
            if mode != "direct":
                lines += ["Сверьте порты на своём ретрансляторе. Нужен nginx-stream без PROXY protocol.",
                          "Клиенты увидят адрес ретранслятора. VPN увидит его IP. Проверьте лимиты по IP и исключения антисканера."]
        else:
            lines.append("Убрать ретранслятор из новых файлов и подписок. Внешний nginx и сохранённые профили продолжат работать.")
        if (via or {}).get("wireguard") or (old["relay"] or {}).get("wireguard"):
            lines.append("У WG/AWG один адрес. Профили на других портах останутся прямыми.")
        if via:
            lines.append("Это второй путь к тому же VPN. При отказе VPN нужен резервный сервер.")
        lines.append("Клиенту нужно обновить подписку или скачать файл заново. Права, ключи, ссылки, DCO и исходные файлы сохранятся.")
    if new["since"] != old["since"]:
        lines += (["Наблюдать за существующими отказами файрвола по журналу ядра.",
                   "Только отчёт владельцу по запросу за последние 15 минут. Адреса источников не сохраняются.",
                   "Без блокировок и изменения правил. При NAT возможны ложные срабатывания."]
                  if new["since"] else ["Выключить наблюдение. Правила файрвола не изменятся."])
    if new["exclude"] != old["exclude"]:
        lines.append("Исключение из отчёта · " + (new["exclude"] or "нет") + ". На доступ не влияет.")
    return new, lines


def run(root: Path, mode: str, value: str, confirm: str, authorize: Callable[[], None] | None = None,
        *, selection: Data | None = None) -> Data:
    import az_nodes as nodes
    validate(mode,value,confirm)
    if mode in VIEWS:
        return show(root, report=mode=="report", ports=mode=="ports")
    folder = (root / entry.PATH).parent
    if confirm:
        need(authorize is not None)
        need(folder.resolve() == folder)
        folder.mkdir(mode=0o700,parents=True,exist_ok=True)
        info = folder.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and not info.st_mode & 0o077)
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    else:
        fd = None
    try:
        if fd is not None:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = policy(root)
        try:
            new, lines = change(root,current,mode,value,selection)
        except Refused:
            raise
        except ValueError:
            raise Refused("Укажите один IP без порта." if mode == "exclude" else
                          "Укажите внешний IP без порта. Для входа нужен IPv4.") from None
        digest = nodes.move.protocol.digest([mode, current, new, lines])
        if not confirm:
            return dict(lines=lines, confirm=digest)
        need(confirm == digest)
        if authorize is None:
            raise PermissionError
        if new["since"] == 1:
            new["since"] = int(time.time())
        authorize()
        nodes.write_private(root / entry.PATH, dict(version=1, revision=secrets.token_hex(16),
                                                    current=new, previous=current["current"]))
        return dict(lines=["Настройки сохранены. Службы VPN не перезапускались."])
    finally:
        if fd is not None:
            os.close(fd)


def managed(root: Path, actor: int, params: Data) -> Data:
    import az_audit
    import az_nodes_admin as admin
    need(params.keys() - {"selection"} == {"mode", "value", "confirm"}
         and ("selection" not in params or params["mode"] == "relay" and type(params["selection"]) is dict))
    validate(params["mode"], params["value"], params["confirm"])
    if params["mode"] in VIEWS:
        return run(root, **params)

    def authorize() -> None:
        admin.writable(root, actor)

    authorize()
    if not params["confirm"]:
        return run(root, **params)
    with (az_audit.action(root, actor, "ingress") if actor else az_audit.console(root, "ingress")):
        return run(root, authorize=authorize, **params)


def console(root: Path) -> None:
    import az_console as ui
    while True:
        try:
            screen = show(root)
        except Refused as exc:
            ui.choose(TITLE, [], str(exc))
            return
        choices = screen["choices"]
        pos = ui.choose(TITLE, [t for _,t in choices], "\n".join(screen["lines"]))
        if not pos:
            return
        mode, label = choices[pos-1]
        value = ""
        if mode in PROMPTS:
            value = input(PROMPTS[mode]+" Enter для отмены › ").strip()
            if not value:
                continue
        try:
            params = dict(mode=mode, value=value, confirm="")
            result = managed(root, 0, params)
            if "confirm" in result:
                if not ui.approve(label, result["lines"]):
                    continue
                result = managed(root, 0, dict(params, confirm=result["confirm"]))
            ui.choose(label, [], "\n".join(result["lines"]))
        except Refused as exc:
            ui.choose(label, [], str(exc))
