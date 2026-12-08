# SPDX-License-Identifier: GPL-3.0-or-later
"""One optional ifupdown edit before the pinned base installer disables IPv6."""
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

import host_guard as guard

BACKUPS = Path("/root")
MANUAL = ("Автоматическая правка небезопасна. Проверьте конфигурацию сети с хостером. "
          "Если нужен IPv6, отмените установку базы. См. docs/coexistence.md.")


def candidate(raw):
    # Only a final static IPv6 stanza on the same static IPv4 uplink.
    # Reject includes, generated configurations, continuations and custom hooks.
    lines = raw.decode().splitlines(keepends=True)
    if b"\\" in raw or re.search(rb"cloud-init|automatically generated|do not edit", raw, re.I):
        raise ValueError(MANUAL)
    entries = [(i, s.split("#", 1)[0].split()) for i, s in enumerate(lines) if s.split("#", 1)[0].strip()]
    blocks = [(i, words) for i, words in entries if words[0] == "iface" and words != ["iface", "lo", "inet", "loopback"]]
    if len(blocks) != 2 or len(blocks[0][1]) != 4:
        raise ValueError(MANUAL)
    (start, v4), (end, v6) = blocks
    name = v4[1]
    if (not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name) or
            v4[2:] != ["inet", "static"] or v6 != ["iface", name, "inet6", "static"]):
        raise ValueError(MANUAL)
    addresses = []
    for i, words in entries:
        option = words[0]
        if i < end:
            if option not in ("auto", "allow-hotplug", "iface", "address", "netmask", "gateway",
                              "hwaddress", "dns-nameservers", "dns-search", "broadcast", "mtu"):
                raise ValueError(MANUAL)
            if start < i and option == "address" and len(words) == 2:
                addresses.append(str(ipaddress.IPv4Interface(words[1]).ip))
        elif i > end:
            if not lines[i][0].isspace():
                raise ValueError(MANUAL)
            if option in ("post-up", "pre-down"):
                # Provider templates sometimes retry the same route without onlink.
                for part in " ".join(words[1:]).split(" || "):
                    if part != "true" and not re.fullmatch(
                            r"ip -6 route (?:replace|del|add) default via [\da-fA-F:]+ dev "
                            + re.escape(name) + r"(?: onlink)?(?: 2>/dev/null)?", part):
                        raise ValueError(MANUAL)
            elif option not in ("address", "netmask", "gateway", "dns-nameservers", "dns-search"):
                raise ValueError(MANUAL)
    if len(addresses) != 1:
        raise ValueError(MANUAL)
    fixed = "".join(lines[:end]) + "# AZ-Hub: IPv6 disabled by AntiZapret\n"
    fixed += "".join("# " + line for line in lines[end:])
    return name, addresses[0], fixed.encode()


def inspect():
    ssh = os.environ.get("SSH_CONNECTION", "").split()
    if ssh and (len(ssh) != 4 or ipaddress.ip_address(ssh[2]).version != 4):
        raise ValueError("AntiZapret отключает IPv6. Войдите по IPv4 перед установкой базы.")
    path = guard.INTERFACES
    conflicts = list(guard.inet6_stanzas(path))
    if not conflicts:
        return None
    print("AntiZapret отключает IPv6. При загрузке ifupdown может заблокировать вход по SSH.",
          *conflicts, sep="\n", file=sys.stderr)
    if not path.is_file() or path.resolve() != path or path.stat().st_nlink != 1:
        raise ValueError(MANUAL)
    raw = path.read_bytes()
    name, address, fixed = candidate(raw)
    routes = json.loads(guard.run("ip", "-j", "-4", "route", "show", "default"))
    links = json.loads(guard.run("ip", "-j", "-4", "addr", "show", "dev", name))
    if (len(routes) != 1 or routes[0].get("dev") != name or
            not any(a.get("local") == address for link in links for a in link.get("addr_info", [])) or
            (ssh and ssh[2] != address)):
        raise ValueError(MANUAL)
    return name, address, raw, fixed


def fingerprint(plan):
    return hashlib.sha256(plan[2]).hexdigest() if plan else "unchanged"


def preview():
    with contextlib.redirect_stdout(sys.stderr):
        guard.inventory(base=True, inspect_base=False)
    plan = inspect()
    if plan:
        if not sys.stdin.isatty():
            raise ValueError("Нужно явное подтверждение в терминале. См. docs/coexistence.md.")
        name, address, _, _ = plan
        print(f"Можно закомментировать последний блок iface {name} inet6 static в {guard.INTERFACES}.\n"
              f"IPv4 {address} и его настройки сохранятся. Копия останется в /root/az-network-*/interfaces.\n"
              "Правка сохранится и при последующей ошибке установки. Если нужен IPv6, отмените установку.\n"
              "Сначала проверьте вход по IPv4 из второй сессии и доступ к консоли хостера.", file=sys.stderr)
    print(fingerprint(plan))


def query(path, name):
    return guard.run("ifquery", "--no-mappings", "--no-scripts", "-i", str(path), name)


def apply(expected):
    plan = inspect()
    if fingerprint(plan) != expected:
        raise ValueError("Сеть изменилась после проверки. Запустите мастер повторно.")
    if not plan:
        return
    name, address, raw, fixed = plan
    path = guard.INTERFACES
    before = query(path, name)
    # ifquery prints the IPv4 stanza first, followed by IPv6.
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".az-network-") as tmp:
        staged = Path(tmp, "interfaces")
        shutil.copy2(path, staged)
        metadata = path.stat()
        if (metadata.st_uid, metadata.st_gid) != (staged.stat().st_uid, staged.stat().st_gid):
            raise ValueError(MANUAL)
        staged.write_bytes(fixed)
        after = query(staged, name)
        if not after or not before.startswith(after) or not re.search(
                r"(?m)^address:\s*" + re.escape(address) + r"(?:/\d+)?$", after):
            raise ValueError(MANUAL)
        original = Path(tempfile.mkdtemp(dir=BACKUPS, prefix="az-network-")) / "interfaces"
        shutil.copy2(path, original)
        if original.read_bytes() != raw or path.is_symlink() or path.read_bytes() != raw:
            raise ValueError("Файл сети изменился. Запустите мастер повторно.")
        print(f"Копия исходной настройки сети сохранена в {original}", flush=True)
        for file in (original, staged):
            with file.open("rb") as stream:
                os.fsync(stream.fileno())
        os.replace(staged, path)
        try:
            if query(path, name) != after:
                raise ValueError("Проверка ifupdown не прошла")
        except Exception:
            if path.read_bytes() == fixed:
                shutil.copy2(original, staged)
                os.replace(staged, path)
            raise
        print(f"Блок IPv6 закомментирован. Сеть не перезапускалась. Сохраните путь к копии {original}.")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["preview"]:
            preview()
        elif len(sys.argv) == 3 and sys.argv[1] == "apply":
            apply(sys.argv[2])
        else:
            raise ValueError("Запустите bash install.sh --install-base")
    except (ValueError, RuntimeError, OSError) as exc:
        sys.exit(f"Установка базы остановлена. {exc}")
