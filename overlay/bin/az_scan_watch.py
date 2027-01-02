"""Read existing local firewall denials. No packet capture, rules, DNS or remote lookups."""
from __future__ import annotations

import ipaddress
import re
import subprocess
import time
from pathlib import Path
from typing import Any

WINDOW = 900
LIMIT = 2048
THRESHOLD = 12
DENY = re.compile(r"(?:^|[\s\[:_-])(?:BLOCK(?:ED)?|DROP(?:PED)?|REJECT(?:ED)?|DENY|DENIED)(?:$|[\s\]:_-])", re.I)


def summary(lines: list[str], ignored: set[str]) -> dict[str, int]:
    seen: dict[tuple[str, str], set[tuple[str, int]]] = {}
    counts = dict(records=0, excluded=0, sources=0, peak=0)
    for line in lines[-LIMIT:]:
        prefix, sep, body = line[:2048].partition("IN=")
        if not sep or not DENY.search(prefix) or not body or body[0].isspace():
            continue
        fields = dict(re.findall(r"(?:^|\s)(OUT|SRC|DST|PROTO|DPT)=([^\s]*)", body))
        if fields.get("OUT") != "" or fields.get("PROTO") not in {"TCP", "UDP"}:
            continue
        try:
            src = ipaddress.ip_address(fields["SRC"])
            dest = ipaddress.ip_address(fields["DST"])
            port = int(fields["DPT"])
        except (ValueError, KeyError):
            continue
        if (src.is_loopback or src.is_multicast or src.is_unspecified or src == dest or dest.is_multicast
                or src.version != dest.version or not 1 <= port <= 65535):
            continue
        counts["records"] += 1
        if str(src) in ignored:
            counts["excluded"] += 1
            continue
        seen.setdefault((str(src), str(dest)), set()).add((fields["PROTO"], port))
    suspects = {src for (src, _), ports in seen.items() if len(ports) >= THRESHOLD}
    counts.update(sources=len(suspects), peak=max(map(len, seen.values()), default=0))
    return counts


def report(root: Path, policy: dict[str, Any]) -> list[str]:
    if not policy["since"]:
        return ["Антисканер выключен. Журнал не читался."]
    now = int(time.time())
    start = max(policy["since"], now - WINDOW)
    header = ["Антисканер · только наблюдение",
              "С " + time.strftime("%H:%M:%S UTC", time.gmtime(start)) + " · до 15 минут",
              f"Признак · от {THRESHOLD} разных портов TCP/UDP с одного адреса к одному получателю."]
    if root != Path("/") or start > now:
        return header + ["Локальный журнал ядра недоступен."]
    try:
        log = subprocess.run(["/usr/bin/journalctl", "--no-pager", "-k", "-q", "-o", "cat",
                              "--since", "@" + str(start), "-n", str(LIMIT + 1)],
                             check=True, capture_output=True, timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return header + ["Журнал ядра недоступен. Оценить активность нельзя."]
    lines = log.decode("utf-8", "replace").splitlines()
    if len(lines) > LIMIT:
        header.append(f"Неполные данные · последние {LIMIT} строк ядра.")
    ignored = {policy["exclude"], (policy["relay"] or {}).get("host", "")}
    counts = summary(lines, ignored)
    if not counts["records"]:
        return header + ["Нет записей о блокировках TCP/UDP. Проверьте, ведёт ли файрвол журнал.",
                         "По этим данным нельзя исключить сканирование."]
    return header + [f"Отказов · {counts['records']}   Пропущено по исключениям · {counts['excluded']}",
                     f"Подозрительных источников · {counts['sources']}   Максимум портов · {counts['peak']}",
                     "Общий IP, NAT и ретрансляторы могут дать ложное срабатывание. Блокировок от AZ Hub нет."]
