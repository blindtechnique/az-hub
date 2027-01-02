"""Passive reserve checks. No SSH, DNS probes, identity creation or decryption of card data."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import time
from typing import Any

import az_identity
import az_nodes as nodes
import az_nodes_monitor as monitor
import az_recovery as vault
import az_recovery_control as control
import az_recovery_network as network

Record = dict[str, Any]
ERRORS = (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError)


def health(row: Record, now: int) -> str:
    if not 0 <= now - row.get("checked", 0) < 3 * monitor.INTERVAL:
        return "нет свежей проверки связи"
    if row.get("failures", 1) or row.get("success") != row["checked"]:
        return "нет подтверждения связи"
    if row.get("pending", True):
        return "есть незавершённый перенос"
    return ""


def group(root: Path, data: Record, dst: str, rows: list[Record], samples: Record,
          trust: Record, now: int) -> tuple[str, bool]:
    src = data["nodes"][dst]["primary"]
    for node in (src, dst):
        if nodes.quarantined(root, node):
            return "прежний VPS изолирован. Нужен новый ID", False
        issue = health(samples.get(node, {}), now)
        if issue:
            return ("основной VPS" if node == src else "резерв") + " · " + issue, False
    if dst == data["local"] and trust.get("source") != src:
        return "сверьте доверие к основному VPS в консоли резерва", False
    if not rows:
        return "нет действующих копий. Подготовьте резерв и включите защиту карточки", False
    from az_recovery_control import fresh as verified
    fresh = sum(verified(row, now) for row in rows)
    status = f"свежих копий {fresh} из {len(rows)}"
    if any(row["phase"] == "activating" for row in rows):
        return status + ". Сверьте квитанцию восстановления", False
    if any(row["phase"] == "blocked" for row in rows):
        return status + ". Есть заблокированные копии, проверьте права и профили", False
    if fresh != len(rows):
        return status + ". Проверьте обновление копий", False
    if dst == data["local"]:
        try:
            for row in rows:
                vault.checked_file(root, row["route"]["client"])
        except ERRORS:
            return "не удалось проверить файл копии или его права. Сверьте копии в az-hub --nodes", False
    return status + ". Оба VPS на связи", True


def inspect(root: Path, data: Record) -> list[str]:
    local = data["local"]
    rows = list(control.jobs(root).values())
    samples = monitor.last(root, data)
    now = int(time.time())
    enabled = os.path.lexists(root / nodes.ENABLED)
    pairs = [k for k, item in data["nodes"].items() if item["primary"]]
    trust = vault.trust(root) if os.path.lexists(root / vault.TRUST) else {}
    lines = []
    ok = enabled and bool(pairs)
    if enabled:
        running = nodes.read_private(root / nodes.ENABLED) == {"server": local}
        if root == nodes.agent.LIVE and running:
            running = subprocess.run(["systemctl", "is-active", "--quiet", monitor.UNIT],
                                     capture_output=True, timeout=4).returncode == 0
        ok &= running
        lines.append("Служба управления · " + ("работает" if running else "проверьте запуск"))
    elif pairs or rows:
        lines.append("Постоянное управление выключено. Включите его в разделе «Серверы».")
    if trust:
        isolated = nodes.quarantined(root, trust["source"])
        lines.append("Приём копий · " + ("старый ID изолирован. После возврата подтвердите новый ID в консоли"
                                        if isolated else "доверие задано"))
        ok &= not isolated
    if not pairs:
        lines.append("На управляющем VPS назначьте основной и резервный серверы в az-hub --nodes.")
    for dst in pairs:
        src = data["nodes"][dst]["primary"]
        current = [r for r in rows if r["route"]["source"] == src and r["route"]["destination"] == dst
                   and r["phase"] not in ("active", "revoked")]
        text, ready = group(root, data, dst, current, samples, trust, now)
        lines.append(f'{data["nodes"][src]["name"]} → {data["nodes"][dst]["name"]} · {text}')
        ok &= ready
    if any(row["phase"] == "active" for row in rows):
        lines.append("Копия уже использована. После возврата заново включите защиту карточки.")
        ok = False
    if any(row["phase"] not in ("active", "revoked") and not control.valid(data, row["route"]) for row in rows):
        lines.append("Есть копии без действующей пары. Сверьте назначение VPS.")
        ok = False
    if nodes.agent.journal(root)["phase"] not in nodes.agent.IDLE:
        lines.append("Завершите или отмените незаконченный перенос.")
        ok = False
    cfg = network.local(root)
    if cfg:
        try:
            network.compatible()
            network.ensure(cfg)
            lines.append("AWG на этом VPS · правила плавающего IP и кэша на месте")
        except ERRORS:
            lines.append("AWG · проверьте порт и восстановите правила через az-hub --nodes.")
            ok = False
    else:
        lines.append("На этом VPS правила AWG не настроены. Может потребоваться переподключение и обновление DNS.")
    return ["Связь и копии проверены" if ok else "Требуется внимание", *lines,
            "По данным мониторинга. Проверяются только выбранные карточки.",
            "Перед активацией нужны изоляция прежнего VPS, итоговая сверка, проверка IP, DNS и HTTPS."]


def report(root: Path, actor: int | None = None) -> Record:
    lines = ["Готовность резерва"]
    try:
        if not os.path.lexists(root / az_identity.SERVER):
            lines.append("Резерв не настроен. Начните с az-hub --nodes.")
        else:
            data = nodes.load(root)
            if actor and not nodes.scope(root, data, actor).owner:
                return {"text": "Подробная проверка резерва доступна владельцу."}
            lines.extend(inspect(root, data))
    except ERRORS:
        lines.append("Готовность не подтверждена. Проверьте настройки VPS, права файлов и журнал переноса в консоли.")
    return {"text": "\n".join(lines)}
