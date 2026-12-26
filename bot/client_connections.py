"""Telegram editor for a card's protocol × mode permissions."""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from html import escape
import re
import secrets
import time
from typing import Any

import bot_jobs
from bot_keyboard import back, kb
from client_card import access_hold, can_add_profile
from message_format import heading

Payload = dict[str, Any]
Handler = Callable[..., Awaitable[Any]]
MODES = {"az": "AZ", "vpn": "VPN"}
STALE = "Выбор устарел. Откройте подключения заново."
_claim = asyncio.Lock()


async def claim_confirmation(actor: int, state: Any, pending: tuple) -> None:
    """Consume one user's preview before sending a write, including simultaneous taps."""
    async with _claim:
        current = await state.get_data()
        draft = current.get("matrix", {})
        if (current.get("hub_pending") != pending or draft.get("actor") != actor
                or draft.get("key") != pending[3] or draft.get("until", 0) <= time.monotonic()):
            raise ValueError("Подтверждение устарело. Откройте подключения заново.")
        await state.clear()


def _values(rows: list[Payload]) -> dict[str, bool | None]:
    values = {}
    for row in rows:
        for mode in MODES:
            cell = f"{row['id']}.{mode}"
            if cell in values or (row[mode] is not None and type(row[mode]) is not bool):
                raise ValueError(STALE)
            values[cell] = row[mode]
    return values


def _edit(action: str, values: dict[str, bool | None], changed: set[str]) -> None:
    if action in ("all.az", "all.vpn"):
        mode = action.removeprefix("all.")
        column = [k for k, v in values.items() if k.endswith("." + mode) and v is not None]
        # A mixed column becomes fully enabled. Missing profiles are never created.
        enabled = not all(values[k] != (k in changed) for k in column)
        changed.difference_update(column)
        changed.update(k for k in column if values[k] != enabled)
    elif action in values and values[action] is not None:
        changed.symmetric_difference_update({action})
    else:
        raise ValueError(STALE)


def _review(card: Payload, plan: Payload, changes: list[str]) -> str:
    if not plan.get("changes"):
        raise ValueError(STALE)
    lines = [heading("🔌", "Изменить подключения?", card["name"][:120]), ""]
    lines.extend("• " + escape(label) for label in plan["changes"])
    if card.get("follows_card"):
        lines.append("Состав страницы обновится по прежней ссылке для всех её получателей.")
    lines += ["", "Изменения затронут все устройства клиента с этими подключениями.",
              "Ключи и ссылки сохранятся. Сроки, квоты и общая пауза продолжат действовать."]
    if any(v.endswith(".off") for v in changes):
        lines.append("После отключения старые конфиги этого режима перестанут передавать трафик.")
    if "vless.az.off" in changes or "vless.vpn.off" in changes:
        lines.append("Текущие соединения VLESS будут закрыты." if plan.get("selective_disconnect")
                     else "Открытые соединения VLESS могут работать до разрыва.")
    if any(v.endswith(".on") for v in changes):
        lines.append("Выданные ранее ключи включённых подключений снова заработают в пределах доступа.")
    if plan.get("missing"):
        lines.append("⚠️ Часть профилей не найдена. Проверьте применение.")
    lines.extend("⚠️ " + escape(w) for w in plan.get("warnings", []))
    return "\n".join(lines)


async def menu(c: Any, state: Any, key: str, arg: str, card: Payload, draft: Payload | None,
               *, call: Handler, show: Handler, add: Handler, saved: bool = False) -> Any:
    """Keep edits in this admin's FSM until the limits worker previews and confirms them."""
    if not bot_jobs.current_visit():
        return
    actor = c.from_user.id
    spec = card.get("connections", {})
    revision = spec.get("revision", "")
    if card["id"] != key or not re.fullmatch("[0-9a-f]{24}", revision):
        raise ValueError(STALE)
    if not spec.get("rows"):
        await state.clear()
        return await show(c, "Нет подключений. Проверьте устройства клиента.", kb([
            [("📱 Устройства", "hub:devices:" + key)], back("hub:card:" + key)]))
    values = _values(spec["rows"])
    hold = access_hold(card, time.time())
    can_add = can_add_profile(card, hold)
    changed: set[str] = set()
    notice = ""
    action = ""
    if arg:
        token, _, action = arg.partition(":")
        if (not draft or draft.get("actor") != actor or draft["token"] != token or draft["key"] != key or
                draft["revision"] != revision or draft["until"] < time.monotonic()):
            raise ValueError(STALE)
        changed.update(draft["changed"])
        if action in values and values[action] is None:
            if can_add and not changed:
                await state.clear()
                return await add(c, state, key, connection=action)
            notice = "Сначала примените или отмените изменения." if changed else "Добавление профиля недоступно."
        elif action == "reset":
            changed.clear()
        elif action not in ("review", "resume"):
            _edit(action, values, changed)

    token = secrets.token_hex(7)
    target = f"hub:matrix:{key}:{token}:"
    pending = dict(actor=actor, key=key, revision=revision, changed=sorted(changed), token=token,
                   until=time.monotonic() + 120)
    if action == "review":
        if not changed:
            raise ValueError(STALE)
        changes = [cell + (".off" if on else ".on") for cell, on in values.items() if cell in changed]
        value = "matrix:" + revision + ":" + ",".join(changes)
        plan = await call("access", key, value)
        if not bot_jobs.current_visit():
            return
        text = _review(card, plan, changes)
        nonce = secrets.token_hex(8)
        until = time.monotonic() + 120
        pending["until"] = until
        await state.clear()
        await state.update_data(matrix=pending, hub_pending=(nonce, until, "access", key, value, plan["confirm"]))
        return await show(c, text, kb([[("Подтвердить в течение 2 минут", "hub:apply:" + nonce)],
                                      back(target + "resume")]))

    missing = "➕ Добавить профиль" if can_add else "— Нет профиля"
    lines = [heading("🔌", "Подключения", card["name"][:120]), "",
             "Слева — AntiZapret (AZ), справа — полный VPN.",
             "✅ Разрешено · ⏸ Выключено" + (" · " + missing if None in values.values() else ""),
             "Выбор действует на всех устройствах клиента."]
    if saved:
        lines.append("✅ Права сохранены. Изменения вступят в силу при синхронизации.")
    if hold:
        lines.append("⏸ Общая блокировка · " + hold)
    if card.get("access_warning"):
        lines.append("⚠️ " + escape(card["access_warning"]))
    if notice:
        lines.append("⚠️ " + notice)
    rows = []
    for row in spec["rows"]:
        label = "WG / 1.5" if row["id"] == "wg" else row["label"].replace("AmneziaWG", "AWG")
        if label.endswith(" (параллельный)"):
            label = label.removesuffix(" (параллельный)") + "*"
            lines.append("* Параллельный профиль AWG 3.1")
        buttons = []
        for mode, title in MODES.items():
            cell = f"{row['id']}.{mode}"
            if row[mode] is None:
                icon = "➕" if can_add else "—"
            else:
                icon = "✅" if row[mode] != (cell in changed) else "⏸"
            buttons.append((f"{icon} {label} · {title}", target + cell))
        rows.append(buttons)
    columns = []
    for mode, title in MODES.items():
        present = [k for k, v in values.items() if k.endswith("." + mode) and v is not None]
        if len(present) > 1:
            enabled = all(values[k] != (k in changed) for k in present)
            columns.append((("Откл. все · " if enabled else "Вкл. все · ") + title, target + "all." + mode))
    if columns:
        rows.append(columns)
    if changed:
        lines.extend(["", "<b>Черновик</b> · изменения ещё не применены."])
        rows += [[(f"Проверить изменения · {len(changed)}", target + "review")],
                 [("Отменить изменения", target + "reset")]]
    else:
        if can_add:
            rows.append([("➕ Добавить протокол", "hub:new:" + key + ":matrix")])
        rows.append(back("hub:card:" + key))
    await state.clear()
    await state.update_data(matrix=pending)
    return await show(c, "\n".join(lines), kb(rows))
