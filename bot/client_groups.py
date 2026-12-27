"""Card grouping, profile separation and private description previews."""
import html
import secrets
import subprocess
import time

from bot_keyboard import back, kb, match_button
from client_card import budget_text, deletion_date, hub_profile, speed_text

PREVIEWS = {"merge", "publish", "hide", "forget"}
ACTIONS = PREVIEWS | {"edit", "split", "detach", "client-delete"}


async def preview(state, op, key, arg, call):
    plan = await call(op, key, arg)
    nonce = secrets.token_hex(8)
    titles = {"describe": "Сохранить описание?", "publish": "Опубликовать описание?",
              "hide": "Скрыть описание?", "merge": "Объединить карточки?", "detach": "Отделить профиль?",
              "forget": "Оставить в карточке только найденные профили? Если остальные вернутся, они появятся отдельно."}
    lines = ["<b>" + titles[op] + "</b>"]
    for row in plan["profiles"]:
        mark = " → отдельная карточка" if op == "detach" and row["ref"] == arg else ""
        lines.append(html.escape(hub_profile(row)) + mark)
    if op in ("merge", "detach"):
        lines.append("\nКлючи, сроки и отдельные ссылки VLESS сохранятся.")
        if op == "detach":
            lines.append("Отдельная карточка будет без описания.")
    lines.append("\nОписание после сохранения\n" + (html.escape(plan["description"]) or "Нет описания"))
    if plan.get("delete_at") and op in ("merge","detach"):
        lines.append("⚠️ Без продления все затронутые профили, включая присоединённые, будут удалены "
                     + deletion_date(plan["delete_at"]))
    if plan.get("speed_policy"):
        title = "У каждой карточки будет свой лимит" if op == "detach" else "Новый общий лимит скорости"
        lines.append(title + " · " + speed_text(plan["speed_policy"]))
    if plan.get("budget_merge"):
        lines.append("После объединения расход сложится. " + budget_text(plan["budget_merge"]))
    if plan.get("pause_detached"):
        lines.append("Расход останется в исходной карточке. Отделённый профиль встанет на паузу. Задайте ему свой лимит перед возобновлением.")
    if plan.get("revoke_shared"):
        lines.append("Общие страницы этих карточек и ссылки на файлы WG, AWG и OpenVPN будут отключены.")
    if plan.get("relink_telegram"):
        lines.append("Прежний доступ через /my закроется. Понадобится новая привязка Telegram.")
    lines.append("Текст увидят владельцы общей страницы и отдельных страниц VLESS этой карточки."
                 if plan["visible"] else "На страницах подключения описание будет скрыто.")
    text = "\n".join(lines)
    if len(text) > 3900:
        raise ValueError("Слишком много профилей для просмотра. Используйте CLI.")
    await state.clear()
    await state.update_data(hub_pending=(nonce, time.monotonic()+120, op, key, arg, plan["confirm"]))
    return text, kb([[("Подтвердить в течение 2 минут", "hub:apply:" + nonce)], back("hub:card:" + key)])


async def menu(op, key, arg, *, state, input_state, call):
    if op == "client-delete":
        if arg:
            raise ValueError("Откройте карточку заново")
        plan = await call(op, key)
        text = html.escape(plan["text"])
        if len(text) > 3900:
            raise ValueError("Слишком много профилей для просмотра. Используйте CLI.")
        nonce = secrets.token_hex(8)
        await state.clear()
        await state.update_data(hub_pending=(nonce, time.monotonic()+120, op, key, "", plan["confirm"]))
        return text, kb([[("🗑 Удалить в течение 2 минут", "hub:apply:" + nonce)],
                         back("hub:card:" + key)])
    if op in PREVIEWS:
        return await preview(state, op, key, arg, call)
    card = await call("show", key)
    nav = back("hub:card:" + key)
    if op == "edit":
        await state.set_state(input_state)
        await state.update_data(hub_edit=key)
        return ("Введите описание до 400 символов. Минус очищает текст. "
                "После изменения публикацию нужно подтвердить заново.", kb([nav]))
    if op == "split":
        rows = [r for r in card["profiles"] if not r.get("device")]
        if card["missing"] or len(rows) < 2:
            raise ValueError("Нужны два основных профиля. Ключи устройств доступны в «Устройствах».")
        return "Какой профиль отделить?", kb([
            [(hub_profile(r)[:90], f"hub:detach:{key}:{r['ref'][:20]}")]
            for r in rows] + [nav])
    if op != "detach" or len(arg) != 20:
        raise ValueError("Профиль изменился")
    matches = [r["ref"] for r in card["profiles"] if r["ref"].startswith(arg)]
    if (len(matches) != 1 or card["missing"]
            or any(r.get("device") and r["ref"] in matches for r in card["profiles"])
            or sum(not r.get("device") for r in card["profiles"]) < 2):
        raise ValueError("Профиль изменился")
    return await preview(state, op, key, matches[0], call)


async def suggest_merge(menu, name, service, call):
    try:
        matches = [card for card in (await call("list"))["clients"] if name in card["names"]]
        created = next((card for card in matches if any(
            r["name"] == name and r["service"] == service and r.get("certificate_record", "V") == "V"
            for r in card["profiles"])), None)
        if created and len(matches) > 1:
            menu.inline_keyboard.insert(0, [match_button(
                "Совпало имя · проверить объединение", "hub:pick:" + created["id"] + ":0")])
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return menu
