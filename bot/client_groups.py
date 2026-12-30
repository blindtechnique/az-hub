"""Card grouping, profile separation and private description previews."""
import html
import secrets
import subprocess
import time

from client_confirm import confirmation
from bot_keyboard import approval_hint, back, kb, match_button
from client_card import budget_text, deletion_date, description_panel, hub_profile, speed_text

PREVIEWS = {"merge", "publish", "hide", "forget"}
ACTIONS = PREVIEWS | {"edit", "split", "detach"}
STALE = "Подтверждение устарело. Откройте карточку заново."


async def preview(state, op, key, arg, call):
    plan = await call(op, key, arg)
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
    lines.append("Текст увидят все, у кого есть ссылка на общую страницу или страницу VLESS этого клиента."
                 if plan["visible"] else "На страницах подключения описание будет скрыто.")
    text = "\n".join(lines)
    if len(text) > 3900:
        raise ValueError("Слишком много профилей для просмотра. Используйте CLI.")
    apply = await confirmation(state, op, key, arg, plan["confirm"], reset=True)
    target = "hub:edit:" if op in ("describe", "publish", "hide") else "hub:card:"
    return text, kb([[("Подтвердить в течение 2 минут", apply)], back(target + key)])


async def delete_menu(key, arg, state, call, component):
    """Keep the two worker tickets private and bind the choice to this exact account."""
    from_extra = arg == "extra"
    if from_extra:
        arg = ""
    nav = back(("hub:extra:" if from_extra else "hub:card:") + key)
    proxy = None
    if arg:
        choice = (await state.get_data()).get("delete_choice")
        nonce, _, command = arg.partition(".")
        if (not choice or choice[0] != nonce or choice[1] < time.monotonic()
                or choice[2] != key or command not in choice[4]):
            raise ValueError(STALE)
        binding = choice[3]
        nav = back("hub:client-delete:" + key + (":extra" if len(choice) > 5 and choice[5] else ""))
        proxy = await component("mt_user", key=key, command=command, user=binding, confirm="")
    plan = await call("client-delete", key)
    if arg and plan.get("proxy") != binding:
        raise ValueError(STALE)
    if not arg and plan.get("proxy"):
        view = await component("mt_user", key=key, command="view", user="", confirm="")
        if view.get("binding") != plan["proxy"] or "unbind" not in view["actions"]:
            raise ValueError(STALE)
        choices = {"unbind": "Сохранить прокси"}
        if "delete" in view["actions"]:
            choices["delete"] = "Удалить вместе с MTProxyL"
        await state.clear()
        nonce = secrets.token_hex(8)
        deadline = time.monotonic() + 120
        await state.update_data(delete_choice=(nonce, deadline, key, plan["proxy"], list(choices), from_extra))
        rows = [[(label, f"hub:client-delete:{key}:{nonce}.{cmd}")] for cmd, label in choices.items()]
        return "Удаление клиента\n\n" + html.escape(view["removal"]), kb(rows + [nav])
    text = html.escape(plan["text"])
    ticket = None
    if proxy is not None:
        text += "\n\n" + html.escape(proxy["effect"]) + approval_hint(proxy.get("approval"))
        ticket = (command, binding, proxy["confirm"])
    if len(text) > 3900:
        raise ValueError("Слишком много профилей для просмотра. Используйте CLI.")
    apply = await confirmation(state, "client-delete", key, "", plan["confirm"], reset=True, proxy=ticket)
    return text, kb([[("🗑 Удалить в течение 2 минут", apply)], nav])


async def apply_delete(pending, call, component):
    note = ""
    if len(pending) == 7:
        command, binding, ticket = pending[6]
        result = await component("mt_user", key=pending[3], command=command, user=binding, confirm=ticket)
        if result.get("binding") != "":
            raise ValueError("MTProxyL не подтвердил снятие привязки. Карточка сохранена.")
        note = "\nПрокси сохранён." if command == "unbind" else "\nПользователь MTProxyL удалён."
    try:
        saved = await call(*pending[2:6])
        if saved.get("deleted") is not True or saved.get("id") != pending[3]:
            raise ValueError("Удаление не подтверждено. Проверьте список клиентов.")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        if note:
            raise ValueError(note.strip() + " Проверьте карточку и оставшиеся профили.") from exc
        raise
    return "✅ Клиент удалён · " + html.escape(saved["name"]) + note


async def menu(op, key, arg, *, state, input_state, call):
    if op in PREVIEWS:
        return await preview(state, op, key, arg, call)
    card = await call("show", key)
    nav = back(("hub:extra:" if card.get("connections") else "hub:card:") + key)
    if op == "edit":
        if arg == "text":
            await state.set_state(input_state)
            await state.update_data(hub_edit=key)
        text, rows = description_panel(card, editing=arg == "text")
        return text, kb(rows)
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
