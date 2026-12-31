"""Browse, search and select clients for a merge."""
from collections import OrderedDict
import html
import time

from bot_keyboard import back, kb, match_button


CLIENTS_PER_PAGE = 10
_FIRST = (0, "", False)
_positions = OrderedDict()


def _slot(message, prompt):
    chat_id = getattr(getattr(message, "chat", None), "id", None)
    message_id = 0 if prompt else getattr(message, "message_id", None)
    if isinstance(chat_id, int) and isinstance(message_id, int):
        return chat_id, message_id


def position(message, *, prompt=False):
    """Keep only the cursor, never a registry snapshot or a pending action."""
    now = time.monotonic()
    while _positions and next(iter(_positions.values()))[0] <= now:
        _positions.popitem(last=False)
    return _positions.get(_slot(message, prompt), (0, _FIRST))[1]


def remember(message, cursor, *, prompt=False):
    # Each menu message has its own search. A chat has only one active text
    # prompt, whose reply opens a new message. Keep queries out of callbacks
    # and persistent FSM data, and bound the lifetime of old menu positions.
    key = _slot(message, prompt)
    if key is None:
        return
    _positions.pop(key, None)
    if cursor != _FIRST:
        _positions[key] = (time.monotonic() + 3600, cursor)
    if len(_positions) > 256:
        _positions.popitem(last=False)


def hub_list(data, page=0, query="", parent="", *, message=None, online=False):
    items = data["clients"]
    current = next((item for item in items if item["id"] == parent), None)
    if parent and not current:
        raise ValueError("Карточка изменилась")
    if current:
        items = [item for item in items if item["id"] != parent]
        items.sort(key=lambda item: not bool(set(current["names"]) & set(item["names"])))
    if query:
        items = [item for item in items if query.casefold() in
                 (item["name"] + " " + item["description"]).casefold()]
    if online and not parent:
        items = [item for item in items if item.get("online") is True]
    pages = max(1, (len(items)+CLIENTS_PER_PAGE-1)//CLIENTS_PER_PAGE)
    page = max(0, min(page, pages-1))
    prefix = "hub:pick:" + parent + ":" if parent else "hub:page:"
    rows = [] if parent else [[("➕ Создать", "hub:new"), ("🔍 Найти", "hub:search")]]
    if not parent:
        label = "☑ Только онлайн" if online else "☐ Только онлайн"
        rows.append([(label, "hub:page:" + ("all" if online else "online"))])
    counts = {}
    numbers = {}
    for item in data["clients"]:
        name = item["name"][:64]
        counts[name] = counts.get(name, 0)+1
        numbers[item["id"]] = counts[name]
    for item in items[page*CLIENTS_PER_PAGE:(page+1)*CLIENTS_PER_PAGE]:
        same = current and set(current["names"]) & set(item["names"])
        name = item["name"][:64]
        suffix = f' · {numbers[item["id"]]}' if counts[name] > 1 else ""
        dot = "🟢 " if not parent and item.get("online") is True else ""
        label = ("Совпадает имя · " if same else dot) + name + suffix
        action = "hub:merge:" + parent + ":" if parent else "hub:card:"
        rows.append([match_button(label[:90], action + item["id"]) if same else (label[:90], action + item["id"])])
    if pages > 1:
        rows.append([("⬅️", prefix + str((page-1) % pages)), (f"{page+1}/{pages}", prefix + str(page)),
                     ("➡️", prefix + str((page+1) % pages))])
    if query:
        rows.append([("Сбросить поиск", "hub:page:clear")])
    rows.append(back("hub:card:" + parent if parent else "menu:main"))
    text = ("Выберите карточку для объединения с <b>" + html.escape(current["name"][:100]) + "</b>."
            "\nСовпадения по имени показаны первыми. Дальше можно проверить состав." if parent else
            f'👥 <b>Клиенты</b> · {len(items)}' + ("\nРезультаты поиска" if query else ""))
    if online and not parent:
        text += " · онлайн"
    if not items:
        text += "\nНет клиентов с подтверждённой активностью." if online else "\nНет подходящих записей."
    if data["issues"]:
        text += "\n⚠️ Часть записей требует проверки. Подробности в CLI."
    markup = kb(rows)
    if message is not None and not parent:
        remember(message, (page, query, online))
    return text, markup


async def menu(op, key, arg, *, message, state, input_state, call):
    if op == "search":
        await state.set_state(input_state)
        await state.update_data(search_prompt=True)
        return "Введите часть имени или описания.", kb([back("clients:list")])
    if op == "pick":
        return hub_list(await call("list"), int(arg), parent=key)
    page, query, online = position(message) if key else _FIRST
    if key in ("online", "all"):
        page, online = 0, key == "online"
    elif key == "clear":
        page, query = 0, ""
    elif key and key != "back":
        page = int(key)
    return hub_list(await call("list"), page, query, message=message, online=online)


async def search(query, state, call, *, online=False):
    await state.clear()
    return hub_list(await call("list"), query=query, online=online)
