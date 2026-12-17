"""Browse, search and select clients for a merge."""
import html

from bot_keyboard import back, kb, match_button


CLIENTS_PER_PAGE = 10


def hub_list(data, page=0, query="", parent=""):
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
    pages = max(1, (len(items)+CLIENTS_PER_PAGE-1)//CLIENTS_PER_PAGE)
    page = max(0, min(page, pages-1))
    prefix = "hub:pick:" + parent + ":" if parent else "hub:page:"
    rows = [] if parent else [[("➕ Создать", "hub:new"), ("🔍 Найти", "hub:search")]]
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
        rows.append([("Все клиенты", "clients:menu")])
    rows.append(back("hub:card:" + parent if parent else "menu:main"))
    text = ("Выберите карточку для объединения с <b>" + html.escape(current["name"][:100]) + "</b>."
            "\nСовпадения по имени показаны первыми. Дальше можно проверить состав." if parent else
            f'👥 <b>Клиенты</b> · {len(items)}' + ("\nРезультаты поиска" if query else ""))
    if not items:
        text += "\nНет подходящих записей."
    if data["issues"]:
        text += "\n⚠️ Часть записей требует проверки. Подробности в CLI."
    return text, kb(rows)


async def menu(op, key, arg, *, data, state, input_state, call):
    if op == "search":
        await state.set_state(input_state)
        await state.update_data(search_prompt=True)
        return "Введите часть имени или описания.", kb([back("clients:menu")])
    if op == "pick":
        return hub_list(await call("list"), int(arg), parent=key)
    query = data.get("hub_search", "") if key else ""
    await state.update_data(hub_search=query)
    return hub_list(await call("list"), int(key or 0), query)


async def search(text, state, call):
    query = text.strip()[:100]
    await state.clear()
    await state.update_data(hub_search=query)
    return hub_list(await call("list"), query=query)
