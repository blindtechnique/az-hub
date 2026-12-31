"""Private admin navigation. Inline buttons carry a short nonce, never a policy or Telegram ID."""
from html import escape
import json
import re
import secrets
import time
from typing import Any

from bot_keyboard import back, kb

Data = dict[str, Any]
EXPIRED = "Выбор устарел. Откройте шаблоны заново."


def pack(data: Data) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def valid(event: Any, context: Data) -> bool:
    return (event.from_user.id == context.get("actor") and time.monotonic() < context.get("until", 0))


async def menu(flow: Any, c: Any, state: Any, key: str, arg: str, data: Data) -> Any:
    if key in ("", "rq"):
        if (key == "rq" and not re.fullmatch(r"[a-f0-9]{20}(?:@[1-9][0-9]{0,4})?", arg)) or (not key and arg):
            raise ValueError(EXPIRED)
        context = dict(actor=c.from_user.id, origin=arg, draft={})
        return await render(flow, c, state, context, "list")
    context = data.get("template_menu", {})
    if not valid(c, context) or context.get("nonce") != key or arg not in context["actions"]:
        raise ValueError(EXPIRED)
    return await render(flow, c, state, context, context["actions"][arg])


async def typed(flow: Any, m: Any, state: Any, context: Data) -> Any:
    if not valid(m, context) or not context.get("prompt"):
        raise ValueError(EXPIRED)
    return await render(flow, m, state, context, context["prompt"], m.text.strip())


async def render(flow: Any, event: Any, state: Any, context: Data, action: str, value: str | None = None,
                 *, incoming: bool = False) -> Any:
    origin = context["origin"]
    actor = context["actor"]
    name = context.get("name", "")
    if name and not origin and action in ("permanent", "temporary"):
        await state.clear()
        return await flow.new_client(event, state, dict(name=name, temporary=action == "temporary"))
    exit_to = "rq:view:" + origin if origin else "hub:new"
    nonce = secrets.token_hex(8)
    actions: dict[str, str] = {}

    def button(title: str, command: str) -> tuple[str, str]:
        index = str(len(actions))
        actions[index] = command
        return title, "hub:tpl:" + nonce + ":" + index

    async def show(text: str, rows: list) -> Any:
        if value is not None or incoming:
            from client_list import position, remember
            sent = await event.answer(text, parse_mode="HTML", reply_markup=kb(rows))
            remember(sent, position(event, prompt=True))
            return sent
        return await flow.show(event, text, kb(rows))

    async def remember(draft: Data, **extra: Any) -> None:
        await state.clear()
        record = dict(nonce=nonce, actions=actions, draft=draft, actor=actor,
                      origin=origin, name=name, until=time.monotonic() + 300, **extra)
        if extra.get("prompt"):
            await state.set_state(flow.input_state)
            await state.update_data(new_client=dict(template=record))
        await state.update_data(template_menu=record)

    if action == "confirm":
        op, arg, ticket = context["pending"]
        await state.clear()
        saved = await flow.call(op, "", arg, ticket)
        if op == "template-new":
            key = saved["id"]
            rows = [[("🔗 Выдать доступ", "hub:give:" + key)], [("👤 Карточка клиента", "hub:card:" + key)]]
            if saved.get("proxy") and flow.mt_enabled and flow.mt_enabled():
                rows.append([("Проверить MTProxyL", "hub:mtp:" + key)])
            return await show("✅ Создан клиент · " + escape(json.loads(arg)["name"]), rows + [back("clients:menu")])
        action = "list" if op == "template-delete" else "pick." + saved["id"]

    body = dict(draft=context["draft"], action=action, value=value, request=bool(origin))
    if name and not origin and action == "use":
        body.update(action="name", value=name)
    view = await flow.call("template-view", "", pack(body))
    if "op" in view:
        op, arg = view["op"], view["arg"]
        if op == "template-new" and origin:
            import request_review
            rid = origin.partition("@")[0]
            args = str(event.bot.id) + ":t" + pack(context["draft"])
            data = await request_review.write(actor, True, rid, args)
            plan = dict(actor=actor, id=rid, nonce=nonce, deadline=time.monotonic() + 120,
                        op="apply", profiles=True, arg=args, confirm=data["confirm"])
            rows = [[("✅ Подтвердить", "rq:apply:" + rid + ":" + nonce)], [button("Назад", "show")]]
            await remember(context["draft"])
            await state.update_data(client_decision=plan)
            return await show(request_review.preview(data), rows)
        preview = await flow.call(op, "", arg)
        label = {"template-save": "Сохранить", "template-delete": "Удалить", "template-new": "Создать"}[op]
        rows = [[button(label, "confirm")], [button("Назад", "show")]]
        await remember(context["draft"], pending=[op, arg, preview["confirm"]])
        return await show(escape(preview["text"]) + "\n\nПодтвердить?", rows)

    rows = []
    previous = ""
    for title, command in view["rows"]:
        pair = command.rpartition(".")[0] if view.get("paired") else ""
        if pair and pair == previous:
            rows[-1].append(button(title, command))
        else:
            rows.append([button(title, command)])
        previous = pair
    if name and not origin and not view["back"]:
        rows.append([button("Один протокол · бессрочно", "permanent")])
        rows.append([button("Один протокол · на время", "temporary")])
    rows.append([button("Назад", view["back"])] if view["back"] else back(exit_to))
    await remember(view["draft"], prompt=view.get("prompt"))
    title, _, hint = view["text"].partition("\n")
    if name:
        title = name + " · " + title
    return await show("<b>" + escape(title) + "</b>" + ("\n\n" + escape(hint) if hint else ""), rows)
