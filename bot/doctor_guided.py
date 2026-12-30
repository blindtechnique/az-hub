"""Short-lived Doctor screens. No address or message text in the FSM or callbacks."""
import asyncio
import html
import secrets
import time

import bot_admins
from bot_keyboard import approval_hint, back, kb
import registry_reader

SOCKET = "/run/az-hub-bot-ipc/doctor.sock"
CASES = {"address": "Куда идёт адрес?", "site": "Не открывается сайт",
         "calls": "Не работают звонки WhatsApp", "internet": "Подключено, но нет интернета",
         "unstable": "Связь прерывается", "subscription": "Не обновляется подписка",
         "repair": "Исправить"}
HOME = "dx:home"
WHY = "dx:why"
STALE = "Экран устарел. Откройте диагностику заново."
ERROR = "Не удалось получить результат. Проверьте состояние службы в общей диагностике."
PROMPT = "Введите только домен или IP, например example.org. Не присылайте личную ссылку, ключ или конфиг."


class Notice(ValueError):
    pass


async def read(actor, op, **params):
    if bot_admins.request_actor() != actor:
        raise PermissionError
    try:
        result = await asyncio.to_thread(registry_reader.exchange, SOCKET, dict(actor=actor, op=op, **params), 45)
    except (ValueError, OSError):
        raise Notice(ERROR) from None
    if bot_admins.request_actor() != actor:
        raise PermissionError
    if result.get("error") == "validation":
        raise Notice(result["message"])
    return result


async def screen(state, ctx, step, *, prompt=None):
    token = secrets.token_hex(6)
    await state.set_state(prompt)
    await state.set_data({"doctor": dict(ctx, token=token, step=step, deadline=time.monotonic() + 300)})
    return "dx:" + token + ":"


async def current(state, actor, token=None):
    ctx = (await state.get_data()).get("doctor")
    if (not ctx or ctx["actor"] != actor or time.monotonic() >= ctx["deadline"]
            or token is not None and ctx["token"] != token):
        raise Notice(STALE)
    return dict(ctx)


def previous(ctx):
    return HOME if ctx["case"] in ("address", "repair") else WHY


async def picker(state, ctx, options, step, page, title):
    page = min(max(0, page), max(0, (len(options) - 1) // 7))
    batch = options[7 * page:7 * page + 7]
    ctx.update(batch=batch, **{step: page})
    prefix = await screen(state, ctx, step)
    rows = [[(opt["title"][:60], prefix + str(i))] for i, opt in enumerate(batch)]
    arrows = []
    if page:
        arrows.append(("←", prefix + "prev"))
    if 7 * (page + 1) < len(options):
        arrows.append(("→", prefix + "next"))
    if arrows:
        title += f" · стр. {page + 1}"
        rows.append(arrows)
    if not batch:
        title += "\nНет доступных подключений."
    rows.append(back(previous(ctx) if step == "clients" else prefix + "clients"))
    return html.escape(title), kb(rows)


async def clients(state, ctx, page=0):
    data = await registry_reader.snapshot("list")
    options = [dict(key=r["id"], title=r["name"]) for r in data["clients"] if r.get("profiles")]
    return await picker(state, ctx, options, "clients", page, CASES[ctx["case"]] + "\nВыберите клиента")


async def profiles(state, ctx, page=0):
    result = await read(ctx["actor"], "doctor_profiles", key=ctx["key"])
    return await picker(state, ctx, result["options"], "profiles", page, result["name"] + "\nВыберите профиль и режим")


def selection(ctx):
    return {k: ctx[k] for k in ("key", "ref", "mode", "case")}


async def report(state, ctx, manager, **extra):
    result = await read(ctx["actor"], "diagnose", **selection(ctx), **extra)
    ctx["fix"] = result["fix"]
    prefix = await screen(state, ctx, "report")
    rows = []
    text = html.escape(result["text"])
    if ctx["fix"]:
        if manager(ctx["actor"]):
            rows.append([("🛠 Исправить", prefix + "preview")])
        else:
            text += "\nЗапуск доступен владельцу и суперадминистратору."
    rows.append(back(prefix + "profiles"))
    return text, kb(rows)


async def address(m, state, *, manager, private_admin):
    actor = m.from_user.id
    if not private_admin(m) or not registry_reader.isolated():
        return
    try:
        ctx = await current(state, actor)
        if ctx["step"] != "input":
            raise Notice(STALE)
        await state.clear()
        progress = await m.answer("🩺 Сверяю DNS и маршруты…")
        try:
            text, markup = await report(state, ctx, manager, target=m.text.strip())
        except Notice as exc:
            text, markup = html.escape(str(exc)), kb([back(HOME)])
        if private_admin(m):
            return await progress.edit_text(text, reply_markup=markup)
    except Notice as exc:
        await m.answer(html.escape(str(exc)), reply_markup=kb([back(HOME)]))


async def handle(c, state, action, *, show, manager, prompt, component):
    actor = c.from_user.id
    try:
        if action in (HOME, WHY):
            await state.clear()
            if action == WHY:
                rows = [[(name, "dx:begin:" + case)] for case, name in CASES.items() if case not in ("address", "repair")]
                return await show(c, "Почему не работает?", kb(rows + [back(HOME)]))
            rows = [[("Куда идёт адрес?", "dx:begin:address")], [("Почему не работает?", WHY)]]
            if manager(actor):
                rows.append([("Смена IP сервера", "dx:ip:0")])
                rows.append([("🛠 Исправить", "dx:begin:repair")])
            rows.extend([[("Общая диагностика", "doctor:run")], back()])
            return await show(c, "🩺 <b>Доктор</b>\nПроверки не меняют настройки сервера.", kb(rows))
        _, token, choice = action.split(":")
        if token == "ip":
            if not manager(actor) or not choice.isascii() or not choice.isdigit() or len(choice) > 5:
                raise Notice(STALE)
            await state.clear()
            page = int(choice)
            result = await read(actor, "ip_change", page=page)
            if not manager(actor):
                raise Notice(STALE)
            arrows = [("←", f"dx:ip:{page-1}")] if page else []
            if result["more"]:
                arrows.append(("→", f"dx:ip:{page+1}"))
            return await show(c, html.escape(result["text"]), kb(([arrows] if arrows else []) + [back(HOME)]))
        if token == "begin" and choice in CASES:
            if choice == "repair" and not manager(actor):
                raise Notice(STALE)
            await state.clear()
            return await show(c, *await clients(state, dict(actor=actor, case=choice)))
        ctx = await current(state, actor, token)
        step = ctx["step"]
        if choice == "clients" and step == "profiles":
            return await show(c, *await clients(state, ctx, ctx["clients"]))
        if choice == "profiles" and step in ("report", "input", "confirm"):
            return await show(c, *await profiles(state, ctx, ctx["profiles"]))
        if step in ("clients", "profiles"):
            if choice in ("next", "prev"):
                page = ctx[step] + (1 if choice == "next" else -1)
                return await show(c, *await (clients if step == "clients" else profiles)(state, ctx, page))
            if choice not in [str(i) for i in range(len(ctx["batch"]))]:
                raise Notice(STALE)
            item = ctx.pop("batch")[int(choice)]
            if step == "clients":
                ctx["key"] = item["key"]
                return await show(c, *await profiles(state, ctx))
            ctx.update(ref=item["ref"], mode=item["mode"])
            if ctx["case"] in ("address", "site"):
                prefix = await screen(state, ctx, "input", prompt=prompt)
                return await show(c, html.escape(item["title"]) + "\n" + PROMPT, kb([back(prefix + "profiles")]))
            await show(c, "🩺 Проверяю подключение…", kb([]))
            return await show(c, *await report(state, ctx, manager))
        if (step, choice) not in (("report", "preview"), ("confirm", "apply")) or not manager(actor):
            raise Notice(STALE)
        fields = dict(selection(ctx), fix=ctx["fix"])
        if choice == "preview":
            plan = await component("doctor_fix", **fields, confirm="")
            ctx["ticket"] = plan["confirm"]
            prefix = await screen(state, ctx, "confirm")
            rows = [[("Подтвердить исправление", prefix + "apply")], [("Отмена", prefix + "profiles")]]
            return await show(c, html.escape(plan["text"]) + approval_hint(plan.get("approval")), kb(rows))
        await state.clear()
        await show(c, "🩺 Сохраняю состояние, запускаю службу и проверяю результат…", kb([]))
        result = await component("doctor_fix", **fields, confirm=ctx["ticket"])
        return await show(c, html.escape(result["text"]), kb([back(HOME)]))
    except (OSError, KeyError, ValueError) as exc:
        text = str(exc) if isinstance(exc, Notice) or (type(exc) is ValueError and
                action.endswith((":preview", ":apply"))) else ERROR
        return await show(c, html.escape(text), kb([back(HOME)]))
