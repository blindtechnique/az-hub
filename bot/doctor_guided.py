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
         "unstable": "Связь прерывается", "subscription": "Не обновляется подписка"}
HOME = "dx:home"
WHY = "dx:why"
SERVICES = "dx:services"
NETWORK = "dx:net:0"
OPERATIONS = "dx:ops"
RESERVE = "dx:reserve"
COMPARE = "dx:vps:home"
PASTE = "dx:vps:paste"
SNAPSHOT = "dx:vps:make"
REBOOT = "dx:reboot"
CALLS = "dx:calls"
LOAD = "dx:load"
SYSTEM_REPORTS = {REBOOT: ("Готовность к перезагрузке", "doctor_reboot"),
                  CALLS: ("Звонки WhatsApp", "doctor_calls"),
                  LOAD: ("Нагрузка сервера", "doctor_load")}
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
    rows.append(back(WHY if step == "clients" else prefix + "clients"))
    return html.escape(title), kb(rows)


async def clients(state, ctx, page=0):
    data = await registry_reader.snapshot("list")
    options = [dict(key=r["id"], title=r["name"]) for r in data["clients"] if r.get("profiles")]
    title = CASES[ctx["case"]] + "\nВыберите клиента"
    return await picker(state, ctx, options, "clients", page, title)


async def profiles(state, ctx, page=0):
    result = await read(ctx["actor"], "doctor_profiles", key=ctx["key"])
    return await picker(state, ctx, result["options"], "profiles", page, result["name"] + "\nВыберите профиль и режим")


def selection(ctx):
    return {k: ctx[k] for k in ("key", "ref", "mode", "case")}


async def report(state, ctx, **extra):
    result = await read(ctx["actor"], "diagnose", **selection(ctx), **extra)
    prefix = await screen(state, ctx, "report")
    return html.escape(result["text"]), kb([back(prefix + "profiles")])


async def services(state, actor, manager):
    await state.clear()
    result = await read(actor, "doctor_services")
    text = "🩺 <b>Службы сервера</b>\n" + html.escape(result["text"])
    rows = []
    if result["options"] and manager(actor):
        options = result["options"]
        plans = {f"preview{i}": opt["fix"] for i, opt in enumerate(options)}
        prefix = await screen(state, dict(actor=actor, plans=plans), "services")
        rows = [[(("Завершить проверку · " if opt.get("finish") else "План запуска · ") + opt["title"],
                  prefix + key)] for key, opt in zip(plans, options)]
    elif result["options"]:
        text += "\nПодтверждение доступно владельцу и суперадминистратору."
    return text, kb(rows + [[("🔄 Проверить ещё раз", SERVICES)], back(HOME)])


async def vps_screen(c, state, action, actor, show, manager, prompt):
    if not manager(actor):
        raise Notice(STALE)
    await state.clear()
    if action == COMPARE:
        text = ("Сравнить два VPS\n1. Создайте снимок на исходном сервере.\n"
                "2. На целевом сервере вставьте эту строку.\n\n"
                "Сравнение локальное. Нужны только данные Доктора, без SSH, ключей и клиентских файлов.")
        rows = [[("Создать снимок", SNAPSHOT)], [("Вставить снимок", PASTE)], back(HOME)]
    elif action == PASTE:
        await screen(state, dict(actor=actor), "compare", prompt=prompt)
        text = "Вставьте строку AZD1 с исходного VPS. Не отправляйте конфиги, ключи или ссылки."
        rows = [back(COMPARE)]
    else:
        result = await read(actor, "doctor_snapshot")
        text = html.escape(result["text"]) + "\n\n<code>" + html.escape(result["snapshot"]) + "</code>"
        rows = [[("Обновить снимок", SNAPSHOT)], back(COMPARE)]
    if not manager(actor):
        raise Notice(STALE)
    return await show(c, text, kb(rows))


async def address(m, state, *, private_admin, manager=None):
    actor = m.from_user.id
    if not private_admin(m) or not registry_reader.isolated():
        return
    try:
        ctx = await current(state, actor)
        if ctx["step"] == "compare":
            await state.clear()
            if not manager or not manager(actor):
                raise Notice(STALE)
            token = m.text.strip()
            if not token.startswith("AZD1.") or len(token) > 3000 or not token.isascii():
                raise Notice("Нужна только строка AZD1 из Доктора исходного VPS.")
            try:
                result = await read(actor, "doctor_compare", snapshot=token)
                text = result["text"]
            except Notice as exc:
                text = str(exc)
            if private_admin(m) and manager(actor):
                return await m.answer(html.escape(text), reply_markup=kb([[("Другой снимок", PASTE)], back(COMPARE)]))
            return
        if ctx["step"] != "input":
            raise Notice(STALE)
        await state.clear()
        progress = await m.answer("🩺 Сверяю DNS и маршруты…")
        try:
            text, markup = await report(state, ctx, target=m.text.strip())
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
                rows = [[(name, "dx:begin:" + case)] for case, name in CASES.items()]
                return await show(c, "Проверить подключение\nВыберите вопрос для конкретного профиля клиента.", kb(rows + [back(HOME)]))
            rows = [[("Общая диагностика", "doctor:run")], [("Службы сервера", SERVICES)],
                    [("DNS и конфликты", NETWORK)],
                    *[[(title, key)] for key, (title, _) in SYSTEM_REPORTS.items()],
                    [("Проверить подключение", WHY)]]
            if manager(actor):
                rows.append([("Смена IP сервера", "dx:ip:0"), ("Сравнить два VPS", COMPARE)])
                rows.append([("Операции и восстановление", OPERATIONS)])
                rows.append([("Готовность резерва", RESERVE)])
            rows.append(back())
            return await show(c, "🩺 <b>Доктор</b>\nПроверки не меняют настройки. "
                              "Для запуска службы потребуется подтверждение.", kb(rows))
        if action in (COMPARE, PASTE, SNAPSHOT):
            return await vps_screen(c, state, action, actor, show, manager, prompt)
        if action in (OPERATIONS, RESERVE):
            if not manager(actor):
                raise Notice(STALE)
            await state.clear()
            result = await read(actor, "doctor_operations" if action == OPERATIONS else "doctor_reserve")
            if not manager(actor):
                raise Notice(STALE)
            rows = [[("Обновить", action)], [("Службы сервера", SERVICES)], back(HOME)]
            if action == OPERATIONS and result.get("resume"):
                rows.insert(0, [("Продолжить AZ-Hub", "archive:load:resume")])
            return await show(c, html.escape(result["text"]), kb(rows))
        if action in SYSTEM_REPORTS:
            await state.clear()
            result = await read(actor, SYSTEM_REPORTS[action][1])
            other = CALLS if action == REBOOT else REBOOT
            rows = [[("Проверить ещё раз", action)], back(HOME)]
            if action != LOAD:
                rows.insert(1, [(SYSTEM_REPORTS[other][0], other)])
            return await show(c, html.escape(result["text"]), kb(rows))
        if action in (SERVICES, "dx:begin:repair"):
            # Old repair buttons may open the read-only inventory, never a plan.
            return await show(c, *await services(state, actor, manager))
        _, token, choice = action.split(":")
        if token in ("net", "ip"):
            private = token == "ip"
            if ((private and not manager(actor)) or not choice.isascii() or not choice.isdigit()
                    or len(choice) > (5 if private else 2)):
                raise Notice(STALE)
            await state.clear()
            page = int(choice)
            result = await read(actor, "ip_change" if private else "doctor_network", page=page)
            if private and not manager(actor):
                raise Notice(STALE)
            arrows = [("←", f"dx:{token}:{page-1}")] if page else []
            if result["more"]:
                arrows.append(("→", f"dx:{token}:{page+1}"))
            rows = [arrows] if arrows else []
            if not private:
                rows.extend([[("Проверить ещё раз", NETWORK)], [("Службы сервера", SERVICES)]])
            return await show(c, html.escape(result["text"]), kb(rows + [back(HOME)]))
        if token == "begin" and choice in CASES:
            await state.clear()
            return await show(c, *await clients(state, dict(actor=actor, case=choice)))
        ctx = await current(state, actor, token)
        step = ctx["step"]
        if choice == "clients" and step == "profiles":
            return await show(c, *await clients(state, ctx, ctx["clients"]))
        if choice == "profiles" and step in ("report", "input"):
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
            return await show(c, *await report(state, ctx))
        if not manager(actor):
            raise Notice(STALE)
        if step == "services" and choice in ctx["plans"]:
            item = ctx["plans"][choice]
            plan = await component("doctor_fix", fix=item, confirm="")
            finish = plan.get("finish", False)
            prefix = await screen(state, dict(actor=actor, fix=item, ticket=plan["confirm"], finish=finish), "service_confirm")
            rows = [[("Подтвердить результат" if finish else "Подтвердить запуск", prefix + "apply")], [("Отмена", SERVICES)]]
            return await show(c, html.escape(plan["text"]) + approval_hint(plan.get("approval")), kb(rows))
        if step != "service_confirm" or choice != "apply":
            raise Notice(STALE)
        await state.clear()
        await show(c, "🩺 Повторно сверяю результат…" if ctx.get("finish") else
                   "🩺 Сохраняю состояние, запускаю службу и проверяю результат…", kb([]))
        result = await component("doctor_fix", fix=ctx["fix"], confirm=ctx["ticket"])
        return await show(c, html.escape(result["text"]), kb([back(SERVICES)]))
    except (OSError, KeyError, ValueError) as exc:
        text = str(exc) if isinstance(exc, Notice) or (type(exc) is ValueError and
                (":preview" in action or action.endswith(":apply"))) else ERROR
        return await show(c, html.escape(text), kb([back(HOME)]))
