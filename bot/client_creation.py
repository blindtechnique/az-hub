"""Create a client or attach an installed protocol to a client or device."""
import asyncio
from collections.abc import Callable
from dataclasses import dataclass
import html
import json
import re
import secrets
import subprocess
import time

from bot_keyboard import back, kb
from message_format import heading
from client_card import access_hold, deletion_date
import client_devices


NEW_TERMS = {"1h":"1 час", "6h":"6 часов", "1":"1 день", "7":"7 дней", "30":"30 дней", "90":"90 дней"}


@dataclass(frozen=True)
class CreationFlow:
    """Dependencies only. Drafts and confirmation tokens stay in the caller's FSM."""
    call: Callable
    show: Callable
    show_card: Callable
    installed: Callable
    create: Callable
    deliver: Callable
    input_state: object
    name_re: re.Pattern
    services: dict
    created: Callable | None = None
    isolated: bool = False
    mt_enabled: Callable | None = None

    async def menu(self, c, state, op, key, arg, data):
        if op == "new" and key and arg == "matrix":
            return await self.attach_menu(c, state, key, from_matrix=True)
        if op == "dissue":
            if not arg:
                raise ValueError("Откройте список устройств заново")
            return await self.attach_menu(c, state, key, device=arg)
        if op == "attach" or (op == "new" and key):
            return await self.attach_menu(c, state, key, arg, data.get("attach"))
        if op == "tpl" and self.isolated:
            import client_templates
            return await client_templates.menu(self, c, state, key, arg, data)
        if op == "new" and self.isolated:
            await state.set_state(self.input_state)
            await state.update_data(new_client=dict(choose=True))
            return await self.show(c, "Введите имя клиента, например ivan.", kb([back("clients:list")]))
        if op == "new":
            return await self.show(c, "Какой доступ нужен клиенту?", kb([
                [("♾ Постоянный", "hub:begin:permanent"), ("⏳ Временный", "hub:begin:temporary")],
                back("clients:menu")]))
        if op == "begin" and key in ("permanent", "temporary"):
            await state.set_state(self.input_state)
            await state.update_data(new_client=dict(temporary=key == "temporary"))
            return await self.show(c, "Введите имя клиента, например ivan.", kb([back("hub:new")]))
        if op == "create":
            pending = data.get("creation", {})
            if time.monotonic() > pending.get("until", 0) or key not in pending.get("actions", {}):
                raise ValueError("Выбор устарел. Начните создание заново.")
            return await self.new_client(c, state, pending["actions"][key])
        raise ValueError("Подтверждение устарело. Откройте карточку заново.")


    async def typed_value(self, m, state, draft):
        if self.isolated and "template" in draft:
            import client_templates
            return await client_templates.typed(self, m, state, draft["template"])
        draft = draft.copy()
        value = m.text.strip()
        if draft.get("custom"):
            if not re.fullmatch(r"[1-9][0-9]{0,3}", value):
                raise ValueError("Введите число дней от 1 до 9999")
            draft.pop("custom")
            draft["term"] = value
        else:
            if not self.name_re.fullmatch(value):
                raise ValueError("Имя от 1 до 32 символов. Латиница, цифры, подчёркивание или дефис внутри имени.")
            draft["name"] = value
        await state.clear()
        if draft.get("choose") and self.isolated:
            import client_templates
            context = dict(actor=m.from_user.id, name=value, origin="", draft={})
            return await client_templates.render(self, m, state, context, "list", incoming=True)
        return await self.new_client(m, state, draft, incoming=True)


    async def new_client(self, event, state, draft, incoming=False):
        """First profile only. Existing names always require opening the owner card."""
        name = draft["name"]
        temporary = draft["temporary"]
        start = "hub:begin:" + ("temporary" if temporary else "permanent")
        message = event if incoming else event.message
        async def render(text, rows):
            if incoming:
                from client_list import position, remember
                sent = await message.answer(text, parse_mode="HTML", reply_markup=kb(rows))
                remember(sent, position(message, prompt=True))
                return sent
            return await self.show(event,text,kb(rows))

        inventory = (await self.call("list"))["clients"]
        matches = [card for card in inventory if any((r["name"] or "").casefold()==name.casefold()
                   and r.get("certificate_record","V")=="V" for r in card["profiles"])]
        if matches:
            rows = [[("👤 " + c["name"][:65], "hub:card:"+c["id"])] for c in matches[:10]]
            return await render("Такое имя уже есть. Откройте карточку и выберите «Подключения → Добавить протокол» "
                                "или введите другое имя.", rows+[[("Другое имя",start)],back("clients:menu")])
        installed = await asyncio.to_thread(self.installed)
        svc = draft.get("service")
        rows, actions = [], {}
        def option(label, **values):
            token = secrets.token_hex(8)
            actions[token] = dict(draft, **values)
            rows.append([(label,"hub:create:"+token)])
        title = (heading("⏳", name, "Временный") if temporary else heading("♾", name, "Постоянный")) + "\n\n"
        if not svc:
            text = "Выберите протокол." if installed else "Нет установленных протоколов."
            for key,label in installed.items():
                option(label, service=key)
        elif svc not in installed:
            raise ValueError("Протокол недоступен. Откройте список заново.")
        elif draft.get("custom"):
            await state.set_state(self.input_state)
            await state.update_data(new_client=draft)
            return await render("На сколько дней открыть доступ? Введите число от 1 до 9999.",[back(start)])
        elif temporary and not draft.get("term"):
            text = "На какой срок открыть доступ ко всей карточке?"
            for value,label in NEW_TERMS.items():
                option(label, term=value)
            option("Другое число дней", custom=True)
        elif svc=="ovpn" and not temporary and "cert" not in draft:
            text = "На сколько выпустить сертификат OpenVPN?"
            for value,label in (("365","1 год"),("1095","3 года"),("3650","10 лет")):
                option(label,cert=value)
        elif not draft.get("confirmed"):
            text = html.escape(installed[svc])
            if svc == "vless":
                text += "\nТолько AntiZapret · Happ и INCY. Полный VPN можно включить в «Подключениях»."
            elif svc in self.services and "3.0" not in installed[svc]:
                text += "\nAmneziaVPN и INCY · без выдачи .conf и файлов для роутера."
            if temporary:
                term = draft["term"]
                text += "\nДоступ на " + NEW_TERMS.get(term,term+" дн.")
                text += ("\n\nПосле окончания срока доступ закроется. Если за следующие 3 дня не продлить "
                         "его, AZ Hub удалит всю карточку, включая устройства и добавленные позже профили.")
            if svc=="ovpn":
                text += "\nСертификат OpenVPN на " + draft.get("cert","3650") + " дней."
            if self.isolated:
                arg = json.dumps([name, svc, draft.get("cert", "3650") if svc == "ovpn" else
                                  "0" if svc == "vless" else "", "default",
                                  draft.get("term", "") if temporary else ""])
                plan = await self.call("profile-new", "", arg)
                option("✅ Создать", confirmed=True, request=arg, ticket=plan["confirm"])
            else:
                option("✅ Создать", confirmed=True)
        else:
            await state.clear()
            await render("Создаю подключение…",[back("clients:menu")])
            try:
                if self.isolated:
                    saved = await self.call("profile-new", "", draft["request"], draft["ticket"])
                    key = saved["id"]
                else:
                    await self.create(name,svc,"default",
                                        draft.get("cert","3650") if svc=="ovpn" else "0" if svc=="vless" else "")
                    found = [c for c in (await self.call("list"))["clients"] if any(
                        r["name"]==name and r["service"]==svc and r.get("certificate_record","V")=="V"
                        for r in c["profiles"])]
                    profiles = [r for c in found for r in c["profiles"]]
                    if (not found or any(c.get("access") or c["missing"] or c.get("devices") for c in found)
                            or any(r["name"]!=name or r["service"]!=svc for r in profiles)
                            or (sorted(r["source"] for r in profiles)!=["wg/antizapret","wg/vpn"]
                                if svc=="vanilla" else len(profiles)!=1)):
                        raise ValueError("Проверьте состав карточки")
                    key = found[0]["id"]
                    async def apply(op,arg):
                        plan = await self.call(op,key,arg)
                        await self.call(op,key,arg,plan["confirm"])
                    if len(found)==2:
                        await apply("merge",found[1]["id"])
                    if temporary:
                        await apply("access","temporary:"+draft["term"])
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                return await render("Создание не подтверждено. Профиль мог появиться без общего срока. "
                                    "Проверьте карточку до выдачи.",[back("clients:menu")])
            if self.created:
                await self.created(event, "created", name, key)
            ready = [[("👤 Карточка клиента", "hub:card:" + key)]]
            if self.isolated:
                ready.insert(0, [("🔗 Выдать доступ", "hub:give:" + key)])
            await render("✅ Клиент создан.", ready)
            if self.isolated:
                return await self.deliver(message, name, svc, saved.get("delivery", {}))
            return await self.deliver(message, name, svc)
        await state.update_data(creation=dict(until=time.monotonic()+120,actions=actions))
        return await render(title+text,rows+[back(start)])


    async def attach_menu(self, c, state, key, step="", pending=None, device="", *, connection="", from_matrix=False):
        """The user selects a protocol in a card. Never infer ownership from a name alone."""
        data = await self.call("list")
        card = next((i for i in data["clients"] if i["id"] == key), None)
        if not card or card["missing"]:
            raise ValueError("Проверьте отсутствующие профили в карточке.")
        if access_hold(card, time.time()):
            raise ValueError("Сначала возобновите доступ в карточке.")
        names = [n for n in card["names"] if self.name_re.fullmatch(n)]
        nav = back(("hub:matrix:" if connection or from_matrix else "hub:protocols:") + key)
        if not names and not (device or step):
            return await self.show(c, "У клиента нет подходящего имени для нового профиля.", kb([nav]))
        choice = {}
        if from_matrix:
            choice["from_matrix"] = True
        if connection:
            proto, _, mode = connection.partition(".")
            service = {"wg": "vanilla", "openvpn": "ovpn", "vless": "vless"}.get(proto)
            if service is None:
                suffix = {"awg2": "", "awg3": "3", "awg31": "31"}[proto]
                service = {"az": "antizapret", "vpn": "vpn"}[mode] + suffix
            choice.update(service=service, connection=connection)
        if step:
            if (not pending or pending["key"] != key or pending["revision"] != card["revision"]
                    or not 0 <= time.time() - pending["time"] <= 120 or step not in pending["actions"]):
                return await self.show(c, "Выбор устарел. Откройте карточку заново.", kb([nav]))
            choice = pending["actions"][step].copy()
            if choice.get("connection") or choice.get("from_matrix"):
                nav = back("hub:matrix:" + key)
        nonce = secrets.token_hex(5)
        actions = {}
        rows = []

        def option(label, **values):
            token = nonce + str(len(actions))
            actions[token] = dict(choice, **values)
            rows.append([(label, "hub:attach:" + key + ":" + token)])

        device = choice.get("device", device)
        if device:
            if device not in card.get("devices", {}):
                raise ValueError("Устройство больше недоступно")
            choice.update(device=device, name="azd"+device)
            nav = back(f"hub:phone:{key}:{device}")
        name = choice.get("name", names[0] if len(names) == 1 else "")
        display = card["devices"][device]["label"] if device else name
        svc = choice.get("service")
        installed = await asyncio.to_thread(self.installed)
        if device:
            installed = {k:v for k,v in installed.items() if k in ("vless","ovpn") or k in self.services}
            if "ovpn" in installed:
                installed["ovpn"] = "OpenVPN UDP · роутер"
        used = {r["service"] for other in data["clients"] for r in other["profiles"]
                if r["name"] == name and r.get("certificate_record", "V") == "V"}
        available = {k:v for k,v in installed.items() if k not in used}
        if not name:
            text = "В карточке несколько имён. Какое использовать для нового профиля?"
            for n in names:
                option(n, name=n)
        elif not svc:
            text = heading("➕", "Добавить протокол", display) + "\n\n"
            text += "Выберите подключение." if available else "Свободных протоколов нет."
            for k, label in available.items():
                option(label, service=k)
            if not device and used.intersection(installed):
                text += "\nУже созданные профили с этим именем скрыты."
                rows.append([("Объединить с существующим", "hub:pick:" + key + ":0")])
        elif svc not in available:
            return await self.show(c, "Профиль уже существует или протокол недоступен.", kb([nav]))
        else:
            text = heading("👤", display, installed[svc]) + "\n\n"
            if svc == "vless" and not any(r["service"] == "vless" for r in card["profiles"]):
                text += "Только AntiZapret · Happ и INCY. Полный VPN можно включить в «Подключениях».\n"
            elif not device and svc in self.services and "3.0" not in installed[svc]:
                text += "AmneziaVPN и INCY · без выдачи .conf и файлов для роутера.\n"
            elif choice.get("connection") and svc in ("vanilla", "ovpn"):
                text += "Этот профиль создаётся сразу для двух режимов. Проверьте права в «Подключениях».\n"
            durations = ({"365":"1 год", "1095":"3 года", "3650":"10 лет"} if svc == "ovpn" else
                         {"0":"Бессрочно", "1":"1 день", "7":"7 дней", "30":"30 дней", "365":"1 год"} if svc == "vless" else
                         {"":"Бессрочно"} if svc == "vanilla" else
                         {"":"Бессрочно", "1h":"1 час", "6h":"6 часов", "1d":"1 день", "7d":"7 дней", "30d":"30 дней"})
            if card.get("temporary") or (device and svc == "ovpn"):
                # Keep credentials renewable through the full grace period.
                duration = {"ovpn":"3650", "vless":"0"}.get(svc, "")
                choice["duration"] = duration
                if svc != "ovpn":
                    durations[duration] = "По сроку карточки"
            if len(durations) > 1 and "duration" not in choice:
                if svc == "ovpn":
                    text += "Срок сертификата OpenVPN. Общий доступ можно приостановить и продлить в пределах этого срока."
                else:
                    durations["0" if svc == "vless" else ""] = "По сроку карточки"
                    text += "Общий срок действует всегда. Можно задать дополнительный срок профиля."
                    if svc != "vless":
                        text += " По окончании отдельного срока AWG удалит временный ключ."
                for k, label in durations.items():
                    option(label, duration=k)
            else:
                duration = choice.get("duration", "")
                if device:
                    return await self.show(c, *await client_devices.issue_plan(
                        state, card, device, svc, duration, "default", self.call))
                arg = json.dumps([name, svc, duration, "default", ""] if self.isolated else [name, svc])
                if self.isolated:
                    plan = choice if "confirm" in choice else await self.call("profile-attach", key, arg)
                else:
                    plan = await self.call("attach", key, arg)
                if "confirm" in choice:
                    if plan["confirm"] != choice["confirm"]:
                        raise ValueError("Карточка изменилась. Выберите протокол заново.")
                    await self.show(c, text + "Добавляю подключение…", kb([nav]))
                    try:
                        if self.isolated:
                            await self.call("profile-attach", key, arg, plan["confirm"])
                        else:
                            await self.create(name, svc, "default", duration)
                            await self.call("attach", key, arg, plan["confirm"])
                    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
                        return await self.show(c, "Не удалось подтвердить добавление. Проверьте список клиентов. "
                                          "Если профиль создан отдельно, выберите «Объединить».", kb([nav]))
                    return await self.show_card(c, key, prefix="✅ Подключение добавлено\n\n")
                text += durations[duration] + "\n\nДобавить подключение в эту карточку?"
                text += "\nОбщий срок и пауза действуют на новый профиль. Ранее выданные ссылки сохранятся."
                if card.get("follows_card"):
                    text += "\nНовый профиль получат все, у кого есть ссылка на страницу этой карточки."
                if card.get("delete_at"):
                    text += "\n⚠️ Без продления новый профиль также будет удалён " + deletion_date(card["delete_at"])
                option("✅ Добавить", confirm=plan["confirm"])
        if step:
            rows.append(nav if device or choice.get("connection") else back(
                "hub:new:" + key + (":matrix" if choice.get("from_matrix") else "")))
            rows.append([("К карточке", "hub:card:" + key)])
        else:
            rows.append(nav)
        await state.update_data(attach=dict(key=key, revision=card["revision"], time=time.time(), actions=actions))
        return await self.show(c, text, kb(rows))
