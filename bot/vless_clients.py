"""VLESS client cards, access changes and navigation."""
import asyncio
import html
import re
import subprocess
from dataclasses import dataclass
from typing import Callable

import bot_jobs
from message_format import presence, utc, volume
import vless_delivery
from bot_keyboard import back, kb
from client_list import CLIENTS_PER_PAGE
from vless_settings import VL_BACK


async def addresses(name, call):
    heading = "🌐 <b>IP подключений</b>"
    try:
        data = await asyncio.wait_for(bot_jobs.shared_read(call, "online", name), timeout=8)
        rows = data["addresses"]
        if not data["online"]:
            text = "\n" + presence(data["online"])
            last = data.get("last_seen")
            if last:
                stamp = utc(last["seen"])
                text += f"\n\n🌐 <b>Последний IP</b>\n<code>{html.escape(last['ip'])}</code>"
                text += "\n" + html.escape(last["provider"][:60] or "Провайдер неизвестен")
                text += " · " + html.escape(last["city"][:45] or "Город неизвестен") + " · " + stamp
            return text
        lines = ["\n" + presence(True), "", heading]
        if not rows:
            lines.append("Публичный IP недоступен")
        for row in rows:
            modes = " + ".join("AntiZapret" if mode == "az" else "Полный VPN" for mode in row["modes"])
            provider = html.escape(row["provider"][:60] or "Провайдер неизвестен")
            city = html.escape(row["city"][:45] or "Город неизвестен")
            lines.extend([f"<code>{html.escape(row['ip'])}</code> · {modes}", f"{provider} · {city}"])
        if data["total"] > len(rows):
            lines.append(f"Показано {len(rows)} из {data['total']}")
        return "\n".join(lines)
    except (RuntimeError, ValueError, OSError, KeyError, TypeError, asyncio.TimeoutError):
        return "\n⚪ Статус и IP временно недоступны"


def vl_status(info, *, include_modes=True):
    reasons = []
    if include_modes and info.get("enabled_modes") == []:
        reasons.append("оба режима выключены")
    if info.get("paused"):
        reasons.append("пауза в общей карточке")
    if info.get("expired"):
        reasons.append("срок истёк")
    if info.get("exhausted"):
        reasons.append("лимит исчерпан")
    return ", ".join(reasons)


VL_FORMATS = {"happ": "Happ · JSON", "v2rayng": "v2rayNG · оба режима", "singbox": "sing-box",
              "vpn": "Полный VPN · vless:// и подписка"}


def vl_transport_menu(name, info, key):
    if not key:
        rows = [[(label, f"vl:tls:{name}:{k}")] for k, label in VL_FORMATS.items()]
        return (f"Подключение · {name}\nВыберите формат. Изменения коснутся только этого клиента. "
                "После изменения обновите подписку или получите новую разовую ссылку.",
                kb(rows + [back("vl:user:" + name)]))
    fp, split = info["transport"][key]
    mode = "личные настройки" if key in info["custom"] else "по умолчанию"
    text = f"{VL_FORMATS[key]} · {name}\nuTLS · {fp} · {mode}"
    prefix = f"vl:settls:{name}:{key}:"
    choices = [("✓ " + f if f == fp else f, prefix + f + (":on" if split else ":off"))
               for f in ("chrome", "firefox", "safari", "ios", "android", "edge")]
    rows = [choices[i:i+2] for i in range(0, len(choices), 2)]
    if key == "vpn":
        text += "\nСсылка vless:// не передаёт разбиение TLS."
    else:
        text += "\n" + ("Разбиение записи TLS" if key == "singbox" else "Фрагментация ClientHello в Xray")
        text += " · " + ("вкл." if split else "выкл.")
        rows.append([("Выключить разбиение" if split else "Включить разбиение",
                      prefix + fp + (":off" if split else ":on"))])
    rows.extend([[("Вернуть настройки по умолчанию", prefix + "default")], back("vl:tls:" + name)])
    return text, kb(rows)


def vl_page(users, page, privileged=True):
    names = sorted(users, key=str.casefold)
    pages = max(1, (len(names) + CLIENTS_PER_PAGE - 1) // CLIENTS_PER_PAGE)
    page = min(max(0, page), pages - 1)
    start = page * CLIENTS_PER_PAGE
    chunk = names[start:start + CLIENTS_PER_PAGE]
    rows = [[("➕ Создать", "vl:add"), ("🩺 Диагностика", "vl:doctor")]]
    if privileged:
        rows.append([("⚙️ Настройки VLESS", VL_BACK)])
    for name in chunk:
        info = users[name]
        reason = vl_status(info)
        suffix = " · " + reason if reason else (" ⏳" if info["expires"] else "")
        rows.append([(name + suffix, "vl:user:" + name)])
    active = sum(not vl_status(info) for info in users.values())
    text = f"VLESS Reality\nКлиентов {len(names)}, активны {active}."
    if pages > 1:
        rows.append([("⬅️", f"vl:page:{(page-1) % pages}"),
                     (f"стр. {page+1}/{pages}", f"vl:page:{page}"),
                     ("➡️", f"vl:page:{(page+1) % pages}")])
        text += f" Показаны {start+1}–{start+len(chunk)}."
    return text, kb(rows + [back("component:list" if privileged else "clients:menu")])


async def access_input(m, state, call):
    data = await state.get_data()
    name, op = data["client"], data["operation"]
    value = m.text.strip()
    nav = back("vl:user:" + name)
    if op == "renew" and re.fullmatch(r"[0-9]{1,5}", value) and int(value) <= 36500:
        label = f"Продлить VLESS на {int(value)} дн." if int(value) else "Снять ограничение срока VLESS"
    elif op == "quota" and re.fullmatch(r"[0-9]{1,10}([.,][0-9]{1,3})?", value):
        label = f"Установить лимит VLESS {value} ГБ" if float(value.replace(",", ".")) else "Снять лимит трафика VLESS"
    else:
        return await m.answer("Проверьте число и повторите ввод.", reply_markup=kb([nav]))
    try:
        nonce = await call("prepare", op, name, str(m.from_user.id), value)
    except (RuntimeError, ValueError, OSError):
        return await m.answer("Проверьте значение и доступность клиента.", reply_markup=kb([nav]))
    await state.clear()
    await m.answer(f"{label} для {name}?", reply_markup=kb([
        [("Подтвердить в течение 2 минут", "vl:confirm:" + nonce)], nav]))


def vl_return_name(message):
    # Each confirmation already carries its own Back target, even after an FSM
    # reset or another prompt. Use it only for display after CLI verification.
    markup = getattr(message, "reply_markup", None)
    for row in getattr(markup, "inline_keyboard", ()):
        for button in row:
            target = button.callback_data or ""
            if target.startswith(("vl:user:", "vl:tls:")):
                name = target.split(":", 3)[2]
                if re.fullmatch(r"[A-Za-z0-9_-]{1,32}", name):
                    return name
    return None


async def vl_parent(name, read_cards):
    # Resolve the current owner even if the profile was merged or detached.
    try:
        cards = (await read_cards("list"))["clients"]
        return next((card["id"] for card in cards if any(
            r["service"] == "vless" and r["name"] == name for r in card["profiles"])), None)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return None


async def profile_navigation(c, state, data, op, name, target, profile_apps, can_remove=True):
    """Remember navigation only within this profile and Telegram message."""
    message = getattr(c.message, "message_id", None)
    if target:
        route = dict(message=message, name=name, target=target, central=profile_apps, can_remove=can_remove)
        if re.fullmatch(r"hub:d?open:[a-f0-9]{20}:[a-f0-9]{20}(?::give)?", getattr(c, "data", "") or ""):
            route["reopen"] = c.data
    else:
        route = data.get("vl_profile") if isinstance(data, dict) else None
        if (not route or not message or route["message"] != message or op == "confirm"
                or route["name"] != name.partition(":")[0]):
            return None
    # Resumable input prompts store only client and operation, never extra FSM fields.
    if message and op not in ("renew", "quota"):
        await state.update_data(vl_profile=route)
    return route


@dataclass(frozen=True)
class Clients:
    call: Callable
    show: Callable
    access_state: object
    downloads: vless_delivery.Downloads
    addresses: Callable
    stats: Callable
    read_cards: Callable
    deleted: Callable | None = None
    privileged: bool = False
    applications: Callable | None = None

    async def menu(self, c, state, op, name, *, hub, target, nav, profile=None):
        saved = ""
        deleting = False
        previous = None
        apps_target = target if hub and target and target.startswith("hub:apps:") else None
        try:
            if op == "confirm":
                # The CLI nonce still authorizes the operation. The marker only
                # requests a pre-delete lookup for the notification button.
                marker = name.startswith("delete-")
                name = name.removeprefix("delete-")
                deleting = self.deleted and (marker or (getattr(c.message, "text", "") or "").startswith(
                    "Удалить оба профиля для "))
                if deleting and hub:
                    previous = await vl_parent(vl_return_name(c.message), self.read_cards)
                await self.call("confirm", name, str(c.from_user.id))
                bot_jobs.invalidate_reads()
                saved = "✅ Изменения сохранены."
                if apps_target and not deleting:
                    if self.applications:
                        return await self.applications(c, apps_target.removeprefix("hub:apps:"), saved)
                    return await self.show(c, saved, nav)
                op, name = "user", vl_return_name(c.message)
                if not name:
                    return await self.show(c, saved, nav)
            try:
                users = await bot_jobs.shared_read(self.call, "list", "--all")
            except RuntimeError:
                # A tools-only upgrade can leave the previous VLESS CLI installed.
                users = await bot_jobs.shared_read(self.call, "list")
            if deleting and name not in users:
                await self.deleted(c, "deleted", name, previous or "", "VLESS")
            modern = all(isinstance(v, dict) for v in users.values())
            if not modern:
                users = {n: dict(expires=v) for n, v in users.items()}
            if op in ("menu", "page"):
                return await self.show(c, *vl_page(users, int(name) if name.isdigit() else 0, self.privileged))
            if op in ("tls", "settls"):
                name, _, value = name.partition(":")
                if name not in users or not modern:
                    return await self.show(c, "Клиент недоступен.", nav)
                if op == "tls":
                    return await self.show(c, *vl_transport_menu(name, users[name], value))
                key, _, choice = value.partition(":")
                nonce = await self.call("prepare", "transport", name, str(c.from_user.id), value)
                desc = "вернуть настройки по умолчанию"
                if choice != "default":
                    fp, split = choice.split(":")
                    desc = "uTLS " + fp
                    if key != "vpn":
                        desc += ", разбиение " + ("включено" if split == "on" else "выключено")
                return await self.show(c, f"{name} · {VL_FORMATS[key]}\n{desc}\nПосле применения обновите подписку "
                                  "или получите новую ссылку.", kb([
                                      [("Применить в течение 2 минут", "vl:confirm:" + nonce)],
                                      back(f"vl:tls:{name}:{key}")]))
            if name not in users:
                return await self.show(c, saved or "Клиент недоступен.", nav)
            info = users[name]
            if op == "connect" or op.startswith("connect-"):
                # Old Telegram keyboards may outlive a merge. Never substitute
                # a broader card URL for the VLESS-only link they requested.
                key = await vl_parent(name, self.read_cards) if hub else None
                if key:
                    return await self.show(c, "Откройте карточку клиента → «Страница подключения».",
                                           kb([[("Открыть карточку", "hub:card:" + key)], back("vl:user:" + name)]))
                return await self.show(c, "Эта кнопка устарела. Конфиги доступны в профиле VLESS.",
                                       kb([back("vl:user:" + name)]))
            if "page_policy" in info and (op == "policy" or op.startswith(("policy-", "savepolicy-"))):
                return await self.downloads.policy(c, op, name, info, target=apps_target)
            if info.get("file_transports") and (op in ("files", "separate") or op.startswith("files.")):
                return await self.downloads.admin_files(c, op, name, info)
            if op in ("renew", "quota"):
                await state.set_state(self.access_state)
                await state.update_data(client=name, operation=op)
                prompt = ("Введите число дней для VLESS. Срок продлевается от даты окончания, а для истёкшего или бессрочного "
                          "клиента отсчитывается от сегодняшнего дня. 0 снимает ограничение. Расход сохраняется."
                          if op == "renew" else
                          "Введите лимит VLESS в ГБ для обоих режимов, например 10 или 0,5. "
                          "Учитываются оба направления с момента включения лимита. Изменение объёма сохраняет расход. "
                          "0 снимает лимит. Проверка примерно каждые 15 секунд. При исчерпании доступ закрывается. "
                          "Завершение открытых соединений зависит от сборки Xray.")
                if hub:
                    prompt += "\n\nОбщий срок и квота карточки останутся в силе."
                return await self.show(c, prompt, kb([back((profile or {}).get("reopen", "vl:user:" + name))]))
            if vless_delivery.handles(op):
                return await self.downloads.menu(c, op, name, info, modern=modern, nav=nav)
            if op in ("delete", "rotate", "reset-quota"):
                nonce = await self.call("prepare", op, name, str(c.from_user.id))
                label = {"delete": "Удалить оба профиля", "rotate": "Заменить все ссылки подписок",
                         "reset-quota": "Обнулить только расход по лимиту VLESS, сохранив общую статистику"}[op]
                return await self.show(c, f"{label} для {name}?", kb([
                    [("Подтвердить в течение 2 минут", "vl:confirm:" + ("delete-" if op == "delete" else "") + nonce)],
                    back("vl:user:" + name)]))
            reason = vl_status(info)
            lookup = hub and not target
            reads = [bot_jobs.shared_read(asyncio.to_thread, self.stats, "client", name, "vless")]
            if modern and not reason:
                reads.append(self.addresses(name))
            if lookup:
                reads.append(vl_parent(name, self.read_cards))
            lines = await asyncio.gather(*reads)
            if lookup:
                parent = lines.pop()
                # A nested Back button has no registry key. Resolve the current
                # owner after merges, while keeping the card after a renewal.
                returning = not saved and op == "user" and vl_return_name(c.message) == name
                prefix = "hub:protocols:" if returning else "hub:card:"
                target = prefix + parent if parent else "clients:menu"
                if profile and profile["target"].split(":")[2] == parent:
                    target = profile["target"]
            if saved:
                lines.insert(0, saved)
            partial = len(info.get("enabled_modes", ("az", "vpn"))) == 1
            lines.append("\n⏸ Доступ приостановлен · " + reason if reason else
                         "\n🟡 Доступ открыт частично" if partial else "\n🟢 Доступ открыт")
            lines.append("📅 До " + utc(info["expires"]) if info["expires"] else "📅 Без ограничения срока")
            rows = [] if vl_status(info, include_modes=False) else [[("📥 Скачать конфиг", "vl:download:" + name)]]
            delivery_only = bool(target and target.endswith(":give"))
            if modern:
                if "enabled_modes" in info:
                    lines.extend(("✅ " if mode in info["enabled_modes"] else "⏸ ") + label
                                 for mode, label in (("az","AntiZapret"), ("vpn","Полный VPN")))
                if not delivery_only:
                    if "page_policy" in info and info.get("enabled_modes") != [] and not (profile and profile["central"]):
                        rows.append([("Приложения и JSON", "vl:policy:" + name)])
                    rows.append([("⚙️ Настройки подключения", "vl:tls:" + name)])
                    rows.append([("📅 Срок VLESS", "vl:renew:" + name), ("📊 Лимит", "vl:quota:" + name)])
                if info.get("limit"):
                    used = info["up"] + info["down"]
                    lines.append(f"📦 Расход лимита · {volume(used)} из {volume(info['limit'])}")
                    if not delivery_only:
                        rows.append([("Обнулить расход лимита", "vl:reset-quota:" + name)])
                else:
                    lines.append("📦 Без лимита трафика")
            if not target:
                page = sorted(users, key=str.casefold).index(name) // CLIENTS_PER_PAGE
                target = f"vl:page:{page}" if page else "vl:menu"
            if not delivery_only:
                rows.append([("Заменить все ссылки подписок", "vl:rotate:" + name)])
                if (profile or {}).get("can_remove", True) and not target.startswith("hub:phone:"):
                    rows.append([("Удалить", "vl:delete:" + name)])
            rows.append(back(target))
            return await self.show(c, "\n".join(lines), kb(rows))
        except (RuntimeError, ValueError, OSError, subprocess.SubprocessError):
            if saved:
                return await self.show(c, saved + " Откройте карточку заново, чтобы увидеть изменения.", nav)
            return await self.show(c, "Операция VLESS не подтверждена. Проверьте список и az-vless doctor.",
                                   nav if apps_target else kb([back()]))
