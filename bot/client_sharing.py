"""Protocol selection and per-profile permissions for personal connection pages."""
from dataclasses import dataclass
import html
import secrets
import subprocess
import time
from typing import Callable

import bot_jobs
import vless_delivery
from bot_keyboard import back, kb
from message_format import heading


PAGE_ACTIONS = {"sharing", "choose", "toggle", "more", "issue", "link", "unshare", "awgapps"}
WG_ACTIONS = {"wg", "wgset"}
PAGE_SIZE = 10
AWG_PAGE_APPS = {"both": "Оба приложения", "awg": "AmneziaWG", "amnezia": "AmneziaVPN"}
WG_CLIENT_APPS = {"wg": "WireGuard", "awg": "AmneziaWG", "amnezia": "AmneziaVPN"}


def profile_buttons(matches):
    buttons = []
    for key, row in matches:
        if not row.get("wg_delivery"):
            continue
        label = "Выбор приложений для клиента"
        if len(matches) > 1:
            label += " · " + row["label"]
        buttons.append((label, f"hub:wg:{key}:{row['ref'][:20]}"))
    return buttons


async def legacy_buttons(service, name, read_cards):
    """Keep the original administrator actions available during registry downtime."""
    try:
        cards = (await read_cards("list"))["clients"]
    except (ValueError, OSError, subprocess.SubprocessError):
        return []
    return profile_buttons([(card["id"], row) for card in cards for row in card["profiles"]
                            if row.get("wg_delivery") and row["service"] == service and row["name"] == name])


def app_names(values):
    return ", ".join(WG_CLIENT_APPS[a] for a in values) or "нет"


async def confirmation(state, op, key, arg, digest):
    nonce = secrets.token_hex(8)
    await state.update_data(hub_pending=(nonce, time.monotonic() + 120, op, key, arg, digest))
    return "hub:apply:" + nonce


def profile_rows(items, key, selected, page):
    names = {label.partition(" · ")[0] for label in items.values()}
    start = page * PAGE_SIZE
    rows = []
    for token, label in list(items.items())[start:start + PAGE_SIZE]:
        if len(names) == 1:
            label = label.partition(" · ")[2] or label
        prefix = "☑ " if token in selected else "☐ "
        rows.append([(prefix + label, f"hub:toggle:{key}:{token}")])
    return rows


@dataclass(frozen=True)
class Sharing:
    call: Callable
    show: Callable
    home: Callable

    async def wg_menu(self, c, state, key, arg, draft):
        card = await bot_jobs.shared_read(self.call, "show", key)
        short, _, action = arg.partition(":")
        matches = [r for r in card["profiles"] if r.get("wg_delivery") and r["ref"][:20] == short]
        if len(matches) != 1:
            raise ValueError("Профиль изменился. Откройте карточку заново.")
        row, = matches
        ref = row["ref"]
        info = await bot_jobs.shared_read(self.call, "wg-policy", key, ref)
        origin = [key, ref, card.get("revision", info.get("draft")), info]
        current = [a for a in WG_CLIENT_APPS if a in info["apps"] and a in info["supported"]]
        apps, conf = current.copy(), info["conf"]
        nav = back(f"hub:open:{key}:{short}")
        callback = f"hub:wgset:{key}:{short}:"
        if action:
            if not draft or draft["origin"] != origin:
                raise ValueError("Выдача изменилась. Откройте настройки заново.")
            apps, conf = draft["apps"], draft["conf"]
            if action == "save":
                value = ref + ":" + ",".join(apps) + (":on" if conf else ":off")
                plan = await self.call("wg-policy", key, value)
                apply = await confirmation(state, "wg-policy", key, value, plan["confirm"])
                text = (heading("📱", "Применить настройки выдачи?", row["name"]) + "\n\n"
                        f"Приложения: {app_names(apps)}\n.conf и QR: {'разрешены' if conf else 'запрещены'}\n"
                        f"По действующей странице: {app_names(plan['before'])} → {app_names(plan['after'])}.\n"
                        "Адрес страницы сохраняется. Ранее скачанные ключи продолжают работать.")
                return await self.show(c, text, kb([[("Подтвердить", apply)], back(f"hub:wg:{key}:{short}")]))
            if action == "conf":
                conf = not conf
            elif action in info["supported"]:
                apps = [a for a in WG_CLIENT_APPS if (a in apps) != (a == action)]
            else:
                raise ValueError("Выберите доступное приложение")
        text = (heading("📱", "Выбор приложений для клиента", row["name"]) + f"\n\n{html.escape(row['label'])}\n"
                "Здесь задаются разрешения профиля. Для ссылки можно выбрать меньше приложений.\n"
                f"Сейчас по общей странице: {app_names(info['published'])}.")
        rows = [[(("✅ " if a in apps else "▫️ ") + label, callback + a)]
                for a, label in WG_CLIENT_APPS.items() if a in info["supported"]]
        if rows:
            rows.append([(("✅ " if conf else "▫️ ") + "Скачивание .conf и QR", callback + "conf")])
            if not conf:
                text += ("\nДоступен только импорт по ключу AmneziaVPN в пределах выданной ссылки."
                         if "amnezia" in apps else "\nПолучение этого профиля со страницы закрыто.")
            if (apps, conf) != (current, info["conf"]):
                rows.append([("Сохранить", callback + "save")])
            await state.update_data(wg_draft=dict(origin=origin, apps=apps, conf=conf))
        else:
            text += "\nУ этого профиля нет готовых файлов для выдачи."
        return await self.show(c, text, kb(rows + [nav]))

    async def deliver(self, message, key, result):
        # Older CLI versions returned just the URL.
        name = result.get("name") or (await bot_jobs.shared_read(self.call, "show", key))["name"]
        await vless_delivery.send_result(message, "page", "Страница подключения · " + name[:180], result, "url")
        await vless_delivery.finish_delivery(message, self.home)

    async def menu(self, c, state, data, op, key, arg):
        nav = back("hub:card:" + key)
        if op == "link":
            result = await self.call("link", key)
            return await self.deliver(c.message, key, result)
        if op == "unshare":
            return await self.plan(c, state, op, key, "")
        options = await bot_jobs.shared_read(self.call, "options", key)
        if op == "sharing" and options["shared"]:
            visible = options.get("visible")
            rows = []
            if visible is None:
                # A legacy registry can only report the original selection.
                text = heading("🔗", "Сохранённый выбор") + "\n\n" + "\n".join(map(html.escape, options["current"]))
            elif visible:
                text = heading("🔗", "Сейчас на странице") + "\n\n" + "\n".join(map(html.escape, visible))
            else:
                text = "Сейчас на странице нет доступных подключений."
            if visible is None or visible:
                if visible is None and options.get("awg_apps") in ("awg", "amnezia"):
                    text += "\nПриложение AWG · " + AWG_PAGE_APPS[options["awg_apps"]]
                rows.append([("Отправить ссылку и QR", "hub:link:" + key)])
            if options["options"]:
                rows.append([("Выбрать протоколы для страницы", "hub:choose:" + key)])
            rows.append([("Отозвать общую ссылку", "hub:unshare:" + key)])
            return await self.show(c, text, kb(rows + [nav]))
        if options["shared"]:
            nav = back("hub:sharing:" + key)
        items = options["options"]
        if not items:
            return await self.show(c, "Нет доступных файлов. Проверьте срок, ключи и наличие готовых конфигураций.", kb([nav]))
        selected = [k for k in data.get("suggested", []) if k in items]
        page = 0
        apps = options.get("awg_apps", "both")
        if op in ("toggle", "more", "issue", "awgapps"):
            saved = data.get("share_selection")
            if not saved or saved[0] != key:
                raise ValueError("Откройте выбор профилей заново")
            selected, page = list(saved[1]), saved[2]
            if len(saved) > 3:
                apps = saved[3]
            if any(k not in items for k in selected):
                raise ValueError("Профили изменились. Проверьте выбор заново.")
            if op == "issue":
                choice = ",".join(selected)
                if apps != "both" and set(selected).intersection(options.get("awg_options", [])):
                    choice += ":" + apps
                return await self.plan(c, state, "share", key, choice)
            if op == "more":
                page = int(arg)
            elif op == "awgapps":
                if arg not in AWG_PAGE_APPS:
                    raise ValueError("Выберите приложение заново")
                apps = arg
            elif arg in selected:
                selected.remove(arg)
            elif arg in items:
                # A profile has one scope. Other VLESS profiles stay selected.
                for group in options.get("vless_groups", []):
                    if arg in group:
                        selected = [k for k in selected if k not in group]
                        break
                selected.append(arg)
            else:
                raise ValueError("Профиль изменился. Откройте выбор заново.")
        pages = (len(items) + PAGE_SIZE - 1) // PAGE_SIZE
        page = max(0, min(page, pages - 1))
        rows = profile_rows(items, key, selected, page)
        if pages > 1:
            rows.append([("⬅️", f"hub:more:{key}:{(page-1)%pages}"),
                         (f"{page+1}/{pages}", f"hub:more:{key}:{page}"),
                         ("➡️", f"hub:more:{key}:{(page+1)%pages}")])
        awg = set(selected).intersection(options.get("awg_options", []))
        ask_app = False
        if awg:
            rules = [options.get("awg_allowed", {}).get(k, ("awg", "amnezia")) for k in awg]
            common = set.intersection(*(set(rule) for rule in rules))
            ask_app = bool(common) and any(len(rule) > 1 for rule in rules)
            if apps not in common:
                apps = "both"
            if ask_app:
                for k, label in AWG_PAGE_APPS.items():
                    if k == "both" and any(len(rule) == 1 for rule in rules):
                        label = "По настройкам профилей"
                    elif k != "both" and k not in common:
                        continue
                    rows.append([(("✅ " if apps == k else "") + label, f"hub:awgapps:{key}:{k}")])
        if selected:
            rows.append([(f"Проверить выбор · {len(selected)}", "hub:issue:" + key)])
        await state.update_data(share_selection=(key, selected, page, apps))
        text = "Отметьте подключения для одной личной ссылки. Полный VPN выбирайте только по просьбе клиента."
        if options.get("vless_groups"):
            text += "\nДля каждого профиля VLESS выберите один вариант. Новый выбор заменяет предыдущий."
        if ask_app:
            text += "\nВыберите приложения AWG для этой ссылки. Настройки самих профилей сохранятся."
            if apps == "amnezia":
                text += "\nТолько AmneziaVPN · файлы .conf и копии AWG для роутера по этой ссылке будут скрыты."
        elif awg:
            text += "\nПриложения AWG · " + app_names(set().union(*rules)) + " (по настройкам профилей)"
        return await self.show(c, text, kb(rows + [nav]))

    async def plan(self, c, state, op, key, arg):
        plan = await self.call(op, key, arg)
        if op == "share" and plan.get("keep_confirm"):
            nonce = secrets.token_hex(8)
            await state.update_data(share_address=(nonce, time.monotonic() + 120, key, arg, plan))
            return await self.show(c, "<b>Как выдать выбранные подключения?</b>\n\n"
                "Новая ссылка закроет прежнюю страницу. Отправьте новый адрес клиенту.\n\n"
                "Если сохранить ссылку, все, у кого она есть, увидят выбранные подключения.",
                kb([[("🔄 Создать новую ссылку", f"hub:address:{nonce}:new")],
                    [("🔗 Сохранить прежнюю ссылку", f"hub:address:{nonce}:keep")],
                    back("hub:sharing:" + key)]))
        return await self.review(c, state, op, key, arg, plan)

    async def address(self, c, state, draft, nonce, choice, offer=None):
        if not draft or draft[0] != nonce or draft[1] < time.monotonic() or choice not in ("new", "keep"):
            raise ValueError("Выбор устарел. Откройте страницу клиента заново.")
        _, _, key, arg, plan = draft
        await state.clear()
        if offer and offer["key"] == key:
            await state.update_data(page_offer=offer)
        op = "share-keep" if choice == "keep" else "share"
        return await self.review(c, state, op, key, arg, plan)

    async def review(self, c, state, op, key, arg, plan):
        keep = op == "share-keep"
        title = {"share": "Создать новую ссылку?" if plan["replacing"] else "Создать общую страницу?",
                 "share-keep": "Сохранить прежнюю ссылку?", "unshare": "Отозвать общую ссылку?"}
        lines = ["<b>" + title[op] + "</b>"]
        lines.extend(html.escape(label) for label in plan["labels"])
        if op != "unshare":
            if plan.get("awg_apps"):
                label = AWG_PAGE_APPS[plan["awg_apps"]]
                if plan.get("profile_rules") and plan["awg_apps"] == "both":
                    label = "по настройкам профилей"
                lines.append("Приложения AWG · " + label)
            if keep:
                lines.append("\n⚠️ Все, у кого есть прежняя ссылка, получат эти подключения. "
                             "Ссылки на файлы исключённых профилей перестанут работать.")
            else:
                lines.append("\nКаждый владелец ссылки получит выбранные подключения.")
            if plan["description"]:
                lines.append("На странице также появится описание\n" + html.escape(plan["description"]))
        if plan["replacing"] and not keep:
            lines.append("Прежняя общая страница и её ссылки на файлы WG, AWG и OpenVPN перестанут открываться.")
        lines.append("Ранее полученные ключи, файлы, отдельные страницы и подписки VLESS останутся действительными.")
        apply = await confirmation(state, op, key, arg, plan["keep_confirm" if keep else "confirm"])
        return await self.show(c, "\n".join(lines), kb([
            [("Подтвердить в течение 2 минут", apply)], back("hub:sharing:" + key)]))
