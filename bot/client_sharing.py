"""Personal connection pages, router keys and per-profile app permissions."""
from dataclasses import dataclass
import html
import re
import secrets
import subprocess
import time
from typing import Callable

import bot_jobs
from client_confirm import confirmation
import vless_delivery
from bot_keyboard import back, kb
from client_card import configurable_profiles
from message_format import heading


CARD_ACTIONS = {"pnew", "psync", "preplace"}
ROUTER_ACTIONS = {"routers", "rtoggle", "rmore", "rsave"}
PAGE_ACTIONS = {"sharing", "choose", "toggle", "more", "issue", "link", "unshare", "awgapps",
                "apps", "app", "syncapps", "incy", "onlyawg", "onlyamnezia"} | CARD_ACTIONS | ROUTER_ACTIONS
WG_ACTIONS = {"wg", "wgset"}
PAGE_SIZE = 10
ADD_AWG_INCY = "Добавить AWG в подписку INCY"
AWG_PAGE_APPS = {"both": "Оба приложения", "awg": "AmneziaWG", "amnezia": "AmneziaVPN"}
WG_CLIENT_APPS = {"wg": "WireGuard", "awg": "AmneziaWG", "amnezia": "AmneziaVPN", "incy": "INCY"}
AWG_SERVICES = {"antizapret", "vpn", "antizapret3", "vpn3", "antizapret31", "vpn31"}
STALE_PAGE = "Настройки изменились. Откройте страницу подключения заново."
DISABLED_PROFILE = "Подключение выключено. Включите его в разделе «Подключения»."
MODE_LABEL = {"az": " · только AntiZapret", "vpn": " · только полный VPN"}


def preview_back(key: str, origin: str) -> str:
    """Keep the caller on the button itself, independent of other open messages."""
    if origin == "preview":
        return "hub:preview:" + key
    if origin in ("", "give", "tg"):
        return "hub:sharing:" + key + (":" + origin if origin else "")
    # Short enough for Telegram's 64-byte limit with a 20-byte key and revision.
    if not re.fullmatch(r"[cpg][0-9]{1,5}", origin):
        raise ValueError("Откройте настройки приложений заново.")
    page = int(origin[1:])
    suffix = {"c": ":card", "p": "", "g": ":give"}[origin[0]]
    return "hub:apps:" + key + suffix + (f":{page}" if page else "")


def application_origin(value: str) -> tuple[str, int]:
    if not re.fullmatch(r"(?:direct|(?:give|card)(?::[0-9]{1,5})?|[0-9]{0,5})", value):
        raise ValueError("Откройте настройки приложений заново.")
    source, _, number = value.partition(":")
    return ("", int(source)) if source.isdigit() else (source, int(number or 0))


def profile_buttons(matches):
    buttons = []
    for key, row in matches:
        if not row.get("wg_delivery") or row.get("app_scope") == "off":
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


def page_selection(options, suggestions):
    """Keep live grants on edit. Suggestions from an approved request may only add a new profile."""
    items = options["options"]
    selected = [k for k in options.get("selected", ()) if k in items]
    for key in suggestions:
        if key in items and key not in selected and not any(
                key in group and set(selected).intersection(group) for group in options.get("vless_groups", ())):
            selected.append(key)
    return selected


def can_enable_incy(options) -> bool:
    # Older workers bundled the shortcut with file, QR and AmneziaWG grants.
    return (not options.get("proxy_unavailable") and options.get("incy_independent") is True
            and bool(options.get("enable_incy")))


def incy_hint(options, selected, apps=None):
    if "incy_awg" not in options:
        return ""
    picked = set(selected)
    vless = bool(picked.intersection(options.get("incy_vless", ())))
    awg = bool(picked.intersection(options["incy_awg"])) and (options.get("retain_grants") or apps != "amnezia")
    if apps is None:
        awg = options.get("shared_incy_awg", False)
    if awg:
        return "\n\nINCY · " + ("VLESS и AWG в одной подписке" if vless else "подписка AWG")
    if picked.intersection(options.get("awg_options", ())):
        return ("\n\nINCY · " + ("только VLESS. " if vless else "") + "AWG не входит в подписку.")
    return "\n\nINCY · подписка VLESS" if vless else ""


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


def visible_delivery(card, page, portal, cursor=""):
    """Never include capabilities, selection tokens, or prospective grants."""
    key = card["id"]
    rows = []
    lines = ["Страница подключения"]
    if not page.get("shared"):
        lines.append("Страница не создана.")
    elif page.get("proxy_unavailable"):
        lines.append("Не удалось проверить прокси. Обновите данные позже.")
    elif page.get("blocked_reason"):
        lines.append(page["blocked_reason"])
    else:
        prefix = card["name"] + " · "
        visible = page.get("summary", page.get("visible", page.get("current", [])))
        lines.extend([label.removeprefix(prefix) for label in visible] or ["Нет доступных подключений."])
        if page.get("delivery_note"):
            lines.append(page["delivery_note"])
        if page.get("router_files") is False:
            lines.append("Файлы для роутера · нет")
        if page.get("needs_sync"):
            lines.append("У этой ссылки свои права.")
            if page.get("card_page") and page.get("card_ready") and page.get("selection_revision"):
                revision = page["selection_revision"]
                rows.append([("Сравнить с карточкой", f"hub:psync:{key}:{revision}:preview")])
    lines.extend(["", "Личный кабинет · /my", *portal])
    # Split long inventories before escaping HTML. Never store a snapshot in callbacks.
    pages = [""]
    for line in lines:
        if len(pages[-1]) + len(line) > 3200:
            pages.append("")
        pages[-1] += line + "\n"
    pos = min(int(cursor) if re.fullmatch("[0-9]{1,5}", cursor) else 0, len(pages)-1)
    target = "hub:preview:" + key
    if len(pages) > 1:
        rows.append([("←", f"{target}:{(pos-1) % len(pages)}"), (f"{pos+1}/{len(pages)}", f"{target}:{pos}"),
                     ("→", f"{target}:{(pos+1) % len(pages)}")])
    rows.extend([[("🔄 Обновить", f"{target}:{pos}")], back("hub:give:" + key)])
    text = heading("👁", "Что увидит клиент", card["name"][:120]) + "\n\n" + html.escape(pages[pos].strip())
    return text, kb(rows)


def card_page_menu(options, key, origin):
    """Keep the live grant distinct from the card until an administrator confirms sync."""
    suffix = ":" + origin if origin else ""
    revision = options["selection_revision"]
    lines = [heading("🔗", "Страница подключения", options["client"])]
    rows = []
    if options.get("proxy_unavailable"):
        lines.append("\nНе удалось проверить прокси. Повторите выдачу позже.")
        if options["shared"]:
            rows.append([("Отозвать общую ссылку", "hub:unshare:" + key + suffix)])
        return "\n".join(lines), kb(rows + [back(f"hub:{origin or 'card'}:{key}")])
    if options.get("delivery_note"):
        lines.append("\n" + html.escape(options["delivery_note"]))
    if options["shared"]:
        prefix = options["client"] + " · "
        if options["summary"]:
            lines.append("\n<b>Что видит клиент</b>")
            lines.extend(html.escape(label.removeprefix(prefix)) for label in options["summary"])
            if options.get("incy_hint"):
                lines.append("\n" + html.escape(options["incy_hint"]))
            rows.append([("Отправить ссылку и QR", "hub:link:" + key)])
        else:
            lines.append("\n" + html.escape(options.get("blocked_reason", "На странице пока нет доступных подключений.")))
        if options["needs_sync"]:
            lines.append("\nПрава ссылки отличаются от карточки. Перед синхронизацией проверьте, что получит клиент.")
        elif options["follows_card"]:
            lines.append("\nСтраница использует подключения и приложения из карточки.")
        if options.get("router_files") is False:
            lines.append("Выдача файлов для роутеров отключена.")
        if can_enable_incy(options):
            lines.append(f"В «Подключениях» откройте приложения и выберите «{ADD_AWG_INCY}».")
    else:
        lines.append("\n" + html.escape(options.get("blocked_reason", "Страница получит доступные подключения и приложения из карточки.")))
    if options["card_ready"]:
        if not options["shared"]:
            rows.append([("Создать страницу", f"hub:pnew:{key}:{revision}{suffix}")])
        elif options["needs_sync"]:
            rows.append([("Применить настройки клиента", f"hub:psync:{key}:{revision}{suffix}")])
    elif not options.get("blocked_reason"):
        lines.append("Проверьте доступ, наличие профилей и разрешённые приложения.")
    if options["shared"]:
        if options["card_ready"]:
            rows.append([("Заменить ссылку", f"hub:preplace:{key}:{revision}{suffix}")])
        rows.append([("Отозвать общую ссылку", "hub:unshare:" + key + suffix)])
    rows.append(back(f"hub:{origin or 'card'}:{key}"))
    return "\n".join(lines), kb(rows)


@dataclass(frozen=True)
class Sharing:
    call: Callable
    show: Callable
    home: Callable
    vless: Callable
    show_card: Callable

    async def applications(self, c, apps_key, notice="", page=0, *, state=None):
        # The optional navigation suffix stays in Telegram, never in the worker's key.
        key, _, suffix = apps_key.partition(":")
        origin, number = application_origin(suffix)
        page = number or page
        if origin == "direct":
            return await self.show_card(c, key, prefix=notice + "\n\n" if notice else "")
        from_card = origin == "card"
        card = await bot_jobs.shared_read(self.call, "show", key)
        options = await bot_jobs.shared_read(self.call, "options", key) if card.get("shared", True) else {}
        profiles = self.configurable(card)
        router = from_card and card.get("router_capable") and not card.get("router_disabled")
        # Do not bypass the controls for an existing link, even for one profile.
        separate_rules = not options.get("card_page") and (options.get("sync_apps") or options.get("restrict_apps"))
        shortcut = (from_card and len(profiles) == 1 and not profiles[0].get("app_scope") and not router
                    and not can_enable_incy(options) and not separate_rules)
        if shortcut and state is not None and suffix == "card":
            return await self.edit_profile(c, state, card, key + ":direct", profiles[0])
        pages = max(1, (len(profiles)+PAGE_SIZE-1)//PAGE_SIZE)
        page = min(max(0, page), pages-1)
        rows = []
        # An action may remove the INCY button, leaving one profile. Its Back
        # must still open this list instead of jumping to the same editor again.
        path = (":" + origin if origin else "") + (f":{page}" if page or shortcut else "")
        labels = [r["label"] if r["name"] == card["name"] else r["name"] + " · " + r["label"]
                  for r in profiles]
        disabled = []
        for i, r in enumerate(profiles[page*PAGE_SIZE:(page+1)*PAGE_SIZE], page*PAGE_SIZE):
            label = labels[i]
            if labels.count(label) > 1 and r["service"] in ("antizapret31", "vpn31"):
                label += " (параллельный)"
            if r.get("app_scope") == "off":
                disabled.append("⏸ " + html.escape(label[:120]))
                continue
            label += MODE_LABEL.get(r.get("app_scope"), "")
            rows.append([(label, f"hub:app:{key}:{r['ref'][:20]}" + path)])
        if router:
            rows.append([("Роутер", f"hub:routers:{key}" + path)])
        elif from_card and card.get("router_disabled"):
            disabled.append("⏸ Роутер")
        text = heading("📱", "Приложения", card["name"])
        if notice:
            text += "\n" + html.escape(notice)
        if rows:
            text += ("\n\nВыберите профиль. Запреты действуют и для страницы, и для меню клиента."
                     "\nПрава ранее выданной ссылки расширяются только после подтверждения.")
            if router:
                text += "\nФайлы для роутеров · " + ("разрешены" if card.get("router_files", True) else "запрещены")
        elif not disabled:
            text += "\nНет профилей с выбором приложений."
        if disabled:
            text += "\n\nВыключено в «Подключениях»\n" + "\n".join(disabled)
        if pages > 1:
            prefix = f"hub:apps:{key}:" + (origin + ":" if origin else "")
            rows.append([("⬅️", prefix + str((page-1)%pages)),
                         (f"{page+1}/{pages}", prefix + str(page)),
                         ("➡️", prefix + str((page+1)%pages))])

        def preview(action):
            source = {"card": "c", "give": "g"}.get(origin, "p")
            return f"hub:{action}:{key}:{options['selection_revision']}:{source}{page}"

        if not options.get("proxy_unavailable") and options.get("incy_hint"):
            text += "\n\n" + html.escape(options["incy_hint"])
        if from_card and can_enable_incy(options):
            rows.append([(ADD_AWG_INCY, preview("incy"))])
        if separate_rules and options.get("sync_apps"):
            text += "\n\nПрежняя ссылка разрешает меньше приложений. Расширить её права можно отдельно."
            rows.append([("Обновить права ссылки", preview("syncapps"))])
        if separate_rules:
            for app in options.get("restrict_apps", ()):
                rows.append([("AWG по ссылке · только " + WG_CLIENT_APPS[app], preview("only" + app))])
        parent = "matrix" if card.get("connections", {}).get("rows") else "card"
        target = f"hub:{parent}:{key}" if from_card else preview_back(key, "give" if origin == "give" else "")
        return await self.show(c, text, kb(rows + [back(target)]))

    @staticmethod
    def configurable(card):
        return configurable_profiles(card)

    async def open_application(self, c, state, key, arg):
        short, _, origin = arg.partition(":")
        application_origin(origin)
        apps_key = key + (":" + origin if origin else "")
        card = await bot_jobs.shared_read(self.call, "show", key)
        matches = [r for r in self.configurable(card) if r["ref"][:20] == short]
        if len(matches) != 1:
            raise ValueError("Профиль изменился. Откройте страницу заново.")
        if matches[0].get("app_scope") == "off":
            return await self.applications(c, apps_key, DISABLED_PROFILE)
        return await self.edit_profile(c, state, card, apps_key, matches[0])

    async def edit_profile(self, c, state, card, apps_key, row):
        if row["service"] == "vless":
            return await self.vless(c, state, "policy:" + row["name"], apps_key=apps_key)
        return await self.wg_menu(c, state, card["id"], row["ref"][:20], None, apps_key=apps_key, card=card)

    async def wg_menu(self, c, state, key, arg, draft, *, apps_key="", card=None):
        if card is None:
            card = await bot_jobs.shared_read(self.call, "show", key)
        short, _, action = arg.partition(":")
        matches = [r for r in card["profiles"] if r.get("wg_delivery") and r["ref"][:20] == short]
        if len(matches) != 1:
            raise ValueError("Профиль изменился. Откройте карточку заново.")
        row, = matches
        if row.get("app_scope") == "off":
            await state.clear()
            return await self.applications(c, key + ":card", DISABLED_PROFILE)
        ref = row["ref"]
        info = await bot_jobs.shared_read(self.call, "wg-policy", key, ref)
        origin = [key, ref, card.get("revision", info.get("draft")), info]
        current = [a for a in WG_CLIENT_APPS if a in info["apps"] and a in info["supported"]]
        recommended = []
        if row.get("service") in AWG_SERVICES and "amnezia" in info["supported"]:
            recommended = [a for a in ("amnezia", "incy") if a in info["supported"]]
        preset = "rec2" if "incy" in recommended else "rec"
        apps, conf = current.copy(), info["conf"]
        if action and draft:
            apps_key = draft.get("apps_key", "")
        nav = back("hub:apps:" + apps_key if apps_key else f"hub:open:{key}:{short}")
        callback = f"hub:wgset:{key}:{short}:"
        if action:
            if not draft or draft["origin"] != origin:
                raise ValueError("Выдача изменилась. Откройте настройки заново.")
            apps, conf = draft["apps"], draft["conf"]
            if action == "save":
                value = ref + ":" + ",".join(apps) + (":on" if conf else ":off")
                if "incy" in info["supported"]:
                    value += ":v2"
                plan = await self.call("wg-policy", key, value)
                apply = await confirmation(state, "wg-policy", key, value, plan["confirm"])
                text = (heading("📱", "Применить настройки выдачи?", row["name"]) + "\n\n"
                        f"Приложения: {app_names(apps)}\n.conf и QR: {'разрешены' if conf else 'запрещены'}\n"
                        f"По действующей странице: {app_names(plan['before'])} → {app_names(plan['after'])}.\n"
                        "Адрес страницы сохраняется. Ранее скачанные ключи продолжают работать.")
                if plan.get("follows_card"):
                    text += "\n\n⚠️ Новые права получат все, у кого есть ссылка на страницу клиента."
                elif card.get("shared") and "incy" in apps and "incy" not in plan["after"]:
                    text += "\n\nДля INCY по прежней ссылке выберите «Выдать доступ → Ссылка и QR-код → Применить настройки клиента»."
                if "incy" in apps and "incy" not in current:
                    text += "\nПодписка INCY содержит ключ подключения."
                if plan["before"] and not plan["after"]:
                    text += "\n\n⚠️ Этот профиль больше не будет доступен по действующей ссылке."
                if apps_key:
                    await state.update_data(page_wg=apps_key)
                previous = "app" if apps_key else "wg"
                origin_tag = apps_key[len(key):]
                return await self.show(c, text, kb([[("Подтвердить", apply)],
                                                    back(f"hub:{previous}:{key}:{short}" + origin_tag)]))
            if action == preset and recommended:
                apps, conf = recommended, False
            elif action == "conf":
                conf = not conf
            elif action in info["supported"]:
                apps = [a for a in WG_CLIENT_APPS if (a in apps) != (a == action)]
            else:
                raise ValueError("Выберите доступное приложение")
        text = (heading("📱", "Выбор приложений для клиента", row["name"]) + f"\n\n{html.escape(row['label'])}\n"
                f"Сохранено · {app_names(current)} · .conf и QR {'разрешены' if info['conf'] else 'запрещены'}\n"
                f"По действующей ссылке · {app_names(info['published'])}.\n"
                "Ограничения действуют на странице и в /my.")
        rows = [[(("✅ " if a in apps else "▫️ ") + label, callback + a)]
                for a, label in WG_CLIENT_APPS.items() if a in info["supported"]]
        if rows:
            if recommended and (apps, conf) != (recommended, False):
                title = " и ".join(WG_CLIENT_APPS[a] for a in recommended)
                rows.insert(0, [("Рекомендуемые · " + title, callback + preset)])
                text += "\nНабор «Рекомендуемые» снимет остальные отметки, включая скачивание."
            if "incy" in info["supported"]:
                text += "\nINCY получает ключ по подписке даже без .conf. Для AmneziaWG нужен файл .conf."
            rows.append([(("✅ " if conf else "▫️ ") + "Скачивание .conf и QR", callback + "conf")])
            if not conf and not {"amnezia", "incy"}.intersection(apps):
                text += "\nПолучение этого профиля со страницы закрыто."
            if (apps, conf) != (current, info["conf"]):
                text += "\nГалочками отмечен новый выбор. После сохранения потребуется подтверждение."
                rows.append([("Сохранить", callback + "save")])
            await state.update_data(wg_draft=dict(origin=origin, apps=apps, conf=conf, apps_key=apps_key))
        else:
            text += "\nУ этого профиля нет готовых файлов для выдачи."
        return await self.show(c, text, kb(rows + [nav]))

    async def deliver(self, message, key, result):
        # Older CLI versions returned just the URL.
        name = result.get("name") or (await bot_jobs.shared_read(self.call, "show", key))["name"]
        await vless_delivery.send_result(message, "page", "Страница подключения · " + name[:180], result, "url")
        await vless_delivery.finish_delivery(message, self.home)

    async def card_action(self, c, state, op, key, arg, options):
        revision, _, origin = arg.partition(":")
        shared = options["shared"]
        keep = op == "psync"
        if (options.get("proxy_unavailable") or (origin not in ("give", "tg", "") and not (keep and origin == "preview"))
                or revision != options["selection_revision"]
                or not options["card_ready"] or shared != (op != "pnew")
                or (keep and not options["needs_sync"])):
            raise ValueError(STALE_PAGE)
        plan = await self.call("share", key, "card")
        if plan["replacing"] != shared or (keep and not plan.get("keep_confirm")):
            raise ValueError(STALE_PAGE)
        if keep:
            await state.update_data(page_update=key, page_origin=origin)
        return await self.review(c, state, "share-keep" if keep else "share", key, "card", plan,
                                 update=op, previous=preview_back(key, origin))

    async def router_menu(self, c, state, data, op, key, arg):
        card = await bot_jobs.shared_read(self.call, "show", key)
        if card.get("router_disabled") or not card.get("router_capable"):
            return await self.applications(c, key + ":card", DISABLED_PROFILE)
        policy = await self.call("router-policy", key)
        items = policy["router_options"]
        if op == "routers":
            origin, _ = application_origin(arg)
            if origin != "card":
                raise ValueError(STALE_PAGE)
            draft = dict(key=key, policy=policy, apps_key=key + ":" + arg, until=time.monotonic()+120,
                         enabled=policy["router_files"], selected=list(policy["router_selected"]), page=0)
        else:
            nonce, _, value = arg.partition(":")
            draft = data.get("router_draft")
            if (not draft or draft["key"] != key or draft["nonce"] != nonce
                    or draft["policy"] != policy or draft["until"] < time.monotonic()):
                raise ValueError("Настройки изменились. Откройте «Роутер» заново.")
            if op == "rtoggle":
                if value == "files":
                    draft["enabled"] = not draft["enabled"]
                    draft["page"] = 0
                elif not draft["enabled"] or value not in items:
                    raise ValueError(STALE_PAGE)
                elif value in draft["selected"]:
                    draft["selected"].remove(value)
                else:
                    draft["selected"].append(value)
            elif op == "rmore":
                draft["page"] = int(value)
        enabled, selected = draft["enabled"], draft["selected"]
        changed = (enabled != policy["router_files"]
                   or (enabled and set(selected) != set(policy["router_selected"])))
        if op == "rsave":
            if not changed:
                raise ValueError(STALE_PAGE)
            return await self.router_review(c, state, draft)
        pages = max(1, (len(items) + PAGE_SIZE - 1) // PAGE_SIZE)
        page = draft["page"] = max(0, min(draft["page"], pages-1))
        draft["nonce"] = secrets.token_hex(4)
        target = key + ":" + draft["nonce"]
        text = ("<b>Роутер</b>\n\nРазрешить выдачу совместимых профилей через «Платформа → Роутер»? "
                "Обычные .conf и .ovpn настраиваются отдельно.")
        rows = [[(("✅ " if enabled else "▫️ ") + "Файлы для роутеров", f"hub:rtoggle:{target}:files")]]
        if enabled and items:
            text += "\n\n<b>Отдельные ключи устройств</b>\nДоступны только отмеченные ключи."
            start = page * PAGE_SIZE
            for token, label in list(items.items())[start:start + PAGE_SIZE]:
                rows.append([(("☑ " if token in selected else "☐ ") + label, f"hub:rtoggle:{target}:{token}")])
            if pages > 1:
                rows.append([("⬅️", f"hub:rmore:{target}:{(page-1)%pages}"),
                             (f"{page+1}/{pages}", f"hub:rmore:{target}:{page}"),
                             ("➡️", f"hub:rmore:{target}:{(page+1)%pages}")])
        if changed:
            rows.append([("Сохранить", "hub:rsave:" + target)])
        await state.update_data(router_draft=draft)
        return await self.show(c, text, kb(rows + [back("hub:apps:" + draft["apps_key"])]))

    async def router_review(self, c, state, draft):
        key = draft["key"]
        selected = draft["selected"]
        arg = ("on" + (":" + ",".join(selected) if selected else "")) if draft["enabled"] else "off"
        plan = await self.call("router-policy", key, arg)
        lines = ["<b>Изменить выдачу для роутеров?</b>", "",
                 "Файлы для роутеров · " + ("разрешены" if plan["router_files"] else "запрещены")]
        if plan["labels"]:
            lines.append("Отдельные ключи устройств")
            lines.extend(html.escape(label) for label in plan["labels"])
        else:
            lines.append("Отдельные ключи устройств не выдаются.")
        if plan["shared"]:
            if plan["follows_card"]:
                lines.append("\n⚠️ Новые права получат все, у кого есть ссылка на страницу клиента.")
            else:
                lines.append("\nОграничения вступят в силу сразу. Новые ключи появятся по прежней ссылке "
                             "после синхронизации страницы с карточкой.")
        lines.append("\nОбычные .conf и .ovpn останутся доступны по прежним правилам. Ключи устройств не отзываются.")
        await state.update_data(router_draft=draft, router_apps=draft["apps_key"])
        apply = await confirmation(state, "router-policy", key, arg, plan["confirm"])
        previous = f"hub:rmore:{key}:{draft['nonce']}:{draft['page']}"
        return await self.show(c, "\n".join(lines), kb([[("Подтвердить", apply)], back(previous)]))

    async def menu(self, c, state, data, op, key, arg):
        editing = op in ("toggle", "more", "issue", "awgapps")
        via_give = data.get("share_parent") == key if editing else arg == "give"
        parent = "tg" if arg == "tg" and op in ("sharing", "unshare") else "give" if via_give else ""
        suffix = ":" + parent if parent else ""
        page_target = "hub:sharing:" + key + suffix
        nav = back(("hub:give:" if via_give else "hub:card:") + key)
        if op == "apps":
            return await self.applications(c, key + (":" + arg if arg else ""), state=state)
        if op in ROUTER_ACTIONS:
            return await self.router_menu(c, state, data, op, key, arg)
        if op == "link":
            result = await self.call("link", key)
            return await self.deliver(c.message, key, result)
        if op == "unshare":
            return await self.plan(c, state, op, key, "", previous=page_target)
        options = await bot_jobs.shared_read(self.call, "options", key)
        modern = options.get("retain_grants")
        if op in CARD_ACTIONS:
            if not options.get("card_page"):
                raise ValueError(STALE_PAGE)
            return await self.card_action(c, state, op, key, arg, options)
        # A saved post-approval draft must not reopen a second rights editor.
        if options.get("card_page") and op != "incy":
            return await self.show(c, *card_page_menu(options, key, parent))
        if op in ("syncapps", "incy", "onlyawg", "onlyamnezia"):
            revision, _, origin = arg.partition(":")
            # Older AWG and sync shortcuts existed only in the applications list.
            if not origin and op != "incy":
                origin = "p0"
            previous = preview_back(key, origin)
            selected = options.get("selected", [])
            if op == "syncapps":
                allowed, suffix = options.get("sync_apps"), ":both"
                selected = options.get("sync_selection", selected)
            elif op == "incy":
                allowed, suffix = can_enable_incy(options), ":incy"
            else:
                app = op.removeprefix("only")
                allowed, suffix = app in options.get("restrict_apps", ()), ":only-" + app
            if not modern or not allowed or not selected or revision != options["selection_revision"]:
                raise ValueError("Настройки изменились. Откройте страницу заново.")
            value = ",".join(selected) + suffix
            plan = await self.call("share", key, value)
            if not plan.get("keep_confirm") or (op == "incy" and (
                    not can_enable_incy(plan) or not isinstance(plan["enable_incy"], list))):
                raise ValueError("Проверьте права прежней ссылки заново.")
            await state.update_data(page_update=key, page_origin=origin)
            return await self.review(c, state, "share-keep", key, value, plan, update=op, previous=previous)
        if op == "sharing" and modern:
            # Only older cards open sharing directly and need a profile editor here.
            on_card = (via_give or arg == "card") and options.get("configurable")
            text = heading("🔗", "Страница подключения", options["client"])
            rows = []
            if options.get("delivery_note"):
                text += "\n\n" + html.escape(options["delivery_note"])
            if options["summary"]:
                prefix = options["client"] + " · "
                text += "\n\n<b>Что видит клиент</b>\n" + "\n".join(
                    html.escape(label.removeprefix(prefix)) for label in options["summary"])
                if options.get("incy_hint"):
                    text += "\n\n" + html.escape(options["incy_hint"])
                rows.append([("Отправить ссылку и QR", "hub:link:" + key)])
            elif options["shared"]:
                text += "\n\n" + html.escape(options.get("blocked_reason", "На странице пока нет доступных подключений."))
            else:
                text += "\n\nВыберите подключения, которые получит клиент по одной ссылке."
            if on_card and can_enable_incy(options):
                text += f"\nВ «Подключениях» откройте приложения и выберите «{ADD_AWG_INCY}»."
            elif can_enable_incy(options):
                origin = ":give" if arg == "give" else ""
                rows.append([(ADD_AWG_INCY, f"hub:incy:{key}:" + options["selection_revision"] + origin)])
            elif options.get("sync_apps"):
                text += "\n\nПриложений по ссылке меньше, чем в профилях. Проверьте приложения в «Подключениях»."
            if options["options"]:
                rows.append([("Изменить подключения" if options["shared"] else "Создать страницу", "hub:choose:" + key + suffix)])
            else:
                text += "\nПроверьте разрешённые приложения, сроки и наличие ключей."
            if options.get("configurable") and not on_card:
                rows.append([("📱 Приложения", "hub:apps:" + key + suffix)])
            if options["shared"]:
                rows.append([("Отозвать общую ссылку", "hub:unshare:" + key + suffix)])
            return await self.show(c, text, kb(rows + [nav]))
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
                text += incy_hint(options, options.get("selected", ()))
                rows.append([("Отправить ссылку и QR", "hub:link:" + key)])
            if options["options"]:
                rows.append([("Выбрать протоколы для страницы", "hub:choose:" + key)])
            rows.append([("Отозвать общую ссылку", "hub:unshare:" + key)])
            return await self.show(c, text, kb(rows + [nav]))
        if options["shared"] or modern:
            nav = back(page_target)
        items = options["options"]
        if not items:
            return await self.show(c, "Нет доступных файлов. Проверьте срок, ключи и наличие готовых конфигураций.", kb([nav]))
        selected = page_selection(options, data.get("suggested", ()))
        page = 0
        apps = "both" if modern else options.get("awg_apps", "both")
        if editing:
            saved = data.get("share_selection")
            if not saved or saved[0] != key:
                raise ValueError("Откройте выбор профилей заново")
            selected, page = list(saved[1]), saved[2]
            if len(saved) > 3:
                apps = saved[3]
            if (any(k not in items for k in selected)
                    or data.get("share_revision") != options.get("selection_revision")):
                raise ValueError("Профили изменились. Проверьте выбор заново.")
            if op == "issue":
                choice = ",".join(selected)
                if modern:
                    choice += ":retain"
                elif apps != "both" and set(selected).intersection(options.get("awg_options", [])):
                    choice += ":" + apps
                await state.update_data(share_selection=saved, share_revision=data.get("share_revision"),
                                        share_parent=key if via_give else "")
                return await self.plan(c, state, "share", key, choice, previous=f"hub:more:{key}:{page}")
            if op == "more":
                page = int(arg)
            elif op == "awgapps":
                if modern or arg not in AWG_PAGE_APPS:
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
            ask_app = not modern and bool(common) and any(len(rule) > 1 for rule in rules)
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
        await state.update_data(share_selection=(key, selected, page, apps),
                                share_parent=key if via_give else "",
                                share_revision=options.get("selection_revision"))
        text = "<b>Какие подключения показать?</b>"
        if options.get("vless_groups"):
            text += "\nVLESS · один вариант на профиль."
        if options.get("awg_options"):
            text += "\nAWG · каждый режим требует своего готового профиля."
        if options["shared"] and "selected" in options:
            text += "\nИзменения вступят в силу после подтверждения."
        if ask_app:
            text += "\nПриложения AWG для этой ссылки"
            if apps == "amnezia":
                text += "\nТолько AmneziaVPN · файлы .conf и копии AWG для роутера по этой ссылке будут скрыты."
        elif awg and not modern:
            text += "\nПриложения AWG · " + app_names(sorted(set().union(*rules))) + " (по настройкам профилей)"
        if modern and options.get("hidden"):
            text += "\n⚠️ Недоступные подключения не отмечены и будут исключены при сохранении."
        if modern and selected == options["selected"] and options.get("incy_hint"):
            text += "\n\n" + html.escape(options["incy_hint"])
        else:
            text += incy_hint(options, selected, apps)
        return await self.show(c, text, kb(rows + [nav]))

    async def plan(self, c, state, op, key, arg, *, previous=None):
        plan = await self.call(op, key, arg)
        if op == "share" and plan.get("keep_confirm"):
            nonce = secrets.token_hex(8)
            await state.update_data(share_address=(nonce, time.monotonic() + 120, key, arg, plan))
            return await self.show(c, "<b>Как выдать выбранные подключения?</b>\n\n"
                "Новая ссылка закроет прежнюю страницу. Отправьте новый адрес клиенту.\n\n"
                "Если сохранить ссылку, все, у кого она есть, увидят выбранные подключения.",
                kb([[("🔗 Сохранить прежнюю ссылку", f"hub:address:{nonce}:keep")],
                    [("🔄 Создать новую ссылку", f"hub:address:{nonce}:new")],
                    back(previous or "hub:sharing:" + key)]))
        return await self.review(c, state, op, key, arg, plan, previous=previous)

    async def address(self, c, state, draft, nonce, choice):
        if not draft or draft[0] != nonce or draft[1] < time.monotonic() or choice not in ("new", "keep"):
            raise ValueError("Выбор устарел. Откройте страницу клиента заново.")
        _, _, key, arg, plan = draft
        data = await state.get_data()
        await state.clear()
        previous = None
        if data.get("share_selection") and data["share_selection"][0] == key:
            await state.update_data(share_selection=data["share_selection"], share_revision=data.get("share_revision"),
                                    share_parent=data.get("share_parent", ""))
            previous = "hub:issue:" + key
        op = "share-keep" if choice == "keep" else "share"
        return await self.review(c, state, op, key, arg, plan, previous=previous)

    async def review(self, c, state, op, key, arg, plan, *, update="", previous=None):
        keep = op == "share-keep"
        title = {"share": "Создать новую ссылку?" if plan["replacing"] else "Создать общую страницу?",
                 "share-keep": "Сохранить прежнюю ссылку?", "unshare": "Отозвать общую ссылку?"}
        if update in CARD_ACTIONS:
            title[op] = {"pnew": "Создать страницу?", "psync": "Применить настройки клиента?",
                         "preplace": "Заменить ссылку?"}[update]
        elif update:
            title[op] = ADD_AWG_INCY + "?" if update == "incy" else "Обновить права прежней ссылки?"
        if update.startswith("only"):
            title[op] = "Ограничить приложения AWG по ссылке?"
        lines = ["<b>" + title[op] + "</b>"]
        lines.extend(html.escape(label) for label in plan.get("summary", plan.get("labels", ())))
        if plan.get("legacy_proxy"):
            lines.append("Прокси для Telegram останется на прежней странице." if keep else
                         "Прокси для Telegram по новому адресу доступен не будет.")
        if op != "unshare":
            if plan.get("incy_hint"):
                lines.append("\n" + html.escape(plan["incy_hint"]))
            if update == "incy":
                lines.append("\nВ подписку INCY войдут профили AWG")
                lines.extend(html.escape(s) for s in plan["enable_incy"])
                lines.append("Подписка содержит ключи подключения. Права на AmneziaWG, .conf, QR и файлы для роутеров "
                             "на странице и в /my не изменятся.")
            elif update == "syncapps":
                lines.append("\nОткроются все приложения, разрешённые в профилях. Ссылки на отдельные файлы могут измениться.")
            if plan.get("awg_apps") and "summary" not in plan:
                label = AWG_PAGE_APPS[plan["awg_apps"]]
                if plan.get("profile_rules") and plan["awg_apps"] == "both":
                    label = "по настройкам профилей"
                lines.append("Приложения AWG · " + label)
            if update in CARD_ACTIONS:
                if keep:
                    lines.append("\n⚠️ Адрес сохранится. Страница синхронизируется с карточкой. "
                                 "Все, у кого есть прежняя ссылка, получат перечисленные подключения и приложения. "
                                 "Их доступ может расшириться.")
                elif plan["replacing"]:
                    lines.append("\n⚠️ Новая страница получит права из карточки. Она может открыть больше подключений "
                                 "и приложений, чем прежняя. Передайте новый адрес клиенту.")
                else:
                    lines.append("\nВсе получатели ссылки увидят эти подключения и приложения.")
            elif update.startswith("only"):
                lines.append("\nИзменится только выдача AWG по этой ссылке. Адрес и настройки профилей сохранятся. "
                             "Старые ссылки на изменённые файлы перестанут работать.")
            elif update:
                lines.append("\n⚠️ Адрес сохранится. Расширенный доступ получат все, у кого есть ссылка.")
            elif keep:
                lines.append("\n⚠️ Все, у кого есть прежняя ссылка, получат эти подключения. "
                             "Ссылки на файлы исключённых профилей перестанут работать.")
            else:
                lines.append("\nКаждый владелец ссылки получит выбранные подключения.")
            if plan["description"]:
                lines.append("На странице также появится описание\n" + html.escape(plan["description"]))
        if plan["replacing"] and not keep:
            lines.append("Прежняя общая страница и её ссылки на файлы WG, AWG и OpenVPN перестанут открываться.")
        if not update or update in CARD_ACTIONS:
            lines.append("Ранее полученные ключи, файлы, отдельные страницы и подписки VLESS останутся действительными.")
        apply = await confirmation(state, op, key, arg, plan["keep_confirm" if keep else "confirm"])
        return await self.show(c, "\n".join(lines), kb([
            [("Подтвердить в течение 2 минут", apply)], back(previous or "hub:sharing:" + key)]))
