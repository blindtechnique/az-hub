"""Client-card navigation after private-chat authentication and callback acknowledgement."""
from collections.abc import Callable
from dataclasses import dataclass
import html
import re
from typing import Any

import bot_admins
import bot_jobs
from bot_keyboard import back, kb
from client_card import NAME_RE, card_section, hub_profile, portal_enabled
import client_confirm
import client_connections
import client_devices
import client_groups
import client_limits
import client_list
import client_routes
from client_routes import Handler
import client_sharing
import registry_reader


def move_owner(event: Any, owner: int | None, private_admin: Callable[[Any], bool]) -> bool:
    return bool(owner and registry_reader.isolated() and private_admin(event)
                and owner == event.from_user.id == bot_admins.request_actor())


async def move_preview(uid: int) -> tuple[str, Any]:
    """Only the live console can offer one specific operation to the owner."""
    buttons = [back("clients:list")]
    try:
        result = await registry_reader.move(uid, "pending", "")
    except (ValueError, OSError):
        text = "Нет доступного плана. Проверьте сеанс в консоли."
    else:
        text = html.escape("\n".join(result["lines"]))
        callback = f"hub:move:{result['key']}:{result['ticket']}"
        buttons.insert(0, [("Подтвердить · " + result["button"], callback)])
    return "↔️ <b>Перенос между VPS</b>\n\n" + text, kb(buttons)


@dataclass(frozen=True)
class CardMenu:
    hub_call: Handler
    component_call: Handler
    show: Handler
    show_client_card: Handler
    hub_card: Handler
    menu_list: Handler
    card_presence: Handler
    profile_info: Handler
    vl_menu: Handler
    private_admin: Callable[[Any], bool]
    manager: Callable[[int], bool]
    mt_card_available: Callable[[], bool]
    page_enabled: Callable[[], bool]
    creation_flow: Callable[[], Any]
    sharing_panel: Callable[[], Any]
    admin_panel: Callable[[], Any]
    input_state: Any
    owner: int | None = None

    async def move_panel(self, c: Any, key: str, ticket: str) -> Any:
        # Old card and list buttons must not issue a ticket for a newer offer.
        if not re.fullmatch(r"[a-f0-9]{20}", key) or not re.fullmatch(r"[a-f0-9]{24}", ticket):
            raise ValueError("Откройте план переноса заново.")
        try:
            result = await registry_reader.move(c.from_user.id, key, ticket)
        except (ValueError, OSError):
            text = "Подтверждение недоступно. Проверьте результат в консоли через <code>az-hub --move-vps</code>."
        else:
            text = html.escape(result["message"])
        return await self.show(c, "↔️ <b>Перенос между VPS</b>\n\n" + text, kb([back("clients:list")]))

    async def handle(self, c: Any, state: Any, action: str) -> Any:
        op, _, rest = action.partition(":")
        key, _, arg = rest.partition(":")
        if op == "move":
            if not move_owner(c, self.owner, self.private_admin):
                return
            return await self.move_panel(c, key, arg)
        if op == "mtp":
            if (not self.private_admin(c) or not registry_reader.isolated() or not self.manager(c.from_user.id)
                    or bot_admins.request_actor() != c.from_user.id):
                return
            if not self.mt_card_available():
                await state.clear()
                return await self.show(c, "MTProxyL недоступен.", kb([back("clients:menu")]))
            import mt_card
            return await mt_card.menu(c, state, key, arg, call=self.component_call, show=self.show, manager=self.manager)
        data = await state.get_data()
        if op == "tpl":
            # A stale template button must not clear a newer draft or approval.
            return await self.creation_flow().menu(c, state, op, key, arg, data)
        if op == "tg" and arg.startswith("id-bind:") and data.get("telegram_confirm") != key + ":" + arg:
            raise ValueError("Подтверждение устарело. Откройте Telegram в карточке заново.")
        if "page_offer" in data and op in ("address", "apply", "toggle", "more", "issue", "awgapps"):
            # A pre-upgrade request draft was scoped to one profile and one account.
            raise ValueError("Подтверждение устарело. Откройте карточку заново.")
        if op == "address":
            return await self.sharing_panel().address(c, state, data.get("share_address"), key, arg)
        if op == "client-delete":
            return await self.show(c, *await client_groups.delete_menu(key, arg, state, self.hub_call, self.component_call))
        if op == "apps" and arg == "direct":
            return await self.handle(c, state, "matrix:" + key)
        if op in ("matrix", "modes"):
            card = await self.hub_call("show", key)
            if op == "matrix" or card.get("connections"):
                # Old global mode keyboards may outlive per-protocol exceptions.
                return await client_connections.menu(
                    c, state, key, arg if op == "matrix" else "", card, data.get("matrix"),
                    call=self.hub_call, show=self.show, add=self.creation_flow().attach_menu,
                    mtproxyl=self.mt_card_available())
            await state.clear()
            return await self.show(c, *await client_limits.menu(
                op, key, arg, card, state=state, input_state=self.input_state, call=self.hub_call))
        if op == "apply":
            return await self.apply(c, state, key, arg, data)
        await state.clear()
        if op in ("page", "search", "pick"):
            text, markup = await client_list.menu(
                op, key, arg, message=c.message, state=state, input_state=self.input_state, call=self.menu_list)
            return await self.show(c, text, markup)
        if op == "card":
            return await self.show_client_card(c, key)
        if op == "preview" and self.private_admin(c):
            card = await self.hub_call("show", key)
            page = await self.hub_call("options", key, "preview") if card.get("shared") else {}
            portal = ["Клиентское меню выключено."]
            if portal_enabled():
                import client_portal
                portal = await client_portal.visible_delivery(c, self.admin_panel(), key)
            return await self.show(c, *client_sharing.visible_delivery(card, page, portal, arg))
        if op in ("give", "extra", "limits"):
            card = await self.hub_call("show", key)
            text, rows = card_section(card, op, page_available=self.page_enabled(), mtproxyl=self.mt_card_available())
            if op == "extra" and registry_reader.isolated() and self.manager(c.from_user.id):
                rows.insert(1, [("📋 История изменений", "admins:history:0:" + key)])
            return await self.show(c, text, kb(rows))
        if op == "tg" and registry_reader.isolated():
            import client_portal
            return await client_portal.admin_card(c, key, arg, self.admin_panel(), state=state, input_state=self.input_state)
        if op in ("protocols", "stats"):
            view = "give-files" if op == "protocols" and arg == "give" else op
            if registry_reader.enabled():
                text, rows = await registry_reader.card(key, page_available=self.page_enabled(), view=view)
                return await self.show(c, text, kb(rows))
            card = await bot_jobs.shared_read(self.hub_call, "show", key)
            return await self.show(c, *await self.hub_card(card, view=view))
        if op in client_sharing.PAGE_ACTIONS:
            if op == "app":
                return await self.sharing_panel().open_application(c, state, key, arg)
            return await self.sharing_panel().menu(c, state, data, op, key, arg)
        if op in client_sharing.WG_ACTIONS:
            return await self.sharing_panel().wg_menu(c, state, key, arg, data.get("wg_draft"))
        if op in ("new", "attach", "begin", "create", "dissue"):
            return await self.creation_flow().menu(c, state, op, key, arg, data)
        return await self.details(c, state, op, key, arg)

    async def apply(self, c: Any, state: Any, token: str, suffix: str, data: dict[str, Any]) -> Any:
        pending = data.get("hub_pending")
        if not pending or pending[0] != token or suffix:
            raise ValueError(client_confirm.STALE)
        actor = getattr(getattr(c, "from_user", None), "id", None)
        await client_confirm.claim_confirmation(state, pending, actor=actor)
        if pending[2] == "client-delete":
            text = await client_groups.apply_delete(pending, self.hub_call, self.component_call)
            return await self.show(c, text, kb([[("👥 К списку клиентов", "clients:list")]]))
        saved = await self.hub_call(*pending[2:])
        if pending[2] == "router-policy" and data.get("router_apps", "").partition(":")[0] == pending[3]:
            return await self.sharing_panel().applications(c, data["router_apps"], "✅ Настройки роутера сохранены.")
        if pending[2] == "wg-policy" and data.get("page_wg", "").partition(":")[0] == pending[3]:
            if data["page_wg"] == pending[3] + ":direct":
                return await self.handle(c, state, "matrix:" + pending[3])
            return await self.sharing_panel().applications(c, data["page_wg"], "✅ Изменения сохранены.")
        if pending[2] == "share-keep" and data.get("page_update") == pending[3]:
            origin = data.get("page_origin", "c0" if data.get("page_from_apps") else "")
            target = client_sharing.preview_back(pending[3], origin)
            if target.startswith("hub:preview:"):
                return await self.handle(c, state, "preview:" + pending[3])
            if target.startswith("hub:apps:"):
                return await self.sharing_panel().applications(c, target.removeprefix("hub:apps:"), "✅ Изменения сохранены.")
            return await self.sharing_panel().menu(c, state, {}, "sharing", pending[3], origin)
        if saved.get("url"):
            return await self.sharing_panel().deliver(c.message, pending[3], saved)
        key = saved["id"]
        op, arg = client_routes.after_save(saved, pending)
        if op == "matrix":
            return await client_connections.menu(c, state, key, "", await self.hub_call("show", key), None,
                                                 call=self.hub_call, show=self.show, add=self.creation_flow().attach_menu,
                                                 mtproxyl=self.mt_card_available(), saved=True)
        if op == "card" and registry_reader.isolated():
            return await self.show_client_card(c, key)
        return await self.details(c, state, op, key, arg)

    async def details(self, c: Any, state: Any, op: str, key: str, arg: str) -> Any:
        if op in client_groups.ACTIONS:
            return await self.show(c, *await client_groups.menu(
                op, key, arg, state=state, input_state=self.input_state, call=self.hub_call))
        if op in ("devices", "phone") and registry_reader.enabled():
            card = await registry_reader.snapshot("show", key)
            return await self.show(c, *await client_devices.menu(
                op, arg, card, state=state, input_state=self.input_state, call=self.hub_call,
                presence=registry_reader.device_presence))
        card = await bot_jobs.shared_read(self.hub_call, "show", key)
        if op in ("access", "budget", "modes", "speed"):
            return await self.show(c, *await client_limits.menu(
                op, key, arg, card, state=state, input_state=self.input_state, call=self.hub_call))
        if op in client_devices.MENU_OPS:
            return await self.show(c, *await client_devices.menu(
                op, arg, card, state=state, input_state=self.input_state, call=self.hub_call, presence=self.card_presence))
        if op in client_routes.PROFILES:
            return await client_routes.profile(c, state, op, key, arg, card, isolated=registry_reader.isolated(),
                                               name_re=NAME_RE, label=hub_profile, vl_menu=self.vl_menu,
                                               profile_info=self.profile_info, show=self.show)
        return await self.show_client_card(c, key, card=card)
