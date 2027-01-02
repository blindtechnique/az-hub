"""Client keyboard routing and access checks, including old inline buttons."""
from collections.abc import Awaitable, Callable, Sequence
import html
import re
from typing import Any

from backup_restore import CHAT_COPIES
from bot_keyboard import back, kb
import client_sharing
import legacy_clients
import vless_settings

PROFILES = frozenset(("open", "dopen", "info", "dinfo", "files", "dfiles"))
LEGACY_PROFILE = ("cli:", "clinfo:", "cldl:", "clmob:", "clkn:", "clkv:", "clrt:", "clrv:")
REGISTRY_ACTIONS = LEGACY_PROFILE + ("cldel:", "clconfirm:", "vanilla:", "ovpn:", "ovpndays:",
                                     "temp:", "temptype:", "tempod:")
Handler = Callable[..., Awaitable[Any]]


def requires_manager(data: str) -> bool:
    # Old keyboards remain clickable after demotion or a restart.
    if data.startswith("dx:"):
        return data in ("dx:begin:repair", "dx:reserve") or data.startswith(("dx:ip:", "dx:vps:", "dx:ops")) or ":preview" in data or data.endswith(":apply")
    if data.startswith("archive:"):
        return not data.startswith("archive:key") and data != "archive:save" and data not in CHAT_COPIES
    if data.startswith("azcfg:"):
        return data not in {"azcfg:menu", "azcfg:doall"} and not data.startswith(
            ("azcfg:edit:", "azcfg:add:", "azcfg:clear:", "azcfg:confirm:"))
    if data.startswith("vl:"):
        return data.split(":", 2)[1] in vless_settings.ACTIONS
    if data.startswith("component:"):
        return data != "component:list"
    return data.startswith(("hub:move:", "hub:mtp:", "upd:", "updawg:", "style:", "geo:", "admins:", "obf:", "reconf:",
                            "reconf3:", "parallel31:", "restore:", "schedule:vps", "schedule:report"))


def late_navigation(data: str) -> bool:
    # Only reopen read-only views. Never replay a confirmation, export or change.
    return (data in {"menu:main", "menu:settings", "menu:reports", "menu:service", "clients:menu", "clients:list", "component:list", "azcfg:menu", "vl:menu"}
            or data.startswith(("hub:card:", "hub:protocols:", "hub:stats:", "hub:page:", "azcfg:edit:",
                                "vl:user:", "vl:download:", "vl:files:", "vl:page:")))


def recovery_parent(action: str) -> str:
    """On a failed page preview, go back to a fresh read of that page."""
    op, _, rest = action.partition(":")
    if op in client_sharing.CARD_ACTIONS:
        matched = re.fullmatch(r"([a-f0-9]{20}):[a-f0-9]{20}(?::(give|tg|preview))?", rest)
        if matched:
            return client_sharing.preview_back(matched[1], matched[2] or "")
    return "menu:main"


def recovery_actions(action: str) -> list[list[tuple[str, str]]]:
    """Retry reads only. Keep the origin, not a stale edit, approval or export."""
    op, _, rest = action.partition(":")
    key, _, arg = rest.partition(":")
    if op == "page":
        return [[("🔄 Повторить", "clients:list" if key == "back" else "clients:menu")]]
    rows = []
    if re.fullmatch(r"[a-f0-9]{20}", key):
        retry = {
            "card", "protocols", "stats", "sharing", "devices", "tg", "matrix", "give", "extra", "apps", "limits", "preview",
        }
        if op in retry:
            suffix = ""
            if ((op == "protocols" and arg == "give") or (op == "sharing" and arg in ("give", "tg"))
                    or (op == "devices" and re.fullmatch(r"[0-9]{1,5}", arg))
                    or (op == "apps" and re.fullmatch(r"(?:give|card)(?::[0-9]{1,5})?", arg))):
                suffix = ":" + arg
            rows.append([("🔄 Повторить", f"hub:{op}:{key}{suffix}")])
        if op != "card" and (op in retry or op in client_sharing.PAGE_ACTIONS or op in PROFILES
                             or op in ("merge", "split", "detach", "forget", "client-delete", "phone")):
            rows.append([("👤 К карточке", "hub:card:" + key)])
    rows.append([("👥 Клиенты", "clients:list")])
    return rows


def registry_action(data: str) -> str:
    if data.startswith("hub:"):
        return data[4:]
    if data == "clients:list":
        return "page:back"
    if data.startswith(("clients:list:", "legacy:list:")):
        return "page:" + str(legacy_clients.page_number(data))
    return "page:"


def standalone_action(data: str, registry: Callable[[], bool]) -> bool:
    return data in ("menu:main", "info:server", "doctor:run") or (data.startswith(REGISTRY_ACTIONS) and registry())


def after_save(saved: dict[str, Any], pending: Sequence[Any]) -> tuple[str, str]:
    if pending[2] == "device-limit":
        return "card", ""
    if "device" in saved:
        arg = saved["device"]
        return ("phone" if arg else "devices"), arg
    if "wg_ref" in saved:
        return "open", saved["wg_ref"][:20]
    if pending[2] in ("describe", "publish", "hide"):
        return "edit", ""
    if pending[2] == "access" and pending[4].startswith("mode-"):
        return "modes", ""
    if pending[2] == "access" and pending[4].startswith("matrix:"):
        return "matrix", ""
    return "card", ""


async def profile(c: Any, state: Any, op: str, key: str, arg: str, card: dict[str, Any], *,
                  isolated: bool, name_re: re.Pattern[str], label: Callable[[dict[str, Any]], str],
                  vl_menu: Handler, profile_info: Handler, show: Handler) -> Any:
    ref = arg.removesuffix(":give")
    from_give = ref != arg
    matches = [r for r in card["profiles"] if ref and r["ref"].startswith(ref)]
    if len(matches) != 1:
        raise ValueError("Профиль изменился")
    row = matches[0]
    name, svc = row["name"], row["service"]
    if not name or not name_re.fullmatch(name):
        raise ValueError("Для этого имени используйте прежний CLI")
    # The same profile can be opened from both Protocols and Devices.
    device = row.get("device") if op in ("dopen", "dinfo", "dfiles") else None
    target = f"hub:phone:{key}:{device}" if device else "hub:protocols:" + key
    if from_give and not device:
        target += ":give"
    # Device-only policies and older cards still need their per-profile editor.
    central = bool(card.get("connections")) and row in client_sharing.configurable_profiles(card)
    can_remove = not (from_give or row.get("device") or card.get("missing") or card.get("deleting"))
    if svc == "vless":
        if central or from_give or not can_remove:
            return await vl_menu(c, state, "user:" + name, parent=key, device=device,
                                 profile_apps=central, from_give=from_give, can_remove=can_remove)
        return await vl_menu(c, state, "user:" + name, parent=key, device=device)
    if svc == "ovpn" and row.get("certificate_record") != "V":
        return await show(c, "Архивная запись сертификата OpenVPN.", kb([back(target)]))
    prefix = "hub:d" if device else "hub:"
    detail = f"{prefix}info:{key}:{arg}"
    if op in ("info", "dinfo"):
        return await profile_info(c, svc, name, detail, f"{prefix}open:{key}:{arg}")
    text = html.escape(label(row))
    if svc == "vanilla" and not from_give:
        text += "\nAntiZapret создаёт WireGuard и AWG 1.5 вместе. Удаление затронет оба режима."
    delivery = [] if central or from_give else client_sharing.profile_buttons([(key, row)])
    mobile = row.get("version") in ("2.0", "3.1") and svc in legacy_clients.SVC_TAG
    keenetic = isolated and (row.get("router_mode") or svc == "ovpn" or mobile)
    if op in ("files", "dfiles"):
        return await show(c, "📥 <b>Скачать конфиг</b>\n" + text.split("\n", 1)[0],
                          legacy_clients.download_menu(svc, name, f"{prefix}open:{key}:{arg}",
                                                       mobile=mobile, keenetic=keenetic))
    download = f"{prefix}files:{key}:{arg}" if mobile or keenetic else None
    message = getattr(getattr(c, "message", None), "message_id", None)
    if isolated and message:
        await state.update_data(profile_back=dict(message=message, service=svc, name=name,
                                                  target=f"{prefix}open:{key}:{arg}"))
    return await show(c, text, legacy_clients.client_menu(
        svc, name, target=target, detail=detail, delivery=delivery, download=download,
        can_remove=can_remove))
