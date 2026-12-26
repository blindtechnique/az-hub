"""Confirmed profile and device operations for the unprivileged Telegram frontend."""
from contextlib import nullcontext
import json
from pathlib import Path
from typing import Any
import pwd
import re
import secrets
import socket
import sqlite3
import time
import sys

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import az_clients as hub
import az_identity
import az_templates
from az_template_issue import issue, locked, STOCK
from az_bot_limits import Authorize, Outcome, confirmed
from az_bot_reader import CODE, Payload, fields, serve_request, unique_fields


MAX_REQUEST = 2048
TEMPLATES = {"template-view", "template-save", "template-delete", "template-new"}
PRESETS = ("default", "testa", "testb", "testc")
DEVICES = {"device-add", "device-limit", "device-rename", "device-revoke", "device-hwid",
           "device-issue", "device-recover", "device-clean"}
PROFILES = {"profile-new", "profile-attach", "profile-delete"}
GROUPS = {"merge", "detach", "forget"}


def require(ok: object) -> None:
    if not ok:
        raise ValueError


def validate_device(op: str, arg: str) -> None:
    did, _, value = arg.partition(" ")
    if op not in ("device-add", "device-limit"):
        require(re.fullmatch("[0-9a-f]{12}", did))
    if op in ("device-add", "device-rename"):
        label = arg if op == "device-add" else value
        require(1 <= len(label.strip()) <= 48 and label.isprintable())
    elif op == "device-limit":
        require(re.fullmatch("[0-9]{1,3}", arg))
    elif op == "device-hwid":
        require(value in ("bind", "reset", "off"))
    elif op == "device-issue":
        parts = value.split(" ")
        require(len(parts) == 3 and parts[0] in hub.DEVICE_SERVICES)
        validate_options(*parts)
        require(parts[0] != "ovpn" or parts[1] == "3650")
    else:
        require(did == arg)


def validate_options(service: str, duration: str, preset: str) -> None:
    if service == "vless":
        require(preset == "default" and re.fullmatch("[0-9]{1,4}", duration))
    elif service == "ovpn":
        require(preset == "default" and duration in ("365", "1095", "3650"))
    elif service == "vanilla":
        require(preset == "default" and not duration)
    else:
        require(service in hub.DEVICE_SERVICES and preset in PRESETS)
        require(not duration or re.fullmatch("0|[1-9][0-9]{0,3}[mhd]", duration))


def arguments(op: str, arg: str) -> list[str]:
    parts = json.loads(arg)
    deleting = op == "profile-delete"
    require(type(parts) is list and len(parts) == (2 if deleting else 5) and all(type(v) is str for v in parts))
    name, svc = parts[:2]
    require(re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}", name))
    require(svc in (*STOCK, *hub.DEVICE_SERVICES))
    if not deleting:
        duration, preset, term = parts[2:]
        validate_options(svc, duration, preset)
        if op == "profile-new":
            require(duration == {"vless":"0", "ovpn":duration}.get(svc, ""))
            require(not term or re.fullmatch("1h|6h|[1-9][0-9]{0,3}", term))
            require(not term or svc != "ovpn" or duration == "3650")
        else:
            require(not term)
    return parts


def decode(raw: bytes) -> tuple[int, Payload, str]:
    require(0 < len(raw) <= MAX_REQUEST)
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    require(type(data) is dict and data.keys() == {"actor", "op", "key", "arg", "confirm"})
    actor = data.pop("actor")
    require(type(actor) is int and 0 < actor < 2**52 and all(type(s) is str for s in data.values()))
    token = data.pop("confirm")
    op, key, arg = data["op"], data["key"], data["arg"]
    require(not token or re.fullmatch("[0-9a-f]{20}" if op == "my-hwid" else "[0-9a-f]{64}", token))
    require(key == "" if op in ("profile-new", "profile-delete", *TEMPLATES) else re.fullmatch("[0-9a-f]{20}", key))
    if op in TEMPLATES:
        require(op != "template-view" or not token)
        az_templates.unpack(arg)
    elif op == "my-hwid":
        require(re.fullmatch("[1-9][0-9]{0,15}:[0-9a-f]{12}", arg))
    elif op in GROUPS:
        require(arg == "" if op == "forget" else re.fullmatch("[0-9a-f]{20}", arg))
        require(op != "merge" or key != arg)
    elif op in DEVICES:
        validate_device(op, arg)
    elif op == "rq-apply":
        if re.fullmatch(r"[1-9][0-9]{0,15}:t\{.*\}", arg):
            az_templates.unpack(arg.partition(":t")[2])
        else:
            require(re.fullmatch(r"[1-9][0-9]{0,15}:(?:[a-z0-9]{1,14}\.(?:7|30|90|0))?", arg))
    else:
        require(op in PROFILES)
        arguments(op, arg)
    return actor, data, token


def matches(view: Payload, name: str, svc: str) -> list[tuple[str, Payload]]:
    return [(key, row) for key, card in view.items() for row in card["profiles"]
            if row["name"] == name and row["service"] == svc and row.get("certificate_record", "V") == "V"]


def check_pair(rows: list[tuple[str, Payload]], svc: str) -> None:
    if svc == "vanilla":
        require(sorted(row["source"] for _, row in rows) == ["wg/antizapret", "wg/vpn"])
    else:
        require(len(rows) == 1)


def check(root: Path, op: str, key: str, name: str, svc: str) -> tuple[str, list[tuple[str, Payload]]]:
    import az_console
    require(svc in az_console.protocols(root))
    inventory = hub.inspect(root)
    require(not inventory["issues"])
    groups = hub.load(root / hub.STORE)
    view = hub.cards(inventory, groups)
    rows = matches(view, name, svc)
    if svc in STOCK:
        # Stock scripts strip these prefixes when computing the export path.
        require(not name.startswith(("vpn-", "antizapret-")))
        require(not any(p["name"] != name and hub.service(p) == svc and
                        p["name"].removeprefix("antizapret-").removeprefix("vpn-") == name
                        for p in inventory["records"] if p["name"] and p.get("certificate_record", "V") == "V"))
    if op == "profile-delete":
        check_pair(rows, svc)
        removed = {row["ref"] for _, row in rows}
        for owner, _ in rows:
            group = groups.get(owner, {})
            require(not group.get("deleting"))
            if all(p["ref"] in removed for p in view[owner]["profiles"]):
                from az_registry_store import check_proxy_detach
                check_proxy_detach(root, owner, view[owner]["client_id"])
            if group.get("devices"):
                # Always leave a non-device profile to anchor the card.
                bound = {ref for dev in group["devices"].values() for ref in dev["refs"]}
                if not set(group["refs"]) - bound - removed:
                    raise ValueError("Сначала отзовите устройства или добавьте основной профиль")
        return hub.fingerprint(op, sorted((owner, r["ref"], view[owner]["revision"]) for owner, r in rows)), rows
    if re.fullmatch("azd[0-9a-f]{12}", name):
        require(not any(name[3:] in g.get("devices", {}) for g in groups.values()))
    if op == "profile-new":
        require(not any((p["name"] or "").casefold() == name.casefold()
                        and p.get("certificate_record", "V") == "V" for p in inventory["records"]))
        return hub.fingerprint(op, name, svc), []
    require(key in view and not view[key].get("deleting") and not hub.closed(groups.get(key, {})))
    return hub.attach(groups, view, key, json.dumps([name, svc]), "")["confirm"], []


def register(
    root: Path, op: str, key: str, parts: list[str], digest: str, receipt: str | None,
) -> tuple[str, list[Payload]]:
    name, svc, _, _, term = parts
    path = root / hub.STORE
    groups = hub.load(path)
    inventory = hub.inspect(root)
    require(not inventory["issues"])
    view = hub.cards(inventory, groups)
    rows = matches(view, name, svc)
    check_pair(rows, svc)
    require(all(owner not in groups and len(view[owner]["profiles"]) == 1 for owner, _ in rows))
    require(svc in STOCK or receipt == rows[0][1]["ref"])
    issued = [row for _, row in rows]
    if op == "profile-attach":
        hub.attach(groups, view, key, json.dumps([name, svc]), digest)
    else:
        key = rows[0][0]
        # check_pair verified both stock WG modes. All rows are fresh and unowned.
        groups[key] = az_identity.issued([row["ref"] for row in issued])
        if term:
            access = hub.access_module()
            card = hub.cards(inventory, groups)[key]
            plan = access.change(root, groups, card, "temporary:" + term, "")
            access.change(root, groups, card, "temporary:" + term, plan["confirm"])
    hub.set_initial_apps(root, groups[key], issued)
    if op == "profile-attach" and groups[key].get("share", {}).get("follows_card"):
        import az_share
        az_share.extend_card(root, groups[key], issued)
    hub.save(path, groups)
    return key, issued


def unregister(root: Path, rows: list[tuple[str, Payload]]) -> str:
    path = root / hub.STORE
    groups = hub.load(path)
    inventory = hub.inspect(root)
    require(not inventory["issues"])
    active = {r["ref"] for r in inventory["records"] if r.get("certificate_record", "V") == "V"}
    removed = {r["ref"] for _, r in rows}
    require(not removed.intersection(active))
    owners = {owner for owner, _ in rows}
    for owner in owners.intersection(groups):
        group = groups[owner]
        # Keep historical traffic, policies and any unaffected page grants.
        for meta in (group, *group.get("devices", {}).values()):
            meta["refs"] = [ref for ref in meta["refs"] if ref not in removed]
        if not group["refs"]:
            require(not group.get("devices"))
            del groups[owner]
            continue
        group["public"] = [ref for ref in group["public"] if ref not in removed]
        for ref in removed:
            group.get("wg_delivery", {}).pop(ref, None)
            group.get("expired_awg", {}).pop(ref, None)
        group["generation"] = secrets.token_hex(12)
    # OpenVPN retains revoked certificates in the CA index. Preserve history
    # without creating an empty client in the list (same convention as prune).
    archived = [r["ref"] for r in inventory["records"] if r["ref"] in removed and
                r.get("certificate_record") in ("R", "E")]
    if archived:
        groups[secrets.token_hex(10)] = dict(refs=archived, description="", public=[], retired=True)
    hub.save(path, groups)
    return next(iter(owners)) if len(owners) == 1 else ""


def profile(root: Path, request: Payload, digest: str, authorize: Authorize | None) -> Outcome:
    op, key = request["op"], request["key"]
    parts = arguments(op, request["arg"])
    name, svc = parts[:2]
    if not digest:
        stamp, _ = check(root, op, key, name, svc)
        return {}, stamp
    if authorize is None:
        raise PermissionError
    path = root / hub.STORE
    # Match the registry's lock order. Never hold its inner lock over a helper.
    with locked(path.with_suffix(".actions.lock")), (
            locked(root / "run/antizapret-client.lock") if svc in STOCK else nullcontext()):
        current, rows = check(root, op, key, name, svc)
        require(current == digest)
        authorize()
        if op == "profile-delete":
            with locked(path.with_suffix(".lock")):
                groups = hub.load(path)
                affected = {owner:groups[owner] for owner, _ in rows if owner in groups}
                if any(g.get("budget", {}).get("limit") for g in affected.values()):
                    try:
                        changed = hub.quota_module().account(root, affected, hub.inspect(root, with_peer_keys=True))
                    except ValueError:
                        changed = False  # Missing counters must not block a revocation.
                    authorize()
                    if changed:
                        hub.save(path, groups)
            authorize()
            hub.access_module().remove_one(root, svc, name, rows[0][1])
            with locked(path.with_suffix(".lock")):
                key = unregister(root, rows)
        else:
            receipt = issue(root, *parts[:4])
            with locked(path.with_suffix(".lock")):
                key, issued = register(root, op, key, parts, digest, receipt)
    if root == Path("/"):
        hub.speed_sync(root)
    saved = dict(id=key, saved=True)
    if op == "profile-new":
        authorize()
        saved["delivery"] = delivery(issued)
        authorize()
    return saved


def delivery(rows: list[Payload]) -> Payload:
    """Receipt only. The delivery socket checks live credentials before exporting."""
    return dict(refs=sorted(row["ref"][:20] for row in rows))


def grouping(root: Path, request: Payload, confirm: str, authorize: Authorize | None) -> Outcome:
    detach = request["op"] == "detach"
    result = hub.request(root, **request, confirm=confirm, authorize=authorize, short_ref=detach)
    if confirm:
        require(result.get("saved") is True and result["id"] == request["key"])
        return fields(result, "saved id")
    plan = fields(result, "description visible revoke_shared delete_at pause_detached")
    plan["profiles"] = []
    for row in result["profiles"]:
        item = fields(row, "name label certificate_record")
        if detach:
            item["ref"] = row["ref"][:20]
        plan["profiles"].append(item)
    if "speed_policy" in result:
        plan["speed_policy"] = fields(result["speed_policy"], "down up")
    if "budget_merge" in result:
        plan["budget_merge"] = fields(result["budget_merge"],
                                      "limit used exhausted slowed throttle period base_limit next_reset")
    return plan, result["confirm"]


def execute(root: Path, request: Payload, confirm: str, authorize: Authorize | None, directory: Path) -> Outcome:
    if request["op"] == "template-new":
        import az_template_issue
        return az_template_issue.create(root, request["arg"], confirm, authorize)
    if request["op"] in GROUPS:
        return grouping(root, request, confirm, authorize)
    if request["op"] in PROFILES:
        return profile(root, request, confirm, authorize)
    if request["op"] == "device-issue":
        import az_console
        require(request["arg"].split()[1] in az_console.protocols(root))
    result = hub.request(root, **request, confirm=confirm, authorize=authorize)
    if not confirm:
        return {"title":result["title"]}, result["confirm"]
    return dict(id=result["id"], device=result["device"], saved=True)


def audit(root: Path, actor: int, request: Payload, token: str, key: str) -> None:
    """Use only the verified action and locally configured recipients."""
    import az_schedule
    base = root / hub.STORE.parent
    modules = str(root / CODE / "bot")
    if modules not in sys.path:
        sys.path.insert(0, modules)
    import telegram_store
    import hub_update
    ids = telegram_store.configured_ids(base)
    if not ids:
        return
    targets = hub_update.managers(base, ids[0], ids) - {actor}
    if not targets:
        return
    if request["op"] == "template-new":
        name, svc = az_templates.unpack(request["arg"])["name"], ""
    else:
        name, svc = json.loads(request["arg"])[:2]
    created = request["op"] in ("profile-new", "template-new")
    kind = "created" if created else "deleted"
    text = ("Создан клиент · " + name if created else "Удалён профиль · " + name + " · " + svc)
    now = int(time.time())
    text += f"\nАдминистратор {actor} · " + time.strftime("%d.%m.%Y %H:%M UTC", time.gmtime(now))
    stamp = hub.fingerprint(kind, actor, token)
    with az_schedule.Schedules(root / "var/lib/az-hub-schedules").connect() as db:
        for uid in targets:
            if telegram_store.allowed(db, uid, kind):
                db.execute("INSERT OR IGNORE INTO notice_queue VALUES (?,?,?,?,?,?)",
                           (uid, kind, stamp, text, key, now))


def catalog(root: Path, actor: int, request: Payload, token: str) -> Payload:
    from az_bot_components import manager
    if request["op"] == "template-view":
        from az_bot_reader import grant
        import az_template_menu
        epoch = grant(root, actor)
        try:
            manager(root, actor)
            manage = True
        except PermissionError:
            manage = False
        view = az_template_menu.view(root, request["arg"], manage)
        require(epoch == grant(root, actor))
        return view

    def update(base: Path, action: Payload, proof: Any, permit: Authorize | None, directory: Path) -> Outcome:
        authority = manager(root, actor)
        op, arg = action["op"], action["arg"]
        if permit is None:
            plan, digest = az_templates.edit(root, op, arg, "", None)
            return plan, [authority, digest]
        def recheck() -> None:
            if permit is None or manager(root, actor) != proof[0]:
                raise PermissionError
            permit()
        recheck()
        return az_templates.edit(root, op, arg, proof[1], recheck)

    return confirmed(root, "profiles", actor, request, token, update)


def change(root: Path, raw: bytes) -> Payload:
    actor, request, token = decode(raw)
    if request["op"] in ("template-view", "template-save", "template-delete"):
        return catalog(root, actor, request, token)
    if request["op"] == "my-hwid":
        import az_bot_hwid
        bot, tag = request["arg"].split(":")
        return az_bot_hwid.reset(root, int(bot), actor, request["key"], tag, token)
    if request["op"] == "rq-apply":
        import az_bot_decisions
        return az_bot_decisions.change(root, actor, request, token, "profiles", execute)
    result = confirmed(root, "profiles", actor, request, token, execute)
    if token and request["op"] in ("profile-new", "profile-delete", "template-new"):
        try:
            audit(root, actor, request, token, result["id"])
        except (OSError, sqlite3.Error, ImportError, ValueError):
            print("Не удалось записать событие клиента", file=sys.stderr)
    if token and request["op"] == "template-new":
        return fields(result, "id saved proxy")
    return result


def respond(root: Path, raw: bytes) -> Payload:
    try:
        return change(root, raw)
    except az_templates.Error as exc:
        return dict(error="validation", message=str(exc))
    except ValueError as exc:
        # Never pass CLI output or unexpected exception details to the frontend.
        if str(exc) in {
            "Карточка изменилась. Откройте список заново", "Профиль изменился",
            "Часть профилей недоступна. Проверьте источники перед изменением",
            "Выберите другую доступную карточку", "Удаление уже началось",
            "Удаление уже началось. Проверьте журнал az-hub-prune.service",
            "Откройте временную карточку первой или сначала отключите автоудаление",
            "Перед объединением задайте обеим карточкам одинаковую дату и состояние паузы",
            "Сократите описания перед объединением", "Выберите профиль из объединённой карточки",
            "Отсутствующих профилей больше нет. Обновите карточку",
            "Нельзя отвязать отсутствующие профили с общим ограничением",
            "У обеих карточек свои устройства или лимиты. Проверьте их перед объединением",
            "Для ключей устройства используйте меню «Устройства»",
            "Оставьте исходный профиль в карточке, пока в ней есть устройства",
            "Перед объединением задайте одинаковые лимиты скорости",
            "Перед объединением выберите одинаковый период и действие после исчерпания квоты",
            "Сначала снимите ограничение скорости для объединения разных протоколов",
            "План изменился. Проверьте его заново", "Нет свежего снимка трафика. Проверьте сборщик статистики",
            "Введите название от 1 до 48 символов", "Такое устройство уже есть",
            "Лимит исчерпан. Отзовите устройство или увеличьте лимит",
            "Введите 0 или число от количества зарегистрированных устройств до 999",
            "Нужен профиль VLESS", "Сначала возобновите доступ в карточке",
            "Сначала отзовите устройства или добавьте основной профиль", "Сначала добавьте основной профиль",
            "План изменился. Откройте карточку заново", "Профиль занят или недоступен",
            "Сначала проверьте незавершённый выпуск в карточке устройства",
            "Часть ключей отсутствует. Проверьте службы и восстановите доступ к профилям",
        }:
            return dict(error="validation", message=str(exc))
        raise


def serve(conn: socket.socket, uid: int, root: Path = Path("/")) -> None:
    serve_request(conn, uid, root, respond, MAX_REQUEST)


if __name__ == "__main__":
    with socket.socket(fileno=0) as accepted:
        serve(accepted, pwd.getpwnam("az-hub-bot").pw_uid)
