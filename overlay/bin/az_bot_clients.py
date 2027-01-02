"""Client-only projections and one-use invitations, served by the isolated admin worker."""
from contextlib import AbstractContextManager, closing, contextmanager, nullcontext
import fcntl
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time
from typing import BinaryIO, Iterator
from urllib.parse import urlsplit

import az_approval
import az_audit
import az_bot_files
import az_clients as registry
import az_paths
import az_share
from az_bot_reader import CODE, Payload, fields, grant

TTL = 15 * 60
TAG = re.compile("[0-9a-f]{20}")
INVITE = re.compile("[A-Za-z0-9_-]{32}")
SETTINGS = {"settings", "enable", "disable", "intake-on", "intake-off"}
ADMIN = SETTINGS | {"status", "invite", "approve", "cancel", "unlink", "allow", "deny", "grants", "grant",
                    "hwid-on", "hwid-off", "follow", "unfollow", "approve-follow", "id-plan", "id-bind"}
READS = {"mine", "card", "page", "files", "file", "devices", "mt"}
CONSOLE_BINDINGS = {"status", "id-plan", "id-bind", "unlink", "follow", "unfollow"}


def require(ok: object) -> None:
    if not ok:
        raise PermissionError


def validate(op: str, value: object) -> None:
    # Only the actor field identifies the caller. A numeric target is accepted
    # only in a preview. An inline confirmation carries an opaque ticket.
    if not isinstance(value, list) or len(value) != 3:
        raise PermissionError
    bot, key, revision = value
    require(type(bot) is int and 0 < bot < 2**52 and type(key) is str and type(revision) is str)
    if op in SETTINGS or op == "mine":
        require(not key)
    elif op == "claim":
        require(INVITE.fullmatch(key))
    else:
        require(op in ADMIN | READS | {"hwid-cancel"} and TAG.fullmatch(key))
    if op == "id-plan":
        require(re.fullmatch("[0-9a-f]{20}:[1-9][0-9]{0,15}", revision))
        target = int(revision.partition(":")[2])
        require(target < 2**52 and target != bot)
    elif op == "status":
        require(revision in ("", "preview"))
    elif op == "grant":
        require(re.fullmatch("[0-9a-f]{20}(?::[0-9a-f]{20}){0,32}", revision))
    elif op in ADMIN - {"status", "settings", "grants"} or op in ("file", "hwid-cancel", "mt"):
        require(TAG.fullmatch(revision))
    else:
        require(not revision)


def database_path(root: Path, *, create: bool) -> Path:
    # Separate from both the frontend's writable dialogs and restored VPN data.
    folder = root / "var/lib/az-hub-schedules"
    if create:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    file = folder / "client-telegram.db"
    require(folder.is_dir() and not folder.is_symlink() and folder.stat().st_uid == os.geteuid()
            and not folder.stat().st_mode & 0o077 and not file.is_symlink())
    if not create or file.exists():
        require(file.is_file() and file.stat().st_uid == os.geteuid() and file.stat().st_nlink == 1)
    return file


@contextmanager
def read_database(root: Path) -> Iterator[sqlite3.Connection]:
    """Never create, migrate or prune a portal just to display a menu."""
    file = database_path(root, create=False)
    require(not file.stat().st_mode & 0o077)
    with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        yield db


@contextmanager
def database(root: Path) -> Iterator[sqlite3.Connection]:
    file = database_path(root, create=True)
    with closing(sqlite3.connect(file, timeout=3)) as db, db:
        file.chmod(0o600)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS portal (bot INTEGER PRIMARY KEY, enabled INTEGER, epoch TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS intake (bot INTEGER PRIMARY KEY, nonce TEXT)")
        db.execute("""CREATE TABLE IF NOT EXISTS invites (
            bot INTEGER, card TEXT, digest TEXT UNIQUE, issuer INTEGER, acl TEXT,
            snapshot TEXT, expires INTEGER, candidate INTEGER, PRIMARY KEY(bot,card))""")
        db.execute("""CREATE TABLE IF NOT EXISTS bindings (
            bot INTEGER, card TEXT, uid INTEGER, handle TEXT UNIQUE, page TEXT, revision TEXT,
            PRIMARY KEY(bot,card))""")
        db.execute("CREATE INDEX IF NOT EXISTS account ON bindings(bot,uid)")
        db.execute("""CREATE TABLE IF NOT EXISTS binding_plans (
            bot INTEGER, actor INTEGER, card TEXT, target INTEGER, revision TEXT,
            ticket TEXT, expires INTEGER, PRIMARY KEY(bot,actor))""")
        db.execute("""CREATE TABLE IF NOT EXISTS client_files (
            handle TEXT, file TEXT, PRIMARY KEY(handle,file))""")
        # A new binding starts without permission. A relink must not reset the daily limit.
        db.execute("""CREATE TABLE IF NOT EXISTS hwid_grants (
            handle TEXT PRIMARY KEY REFERENCES bindings(handle) ON DELETE CASCADE, client TEXT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS hwid_plans (
            handle TEXT PRIMARY KEY REFERENCES bindings(handle) ON DELETE CASCADE,
            ticket TEXT, digest TEXT, expires INTEGER)""")
        db.execute("""CREATE TABLE IF NOT EXISTS hwid_resets (
            client TEXT PRIMARY KEY, expires INTEGER, device TEXT, completed INTEGER)""")
        now = int(time.time())
        db.execute("DELETE FROM binding_plans WHERE expires<=? OR expires>?", (now, now + 120))
        db.execute("DELETE FROM hwid_plans WHERE expires<=? OR expires>?", (now, now + 120))
        db.execute("DELETE FROM hwid_resets WHERE expires<=?", (now,))
        db.execute("DELETE FROM invites WHERE expires<=? OR expires>?", (now, now + TTL))
        yield db


def pause_after_rollback(root: Path) -> None:
    """Preserve grants and history, but never silently reopen a retired portal."""
    with database(root) as db:
        db.execute("UPDATE portal SET enabled=0, epoch=lower(hex(randomblob(16)))")
        db.execute("DELETE FROM intake")
        db.execute("DELETE FROM invites")
        db.execute("DELETE FROM binding_plans")
        db.execute("DELETE FROM hwid_plans")
    # The epoch change is authoritative even if the installer stops before
    # retiring the old inbox. A started operation still needs reconciliation.
    if (root / "var/lib/az-hub-requests/requests.db").exists():
        import az_bot_requests
        with az_bot_requests.queue(root) as queue:
            queue.execute("UPDATE requests SET state='expired', modified=? WHERE state='pending'",
                          (int(time.time()),))
    print("После возврата клиентское меню и первый доступ выключены. Проверьте привязки в Telegram.",
          file=sys.stderr)


def intake(db: sqlite3.Connection, bot: int) -> str:
    row = db.execute("SELECT nonce FROM intake WHERE bot=?", (bot,)).fetchone()
    return row[0] if row else ""


def settings(db: sqlite3.Connection, bot: int, op: str, enabled: bool, epoch: str,
             acl: str, expected: str) -> Payload:
    nonce = intake(db, bot)
    if op != "settings":
        require(expected == registry.fingerprint(bot, acl, epoch, nonce)[:20])
        if op in ("enable", "disable"):
            require(enabled != (op == "enable"))
            epoch, enabled = secrets.token_hex(16), not enabled
            db.execute("INSERT OR REPLACE INTO portal VALUES (?,?,?)", (bot, enabled, epoch))
            db.execute("DELETE FROM hwid_plans WHERE handle IN (SELECT handle FROM bindings WHERE bot=?)", (bot,))
            db.execute("DELETE FROM invites WHERE bot=?", (bot,))
            db.execute("DELETE FROM binding_plans WHERE bot=?", (bot,))
        else:
            require(enabled and bool(nonce) != (op == "intake-on"))
            nonce = secrets.token_hex(16) if not nonce else ""
            db.execute("INSERT OR REPLACE INTO intake VALUES (?,?)", (bot, nonce))
    return dict(enabled=enabled, intake=bool(nonce), revision=registry.fingerprint(bot, acl, epoch, nonce)[:20])


def manager(root: Path, actor: int) -> list[int]:
    # A tokenless receiver has no Telegram frontend or administrator worker.
    from az_bot_components import manager as authorize
    return authorize(root, actor)


def configured_bot(root: Path) -> tuple[int, int]:
    base = az_paths.data(root / CODE)
    if not os.path.lexists(base / "bot.env"):
        from az_nodes_portal import receiver, RECEIVER
        if os.path.lexists(root / RECEIVER):
            agent = receiver(root)
            return agent["owner"], agent["bot"]
        raise PermissionError
    from az_bot_components import telegram_store
    ids = telegram_store.configured_ids(base)
    if not ids:
        raise PermissionError
    grant(root, ids[0])
    env = (base / "bot.env").read_text()
    tokens = re.findall(r"""(?m)^AWG_BOT_TOKEN=['"]?([0-9]+):""", env)
    require(len(tokens) == 1 and env.count("AWG_BOT_TOKEN=") == 1)
    bot = int(tokens[0])
    require(0 < bot < 2**52 and str(bot) == tokens[0])
    return int(ids[0]), bot


def identity(root: Path, bot: int) -> int:
    owner, configured = configured_bot(root)
    require(configured == bot)
    return owner


def snapshot(card: Payload, group: Payload) -> str:
    # Names can change. Membership, not a display name or a reused short ID,
    # determines which exact set of profiles the administrator invited.
    return registry.fingerprint(card["id"], sorted(p["ref"] for p in card["profiles"]),
                                group.get("generation"), group.get("telegram_anchor"))


def page_id(root: Path, group: Payload) -> str:
    share = group.get("share")
    if not share:
        return ""
    try:
        base = az_share.settings(root, bool(share.get("standalone")))[0]
    except az_share.ERRORS:
        return ""
    return registry.fingerprint(base, share)


def card_marker(bot: int, uid: int, handle: str, client_id: str, enabled: bool) -> str:
    # A previous worker recognises only the exact 64-hex digest of an issued
    # page. On downgrade neither marker can be mistaken for such a grant.
    state = "follow" if enabled else "off"
    return state + ":" + registry.fingerprint("telegram-card-v1", state, bot, uid, handle, client_id)


def access_mode(row: sqlite3.Row | Payload, client_id: str) -> str:
    value = row["page"]
    if value == "" or (isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)):
        return "legacy"
    for enabled in (True, False):
        if value == card_marker(row["bot"], row["uid"], row["handle"], client_id, enabled):
            return "follow" if enabled else "off"
    return "invalid"


def _card_page(group: Payload, page: str) -> bool:
    return bool(page and group["share"].get("follows_card") is True)


def active(row: sqlite3.Row | None, group: Payload) -> bool:
    # The random anchor survives normal policy and device edits. Merge, split,
    # forget and deletion rebuild the group without inheriting the old grant.
    return bool(row and row["handle"] == group.get("telegram_anchor") and not group.get("deleting"))


def projection(root: Path, card: Payload, group: Payload, inventory: Payload,
               quotas: Payload, handle: str, shared: bool) -> Payload:
    profiles = []
    for row in card["profiles"]:
        item = fields(row, "service label expires certificate_record limit_bytes")
        item["modes"] = list(registry.profile_modes(row))
        item["disabled_modes"] = registry.disabled_modes(group, row)
        if row["source"] == "vless":
            item["exhausted"] = quotas.get(row["traffic_id"])
        profiles.append(item)
    down, up = registry.speed_module().desired(group) if registry.needs_speed(group) else (0, 0)
    traffic = registry.traffic(root, card, inventory["peer_keys"])
    usage = [info for info in traffic.values() if "up" in info and "down" in info]
    totals = {k: sum(i[k] for i in usage) for k in ("down", "up", "today_down", "today_up")
              if usage and all(k in i for i in usage)}
    rule = group.get("access", {})
    return dict(name=card["name"], handle=handle, profiles=profiles, traffic=totals,
                until=rule.get("until", 0), paused=bool(rule.get("paused")),
                disabled=rule.get("disabled_modes", []),
                budget=fields(card.get("budget", {}), "limit used exhausted slowed throttle period base_limit next_reset"),
                speed=dict(down=down, up=up), device_limit=card["device_limit"],
                devices=[d["label"] for d in card["devices"].values()],
                page=shared and not registry.closed(group))


def _proxy(root: Path, row: sqlite3.Row, card: Payload, epoch: str, expected: str,
           *, follows_card: bool = False) -> Payload:
    """Keep the live binding and the actual proxy URL out of the card and callback."""
    try:
        import az_mt_delivery
        scope: Payload = {"anchor": row["handle"]}
        if follows_card:
            scope["follows_card"] = True
        token = (az_mt_delivery.shared(root, row["card"], "menu", **scope)
                 if not registry.closed(card) and not card.get("missing") else "")
        button = registry.fingerprint(epoch, row["uid"], row["handle"], row["revision"], token)[:20]
        if not expected:
            return {"mtproxy": button} if token else {}
        require(token and secrets.compare_digest(expected, button))
        data = az_mt_delivery.deliver(root, row["card"], "menu", token, **scope)
    except (ImportError, AttributeError, OSError, ValueError):
        if expected:
            raise PermissionError from None
        # A busy or unavailable proxy must not prevent access to the VPN card.
        return {}
    return dict(name=card["name"], link=data["link"],
                stamp=registry.fingerprint(button, card["revision"], card["name"], data["link"]))


def _visible(root: Path, db: sqlite3.Connection, row: sqlite3.Row | None, group: Payload, card: Payload,
             inventory: Payload, epoch: str) -> list[str]:
    """Labels only. The prospective access_summary must never stand in for existing grants."""
    if not row or not card["profiles"]:
        return ["Нет привязанного аккаунта."]
    if registry.closed(group):
        return ["Доступ приостановлен."]
    mode = access_mode(row, card["client_id"])
    follows = mode == "follow"
    if not (mode == "legacy" or (follows and not card["missing"])):
        return ["Выдача отключена."] if not follows else ["Проверьте отсутствующие профили."]
    page = page_id(root, group) if row["page"] else ""
    linked = _card_page(group, page) if follows else bool(page and row["page"] == page)
    lines = ["Права по карточке" if follows else "Прежние разрешения"]
    visible = linked and bool(az_share.landing(root, card["id"], group, inventory))
    lines.append("Страница подключения · " + ("доступна" if visible else "нет"))
    if follows or az_bot_files.saved(db, row["handle"]):
        permitted = az_bot_files.personal(root, db, row, group, card, inventory["issues"], epoch,
                                          follows_card=follows)
        labels = list(dict.fromkeys(permitted["files"].values()))
    else:
        labels = []
    lines.extend(["Файл · " + label for label in labels] or ["Скачивание файлов · нет"])
    proxy = _proxy(root, row, card, epoch, "", follows_card=follows)
    lines.append("Прокси Telegram · " + ("доступен" if proxy else "нет"))
    return lines


def personal(root: Path, db: sqlite3.Connection, bot: int, uid: int, op: str, key: str,
             epoch: str, file: str = "") -> Payload:
    # Resolve exclusively within the caller's grants before opening the inventory.
    rows = db.execute("SELECT * FROM bindings WHERE bot=? AND uid=? AND (?='' OR handle=?) ORDER BY card",
                      (bot, uid, key, key)).fetchall()
    groups = registry.load(root / registry.STORE) if rows else {}
    owned = [r for r in rows if active(r, groups.get(r["card"], {}))]
    if not owned:
        require(op == "mine")
        if db.execute("SELECT 1 FROM invites WHERE bot=? AND candidate=? LIMIT 1", (bot, uid)).fetchone():
            return dict(cards=[], waiting=True, stamp=registry.fingerprint(epoch, uid, "waiting"))
        if not rows and intake(db, bot):
            from az_bot_requests import pending_kinds
            nonce = intake(db, bot)
            waiting = pending_kinds(root, bot, uid, "-", registry.fingerprint(epoch, nonce))
            return dict(cards=[], intake=True, requests=waiting, stamp=registry.fingerprint(epoch, uid, nonce, waiting))
        return {"cards": []}
    quotas: Payload = {}
    inventory = registry.inspect(root, quota_state=quotas, with_peer_keys=op in ("card", "page"))
    profile_keys: set[str] = set()
    view = registry.cards(inventory, groups, only=owned[0]["card"] if len(owned) == 1 else None,
                          profile_keys=profile_keys if op == "card" else None)
    owned = [r for r in owned if view.get(r["card"], {}).get("profiles")]
    if op == "mine":
        cards = [{"name": view[r["card"]]["name"], "handle": r["handle"]} for r in owned]
        return dict(cards=cards, stamp=registry.fingerprint(epoch, cards))
    require(len(owned) == 1)
    row = owned[0]
    group, card = groups[row["card"]], view[row["card"]]
    if op == "hwid-cancel":
        require(db.execute("DELETE FROM hwid_plans WHERE handle=? AND ticket=?", (key, file)).rowcount == 1)
        return dict(cancelled=True)
    if op == "devices":
        import az_bot_hwid
        return az_bot_hwid.devices(root, db, row, epoch, card, group, inventory, quotas)
    mode = access_mode(row, card["client_id"])
    follows = mode == "follow"
    available = mode == "legacy" or (follows and not card.get("missing"))
    if op in ("files", "file"):
        require(available)
        return az_bot_files.personal(root, db, row, group, card, inventory["issues"], epoch, file,
                                     follows_card=follows)
    if op == "mt":
        require(available)
        return _proxy(root, row, card, epoch, file, follows_card=follows)
    page = page_id(root, group) if available and row["page"] else ""
    shared = _card_page(group, page) if follows else bool(page and row["page"] == page)
    landing = az_share.landing(root, card["id"], group, inventory) if shared else {}
    shared = bool(landing)
    if op == "page":
        require(shared and not registry.closed(group))
        url = az_share.issue(root, groups, card, "link", "", "", inventory["issues"])["url"]
        require(urlsplit(url).scheme == "https" and not urlsplit(url).username)
        result = dict(url=url)
    else:
        result = projection(root, card, group, inventory, quotas, key, shared)
        if result["budget"].get("limit"):
            status = registry.access_module().status(root / registry.STORE, row["card"], group)
            if status.get("quota_checked"):
                result["quota_checked"] = status["quota_checked"]
        # The landing page can be narrower than this card, and the menu can have
        # an independent legacy grant. Never put a page capability in card IPC.
        guide: list[Payload] = []
        if result["page"]:
            guide.extend(landing.get("guide", []))
            result["page_proxy"] = bool(landing.get("mtproxy"))
            result["page_router"] = any(b.get("routers") or b.get("keenetic") for b in landing.get("bundles", []))
        if available:
            result.update(_proxy(root, row, card, epoch, "", follows_card=follows))
        if available and (follows or az_bot_files.saved(db, key)):
            permitted = az_bot_files.personal(root, db, row, group, card, inventory["issues"], epoch,
                                              follows_card=follows, guide=guide)
            result["downloads"] = bool(permitted["files"])
        result["guide"] = guide
        from az_bot_requests import pending_kinds
        result["requests"] = pending_kinds(root, bot, uid, key, epoch)
        bindings = [r["handle"] for r in db.execute(
            "SELECT * FROM bindings WHERE bot=? AND uid=? ORDER BY card", (bot, uid))
                    if r["card"] in profile_keys and active(r, groups.get(r["card"], {}))]
        if len(bindings) > 1:
            result["menu_index"] = bindings.index(key)
    result["stamp"] = registry.fingerprint(epoch, uid, key, row["revision"], card["revision"], shared,
                                           result.get("url"), result.get("downloads"), result.get("mtproxy"),
                                           result.get("guide"), result.get("page_proxy"), result.get("page_router"),
                                           result.get("requests"), result.get("menu_index"))
    return result


def pending(db: sqlite3.Connection, root: Path, bot: int, key: str, card: Payload,
            group: Payload) -> sqlite3.Row | None:
    row = db.execute("SELECT * FROM invites WHERE bot=? AND card=?", (bot, key)).fetchone()
    if row:
        try:
            acl = registry.fingerprint(grant(root, row["issuer"]))
        except PermissionError:
            acl = ""
        if (row["acl"] != acl or row["snapshot"] != snapshot(card, group)
                or not time.time() < row["expires"] <= time.time() + TTL):
            db.execute("DELETE FROM invites WHERE bot=? AND card=?", (bot, key))
            return None
    return row


def bind(root: Path, db: sqlite3.Connection, bot: int, target: int, groups: Payload, card: Payload,
         *, follow: bool = False) -> str:
    """Caller holds the registry writer locks and verified the ID and exact profiles."""
    handle, key = secrets.token_hex(10), card["id"]
    db.execute("DELETE FROM client_files WHERE handle IN (SELECT handle FROM bindings WHERE bot=? AND card=?)",
               (bot, key))
    marker = card_marker(bot, target, handle, card["client_id"], True) if follow else ""
    db.execute("INSERT OR REPLACE INTO bindings VALUES (?,?,?,?,?,?)",
               (bot, key, target, handle, marker, secrets.token_hex(12)))
    db.execute("DELETE FROM invites WHERE bot=? AND card=?", (bot, key))
    group = groups.setdefault(key, dict(refs=[p["ref"] for p in card["profiles"]], description="", public=[]))
    group["telegram_anchor"] = handle
    registry.save(root / registry.STORE, groups)
    return handle


def _proxy_policy(root: Path, uid: int, client: str, group: Payload, handle: str) -> Payload:
    """Include paused grants in authorization. The live link is checked separately on delivery."""
    try:
        import az_mt_delivery
        enabled, revision = az_mt_delivery.card_access(root, client)
        menu = bool(handle and az_mt_delivery.menu_access(root, client, handle))
        token = group.get("share", {}).get("token")
        page = bool(token and az_mt_delivery.page_access(root, client, token))
    except (ImportError, OSError, ValueError, AttributeError):
        # A concurrent proxy change must not look like permission for an
        # ordinary admin to grant access. Unlink and revocation still work.
        return dict(ready=False, card=False, menu=False, page=False, manager=None)
    authority = None
    if enabled or page:
        try:
            authority = manager(root, uid)
        except (ImportError, PermissionError):
            authority = None
    return dict(ready=True, card=enabled, menu=menu, page=page, manager=authority, revision=revision)


def _preview(root: Path, groups: Payload, card: Payload, inventory: Payload,
             page: str, proxy: Payload) -> tuple[Payload, str]:
    """Describe the live card, never copy a public URL or a file into Telegram status."""
    group = groups.get(card["id"], {})
    options, _, files = az_bot_files.catalog(root, group, card, inventory["issues"], "preview")
    summary = az_bot_files.summary(options, files)
    published = _card_page(group, page)
    link = group.get("share") or {}
    sync = bool(link and not link.get("follows_card"))
    selection: Payload = {}
    if published:
        try:
            selection = az_share.issue(root, groups, card, "options", "", "", inventory["issues"])
        except az_share.ERRORS:
            selection = {}
        # Show the common proxy once, with its own legacy/recipient warning below.
        summary.extend("Страница · " + label for label in selection.get("summary", [])
                       if label != az_share.PROXY_LABEL)
        if selection.get("delivery_note"):
            summary.append(selection["delivery_note"])
        if selection.get("blocked_reason"):
            summary.append(selection["blocked_reason"])
        elif not selection.get("summary"):
            summary.append("На странице сейчас нет доступных подключений.")
    elif sync:
        summary.append("Старая ссылка сохранится, но в /my появится только после синхронизации с карточкой.")
    elif link:
        summary.append("Страница сейчас недоступна. Проверьте публикацию перед выдачей.")
    else:
        summary.append("Для выдачи приложений создайте страницу подключения.")
    if proxy["card"]:
        summary.append(az_share.PROXY_LABEL)
    elif proxy["menu"]:
        summary.append("Прежняя выдача прокси в /my прекратится.")
    if published and proxy["page"] and not proxy["card"]:
        summary.append("Прокси для Telegram по прежней ссылке")
    needs_manager = bool((proxy["card"] or (link.get("follows_card") and proxy["page"])) and not proxy["manager"])
    # A missing publication is fine: direct files can be granted on their own.
    # An existing but unreadable page must not receive consent sight unseen.
    ready = bool(proxy["ready"] and (not link or sync or selection.get("selection_revision")))
    can_follow = bool(card["profiles"] and not card["missing"] and ready and not needs_manager)
    info = dict(access_summary=summary, sync_required=sync, card_page=published,
                can_follow=can_follow, manager_required=needs_manager, access_unavailable=not ready,
                card_files=bool(files))
    version = registry.fingerprint(info, options, files, selection.get("selection_revision"),
                                   group.get("wg_delivery"), group.get("router_policy"))
    return info, version


def manage(root: Path, db: sqlite3.Connection, bot: int, uid: int, op: str, key: str,
           expected: str, epoch: str, acl: str) -> Payload:
    if op == "claim":
        digest = registry.fingerprint(key)
        found = db.execute("SELECT card FROM invites WHERE bot=? AND digest=? AND candidate IS NULL",
                           (bot, digest)).fetchone()
        require(found)
        key = found["card"]
    groups = registry.load(root / registry.STORE)
    inventory = registry.inspect(root, with_peer_keys=op == "status" and expected == "preview")
    view = registry.cards(inventory, groups, only=key)
    card = view.get(key)
    require(card and not card.get("deleting"))
    group = groups.get(key, {})
    row = db.execute("SELECT * FROM bindings WHERE bot=? AND card=?", (bot, key)).fetchone()
    bound = active(row, group)
    if op == "status" and expected == "preview":
        return dict(enabled=True, visible=_visible(root, db, row if bound else None, group, card, inventory, epoch))
    invite = pending(db, root, bot, key, card, group)
    if op == "claim":
        if not invite or bound or not card["profiles"] or card["missing"]:
            raise PermissionError
        db.execute("UPDATE invites SET candidate=? WHERE bot=? AND card=?", (uid, bot, key))
        return dict(issuer=invite["issuer"], key=key)
    page = page_id(root, group)
    reset_allowed = bool(bound and db.execute("SELECT 1 FROM hwid_grants WHERE handle=? AND client=?",
                                               (row["handle"], card["client_id"])).fetchone())
    mode = access_mode(row, card["client_id"]) if bound else ""
    handle = row["handle"] if bound else ""
    grants = az_bot_files.saved(db, handle) if bound else set()
    proxy = _proxy_policy(root, uid, card["client_id"], group, handle)
    info, version = _preview(root, groups, card, inventory, page, proxy)
    revision = registry.fingerprint(epoch, uid, acl, snapshot(card, group), page,
                                    tuple(row) if row else None, tuple(invite) if invite else None,
                                    card["client_id"], reset_allowed, card["revision"], sorted(grants),
                                    version, proxy)[:20]
    if op in ("grant", "grants"):
        require(mode == "legacy")
        return az_bot_files.edit(root, db, row, group, card, inventory["issues"], revision, expected)
    if op == "status":
        result = dict(name=card["name"], revision=revision, enabled=True, **info,
                      complete=bool(card["profiles"] and not card["missing"]))
        if bound:
            follows = mode == "follow"
            legacy = mode == "legacy"
            allowed = info["card_page"] if follows else bool(legacy and page and row["page"] == page)
            result.update(uid=row["uid"], shared=bool(page), allowed=allowed, follows_card=follows,
                          hwid_reset=reset_allowed, downloads=info["card_files"] if follows else bool(legacy and grants),
                          mtproxy=bool(proxy["card"] if follows else legacy and proxy["menu"]),
                          # Even while proxy status is unavailable the admin must
                          # still be able to withdraw a previous /my-only grant.
                          legacy_access=bool(legacy and (row["page"] or grants or proxy["menu"]
                                                         or not proxy["ready"])))
        elif invite:
            result.update(expires=invite["expires"], candidate=invite["candidate"],
                          issuer=invite["issuer"])
        return result
    if op in ("id-plan", "id-bind"):
        # A manual binding never replaces a live account or competes with an
        # invitation. The frontend receives an opaque, single-use ticket.
        require(not bound and not invite and card["profiles"] and not card["missing"])
        if op == "id-plan":
            before, _, number = expected.partition(":")
            require(secrets.compare_digest(before, revision))
            ticket = secrets.token_hex(10)
            db.execute("INSERT OR REPLACE INTO binding_plans VALUES (?,?,?,?,?,?,?)",
                       (bot, uid, key, int(number), revision, ticket, int(time.time()) + 120))
            return dict(name=card["name"], uid=int(number), ticket=ticket)
        plan = db.execute("SELECT * FROM binding_plans WHERE bot=? AND actor=? AND card=?",
                          (bot, uid, key)).fetchone()
        require(plan and secrets.compare_digest(plan["ticket"], expected)
                and secrets.compare_digest(plan["revision"], revision)
                and time.time() < plan["expires"] <= time.time() + 120)
        target = plan["target"]
        handle = bind(root, db, bot, target, groups, card)
        marker = card_marker(bot, target, handle, card["client_id"], False)
        db.execute("UPDATE bindings SET page=? WHERE handle=?", (marker, handle))
        db.execute("DELETE FROM binding_plans WHERE bot=? AND card=?", (bot, key))
        return dict(saved=True, uid=target)
    require(secrets.compare_digest(expected, revision))
    if op in ("follow", "approve-follow"):
        require(info["can_follow"])
    if op == "invite":
        require(not bound and not invite and card["profiles"] and not card["missing"])
        db.execute("DELETE FROM binding_plans WHERE bot=? AND card=?", (bot, key))
        token = secrets.token_urlsafe(24)
        expires = int(time.time()) + TTL
        db.execute("INSERT INTO invites VALUES (?,?,?,?,?,?,?,NULL)",
                   (bot, key, registry.fingerprint(token), uid, acl, snapshot(card, group), expires))
        return dict(invitation=token, expires=expires)
    if op == "cancel":
        require(invite)
        db.execute("DELETE FROM invites WHERE bot=? AND card=?", (bot, key))
    elif op in ("approve", "approve-follow"):
        if not invite or invite["issuer"] != uid or not invite["candidate"] or bound:
            raise PermissionError
        require(card["profiles"] and not card["missing"] and invite["expires"] > time.time())
        target = invite["candidate"]
        require(registry.fingerprint(grant(root, uid)) == acl)
        bind(root, db, bot, target, groups, card, follow=op == "approve-follow")
        if op == "approve-follow":
            # Recheck the delegation after the registry write, before the
            # binding transaction can become visible to the Telegram account.
            require(_proxy_policy(root, uid, card["client_id"], group, handle) == proxy)
        return dict(saved=True, notify=target)
    elif op in ("follow", "unfollow"):
        require(bound and (mode in ("legacy", "off") if op == "follow" else mode != "off"))
        marker = card_marker(bot, row["uid"], handle, card["client_id"], op == "follow")
        db.execute("DELETE FROM client_files WHERE handle=?", (handle,))
        db.execute("UPDATE bindings SET page=?,revision=? WHERE handle=?", (marker, secrets.token_hex(12), handle))
        if op == "follow":
            require(_proxy_policy(root, uid, card["client_id"], group, handle) == proxy)
    elif op == "unlink":
        require(bound)
        db.execute("DELETE FROM client_files WHERE handle=?", (row["handle"],))
        db.execute("DELETE FROM bindings WHERE bot=? AND card=?", (bot, key))
    elif op in ("hwid-on", "hwid-off"):
        require(bound and reset_allowed != (op == "hwid-on"))
        db.execute("DELETE FROM hwid_plans WHERE handle=?", (row["handle"],))
        db.execute("DELETE FROM hwid_grants WHERE handle=?", (row["handle"],))
        if op == "hwid-on":
            db.execute("INSERT INTO hwid_grants VALUES (?,?)", (row["handle"], card["client_id"]))
        db.execute("UPDATE bindings SET revision=? WHERE handle=?", (secrets.token_hex(12), row["handle"]))
    else:
        require(mode == "legacy" and op in ("allow", "deny") and (op == "deny" or page))
        if op == "allow":
            require(proxy["ready"] and (proxy["manager"] or not (
                proxy["page"] or (info["card_page"] and proxy["card"]))))
            require(_proxy_policy(root, uid, card["client_id"], group, handle) == proxy)
        db.execute("UPDATE bindings SET page=?,revision=? WHERE bot=? AND card=?",
                   (page if op == "allow" else "", secrets.token_hex(12), bot, key))
    return dict(saved=True)


def console_enabled(root: Path) -> bool:
    """Visibility only. Opening a binding or saving it requires a live grant."""
    _, bot = configured_bot(root)
    with read_database(root) as db:
        return db.execute("SELECT 1 FROM portal WHERE bot=? AND enabled=1", (bot,)).fetchone() is not None


def console_settings(root: Path, op: str, expected: str) -> Payload:
    """Local settings only. The IPC actor and audit source cannot be supplied by a client."""
    require(op in SETTINGS)
    owner, bot = configured_bot(root)
    return respond(root, owner, op, [bot, "", expected], console=True)


def console_binding(root: Path, op: str, key: str, expected: str = "") -> Payload:
    require(op in CONSOLE_BINDINGS)
    owner, bot = configured_bot(root)
    return respond(root, owner, op, [bot, key, expected], console=True)


@contextmanager
def registry_locks(root: Path, *, write: bool, wait: bool) -> Iterator[None]:
    path = root / registry.STORE
    # Match the registry lock order. Each socket worker serves a single request.
    def guard(suffix: str) -> BinaryIO:
        target = path.with_suffix(suffix)
        # Shared locks also work inside the outbound verifier's read-only mount.
        return target.open("rb") if not write and target.is_file() else target.open("ab")

    with guard(".actions.lock") as actions, guard(".lock") as lock:
        # A boot-time access reconciliation can briefly own either lock.
        # Wait only for reads, before touching the database or starting an action.
        deadline = time.monotonic() + (0.4 if wait else 0)
        while True:
            try:
                for stream in (actions, lock):
                    fcntl.flock(stream, (fcntl.LOCK_EX if write else fcntl.LOCK_SH) | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                fcntl.flock(actions, fcntl.LOCK_UN)
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.025)
        yield


def respond(root: Path, uid: int, op: str, value: list, *, console: bool = False,
            guide_event: tuple[str, str] | None = None) -> Payload:
    validate(op, value)
    if guide_event is not None:
        require(op == "card" and not console and guide_event[0] in az_audit.GUIDE)
    bot, key, expected = value
    owner = identity(root, bot)
    admin = op in ADMIN
    def authorization() -> str:
        if not os.path.lexists(az_paths.data(root / CODE) / "bot.env"):
            # Only the local console of an enrolled agent can manage a binding.
            # No impersonation via either IPC decoder or the paired wire protocol.
            from az_nodes_portal import receiver, offline
            require(console and op in CONSOLE_BINDINGS and uid == owner and (root != Path("/") or os.geteuid() == 0))
            offline(root)
            return registry.fingerprint("receiver-console", receiver(root))
        return registry.fingerprint(grant(root, uid))

    acl = authorization() if admin else ""
    write = op in ("approve", "approve-follow", "id-bind")
    wait = op in READS or op in ("status", "settings", "grants")
    with registry_locks(root, write=write, wait=wait):
        audit: AbstractContextManager[object] = nullcontext()
        if admin and op not in ("status", "settings", "grants", "id-plan"):
            audit = (az_audit.console(root, "tg-" + op, key) if console
                     else az_audit.action(root, uid, "tg-" + op, key))
        with audit, database(root) as db:
            row = db.execute("SELECT * FROM portal WHERE bot=?", (bot,)).fetchone()
            enabled = bool(row and row["enabled"])
            epoch = row["epoch"] if row else ""
            if op in SETTINGS:
                require(uid == owner)
                result = settings(db, bot, op, enabled, epoch, acl, expected)
                result["approval_missing"] = az_approval.missing(root)
            elif not enabled:
                require(op in ("status", "mine"))
                result = dict(enabled=False, cards=[])
            elif op in READS or op == "hwid-cancel":
                result = personal(root, db, bot, uid, op, key, epoch, expected)
            else:
                result = manage(root, db, bot, uid, op, key, expected, epoch, acl)
            require(identity(root, bot) == owner)
            if admin:
                require(authorization() == acl)
            if guide_event is not None:
                # The public handle is not the card ID. Resolve it in the same transaction
                # as the live ownership, grant and revision check above.
                name, stamp = guide_event
                require(result.get("guide") and result["stamp"] == stamp)
                binding = db.execute("SELECT card FROM bindings WHERE bot=? AND uid=? AND handle=?",
                                     (bot, uid, key)).fetchone()
                require(binding is not None)
                try:
                    az_audit.guide(root, binding["card"], name)
                except (OSError, sqlite3.Error):
                    print("Недоступен журнал помощника", file=sys.stderr)
                return {"ok": True}
            return result
