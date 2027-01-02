"""Verify recipient, input context and fresh root-owned output before contacting Telegram."""
import asyncio
from base64 import b64decode
from collections import OrderedDict
from dataclasses import dataclass
import hashlib
from html import escape, unescape
import json
import re
import socket
import struct
import time

# The gateway has a private bind of just this socket, never the menu's worker group.
CHECK = "/run/az-hub-verify.sock"
MAX = 1024 * 1024
WINDOW = 1800


def check(ok):
    if not ok:
        raise PermissionError


def number(value):
    check(type(value) is int and 0 < value < 2**52)
    return value


async def query(bot, uid, op, args):
    reader, writer = await asyncio.open_unix_connection(CHECK)
    try:
        cred = writer.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        check(struct.unpack("3i", cred)[1] == 0)
        data = json.dumps([bot, uid, op, args]).encode()
        check(len(data) <= 4096)
        writer.write(data)
        await writer.drain()
        writer.write_eof()
        result = bytearray()
        while chunk := await reader.read(65536):
            result.extend(chunk)
            check(len(result) <= MAX)
        value = json.loads(result)
        check(isinstance(value, dict) and "error" not in value)
        return value
    finally:
        writer.close()
        await writer.wait_closed()


@dataclass(frozen=True)
class Visit:
    uid: int
    generation: str
    callback: str
    message: int
    action: str
    until: float
    name_hash: str


def private(update, roles, bot):
    callback = update.get("callback_query", {})
    msg = callback.get("message") or update.get("message") or {}
    actor = (callback or msg)["from"]
    uid = number(actor["id"])
    check(not actor.get("is_bot") and msg["chat"]["type"] == "private" and number(msg["chat"]["id"]) == uid)
    check(not msg.get("business_connection_id"))
    if callback:
        check(msg["from"]["id"] == bot)
    action = callback.get("data", "")
    check(type(action) is str and len(action) <= 64)
    # No incoming text, files, invitation or credential stored in the event window.
    return Visit(uid, roles["generation"] if uid in roles["admins"] else "", callback.get("id", ""),
                 number(msg["message_id"]), action, time.monotonic() + WINDOW,
                 sha(" ".join((actor.get("first_name", "") + " " + (actor.get("last_name") or "")).split())[:100]))


def unique(raw):
    result = {}
    for key, value in raw:
        check(key not in result)
        result[key] = value
    return result


def sha(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()


def markup(fields):
    return json.loads(fields.get("reply_markup", "{}"), object_pairs_hook=unique)


def buttons(rows):
    return {"inline_keyboard": [[{"text": text, "callback_data": data} for text, data in row] for row in rows]}


def background(text, keys=None, mode=""):
    return sha(json.dumps([text, keys or {}, mode], sort_keys=True))


def audit_document(key, result):
    target = "admins:history:0" + (":" + key if key else "")
    caption = ("История карточки" if key else "Журнал действий") + f' · UTC · записей {result["count"]}'
    return background(sha(result["csv"]), buttons([[("⬅️ Назад", target)]]), caption)


def update_delivery(op, result):
    if op == "release":
        tag = result["tag"]
        url = f"https://github.com/blindtechnique/az-hub/releases/tag/{tag}"
        return background(f"🔔 Вышла стабильная версия AZ Hub {tag} · main",
                          {"inline_keyboard": [[{"text": "Что нового", "url": url}],
                                               [{"text": "🔄 Обновление", "callback_data": "upd:menu"}]]})
    if op == "base-release":
        item = ("🔄 Обновление AntiZapret", "upd:base") if result["ready"] else (
            "🔎 Проверить код AntiZapret", "upd:upstream")
        return background(result["text"], buttons([[item]]))
    return background(result["text"], mode="HTML")


def page_text(data, fragment):
    url = data["url"]
    if "#" in url or not fragment:
        return "🔗 <b>Страница подключения</b>\n" + escape(url)
    return '🔗 <a href="' + escape(url + "#azhub=" + fragment) + '">Открыть страницу подключения</a>'


def no_attachments(fields, upload):
    check(not upload and not fields.get("caption"))


def support(data, key, op, own, fields, context):
    from client_support import CLIENT, STAFF, conversation, listing, prompt_text
    staff = op in ("help-list", "help-read")
    body = fields["text"]
    keys = markup(fields)
    if not own:
        check(op in ("help-view", "help-read") and data["id"] == key)
        titles = (("Новое обращение", "Клиент дополнил обращение", "Вам передано обращение")
                  if staff else ("Администратор ответил", "Обращение закрыто"))
        check(any(body == f"💬 <b>{title}</b> · №{key[:6]}\n" + escape(data["name"]) for title in titles))
        action = (STAFF + "read:" if staff else CLIENT + "view:") + key
        check(keys == buttons([[("Открыть обращение", action)]]))
        event = {"Новое обращение":"new", "Клиент дополнил обращение":"post", "Вам передано обращение":"transfer",
                 "Администратор ответил":"reply", "Обращение закрыто":"close"}
        return "tg-help-" + next(event[t] for t in titles if body.startswith(f"💬 <b>{t}</b>"))
    if keys.get("force_reply"):
        check(keys == {"force_reply": True, "input_field_placeholder": "Введите сообщение"})
        prompt = {"help-view":"post", "help-read":"reply", "help-mine":"new"}[op]
        if prompt == "reply":
            check(data["assigned"] and data["state"] == "waiting")
            target = "клиенту " + escape(data["name"])
        elif prompt == "post":
            check(data["state"] == "answered")
            target = "администратору"
        else:
            check(not data["limited"] and data["available"])
            target = "администраторам"
        check(any(body == prompt_text(data, key, prompt, context, retry, target) for retry in (True, False)))
        return
    if op in ("help-view", "help-read"):
        last = keys["inline_keyboard"][-1][0]["callback_data"]
        origin = int(last.split(":")[-1]) if staff else int(last.rpartition(".")[2]) if "." in last else 0
        check(0 <= origin < 100000)
        expected, rows = conversation(data, int(key.partition(".")[2] or 0), origin, staff)
        check(expected == body)
    else:
        expected, rows = listing(data, key, staff)
        prefixes = ("", "✅ Обращение передано суперадмину.\n\n", "✅ Обращение передано владельцу.\n\n",
                    "Обращение изменилось или недоступно.\n\n") if staff else ("",)
        check(any(body == p + expected for p in prefixes))
    check(keys == buttons(rows))


def amnezia_qr_parts(uri):
    """AmneziaVPN qrCodeUtils framing, big-endian QDataStream QByteArray."""
    import base64
    import struct
    if not uri.startswith("vpn://"):
        return []
    data = base64.urlsafe_b64decode(uri[6:] + "=" * (-len(uri[6:]) % 4))
    count = (len(data) + 849) // 850
    if not 1 <= count <= 10:
        return []  # Keep the file and URI for very large configurations.
    parts = []
    for index in range(count):
        block = data[index * 850:(index + 1) * 850]
        header = struct.pack(">hBBI", 1984, count, index, len(block))
        parts.append(base64.urlsafe_b64encode(header + block).rstrip(b"=").decode())
    return parts


def qr_file(file, source="", index=0):
    # The source is a hint, never a permission. The gateway must regenerate the
    # same image and redeem a worker permit for the original bytes.
    if source and hasattr(file, "__dict__"):
        file._az_source = (source, index)
    return file


def verify_qr(hint, upload, method):
    import io
    import segno
    source, index = json.loads(hint)
    check(isinstance(source, str) and 0 < len(source) < 32768 and type(index) is int and 0 <= index <= 10)
    payload = amnezia_qr_parts(source)[index-1] if index else source
    image = io.BytesIO()
    segno.make(payload, error="m", micro=False).save(image, kind="png", scale=7 if index else 8, border=4)
    check(upload[1] == sha(image.getvalue()))
    return f"{method}:{index}", sha(source)


def receipt(upload):
    name, _ = upload
    return name in {"restore.txt", "instructions.txt"} or bool(
        re.fullmatch(r"(hub|backup)-[A-Za-z0-9._-]+\.tar\.gz\.enc(?:\.part[0-9]{3})?", name))


class Policy:
    def __init__(self, bot, rpc=query):
        self.bot = number(bot)
        self.username = None
        self.rpc = rpc
        self.events = OrderedDict()
        self.spent = OrderedDict()
        self.prompt_context = OrderedDict()

    async def read(self, uid, op, *args):
        return await asyncio.wait_for(self.rpc(self.bot, uid, op, list(args)), 12)

    async def observe(self, updates):
        if not updates:
            return
        roles = await self.read(self.bot, "roles")
        for update in updates:
            try:
                key = update["update_id"]
                check(type(key) is int and key >= 0)
                if key not in self.events:
                    self.events[key] = private(update, roles, self.bot)
            except (TypeError, KeyError, ValueError, PermissionError, AttributeError):
                continue
        while len(self.events) > 2048:
            self.events.popitem(last=False)

    def spend(self, key):
        # Claim before the outbound request. An ambiguous timeout never grants another send.
        now = time.monotonic()
        while self.spent and next(iter(self.spent.values())) < now:
            self.spent.popitem(last=False)
        check(key not in self.spent and len(self.spent) < 32768)
        self.spent[key] = now + WINDOW

    async def notice(self, event, uid, op, key):
        digest = sha(json.dumps([event.uid, key]))
        check((await self.read(uid, "take", "event", op, digest, True))["ok"])

    async def authorize_link(self, uid, text):
        # A visible link or an HTML copy block. The title alone never authorizes a send.
        value = unescape(text)
        if invite := re.search(r"https://t\.me/(\w+)\?start=tg_([\w-]{32})(?:\s|$)", value):
            check(invite[1] == self.username)
            check((await self.read(uid, "take", "asset", "invite", sha(invite[2]), True))["ok"])
            return True
        parts = value.splitlines()
        if len(parts) < 2:
            return False
        line = parts[1]
        if line.startswith("<code>") and line.endswith("</code>"):
            line = line[6:-7]
            protected = "://" in line or "AmneziaVPN" in parts[0]
        else:
            protected = parts[0].startswith(("Страница подключения · ", "✈️ MTProxyL")) and "://" in line
        if not protected:
            return False
        check((await self.read(uid, "take", "asset", "link", sha(line), True))["ok"])
        return True

    async def personal(self, event, uid, method, fields, upload, proof):
        op, key, stamp, *arg = proof
        audit = None
        check(all(type(x) is str and len(x) <= 160 for x in proof) and stamp)
        own = event.uid == uid
        check(method == "sendMessage" or own)
        check(fields.keys() <= {"chat_id", "text", "parse_mode", "reply_markup", "protect_content",
                                "link_preview_options", "message_id", "caption", "document", "photo"})
        check(fields.get("parse_mode") == "HTML")
        if "link_preview_options" in fields:
            check(json.loads(fields["link_preview_options"], object_pairs_hook=unique) == {"is_disabled": True})
        if op in ("file", "mt"):
            check(len(arg) == 1 and own and event.action == f"mine:{op}:{key}:{arg[0]}")
        else:
            check(not arg and method in ("sendMessage", "editMessageText"))
            no_attachments(fields, upload)
        data = await self.read(uid, op, key, arg[0] if arg else "")
        check(stamp == data["stamp"])
        if op == "file":
            from client_downloads import caption
            check(method == "sendDocument" and not markup(fields))
            check(upload == (data["filename"], sha(b64decode(data["content"], validate=True))))
            check(fields["caption"] == caption(data))
        elif op == "mt":
            from client_downloads import _proxy
            png, text = await asyncio.to_thread(_proxy, data)
            check(method == "sendPhoto" and fields.get("protect_content") == "true" and not markup(fields))
            check(upload == ("mtproxyl.png", sha(png)) and fields["caption"] == text)
        elif op == "page":
            check(own and not markup(fields) and method == "sendMessage")
            fragment = ""
            if event.action != "mine:page:" + key:
                import client_guide as guide
                card = await self.read(uid, "card", key, "")
                check(card.get("page"))
                if entry := guide.ENTRY.fullmatch(event.action):
                    fragment = entry[1]
                    check(entry[2] == key and fragment in ("manual", "router", "proxy"))
                    check(fragment == "manual" or card.get("page_" + fragment))
                else:
                    route = guide.ACTION.fullmatch(event.action)
                    check(route and route[1] == key and route[5] == "open")
                    platform = guide.PLATFORMS[int(route[2])]
                    item = guide._current(card, platform, route[3], route[4], route[6])
                    fragment = guide._fragment(item, platform, route[3], route[4])
                    audit = ("guide-open", card["stamp"])
            check(fields["text"] == page_text(data, fragment))
        elif op.startswith("help-"):
            context = ""
            if op == "help-mine" and markup(fields).get("force_reply"):
                import client_guide as guide
                visit = guide.ACTION.fullmatch(event.action)
                if visit and (visit[5] or "").startswith("ask"):
                    check(key == visit[1])
                    platform = guide.PLATFORMS[int(visit[2])]
                    card = await self.read(uid, "card", key, "")
                    item = guide._current(card, platform, visit[3], visit[4], visit[6])
                    context = guide._summary(item, platform, visit[4], int(visit[5][-1]))
                    if own:
                        audit = ("guide-support", card["stamp"])
                elif not event.action and "К сообщению будет добавлено\n" in fields["text"]:
                    # A correction of invalid input still belongs to the active prompt.
                    context = self.prompt_context.get((uid, key, stamp), "")
                if context:
                    self.prompt_context[uid, key, stamp] = context
                    if len(self.prompt_context) > 1024:
                        self.prompt_context.popitem(last=False)
            notice = support(data, key, op, own, fields, context)
            if notice:
                await self.notice(event, uid, notice, [key, data["version"]])
        elif op == "rq-result":
            from client_requests import decision_text
            check(method == "sendMessage" and not markup(fields) and fields["text"] == decision_text(data))
            await self.notice(event, uid, "decision", key)
        else:
            check(own and op in {"mine", "card", "files", "devices", "rq-menu"})
            menu(op, key, uid, data, fields, event.action)
            if op == "card" and data.get("guide"):
                import client_guide as guide
                visit = guide.ACTION.fullmatch(event.action)
                if visit and visit[5] and not guide.access_hold(dict(access=data, budget=data["budget"]), time.time()):
                    kind = "guide-issue" if visit[5].startswith("issue") else {"s": "guide-save", "f": "guide-forget"}.get(visit[5])
                    if kind:
                        guide._current(data, guide.PLATFORMS[int(visit[2])], visit[3], visit[4], visit[6])
                        audit = (kind, stamp)
        check(time.monotonic() < event.until)
        return audit

    async def admit(self, method, fields, upload, context):
        event_id, proof = context
        check(event_id is None or type(event_id) is int)
        event = self.events.get(event_id)
        if event_id is not None:
            check(event and event.until > time.monotonic())
        if method == "answerCallbackQuery":
            check(event and event.callback and fields["callback_query_id"] == event.callback and "url" not in fields)
            return
        check(re.fullmatch("[1-9][0-9]{0,15}", fields["chat_id"]))
        uid = number(int(fields["chat_id"]))
        own = bool(event and event.uid == uid)
        if method in ("deleteMessage", "sendChatAction"):
            check(own)
            return
        if method.startswith("edit"):
            check(own and re.fullmatch("[1-9][0-9]{0,15}", fields.get("message_id", "")))
        if proof is not None:
            check(event and type(proof) is list and 3 <= len(proof) <= 4)
            if proof[0] in ("help-list", "help-read") and own:
                state = await self.read(uid, "roles")
                check(event.generation == state["generation"] and uid in state["admins"])
            if method.startswith("edit"):
                check(int(fields["message_id"]) == event.message)
            audit = await self.personal(event, uid, method, fields, upload, proof)
            # Multiple admins may receive different notifications for the same action.
            self.spend((event_id, uid, "client", proof[0], proof[1]))
            if audit:
                check((await self.read(uid, "guide", proof[1], *audit))["ok"])
                check(time.monotonic() < event.until)
            return
        if upload and upload[0].lower().endswith(".csv"):
            check(own and event.generation and event.generation == (await self.read(uid, "roles"))["generation"])
            check(method == "sendDocument" and fields.get("protect_content") == "true")
            check(fields.keys() <= {"chat_id", "document", "caption", "protect_content", "reply_markup"})
            digest = background(upload[1], markup(fields), fields["caption"])
            check((await self.read(uid, "take", "audit", upload[0], digest, True))["ok"])
            return
        if upload and receipt(upload):
            check(method == "sendDocument" and not markup(fields) and (not event or own))
            check(fields.keys() <= {"chat_id", "document", "caption", "parse_mode"})
            check(fields.get("parse_mode", "") == ("" if upload[0].endswith(".txt") else "HTML"))
            if own:
                state = await self.read(uid, "roles")
                check(event.generation and event.generation == state["generation"])
            digest = sha(json.dumps([upload[1], fields["caption"]]))
            check((await self.read(uid, "take", "archive", upload[0], digest, own))["ok"])
            return
        if not event:
            check(method == "sendMessage" and not upload)
            check(fields.keys() <= {"chat_id", "text", "parse_mode", "reply_markup"})
            digest = background(fields["text"], markup(fields), fields.get("parse_mode", ""))
            check((await self.read(uid, "take", "message", "", digest, False))["ok"])
            return
        state = await self.read(uid, "roles")
        active = event.uid in state["admins"] and (event.generation == state["generation"]
                  or (event.generation and event.uid == state["owner"]))
        if own and active and not event.action.startswith("mine:"):
            if upload:
                check(event.generation == state["generation"])
                if hint := fields.pop("az_qr", ""):
                    name, digest = await asyncio.to_thread(verify_qr, hint, upload, method)
                else:
                    name, digest = method, upload[1]
                check((await self.read(uid, "take", "asset", name, digest, True))["ok"])
                self.spend((event_id, uid, method, upload[1]))
            elif fields.get("text") and await self.authorize_link(uid, fields["text"]):
                check(event.generation == state["generation"])
                self.spend((event_id, uid, "link", sha(fields["text"])))
            return
        check(method in ("sendMessage", "editMessageText") and not upload)
        check(fields.keys() <= {"chat_id", "text", "message_id", "reply_markup", "parse_mode",
                                "protect_content", "disable_notification", "link_preview_options"})
        if "link_preview_options" in fields:
            check(json.loads(fields["link_preview_options"], object_pairs_hook=unique) == {"is_disabled":True})
        if own:
            static(fields, uid, admin=bool(active))
            return
        check(method == "sendMessage")
        if uid in state["admins"] and markup(fields).get("inline_keyboard"):
            await self.staff_notice(event, uid, fields)
            self.spend((event_id, uid, "staff"))
            return
        from client_portal import LINKED
        check(active and fields["text"] == LINKED and not markup(fields))
        check((await self.read(uid, "mine", "", ""))["cards"])
        await self.notice(event, uid, "linked", "")
        self.spend((event_id, uid, "linked"))


    async def staff_notice(self, event, uid, fields):
        from client_requests import admin_notice
        body = fields["text"]
        keys = markup(fields)
        action = keys["inline_keyboard"][0][0]["callback_data"]
        if body == "Клиент открыл приглашение. Сверьте Telegram ID перед подтверждением.":
            check(re.fullmatch(r"hub:tg:[a-f0-9]{20}", action))
            check(keys == buttons([[("Проверить привязку", action)]]))
            return await self.notice(event, uid, "tg-claim", action[7:])
        check(re.fullmatch(r"rq:view:[0-9a-f]{20}", action))
        rid = action[8:]
        visit = re.fullmatch(r"mine:q:s:([a-f0-9]{20}|-):[a-z0-9]{1,14}:[a-f0-9]{16}",event.action)
        check(visit and fields.get("parse_mode") == "HTML")
        data = {"history": []}
        name = ""
        if body != "📨 Новая заявка клиента":
            data = await self.read(event.uid, "rq-menu", visit[1], "")
            if visit[1] == "-":
                prefix = "👤 Telegram · "
                line = body.splitlines()[1]
                if line.startswith(prefix):
                    name = unescape(line[len(prefix):])
                    check(sha(name) == event.name_hash)
        expected, rows = admin_notice(rid, data, name)
        check(body == expected and keys == buttons(rows))
        await self.notice(event, uid, "tg-rq-submit", rid)


def static(fields, uid, *, admin):
    import client_portal as portal
    from quick_keyboard import MINE, SUPPORT, layout
    text = fields["text"]
    keys = markup(fields)
    if text in {portal.UNAVAILABLE, portal.EMPTY, portal.BUSY, portal.SUPPORT_STALE, portal._pending(uid)}:
        return check(keys in ({}, buttons(portal.CHECK), buttons([portal.back("mine:list:0")])))
    check(text in ("⌨️ Клавиатура скрыта. Показать — /keyboard", "⌨️ Быстрые переходы. Скрыть — /keyboard",
                   "⌨️ Быстрые переходы недоступны. Откройте /start.",
                   "⌨️ Настройка недоступна. Повторите /keyboard позже."))
    if keys == {"remove_keyboard": True}:
        return
    layouts = [((MINE, SUPPORT),)]
    if admin:
        layouts.extend(layout(admin=True, clients=clients, portal=True, linked=linked)
                       for clients in (True, False) for linked in (True, False))
    check(any(keys == {"keyboard":[[{"text": label} for label in row] for row in rows],
                       "resize_keyboard":True, "is_persistent":True} for rows in layouts))


def check_menu(fields, text, rows, *, toggle=False, dynamic=False):
    keys = markup(fields)
    if toggle and keys.get("inline_keyboard"):
        from quick_keyboard import CLIENT_ACTION, HIDE, SHOW
        last = keys["inline_keyboard"][-1]
        if len(last) == 1 and CLIENT_ACTION.fullmatch(last[0]["callback_data"]):
            check(last[0]["text"] in (HIDE, SHOW))
            rows = rows + [[(last[0]["text"], last[0]["callback_data"])]]
    check(keys == buttons(rows))
    if dynamic:
        # Traffic and clock readings can advance during a second read. Only send the fresh view.
        fields["text"] = text
    check(fields["text"] == text)


def mine(data, fields, action):
    import client_portal as portal
    cards = data["cards"]
    if not cards:
        if data.get("partial"):
            return check_menu(fields, portal.PARTIAL, portal.CHECK)
        if data.get("waiting"):
            return check_menu(fields, "⏳ Администратор ещё не подтвердил привязку.", portal.CHECK)
        check(data.get("intake"))
        if data.get("requests"):
            return check_menu(fields, "⏳ Заявка на доступ отправлена.", [[("Посмотреть заявку", "mine:q:m:-")]])
        return check_menu(fields, "👤 <b>Мой доступ</b>\n\nМожно запросить первый доступ. "
                          "Если у вас уже есть профиль, попросите приглашение у администратора.",
                          [[("📝 Заявка на доступ", "mine:q:m:-")]])
    help_menu = fields["text"].startswith("💬")
    cards = portal.choices(data, help_menu)
    if not cards:
        return check_menu(fields, portal.LOCAL_HELP, [portal.back("mine:list:0")])
    page = action.split(":")[-1]
    index = min(int(page) if page.isdigit() else 0, (len(cards)-1)//portal.BATCH)
    part, nav = portal._pages(cards, index, "mine:help:" if help_menu else "mine:list:")
    prefix = "mine:s:mine:" if help_menu else "mine:card:"
    rows = [[(i["name"][:60], prefix+i["handle"])] for i in part]
    if help_menu:
        return check_menu(fields, "💬 <b>Поддержка</b>\n\nПо какой карточке вопрос?",
                          rows + nav + [portal.back("mine:list:0")])
    check_menu(fields, portal.choose_text(data), rows + nav, toggle=True)


def menu(op, key, uid, data, fields, action):
    if op == "mine":
        return mine(data, fields, action)
    if op == "card":
        import client_guide as guide
        import client_portal
        if entry := guide.ENTRY.fullmatch(action):
            check(entry[2] == key and entry[1] in ("connect", "ways"))
            return check_menu(fields, *guide._entry(data, entry[1], entry[3]))
        if visit := guide.ACTION.fullmatch(action):
            check(visit[1] == key)
            return check_menu(fields, *guide.screen(data, uid, visit))
        view, page = "card", 0
        if match := re.fullmatch(r"mine:(card|profiles|details|usage):([a-f0-9]{20})(?::([0-9]+))?", action):
            check(match[2] == key)
            view, page = match[1], int(match[3] or 0)
        return check_menu(fields, *client_portal._card(data, view, page), toggle=view == "card", dynamic=True)
    if op == "files":
        import client_downloads
        match = re.fullmatch(r"mine:files:([0-9a-f]{20}):([0-9]{1,5})(?::([0-9a-f]{20}))?", action)
        check(match and match[1] == key)
        return check_menu(fields, *client_downloads.render(data, key, action, match))
    if op == "rq-menu":
        import client_requests
        match = re.fullmatch(r"mine:q:([mkpsc]):([0-9a-f]{20}|-)(?::([a-z0-9]{1,14})(?::[0-9a-f]{16})?)?", action)
        check(match and (match[2] == key or match[1] == "c"))
        return check_menu(fields, *client_requests.render(data, key, match[1], match[3]))
    import client_hwid
    check(op == "devices")
    if page := re.fullmatch(r"mine:devices:([a-f0-9]{20}):([0-9]{1,5})", action):
        check(page[1] == key)
        return check_menu(fields, *client_hwid.listing(data, key, int(page[2])))
    match = re.fullmatch(r"mine:h:([vprc]):([a-f0-9]{20}):([a-f0-9]{12})(?::[a-f0-9]{20})?", action)
    check(match and match[2] == key)
    tag = match[3]
    item = data["items"][tag]
    if match[1] == "p" and item["reset"]:
        ticket = markup(fields)["inline_keyboard"][0][0]["callback_data"].split(":")[-1]
        check(re.fullmatch("[0-9a-f]{20}", ticket))
        return check_menu(fields, *client_hwid.preview(item, key, tag, {"confirm":ticket}))
    text, rows = client_hwid.detail(data, key, tag)
    if match[1] == "r":
        note = ("✅ Привязка HWID сброшена. Обновите подписку на нужном устройстве по прежней ссылке.\n\n"
                if fields["text"].startswith("✅") else
                "Сброс не подтверждён. Проверьте состояние устройства. Повтора не будет.\n\n")
        text = note + text
    check_menu(fields, text, rows)
