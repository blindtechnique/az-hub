"""Offline integration driver. Run only in a disposable VM using the isolated unit."""
import asyncio
import errno
import os
from pathlib import Path
import pwd
import socket
import sys
import time

installed = Path("/run/az-hub-frontend/bot")
code = installed if installed.exists() else Path("/usr/lib/az-hub-bot/bot")
sys.path.insert(0, str(code))
from aiogram.client.session.base import BaseSession
from aiogram.types import ReplyKeyboardMarkup, ReplyKeyboardRemove, Update, User
import awg_bot as app
import registry_reader


def limits():
    assert registry_reader.isolated() and os.geteuid() == pwd.getpwnam("az-hub-bot").pw_uid != 0
    assert 0 not in os.getgroups()
    status = dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    assert int(status["NoNewPrivs"]) == 1
    assert int(status["Seccomp"]) == 2
    for name in ("CapEff","CapBnd","CapAmb","CapPrm"):
        assert not int(status[name], 16), name
    for path in ("/root/az-lab-secret", "/run/az-hub/isolated-lab.env", "/opt/antizapret-awg/bot.env", "/opt/antizapret-awg/stats.db",
                 "/var/lib/az-hub/state/bot.env", "/var/lib/az-hub/state/stats.db", "/var/lib/az-hub/state/client-registry.json",
                 "/etc/wireguard/antizapret.conf","/etc/antizapret-vless/state.json", "/run/az-hub-root-marker"):
        try:
            with open(path, "rb"):
                raise AssertionError("private file accessible")
        except (PermissionError,FileNotFoundError):
            pass
    assert not Path("/tmp/az-lab-host").exists()
    for path in ("/etc/az-lab-write", str(code / "awg_bot.py"),
                 "/etc/systemd/system/awg-bot.service" if code == installed else "/run/systemd/system/az-hub-bot-isolated.service"):
        try:
            fd = os.open(path, os.O_WRONLY | (os.O_CREAT | os.O_EXCL if path == "/etc/az-lab-write" else 0))
        except OSError as exc:
            assert exc.errno in (errno.EROFS,errno.EACCES,errno.EPERM)
        else:
            os.close(fd)
            raise AssertionError("unexpected write access")
    try:
        socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0).close()
    except OSError as exc:
        assert exc.errno in (errno.EPERM, errno.EAFNOSUPPORT)
    else:
        raise AssertionError("NETLINK available")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM):
        pass
    state = Path(os.environ["STATE_DIRECTORY"])
    assert state.stat().st_uid == os.geteuid() and state.stat().st_mode & 0o077 == 0
    with (state/"probe").open("w") as f:
        f.write("ok")
    assert (state/"probe").stat().st_mode & 0o077 == 0
    print("PASS systemd: UID, capabilities, NNP, seccomp, private files, private tmp, state, AF", flush=True)


class Offline(BaseSession):
    """No Telegram credentials or network. All handlers, filters and storage are real."""
    def __init__(self):
        super().__init__()
        self.started = asyncio.Event()
        self.me = User(id=123456, is_bot=True, first_name="Lab", username="lab_bot")
        self.output = []
        self.files = []
        self.receipts = []
        self.notices = []
        self.upload = b""

    async def close(self):
        pass

    async def stream_content(self, *args, **kwargs):
        assert os.environ.get("TEST_ARCHIVES") and self.upload
        yield self.upload

    async def make_request(self, bot, method, timeout=None):
        api = method.__api_method__
        if api == "getFile" and os.environ.get("TEST_ARCHIVES"):
            from aiogram.types import File
            return File(file_id="offline", file_unique_id="lab", file_path="offline")
        if api == "sendDocument" and os.environ.get("TEST_ARCHIVES"):
            data = b"".join([part async for part in method.document.read(bot)])
            self.receipts.append((method.chat_id, method.document.filename, data))
            return True
        if api == "getChat":
            return User(id=method.chat_id, is_bot=False, first_name="User", username="trial"+str(method.chat_id))
        if api == "getMe":
            return self.me
        if api == "getUpdates":
            self.started.set()
            await asyncio.Event().wait()
        if api in ("setMyCommands", "answerCallbackQuery", "sendChatAction"):
            return True
        if api == "deleteMessage" and (os.environ.get("TEST_DELIVERY") or os.environ.get("TEST_ARCHIVES")):
            self.files.append((api, method.chat_id))
            return True
        if api in ("sendPhoto", "sendDocument") and (os.environ.get("TEST_PROFILES") or os.environ.get("TEST_DELIVERY")):
            upload = method.photo if api == "sendPhoto" else method.document
            data = b"".join([part async for part in upload.read(bot)])
            assert data and method.protect_content is not True and not bot.default.protect_content
            if api == "sendPhoto":
                assert data.startswith(b"\x89PNG")
            self.files.append((api, method.chat_id))
            return True
        if api == "sendMessage" and method.text.startswith("🖥 <b>AZ Hub ·"):
            self.notices.append(method)
            return True
        if api == "sendMessage" and isinstance(method.reply_markup, (ReplyKeyboardMarkup, ReplyKeyboardRemove)):
            assert method.protect_content and method.disable_notification and method.text.startswith("⌨️")
            return True
        if api in ("sendMessage", "editMessageText"):
            self.output.append(method)
            return True
        raise AssertionError(api)


class Walk:
    def __init__(self, session):
        self.session = session
        self.seq = 0
        self.text = ""
        self.markup = None
        self.buttons = {}

    async def visit(self, action, uid=42, *, ignored=False, sender=None, outage=False):
        self.seq += 1
        self.session.output.clear()
        person = {"id":sender or uid, "is_bot":False, "first_name":"Lab"}
        message = {"message_id":self.seq,"date":int(time.time()),"chat":{"type":"private","id":uid}}
        if action == "upload":
            doc = dict(file_id="offline", file_unique_id="lab", file_name="upload.tar.gz",
                       file_size=len(self.session.upload))
            payload = dict(message=dict(message, document=doc, **{"from":person}))
        elif action.startswith("/"):
            payload = dict(message=dict(message,text=action[2:] if action.startswith("//") else action,
                                        **{"from":person}))
        else:
            message.update(text=self.text, reply_markup=self.markup, **{"from":self.session.me.model_dump()})
            payload = dict(callback_query={"id":str(self.seq),"chat_instance":"demo","data":action,
                                           "message":message,"from":person})
        upd = Update.model_validate(dict(update_id=self.seq, **payload), context={"bot": app.bot})
        extended = any(os.environ.get(k) for k in ("TEST_PROFILES", "TEST_DELIVERY", "TEST_ARCHIVES", "TEST_COMPONENTS", "TEST_SETTINGS", "TEST_MAINTENANCE", "TEST_ADMIN", "TEST_GEO", "TEST_GROUPS", "TEST_VLUSER"))
        await asyncio.wait_for(app.dp.feed_update(app.bot, upd), 120 if extended
                               else 30 if action.startswith("hub:apply:") else 8)
        out = self.session.output
        if ignored:
            assert not out, self.seq
            return
        if extended:
            assert out and all(o.chat_id == uid for o in out), self.seq
            out = out[-1:]
        assert len(out) == 1 and out[0].chat_id == uid, self.seq
        self.text = out[0].text
        self.markup = out[0].reply_markup
        self.buttons = {b.callback_data:b.text for row in out[0].reply_markup.inline_keyboard for b in row if b.callback_data}
        assert all(len(k.encode())<=64 for k in self.buttons)
        if outage:
            assert "Служба чтения недоступна" in self.text
            return
        assert not any(word in self.text for word in ("Реестр временно", "Операция VLESS не",
                       "Не удалось открыть", "Служба чтения недоступна", "Статистика временно")), self.seq

    def button(self, prefix):
        found = [key for key in self.buttons if key.startswith(prefix)]
        assert found, (self.seq, prefix, [key.split(":")[0] for key in self.buttons])
        return found[0]

    async def back(self, expected):
        key = next(k for k, label in self.buttons.items() if "Назад" in label)
        assert key == expected, (self.seq, key.split(":")[:2], expected.split(":")[:2])
        await self.visit(key)

    async def new_files(self):
        uid = 42
        cases = (("vpn", "2.0 · Полный VPN", 1, 1), ("vpn3", "3.1 · Полный VPN", 1, 1),
                 ("vanilla", "WireGuard", 4, 2), ("ovpn", "OpenVPN", 2, 0))
        for svc, label, docs, photos in cases:
            name = "profilefiles"+svc
            await self.visit("clients:menu", uid)
            await self.visit("hub:new", uid)
            await self.visit("//"+name, uid)
            async def choose(text):
                cb, = [k for k,v in self.buttons.items() if text in v]
                await self.visit(cb, uid)
            await choose("Один протокол · бессрочно")
            await choose(label)
            if svc == "ovpn":
                await choose("10 лет")
            self.session.files.clear()
            await choose("✅ Создать")
            assert self.session.files.count(("sendDocument",uid)) == docs, (svc,self.session.files)
            assert self.session.files.count(("sendPhoto",uid)) == photos, (svc,self.session.files)
            assert "clients:menu" in self.buttons
            matches = [c for c in (await registry_reader.snapshot("list"))["clients"] if name in c["names"]]
            assert len(matches) == 1 and len(matches[0]["profiles"]) == (2 if svc == "vanilla" else 1)
            await self.visit(f"cldel:{svc}:{name}",uid)
            await self.visit(self.button("clconfirm:"),uid)
            assert "удалён" in self.text
            assert not any(name in c["names"] for c in (await registry_reader.snapshot("list"))["clients"])
            print("PASS create, deliver, delete",svc,docs,photos,flush=True)
        print(f"PASS first delivery, {self.seq} updates", flush=True)

    async def profiles(self):
        uid = 43
        name = os.environ.get("TEST_PROFILE_NAME", "profileprobe")
        assert name.startswith("profileprobe")
        start = await registry_reader.snapshot("list")
        assert not any(name in c["names"] for c in start["clients"])

        async def hit(cb):
            if not cb.startswith("/") and cb != "clients:menu":
                assert cb in self.buttons, (self.seq, cb.split(":")[:2])
            await self.visit(cb, uid)

        async def choose(label):
            keys = [k for k, text in self.buttons.items() if label in text]
            assert len(keys) == 1, (self.seq, label, list(self.buttons.values())[:6])
            await hit(keys[0])

        async def apply():
            await hit(self.button("hub:apply:"))

        await hit("clients:menu")
        await hit("hub:new")
        await hit("//"+name)
        await choose("Один протокол · на время")
        await choose("VLESS")
        await choose("1 день")
        await choose("✅ Создать")
        assert any("Happ" in o.text for o in self.session.output)
        assert ("sendPhoto", uid) in self.session.files
        assert "clients:menu" in self.buttons
        key, = [c["id"] for c in (await registry_reader.snapshot("list"))["clients"] if name in c["names"]]
        card, protocols, devices = [f"hub:{s}:{key}" for s in ("card","protocols","devices")]
        assert (await registry_reader.snapshot("show",key))["temporary"]
        await hit("clients:menu")
        await hit("hub:search")
        await hit("//"+name)
        await hit(card)
        await hit("hub:matrix:"+key)
        await hit("hub:new:"+key+":matrix")
        await choose("3.1 · Полный VPN")
        await choose("✅ Добавить")
        assert "hub:matrix:"+key in self.buttons
        assert len((await registry_reader.snapshot("show",key))["profiles"]) == 2
        print("PASS temporary VLESS, Happ QR, add AWG and return to card", flush=True)
        await hit("hub:limits:"+key)
        await hit("hub:dlimit:"+key)
        await hit("//1")
        await apply()
        await hit(devices)
        await hit("hub:dadd:"+key)
        await hit("//Телефон")
        await apply()
        await hit(devices)
        assert "hub:dadd:"+key not in self.buttons
        phone = self.button("hub:phone:")
        await hit(phone)
        await hit(self.button("hub:drename:"))
        await hit("//Телефон 2")
        await apply()
        assert "Телефон 2" in self.text
        await hit(self.button("hub:dissue:"))
        await choose("VLESS")
        await apply()
        await hit(self.button("hub:dopen:"))
        await hit(phone)
        for action in ("bind", "reset", "off"):
            await hit(next(cb for cb in self.buttons if cb.endswith(":"+action)))
            await apply()
            expected = "выключена" if action=="off" else "ожидается первый запрос"
            assert "Привязка устройства (HWID) · "+expected in self.text
        await hit(self.button("hub:dissue:"))
        await choose("2.0 · Полный VPN")
        await apply()
        assert sum(k.startswith("hub:dopen:") for k in self.buttons)==2
        await hit(self.button("hub:drevoke:"))
        await apply()
        assert phone not in self.buttons and "hub:dadd:"+key in self.buttons
        print("PASS limit, add, rename, VLESS, HWID bind/reset/off, AWG, revoke two keys", flush=True)
        await hit(card)
        for svc in ("vpn3", "vless"):
            data = await registry_reader.snapshot("show", key)
            assert not data["missing"]
            ref, = [r["ref"] for r in data["profiles"] if r["service"] == svc]
            await hit("hub:extra:"+key)
            await hit(protocols)
            await hit(f"hub:open:{key}:{ref}")
            await hit("vl:delete:"+name if svc=="vless" else f"cldel:{svc}:{name}")
            confirm = self.button("clconfirm:")
            await hit(confirm)
            assert "удалён" in self.text
            await self.visit(confirm, uid)
            assert "устарело" in self.text
            if svc != "vless":
                await self.visit(card, uid)
        end = await registry_reader.snapshot("list")
        assert [c["id"] for c in start["clients"]] == [c["id"] for c in end["clients"]]
        print(f"PASS delete, replay rejected, original inventory, {self.seq} updates", flush=True)

    async def profile_speeds(self):
        clients = (await registry_reader.snapshot("list"))["clients"]
        assert {c["name"] for c in clients} == {"labawg", "labxt", "labthree", "antizapret-client"}
        assert len(clients) == 6 and all(len(c["profiles"]) == 1 for c in clients)
        for client in clients:
            key = client["id"]
            service = client["profiles"][0]["service"]
            await self.visit("hub:card:"+key)
            for value in ("10", "0"):
                await self.visit(self.button("hub:limits:"))
                menu = "hub:speed:"+key
                assert menu in self.buttons
                await self.visit(menu)
                assert menu+":"+value in self.buttons, service
                await self.visit(menu+":"+value)
                await self.visit(self.button("hub:apply:"))
                assert "hub:limits:"+key in self.buttons, (service, value, self.text[:72])
                data = await registry_reader.snapshot("show", key)
                assert data["speed"] == {"down":int(value),"up":int(value)} and not data.get("speed_warning")
            print("PASS speed and unlimited", service, flush=True)
        print(f"PASS owner speed, {self.seq} updates", flush=True)

    async def change_limits(self):
        # Restricted to synthetic credentials in a disposable VM.
        uid = 43
        await self.visit("clients:menu", uid)
        await self.visit("hub:search", uid)
        await self.visit("//labawg", uid)
        card = self.button("hub:card:")
        key = card.split(":")[2]
        await self.visit(card, uid)
        assert "labawg" in self.text

        async def change(op, value, custom="", *, cancel=False, replay=False):
            menu = f"hub:{op}:{key}"
            direct = op == "access" and value in ("pause", "resume")
            if not direct:
                if op != "matrix":
                    await self.visit(self.button("hub:limits:"), uid)
                assert menu in self.buttons, (self.seq, op)
                await self.visit(menu, uid)
            action = (next(v for v in self.buttons if v.endswith(":awg2.vpn"))
                      if op == "matrix" else menu + ":" + value)
            assert action in self.buttons, (self.seq, op, value)
            await self.visit(action, uid)
            if op == "matrix":
                await self.visit(next(v for v in self.buttons if v.endswith(":review")), uid)
            if custom:
                await self.visit("//"+custom, uid)
            confirm = self.button("hub:apply:")
            if op == "matrix":
                assert any(v.endswith(":resume") for v in self.buttons)
            else:
                assert (card if direct else menu) in self.buttons
            if cancel:
                await self.visit(menu, uid)
                await self.visit(self.button("hub:limits:"), uid)
                assert card in self.buttons
                await self.visit(card, uid)
            else:
                await self.visit(confirm, uid)
                if op == "matrix":
                    label = next(label for cb, label in self.buttons.items() if cb.endswith(":awg2.vpn"))
                    assert card in self.buttons and label.startswith("⏸" if value == "off" else "✅")
                    await self.visit(card, uid)
                assert "hub:limits:"+key in self.buttons, (self.seq, op, self.text[:72])
            if replay or cancel:
                await self.visit(confirm, uid)
                assert "устарело" in self.text
                await self.visit(card, uid)
            data = await registry_reader.snapshot("show", key)
            if value == "pause" or op == "matrix":
                for _ in range(16):
                    if not data.get("access_warning"):
                        break
                    await asyncio.sleep(.8)
                    data = await registry_reader.snapshot("show", key)
                assert not data.get("access_warning"), ("sync", op, value)
            return data

        assert not (await change("access", "7", cancel=True))["access"].get("until")
        assert (await change("access", "7"))["access"]["until"] > time.time()
        assert (await change("access", "pause"))["access"]["paused"]
        assert not (await change("access", "resume"))["access"]["paused"]
        assert not (await change("access", "unlimited"))["access"].get("until")
        print("PASS admin term, cancellation, pause, resume, unlimited", flush=True)
        for value in ("off", "on"):
            result = await change("matrix", value)
            row = next(r for r in result["connections"]["rows"] if r["id"] == "awg2")
            assert row["vpn"] is (value == "on") and not result["access"]["disabled_modes"]
        print("PASS AWG 2.0 mode changes, return to connections and card", flush=True)
        assert (await change("budget", "10"))["budget"]["limit"] == 10 * 1024**3
        assert (await change("budget", "add", "2,5", replay=True))["budget"]["limit"] == 25 * 1024**3 // 2
        assert not (await change("budget", "0"))["budget"].get("limit")
        print("PASS quota, typed top-up, double tap, unlimited", flush=True)
        changed = await change("speed", "custom", "20/5")
        assert changed["speed"] == {"down":20, "up":5} and not changed.get("speed_warning")
        assert (await change("speed", "0"))["speed"] == {"down":0, "up":0}
        print(f"PASS asymmetric speed and removal, {self.seq} updates", flush=True)

    async def delivery(self):
        # Fixture with existing, single-mode grants for labxt and labthree.
        # Never log the body of a message, the callback nonce or the uploaded bytes.
        cards = (await registry_reader.snapshot("list"))["clients"]
        def key(name, service):
            return next(c["id"] for c in cards if any(p["service"] == service and p["name"] == name
                                                      for p in c["profiles"]))

        async def hit(prefix, uid=42):
            await self.visit(self.button(prefix), uid)

        async def sent(action, kind, uid=42):
            self.session.files.clear()
            await self.visit(action, uid)
            assert (kind, uid) in self.session.files, (self.seq, kind)
            assert self.session.files.count(("deleteMessage", uid)) == 1
            assert "clients:menu" in self.buttons
            assert sum(bool(m.reply_markup) for m in self.session.output) == 1

        await self.visit("/start", 50, ignored=True)
        client = key("labxt", "vless")
        card = "hub:card:" + client
        protocols = "hub:protocols:" + client
        await self.visit(card)
        await hit("hub:extra:")
        await hit("hub:protocols:")
        await hit("hub:open:")
        await hit("vl:download:")
        await hit("vl:files:")
        await self.back("vl:download:labxt")
        await self.back("vl:user:labxt")
        await self.back(protocols)
        await self.back("hub:extra:" + client)
        await self.back(card)
        print("PASS five Back transitions", flush=True)
        await hit("hub:give:")
        await hit("hub:sharing:")
        assert "Полный VPN" not in self.text
        await sent(self.button("hub:link:"), "sendPhoto")
        await self.visit("vl:download:labxt", 43)
        await sent(self.button("vl:app-happ-az:"), "sendPhoto", 43)
        print("PASS shared URL, subscription, QR and single home menu", flush=True)
        async def change_json():
            await self.visit("vl:policy:labxt")
            await self.visit(next(k for k,v in self.buttons.items() if "Скачивание JSON" in v))
            await hit("vl:savepolicy-")
            await hit("vl:confirm:")
            assert "vl:download:labxt" in self.buttons

        initial = (await registry_reader.snapshot("vless"))["labxt"]["page_policy"]
        if not initial[1]:
            await change_json()
        assert (await registry_reader.snapshot("vless"))["labxt"]["page_policy"][1]
        await change_json()
        assert not (await registry_reader.snapshot("vless"))["labxt"]["page_policy"][1]
        await self.visit("vl:files:labxt")
        await hit("vl:files.")
        await sent(self.button("vl:files."), "sendDocument")
        if initial[1]:
            await change_json()
        assert (await registry_reader.snapshot("vless"))["labxt"]["page_policy"] == initial
        print("PASS JSON off, admin JSON, restore", flush=True)
        for svc, name in (("vpn3","labthree"), ("vpn","labawg"), ("ovpn","antizapret-client"),
                          ("vanilla","antizapret-client")):
            await self.visit("hub:protocols:" + key(name, svc))
            await hit("hub:open:")
            if svc == "vpn3":
                await hit("hub:wg:")
                await self.back(self.button("hub:open:"))
                async def conf():
                    await hit("hub:wg:")
                    await self.visit(next(k for k in self.buttons if k.endswith(":conf")))
                    await self.visit(next(k for k in self.buttons if k.endswith(":save")))
                    await hit("hub:apply:")
                    assert any(k.startswith(("hub:files:", "cldl:")) for k in self.buttons)
                await conf()
                if any(k.startswith("hub:files:") for k in self.buttons):
                    await hit("hub:files:")
                await sent(self.button("cldl:"), "sendDocument")
                await self.visit("hub:protocols:" + key(name, svc))
                await hit("hub:open:")
                await conf()
                print("PASS client conf off, admin file, restore", flush=True)
            if any(k.startswith("hub:files:") for k in self.buttons):
                await hit("hub:files:")
            await sent(self.button("cldl:"), "sendDocument")
            if svc != "ovpn":
                assert ("sendPhoto", 42) in self.session.files
            print("PASS verified delivery", svc, flush=True)
        await self.visit("hub:sharing:" + client)
        await hit("hub:preplace:")
        assert "hub:apply:" in " ".join(self.buttons)
        await self.visit(card)
        print("PASS preview without changing existing grants", self.seq, flush=True)

    async def archives(self):
        import hashlib
        if os.environ["TEST_ARCHIVES"] == "scheduled":
            # The disposable guest seeds overdue personal and report jobs.
            import archive_bridge
            for _ in range(240):
                if len(self.session.receipts) == 3 and self.session.output:
                    break
                await asyncio.sleep(.25)
            docs = self.session.receipts
            assert len(docs) == 3 and all(uid == 43 for uid, _, _ in docs)
            assert docs[2][1] == "restore.txt"
            assert all(hashlib.sha256(data).hexdigest().encode() in docs[2][2] for _, _, data in docs[:2])
            assert len(self.session.output) == 1 and self.session.output[0].chat_id == 44
            assert "⚠️ Задание" not in self.session.output[0].text
            await archive_bridge.tick(app.archives, app.ADMINS, app.OWNER)
            assert len(docs) == 3 and len(self.session.output) == 1
            print("PASS scheduled delivery, superadmin report and no duplicates", flush=True)
            return
        await self.visit("/start", 43)
        await self.visit(self.button("menu:service"), 43)
        assert "archive:save" in self.buttons and "archive:restore" not in self.buttons
        await self.visit("archive:restore", 43, ignored=True)
        await self.visit("schedule:vps:monthly", 43, ignored=True)
        await self.visit("schedule:report:daily", 43, ignored=True)
        await self.visit("archive:save", 43)
        self.button("archive:both")
        await self.visit("schedule:menu", 43)
        assert "schedule:vps" not in self.buttons
        await self.visit("schedule:personal:weekly", 43)
        self.button("schedule:personal:off")
        await self.visit("schedule:personal:off", 43)
        for kind, uid, mode in (("vps",44,"monthly"), ("report",42,"daily"), ("report",44,"weekly")):
            await self.visit(f"schedule:{kind}:{mode}", uid)
            self.button(f"schedule:{kind}:off")
            await self.visit(f"schedule:{kind}:off", uid)
        print("PASS archive menus and schedules for all roles", flush=True)
        for uid in (42,43,44):
            await self.visit("archive:key:save", uid)
            await self.visit("//local-test-passphrase", uid)
            assert "пароль сохранён" in self.text and "local-test-passphrase" not in self.text
        await self.visit("archive:both", 43)
        docs = self.session.receipts
        assert len(docs) == 3 and all(uid == 43 for uid, _, _ in docs)
        assert docs[2][1] == "restore.txt"
        for (_, name, data), prefix in zip(docs, ("backup-", "hub-")):
            assert name.startswith(prefix) and name.endswith(".tar.gz.enc") and data.startswith(b"AWG-ENC-1\n")
            assert hashlib.sha256(data).hexdigest().encode() in docs[2][2]
        print("PASS delivered pair and restore.txt with both SHA256 digests", flush=True)
        await self.visit("archive:restore", 44)
        await self.visit(self.button("archive:load:both"), 44)
        for _, _, self.session.upload in docs[:2]:
            await self.visit("upload", 44)
        old = self.button("archive:apply:")
        await self.visit("archive:restore", 44)
        assert 44 not in app.archives._pending_restore
        await self.visit(old, 44)
        assert "устарел" in self.text
        print("PASS pair preview and cancel", flush=True)
        await self.visit("archive:load:hub")
        await self.visit("upload")
        ticket = self.button("archive:apply:")
        assert ticket != old
        await self.visit(ticket)
        assert "Восстановление завершено" in self.text
        print("PASS restored AZ Hub from the delivered file", flush=True)

    async def vless_user(self):
        assert Path("/run/az-hub/offline-vluser-test").is_file()
        name = "isoaccess"
        user = "vl:user:"+name
        cards = (await registry_reader.snapshot("list"))["clients"]
        key, = [c["id"] for c in cards if c["name"] == name]
        card = "hub:card:"+key
        async def profile():
            return (await registry_reader.snapshot("vless"))[name]
        async def confirm(uid):
            await self.visit(self.button("vl:confirm:"),uid)
            assert "Изменения сохранены" in self.text and card in self.buttons, self.seq
        async def edit(uid, op, value):
            await self.visit(user,uid)
            await self.visit(self.button("vl:"+op+":"),uid)
            assert "Общий срок и квота" in self.text and user in self.buttons
            await self.visit("//"+value,uid)
            await confirm(uid)
            return await profile()
        before = await profile()
        await self.visit("vl:renew:"+name,45,ignored=True)
        await self.visit("vl:renew:"+name,43,sender=44,ignored=True)
        await self.visit(card,43)
        await self.visit(self.button("hub:extra:"),43)
        await self.visit(self.button("hub:protocols:"),43)
        await self.visit(self.button("hub:open:"),43)
        await self.visit(self.button("vl:renew:"),43)
        await self.visit("//36501",43)
        assert not any(b.startswith("vl:confirm:") for b in self.buttons)
        await self.visit("//7",43)
        self.button("vl:confirm:")
        await self.visit(self.button(user),43)
        assert 43 not in registry_reader._pending
        assert (await profile())["expires"] == before["expires"]
        renewed = await edit(43,"renew","1")
        assert renewed["expires"] == before["expires"] + 86400
        await self.visit(card,43)
        assert "hub:limits:"+key in self.buttons
        print("PASS VLESS admin, outsider, invalid days, cancellation, renewal and Back", flush=True)
        limited = await edit(44,"quota","0,5")
        assert limited["limit"] == 2**29
        await self.visit(self.button("vl:reset-quota:"),44)
        await confirm(44)
        reset = await profile()
        assert reset["limit"] == limited["limit"] and not reset["down"] and not reset["up"]
        assert not (await edit(44,"quota","0"))["limit"]
        print("PASS superadmin VLESS quota, reset and removal", flush=True)
        await self.visit(user)
        await self.visit(self.button("vl:tls:"))
        await self.visit(self.button("vl:tls:"+name+":happ"))
        await self.back("vl:tls:"+name)
        await self.back(user)
        for option in ("edge:off","default"):
            await self.visit(self.button("vl:tls:"))
            await self.visit(self.button("vl:tls:"+name+":happ"))
            await self.visit(self.button("vl:settls:"+name+":happ:"+option))
            assert "vl:tls:"+name+":happ" in self.buttons
            await confirm(42)
            current = await profile()
            assert current["transport"]["happ"] == (["edge", False] if option != "default"
                                                    else before["transport"]["happ"])
        await self.back(card)
        assert "hub:limits:"+key in self.buttons
        print("PASS owner VLESS app settings, restore defaults and return to original card", flush=True)

    async def client_groups(self):
        # IDs of disposable, unshared test records only. Never choose by name.
        first, second, ref, incomplete = Path("/run/az-hub/offline-groups-test").read_text().split()
        card = "hub:card:"+first
        pick = "hub:pick:"+first+":0"
        merge = "hub:merge:"+first+":"+second
        await self.visit(merge, 45, ignored=True)
        await self.visit(merge, 43, sender=44, ignored=True)
        await self.visit("clients:menu",43)
        assert card in self.buttons
        await self.visit(card,43)
        await self.visit(self.button("hub:extra:"),43)
        await self.visit(self.button("hub:pick:"),43)
        assert "Совпадает имя" in self.buttons[merge]
        await self.visit(merge,43)
        assert "Объединить карточки" in self.text and card in self.buttons
        stale = self.button("hub:apply:")
        await self.visit(card,43)
        await self.visit(stale,43)
        assert "устарело" in self.text
        await self.visit(pick,43)
        await self.visit(merge,43)
        confirm = self.button("hub:apply:")
        await self.visit(confirm,44)
        assert "устарело" in self.text
        await self.visit(confirm,43)
        assert "hub:extra:"+first in self.buttons
        await self.visit(self.button("hub:extra:"),43)
        assert "hub:split:"+first in self.buttons
        print("PASS matching names, outsider, cancel, cross-user replay and admin merge", flush=True)
        await self.visit(card,44)
        await self.visit(self.button("hub:extra:"),44)
        await self.visit(self.button("hub:split:"),44)
        action = "hub:detach:"+first+":"+ref
        assert action in self.buttons and "hub:extra:"+first in self.buttons
        await self.visit(action,44)
        assert "→ отдельная карточка" in self.text and card in self.buttons
        await self.visit(self.button("hub:apply:"),44)
        assert "hub:extra:"+first in self.buttons
        await self.visit(self.button("hub:extra:"),44)
        assert "hub:split:"+first not in self.buttons
        print("PASS superadmin detach by short ID and return to source card", flush=True)
        await self.visit("hub:card:"+incomplete)
        await self.visit(self.button("hub:extra:"))
        await self.visit(self.button("hub:forget:"))
        assert "только найденные" in self.text
        await self.back("hub:card:"+incomplete)
        await self.visit(self.button("hub:extra:"))
        await self.visit(self.button("hub:forget:"))
        await self.visit(self.button("hub:apply:"))
        assert "hub:extra:"+incomplete in self.buttons
        await self.visit(self.button("hub:extra:"))
        assert "hub:forget:"+incomplete not in self.buttons
        await self.visit("hub:forget:"+incomplete)
        assert "больше нет" in self.text and "hub:card:"+incomplete in self.buttons
        print("PASS owner forget, cancellation, stale button and return", flush=True)

    async def geo_settings(self):
        assert Path("/run/az-hub/offline-geo-test").is_file()
        await self.visit("info:server", 43)
        assert "geo:status" not in self.buttons
        for action in ("status", "off", "auto-off", "external", "https", "refresh"):
            await self.visit("geo:"+action, 43, ignored=True)
        await self.visit("geo:off", 42, sender=43, ignored=True)
        await self.visit("info:server", 44)
        await self.visit(self.button("geo:status"), 44)
        assert "geo:refresh" in self.buttons
        await self.visit(self.button("geo:period"), 44)
        await self.visit(self.button("geo:auto-daily"), 44)
        assert "ежедневно" in self.text
        print("PASS geo permissions, superadmin and private chat", flush=True)
        await self.visit("info:server")
        await self.visit(self.button("geo:status"))
        await self.visit(self.button("geo:period"))
        await self.back("geo:status")
        for period, label in (("monthly","ежемесячно"), ("weekly","еженедельно"), ("off","выключено")):
            await self.visit(self.button("geo:period"))
            await self.visit(self.button("geo:auto-"+period))
            assert "Автообновление · "+label in self.text
        await self.visit(self.button("geo:refresh"))
        assert "Откройте раздел позже" in self.text
        for _ in range(25):
            await self.visit("geo:status")
            if "Последнее обновление ·" in self.text and "Проверка выполняется" not in self.text:
                break
            await asyncio.sleep(.2)
        assert "Последнее обновление ·" in self.text and "Последняя попытка" not in self.text
        print("PASS geo periods, manual update while auto disabled, new database", flush=True)
        await self.visit(self.button("geo:external"))
        assert "ipinfo.io" in self.text
        cancelled = self.button("geo:https:")
        await self.back("geo:status")
        await self.visit(cancelled)
        assert "устарело" in self.text
        await self.visit("geo:https")
        assert "устарело" in self.text
        await self.visit("geo:status")
        assert "geo:period" in self.buttons
        await self.visit(self.button("geo:external"))
        confirm = self.button("geo:https:")
        await self.visit(confirm)
        assert "Внешний HTTPS" in self.text and "geo:refresh" not in self.buttons
        await self.visit(confirm)
        assert "устарело" in self.text
        await self.visit("geo:off")
        assert "Выключено" in self.text and "geo:period" not in self.buttons
        await self.visit("geo:auto-weekly")
        assert "только для локальной базы" in self.text and "info:server" in self.buttons
        await self.visit(self.button("geo:status"))
        await self.visit(self.button("geo:local"))
        await self.visit(self.button("geo:period"))
        await self.visit(self.button("geo:auto-weekly"))
        await self.back("info:server")
        await self.back("menu:service")
        await self.back("menu:main")
        assert "clients:menu" in self.buttons
        print("PASS geo cancellation, one-time HTTPS, off, local, Back to Info and main", flush=True)

    async def admin_notices(self):
        assert Path("/run/az-hub/offline-admin-test").is_file()
        if os.environ["TEST_ADMIN"] == "restart":
            assert app.ADMINS == {42,43,44,45}
            await self.visit("/start", 45)
            await self.visit(self.button("menu:service"), 45)
            assert "upd:menu" not in self.buttons
            await self.visit("notify:menu",45)
            assert "schedule:report" not in self.buttons and "notify:set:quota:1" in self.buttons
            await self.visit("notify:threshold",45)
            assert "37%" in self.text
            await self.visit("admins:list",44)
            assert "admins:promote:45" in self.buttons
            await self.visit("admins:remove:45",44)
            await self.visit(self.button("admins:apply:"),44)
            assert "Список обновлён" in self.text and 45 not in app.ADMINS
            await self.visit("/start",45,ignored=True)
            print("PASS restart from authoritative roster, personal settings and removal", flush=True)
            return
        assert app.ADMINS == {42,43,44}
        await self.visit("notify:menu",43)
        assert not {"notify:server","schedule:report"} & self.buttons.keys()
        for key in ("admins:list","admins:add","admins:apply:deadbeef","notify:set:ssh:1",
                    "notify:server","notify:release:0","schedule:report"):
            await self.visit(key,43,ignored=True)
        for _ in range(90):
            if any("fixture-admin" in n.text for n in self.session.notices):
                break
            await asyncio.sleep(.2)
        event, = [n for n in self.session.notices if "fixture-admin" in n.text]
        assert event.chat_id == 42
        await self.visit(event.reply_markup.inline_keyboard[0][0].callback_data)
        assert "labxt" in self.text
        print("PASS private audit notification and client card", flush=True)
        await self.visit("admins:list")
        self.button("menu:settings")
        assert "@trial44" in self.text and "admins:remove:42" not in self.buttons
        await self.visit("admins:add")
        await self.visit("//45")
        cancel = self.button("admins:apply:")
        await self.visit("admins:list")
        await self.visit(cancel)
        assert "устарело" in self.text and 45 not in app.ADMINS
        await self.visit("admins:add")
        await self.visit("//45")
        add = self.button("admins:apply:")
        await self.visit(add)
        assert "Список обновлён" in self.text and 45 in app.ADMINS
        await self.visit(add)
        assert "устарело" in self.text
        await self.visit("/start",45)
        await self.visit(self.button("menu:service"),45)
        assert "upd:menu" not in self.buttons
        await self.visit("notify:threshold:custom",45)
        await self.visit("//37%",45)
        assert "37%" in self.text
        await self.visit("notify:menu",45)
        await self.visit("notify:set:quota:0",45)
        self.button("notify:set:quota:1")
        await self.visit("schedule:personal:monthly",45)
        assert "Сохранено" in self.text
        print("PASS cancel, add, replay denied, personal threshold and backup", flush=True)
        await self.visit("admins:promote:45",44)
        await self.visit(self.button("admins:apply:"),44)
        assert "@trial45" in self.text and "admins:demote:45" in self.buttons
        await self.visit("/start",45)
        await self.visit(self.button("menu:service"),45)
        assert "upd:menu" in self.buttons
        await self.visit(self.button("menu:main"),45)
        await self.visit(self.button("menu:reports"),45)
        await self.visit(self.button("schedule:report"),45)
        await self.visit("schedule:report:both",45)
        assert "Сохранено" in self.text
        self.button("menu:reports")
        await self.visit("notify:menu",45)
        await self.visit(self.button("notify:server"),45)
        await self.visit("notify:set:services:0",45)
        self.button("notify:set:services:1")
        self.button("notify:menu")
        await self.visit("notify:release:0",45)
        self.button("notify:release:1")
        await self.visit("admins:list",45)
        assert "admins:remove:42" not in self.buttons and "admins:remove:45" not in self.buttons
        await self.visit("admins:promote:43",45)
        stale = self.button("admins:apply:")
        await self.visit("admins:demote:45")
        await self.visit(self.button("admins:apply:"))
        assert "admins:promote:45" in self.buttons and "admins:demote:45" not in self.buttons
        await self.visit(stale,45,ignored=True)
        await self.visit("schedule:report",45,ignored=True)
        await self.visit("notify:menu",45)
        assert "notify:server" not in self.buttons and "notify:set:quota:1" in self.buttons
        assert "37%" in str(self.buttons)
        print("PASS delegation, server notifications, reports, demotion and stale admin buttons", flush=True)

    async def maintenance(self):
        # Offline VM only. The update broker sees fixture GitHub metadata and
        # the detached installer writes a receipt instead of replacing the OS.
        await self.visit("/start", 43)
        await self.visit(self.button("menu:service"), 43)
        assert "upd:menu" not in self.buttons
        for action in ("upd:menu", "upd:check", "upd:result", "upd:upstream", "upd:plan:main",
                       "upd:alerts:off", "updawg:safe", "upd:apply:" + "a"*20):
            await self.visit(action, 43, ignored=True)
        await self.visit("doctor:run", 43)
        assert "Диагностика" in self.text and "получить отчёт" not in self.text
        page = self.button("doctor:page:")
        await self.visit(page, 43)
        assert "Страница 2" in self.text
        probe = self.button("vl:probe:")
        await self.visit(probe, 43)
        origin = self.button("doctor:page:")
        await self.visit("//bad host", 43)
        assert "только домен" in self.text
        await self.visit("//example.org", 43)
        assert "TCP 443" in self.text and "получить отчёт" not in self.text
        await self.visit(self.button("doctor:page:"+origin[12:]), 43)
        assert "Страница 2" in self.text
        await self.visit(page, 44)
        assert "недоступен" in self.text
        print("PASS Doctor, private paging, Fake IP, exact Back and restricted updates", flush=True)
        await self.visit("vl:doctor", 44)
        assert "получить отчёт" not in self.text
        self.button("vl:settings")
        await self.visit("doctor:selftest", 44)
        assert "Проверка выдаваемых" in self.text and "получить отчёт" not in self.text
        self.button("menu:main")
        await self.visit("doctor:deep")
        assert "Диагностика" in self.text and "получить отчёт" not in self.text
        self.button("menu:main")
        print("PASS VLESS doctor, selftest and deep report", flush=True)
        for uid in (42, 44):
            await self.visit("upd:menu", uid)
            assert "AZ Hub" in self.text and "1.5.123" in self.text
            self.button("upd:alerts:off")
            self.button("upd:upstream")
            self.button("upd:doall")
        await self.visit("upd:alerts:off", 44)
        self.button("upd:alerts:on")
        await self.visit("upd:check")
        self.button("upd:alerts:off")
        await self.visit("upd:menu", 44)
        self.button("upd:alerts:on")
        await self.visit("upd:alerts:on", 44)
        await self.visit("upd:upstream")
        assert "Код AntiZapret" in self.text and "AZ-Hub" not in self.text
        await self.visit("upd:channels", 44)
        await self.visit(self.button("upd:plan:alpha"), 44)
        self.button("upd:review:")
        assert "main → alpha" in self.text
        await self.visit("updawg:safe", 44)
        assert "запущено" not in self.text
        print("PASS main, alpha, alerts per manager, upstream and stale keyboard", flush=True)
        # Never authorize an installer on an unprepared VM.
        assert "1.5.123" in self.text and Path("/run/az-hub/offline-receipt-test").is_file()
        await self.visit(self.button("upd:review:"), 44)
        apply = self.button("upd:apply:")
        await self.visit(apply, 42)
        assert "устарело" in self.text
        await self.visit(apply, 44)
        assert "Обновление запущено" in self.text
        await self.visit(apply, 44)
        assert "устарело" in self.text
        if os.environ.get("TEST_MAINTENANCE") == "interrupt":
            print("PASS stop polling during detached update", flush=True)
            return
        for _ in range(25):
            await self.visit("upd:result", 44)
            if "1.5.123" in self.text and "Проверка пройдена" in self.text:
                break
            await asyncio.sleep(.2)
        assert "Проверка пройдена" in self.text
        self.button("upd:menu")
        for uid in (42, 44):
            self.session.output.clear()
            for _ in range(2):
                await app.bot_updates.deliver_remote(app.bot, app.ADMINS, uid)
            assert len(self.session.output) == 1 and self.session.output[0].chat_id == uid
        print("PASS confirmed detached fixture, replay denied, result and manager receipts", flush=True)

    async def protocol_settings(self):
        # Only with the private fixture directory mounted in the settings unit
        # and recording stand-ins for the disruptive systemd jobs.
        await self.visit("/start",43)
        await self.visit("component:list",43)
        await self.visit("azcfg:menu",43)
        for key in ("azcfg:patchset:1","azcfg:dcoset:y","vl:settings","vl:save:"+32*"a",
                    "reconf3:preset","obf:regen:go","upd:doall"):
            await self.visit(key,43,ignored=True)
        for which in ("include-hosts","exclude-hosts","include-ips"):
            await self.visit("azcfg:edit:"+which,43)
            assert "fixture" in self.text
            self.button("azcfg:menu")
        await self.visit("azcfg:clear:include-hosts",43)
        old = self.button("azcfg:confirm:")
        await self.visit(self.button("azcfg:edit:"),43)
        await self.visit(old,43)
        assert "заново" in self.text
        await self.visit("azcfg:clear:include-hosts",43)
        old = self.button("azcfg:confirm:")
        await self.visit("azcfg:add:include-hosts",44)
        await self.visit("//new.example.org\n-old.example.org",44)
        assert "добавлено 1, удалено 1" in self.text
        await self.visit(old,43)
        assert "отменена" in self.text
        await self.visit("azcfg:edit:include-hosts",43)
        assert "new.example.org" in self.text and "old.example.org" not in self.text
        await self.visit(self.button("azcfg:clear:"),43)
        await self.visit(self.button("azcfg:confirm:"),43)
        assert "очищен" in self.text
        await self.visit(self.button("azcfg:doall"),43)
        assert "Списки обновлены" in self.text
        self.button("azcfg:menu")
        print("PASS list edit, cancel, stale and fresh clear, role restrictions and refresh", flush=True)
        await self.visit("component:list")
        await self.visit("azcfg:openvpn")
        await self.visit(self.button("azcfg:patch"))
        await self.visit(self.button("azcfg:patchset:1"))
        assert "Готово" in self.text
        await self.back("azcfg:openvpn")
        await self.visit(self.button("azcfg:dco"))
        await self.visit(self.button("azcfg:dcoset:y"))
        assert "Готово" in self.text
        await self.back("azcfg:openvpn")
        await self.back("component:list")
        print("PASS OpenVPN jobs and navigation", flush=True)
        await self.visit("component:3",44)
        await self.visit(self.button("reconf3:preset"),44)
        await self.visit(self.button("reconf3:p:medium"),44)
        await self.visit(self.button("reconf3:t:medium:auto"),44)
        once = self.button("obf:apply:")
        await self.visit(once,44)
        assert self.text.startswith("✅ Профиль слоя") and "конфиги клиентов пересозданы" in self.text
        self.button("component:3")
        await self.visit(once,44)
        assert "заново" in self.text
        await self.visit("component:2")
        await self.visit(self.button("obf:regen"))
        await self.back("component:2")
        await self.back("component:list")
        print("PASS AWG preview, confirmed job, replay rejection and back", flush=True)
        for uid, hours in ((44,7),(42,6)):
            await self.visit("vl:settings",uid)
            await self.visit(self.button("vl:field:update-hours"),uid)
            await self.visit("//"+str(hours),uid)
            await self.visit(self.button("vl:save:"),uid)
            assert "Настройки сохранены" in self.text and f"каждые {hours} ч" in self.text
            self.button("vl:settings")
        await self.visit("vl:settings")
        await self.back("component:list")
        print("PASS real VLESS interval 6 to 7 to 6, roles and navigation", flush=True)

    async def components(self):
        # Offline fixture with an existing external HTTPS address and no public home.
        await self.visit("/start", 43)
        await self.visit("component:list", 43)
        assert "azcfg:menu" in self.buttons and not any(k.startswith("component:") for k in self.buttons)
        await self.visit("azcfg:menu",43)
        self.button("azcfg:edit:")
        self.button("component:list")
        for key in ("component:add:home", "component:apply:expired", "component:status", "style:on",
                    "azcfg:openvpn", "obf:show", "vl:settings"):
            await self.visit(key, 43, ignored=True)
        await self.visit("component:list")
        await self.visit(self.button("azcfg:openvpn"))
        self.button("azcfg:dco")
        await self.back("component:list")
        for action, button in (("component:2","obf:show"), ("component:3","obf:show:3")):
            await self.visit(self.button(action))
            await self.visit(self.button(button))
            assert "не ответила" not in self.text and "<code></code>" not in self.text
            await self.back(action)
            await self.back("component:list")
        await self.visit(self.button("vl:settings"))
        assert "Настройки VLESS" in self.text and "True" not in self.text
        await self.back("component:list")
        print("PASS components: AntiZapret, OpenVPN, AWG 2.0 and 3.1, VLESS navigation", flush=True)
        if os.environ["TEST_COMPONENTS"] == "views":
            return
        await self.visit("component:list", 44)
        await self.visit(self.button("component:add:home"), 44)
        cancelled = self.button("component:apply:")
        await self.visit("component:list", 44)
        await self.visit(cancelled, 44)
        assert "устарело" in self.text
        print("PASS components: permissions, existing HTTPS and cancellation", flush=True)
        await self.visit("component:list")
        await self.visit(self.button("component:add:home"))
        apply = self.button("component:apply:")
        await self.visit(apply)
        self.button("component:status")
        assert sum("Назад" in text for text in self.buttons.values()) == 1
        await self.visit(apply)
        assert "устарело" in self.text
        for _ in range(25):
            await self.visit("component:status")
            if not self.text.startswith("⏳"):
                break
            await asyncio.sleep(.5)
        assert self.text.startswith("✅")
        await self.back("component:list")
        assert "component:home" in self.buttons and "component:add:home" not in self.buttons
        print("PASS components: install, single confirmation, status and back", flush=True)
        for uid, action, inverse in ((44, "style:off", "style:on"), (42, "style:on", "style:off")):
            await self.visit("component:home", uid)
            await self.visit(self.button(action), uid)
            await self.visit(self.button("style:save:"), uid)
            self.button(inverse)
            assert "Сохранено" in self.text
        await self.back("component:list")
        print("PASS components: public home off and on, owner and superadmin", flush=True)

    async def run(self):
        if os.environ.get("TEST_PAGE_REPAIR"):
            await self.visit("/start", 43)
            await self.visit(self.button("clients:menu"), 43)
            assert "hub:search" in self.buttons
            print("PASS isolated polling and client list during startup repair", flush=True)
            return
        if os.environ.get("TEST_VLUSER"):
            return await self.vless_user()
        if os.environ.get("TEST_GROUPS"):
            return await self.client_groups()
        if os.environ.get("TEST_GEO"):
            return await self.geo_settings()
        if os.environ.get("TEST_ADMIN"):
            return await self.admin_notices()
        if os.environ.get("TEST_MAINTENANCE") == "restart":
            for _ in range(80):
                if self.session.output:
                    break
                await asyncio.sleep(.1)
            assert [o.chat_id for o in self.session.output] == [42]
            assert "Проверка пройдена" in self.session.output[0].text
            await asyncio.sleep(.6)
            assert len(self.session.output) == 1
            assert not await asyncio.to_thread(app.bot_updates.exchange, 42, "pending")
            try:
                await asyncio.to_thread(app.bot_updates.exchange, 44, "pending")
            except ValueError:
                pass
            else:
                raise AssertionError("Revoked manager may still read reports")
            print("PASS offline restart, revoked delegate and owner acknowledgement", flush=True)
            return
        if os.environ.get("TEST_MAINTENANCE"):
            return await self.maintenance()
        if os.environ.get("TEST_SETTINGS"):
            return await self.protocol_settings()
        if os.environ.get("TEST_COMPONENTS"):
            return await self.components()
        if os.environ.get("TEST_ARCHIVES"):
            return await self.archives()
        if os.environ.get("TEST_DELIVERY"):
            return await self.delivery()
        if os.environ.get("TEST_PROFILES"):
            if os.environ["TEST_PROFILES"] == "files":
                return await self.new_files()
            return await self.profiles()
        if os.environ.get("TEST_PROFILE_SPEEDS"):
            return await self.profile_speeds()
        if os.environ.get("TEST_LIMITS"):
            return await self.change_limits()
        await self.visit("/start", 50, ignored=True)
        await self.visit("clients:menu", sender=50, ignored=True)
        for uid, full in [(43,False),(44,True),(42,True)]:
            await self.visit("/start", uid)
            await self.visit(self.button("menu:service"), uid)
            assert ("upd:menu" in self.buttons) == full
            assert ("archive:restore" in self.buttons) == full
            await self.visit("component:list", uid)
            assert ("vl:settings" in self.buttons) == full
            assert "azcfg:menu" in self.buttons
            await self.visit("menu:settings",uid)
            assert ("admins:list" in self.buttons) == full
            await self.visit(self.button("notify:menu"),uid)
            assert "schedule:report" not in self.buttons
            await self.visit("menu:reports",uid)
            assert ("schedule:report" in self.buttons) == full
        await self.visit("upd:menu",43,ignored=True)
        print("PASS owner, delegate, admin, outsider, mismatched sender, components, notifications", flush=True)
        await self.visit("schedule:report")
        await self.visit("archive:save")
        assert "archive:both" in self.buttons
        await self.visit("schedule:menu")
        assert "schedule:vps" in self.buttons
        await self.visit("info:server")
        assert "AZ-Hub" in self.text and "Xray" in self.text
        await self.visit("admins:list")
        assert "admins:promote:43" in self.buttons and "admins:demote:44" in self.buttons
        assert "admins:remove:42" not in self.buttons
        assert "@trial44" in self.text
        await self.visit("archive:restore")
        assert "archive:load:both" in self.buttons
        await self.visit("archive:restore", 43, ignored=True)
        await self.visit("clients:menu")
        await self.visit("hub:search")
        await self.visit("//labxt")
        key = self.button("hub:card:").split(":")[2]
        card = "hub:card:"+key
        await self.visit(card)
        assert "labxt" in self.text and "Трафик" in self.text and "Офлайн" in self.text
        await self.visit(self.button("hub:give:"))
        assert "hub:sharing:"+key+":give" in self.buttons
        await self.back(card)
        for op in ("access","budget","matrix","speed","devices","stats","edit"):
            parent = "extra" if op == "edit" else "limits" if op in ("access","budget","speed") else ""
            if parent:
                await self.visit(self.button(f"hub:{parent}:"))
            cb = f"hub:{op}:{key}"
            assert cb in self.buttons, op
            await self.visit(cb)
            if parent:
                await self.back(f"hub:{parent}:{key}")
            await self.back(card)
        print("PASS reports, backups, server, search, limits, devices, stats, description", flush=True)
        protocols = "hub:protocols:"+key
        await self.visit(self.button("hub:extra:"))
        await self.visit(self.button(protocols))
        await self.visit(self.button("hub:open:"))
        assert "Офлайн" in self.text
        await self.visit(self.button("vl:download:"))
        await self.visit(self.button("vl:files:"))
        await self.back("vl:download:labxt")
        await self.back("vl:user:labxt")
        await self.back(protocols)
        await self.back("hub:extra:" + key)
        await self.back(card)
        await self.visit("vl:menu")
        assert "hub:search" in self.buttons
        for cb in tuple(k for k in self.buttons if k.startswith("hub:card:")):
            await self.visit(cb)
            extra = self.button("hub:extra:")
            await self.visit(extra)
            target = self.button("hub:protocols:")
            await self.visit(target)
            action = self.button("hub:open:")
            await self.visit(action)
            if self.text == "Архивная запись сертификата OpenVPN.":
                assert set(self.buttons) == {target}
            elif "vl:download:labxt" not in self.buttons:
                await self.visit(self.button("hub:info:"))
                await self.back(action)
            await self.back(target)
            await self.back(extra)
            await self.back(cb)
        state = Path(os.environ["STATE_DIRECTORY"])
        if os.environ.get("TEST_SERVICE_FAILURE"):
            for phase in ("down", "up"):
                (state / ("ready-"+phase)).touch()
                for _ in range(150):
                    if Path("/run/az-hub/phase-"+phase).is_file():
                        break
                    await asyncio.sleep(.1)
                else:
                    raise TimeoutError(phase)
                await self.visit("clients:menu", outage=phase=="down")
            assert "hub:search" in self.buttons
            print("PASS reader outage, restart without frontend restart", flush=True)
        print(f"PASS legacy VLESS, all profiles, four back transitions, {self.seq} updates", flush=True)


async def run():
    if code == installed:
        assert "AWG_BOT_TOKEN" not in os.environ and app.bot.token == "123456:local"
    else:
        assert os.environ["AWG_BOT_TOKEN"] == "123456:offline"
    limits()
    await app.bot.session.close()
    session = app.bot.session = Offline()
    main = asyncio.create_task(app.main())
    try:
        await asyncio.wait_for(session.started.wait(), 6)
        # Direct assertions outside the Telegram dispatcher use the lab owner.
        with registry_reader.reading_as(app.OWNER):
            await Walk(session).run()
    finally:
        if session.started.is_set():
            await app.dp.stop_polling()
        await main


if __name__ == "__main__":
    asyncio.run(run())
