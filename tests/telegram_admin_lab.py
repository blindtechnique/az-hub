"""Use real aiogram dispatch and a local transport. No Telegram requests."""
import asyncio
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from telegram_recovery_lab import Local, Update, b, bot_schedule


class Transport(Local):
    def __init__(self):
        super().__init__()
        self.started = asyncio.Event()
        self.resume = asyncio.Event()
        self.late = False

    async def make_request(self, bot, method, timeout=None):
        if method.__api_method__ == "answerCallbackQuery" and self.late:
            self.late = False
            raise b.TelegramBadRequest(method=method, message="Bad Request: query is too old and response timeout expired or query ID is invalid")
        if method.__api_method__ == "getChat":
            return SimpleNamespace(username={43: "second", 44: "third"}[method.chat_id])
        result = await super().make_request(bot, method, timeout)
        if (method.__api_method__ in ("sendDocument", "sendMessage") and method.chat_id == 43
                and not self.started.is_set()):
            self.started.set()
            await self.resume.wait()
        return result


async def main(root):
    transport = Transport()
    b.bot.session = transport
    b.dp.message.filter(b.private_admin)
    b.dp.callback_query.filter(b.private_admin)
    b.bot_admins.install_guards(b.dp, b.bot, b.is_admin)
    b.UPDATE_ROOT = b.bot_updates.UPDATE_ROOT = root
    config = root / "bot.env"
    config.write_text("AWG_BOT_ADMINS=42,43\n")
    bot_schedule.tasks = bot_schedule.schedule.Schedules(root / "schedules")
    b.OVPN_DIR = str(root)
    for mode in ("antizapret", "vpn"):
        (root / mode).mkdir()
        (root / mode / f"{mode}-demo.ovpn").write_bytes(b"fixture")

    async def feed(value, uid=42, *, text=False, chat=None, markup=None, document=False):
        user = dict(id=uid, is_bot=False, first_name="Demo", username="owner" if uid == 42 else "second")
        msg = dict(message_id=1, date=1, chat=dict(type="private", id=chat or uid), from_user=user)
        if document:
            msg["document"] = dict(file_id=value, file_unique_id=value, file_size=len(transport.files[value]),
                                   file_name="icon.png", mime_type="image/png")
            payload = dict(message=msg)
        elif text:
            msg["text"] = value
            payload = dict(message=msg)
        else:
            if markup is not None:
                msg["reply_markup"] = markup
            payload = dict(callback_query=dict(id="id", from_user=user, chat_instance="local", data=value, message=msg))
        update = Update.model_validate(dict(update_id=len(transport.calls)+1, **payload))
        await b.dp.feed_update(b.bot, update)

    def buttons():
        return {btn.text: btn.callback_data for row in transport.calls[-1].reply_markup.inline_keyboard for btn in row}

    def confirm():
        return next(v for v in buttons().values() if v.startswith("admins:apply:"))

    with patch.object(b, "stats", return_value="offline"), patch.object(b, "versions", return_value="fixture"):
        await feed("admins:list", uid=42, chat=43)
        assert not transport.calls
        await feed("menu:settings", uid=43)
        assert "admins:list" not in buttons().values()
        await feed("admins:remove:42", uid=43)
        assert transport.calls[-1].__api_method__ == "answerCallbackQuery"
        await feed("menu:settings")
        await feed(buttons()["👤 Администраторы и права"])
        assert "@owner" in transport.calls[-1].text
        assert buttons()["Убрать @second"] == "admins:remove:43"
        await feed(buttons()["Повысить"])
        assert "суперадмина" in transport.calls[-1].text
        await feed(confirm())
        assert b.bot_updates.configured_managers() == {42,43}
        await feed("menu:service", uid=43)
        assert {"archive:restore","upd:menu"} <= set(buttons().values())
        await feed("menu:reports", uid=43)
        assert "schedule:report" in buttons().values()
        await feed("admins:list")
        await feed(buttons()["Понизить"])
        await feed(confirm())
        assert b.bot_updates.configured_managers() == {42}
        await feed("menu:service", uid=43)
        assert not {"archive:restore","upd:menu"}.intersection(buttons().values())
        await feed("admins:list")
        await feed(buttons()["➕ Добавить администратора"])
        await feed("44", text=True)
        assert "@third" in transport.calls[-1].text
        stale = confirm()
        await feed(buttons()["⬅️ Назад"])
        await feed(stale)
        assert "устарело" in transport.calls[-1].text and 44 not in b.ADMINS
        await feed(buttons()["⬅️ Назад"])
        assert "admins:list" in buttons().values()
        await feed(buttons()["⬅️ Назад"])
        assert "menu:service" in buttons().values()
        print("Owner, private chat, usernames, cancelled confirmation and Back OK")

        with (patch.object(b, "standalone_vless", return_value=False),
              patch.object(b.bot_updates, "read_update", return_value={"phase": "ok"})):
            await feed("upd:menu")
            await feed(buttons()["📋 Результат обновления"])
            assert "Проверка пройдена" in transport.calls[-1].text
            await feed(buttons()["⬅️ Назад"])
            assert "upd:check" in buttons().values()
            assert buttons()["⬅️ Назад"] == "menu:service"

        async def vless(*args):
            if args == ("list", "--all"):
                return {"demo": dict(expires=0, pages=True, file_transports=["tcp"])}
            if args == ("settings",):
                return {"base": "https://example.org", "app_subscriptions": True, "port": 443}
            if args == ("online", "demo"):
                return dict(online=False, addresses=[])
            if args == ("prepare", "renew", "demo", "42", "7"):
                return "b" * 32
            assert args == ("confirm", "b" * 32, "42"), args

        with (patch.object(b, "hub_script", return_value=Path(__file__)),
              patch.object(b, "hub_call", AsyncMock(return_value=dict(clients=[
                  dict(id="merged", profiles=[dict(service="vless", name="demo")])]))),
              patch.object(b, "vl_call", side_effect=vless) as cli):
            await feed("vl:user:demo")
            assert not any(action.startswith("vl:connect") for action in buttons().values())
            for old in ("connect", "connect-az", "connect-vpn", "connect-both"):
                await feed(f"vl:{old}:demo")
                assert buttons()["Открыть карточку"] == "hub:card:merged"
            await feed(buttons()["⬅️ Назад"])
            assert "vl:download:demo" in buttons().values()
            await feed(buttons()["📥 Скачать конфиг"])
            await feed(buttons()["Все конфиги"])
            for expected in ("vl:download:demo", "vl:user:demo", "hub:protocols:merged"):
                assert buttons()["⬅️ Назад"] == expected, buttons()
                if not expected.startswith("hub:"):
                    transport.late = expected == "vl:user:demo"
                    await feed(expected, markup=transport.calls[-1].reply_markup)
                    assert not transport.late
            await feed(buttons()["📅 Срок VLESS"])
            await feed("7", text=True)
            await feed(buttons()["Подтвердить в течение 2 минут"], markup=transport.calls[-1].reply_markup)
            cli.assert_any_await("confirm", "b" * 32, "42")
            assert "Изменения сохранены" in transport.calls[-1].text
            assert buttons()["⬅️ Назад"] == "hub:card:merged"
            print("Update result and VLESS renewal return to the expected menus OK")

        pending = asyncio.create_task(feed("cldl:ovpn:demo", uid=43))
        try:
            await asyncio.wait_for(transport.started.wait(), 5)
            await feed("admins:remove:43")
            await feed(confirm())
            assert b.ADMINS == {42} and config.read_text() == "AWG_BOT_ADMINS=42\n"
            before = len(transport.calls)
            await feed("cldl:ovpn:demo", uid=43)
            assert len(transport.calls) == before
            await feed("admins:add")
            await feed("43", text=True)
            await feed(confirm())
            assert "Список обновлён" in transport.calls[-1].text
            assert b.ADMINS == {42, 43}
        finally:
            transport.resume.set()
            await pending
        assert list(transport.files) == ["antizapret-demo.ovpn"]
        await feed("cldl:ovpn:demo", uid=43)
        assert list(transport.files) == ["antizapret-demo.ovpn", "vpn-demo.ovpn"]
        assert "menu:service" in buttons().values()
        print("Revocation between files, re-grant, fresh export and main menu OK")

        transport.started.clear()
        transport.resume.clear()
        with patch.object(b, "vl_call", AsyncMock(side_effect=[
                {"demo": {"expires": 0}}, {"happ": "https://example.org/fixture"}])), \
                patch.object(b.vless_delivery, "qr_png", return_value=b"fixture"):
            pending = asyncio.create_task(feed("vl:app-happ-az:demo", uid=43))
            try:
                await asyncio.wait_for(transport.started.wait(), 5)
                assert "example.org/fixture" in transport.calls[-1].text
                await feed("admins:remove:43")
                await feed(confirm())
                before = len(transport.calls)
            finally:
                transport.resume.set()
                await pending
            assert len(transport.calls) == before
            assert not any(m.__api_method__ == "sendPhoto" for m in transport.calls)
            print("Revocation during VLESS link delivery stops the QR and menu OK")

        def export(args, **kwargs):
            base = Path(args[args.index("--outdir")+1]) / args[args.index("--name")+1]
            if "--snapshot" in args:
                Path(str(base)+"-am.conf").write_bytes(Path(args[2]).read_bytes())
            Path(str(base)+".conf.png").write_bytes(b"fixture")
            Path(str(base)+".vpn").write_text("vpn://fixture")
            return 0, "", ""

        for svc in ("antizapret", "vpn", "vpn31"):
            (root / svc).mkdir(exist_ok=True)
            (root / svc / f"{svc}-demo-am.conf").write_text(svc)
        with patch.multiple(b, run=export, CLIENT_DIR=str(root), VANILLA_AM_DIR=str(root),
                            hub_script=lambda: Path(__file__),
                            hub_call=AsyncMock(return_value={"az":"wg-az", "vpn":"wg-vpn"})):
            for svc, docs, photos in (("antizapret", 1, 1), ("vpn31", 1, 1), ("vanilla", 4, 2)):
                transport.files.clear()
                before = len(transport.calls)
                await feed(f"cldl:{svc}:demo")
                batch = transport.calls[before:]
                assert len(transport.files) == docs
                assert sum(m.__api_method__ == "sendPhoto" for m in batch) == photos
                assert all("demo" in m.caption for m in batch if m.__api_method__ in ("sendPhoto", "sendDocument"))
                assert sum("vpn://fixture" in (getattr(m, "text", "") or "") for m in batch) == photos
                assert sum(m.__api_method__ == "deleteMessage" for m in batch) == 1
                assert sum(bool(getattr(m, "reply_markup", None)) for m in batch) == 1
                assert "menu:service" in buttons().values()
            print("AWG 2.0/3.1, stock WG/AWG 1.5, captions, QR, links and one main menu OK")

        settings = dict(heading="", tab="", accent="", icon=False, public=False)
        saved = []

        async def component(op, **params):
            if op == "icon":
                assert params["value"] == "aW1hZ2U="
                return {"icon": "cG5n"}
            assert op == "appearance"
            draft = settings.copy()
            if "key" in params:
                draft[params["key"]] = params["value"]
            if params.get("apply"):
                assert params["revision"] == "r1"
                saved.append(params["key"])
                settings.update(draft)
            return dict(settings=draft, revision="r1", managed=True, root="https://example.org/")

        with (patch.object(b, "page_enabled", return_value=True),
              patch.object(b, "component_call", side_effect=component),
              patch.object(b, "standalone_vless", return_value=False),
              patch.object(b, "has_awg_layer", return_value=True),
              patch.object(b, "layers_available", return_value=(True, True)),
              patch.object(b, "primary_version", return_value="3.1"),
              patch.object(b, "run", return_value=(0, "offline", "")),
              patch.object(b, "start_bg_unit") as launch):
            await feed("admins:add")
            await feed("43", text=True)
            await feed(confirm())
            assert 43 in b.ADMINS
            await feed("component:page", uid=43)
            assert transport.calls[-1].__api_method__ == "answerCallbackQuery"
            await feed("style:icon", uid=43)
            assert transport.calls[-1].__api_method__ == "answerCallbackQuery"
            await feed("component:page")
            await feed(buttons()["🎨 Оформление"])
            await feed(buttons()["Заголовок страницы"])
            await feed("Demo & friends", text=True)
            assert "Demo &amp; friends" in transport.calls[-1].text
            old = buttons()["Применить"]
            await feed(buttons()["Отмена"])
            await feed(buttons()["Иконка страницы"])
            transport.files["logo"] = b"image"
            await feed("logo", document=True)
            assert transport.calls[-2].__api_method__ == "sendPhoto"
            apply_icon = buttons()["Применить"]
            await feed(old)
            assert "устарело" in transport.calls[-1].text and not saved
            await feed(apply_icon)
            assert saved == ["icon"] and "Иконка · Своя" in transport.calls[-1].text
            assert buttons()["⬅️ Назад"] == "component:page"
            await feed(apply_icon)
            assert saved == ["icon"]
            for layer in ("component:2", "component:3"):
                await feed(layer)
                await feed(buttons()["👁 Текущая обфускация"])
                assert buttons()["⬅️ Назад"] == layer
                await feed(buttons()["⬅️ Назад"])
                assert buttons()["⬅️ Назад"] == "component:list"
            with patch.object(b.antizapret_settings, "CONFIG", root):
                listing = root / "include-hosts.txt"
                listing.write_text("demo.example\n")
                await feed("azcfg:clear:include-hosts")
                confirm = buttons()["🗑 Подтвердить очистку"]
                assert listing.read_bytes()
                await feed(buttons()["Отмена"])
                await feed(confirm)
                assert listing.read_bytes()
                await feed("azcfg:clear:include-hosts")
                stale = buttons()["🗑 Подтвердить очистку"]
                transport.late = True
                await feed(stale)
                assert listing.read_bytes() and "Кнопка устарела" in transport.calls[-1].text
                await feed(stale)
                assert listing.read_bytes()
                await feed("azcfg:clear:include-hosts")
                await feed(buttons()["🗑 Подтвердить очистку"])
                assert not listing.read_bytes()
            await feed("azcfg:add:include-hosts")
            await feed(buttons()["⬅️ Назад"])
            assert buttons()["⬅️ Назад"] == "component:list" and not b._azcfg_edit
            launch.assert_not_called()
            print("Owner-only page settings, icon preview, stale and repeated confirm, AWG and AntiZapret Back OK")

        # Older CLI returns only the URL. The page title must come from this card.
        page = "https://example.org/connect/demo"
        card_id = "1" * 20
        ref = "2" * 20
        card = dict(id=card_id, name="demo", profiles=[
            dict(name="demo", ref=ref, service="antizapret", wg_delivery=True, label="AWG 2.0")])

        async def registry(op, key=""):
            if op == "list":
                return dict(clients=[card])
            assert key == card_id
            return {"options": dict(shared=True, current=["demo · AWG 2.0"], options={}),
                    "link": dict(url=page), "show": card}[op]

        with (patch.object(b, "hub_script", return_value=Path(__file__)),
              patch.object(b, "hub_call", side_effect=registry),
              patch.object(b.vless_delivery, "qr_png", return_value=b"fixture") as qr):
            await feed("cli:antizapret:demo", uid=43)
            assert buttons()["Выбор приложений для клиента"] == f"hub:wg:{card_id}:{ref}"
            await feed("hub:sharing:" + card_id, uid=43)
            assert buttons()["⬅️ Назад"] == "hub:card:" + card_id
            before = len(transport.calls)
            await feed(buttons()["Отправить ссылку и QR"], uid=43)
            batch = transport.calls[before:]
            assert [m.__api_method__ for m in batch] == [
                "answerCallbackQuery", "sendMessage", "sendPhoto", "deleteMessage", "sendMessage"]
            qr.assert_called_once_with(page)
            assert batch[1].text == "Страница подключения · demo\n" + page
            assert batch[2].caption == "Страница подключения · demo"
            assert all(m.protect_content is False for m in batch[1:3])
            assert "menu:service" in buttons().values()
            print("Legacy WG menu, previous URL, client name, forwardable link and QR, one main menu OK")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        asyncio.run(main(Path(work)))
