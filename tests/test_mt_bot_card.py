"""Isolated admin Telegram UI for card-scoped MTProxyL operations. No network."""
import asyncio
import html
from importlib.util import find_spec
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / p) for p in ("bot", "overlay/bin")]
import aiogram_stub

aiogram_stub.install()
os.environ.update(AWG_BOT_TOKEN="123456:offline", AWG_BOT_ADMINS="42,43")
import awg_bot as bot
import mt_card


KEY = "a" * 20
OTHER = "b" * 20
SCREEN = "hub:mtp:" + KEY
USER = "1234abcd" * 2
TICKET = "c0" * 32
LINK = "https://t.me/proxy?server=proxy.test&port=4443&secret=" + "a1" * 16


def view(*actions, binding=USER, choices=None):
    return dict(text="Клиент <А>", actions=list(actions), binding=binding, choices=choices or [])


class Card(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.features = dict(mtproxyl=True, mtproxyl_managed=True, role_owner=42, delegates=[44], hub=True)
        self.enterContext(patch.dict(os.environ, AZ_HUB_BOT_ISOLATED="1"))
        self.show = AsyncMock()
        self.enterContext(patch.multiple(bot, ADMINS={42, 43, 44}, OWNER=42, show=self.show))
        self.enterContext(patch.object(bot.registry_reader, "features", return_value=self.features))
        self.actor = self.enterContext(patch.object(bot.bot_admins, "request_actor", return_value=42))
        self.exchange = self.enterContext(patch.object(bot.registry_reader, "exchange"))
        self.card = dict(id=KEY, name="А", profiles=[], missing=0, public=False, description="", traffic={})
        self.read = self.enterContext(patch.object(bot.registry_reader, "snapshot", AsyncMock(return_value=self.card)))
        self.enterContext(patch.object(bot.bot_jobs, "watch_card"))
        self.state, self.data = AsyncMock(), {}
        self.state.get_data.side_effect = self.data.copy
        self.state.update_data.side_effect = lambda **kw: self.data.update(kw)
        self.state.clear.side_effect = self.data.clear
        self.message = SimpleNamespace(answer=AsyncMock(), answer_photo=AsyncMock())

    async def click(self, action, uid=42, *, chat_type="private", ack=None):
        self.message.chat = SimpleNamespace(id=uid, type=chat_type)
        cb = SimpleNamespace(message=self.message, from_user=SimpleNamespace(id=uid),
                             answer=AsyncMock(side_effect=ack), data=action)
        self.actor.return_value = uid
        self.show.reset_mock()
        await bot.on_cb(cb, self.state)
        if not self.show.await_count:
            return {}
        _, self.text, markup = self.show.await_args.args
        rows = {b.text: b.callback_data for row in markup.inline_keyboard for b in row}
        self.assertTrue(all(len(value.encode()) <= 64 for value in rows.values()))
        for secret in (USER, TICKET, LINK):
            self.assertNotIn(secret, self.text + str(rows))
        self.assertNotIn(LINK, repr(self.data))
        return rows

    def request(self, command, user="", confirm="", uid=42):
        payload = dict(actor=uid, op="mt_user", key=KEY, command=command, user=user, confirm=confirm)
        self.assertEqual(self.exchange.call_args.args[:2], (bot.registry_reader.COMPONENT_SOCKET, payload))

    async def test_proxy_returns_to_origin_after_refresh_and_cancel(self):
        for origin in ("matrix", "extra"):
            target = SCREEN + ":" + origin
            self.exchange.return_value = view("disable")
            menu = await self.click(target)
            self.assertEqual(menu["🔄 Обновить"], target)
            self.assertEqual(menu["⬅️ Назад"], "hub:" + origin + ":" + KEY)
            self.exchange.return_value = dict(text="Проверка", confirm=TICKET)
            menu = await self.click(menu["⏸ Приостановить доступ"])
            self.assertEqual(menu["Отмена"], target)
            self.exchange.return_value = view("disable")
            menu = await self.click(menu["Отмена"])
            self.assertEqual(menu["⬅️ Назад"], "hub:" + origin + ":" + KEY)

    async def test_roles_card_and_back(self):
        for uid in (42, 44):
            rows = await self.click("hub:card:" + KEY, uid)
            self.assertEqual(rows["✈️ MTProxyL"], SCREEN)
            self.exchange.return_value = view("link")
            opened = await self.click(SCREEN, uid)
            self.request("view", uid=uid)
            self.assertEqual(opened["⬅️ Назад"], "hub:card:" + KEY)
            self.assertIn("Клиент &lt;А&gt;", self.text)
            self.assertEqual((await self.click(opened["⬅️ Назад"], uid))["✈️ MTProxyL"], SCREEN)
        self.exchange.reset_mock()
        self.assertNotIn("✈️ MTProxyL", await self.click("hub:card:" + KEY, 43))
        self.assertFalse(await self.click(SCREEN, 43))
        self.assertFalse(await self.click(SCREEN, 42, chat_type="group"))
        self.features.pop("mtproxyl_managed")
        self.assertNotIn("✈️ MTProxyL", await self.click("hub:card:" + KEY))
        self.assertEqual((await self.click(SCREEN))["⬅️ Назад"], "clients:menu")
        with patch.dict(os.environ, AZ_HUB_BOT_ISOLATED="0"), patch.object(bot.bot_components, "call_installer") as raw:
            with self.assertRaises(bot.registry_reader.Restricted):
                await bot.component_call("mt_user", **dict(key=KEY, command="view", user="", confirm=""))
            raw.assert_not_called()
        self.exchange.assert_not_called()

    async def preview(self, button, command, user=USER):
        self.exchange.return_value = dict(text="План & проверка", confirm=TICKET, approval="9" * 16)
        rows = await self.click(button)
        self.request(command, user)
        self.assertIn("План &amp; проверка", self.text)
        self.assertIn("az-hub --approval " + "9" * 16, self.text)
        self.assertEqual(rows["Отмена"], SCREEN)
        return rows["Подтвердить"]

    async def test_mutations_require_one_fresh_plan(self):
        for name, command, user in (
            ("➕ Создать пользователя", "create", ""),
            ("⬜ В доступе клиента", "card-on", USER),
            ("✅ В доступе клиента", "card-off", USER),
            ("⏸ Приостановить доступ", "disable", USER),
            ("▶️ Возобновить доступ", "enable", USER),
            ("Отвязать от карточки", "unbind", USER),
            ("Удалить пользователя", "delete", USER),
        ):
            with self.subTest(command=command):
                self.exchange.return_value = view(command, binding=user)
                button = (await self.click(SCREEN))[name]
                apply = await self.preview(button, command, user)
                self.exchange.reset_mock()
                self.exchange.return_value = view("link")
                await self.click(apply)
                self.request(command, user, TICKET)
                await self.click(apply)
                self.assertIn("устарела", self.text)
                self.assertEqual(self.exchange.call_count, 1)
        self.message.answer.assert_not_awaited()
        self.message.answer_photo.assert_not_awaited()

    async def test_policy_switch_confirm_and_return(self):
        self.exchange.return_value = view("link", "policy-on")
        rows = await self.click(SCREEN)
        apply = await self.preview(rows["⬜ Срок и блокировки карточки"], "policy-on")
        self.exchange.return_value = view("link", "policy-off")
        rows = await self.click(apply)
        self.request("policy-on", USER, TICKET)
        self.assertIn("✅ Срок и блокировки карточки", rows)
        self.assertEqual(rows["⬅️ Назад"], "hub:card:" + KEY)

    async def test_shared_card_switch_cancel_and_return(self):
        self.exchange.return_value = view("link", "card-on")
        rows = await self.click(SCREEN)
        self.assertNotIn("✅ В меню клиента", rows)
        self.assertNotIn("⬜ На странице подключения", rows)
        apply = await self.preview(rows["⬜ В доступе клиента"], "card-on")
        self.exchange.return_value = view("link", "card-off")
        rows = await self.click(apply)
        self.request("card-on", USER, TICKET)
        self.assertIn("✅ В доступе клиента", rows)
        self.assertNotIn("⬜ В доступе клиента", rows)
        stale = await self.preview(rows["✅ В доступе клиента"], "card-off")
        self.exchange.return_value = view("link", "card-off")
        rows = await self.click(SCREEN)  # Отмена
        self.request("view")
        self.assertIn("✅ В доступе клиента", rows)
        self.assertEqual(rows["⬅️ Назад"], "hub:card:" + KEY)
        self.exchange.reset_mock()
        await self.click(stale)
        self.exchange.assert_not_called()
        self.message.answer.assert_not_awaited()
        self.message.answer_photo.assert_not_awaited()

    async def test_choose_existing_pagination_and_cancel(self):
        options = [dict(id=f"{i:016x}", name=f"Пользователь {i}") for i in range(10)]
        self.exchange.return_value = view("create", "bind", binding="", choices=options)
        rows = await self.click(SCREEN)
        first = await self.click(rows["🔗 Привязать существующего"])
        self.assertIn("Пользователь 0", first)
        self.assertNotIn("Пользователь 8", first)
        second = await self.click(first["Далее ▶️"])
        self.assertEqual(second["⬅️ Назад"], SCREEN)
        self.assertIn("◀️ Ранее", second)
        self.assertNotIn(options[8]["id"], str(second))
        confirm = await self.preview(second["Пользователь 8"], "bind", options[8]["id"])
        self.exchange.return_value = view("create", binding="")
        await self.click(SCREEN)
        self.exchange.reset_mock()
        await self.click(confirm)
        self.exchange.assert_not_called()

    async def test_stale_action_wrong_actor_card_expired_and_timeout(self):
        self.exchange.return_value = view("delete")
        button = (await self.click(SCREEN))["Удалить пользователя"]
        confirm = await self.preview(button, "delete")
        self.exchange.reset_mock()
        await self.click(confirm.replace(KEY, OTHER))
        await self.click(confirm, uid=44)
        await self.click(confirm, uid=43)
        with patch.object(mt_card.time, "monotonic", return_value=time.monotonic() + 121):
            await self.click(confirm)
        await self.click(confirm, ack=TimeoutError())
        self.exchange.assert_not_called()
        self.assertNotIn(TICKET, repr(self.data))

    async def test_same_confirmation_concurrent_and_lost_result_not_replayed(self):
        self.exchange.return_value = view("disable")
        confirm = await self.preview((await self.click(SCREEN))["⏸ Приостановить доступ"], "disable")
        started, done = asyncio.Event(), asyncio.Event()

        async def hold(*args, **kwargs):
            started.set()
            await done.wait()
            raise ValueError("Проверьте результат перед повтором.")

        with patch.object(bot, "component_call", side_effect=hold) as call:
            task = asyncio.create_task(self.click(confirm))
            await asyncio.wait_for(started.wait(), 2)
            await self.click(confirm)
            done.set()
            await task
            self.assertIn("Проверьте результат", self.text)
            await self.click(confirm)
            call.assert_awaited_once_with("mt_user", key=KEY, command="disable", user=USER, confirm=TICKET)

    async def test_credentials_only_on_demand_and_binding_rechecked(self):
        initial = view("link", "unbind")
        self.exchange.side_effect = [initial, dict(link=LINK, name="Анна"), initial,
                                     dict(link=LINK), view("link", binding="0" * 16)]
        rows = await self.click(SCREEN)
        self.assertNotIn("Удалить пользователя", rows)
        self.message.answer.assert_not_awaited()
        fresh = await self.click(rows["🔗 Ссылка"])
        secret = self.message.answer.await_args
        self.assertIn(LINK, html.unescape(secret.args[0]))
        self.assertTrue(secret.kwargs["disable_web_page_preview"])
        self.assertEqual(self.exchange.call_args_list[1].args[1]["user"], USER)
        await self.click(rows["🔗 Ссылка"])
        self.message.answer.assert_awaited_once()
        with patch.object(mt_card, "qr_png", return_value=b"png") as qr:
            await self.click(fresh["📱 QR-код"])
            qr.assert_called_once_with(LINK)
        self.assertIn("Доступ изменился", self.text)
        self.message.answer_photo.assert_not_awaited()

    async def test_qr_is_built_from_same_link_without_text_or_retry(self):
        initial = view("link")
        self.exchange.side_effect = [initial, dict(link=LINK), initial]
        confirm = (await self.click(SCREEN))["📱 QR-код"]
        self.message.answer_photo.side_effect = TimeoutError(LINK)
        with patch.object(mt_card, "qr_png", return_value=b"image") as qr:
            await self.click(confirm)
            qr.assert_called_once_with(LINK)
            self.message.answer_photo.assert_awaited_once()
            self.assertIn("не подтвердил", self.text)
            await self.click(confirm)
            self.message.answer_photo.assert_awaited_once()
        self.message.answer.assert_not_awaited()

    async def test_link_rejects_invalid_url_and_demoted_manager(self):
        self.exchange.side_effect = [view("link"), dict(link=LINK.replace("t.me/", "foreign.test/"))]
        await self.click((await self.click(SCREEN))["🔗 Ссылка"])
        self.assertIn("Некорректная ссылка", self.text)
        self.message.answer.assert_not_awaited()
        self.exchange.side_effect = [view("link"), dict(link=LINK), view()]
        await self.click((await self.click(SCREEN))["🔗 Ссылка"])
        self.message.answer.assert_not_awaited()
        self.exchange.side_effect = [view("link")]
        old = (await self.click(SCREEN, 44))["🔗 Ссылка"]
        self.features["delegates"] = []
        self.exchange.reset_mock()
        self.assertFalse(await self.click(old, 44))
        self.exchange.assert_not_called()
        self.message.answer.assert_not_awaited()

    async def test_leaving_delayed_delivery_revokes_screen_and_prevents_overwrite(self):
        opened = view("link")
        self.exchange.return_value = opened
        issue = (await self.click(SCREEN))["🔗 Ссылка"]
        started, done = asyncio.Event(), asyncio.Event()

        async def hold(op, **params):
            if params["command"] == "link":
                return {"link": LINK}
            started.set()
            await done.wait()
            return opened

        with patch.object(bot, "component_call", side_effect=hold):
            task = asyncio.create_task(self.click(issue))
            await asyncio.wait_for(started.wait(), 2)
            await self.click("hub:card:" + KEY)
            done.set()
            await task
            self.show.assert_awaited_once()
            self.message.answer.assert_not_awaited()

    async def test_confirm_rejects_bad_worker_ticket_and_errors_do_not_leak_secrets(self):
        self.exchange.side_effect = [view("create", binding=""), dict(text="План", confirm="malformed"),
                                     OSError(LINK), dict(error="validation", message="Изменился <порт>")]
        create = (await self.click(SCREEN))["➕ Создать пользователя"]
        self.assertNotIn("Подтвердить", await self.click(create))
        self.assertNotIn("malformed", repr(self.data))
        self.assertIn("🔄 Обновить", await self.click(SCREEN))
        self.assertEqual(self.exchange.call_count, 3)
        await self.click(SCREEN)
        self.assertIn("Изменился &lt;порт&gt;", self.text)

    @unittest.skipUnless(shutil.which("zbarimg") and find_spec("segno"), "requires zbarimg and segno")
    async def test_real_qr_decodes_to_exact_link(self):
        initial = view("link")
        self.exchange.side_effect = [initial, dict(link=LINK), initial]
        with patch.object(mt_card, "BufferedInputFile", side_effect=lambda raw, **kw: raw):
            await self.click((await self.click(SCREEN))["📱 QR-код"])
        png = self.message.answer_photo.await_args.args[0]
        self.assertTrue(png.startswith(b"\x89PNG"))
        raw = subprocess.run(["zbarimg", "--quiet", "--raw", "-"], input=png,
                             capture_output=True, timeout=5, check=True).stdout
        self.assertEqual(raw.rstrip(), LINK.encode())


if __name__ == "__main__":
    unittest.main()
