"""Telegram application presets, including the original Back path and link controls."""
import unittest
from unittest.mock import patch

import test_client_connections as harness

bot = harness.bot
BACK = harness.BACK
HAPP = "Рекомендуемые · Happ и INCY"
AMNEZIA = "Рекомендуемые · AmneziaVPN"
APPLY = harness.APPLY
SYNC = "Применить настройки клиента"


class ApplicationChoices(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        lab = self.lab = harness.Connections()
        lab.enterContext = self.enterContext
        lab.setUp()
        self.click = lab.click
        self.card = lab.read("show", lab.key)
        self.open = "hub:apps:" + lab.key + ":card"
        self.options = {}
        self.wg = dict(apps=["awg"], conf=True, supported=["awg", "amnezia"], published=["awg"])
        self.wg_after = []
        self.independent_plan = True
        self.vless = dict(page_policy=(["v2rayng"], True), native_apps=True, hwid=False)
        self.plans, self.writes = [], []
        self.enterContext(patch.object(bot.registry_reader, "snapshot", return_value=self.card))
        self.enterContext(patch.object(bot.registry_reader, "deliver", side_effect=self.delivery))
        self.enterContext(patch.object(bot, "vl_call", side_effect=self.vless_call))

    def delivery(self, actor, op, key, arg, confirm):
        self.assertEqual((actor, key), (43, self.lab.key))
        if op == "options":
            return self.options
        if op == "unshare":
            self.assertFalse(confirm)
            return dict(replacing=True, confirm="preview", labels=["AWG"])
        if op == "router-policy":
            if not arg:
                return self.router.copy()
            if confirm:
                self.writes.append((op, arg, confirm))
                return dict(id=key)
            self.plans.append(arg)
            enabled, _, selected = arg.partition(":")
            return dict(confirm="routers", router_files=enabled == "on", shared=self.router["shared"],
                        follows_card=self.router["follows_card"],
                        labels=[self.router["router_options"][token] for token in selected.split(",") if token])
        if op in ("share", "share-keep") and arg == "card":
            if not confirm:
                self.assertEqual(op, "share")
                self.plans.append(arg)
                return dict(replacing=self.options["shared"], confirm="replace",
                            keep_confirm="keep" if self.options["shared"] else None,
                            summary=["alex · AWG", "alex · VLESS · AntiZapret"], description="")
            self.writes.append((op, arg, confirm))
            return dict(id=key)
        if op == "share":
            self.assertFalse(confirm)
            self.plans.append(arg)
            return dict(replacing=True, keep_confirm="plan", labels=["AWG"], description="", enable_incy=["AWG"],
                        incy_independent=self.independent_plan)
        if op == "share-keep":
            self.assertEqual((arg, confirm), ("one:incy", "plan"))
            self.writes.append((op, arg, confirm))
            self.options.update(enable_incy=False, incy_hint="INCY · VLESS и AWG в одной подписке",
                                selection_revision="b" * 20)
            return dict(id=key, url="https://example.invalid/TEST-URL")
        self.assertEqual(op, "wg-policy")
        if ":" not in arg:
            return self.wg.copy()
        if not confirm:
            self.plans.append(arg)
            return dict(confirm="abc", before=self.wg["published"], after=self.wg_after,
                        follows_card=self.options.get("follows_card"))
        self.writes.append((arg, confirm))
        return dict(id=key)

    def vless_call(self, op, *args):
        if op == "list":
            return {"alex": self.vless}
        if op == "prepare":
            self.plans.append(args)
            return "a" * 32
        self.assertEqual(op, "confirm")
        self.writes.append(args)
        return {}

    def single(self, service):
        row, = [r for r in self.card["profiles"] if r["service"] == service]
        # A legacy single-profile card has no router selector. The new path
        # sets its capability explicitly via router_policy().
        self.card.update(profiles=[row], shared=False, router_capable=False)
        return row

    def card_page(self, **changes):
        self.options = dict(card_page=True, client="alex", shared=True, card_ready=True, follows_card=False,
                            needs_sync=True, router_options={}, router_selected=[], summary=["alex · AWG"],
                            options={"one": "alex · AWG", "two": "alex · VLESS"}, retain_grants=True,
                            selected=["one"], sync_apps=True, restrict_apps=["amnezia"], enable_incy=True,
                            incy_independent=True, selection_revision="a" * 20)
        self.options.update(changes)
        self.card["shared"] = self.options["shared"]
        return "hub:sharing:" + self.lab.key + ":give"

    async def test_card_page_sync_preview_cancel_replay_and_navigation(self):
        start = self.card_page()
        menu = await self.click(start)
        self.assertEqual(set(menu), {"Отправить ссылку и QR", SYNC, "Заменить ссылку", "Отозвать общую ссылку", BACK})
        self.assertEqual(menu[BACK], "hub:give:" + self.lab.key)
        self.assertIn("Права ссылки отличаются", self.lab.text)
        for action in ("choose", "toggle", "onlyamnezia", "syncapps"):
            previous = await self.click(f"hub:{action}:{self.lab.key}")
            self.assertIn(SYNC, previous)
        self.assertFalse(self.writes or self.plans)
        apps = await self.click(self.open)
        self.assertIn("Добавить AWG в подписку INCY", apps)
        self.assertFalse(any("AWG по ссылке" in s or "Обновить права" in s for s in apps))
        preview = await self.click(apps["Добавить AWG в подписку INCY"])
        self.assertEqual(preview[BACK], self.open)
        self.assertEqual(self.plans, ["one:incy"])
        self.assertIn("в /my не изменятся", self.lab.text)
        preview = await self.click(menu["Заменить ссылку"])
        self.assertIn("Прежняя общая страница", self.lab.text)
        self.assertIn("больше подключений", self.lab.text)
        self.assertIn("VLESS · AntiZapret", self.lab.text)
        self.assertEqual(self.lab.data["hub_pending"][2:], ("share", self.lab.key, "card", "replace"))
        self.assertEqual(preview[BACK], start)
        await self.click(preview[BACK])
        await self.click(preview[APPLY])
        self.assertFalse(self.writes)
        preview = await self.click(menu[SYNC])
        self.assertIn("Адрес сохранится", self.lab.text)
        self.assertIn("доступ может расшириться", self.lab.text)
        self.assertNotIn("share_address", self.lab.data)
        self.options.update(needs_sync=False, follows_card=True)
        synced = await self.click(preview[APPLY])
        self.assertNotIn(SYNC, synced)
        self.assertEqual(synced[BACK], menu[BACK])
        await self.click(preview[APPLY])
        self.assertEqual(self.writes, [("share-keep", "card", "keep")])

    async def test_telegram_page_preview_and_sync_keep_the_binding_as_parent(self):
        start = self.card_page().removesuffix("give") + "tg"
        menu = await self.click(start)
        telegram = "hub:tg:" + self.lab.key
        self.assertEqual(menu[BACK], telegram)
        for label in ("Заменить ссылку", "Отозвать общую ссылку", SYNC):
            preview = await self.click(menu[label])
            self.assertEqual(preview[BACK], start)
        self.options.update(needs_sync=False, follows_card=True)
        self.assertEqual((await self.click(preview[APPLY]))[BACK], telegram)
        self.assertEqual(self.writes, [("share-keep", "card", "keep")])

    async def test_block_page_issue_but_keep_revocation_and_app_editors_when_proxy_unavailable(self):
        start = self.card_page()
        menu = await self.click(start)
        shortcut = (await self.click(self.open))["Добавить AWG в подписку INCY"]
        self.options.update(proxy_unavailable=True)
        restricted = await self.click(start)
        self.assertIn("Не удалось проверить прокси. Повторите выдачу позже.", self.lab.text)
        self.assertEqual(set(restricted), {"Отозвать общую ссылку", BACK})
        self.assertEqual(restricted[BACK], "hub:give:" + self.lab.key)
        for stale in (menu[SYNC], menu["Заменить ссылку"], shortcut):
            await self.click(stale)
            self.assertNotIn("hub_pending", self.lab.data)
        apps = await self.click(self.open)
        self.assertNotIn("Добавить AWG в подписку INCY", apps)
        self.assertIn("✅ AmneziaWG", await self.click(next(v for k, v in apps.items() if "AWG" in k)))
        self.options.update(shared=False)
        self.assertEqual(set(await self.click(start)), {BACK})
        self.assertFalse(self.writes or self.plans)

    async def test_concurrent_confirmation_has_one_claim(self):
        start = self.card_page()
        menu = await self.click(start)
        preview = await self.click(menu[SYNC])
        await self.lab.double_click(preview[APPLY])
        self.assertEqual(self.writes, [("share-keep", "card", "keep")])
        self.assertNotIn("hub_pending", self.lab.data)

    async def test_card_page_creation_and_stale_shortcuts(self):
        start = self.card_page(shared=False, summary=[], needs_sync=False)
        menu = await self.click(start)
        self.assertEqual(set(menu), {"Создать страницу", BACK})
        preview = await self.click(menu["Создать страницу"])
        self.assertIn("VLESS · AntiZapret", self.lab.text)
        self.assertEqual(preview[BACK], start)
        self.assertEqual(self.plans, ["card"])
        self.assertFalse(self.writes)
        self.options.update(card_ready=False, selection_revision="f"*20)
        self.assertEqual(set(await self.click(start)), {BACK})
        await self.click(menu["Создать страницу"])
        self.assertNotIn("hub_pending", self.lab.data)
        self.assertEqual(self.plans, ["card"])

    def router_policy(self, **changes):
        self.card.update(router_capable=True, router_files=True)
        self.router = dict(router_files=True, router_options={}, router_selected=[], shared=self.card["shared"],
                           follows_card=False)
        self.router.update(changes)

    async def test_router_keys_are_explicit_and_never_edited_on_the_page(self):
        items = {f"{i:020x}": f"Роутер · {i}" for i in range(11)}
        first, last = list(items)[0], list(items)[-1]
        start = self.card_page(router_options=items, router_selected=[first])
        self.router_policy(router_options=items, router_selected=[first])
        menu = await self.click(start)
        self.assertNotIn("Ключи роутеров", menu)
        self.assertNotIn("Роутер", menu)
        apps = await self.click(self.open)
        picker = await self.click(apps["Роутер"])
        self.assertIn("Платформа → Роутер", self.lab.text)
        self.assertEqual(picker[BACK], self.open)
        self.assertIn("☑ Роутер · 0", picker)
        self.assertNotIn("Сохранить", picker)
        picker = await self.click(picker["☑ Роутер · 0"])
        preview = await self.click(picker["Сохранить"])
        self.assertIn("Отдельные ключи устройств не выдаются", self.lab.text)
        self.assertEqual(self.plans, ["on"])
        picker = await self.click(preview[BACK])
        self.assertNotIn("hub_pending", self.lab.data)
        self.assertIn("☐ Роутер · 0", picker)
        picker = await self.click(picker["➡️"])
        picker = await self.click(picker["☐ Роутер · 10"])
        preview = await self.click(picker["Сохранить"])
        self.assertIn("после синхронизации страницы с карточкой", self.lab.text)
        self.assertIn("Роутер · 10", self.lab.text)
        self.assertFalse(self.writes)
        saved = await self.click(preview["Подтвердить"])
        self.assertEqual(saved[BACK], self.lab.matrix)
        self.assertIn("Роутер", saved)
        self.assertEqual(self.writes, [("router-policy", "on:" + last, "routers")])
        await self.click(preview["Подтвердить"])
        self.assertEqual(len(self.writes), 1)

    async def test_single_profile_router_permissions_without_devices(self):
        self.single("vpn")
        self.router_policy()
        menu = await self.click(self.open)
        self.assertIn("Роутер", menu)
        picker = await self.click(menu["Роутер"])
        self.assertNotIn("Сохранить", picker)
        draft = await self.click(picker["✅ Файлы для роутеров"])
        preview = await self.click(draft["Сохранить"])
        self.assertIn(".conf и .ovpn останутся доступны", self.lab.text)
        self.assertEqual(self.plans, ["off"])
        picker = await self.click(preview[BACK])
        self.assertIn("▫️ Файлы для роутеров", picker)
        self.assertEqual(picker[BACK], self.open)
        await self.click(picker[BACK])
        await self.click(preview["Подтвердить"])
        self.assertFalse(self.writes)

    async def test_router_buttons_expire_when_last_compatible_connection_is_disabled(self):
        self.router_policy(router_files=False)
        apps = await self.click(self.open)
        menu = await self.click(apps["Роутер"])
        toggle = menu["▫️ Файлы для роутеров"]
        draft = await self.click(toggle)
        self.card["router_disabled"] = True
        for stale in (draft["Сохранить"], toggle, apps["Роутер"]):
            current = await self.click(stale)
            self.assertNotIn("Роутер", current)
            self.assertIn("⏸ Роутер", self.lab.text)
            self.assertNotIn("hub_pending", self.lab.data)
        self.assertFalse(self.writes or self.plans)

    async def test_router_drafts_reject_stale_device_and_other_card(self):
        item = "c"*20
        self.card_page(follows_card=True, needs_sync=False)
        self.router_policy(router_files=False, follows_card=True, router_options={item: "Keenetic <test>"})
        apps = await self.click(self.open)
        picker = await self.click(apps["Роутер"])
        self.assertNotIn("☐ Keenetic <test>", picker)
        picker = await self.click(picker["▫️ Файлы для роутеров"])
        picker = await self.click(picker["☐ Keenetic <test>"])
        preview = await self.click(picker["Сохранить"])
        self.assertIn("все, у кого есть ссылка", self.lab.text)
        self.assertIn("Keenetic &lt;test&gt;", self.lab.text)
        self.assertEqual(self.lab.data["hub_pending"][2:], ("router-policy", self.lab.key, "on:" + item, "routers"))
        picker = await self.click(preview[BACK])
        self.router.update(router_options={})
        await self.click(picker["Сохранить"])
        self.assertNotIn("hub_pending", self.lab.data)
        self.router.update(router_options={item: "Keenetic"})
        picker = await self.click(apps["Роутер"])
        picker = await self.click(picker["▫️ Файлы для роутеров"])
        await self.click(picker["☐ Keenetic"].replace(item, "d"*20))
        self.assertNotIn("hub_pending", self.lab.data)
        self.assertEqual(self.plans, ["on:" + item])
        self.assertFalse(self.writes)

    async def test_retired_file_page_and_confirmation_buttons_do_not_expand_legacy_access(self):
        import client_portal
        key, rid, nonce = self.lab.key, "d"*20, "a"*16
        offer = dict(key=key, rid=rid, actor=43, uid=71, issued=["alex", "vless"])
        self.lab.data.update(offer=offer, page_offer=offer, grant_draft=dict(nonce=nonce, actor=43),
                             hub_pending=(nonce, 1e15, "share", key, "one:retain", "confirm"))
        with patch.object(client_portal, "_admin") as admin:
            for cb in ("give:page:" + rid, "give:files:" + rid, "give:edit:" + key, "give:save:" + nonce,
                       "hub:apply:" + nonce, "hub:address:" + nonce + ":keep", "hub:issue:" + key):
                menu = await self.click(cb)
                self.assertNotIn("Подтвердить выдачу", menu)
                self.assertNotIn("Сохранить выбор", menu)
                self.assertIn("hub_pending", self.lab.data)
            for op in ("allow", "deny", "ask-allow"):
                await self.click(f"hub:tg:{key}:{op}:" + "a"*20)
            admin.assert_not_awaited()
        self.assertFalse(self.writes or self.plans)

    async def test_card_page_single_app_shows_notice_for_recipients(self):
        self.single("vpn")
        self.card_page(enable_incy=False, follows_card=True, needs_sync=False)
        editor = await self.click(self.open)
        draft = await self.click(editor[AMNEZIA])
        await self.click(draft["Сохранить"])
        self.assertIn("все, у кого есть ссылка", self.lab.text)
        self.assertFalse(self.writes)

    async def test_approval_requires_same_actor_request_and_current_binding(self):
        import client_portal
        key, rid = self.lab.key, "d"*20
        offer = dict(key=key, rid=rid, actor=43, uid=71)
        item = dict(state="done", kind="new", name="alex", uid=71, card=key)
        cb = "give:card:" + rid
        self.lab.data["offer"] = dict(offer, actor=42)
        with patch.object(client_portal, "_admin") as admin:
            await self.click(cb)
            admin.assert_not_awaited()
        for overrides in (dict(uid=72), dict(card="f"*20), dict(kind="term"), dict(state="pending"), {}):
            self.lab.data["offer"] = offer
            with patch.object(client_portal, "_admin", side_effect=[dict(item, **overrides),
                                                                     dict(uid=72, enabled=True)]) as admin:
                menu = await self.click(cb)
            self.assertNotIn("Подтвердить выдачу", menu)
            self.assertEqual([call.args[2] for call in admin.await_args_list],
                             ["rq-item"] if overrides else ["rq-item", "status"])
        self.assertFalse(self.writes or self.plans)

    async def test_portal_previews_all_grants_and_refuses_stale_navigation(self):
        import client_portal
        route = "hub:tg:" + self.lab.key
        info = dict(name="A&B", uid=71, revision="a"*20, enabled=True, can_follow=True, legacy_access=True,
                    allowed=True, access_summary=["<Happ>", "INCY", "AWG", "VPN", "WireGuard", "OpenVPN", "VLESS",
                                                  "Прокси для Telegram"])
        with (patch.object(client_portal, "_admin", return_value=info) as api,
              patch.object(bot.bot_admins.AdminMenu, "label", return_value="@demo")):
            menu = await self.click(route)
            self.assertIn("Прежняя выдача в /my · страница", self.lab.text)
            self.assertIn("Закрыть выдачу в /my", menu)
            preview = await self.click(menu["Доступ по карточке"])
            self.assertIn("&lt;Happ&gt;", self.lab.text)
            self.assertNotIn("Подтвердить выдачу", preview)
            last = await self.click(preview["→"])
            self.assertIn("Прокси для Telegram", self.lab.text)
            self.assertIn("Подтвердить выдачу", last)
            self.assertEqual(last[BACK], route)
            info.update(revision="b"*20)
            self.assertNotIn("Подтвердить выдачу", await self.click(preview["→"]))
            info.update(manager_required=True, can_follow=False)
            self.assertNotIn("Доступ по карточке", await self.click(route))
            self.assertIn("суперадминистратор", self.lab.text)
            info.update(manager_required=False, access_unavailable=True)
            failed = await self.click(route)
            self.assertNotIn("Доступ по карточке", failed)
            self.assertIn("Закрыть выдачу в /my", failed)
            self.assertIn("проверить выдачу", self.lab.text)
            self.assertNotIn("выключена", self.lab.text)
            info.update(allowed=False, mtproxy=False)
            failed = await self.click(route)
            self.assertIn("Закрыть выдачу в /my", failed)
            self.assertNotIn("выключена", self.lab.text)
            self.assertIn("Подтвердить закрытие", await self.click(failed["Закрыть выдачу в /my"]))
            self.assertTrue(all(call.args[2] == "status" for call in api.await_args_list))

    async def test_vless_disabled_during_edit_and_old_single_profile_button(self):
        row = self.single("vless")
        editor = await self.click(self.open)
        row["app_scope"] = "off"
        await self.click(editor[HAPP])
        self.assertNotIn("Сохранить", self.lab.text)
        self.assertFalse(self.writes or self.plans)
        self.vless.update(enabled_modes=[])
        disabled = await self.click(self.open)
        self.assertIn("Выключено в «Подключениях»", self.lab.text)
        self.assertEqual(set(disabled), {BACK})
        old = await self.click("vl:policy:alex")
        self.assertNotIn(HAPP, old)
        self.assertFalse(self.writes or self.plans)

    async def test_preview_cancel_returns_to_current_grants_without_sharing(self):
        self.card["shared"] = True
        self.options = dict(shared=True, client="alex", card_page=True, card_ready=True,
                            needs_sync=True, selection_revision="a" * 20,
                            summary=["AWG · AmneziaVPN"], options={"TEST-token": "Полный VPN"})
        with patch.object(harness.client_portal, "menu_enabled", return_value=False):
            target = "hub:preview:" + self.lab.key
            menu = await self.click(target)
            self.assertIn("AWG · AmneziaVPN", self.lab.text)
            self.assertNotIn("Полный VPN", self.lab.text)
            confirm = await self.click(menu["Сравнить с карточкой"])
            self.assertIn("VLESS", self.lab.text)
            self.assertEqual(confirm[BACK], target)
            self.assertEqual(await self.click(confirm[BACK]), menu)
            await self.click(confirm[APPLY])
            self.assertEqual(self.writes, [])
            self.assertEqual(self.plans, ["card"])

    async def test_vless_direct_preview_commit_and_return(self):
        self.single("vless")
        editor = await self.click(self.open)
        self.assertIn("v2rayNG", self.lab.text)
        self.assertEqual((await self.click(editor[BACK]))[BACK], self.lab.card)
        editor = await self.click(self.open)
        draft = await self.click(editor[HAPP])
        self.assertTrue({"✅ Happ и INCY", "▫️ v2rayNG", "▫️ Скачивание JSON"} <= draft.keys())
        self.assertNotIn(HAPP, draft)
        self.assertFalse(self.plans or self.writes)
        preview = await self.click(draft["Сохранить"])
        self.assertEqual(self.plans, [("page-policy", "alex", "43", "happ:off")])
        self.assertIn("Happ и INCY", self.lab.text)
        self.assertFalse(self.writes)
        self.assertEqual((await self.click(preview["Применить"]))[BACK], self.lab.card)
        self.assertEqual(self.writes, [("a" * 32, "43")])

    async def test_amnezia_only_requires_json_off_and_keeps_back_route(self):
        self.single("vless")
        self.vless.update(page_amnezia=False)
        editor = await self.click(self.open)
        self.assertNotIn("AmneziaVPN скрыт", self.lab.text)
        draft = await self.click(editor["▫️ AmneziaVPN"])
        draft = await self.click(draft["✅ v2rayNG"])
        self.assertIn("Снимите отметку", self.lab.text)
        self.assertNotIn("Сохранить", draft)
        draft = await self.click(draft["✅ Скачивание JSON"])
        self.assertEqual([s for s in draft if s.startswith("✅")], ["✅ AmneziaVPN"])
        preview = await self.click(draft["Сохранить"])
        self.assertEqual(self.plans, [("page-policy", "alex", "43", ":off:amnezia=on")])
        self.assertIn("Приложения · AmneziaVPN", self.lab.text)
        self.assertEqual((await self.click(preview[BACK]))[BACK], self.lab.card)
        self.assertFalse(self.writes)

    async def test_independent_amnezia_and_recommended_permissions(self):
        self.single("vless")
        self.vless.update(page_amnezia=True)
        editor = await self.click(self.open)
        self.assertIn("✅ AmneziaVPN", editor)
        draft = await self.click(editor["▫️ Happ и INCY"])
        await self.click(draft["Сохранить"])
        self.assertEqual(self.plans[-1][-1], "happ,v2rayng:on:amnezia=on")
        editor = await self.click(self.open)
        draft = await self.click(editor[HAPP])
        self.assertEqual([s for s in draft if s.startswith("✅")], ["✅ Happ и INCY"])
        await self.click(draft["Сохранить"])
        self.assertEqual(self.plans[-1][-1], "happ:off:amnezia=off")
        self.assertFalse(self.writes)

    async def test_key_right_and_hwid_changes_invalidate_old_previews(self):
        self.single("vless")
        legacy = await self.click(self.open)
        self.assertNotIn("▫️ AmneziaVPN", legacy)
        old = await self.click(legacy[HAPP])
        self.vless.update(page_amnezia=False)
        await self.click(old["Сохранить"])
        self.assertIn("Настройки изменились", self.lab.text)
        editor = await self.click(self.open)
        draft = await self.click(editor["▫️ AmneziaVPN"])
        for change in (dict(page_amnezia=True), dict(hwid=True)):
            with patch.dict(self.vless, change):
                await self.click(draft["Сохранить"])
                self.assertIn("Настройки изменились", self.lab.text)
        self.assertFalse(self.plans or self.writes)
        self.vless.update(page_amnezia=True, hwid=True)
        editor = await self.click(self.open)
        self.assertFalse(any("AmneziaVPN" in label for label in editor))
        draft = await self.click(editor["▫️ Happ"])
        await self.click(draft["Сохранить"])
        self.assertEqual(self.plans[-1][-1], "happ,v2rayng:on:amnezia=on")

    def test_amnezia_download_independent_of_happ_and_json(self):
        from vless_delivery import native_access
        self.vless.update(pages=True, file_transports=["tls"], page_policy=([], False), page_amnezia=True)
        self.assertEqual(native_access(self.vless), (False, True))
        for hold in ("hwid", "paused", "expired", "exhausted"):
            self.assertEqual(native_access(dict(self.vless, **{hold: True})), (False, False))
        self.vless.update(page_policy=(["happ"], True), page_amnezia=False)
        self.assertEqual(native_access(self.vless), (True, False))
        del self.vless["page_amnezia"]
        self.assertEqual(native_access(self.vless), (True, True))

    async def test_only_key_menu_and_stale_download_after_revocation(self):
        self.single("vless")
        self.vless.update(pages=True, file_transports=["tls"], page_policy=([], False), page_amnezia=True,
                          enabled_modes=["az"])

        def read(op, *args):
            self.assertIn(op, ("list", "settings"))
            return {"alex": self.vless} if op == "list" else dict(base=True, app_subscriptions=True)

        with patch.object(bot, "vl_call", side_effect=read):
            downloads = await self.click("vl:download:alex")
            self.assertFalse(any("Happ" in label or "INCY" in label for label in downloads))
            keys = await self.click(downloads["AmneziaVPN · ключ"])
            self.assertIn("vl:files.tls.amnezia.az:alex", keys.values())
            self.assertNotIn("vl:files.tls.amnezia.vpn:alex", keys.values())
            self.vless.update(page_policy=(["happ"], True), page_amnezia=False)
            self.assertNotIn("AmneziaVPN · ключ", await self.click("vl:download:alex"))
            stale = await self.click("vl:files.tls.amnezia.az:alex")
            self.assertEqual(stale[BACK], "vl:download:alex")
            self.assertIn("Ключ AmneziaVPN недоступен", self.lab.text)

    async def test_awg_direct_draft_cancel_commit_and_return(self):
        row = self.single("vpn")
        editor = await self.click(self.open)
        draft = await self.click(editor[AMNEZIA])
        self.assertTrue({"✅ AmneziaVPN", "▫️ AmneziaWG", "▫️ Скачивание .conf и QR"} <= draft.keys())
        self.assertFalse(self.plans or self.writes)
        preview = await self.click(draft["Сохранить"])
        choice = row["ref"] + ":amnezia:off"
        self.assertEqual(self.plans, [choice])
        self.assertIn("AmneziaWG → нет", self.lab.text)
        self.assertIn("не будет доступен по действующей ссылке", self.lab.text)
        self.assertIn(AMNEZIA, await self.click(preview[BACK]))
        self.assertFalse(self.writes)
        editor = await self.click(self.open)
        draft = await self.click(editor[AMNEZIA])
        preview = await self.click(draft["Сохранить"])
        self.assertEqual((await self.click(preview["Подтвердить"]))[BACK], self.lab.card)
        self.assertEqual(self.writes, [(choice, "abc")])

    async def test_awg_incy_separate_switch_and_legacy_downloads(self):
        row = self.single("vpn")
        self.wg.update(supported=["amnezia", "awg", "incy"], apps=["amnezia"], conf=False, published=["amnezia"])
        self.wg_after = ["amnezia", "incy"]
        editor = await self.click(self.open)
        self.assertIn("INCY получает ключ по подписке", self.lab.text)
        draft = await self.click(editor["▫️ INCY"])
        self.assertTrue({"✅ AmneziaVPN", "✅ INCY", "▫️ AmneziaWG", "▫️ Скачивание .conf и QR"} <= draft.keys())
        self.assertFalse(self.writes or self.plans)
        preview = await self.click(draft["Сохранить"])
        arg = row["ref"] + ":amnezia,incy:off:v2"
        self.assertEqual(self.plans, [arg])
        self.assertIn("AmneziaVPN → AmneziaVPN, INCY", self.lab.text)
        self.assertIn(".conf и QR: запрещены", self.lab.text)
        self.assertIn("Подписка INCY содержит ключ", self.lab.text)
        editor = await self.click(preview[BACK])
        self.assertIn("▫️ INCY", editor)
        self.assertFalse(self.writes)
        draft = await self.click(editor["✅ AmneziaVPN"])
        draft = await self.click(draft["▫️ INCY"])
        self.assertNotIn("со страницы закрыто", self.lab.text)
        self.wg_after = ["incy"]
        preview = await self.click(draft["Сохранить"])
        self.assertIn("AmneziaVPN → INCY", self.lab.text)
        self.assertEqual((await self.click(preview["Подтвердить"]))[BACK], self.lab.card)
        self.assertEqual(self.writes, [(row["ref"] + ":incy:off:v2", "abc")])

    async def test_turning_off_only_conf_keeps_existing_incy(self):
        row = self.single("vpn")
        self.wg.update(supported=["amnezia", "awg", "incy"], apps=["awg", "incy"], published=["awg", "incy"])
        self.wg_after = ["incy"]
        editor = await self.click(self.open)
        draft = await self.click(editor["✅ Скачивание .conf и QR"])
        self.assertTrue({"✅ INCY", "▫️ Скачивание .conf и QR"} <= draft.keys())
        self.assertNotIn("со страницы закрыто", self.lab.text)
        preview = await self.click(draft["Сохранить"])
        self.assertIn("AmneziaWG, INCY → INCY", self.lab.text)
        self.assertFalse(self.writes)
        await self.click(preview["Подтвердить"])
        self.assertEqual(self.writes, [(row["ref"] + ":awg,incy:off:v2", "abc")])

    async def test_awg_disable_incy_and_explicit_recommended_pair(self):
        row = self.single("vpn")
        self.wg.update(supported=["amnezia", "awg", "incy"], apps=["awg", "incy"], published=["awg", "incy"])
        editor = await self.click(self.open)
        draft = await self.click(editor["✅ INCY"])
        self.assertTrue({"✅ AmneziaWG", "✅ Скачивание .conf и QR", "▫️ INCY"} <= draft.keys())
        self.wg_after = ["awg"]
        preview = await self.click(draft["Сохранить"])
        self.assertEqual(self.plans, [row["ref"] + ":awg:on:v2"])
        self.assertIn("AmneziaWG, INCY → AmneziaWG", self.lab.text)
        editor = await self.click(preview[BACK])
        draft = await self.click(editor[AMNEZIA + " и INCY"])
        self.assertEqual([s for s in draft if s.startswith("✅")], ["✅ AmneziaVPN", "✅ INCY"])
        self.wg_after = []
        await self.click(draft["Сохранить"])
        self.assertEqual(self.plans[-1], row["ref"] + ":amnezia,incy:off:v2")
        self.assertFalse(self.writes)

    async def test_awg_incy_narrow_page_and_outdated_shortcut(self):
        self.single("vpn")
        self.card_page()
        self.wg.update(supported=["amnezia", "awg", "incy"], apps=["amnezia"], conf=False, published=["amnezia"])
        self.wg_after = ["amnezia"]
        apps = await self.click(self.open)
        shortcut = apps["Добавить AWG в подписку INCY"]
        editor = await self.click(next(v for v in apps.values() if v.startswith("hub:app:")))
        draft = await self.click(editor["▫️ INCY"])
        preview = await self.click(draft["Сохранить"])
        self.assertIn("AmneziaVPN → AmneziaVPN", self.lab.text)
        self.assertIn(SYNC, self.lab.text)
        await self.click(preview[BACK])
        self.independent_plan = False
        await self.click(shortcut)
        self.assertNotIn("hub_pending", self.lab.data)
        self.options.pop("incy_independent")
        self.assertNotIn("Добавить AWG в подписку INCY", await self.click(self.open))
        await self.click(shortcut)
        self.assertNotIn("hub_pending", self.lab.data)
        self.assertEqual(self.plans.count("one:incy"), 1)
        self.assertFalse(self.writes)

    async def test_stale_drafts_never_reach_a_confirmation(self):
        card = self.card.copy()
        self.single("vpn")
        editor = await self.click(self.open)
        draft = await self.click(editor[AMNEZIA])
        self.wg["supported"] = ["awg"]
        await self.click(draft["Сохранить"])
        self.assertNotIn("hub_pending", self.lab.data)
        self.card.update(card)
        self.single("vless")
        editor = await self.click(self.open)
        draft = await self.click(editor[HAPP])
        self.vless["page_policy"] = (["singbox"], False)
        await self.click(draft["Сохранить"])
        self.assertIn("Настройки изменились", self.lab.text)
        self.assertFalse(self.plans or self.writes)

    async def test_hwid_and_legacy_vless_do_not_offer_incy(self):
        self.single("vless")
        for hwid, native in ((True, True), (False, False)):
            self.vless.update(hwid=hwid, native_apps=native)
            editor = await self.click(self.open)
            self.assertNotIn(HAPP, editor)
            self.assertNotIn("INCY", self.lab.text)
            self.assertIn("▫️ Happ", editor)
        self.assertFalse(self.plans or self.writes)

    async def test_wireguard_and_unsupported_awg_no_shortcut(self):
        row = self.single("vpn")
        self.wg["supported"] = ["awg"]
        self.assertNotIn(AMNEZIA, await self.click(self.open))
        row["service"] = "vanilla"
        self.wg["supported"] = ["awg", "amnezia"]
        self.assertNotIn(AMNEZIA, await self.click(self.open))
        self.assertFalse(self.plans or self.writes)

    async def test_single_profile_keeps_existing_link_controls(self):
        self.single("vpn")
        self.card["shared"] = True
        for setting, value, button in (("sync_apps", True, "Обновить права ссылки"),
                                       ("restrict_apps", ["awg"], "AWG по ссылке · только AmneziaWG"),
                                       ("enable_incy", True, "Добавить AWG в подписку INCY")):
            self.options = {setting: value, "incy_independent": True, "selection_revision": "a" * 20}
            menu = await self.click(self.open)
            self.assertIn(button, menu)
            self.assertEqual(menu[BACK], self.lab.matrix)
            edit = next(cb for cb in menu.values() if cb.startswith("hub:app:"))
            self.assertEqual((await self.click(edit))[BACK], self.open)
        self.assertFalse(self.plans or self.writes)

    async def test_incy_after_apply_keeps_list_for_only_profile_without_reopening_the_editor(self):
        self.single("vpn")
        self.card_page()
        self.wg.update(supported=["awg", "amnezia", "incy"], apps=["amnezia"], conf=False, published=["amnezia"])
        label = "Добавить AWG в подписку INCY"
        shortcut = (await self.click(self.open))[label]
        preview = await self.click(shortcut)
        self.assertIn(label + "?", self.lab.text)
        self.assertEqual(preview[BACK], self.open)
        saved = await self.click(preview[APPLY])
        self.assertIn("VLESS и AWG", self.lab.text)
        self.assertNotIn(label, saved)
        self.assertEqual(saved[BACK], self.lab.matrix)
        self.assertNotIn("Отправить ссылку и QR", saved)
        self.wg.update(apps=["amnezia", "incy"], published=["amnezia", "incy"])
        editor = await self.click(next(cb for cb in saved.values() if cb.startswith("hub:app:")))
        self.assertIn("✅ INCY", editor)
        self.assertIn("▫️ Скачивание .conf и QR", editor)
        self.assertEqual(await self.click(editor[BACK]), saved)
        # A fresh visit from the card can still open the single editor directly.
        direct = await self.click(self.open)
        self.assertIn("✅ INCY", direct)
        self.assertEqual((await self.click(direct[BACK]))[BACK], self.lab.card)
        await self.click(shortcut)
        self.assertNotIn("hub_pending", self.lab.data)
        await self.click(preview[APPLY])
        self.assertEqual(self.writes, [("share-keep", "one:incy", "plan")])

    async def test_incy_confirmation_keeps_exact_app_page_and_legacy_source(self):
        row = self.single("vpn")
        self.card.update(profiles=[dict(row, ref=f"{i:020x}") for i in range(11)])
        key = self.lab.key
        for origin, target, parent in (("c1", self.open + ":1", self.lab.matrix),
                                       ("g1", "hub:apps:" + key + ":give:1", "hub:sharing:" + key + ":give"),
                                       ("p1", "hub:apps:" + key + ":1", "hub:sharing:" + key)):
            self.card_page()
            apps = await self.click(target)
            shortcut = "hub:incy:" + key + ":" + self.options["selection_revision"] + ":" + origin
            if origin == "c1":
                self.assertEqual(apps["Добавить AWG в подписку INCY"], shortcut)
            preview = await self.click(shortcut)
            self.assertEqual(preview[BACK], target)
            cancelled = await self.click(preview[BACK])
            self.assertEqual(cancelled[BACK], parent)
            self.assertIn("2/2", cancelled)
            previous = len(self.writes)
            current = await self.click(shortcut)
            await self.click(preview[APPLY])
            self.assertEqual(len(self.writes), previous)
            saved = await self.click(current[APPLY])
            self.assertEqual(saved[BACK], parent)
            self.assertIn("2/2", saved)
            self.assertEqual(len(self.writes), previous + 1)
            self.assertNotIn("hub_pending", self.lab.data)

    async def test_awg_incy_editor_keeps_pagination_on_cancel_and_apply(self):
        row = self.single("vpn")
        self.card.update(profiles=[dict(row, ref=f"{i:020x}") for i in range(11)])
        self.card_page()
        self.wg.update(supported=["amnezia", "awg", "incy"], apps=["amnezia"], conf=False, published=["amnezia"])
        start = self.open + ":1"
        menu = await self.click(start)
        edit = next(cb for cb in menu.values() if cb.startswith("hub:app:"))
        for cancel in (True, False):
            editor = await self.click(edit)
            draft = await self.click(editor["▫️ INCY"])
            self.assertEqual(draft[BACK], start)
            preview = await self.click(draft["Сохранить"])
            self.assertEqual(preview[BACK], edit)
            if cancel:
                editor = await self.click(preview[BACK])
                self.assertEqual(editor[BACK], start)
                await self.click(preview["Подтвердить"])
                self.assertFalse(self.writes)
            else:
                saved = await self.click(preview["Подтвердить"])
                self.assertIn("2/2", saved)
                self.assertEqual(saved[BACK], self.lab.matrix)
                await self.click(preview["Подтвердить"])
                self.assertEqual(self.writes, [(f"{10:020x}:amnezia,incy:off:v2", "abc")])

    async def test_link_preview_returns_to_exact_menu_and_cancels_confirmation(self):
        self.card["shared"] = True
        self.options = dict(shared=True, client="alex", summary=["alex · AWG"], configurable=True,
                            options={"one": "AWG"}, retain_grants=True, selected=["one"],
                            restrict_apps=["amnezia", "awg"], enable_incy=True, incy_independent=True, sync_apps=True,
                            selection_revision="a" * 20)
        key = self.lab.key
        for start, parent in ((self.open, self.lab.matrix), ("hub:apps:" + key, "hub:sharing:" + key)):
            menu = await self.click(start)
            cases = [("AWG по ссылке · только AmneziaVPN", ":only-amnezia"),
                     ("AWG по ссылке · только AmneziaWG", ":only-awg"),
                     ("Обновить права ссылки", ":both")]
            if start == self.open:
                cases.append(("Добавить AWG в подписку INCY", ":incy"))
            for label, suffix in cases:
                preview = await self.click(menu[label])
                self.assertEqual(preview[BACK], start)
                self.assertEqual(self.plans[-1], "one" + suffix)
                cancelled = preview["Подтвердить в течение 2 минут"]
                restored = await self.click(preview[BACK])
                self.assertEqual(restored[BACK], parent)
                self.assertIn(label, restored)
                self.assertNotIn("hub_pending", self.lab.data)
                await self.click(cancelled)
        for start in ("hub:sharing:" + key, "hub:sharing:" + key + ":give", "hub:sharing:" + key + ":card"):
            menu = await self.click(start)
            if start.endswith((":give", ":card")):
                self.assertNotIn("📱 Приложения", menu)
                self.assertNotIn("Добавить AWG в подписку INCY", menu)
                self.assertIn("Изменить подключения", menu)
                continue
            self.assertIn("📱 Приложения", menu)
            preview = await self.click(menu["Добавить AWG в подписку INCY"])
            self.assertEqual(preview[BACK], start)
        self.assertFalse(self.writes)

    async def test_link_preview_preserves_pagination_and_checks_revision(self):
        row = self.single("vpn")
        self.card.update(shared=True, profiles=[dict(row, ref=f"{i:020x}") for i in range(11)])
        self.options = dict(retain_grants=True, selected=["one"], restrict_apps=["amnezia"],
                            selection_revision="a" * 20)
        start = self.open + ":1"
        menu = await self.click(start)
        shortcut = menu["AWG по ссылке · только AmneziaVPN"]
        preview = await self.click(shortcut)
        self.assertEqual(preview[BACK], start)
        self.assertIn("2/2", await self.click(preview[BACK]))
        profile = next(v for v in menu.values() if v.startswith("hub:app:"))
        self.assertEqual((await self.click(profile))[BACK], start)
        legacy = shortcut.rpartition(":")[0]
        self.assertEqual((await self.click(legacy))[BACK], "hub:apps:" + self.lab.key)
        await self.click(legacy + ":delete")
        self.options["selection_revision"] = "b" * 20
        await self.click(shortcut)
        self.assertEqual(self.plans, ["one:only-amnezia"] * 2)
        self.assertFalse(self.writes)

    async def test_connection_page_back_stack_keeps_draft_but_invalidates_confirmation(self):
        self.card["shared"] = True
        key = self.lab.key
        self.options = dict(shared=True, client="alex", summary=["alex · AWG"], configurable=True,
                            options={"one": "AWG", "two": "VLESS"}, retain_grants=True, selected=["one"],
                            restrict_apps=["amnezia"], selection_revision="a" * 20)
        give = "hub:give:" + key
        start = "hub:sharing:" + key + ":give"
        menu = await self.click(start)
        self.assertEqual(menu[BACK], give)
        self.assertEqual((await self.click(menu["Отозвать общую ссылку"]))[BACK], start)
        self.assertNotIn("📱 Приложения", menu)
        # A previously delivered button must still preserve its old return path.
        old_apps = "hub:apps:" + key + ":give"
        apps = await self.click(old_apps)
        self.assertEqual(apps[BACK], start)
        action = apps["AWG по ссылке · только AmneziaVPN"]
        self.assertEqual((await self.click(action))[BACK], old_apps)
        picker = await self.click(menu["Изменить подключения"])
        self.assertEqual(picker[BACK], start)
        picked = await self.click(picker["☐ VLESS"])
        addresses = await self.click(picked["Проверить выбор · 2"])
        preview = await self.click(addresses["🔗 Сохранить прежнюю ссылку"])
        cancelled = preview["Подтвердить в течение 2 минут"]
        addresses = await self.click(preview[BACK])
        self.assertIn("🔄 Создать новую ссылку", addresses)
        picked = await self.click(addresses[BACK])
        self.assertIn("☑ VLESS", picked)
        self.assertEqual(picked[BACK], start)
        self.assertEqual((await self.click(picked[BACK]))[BACK], give)
        self.assertNotIn("hub_pending", self.lab.data)
        await self.click(cancelled)
        self.assertFalse(self.writes)

    async def test_distinct_labels_for_parallel_awg(self):
        row = self.single("vpn")
        row.update(service="vpn3", label="AWG 3.1 · VPN")
        self.card["profiles"].append(dict(row, service="vpn31", ref="f" * 32))
        menu = await self.click(self.open)
        self.assertEqual(len({cb for cb in menu.values() if cb.startswith("hub:app:")}), 2)
        self.assertFalse(self.plans or self.writes)


if __name__ == "__main__":
    unittest.main()
