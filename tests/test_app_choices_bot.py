"""Telegram application presets, including the original Back path and link controls."""
import unittest
from unittest.mock import patch

import test_client_connections as harness

bot = harness.bot
BACK = harness.BACK
HAPP = "Рекомендуемые · Happ и INCY"
AMNEZIA = "Рекомендуемые · AmneziaVPN"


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
        if op == "share":
            self.assertFalse(confirm)
            self.plans.append(arg)
            return dict(replacing=True, keep_confirm="plan", labels=["AWG"], description="", enable_incy=["AWG"])
        self.assertEqual(op, "wg-policy")
        if ":" not in arg:
            return self.wg.copy()
        if not confirm:
            self.plans.append(arg)
            return dict(confirm="abc", before=["awg"], after=[])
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
        self.card.update(profiles=[row], shared=False)
        return row

    async def test_no_new_file_after_approval_can_open_apps_without_granting(self):
        import client_portal
        self.single("vless")
        key, rid = self.lab.key, "d"*20
        self.lab.data["offer"] = dict(key=key, rid=rid, actor=43, uid=71, issued=["alex", "vless"])
        item = dict(state="done", kind="new", name="alex", uid=71, card=key)
        info = dict(name="alex", uid=71, defaults={"e"*20:["alex", "vless"]}, options={},
                    stored=False, selected=[], revision="r")
        with patch.object(client_portal, "_admin", side_effect=[item, info]):
            menu = await self.click("give:files:" + rid)
        self.assertIn("нет доступного файла", self.lab.text)
        self.assertIn("🔗 Страница подключения", menu)
        self.assertFalse(any("Сохранить" in title for title in menu))
        self.assertIn(HAPP, await self.click(menu["📱 Приложения"]))
        self.assertFalse(self.writes or self.plans)

    async def test_vless_direct_preview_commit_and_return(self):
        self.single("vless")
        editor = await self.click(self.open)
        self.assertIn("v2rayNG", self.lab.text)
        self.assertIn("🔌 Подключения", await self.click(editor[BACK]))
        editor = await self.click(self.open)
        draft = await self.click(editor[HAPP])
        self.assertTrue({"✅ Happ и INCY", "▫️ v2rayNG", "▫️ Скачивание JSON"} <= draft.keys())
        self.assertNotIn(HAPP, draft)
        self.assertFalse(self.plans or self.writes)
        preview = await self.click(draft["Сохранить"])
        self.assertEqual(self.plans, [("page-policy", "alex", "43", "happ:off")])
        self.assertIn("Happ и INCY", self.lab.text)
        self.assertFalse(self.writes)
        self.assertIn("🔌 Подключения", await self.click(preview["Применить"]))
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
        self.assertIn("🔌 Подключения", await self.click(preview[BACK]))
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
        self.assertIn("🔌 Подключения", await self.click(preview["Подтвердить"]))
        self.assertEqual(self.writes, [(choice, "abc")])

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
                                       ("enable_incy", True, "Подключить INCY")):
            self.options = {setting: value, "selection_revision": "a" * 20}
            menu = await self.click(self.open)
            self.assertIn(button, menu)
            self.assertEqual(menu[BACK], self.lab.card)
            edit = next(cb for cb in menu.values() if cb.startswith("hub:app:"))
            self.assertEqual((await self.click(edit))[BACK], self.open)
        self.assertFalse(self.plans or self.writes)

    async def test_link_preview_returns_to_exact_menu_and_cancels_confirmation(self):
        self.card["shared"] = True
        self.options = dict(shared=True, client="alex", summary=["alex · AWG"], configurable=True,
                            options={"one": "AWG"}, retain_grants=True, selected=["one"],
                            restrict_apps=["amnezia", "awg"], enable_incy=True, sync_apps=True,
                            selection_revision="a" * 20)
        key = self.lab.key
        for start, parent in ((self.open, self.lab.card), ("hub:apps:" + key, "hub:sharing:" + key)):
            menu = await self.click(start)
            cases = [("AWG по ссылке · только AmneziaVPN", ":only-amnezia"),
                     ("AWG по ссылке · только AmneziaWG", ":only-awg"),
                     ("Обновить права ссылки", ":both")]
            if start == self.open:
                cases.append(("Подключить INCY", ":incy"))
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
        for start in ("hub:sharing:" + key, "hub:sharing:" + key + ":give"):
            menu = await self.click(start)
            preview = await self.click(menu["Подключить INCY"])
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
        apps = await self.click(menu["📱 Приложения"])
        self.assertEqual(apps[BACK], start)
        action = apps["AWG по ссылке · только AmneziaVPN"]
        self.assertEqual((await self.click(action))[BACK], menu["📱 Приложения"])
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
