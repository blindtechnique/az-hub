"""Exercise the real registry, temporary keys, offline bot and a pseudo-terminal."""
import asyncio
import contextlib
import io
import json
import os
from pathlib import Path
import pty
import re
import select
import sqlite3
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_console as ui
import az_clients as hub
import az_schedule
import az_reports
import awg_stats
from test_vless import bot


class Console(unittest.TestCase):
    def test_settings_share_job_limits(self):
        import az_console_protocols as pr
        import az_job_limits
        with patch.object(pr.subprocess, "run") as run:
            run.return_value.returncode = 0
            for unit, op in (("az-doall","refresh"), ("az-patch-openvpn","patch"),
                             ("az-dco","dco"), ("az-hub-awg-profile","awg")):
                pr.job(unit, ["test"])
                args = run.call_args.args[0]
                self.assertTrue(set(az_job_limits.properties(op)) <= set(args))

    def test_list_refresh_reports_fallback_and_rejected_download_without_raw_log(self):
        import az_console_protocols as pr
        with patch.object(pr.subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, stdout=b"AZ_LIST_CACHED: secret", stderr=b"")
            text = pr.job("az-doall", ["test"])
            self.assertIn("предыдущая копия", text)
            self.assertNotIn("secret", text)
            run.return_value = subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"AZ_LIST_FAILED: secret")
            with self.assertRaisesRegex(ValueError, "Пересборка не запускалась") as err:
                pr.job("az-doall", ["test"])
            self.assertNotIn("secret", str(err.exception))
            run.return_value = subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"AZ_RPZ_FAILED: secret")
            with self.assertRaisesRegex(ValueError, "Загрузка правил DNS не подтверждена") as err:
                pr.job("az-doall", ["test"])
            self.assertNotIn("secret", str(err.exception))
            run.return_value.stderr = "AZ_RPZ: проверьте откат deny.rpz\nAZ_RPZ_FAILED: secret".encode()
            with self.assertRaisesRegex(ValueError, "Откат правил DNS не подтверждён") as err:
                pr.job("az-doall", ["test"])
            self.assertNotIn("secret", str(err.exception))

    def test_page_skips_redundant_app_choice(self):
        import az_console_delivery as delivery
        card = {"id": "test", "name": "example"}
        data = dict(shared=False, options={"p": "AWG"}, awg_options=["p"],
                    awg_allowed={"p": ["amnezia"]}, awg_apps="both")
        with patch.object(delivery, "pick", return_value=["p"]), patch.object(ui, "choose") as choose, \
                patch.object(hub, "request", side_effect=[data, ValueError("preview")]) as request:
            with self.assertRaisesRegex(ValueError, "preview"):
                delivery.page(self.root, card)
            request.assert_called_with(self.root, "share", "test", "p")
            choose.assert_not_called()

    def test_page_edits_exact_grants_and_replaces_only_one_vless_scope(self):
        import az_console_delivery as delivery
        card = {"id": "test", "name": "example"}
        options = {"a": "VLESS", "b": "VLESS", "c": "VLESS", "d": "VLESS", "other": "OpenVPN"}
        data = dict(shared=True, current=["Прежний"], visible=["Доступный"], options=options,
                    selected=["a", "c", "stale", "other"], awg_options=[],
                    vless_groups=[["a", "b"], ["c", "d"]])
        plan = dict(labels=[], awg_apps=None, description="", profile_rules=False, replacing=True,
                    keep_confirm="keep")
        # Select a different mode, clear it and select it again. The second
        # VLESS profile and the independent OpenVPN choice must survive.
        with patch.object(ui, "choose", side_effect=[2, 2, 2, 2, 6, 1]) as choose, \
                patch.object(hub, "request", side_effect=[data, plan]) as request, \
                patch.object(delivery, "apply", return_value=False) as save:
            delivery.page(self.root, card)
        self.assertEqual(choose.call_args_list[0].args[2], "Что получит клиент\nДоступный")
        for call, expected in zip(choose.call_args_list[1:5], [[0, 2, 4], [1, 2, 4], [2, 4], [1, 2, 4]]):
            self.assertEqual([i for i, row in enumerate(call.args[1]) if row.startswith("✓")], expected)
        request.assert_called_with(self.root, "share", "test", "b,c,other")
        self.assertEqual(save.call_args.args[2:4], ("share-keep", "b,c,other"))
        self.assertEqual(save.call_args.args[-1]["confirm"], "keep")
        self.assertNotIn("INCY", "\n".join(save.call_args.args[5]))
        self.assertEqual(data["selected"], ["a", "c", "stale", "other"])

    def test_page_empty_visible_and_legacy_no_selection_by_label(self):
        import az_console_delivery as delivery
        card = {"id": "test", "name": "example"}
        for extra, display in (({}, "VLESS"), (dict(visible=[], selected=["old"]), "нет доступных")):
            data = dict(shared=True, current=["VLESS"], options={"new": "VLESS"}, **extra)
            with self.subTest(extra=extra), patch.object(ui, "choose", side_effect=[2, 0]) as choose, \
                    patch.object(hub, "request", return_value=data) as request:
                self.assertEqual(delivery.page(self.root, card), "")
            self.assertIn(display, choose.call_args_list[0].args[2])
            self.assertEqual(choose.call_args.args[1][0], "·  VLESS")
            request.assert_called_once_with(self.root, "options", "test")

    def test_page_incy_preview_respects_apps_and_selected_protocols(self):
        import az_console_delivery as delivery
        card = {"id": "test", "name": "example"}
        data = dict(shared=False, options={"a": "AWG · AntiZapret", "b": "AWG · VPN", "v": "VLESS"},
                    awg_options=["a", "b"], awg_allowed={}, awg_apps="both",
                    incy_awg=["a", "b"], incy_vless=["v"])
        for keys, apps, arg, hint in (
                ([1, 2, 3, 4, 1], "both", "a,b,v:both", "единая подписка VLESS и AWG"),
                ([1, 4, 2], "awg", "a:awg", "подписка AWG"),
                ([2, 3, 4, 3], "amnezia", "b,v:amnezia", "не попадут в INCY"),
                ([3, 4], None, "v", "подписка VLESS")):
            plan = dict(labels=[], awg_apps=apps, description="", profile_rules=False, replacing=False,
                        keep_confirm=None)
            with self.subTest(arg=arg), patch.object(ui, "choose", side_effect=keys) as choose, \
                    patch.object(hub, "request", side_effect=[data, plan]) as request, \
                    patch.object(delivery, "apply", return_value=False) as save:
                delivery.page(self.root, card)
                self.assertIn("отдельно", choose.call_args_list[0].args[2])
                request.assert_called_with(self.root, "share", "test", arg)
                preview = "\n".join(save.call_args.args[5])
                self.assertIn(hint, preview)
                self.assertEqual("единая подписка" in preview, arg == "a,b,v:both")

    def test_page_retain_uses_effective_summary_without_second_awg_question(self):
        import az_console_delivery as delivery
        import az_console_files as files
        card = {"id": "test", "name": "example"}
        for shared, keys in ((True, [2, 2, 3, 1]), (False, [1, 1, 2, 3])):
            data = dict(shared=shared, retain_grants=True, selected=["a", "removed"],
                        options={"a": "AWG", "v": "VLESS"}, awg_options=["a"],
                        summary=["AWG · AmneziaVPN"], visible=["AWG"], incy_hint="INCY · недоступно",
                        incy_awg=["a"], incy_vless=["v"], shared_incy_awg=[])
            plan = dict(summary=["AWG · AmneziaVPN", "VLESS · Happ"], incy_hint="INCY · только VLESS",
                        description="", replacing=shared, confirm="new", keep_confirm="keep" if shared else None)
            with (self.subTest(shared=shared),
                  patch.object(ui, "choose", side_effect=keys) as choose,
                  patch.object(hub, "request", side_effect=[data, plan]) as request,
                  patch.object(delivery, "apply", return_value={"url": "https://example.test"}) as save,
                  patch.object(files, "link") as link):
                self.assertEqual(delivery.page(self.root, card), "Страница сохранена.")
                menu = choose.call_args_list[0].args
                self.assertEqual(menu[0], "Страница подключения · example")
                if shared:
                    self.assertEqual(menu[1], ["Ссылка и QR", "Изменить подключения", "Отозвать ссылку", "Приложения"])
                    self.assertEqual(menu[2], "Что получит клиент\nAWG · AmneziaVPN\nINCY · недоступно")
                else:
                    self.assertEqual(menu[1], ["Создать страницу", "Приложения"])
                    self.assertNotIn("INCY", menu[2])
                request.assert_called_with(self.root, "share", "test", "a,v:retain")
                self.assertEqual(save.call_args.args[2], "share-keep" if shared else "share")
                self.assertEqual(save.call_args.args[5][:3], [*plan["summary"], plan["incy_hint"]])
                self.assertEqual(save.call_args.args[6]["confirm"], "keep" if shared else "new")
                link.assert_called_once_with(self.root, "example", "https://example.test")

    def test_page_apps_reopens_disabled_profiles_without_duplicate_editor(self):
        import az_console_delivery as delivery
        import az_console_files as files
        card = self.card()
        vl, = card["profiles"]
        wg = dict(name="one", label="WireGuard", ref="wg", source="wg", wg_delivery=True)
        card["profiles"] = [wg, vl, dict(name="one", source="ovpn")]
        data = dict(shared=False, retain_grants=True, options={})
        with (patch.object(hub, "request", return_value=data) as request,
              patch.object(ui, "choose", side_effect=[1, 1, 2, 0, 0]) as choose,
              patch.object(delivery, "fresh"), patch.object(delivery, "policy", return_value="") as edit):
            legacy = {key: value for key, value in card.items() if key != "connections"}
            self.assertEqual(delivery.page(self.root, legacy), "")
            self.assertEqual(choose.call_args_list[0].args[1], ["Приложения"])
            self.assertEqual(len(choose.call_args_list[1].args[1]), 2)
            self.assertEqual([call.args[2] for call in edit.call_args_list], [wg, vl])
            self.assertEqual(choose.call_args.args[0], choose.call_args_list[0].args[0])
            request.assert_called_once_with(self.root, "options", card["id"])
        for row in (wg, vl):
            with (self.subTest(row=row["source"]), patch.object(hub, "request", return_value=card),
                  patch.object(ui, "choose", return_value=0) as choose,
                  patch.object(delivery, "policy", return_value="") as edit):
                for current, delivery_only, editable in ((card, False, False), (legacy, True, False), (legacy, False, True)):
                    files.profile(self.root, current, row, "example", "", delivery_only=delivery_only)
                    self.assertEqual("Приложения на странице подключения" in choose.call_args.args[1], editable)
                edit.assert_not_called()

    def test_empty_published_page_can_revoke_but_not_offer_unavailable_links(self):
        import az_console_delivery as delivery
        data = dict(shared=True, retain_grants=True, options={}, summary=[], configurable=False)
        with patch.object(hub, "request", return_value=data) as request, patch.object(ui, "choose", return_value=0) as choose:
            delivery.page(self.root, {"id": self.key, "name": "one"})
        self.assertEqual(choose.call_args.args[1], ["Отозвать ссылку"])
        self.assertEqual(choose.call_args.kwargs["default"], 0)
        request.assert_called_once_with(self.root, "options", self.key)

    def test_page_app_sync_is_explicit_reconfirmed_and_never_rotates_link(self):
        import az_console_delivery as delivery
        import az_console_files as files
        card = self.card()
        card.pop("connections")  # Legacy entry via the connection page.
        data = dict(shared=True, retain_grants=True, selected=["v", "a", "stale"], sync_apps=True,
                    options={"a": "AWG", "v": "VLESS", "other": "WG"}, summary=["VLESS", "AWG"])
        for accepted in (False, True):
            plan = dict(summary=["AWG · AmneziaWG", "VLESS · Happ"], incy_hint="INCY · AWG и VLESS",
                        description="", replacing=True, confirm="rotate", keep_confirm="keep")
            replies = [data, plan] + ([card, dict(data, sync_apps=False)] if accepted else [])
            with (self.subTest(accepted=accepted), patch.object(hub, "request", side_effect=replies) as request,
                  patch.object(ui, "choose", side_effect=[4, 2, 0, 0]) as choose,
                  patch.object(delivery, "apply", return_value={"ok": True} if accepted else None) as save,
                  patch.object(files, "link") as link):
                self.assertEqual(delivery.page(self.root, card), "")
                self.assertIn("Обновить права ссылки", choose.call_args_list[1].args[1])
                self.assertEqual(request.call_args_list[1].args, (self.root, "share", card["id"], "v,a:both"))
                self.assertEqual(save.call_args.args[2:4], ("share-keep", "v,a:both"))
                self.assertIn(plan["incy_hint"], save.call_args.args[5])
                self.assertEqual(save.call_args.args[-1]["confirm"], "keep")
                self.assertEqual("Обновить права ссылки" in choose.call_args_list[2].args[1], not accepted)
                self.assertEqual(plan["confirm"], "rotate")
                link.assert_not_called()
        with (patch.object(hub, "request", side_effect=[data, dict(plan, keep_confirm=None)]),
              patch.object(ui, "choose", side_effect=[4, 2]), patch.object(delivery, "apply") as save):
            with self.assertRaisesRegex(ValueError, "сохранить адрес"):
                delivery.page(self.root, card)
            save.assert_not_called()

    def test_page_incy_shortcut_expands_only_confirmed_existing_profiles(self):
        import az_console_delivery as delivery
        import az_console_files as files
        card = self.card()
        card.pop("connections")
        data = dict(shared=True, retain_grants=True, selected=["v", "a", "removed"],
                    options={"v": "VLESS", "a": "AWG", "extra": "AWG"}, incy_vless=["v"],
                    sync_apps=True, enable_incy=True, incy_independent=True, summary=["VLESS · Happ", "AWG · AmneziaVPN"])
        plan = dict(confirm="rotate", keep_confirm="keep", incy_independent=True, enable_incy=["Ноутбук", "Телефон"])
        for accepted in (False, True):
            replies = [data, plan]
            if accepted:
                replies.extend([card, dict(data, enable_incy=False, sync_apps=False)])
            with (self.subTest(accepted=accepted),
                  patch.object(hub, "request", side_effect=replies) as request,
                  patch.object(ui, "choose", side_effect=[5, 0]) as choose,
                  patch.object(delivery, "apply", return_value={"ok": True} if accepted else None) as save,
                  patch.object(files, "link") as link):
                self.assertEqual(delivery.page(self.root, card, back="К выдаче"), "")
                first, last = choose.call_args_list
                self.assertEqual(first.args[1][-1], "Добавить AWG в подписку INCY")
                self.assertEqual(first.args[0], last.args[0])
                self.assertEqual(last.args[3], "К выдаче")
                self.assertEqual(last.kwargs["default"], 0 if accepted else 5)
                self.assertEqual("AWG добавлен в подписку INCY" in last.args[2], accepted)
                self.assertEqual(first.args[1][-1] in last.args[1], not accepted)
                self.assertNotIn("обновить", choose.call_args.args[2].lower())
                request.assert_any_call(self.root, "share", card["id"], "v,a:incy")
                save.assert_called_once()
                self.assertEqual(save.call_args.args[2:4], ("share-keep", "v,a:incy"))
                self.assertIn(first.args[1][-1], save.call_args.args[4])
                self.assertEqual(save.call_args.args[6]["confirm"], "keep")
                self.assertEqual(plan["confirm"], "rotate")
                preview = "\n".join(save.call_args.args[5])
                for text in (*plan["enable_incy"], "AmneziaWG", ".conf", "QR", "у кого есть ссылка",
                             "в /my не изменятся", "Ключи и адрес страницы останутся прежними"):
                    self.assertIn(text, preview)
                link.assert_not_called()
        for invalid in (dict(plan, keep_confirm=None), dict(plan, enable_incy=[]), dict(plan, incy_independent=False)):
            with (self.subTest(invalid=invalid), patch.object(hub, "request", side_effect=[data, invalid]),
                  patch.object(ui, "choose", return_value=5), patch.object(delivery, "apply") as save):
                with self.assertRaises(ValueError):
                    delivery.page(self.root, card)
                save.assert_not_called()
        for unavailable in (dict(data, shared=False), dict(data, enable_incy=False, selected=["a"], incy_vless=[]),
                            dict(data, incy_independent=False)):
            with (self.subTest(shared=unavailable["shared"]), patch.object(hub, "request", return_value=unavailable),
                  patch.object(ui, "choose", return_value=0) as choose):
                self.assertEqual(delivery.page(self.root, card), "")
                self.assertNotIn("Добавить AWG в подписку INCY", choose.call_args.args[1])

    def test_page_only_repeats_application_actions_without_a_card_editor(self):
        import az_console_delivery as delivery
        card = dict(self.card(), shared=True)
        data = dict(shared=True, retain_grants=True, selected=["a"], options={"a": "AWG"},
                    enable_incy=True, incy_independent=True, sync_apps=True, summary=["AWG · AmneziaVPN"])
        for has_editor in (True, False):
            with (self.subTest(has_editor=has_editor), patch.object(hub, "request", return_value=data),
                  patch.object(ui, "choose", return_value=0) as choose):
                current = card if has_editor else dict(card, profiles=[dict(name="one", source="ovpn")])
                self.assertEqual(delivery.page(self.root, current), "")
                actions = ["Ссылка и QR", "Изменить подключения", "Отозвать ссылку"]
                if has_editor:
                    self.assertIn("настройках приложений в «Подключениях»", choose.call_args.args[2])
                else:
                    actions.extend(["Приложения", "Добавить AWG в подписку INCY"])
                self.assertEqual(choose.call_args.args[1], actions)

    def test_card_page_actions_follow_readiness_and_replace_only_with_warning(self):
        import az_console_delivery as delivery
        import az_console_files as files
        card = self.card()
        data = dict(card_page=True, shared=True, card_ready=True, follows_card=True, needs_sync=False,
                    summary=["VLESS · Happ"], sync_apps=True, restrict_apps=["awg"])
        choices, hint = delivery.card_page_menu(data)
        self.assertEqual(list(choices.values()), ["Ссылка и QR", "Заменить ссылку", "Отозвать ссылку"])
        self.assertIn("вместе с карточкой", hint)
        empty = dict(data, card_ready=False, summary=[])
        self.assertEqual(delivery.card_page_menu(empty)[0], {"revoke": "Отозвать ссылку"})
        self.assertFalse(delivery.card_page_menu(dict(empty, shared=False))[0])
        self.assertEqual(delivery.card_page_menu(dict(data, shared=False))[0], {"create": "Создать страницу"})
        plan = dict(confirm="rotate", keep_confirm="keep", replacing=True, summary=["VLESS · Happ", "AWG"])
        for sync in (False, True):
            with (self.subTest(sync=sync),
                  patch.object(hub, "request", side_effect=[dict(data, needs_sync=sync, follows_card=not sync), plan]) as req,
                  patch.object(ui, "choose", side_effect=[2, 0]) as choose,
                  patch.object(delivery, "apply", return_value=None) as save, patch.object(files, "link") as link):
                self.assertEqual(delivery.page(self.root, card), "")
                self.assertEqual(choose.call_count, 2)
                self.assertEqual(choose.call_args_list[0].args[1], choose.call_args_list[1].args[1])
                req.assert_called_with(self.root, "share", card["id"], "card")
                self.assertEqual(save.call_args.args[2:4], ("share-keep" if sync else "share", "card"))
                self.assertEqual(save.call_args.args[-1]["confirm"], "keep" if sync else "rotate")
                self.assertEqual(save.call_args.args[5][:2], plan["summary"])
                self.assertIn("Адрес сохранится" if sync else "Прежняя ссылка", "\n".join(save.call_args.args[5]))
                link.assert_not_called()
        with (patch.object(hub, "request", side_effect=[dict(data, needs_sync=True), dict(plan, keep_confirm=None)]),
              patch.object(ui, "choose", return_value=2), patch.object(delivery, "apply") as save,
              self.assertRaisesRegex(ValueError, "сохранить адрес")):
            delivery.page(self.root, card)
        save.assert_not_called()

    def test_page_proxy_unavailable_allows_only_back_and_revocation(self):
        import az_console_delivery as delivery
        card = self.card()
        warning = "Не удалось проверить прокси. Повторите выдачу позже."
        data = dict(proxy_unavailable=True, card_ready=True, needs_sync=True,
                    options={"a": "AWG"}, selected=["a"], summary=["VLESS · Happ"],
                    sync_apps=True, enable_incy=True, incy_independent=True, restrict_apps=["awg"])
        for modern in (False, True):
            for shared in (False, True):
                current = dict(data, card_page=modern, shared=shared)
                with (self.subTest(modern=modern, shared=shared),
                      patch.object(hub, "request", return_value=current) as request,
                      patch.object(ui, "choose", return_value=0) as choose):
                    self.assertEqual(delivery.page(self.root, card, back="К выдаче"), "")
                    request.assert_called_once_with(self.root, "options", card["id"])
                    self.assertEqual(choose.call_args.args[1], ["Отозвать ссылку"] if shared else [])
                    self.assertIn(warning, choose.call_args.args[2])
                    self.assertEqual("VLESS · Happ" in choose.call_args.args[2], shared)
                    self.assertEqual(choose.call_args.args[3], "К выдаче")
                    self.assertEqual(choose.call_args.kwargs["default"], 0)
        with (patch.object(hub, "request", return_value=dict(data, shared=True, card_page=True)),
              patch.object(ui, "choose", return_value=1),
              patch.object(delivery, "apply", return_value=True) as apply):
            self.assertEqual(delivery.page(self.root, card), "Ссылка отозвана.")
            self.assertEqual(apply.call_args.args[2:4], ("unshare", ""))
        with (patch.object(hub, "request", return_value=dict(data, shared=True)),
              patch.object(ui, "choose", side_effect=[1, 0]) as choose,
              patch.object(delivery, "fresh"), patch.object(delivery, "policy", return_value="") as edit):
            self.assertEqual(delivery.applications(self.root, dict(card, shared=True, router_capable=True)), "")
            self.assertEqual(len(choose.call_args.args[1]), 2)
            self.assertEqual(choose.call_args.args[1][-1], "Роутер")
            self.assertEqual(edit.call_args.args[2], card["profiles"][0])

    def test_application_router_keys_cancel_and_select_by_id_without_page_changes(self):
        import az_console_delivery as delivery
        card = dict(self.card(), router_capable=True)
        one, two = "a"*20, "b"*20
        data = dict(shared=False, follows_card=False, router_files=True,
                    router_options={one: "Дом", two: "Дом"}, router_selected=[one])
        with (patch.object(hub, "request", return_value=data) as req, patch.object(delivery, "apply") as save,
              patch.object(ui, "choose", side_effect=[2, 3, 0, 0]) as choose):
            self.assertEqual(delivery.applications(self.root, card), "")
            self.assertEqual(choose.call_args_list[0].args[1][-1], "Роутер")
            self.assertEqual(choose.call_args_list[1].args[1][1:3], ["✓  Дом", "·  Дом"])
            self.assertEqual(choose.call_args_list[2].args[1][1:3], ["✓  Дом", "✓  Дом"])
            self.assertEqual(choose.call_args_list[1].args[3], "К приложениям")
            self.assertEqual(choose.call_args_list[0].args, choose.call_args_list[-1].args)
            self.assertEqual(data["router_selected"], [one])
            req.assert_called_once_with(self.root, "router-policy", card["id"])
            save.assert_not_called()
        for follows, picks, arg in ((True, [2, 4], "on"), (False, [2, 3, 4], "on:" + two), (True, [1, 2], "off")):
            plan = dict(router_files=arg != "off", labels=["Дом"] if ":" in arg else [], confirm="keep",
                        shared=True, follows_card=follows)
            with (self.subTest(arg=arg), patch.object(hub, "request", side_effect=[data, plan]) as req,
                  patch.object(ui, "choose", side_effect=picks), patch.object(delivery, "apply", return_value=None) as save):
                self.assertEqual(delivery.router_policy(self.root, card), "")
                req.assert_called_with(self.root, "router-policy", card["id"], arg)
                self.assertEqual(save.call_args.args[2:4], ("router-policy", arg))
                self.assertEqual(save.call_args.args[-1]["confirm"], "keep")
                preview = "\n".join(save.call_args.args[5])
                self.assertNotIn(one, preview)
                self.assertNotIn(two, preview)
                self.assertIn("Отдельные ключи · " + ("Дом" if ":" in arg else "нет"), preview)
                self.assertIn("Изменения увидят все" if follows else "синхронизируйте страницу", preview)
                self.assertIn("Обычные .conf и .ovpn", preview)

    def test_page_back_from_link_and_editor_returns_to_summary(self):
        import az_console_delivery as delivery
        import az_console_files as files
        card = self.card()
        data = dict(shared=True, retain_grants=True, selected=["a"], options={"a": "AWG"},
                    summary=["AWG · AmneziaWG"], incy_hint="")
        with (patch.object(hub, "request", side_effect=[data, dict(url="https://example.test"), card]),
              patch.object(ui, "choose", side_effect=[1, 2, 1, 0, 3, 0]) as choose,
              patch.object(files, "link") as link, patch.object(delivery, "apply", return_value=None) as save):
            self.assertEqual(delivery.page(self.root, card), "")
            self.assertEqual([choose.call_args_list[i].args[2] for i in (0, 1, 4, 5)],
                             ["Что получит клиент\nAWG · AmneziaWG"]*4)
            self.assertEqual(data["selected"], ["a"])
            link.assert_called_once_with(self.root, card["name"], "https://example.test")
            save.assert_called_once()
            self.assertEqual(save.call_args.args[2], "unshare")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root / hub.STORE.parent
        self.base.mkdir(parents=True)
        self.tasks = az_schedule.Schedules(self.root / "jobs")
        self.v = self.root / "etc/antizapret-vless/state.json"
        self.v.parent.mkdir(parents=True)
        self.v.write_text(json.dumps(dict(users={"one": dict(az="a", vpn="b", expires=0)})))
        self.key = hub.request(self.root, "list")["clients"][0]["id"]
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db:
            db.executescript(awg_stats.SCHEMA)
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def card(self):
        return hub.request(self.root, "show", self.key)

    def test_description_visibility_from_card_matches_bot_and_requires_consent(self):
        from client_card import description_panel, extra_actions
        def describe(note):
            token = hub.request(self.root, "describe", self.key, note)["confirm"]
            hub.request(self.root, "describe", self.key, note, token)
        def visibility(label, approve):
            choices = iter(["Управление клиентом", "Описание", label, "Подтвердить" if approve else None, None, None, None])
            def select(title, options, hint="", *args, **kwargs):
                pick = next(choices)
                if pick == label:
                    self.assertIn("admin note", hint)
                    self.assertNotIn(label, [t for row in extra_actions(self.card()) for t, _ in row])
                    self.assertIn(label, [t for row in description_panel(self.card())[1] for t, _ in row])
                if title in ("Опубликовать описание?", "Скрыть описание?"):
                    self.assertIn("admin note", hint)
                    self.assertEqual(kwargs["default"], 0)
                return options.index(pick)+1 if pick else 0
            with patch.object(ui, "choose", side_effect=select):
                ui.card_menu(self.root, self.key)
        before = self.v.read_bytes()
        describe("admin note")
        visibility("☐ Показывать описание на странице", False)
        self.assertFalse(self.card()["public"])
        visibility("☐ Показывать описание на странице", True)
        self.assertTrue(self.card()["public"])
        visibility("☑ Показывать описание на странице", True)
        self.assertFalse(self.card()["public"])
        self.assertEqual(self.card()["description"], "admin note")
        self.assertEqual(self.v.read_bytes(), before)

    def test_happ_policy_label_includes_incy_only_for_unbound_profiles(self):
        import az_console_delivery as delivery
        card = self.card()
        row, = card["profiles"]
        for hwid in (False, True):
            info = dict(page_policy=[["happ"],False], native_apps=True, hwid=hwid)
            with (patch.object(delivery, "info", return_value=info),
                  patch.object(delivery, "pick", return_value=None) as picker,
                  patch.object(delivery, "vless") as cmd):
                self.assertEqual(delivery.policy(self.root, card, row), "")
                self.assertEqual(picker.call_args.args[1]["happ"], "Happ" if hwid else "Happ и INCY")
                self.assertIn("AmneziaVPN недоступен" if hwid else "AmneziaVPN скрыт. Включите «Скачивание JSON»",
                              picker.call_args.args[4])
                self.assertEqual(picker.call_args.args[2], ["happ"])
                self.assertEqual(picker.call_args.kwargs["recommended"], None if hwid else "happ")
                cmd.assert_not_called()

    def test_application_card_vless_recommendation_is_an_editable_draft(self):
        import az_console_delivery as delivery
        card = self.card()
        state = dict(page_policy=[["happ", "singbox"], True], native_apps=True, hwid=False)
        for keys, expected in (([6, 0], None), ([6, 5, 0], None), ([6, 5, 1], "happ:off"),
                               ([6, 2, 4, 5, 1], "happ,v2rayng:on")):
            with (self.subTest(keys=keys), patch.object(delivery, "info", return_value=state),
                  patch.object(ui, "choose", side_effect=keys) as choose,
                  patch.object(delivery, "vless", return_value="draft") as cmd):
                result = delivery.applications(self.root, card)
                self.assertEqual(bool(result), expected is not None)
                # The single profile opens directly. Only the check marks change.
                self.assertIn("Рекомендуемые · Happ и INCY", choose.call_args_list[0].args[1])
                self.assertIn("Сохранено · Happ и INCY, sing-box · Скачивание JSON разрешено",
                              choose.call_args_list[1].args[2])
                self.assertNotIn("Рекомендуемые · Happ и INCY", choose.call_args_list[1].args[1])
                self.assertEqual([s for s in choose.call_args_list[1].args[1] if s.startswith("✓")],
                                 ["✓  Happ и INCY"])
                if keys == [6, 0]:
                    cmd.assert_not_called()
                    continue
                self.assertEqual(choose.call_args.args[1], ["Подтвердить"])
                self.assertIn("Прежние ссылки", choose.call_args.args[2])
                self.assertEqual(cmd.call_args_list[0].args[1:],
                                 ("prepare", "page-policy", "one", "0", expected or "happ:off"))
                self.assertEqual(cmd.call_count, 2 if expected else 1)
                if expected:
                    cmd.assert_called_with(self.root, "confirm", "draft", "0")

    def test_vless_separate_amnezia_key_and_preset(self):
        import access_policy
        import az_console_delivery as delivery
        card = self.card()
        state = dict(page_policy=[["happ"], False], native_apps=True, hwid=False, page_amnezia=False)
        for saved, sequence, expected in (
                (False, [1, 4, 6], ":off:amnezia=on"),
                (False, [4, 2, 5, 6], "happ,v2rayng:on:amnezia=on"),
                (True, [7, 6], "happ:off:amnezia=off")):
            with (self.subTest(expected=expected), patch.object(delivery, "info", return_value=dict(state, page_amnezia=saved)),
                  patch.object(ui, "choose", side_effect=sequence) as choose,
                  patch.object(ui, "approve", return_value=True) as approve,
                  patch.object(delivery, "vless", return_value="draft") as cmd):
                self.assertEqual(delivery.applications(self.root, card), "Права выдачи сохранены.")
                menu = choose.call_args_list[0].args[1]
                self.assertEqual(menu[3], ("✓  " if saved else "·  ") + "AmneziaVPN")
                self.assertIn("Рекомендуемые · Happ и INCY", menu if saved else choose.call_args_list[-1].args[1])
                self.assertEqual(cmd.call_args_list[0].args, (self.root, "prepare", "page-policy", "one", "0", expected))
                self.assertEqual(cmd.call_count, 2)
                cmd.assert_called_with(self.root, "confirm", "draft", "0")
                self.assertEqual("AmneziaVPN" in approve.call_args.args[1][0], expected.endswith("amnezia=on"))
                user = dict(page_apps=["happ"], page_json=False, page_amnezia=saved, token="old-link")
                access_policy.change_access({"users": {"one": user}}, "one", "page-policy",
                                            cmd.call_args_list[0].args[-1], 0, self.fail)
                self.assertEqual(user["page_amnezia"], expected.endswith("amnezia=on"))
                self.assertEqual(user["page_json"], ":on:" in expected)
                self.assertEqual(user["page_apps"], list(filter(None, expected.partition(":")[0].split(","))))
                self.assertEqual(user["token"], "old-link")
        with (patch.object(delivery, "info", return_value=state),
              patch.object(ui, "choose", side_effect=[1, 4, 5, 6]),
              patch.object(delivery, "vless") as cmd, self.assertRaisesRegex(ValueError, "Для JSON")):
            delivery.applications(self.root, card)
        cmd.assert_not_called()

    def test_vless_amnezia_hwid_preserves_hidden_value_and_rejects_stale_preview(self):
        import az_console_delivery as delivery
        card = self.card()
        state = dict(page_policy=[["happ", "v2rayng"], False], native_apps=True, page_amnezia=True, hwid=True)
        with (patch.object(delivery, "info", return_value=state),
              patch.object(ui, "choose", side_effect=[2, 5]) as choose,
              patch.object(ui, "approve", return_value=False), patch.object(delivery, "vless", return_value="draft") as cmd):
            self.assertEqual(delivery.applications(self.root, card), "")
            self.assertNotIn("AmneziaVPN", " ".join(choose.call_args.args[1]))
            cmd.assert_called_once_with(self.root, "prepare", "page-policy", "one", "0", "happ:off:amnezia=on")
        state["hwid"] = False
        with (patch.object(delivery, "info", side_effect=[state, dict(state, page_amnezia=False)]),
              patch.object(ui, "choose", side_effect=[2, 6]), patch.object(ui, "approve") as approve,
              patch.object(delivery, "vless", return_value="draft") as cmd, self.assertRaisesRegex(ValueError, "Права изменились")):
            delivery.applications(self.root, card)
        self.assertEqual(cmd.call_count, 1)
        approve.assert_not_called()

    def test_application_card_refuses_stale_hwid_and_skips_unsupported_recommendations(self):
        import az_console_delivery as delivery
        card = self.card()
        state = dict(page_policy=[["happ"], True], native_apps=True, hwid=False)
        with (patch.object(delivery, "info", side_effect=[state, dict(state, hwid=True)]),
              patch.object(ui, "choose", side_effect=[6, 5]),
              patch.object(delivery, "vless", return_value="draft") as cmd):
            with self.assertRaisesRegex(ValueError, "Права изменились"):
                delivery.applications(self.root, card)
            cmd.assert_called_once_with(self.root, "prepare", "page-policy", "one", "0", "happ:off")
        for source, supported in (("wg/antizapret", ["wg", "awg", "amnezia"]), ("awg2/vpn", ["awg"])):
            row = dict(name="one", source=source, ref="a")
            state = dict(supported=supported, apps=supported, conf=True)
            with (self.subTest(source=source), patch.object(hub, "request", return_value=state),
                  patch.object(ui, "choose", return_value=0) as choose):
                self.assertEqual(delivery.policy(self.root, card, row), "")
                self.assertNotIn("Рекомендуемые", " ".join(choose.call_args.args[1]))

    def test_application_card_awg_omits_link_actions_and_requires_confirmation(self):
        import az_console_delivery as delivery
        from test_hub_share import Grants
        lab = Grants()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        token, _, path = lab.legacy_awg_page()
        config = path.read_bytes()
        card = lab.call("show")
        ref = card["profiles"][0]["ref"]
        before = lab.call("wg-policy", ref)
        for accepted in (False, True):
            with (self.subTest(accepted=accepted),
                  patch.object(ui, "choose", side_effect=[1, 6, 5, int(accepted), 0]) as choose):
                delivery.applications(lab.root, card)
                self.assertNotIn("Обновить права ссылки", choose.call_args_list[0].args[1])
                self.assertEqual(choose.call_args_list[0].args[1][-1], "Роутер")
                self.assertIn("Рекомендуемые · AmneziaVPN и INCY", choose.call_args_list[1].args[1])
                self.assertIn("✓  INCY", choose.call_args_list[2].args[1])
                self.assertIn("Скачивание .conf и QR запрещено", choose.call_args_list[3].args[2])
                self.assertEqual(choose.call_args_list[3].args[1], ["Подтвердить"])
                self.assertEqual(lab.call("wg-policy", ref),
                                 dict(before, apps=["amnezia", "incy"], conf=False) if accepted else before)
                self.assertEqual(lab.call("link")["url"].rsplit("/", 1)[-1], token)
                self.assertEqual(path.read_bytes(), config)

    def test_awg_incy_separate_from_downloads_and_capped_by_old_link(self):
        import az_console_delivery as delivery
        from test_hub_share import Grants
        lab = Grants()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        token, _, path = lab.legacy_awg_page()
        config = path.read_bytes()
        row, = lab.call("show")["profiles"]
        ref = row["ref"]
        lab.apply("wg-policy", ref + ":amnezia:off:v2")
        before = lab.call("wg-policy", ref)
        self.assertEqual(before["published"], ["amnezia"])
        for accepted in (False, True):
            with (self.subTest(accepted=accepted),
                  patch.object(ui, "choose", side_effect=[3, 5, int(accepted)]) as choose):
                result = delivery.policy(lab.root, lab.call("show"), row)
                self.assertEqual(bool(result), accepted)
                self.assertIn("INCY получает ключ по подписке", choose.call_args_list[0].args[2])
                self.assertIn("✓  INCY", choose.call_args_list[1].args[1])
                self.assertIn("·  AmneziaWG", choose.call_args_list[1].args[1])
                self.assertIn("·  Скачивание .conf и QR", choose.call_args_list[1].args[1])
                preview = choose.call_args_list[2].args[2]
                self.assertIn("После изменения · AmneziaVPN", preview)
                self.assertIn("Применить настройки клиента", preview)
                self.assertIn("Подписка INCY содержит ключ", preview)
                self.assertEqual(lab.call("wg-policy", ref),
                                 dict(before, apps=["amnezia", "incy"]) if accepted else before)
        self.assertTrue(lab.call("link")["url"].endswith(token))
        self.assertEqual(path.read_bytes(), config)

    def test_awg_incy_switch_does_not_depend_on_file_or_other_app(self):
        import az_console_delivery as delivery
        card = self.card()
        row = dict(name="one", source="awg2/vpn", ref="a")
        for current, files, args, after in (([], False, "a:incy:off:v2", ["incy"]),
                                            (["awg", "incy"], True, "a:awg:on:v2", ["awg"])):
            state = dict(supported=["amnezia", "awg", "incy"], apps=current, conf=files)
            plan = dict(confirm="keep", before=current, after=after, follows_card=True)
            with (self.subTest(args=args), patch.object(hub, "request", side_effect=[state, plan]) as request,
                  patch.object(ui, "choose", side_effect=[3, 5]), patch.object(delivery, "apply") as save):
                delivery.policy(self.root, card, row)
                request.assert_called_with(self.root, "wg-policy", card["id"], args)
                self.assertEqual(save.call_args.args[2:4], ("wg-policy", args))
                self.assertNotIn("недоступен", "\n".join(save.call_args.args[5]))

    def test_application_card_incy_preview_uses_only_selected_options(self):
        import az_console_delivery as delivery
        card = dict(self.card(), shared=True)
        data = dict(shared=True, enable_incy=True, incy_independent=True, sync_apps=True, selected=["a", "removed", "v"],
                    sync_selection=["a", "v", "other"], options={"a": "AWG", "v": "VLESS", "other": "WG"})
        plan = dict(keep_confirm="keep", incy_independent=True, enable_incy=["AWG"])
        with (patch.object(hub, "request", side_effect=[data, plan]) as request,
              patch.object(ui, "choose", side_effect=[2, 0]) as choose,
              patch.object(delivery, "apply", return_value=None) as save):
            self.assertEqual(delivery.applications(self.root, card), "")
            self.assertEqual(choose.call_args.args[1][-2:], ["Добавить AWG в подписку INCY", "Обновить права ссылки"])
            self.assertEqual(choose.call_args.args[3], "К подключениям")
            request.assert_called_with(self.root, "share", card["id"], "a,v:incy")
            self.assertEqual(save.call_args.args[2:4], ("share-keep", "a,v:incy"))
            self.assertIn("Ключи и адрес страницы останутся прежними.", save.call_args.args[5])
        with (patch.object(hub, "request", side_effect=[dict(data, card_page=True, restrict_apps=["awg"]), plan]) as req,
              patch.object(ui, "choose", side_effect=[2, 0]) as choose,
              patch.object(delivery, "apply", return_value=None)):
            self.assertEqual(delivery.applications(self.root, card), "")
            self.assertEqual(choose.call_args.args[1][1:], ["Добавить AWG в подписку INCY"])
            req.assert_called_with(self.root, "share", card["id"], "a,v:incy")

    def test_application_card_returns_to_profile_by_reference_after_incy_change(self):
        import az_console_delivery as delivery
        card = self.card()
        row = dict(name="one", label="AWG 3.1", ref="one", source="awg31/vpn", wg_delivery=True)
        other = dict(row, ref="two")
        card = dict(card, profiles=[other, row])
        state = dict(supported=["amnezia", "awg", "incy"], apps=["amnezia"], conf=False)
        plan = dict(confirm="keep", before=["amnezia"], after=["amnezia", "incy"], follows_card=True)
        for accepted in (False, True):
            replies = [state, plan]
            if accepted:
                replies.append(dict(card, profiles=[row, other]))
            with (self.subTest(accepted=accepted), patch.object(delivery, "fresh"),
                  patch.object(hub, "request", side_effect=replies),
                  patch.object(ui, "choose", side_effect=[2, 3, 5, 0]) as choose,
                  patch.object(delivery, "apply", return_value=accepted) as save):
                self.assertEqual(delivery.applications(self.root, card), "")
                first, picker, draft, last = choose.call_args_list
                self.assertEqual(first.args[1][0], first.args[1][1])
                self.assertEqual(picker.args[3], "К приложениям")
                self.assertIn("✓  INCY", draft.args[1])
                self.assertEqual(first.args[0], last.args[0])
                self.assertEqual(last.args[3], "К подключениям")
                self.assertEqual(last.kwargs["default"], 1 if accepted else 2)
                self.assertEqual("Права выдачи сохранены." in last.args[2], accepted)
                self.assertEqual(save.call_args.args[3], "one:amnezia,incy:off:v2")

    def test_incy_shortcut_success_stays_in_card_applications(self):
        import az_console_delivery as delivery
        card = dict(self.card(), shared=True)
        data = dict(card_page=True, shared=True, enable_incy=True, incy_independent=True, selected=["a"],
                    options={"a": "AWG"})
        plan = dict(keep_confirm="keep", incy_independent=True, enable_incy=["AWG"])
        later = dict(data, enable_incy=False)
        with (patch.object(hub, "request", side_effect=[data, plan, card, later]),
              patch.object(ui, "choose", side_effect=[2, 0]) as choose,
              patch.object(delivery, "apply", return_value=True)):
            self.assertEqual(delivery.applications(self.root, card), "")
            first, last = choose.call_args_list
            self.assertEqual(first.args[0], last.args[0])
            self.assertEqual(last.args[3], "К подключениям")
            self.assertNotIn("Добавить AWG в подписку INCY", last.args[1])
            self.assertIn("AWG добавлен в подписку INCY", last.args[2])
            self.assertEqual(last.kwargs["default"], 0)
        other = dict(card, client_id="different")
        with (patch.object(hub, "request", side_effect=[data, plan, other]),
              patch.object(ui, "choose", side_effect=[2]), patch.object(delivery, "apply", return_value=True),
              self.assertRaisesRegex(ValueError, "Карточка изменилась")):
            delivery.applications(self.root, card)

    def test_card_page_real_router_device_needs_grant_and_revokes_without_rotating_page(self):
        import az_console_delivery as delivery
        from test_bot_delivery_service import Delivery
        lab = Delivery()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        lab.wg.write_text(lab.router_fixture())
        did = lab.apply("device-add", "Дом")["device"]
        name = "azd" + did
        lab.put("etc/amnezia/amneziawg/antizapret-awg.conf", f"[Peer]\n# {name}\nPublicKey = {lab.pub}\n")
        raw = lab.router_fixture("2.0")
        conf = lab.put(f"opt/antizapret-awg/clients/antizapret/antizapret-{name}-am.conf", raw)
        ref, = [r["ref"] for c in lab.cards() for r in c["profiles"] if r["name"] == name]
        path = lab.root / hub.STORE
        groups = hub.load(path)
        groups[lab.id]["devices"][did]["refs"].append(ref)
        groups[lab.id]["refs"].append(ref)
        hub.save(path, groups)

        def act(keys):
            card = lab.call("show")
            position = 1 + sum(delivery.configurable(row) for row in card["profiles"])
            with patch("builtins.input", side_effect=[str(position), *keys.split(), "0"]):
                delivery.applications(lab.root, card)

        with patch("builtins.input", side_effect="1 1 0".split()):
            self.assertTrue(delivery.page(lab.root, lab.call("show")))
        url = lab.call("link")["url"]
        token = url.rsplit("/", 1)[1]
        before = lab.page(token)["bundles"]
        self.assertEqual([b["format"] for b in before], ["wg"])
        self.assertEqual(lab.call("router-policy")["router_selected"], [])
        act("2 3 0")
        self.assertEqual(lab.page(token)["bundles"], before)
        act("2 3 1")
        item, = [b for b in lab.page(token)["bundles"] if b["format"] == "keenetic"]
        self.assertNotIn("file", item)
        self.assertTrue(lab.get(item["keenetic"]))
        act("2 3 1")
        self.assertIsNone(lab.get(item["keenetic"]))
        self.assertEqual(lab.call("link")["url"], url)
        self.assertEqual(lab.page(token)["bundles"], before)
        ordinary = lab.get(before[0]["file"])
        self.assertTrue(ordinary)
        self.assertTrue(lab.get(before[0]["keenetic"]))
        act("1 2 1")
        self.assertFalse(lab.call("show")["router_files"])
        self.assertIsNone(lab.get(before[0]["keenetic"]))
        self.assertEqual(lab.get(before[0]["file"]), ordinary)
        act("1 3 1")
        self.assertTrue(lab.call("show")["router_files"])
        self.assertEqual(lab.page(token)["bundles"], before)
        self.assertIsNone(lab.get(item["keenetic"]))
        self.assertEqual(conf.read_text(), raw)
        self.assertNotIn(token, sys.stdout.getvalue())

    def test_card_page_recipient_warning_in_matrix_and_vless_approval(self):
        import az_console_card as cards
        import az_console_connections as connections
        import az_console_delivery as delivery
        state = dict(page_policy=[["happ"], True], native_apps=True, hwid=False)
        for follows in (True, False):
            card = dict(self.card(), shared=True, follows_card=follows)
            with (self.subTest(follows=follows), patch.object(ui, "approve", return_value=False) as approve,
                  patch.object(delivery, "info", return_value=state),
                  patch.object(delivery, "pick", return_value=["happ"]),
                  patch.object(delivery, "vless", return_value="draft") as cmd):
                self.assertEqual(delivery.policy(self.root, card, card["profiles"][0]), "")
                self.assertFalse(connections.preview(self.root, card, {("vless", "vpn"): False}))
                with patch.object(ui, "protocols", return_value={"ovpn": "OpenVPN"}), patch.object(ui, "choose", return_value=1):
                    self.assertEqual(cards.add_profile(self.root, card), "")
                cmd.assert_called_once()
                self.assertEqual(approve.call_count, 3)
                for call in approve.call_args_list:
                    self.assertEqual("у кого есть" in "\n".join(call.args[1]), follows)

    def test_delivery_vless_hwid_and_files(self):
        import az_console_files as files
        import az_console_delivery as delivery
        (self.root / "root").mkdir()
        card = self.card()
        row, = card["profiles"]
        args = self.root, card, row
        state = dict(page_policy=[["happ","v2rayng","singbox"],True], hwid=True, tcp=True,
                     enabled_modes=["az"], pages=True, file_transports=["tcp","tls"])
        with patch.object(files, "info", return_value=state), patch.object(files, "vless") as cmd:
            cmd.return_value = {"happ":"https://example.org/secret"}
            with patch("builtins.input", side_effect=["1","0"]):
                files.subscriptions(*args)
            cmd.assert_called_once_with(self.root,"subscriptions","one","--app","happ","--access","az")
            self.assertNotIn("v2rayNG", sys.stdout.getvalue())
            self.assertNotIn("secret", sys.stdout.getvalue())
            state["page_policy"] = [["happ"],False]
            cmd.return_value = {"sample": "private"}
            with patch("builtins.input", side_effect=["2","3","1","0"]):
                files.vless_file(*args)
            cmd.assert_called_with(self.root,"export","one","--xhttp-tls","--file-app","v2rayng","--mode","az")
            path, = (self.root / "root").glob("az-hub-*/az-tls-v2rayng-one.json")
            self.assertEqual(json.loads(path.read_bytes()), cmd.return_value)
            self.assertNotIn("private", sys.stdout.getvalue())
        with patch.object(delivery,"info",return_value=state), patch.object(delivery,"vless") as cmd:
            with patch("builtins.input",side_effect=["1","2","5"]), self.assertRaises(ValueError):
                delivery.policy(*args)
            cmd.assert_not_called()

    def test_delivery_cannot_overwrite_and_rejects_bad_addresses(self):
        import az_console_files as files
        (self.root/"root").mkdir()
        path = files.save(self.root,"profile.conf",b"old")
        second = files.save(self.root,"profile.conf",b"new")
        self.assertNotEqual(path,second)
        self.assertEqual(path.read_bytes(),b"old")
        for name in ("../profile", "/path", "line\n", "a/b"):
            with self.assertRaises(ValueError):
                files.save(self.root,name,b"x")
        for url in (None, "http://example.org", "https://example.org/\033[2J"):
            with self.assertRaises(ValueError):
                files.link(self.root,"test",url)

    def test_native_apps_subscriptions_and_keys(self):
        import az_console_files as files
        card = self.card()
        row, = card["profiles"]
        args = self.root, card, row
        state = dict(native_apps=True, page_policy=[["happ"], True], hwid=False, enabled_modes=["vpn"],
                     pages=True, file_transports=["tls"], tcp=False)
        with (patch.object(files, "info", return_value=state),
              patch.object(files, "vless") as cmd, patch.object(files, "output") as output):
            cmd.return_value = {"incy": "https://example.test/one"}
            with patch.object(ui, "choose", return_value=2) as choose:
                files.subscriptions(*args)
                self.assertIn("INCY", choose.call_args.args[1][1])
                self.assertIn("AWG", choose.call_args.args[2])
            cmd.assert_called_once_with(self.root, "subscriptions", "one", "--app", "incy", "--access", "vpn")
            self.assertEqual(output.call_args.args[-1], b"https://example.test/one")
            cmd.return_value = "vpn://test"

            def pick(title, choices, *hints):
                if len(choices) == 1:
                    return 1
                key, = [i for i, label in enumerate(choices, 1) if "AmneziaVPN" in label]
                self.assertIn("Полный VPN", choices[key - 1])
                return key

            with patch.object(ui, "choose", side_effect=pick):
                files.vless_file(*args)
            cmd.assert_called_with(self.root, "export", "one", "--xhttp-tls", "--file-app", "amnezia", "--mode", "vpn")
            self.assertEqual(output.call_args.args[-2:], ("vpn-tls-amnezia-one.vpn", b"vpn://test"))
            self.assertNotIn("vpn://test", sys.stdout.getvalue())
            for denied in (dict(hwid=True), dict(page_policy=[["happ"], False]), dict(native_apps=False)):
                with patch.dict(state, denied), patch.object(ui, "choose", side_effect=[1, 0, 0]) as choose:
                    files.vless_file(*args)
                    self.assertNotIn("AmneziaVPN", str(choose.call_args_list[1].args[1]))
                    self.assertEqual(choose.call_args_list[0].args, choose.call_args_list[2].args)
            self.assertEqual(cmd.call_count, 2)

    def test_separate_amnezia_export_does_not_grant_incy_or_json(self):
        import az_console_files as files
        state = dict(native_apps=True, page_policy=[[], False], page_amnezia=True, hwid=False,
                     enabled_modes=["az"], pages=True, file_transports=["tls"], tcp=False)
        card = self.card()
        row, = card["profiles"]
        with (patch.object(files, "info", return_value=state),
              patch.object(files, "vless", return_value="vpn://example") as cmd,
              patch.object(files, "output") as output,
              patch.object(ui, "choose", side_effect=lambda title, rows, *_:
                           next((i for i, label in enumerate(rows, 1) if "AmneziaVPN" in label), 1))):
            files.vless_file(self.root, card, row)
            cmd.assert_called_once_with(self.root, "export", "one", "--xhttp-tls", "--file-app", "amnezia", "--mode", "az")
            output.assert_called_once()
            with self.assertRaisesRegex(ValueError, "Нет доступных подписок"):
                files.subscriptions(self.root, card, row)
        for denied in (dict(page_amnezia=False, page_policy=[["happ"], True]), dict(hwid=True),
                       dict(native_apps=False), dict(paused=True), dict(expired=True), dict(exhausted=True)):
            with (patch.dict(state, denied), patch.object(ui, "choose", return_value=0) as choose):
                files.vless_format(state, "tls")
                self.assertNotIn("AmneziaVPN", " ".join(choose.call_args.args[1]))

    def test_qr_terminal_and_png(self):
        import az_console_files as files
        import shutil
        import importlib.util
        if not any(importlib.util.find_spec(m) for m in ("segno", "qrcode")):
            self.skipTest("Нужна библиотека QR")
        url = "https://example.org/connect/" + "a"*64
        matrix, png = files.qr(url)
        self.assertTrue(png.startswith(b"\x89PNG"))
        with patch("shutil.get_terminal_size",return_value=(40,12)):
            self.assertIn("PNG",files.display(matrix))
        with patch("shutil.get_terminal_size",return_value=(120,48)), patch("builtins.input",return_value=""):
            self.assertEqual(files.display(matrix),"")
        rows = sys.stdout.getvalue().splitlines()
        self.assertEqual(len(rows),(len(matrix)+1)//2)
        for i,line in enumerate(rows):
            for j,c in enumerate(line):
                self.assertEqual(" ▀▄█".index(c) & 1, matrix[2*i][j])
                if 2*i+1 < len(matrix):
                    self.assertEqual(" ▀▄█".index(c) >> 1, matrix[2*i+1][j])
        if shutil.which("zbarimg"):
            decoded = subprocess.run(["zbarimg","-q","--raw","-"],input=png,capture_output=True,check=True)
            self.assertEqual(decoded.stdout.strip().decode(),url)
        self.assertIsNone(files.qr("x"*5000))

    def test_awg31_back_from_preset_returns_to_file_list(self):
        import az_console_files as files
        row = dict(source="awg3/antizapret", name="phone", version="3.1", label="AWG 3.1 · AntiZapret")
        with (patch.object(files.hub, "inspect", return_value={"issues": []}),
              patch.object(files.share, "source", return_value=("id", b"secret", 0)),
              patch.object(files.share, "router_files", return_value={}),
              patch.object(files.share, "router_wg", side_effect=ValueError),
              patch.object(files, "output") as output,
              patch.object(ui, "choose", side_effect=[1, 0, 0]) as choose):
            files.local_file(self.root, {}, row)
        self.assertEqual(choose.call_args_list[0].args, choose.call_args_list[2].args)
        self.assertIn("Текущий вариант", choose.call_args_list[1].args[1])
        output.assert_not_called()

    def test_awg31_direct_qr_uses_current_native_profile(self):
        import az_console_files as files
        row = dict(source="awg3/antizapret", name="phone", version="3.1", label="AWG 3.1 · AntiZapret")
        raw = b"[Interface]\nPrivateKey = secret\n[Peer]\n"
        with patch.object(files, "fresh"), patch.object(files.hub, "inspect", return_value={"issues": []}), \
                patch.object(files.share, "allowed", return_value=True), \
                patch.object(files.share, "source", return_value=("id", raw, 0)) as source, \
                patch.object(files, "qr", return_value=([[1]], b"png")) as qr, \
                patch.object(files, "display", return_value=""), \
                patch.object(ui, "choose", side_effect=[3, 0, 0]) as choose:
            files.profile(self.root, {}, row, "AWG 3.1", "")
        self.assertIn("Показать QR", choose.call_args_list[0].args[1][2])
        self.assertIn("Сохранить QR в PNG", choose.call_args_list[1].args[1])
        self.assertEqual(source.call_count, 2)
        qr.assert_called_once_with(raw.decode())
        self.assertNotIn("secret", sys.stdout.getvalue())

    def test_qr_amnezia_uri_and_long_awg(self):
        import az_console_files as files
        import importlib.util
        with patch.object(ui, "choose", side_effect=[2, 0]), \
                patch.object(files, "qr", return_value=([[1]], b"png")) as qr, \
                patch.object(files, "display", return_value=""):
            files.output(self.root, "AmneziaVPN", "demo.vpn", b"vpn://payload")
        qr.assert_called_once_with("vpn://payload")
        if not any(importlib.util.find_spec(m) for m in ("segno", "qrcode")):
            self.skipTest("Нужна библиотека QR")
        payload = "[Interface]\n# " + "x"*3200 + "\nPrivateKey = test\n[Peer]\nPublicKey = test\n"
        self.assertIsNotNone(files.qr(payload))

    def test_confirm_cancel_pause_extend_and_manual_quota(self):
        old = self.v.read_bytes()
        with patch("builtins.input", side_effect=["2", "0", "0"]):
            ui.policy(self.root, self.card(), "access")
        self.assertEqual(sys.stdout.getvalue().count("Убрать общий срок"), 2)
        self.assertNotIn("access", self.card())
        with patch("builtins.input", side_effect=["2","1","1","1","1","1"]):
            ui.policy(self.root, self.card(), "access")
            end = self.card()["access"]["until"]
            ui.edit(self.root, self.card(), "access", "pause")
            self.assertTrue(self.card()["access"]["paused"])
            ui.policy(self.root, self.card(), "access")
            self.assertEqual(self.card()["access"]["until"], end + 7 * 86400)
            self.assertTrue(self.card()["access"]["paused"])
            ui.edit(self.root, self.card(), "access", "resume")
            self.assertFalse(self.card()["access"]["paused"])
        with patch("builtins.input", side_effect=["4","12,5","1","5","0.5","1","6","1"]):
            ui.policy(self.root, self.card(), "budget")
            self.assertEqual(self.card()["budget"]["limit"], 12.5 * 1024**3)
            ui.policy(self.root, self.card(), "budget")
            self.assertEqual(self.card()["budget"]["limit"], 13 * 1024**3)
            ui.policy(self.root, self.card(), "budget")
            self.assertFalse(self.card().get("budget", {}).get("limit"))
        self.assertEqual(self.v.read_bytes(), old)

    def test_period_and_rate_action(self):
        with patch.object(ui,"confirm",return_value=True):
            ui.edit(self.root,self.card(),"budget","100")
            with patch.object(ui,"choose",side_effect=[8,0,9,0,0]) as menus, patch.object(ui,"edit") as edit:
                ui.policy(self.root,self.card(),"budget")
                self.assertEqual([c.args[0] for c in menus.call_args_list[::2]], ["one"]*3)
                edit.assert_not_called()
            with patch.object(ui,"choose",side_effect=[8,3,9,2]), patch("builtins.input",return_value="2"):
                ui.policy(self.root,self.card(),"budget")
                ui.policy(self.root,self.card(),"budget")
        q = self.card()["budget"]
        self.assertEqual((q["period"],q["throttle"]), ("month",2))
        self.assertIn("сброс",ui.quota(q))
        self.assertIn("2 Мбит/с",ui.quota(q))

    def test_stale_confirmation_and_unknown_input(self):
        def changed(*args):
            plan = hub.request(self.root, "describe", self.key, "new")
            hub.request(self.root, "describe", self.key, "new", plan["confirm"])
            return True
        with patch.object(ui, "confirm", changed), self.assertRaises(ValueError):
            ui.edit(self.root, self.card(), "access", "30")
        self.assertNotIn("access", self.card())
        for op, value in (("access","temporary:1"), ("budget","reset"), ("budget","0")):
            with patch("builtins.input", side_effect=["4",value]), self.assertRaises(ValueError):
                ui.policy(self.root, self.card(), op)

    def test_client_list_keeps_search_page_and_selection_after_card(self):
        clients = [dict(id=str(n), name=f"office{n:02}") for n in range(45)]
        clients.insert(0, dict(id="other", name="guest"))
        with (patch.object(hub, "request", return_value=dict(clients=clients, issues=[])),
              patch("builtins.input", return_value="OFFICE"),
              patch.object(ui, "choose", side_effect=[11, 14, 14, 14, 14, 3, 0]) as choose,
              patch.object(ui, "card_menu", return_value="") as card):
            ui.clients(self.root)
        card.assert_called_once_with(self.root, "42")
        before, after = choose.call_args_list[-2:]
        self.assertIn("стр. 5", after.args[0])
        self.assertIn("office", after.args[2])
        self.assertEqual(after.args, before.args)
        self.assertEqual(after.kwargs["default"], 3)

    def test_reports_keep_top_five_from_local_stats_without_writing(self):
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db, db:
            for i in range(7):
                db.execute("INSERT INTO peers(pubkey,name) VALUES (?,?)", (str(i), f"office{i}"))
                db.execute("INSERT INTO totals(pubkey,rx_life) VALUES (?,?)", (str(i), (i + 1) * 1024))
        before = (self.base / "stats.db").read_bytes()
        with patch.object(ui, "choose", return_value=0) as menu:
            ui.reports(self.tasks, self.base, self.root)
        header, _, hint = menu.call_args.args
        self.assertEqual(header, "Отчёты")
        self.assertIn("Топ-5 по трафику", hint)
        self.assertIn("всего 28 КБ", hint)
        self.assertNotIn("CPU", hint)
        for pos, index in enumerate(range(6, 1, -1), 1):
            self.assertIn(f"{pos}. office{index}", hint)
        self.assertNotIn("office1", hint)
        self.assertEqual((self.base / "stats.db").read_bytes(), before)

    def test_card_live_refresh_keeps_description_and_does_not_change_selection(self):
        import az_console_card
        card = self.card()
        card.update(description="для семьи " + "x" * 140 + " конец", public=False)
        ref = card["profiles"][0]["ref"]
        card["traffic"] = {ref: dict(online=True, down=1024, up=0,
                                    recent=[dict(ip="192.0.2.9", seen=1, location="ISP · Город")])}
        def pick(title, rows, hint, back, *, default, refresh_hint):
            self.assertEqual(rows[0], "Выдать доступ")
            self.assertIn("1 КБ", hint)
            card["traffic"][ref]["down"] = 4096
            next_hint = refresh_hint()
            self.assertIn("4 КБ", next_hint)
            for label in ("конец", "Только для администратора", "192.0.2.9", "ISP · Город"):
                self.assertIn(label, next_hint)
            return 0
        with (patch.object(hub, "request", return_value=card) as request,
              patch.object(ui, "choose", side_effect=pick)):
            az_console_card.show(self.root, self.key)
        self.assertEqual([c.args[1] for c in request.call_args_list], ["show", "show"])

    def test_live_hint_keeps_arrow_navigation_and_leaves_pipes_alone(self):
        import tty
        with (patch.object(ui, "terminal", return_value=True),
              patch.object(ui.sys, "stdin") as stream, patch.object(tty, "setcbreak"),
              patch.object(termios, "tcgetattr"), patch.object(termios, "tcsetattr"),
              patch.object(ui, "keypress", side_effect=["down", "enter"]),
              patch.object(ui.select, "select", side_effect=[([1], [], []), ([], [], []), ([1], [], [])]),
              patch.object(ui, "recent_activity", return_value="обновлено") as refresh):
            stream.fileno.return_value = 1
            self.assertEqual(ui.choose("Карточка", ["первый", "второй"], refresh_hint=refresh), 2)
            refresh.assert_called_once_with()
        with (patch.object(ui, "terminal", return_value=False), patch("builtins.input", return_value="1"),
              patch.object(ui, "recent_activity") as refresh):
            self.assertEqual(ui.choose("Карточка", ["назад"], refresh_hint=refresh), 1)
            refresh.assert_not_called()

    def test_online_checkbox_intersects_search_and_keeps_page_on_return(self):
        clients = [dict(id=str(n), name=f"office{n:02}", online=n < 12) for n in range(20)]
        clients.extend([dict(id="guest", name="guest", online=True), dict(id="old", name="officeXX", online=None)])
        sequence = iter(["[ ] Только онлайн", "Поиск", "Следующая страница", "● office11", "[x] Только онлайн", None])
        def pick(title, rows, hint, **kwargs):
            action = next(sequence)
            self.assertEqual(kwargs["toggles"], (len(rows),))
            if "[x] Только онлайн" in rows:
                self.assertNotIn("officeXX", str(rows))
            if action == "[x] Только онлайн":
                self.assertIn("стр. 2", title)
                self.assertIn("office", hint)
                self.assertEqual(kwargs["default"], 2)
                self.assertNotIn("guest", str(rows))
            if action is None:
                self.assertIn("стр. 1", title)
                self.assertIn("office", hint)
                self.assertIn("[ ] Только онлайн", rows)
                return 0
            return next(i for i, row in enumerate(rows, 1) if row.startswith(action))
        with (patch.object(hub, "request", return_value=dict(clients=clients, issues=[])) as request,
              patch("builtins.input", return_value="office"), patch.object(ui, "choose", side_effect=pick),
              patch.object(ui, "card_menu", return_value="") as card):
            ui.clients(self.root)
        card.assert_called_once_with(self.root, "11")
        self.assertTrue(all(c.args[1] == "list" and c.kwargs["list_presence"] for c in request.call_args_list))

    def test_new_client_and_search(self):
        binary = self.root / "usr/local/bin/az-vless"
        binary.parent.mkdir(parents=True)
        binary.touch(mode=0o755)
        self.assertEqual(list(ui.protocols(self.root)), ["vless"])
        def add(cmd, **kwargs):
            self.assertEqual(cmd, [binary, "add", "new", "--days", "0", "--initial-mode", "az"])
            record = json.loads(self.v.read_text())
            record["users"]["new"] = dict(az="c", vpn="d", expires=0)
            self.v.write_text(json.dumps(record))
        with patch("builtins.input", side_effect=["new","7","1","3","1"]), patch.object(ui.subprocess, "run", add):
            key = ui.create(self.root)
        card = hub.request(self.root, "show", key)
        self.assertTrue(card["temporary"])
        row, = card["connections"]["rows"]
        self.assertTrue(row["az"])
        self.assertFalse(row["vpn"])
        self.assertEqual(card["delete_at"],card["access"]["until"]+3*86400)
        with patch("builtins.input", side_effect=["3","NEW","1","7","1","1","secret","1","0","0","0","0"]):
            ui.clients(self.root)
        self.assertEqual(hub.request(self.root, "show", key)["description"], "secret")
        self.assertFalse(hub.request(self.root, "show", key)["public"])
        self.assertNotIn("secret", self.v.read_text())
        with patch("builtins.input", side_effect=["NEW"]), self.assertRaises(ValueError):
            ui.create(self.root)
        with patch("builtins.input", side_effect=["--help"]), self.assertRaises(ValueError):
            ui.create(self.root)

    def test_dashboard_counts_people_and_ignores_stale_credentials(self):
        wg = self.root / "etc/wireguard/antizapret.conf"
        wg.parent.mkdir()
        wg.write_text("# Client = one\n[Peer]\nPublicKey = fixture\n")
        data = hub.inspect(self.root, with_peer_keys=True)
        profiles = {p["source"]: p for p in data["records"]}
        uid = profiles["vless"]["traffic_id"]
        now = int(time.time())
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db, db:
            db.executemany("INSERT INTO totals(pubkey,last_handshake) VALUES (?,?)",
                           [("fixture", now), ("deleted", now)])
            db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)", (uid,"az","2026-01-01",0,1,now))
        self.assertIn("Клиентов  2    Онлайн  2", ui.dashboard(self.root))
        registry = self.root / hub.STORE
        hub.save(registry, {self.key: dict(refs=[p["ref"] for p in profiles.values()],description="",public=[])})
        self.assertIn("Клиентов  1    Онлайн  1", ui.dashboard(self.root))
        cards = hub.cards(data, hub.load(registry))
        self.assertEqual(ui.info.online(self.root, data, cards, now+180), 0)
        self.assertEqual(ui.info.online(self.root, data, cards, now-1), 0)
        (self.base / "stats.db").unlink()
        self.assertIn("Онлайн  —", ui.dashboard(self.root))
        self.assertFalse((self.base / "stats.db").exists())

    def test_overview_openvpn_and_partial_failure(self):
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db, db:
            db.execute("INSERT INTO totals(pubkey,last_handshake) VALUES ('ov1',100)")
            db.execute("INSERT INTO ovpn_owner VALUES ('ov1','ref1')")
        cards = {"a": {"profiles":[dict(source="openvpn", ref="ref1")]}}
        data = dict(sources=["openvpn"],peer_keys={})
        self.assertEqual(ui.info.online(self.root,data,cards,110),1)
        self.assertEqual(ui.info.online(self.root,data,cards,300),0)
        output = "\n\n".join(f"Id={unit}\nLoadState=loaded\nActiveState={state}\nUnitFileState=enabled"
                             for unit, state in [("antizapret.service","active"),
                              ("wg-quick@vpn.service","inactive"),("wg-quick@antizapret.service","active"),
                              ("wg-quick@third-party.service","active"),("awg3@az-awg31.service","failed")])
        with patch.object(Path, "is_dir", return_value=True), patch.object(ui.info,"read",return_value=""), \
                patch.object(ui.subprocess, "run",return_value=subprocess.CompletedProcess([],0,output)) as run:
            groups = ui.info.units(Path("/"))
            run.assert_called_once()
        self.assertEqual(len(groups["WG / AWG 1.5"]), 2)
        self.assertIn("частично",ui.service_summary(groups))
        self.assertIn("AWG 3.1 · ошибка",ui.service_summary(groups))
        self.assertNotIn("third-party",str(groups))

    def test_local_version_matches_installed_revision_only(self):
        import component_bundle
        import zipfile
        sha = "a"*40
        git = subprocess.CompletedProcess([],0,sha+"\n0\nHEAD, tag: v1.2.3, alpha\n")
        (self.root / ".git").mkdir()
        with patch.object(component_bundle.subprocess,"run",return_value=git):
            stamp = component_bundle.revision(self.root)
        with zipfile.ZipFile(self.base / "components.pyz","w") as archive:
            archive.writestr("revision.txt",stamp)
        (self.base / ".hub-rev").write_text(sha[:12])
        (self.base / ".hub-channel").write_text("alpha")
        self.assertEqual(ui.info.version(self.root),"197001010000 UTC · alpha")
        (self.base / ".hub-channel").write_text("main")
        self.assertEqual(ui.info.version(self.root),"v1.2.3 · main")
        (self.base / ".hub-rev").write_text("b"*40)
        self.assertEqual(ui.info.version(self.root),"b"*12+" · main")

    def test_alpha_bot_and_console_after_partial_upgrade(self):
        import az_bot_reader
        import zipfile
        (self.base / ".hub-rev").write_text("a"*12)
        (self.base / ".hub-channel").write_text("alpha")
        with zipfile.ZipFile(self.base / "components.pyz","w") as archive:
            archive.writestr("revision.txt","b"*40+"\n202612151234\n-\n")
            archive.writestr("installed-revision.txt","a"*40+"\n202612121926\n-\n")
        label = "202612121926 UTC · alpha"
        self.assertEqual(ui.info.version(self.root),label)
        self.assertIn(label,az_bot_reader.versions(self.root)["text"])
        (self.base / ".hub-rev").write_text("c"*12)
        self.assertIn("установка",ui.info.version(self.root))
        self.assertNotIn("c"*12,az_bot_reader.versions(self.root)["text"])

    def test_navigation_without_bot(self):
        proc = self.root / "proc"
        proc.mkdir()
        (proc / "uptime").write_text("90120.00 0.00")
        (proc / "meminfo").write_text("MemTotal: 2048 kB\nMemAvailable: 1024 kB\n")
        (self.root / "etc/hostname").write_text("lab\x1b[2J")
        units = {"VLESS":[("az-vless.service","active")]}
        with patch.object(ui.info,"units",return_value=units), patch.object(ui.subprocess,"run") as run, \
                patch("builtins.input",side_effect=["7","1","1","2","1","0","0","0","3","0","0","5","0","0"]):
            ui.console(self.tasks, self.root)
            run.assert_not_called()
        text = sys.stdout.getvalue()
        self.assertNotIn("\x1b[", text)
        for part in ("Аптайм   1 д 1 ч 2 мин","RAM   1 МБ / 2 МБ","az-vless.service","Информация о сервере"):
            self.assertIn(part,text)

    def test_components_inventory_and_install_review(self):
        import az_console_components as cm
        cm.bundle(self.root).touch()
        page = self.root / "etc/az-hub/page.json"
        page.parent.mkdir()
        page.write_text(json.dumps(dict(enabled=False,base="https://example.org/connect")))
        with patch.object(ui,"protocols",return_value={"antizapret3":"AmneziaWG 3.1 · AntiZapret","vless":"VLESS"}):
            menus,_,_ = cm.inventory(self.root,{})
        self.assertIn("add:awg2",menus)
        self.assertIn("page",menus)
        self.assertIn("add:home",menus)
        for k in ("add:page", "add:awg31", "add:vless"):
            self.assertNotIn(k,menus)
        plan = dict(text="Порты проверены",kind="awg2",value="lab.test 6001 6002",digest="approval")
        with patch.object(cm,"call",return_value=plan) as call, patch("builtins.input",side_effect=["lab.test","0"]):
            cm.install(self.root,"awg2",False)
            call.assert_called_once_with(self.root,"plan",kind="awg2",value="lab.test")
        with patch.object(cm,"call",side_effect=[plan,dict(job="demo"),dict(state="ok",message="Установлено")]) as call, \
                patch("builtins.input",side_effect=["lab.test","1","0"]):
            cm.install(self.root,"awg2",False)
            self.assertEqual([x.args[1] for x in call.call_args_list],["plan","start","status"])
            submitted = call.call_args_list[1].kwargs
            self.assertEqual(submitted["value"],plan["value"])
            self.assertEqual(submitted["digest"],plan["digest"])
            self.assertNotIn("text",submitted)
            self.assertIn("Установлено",sys.stdout.getvalue())
        with patch.object(cm,"call",return_value=plan) as call, patch("builtins.input",side_effect=["1"]), \
                patch.object(ui.time,"monotonic",side_effect=[1,123]), self.assertRaises(ValueError):
            cm.install(self.root,"home",True)
        call.assert_called_once_with(self.root,"plan",kind="home",value="")

    def test_mtproxyl_inventory_and_refresh_without_bot_or_installer(self):
        import az_console_components as cm
        states = [dict(state="blocked", text="Нужна проверка", can_adopt=False),
                  dict(state="changed", text="Установка изменилась", can_adopt=False)]
        with (patch.object(ui, "protocols", return_value={}),
              patch.object(ui.info, "units", return_value={}),
              patch.object(cm.proxy, "present", return_value=False) as present,
              patch.object(cm.proxy, "status", side_effect=states) as status,
              patch.object(cm.proxy, "plan") as plan, patch.object(cm.proxy, "adopt") as adopt,
              patch.object(ui.subprocess, "run") as run,
              patch("builtins.input", side_effect=["5", "1", "1", "0", "0", "0"])):
            self.assertNotIn("mtproxyl", cm.inventory(self.root, {})[0])
            present.return_value = True
            self.assertEqual(cm.inventory(self.root, {})[0]["mtproxyl"], "MTProxyL")
            ui.console(self.tasks, self.root)
        self.assertEqual(status.call_count, 2)
        plan.assert_not_called()
        adopt.assert_not_called()
        run.assert_not_called()
        text = sys.stdout.getvalue()
        for state in states:
            self.assertIn(state["text"], text)
        self.assertNotIn("Подключить к AZ Hub", text)
        self.assertIn("Обновить статус", text)
        self.assertNotIn("Установить MTProxyL", text)

    def test_mtproxyl_cancel_timeout_and_confirm_fresh_plan(self):
        import az_console_components as cm
        current = dict(state="external", text="Внешняя установка", can_adopt=True)
        managed = dict(state="managed", text="Подключено к AZ Hub", can_adopt=False)
        plans = [(dict(text="План подключения\nПорт 4443"), f"private-stamp-{i}") for i in range(3)]
        with (patch.object(cm.proxy, "status", return_value=current),
              patch.object(cm.proxy, "plan", side_effect=plans),
              patch.object(cm.proxy, "adopt", return_value=managed) as adopt,
              patch.object(ui, "choose", wraps=ui.choose) as choose,
              patch.object(ui.time, "monotonic", side_effect=[0, 1, 122, 200, 201]),
              patch("builtins.input", side_effect=["1", "", "1", "1", "1", "1", "0"])):
            cm.mtproxyl(self.root)
        adopt.assert_called_once_with(self.root, "private-stamp-2")
        approvals = [call for call in choose.call_args_list if call.args[1] == ["Подтвердить"]]
        self.assertEqual(len(approvals), 3)
        for call in approvals:
            self.assertEqual(call.args[2], plans[0][0]["text"])
            self.assertEqual(call.kwargs["default"], 0)
        self.assertEqual(choose.call_args.args[1], ["Selfmask · заглушка AZ Hub", "Обновить статус"])
        text = sys.stdout.getvalue()
        self.assertIn("Подтверждение устарело", text)
        self.assertIn(managed["text"], text)
        self.assertNotIn("private-stamp", text)

    def test_mtproxyl_refusal_and_unexpected_errors_do_not_expose_details(self):
        import az_console_components as cm
        current = dict(state="external", text="Внешняя установка", can_adopt=True)
        plans = [(dict(text="План подключения"), "token"), ValueError("private-error")]
        with (patch.object(cm.proxy, "status", return_value=current),
              patch.object(cm.proxy, "plan", side_effect=plans),
              patch.object(cm.proxy, "adopt", side_effect=cm.proxy.Refused("План изменился.")) as adopt,
              patch("builtins.input", side_effect=["1", "1", "1", "0"])):
            cm.mtproxyl(self.root)
        adopt.assert_called_once_with(self.root, "token")
        text = sys.stdout.getvalue()
        self.assertIn("План изменился.", text)
        self.assertIn("Проверьте доступ", text)
        self.assertNotIn("private-error", text)

    def test_component_style_draft_and_icon_path(self):
        import az_console_components as cm
        fields = dict(heading="",tab="",accent="",icon=False,public=False)
        old = dict(settings=fields,revision="before")
        new = dict(settings=dict(fields,heading="Hello"),revision="before")
        for approve in ("0","1"):
            with patch.object(cm,"call",side_effect=[old,new,new,new]) as call, \
                    patch("builtins.input",side_effect=["1","Hello",approve,"0"]):
                cm.style(self.root)
                changes=[x.kwargs for x in call.call_args_list if x.kwargs.get("apply")]
                self.assertEqual(changes,[dict(key="heading",value="Hello",revision="before",apply=True)] if approve=="1" else [])
        with patch.object(cm,"call",side_effect=[old,dict(new,revision="edited"),old]) as call, \
                patch("builtins.input",side_effect=["1","Hello","0"]):
            cm.style(self.root)
            self.assertFalse(any(x.kwargs.get("apply") for x in call.call_args_list))
        (self.root/"link.png").symlink_to(self.v)
        with patch.object(cm,"call") as call:
            for path in ("relative.png","/../file","/link.png"):
                with self.assertRaises(ValueError):
                    cm.icon(self.root,path)
            call.assert_not_called()

    def test_subscription_server_name(self):
        import az_console_protocols as pr
        data = dict(port=443, xhttp_port=0, tls_port=0)
        label = pr.fields(data, "feed")["title"]
        self.assertEqual(label, "Название сервера")
        for value, expected in (("NL 01", ["--title=NL 01"]), ("-", ["--title="]), ("", [])):
            with patch("builtins.input", return_value=value) as ask:
                self.assertEqual(pr.arguments(data, "title", label), expected)
                self.assertIn("25 символов", ask.call_args.args[0])

    def test_component_vless_confirm_uses_nonce_not_replayed_flags(self):
        import az_console_protocols as pr
        data = dict(nonce="opaque",host="example.org",clients=2,port=443,xhttp_port=0,tls_port=0,base="",
                    sni="example.org",primary="tcp",notes=["Проверьте порт"])
        for accept in ("0","1"):
            with patch.object(pr,"settings",side_effect=[data,dict(result="OK")]) as settings, \
                    patch("builtins.input",side_effect=[accept]):
                pr.preview(self.root,"Порт",["--port=443"])
            self.assertEqual(settings.call_args_list[0].args[1:],("--port=443","--prepare",pr.ADMIN))
            self.assertEqual(settings.call_count,1+int(accept))
            if accept=="1":
                self.assertEqual(settings.call_args.args[1:],("--confirm","opaque","--admin",pr.ADMIN))
        self.assertNotIn("opaque",sys.stdout.getvalue())

    def test_stock_summary_reads_config_not_shell(self):
        import az_console_protocols as pr
        base = self.root/"root/antizapret"
        base.mkdir(parents=True,exist_ok=True)
        setup = base/"setup"
        marker = self.root/"unexpected"
        (base/"result").mkdir()
        blocked = base/"result/drop-ips.txt"
        blocked.write_text("172.16.0.0/12\n")
        setup.write_text("CLIENT_ISOLATION=n\nALTERNATIVE_CLIENT_IP=y\nALTERNATIVE_FAKE_IP=n\nCLIENT_IP=172\n"
                         "ANTIZAPRET_WARP=3\nVPN_WARP=2\nDNS_WARP=y\nWIREGUARD_ENABLE=y\n"
                         "OPENVPN_TCP_ENABLE=n\nOPENVPN_UDP_ENABLE=y\nWARP_MTU=1320\n"
                         f"MTU=$(touch {marker})\nVPN_WARP_PRIVATE_KEY=secret\n")
        wg = self.root/"etc/wireguard/antizapret.conf"
        wg.parent.mkdir(parents=True,exist_ok=True)
        wg.write_text("[Interface]\nAddress = 172.29.8.1/24\nListenPort = 51515\nPrivateKey = secret\n")
        ov = self.root/"etc/openvpn/server/vpn-udp.conf"
        ov.parent.mkdir(parents=True,exist_ok=True)
        ov.write_text("server 172.28.0.0 255.255.248.0\nport 50123\n")
        view = pr.base_summary(self.root)
        for text in ("172.30.0.0/15","172.29.8.0/24","172.28.0.0/21","51515","50123",
                     "TCP выкл.","WARP · 1320","домены AntiZapret и списки","полный VPN — весь трафик"):
            self.assertIn(text,view)
        self.assertNotIn("secret",view)
        self.assertNotIn("touch",view)
        self.assertIn("Изоляция клиентов от сервера · выкл.",view)
        self.assertIn("172.28.0.0/15 входит в запрет",view)
        blocked.write_text("10.0.0.0/8\n")
        self.assertIn("нет единого запрета",pr.base_summary(self.root))
        setup.write_text("CLIENT_ISOLATION=y\n")
        self.assertIn("Изоляция клиентов от сервера · вкл.",pr.base_summary(self.root))
        self.assertFalse(marker.exists())
        setup.write_text("ALTERNATIVE_FAKE_IP=y\nFAKE_IP=198.18\n")
        self.assertIn("198.18.0.0/15",pr.base_summary(self.root))

    def test_console_warp_reconnect_visibility_confirmation_and_return(self):
        import az_base_update as base
        import az_console_protocols as pr
        import az_warp

        home = self.root / base.AZ
        home.mkdir(parents=True, exist_ok=True)
        (self.root / "run").mkdir(exist_ok=True)
        (self.root / base.CLIENT).write_bytes(b"client")
        (home / "doall.sh").touch()
        setup = home / "setup"
        initial = b"MTU=1400\nRECONNECT_WARP=n\nANTIZAPRET_WARP=3\nVPN_WARP=2\n"
        setup.write_bytes(initial)
        base.register(self.root, "adopt")
        with patch.object(pr, "select", return_value=None) as menu:
            pr.stock(self.root)
            self.assertNotIn("warp", menu.call_args.args[1])
            self.assertIn("refresh", menu.call_args.args[1])
        base.register(self.root, "install")
        with patch.object(pr, "select", side_effect=["warp", "warp", None]) as menu, \
                patch.object(pr.ui, "approve", side_effect=[False, True]) as approve, \
                patch.object(az_warp, "idle") as check, patch.object(pr, "job") as launch:
            pr.stock(self.root)
            self.assertEqual(approve.call_count, 2)
            self.assertIn("короткий перерыв", str(approve.call_args))
            check.assert_called_once_with(self.root)
            launch.assert_not_called()
            self.assertIn("выкл.", menu.call_args_list[1].args[1]["warp"])
            self.assertIn("вкл.", menu.call_args.args[1]["warp"])
        self.assertEqual(setup.read_bytes(), initial.replace(b"RECONNECT_WARP=n", b"RECONNECT_WARP=y"))

    def test_console_stock_warp_and_return(self):
        import az_console_protocols as pr
        base = self.root/"root/antizapret"
        directory = base/"config"
        directory.mkdir(parents=True,exist_ok=True)
        (base/"doall.sh").touch()
        with patch("builtins.input",side_effect=["4","1","Example.org","1","5","1","сайт.рф","1",
                                                  "6","0","7","0","0"]), patch.object(pr,"job") as launch:
            pr.stock(self.root)
            launch.assert_not_called()
        self.assertEqual((directory/"include-warp-hosts.txt").read_text(),"example.org\n")
        self.assertEqual((directory/"exclude-warp-hosts.txt").read_text(),"xn--80aswg.xn--p1ai\n")
        with patch("builtins.input",side_effect=["4","4","0","0","5","4","1","7","1","0"]), \
                patch.object(pr,"job",return_value="OK") as launch:
            pr.stock(self.root)
            launch.assert_called_once()
            self.assertEqual(launch.call_args.args[1][-1],"--refresh-lists")
            self.assertTrue(launch.call_args.args[1][-2].endswith("az_job_limits.py"))
        self.assertEqual((directory/"include-warp-hosts.txt").read_text(),"example.org\n")
        self.assertFalse((directory/"exclude-warp-hosts.txt").read_bytes())

    def test_component_stock_and_openvpn_confirm(self):
        import az_console_protocols as pr
        stock = self.root/"root/antizapret"
        directory = stock/"config"
        directory.mkdir(parents=True)
        path = directory/"include-hosts.txt"
        path.write_text("# comment\nlab.example\n")
        path.chmod(0o640)
        for choice in ("0","1"):
            with patch("builtins.input",side_effect=["1","new.example",choice,"0"]):
                pr.edit_list(self.root,"include-hosts")
            self.assertEqual("new.example" in path.read_text(),choice=="1")
        self.assertEqual(path.stat().st_mode & 0o777,0o640)
        def changed(*args):
            path.write_text("changed.example\n")
            return True
        with patch("builtins.input",side_effect=["2","new.example"]), patch.object(ui,"approve",side_effect=changed), \
                self.assertRaises(ValueError):
            pr.edit_list(self.root,"include-hosts")
        self.assertEqual(path.read_text(),"changed.example\n")
        with patch("builtins.input",side_effect=["3","0","4","0","0"]):
            self.assertFalse(pr.edit_list(self.root,"include-hosts"))
        self.assertEqual(path.read_text(),"changed.example\n")
        with patch("builtins.input",side_effect=["4","0"]), patch.object(ui,"approve",return_value=False) as ask:
            pr.edit_list(self.root,"include-hosts")
            self.assertEqual(ask.call_args.args[0],path.name)
            self.assertIn("строки · 1",ask.call_args.args[1][0])
        with patch("builtins.input",side_effect=["4"]), patch.object(ui,"confirm",return_value=True), \
             patch.object(ui.time,"monotonic",side_effect=[1,122]), self.assertRaises(ValueError):
            pr.edit_list(self.root,"include-hosts")
        self.assertEqual(path.read_text(),"changed.example\n")
        path.write_text("before.example\n")
        with patch("builtins.input",side_effect=["4"]), patch.object(ui,"approve",side_effect=changed), \
             self.assertRaises(ValueError):
            pr.edit_list(self.root,"include-hosts")
        self.assertEqual(path.read_text(),"changed.example\n")
        with patch("builtins.input",side_effect=["4","1"]), patch.object(pr.os,"replace",side_effect=OSError), \
             self.assertRaises(OSError):
            pr.edit_list(self.root,"include-hosts")
        self.assertEqual(path.read_text(),"changed.example\n")
        with patch("builtins.input",side_effect=["4","1"]):
            pr.edit_list(self.root,"include-hosts")
        self.assertEqual(path.read_bytes(),b"")
        self.assertEqual(path.stat().st_mode & 0o777,0o640)
        (stock/"openvpn-dco.sh").touch()
        with patch("builtins.input",side_effect=["1","2","0","0"]), patch.object(pr,"job") as job:
            pr.openvpn(self.root)
            job.assert_not_called()
        with patch("builtins.input",side_effect=["1","2","1","0"]), patch.object(pr,"job",return_value="OK") as job:
            pr.openvpn(self.root)
            job.assert_called_once_with("az-dco",["/bin/bash",str(stock/"openvpn-dco.sh"),"n"])

    def test_component_awg_rejects_foreign_interface_and_stale_plan(self):
        import az_console_protocols as pr
        path = self.root/"etc/amnezia/amneziawg"
        path.mkdir(parents=True)
        services = path/"services.env"
        services.write_text("LAYER2=1\nAZ_IFACE=antizapret\nVPN_IFACE=vpn\n")
        with self.assertRaisesRegex(ValueError,"Нестандартные"):
            pr.awg_plan(self.root,"awg2")
        services.write_text("LAYER2=1\nAZ_IFACE=antizapret-awg\nVPN_IFACE=vpn-awg\n")
        for p in ("obfuscation.meta","obfuscation.env","antizapret-awg.conf","vpn-awg.conf"):
            (path/p).write_text("META_PRESET=medium\n")
        digest,_,_=pr.awg_plan(self.root,"awg2")
        with patch("builtins.input",side_effect=["3","0","0"]),patch.object(pr,"job") as job:
            pr.awg(self.root,"awg2","AWG")
            job.assert_not_called()
        (path/"vpn-awg.conf").write_text("[Peer]\n")
        self.assertNotEqual(pr.awg_plan(self.root,"awg2")[0],digest)

    def test_card_totals_addresses_and_certificate(self):
        import az_console_card as cards
        card = self.card()
        ref = card["profiles"][0]["ref"]
        card["traffic"] = {ref: dict(down=10, up=40, today_down=2, today_up=3, recent=[
            dict(ip="192.0.2.1",seen=100), dict(ip="192.0.2.2",seen=200,location="ISP · Город")])}
        text = cards.overview(card,{ref:False})
        self.assertIn("Всего   ↓ 10 Б   ↑ 40 Б",text)
        self.assertIn("Сегодня   ↓ 2 Б   ↑ 3 Б",text)
        self.assertIn("192.0.2.2 · ISP · Город",text)
        self.assertNotIn("192.0.2.1",text)
        row = dict(service="ovpn",certificate_record="V",expires="200101000000Z")
        self.assertEqual(cards.profile_problem(row),"Сертификат истёк")
        row.update(expires="20990101000000Z")
        self.assertEqual(cards.profile_problem(row),"")

    def test_card_navigation_and_both_modes(self):
        old = self.v.read_bytes()
        # Profiles, statistics, then cancel the full-VPN preview and abandon the draft.
        with patch("builtins.input", side_effect="7 2 1 0 0 0 5 1 0 0 2 2 3 0 0 0".split()):
            ui.card_menu(self.root, self.key)
        self.assertNotIn("access",self.card())
        self.assertNotIn("connection_rules", self.card())
        self.assertIn("К карточке",sys.stdout.getvalue())
        self.assertNotIn("Режимы доступа", sys.stdout.getvalue())
        self.assertIn("Отключить VLESS · Полный VPN", sys.stdout.getvalue())
        with patch("builtins.input", side_effect="2 2 3 1 0 0".split()):
            ui.card_menu(self.root, self.key)
        self.assertEqual(self.card()["profiles"][0]["disabled_modes"], ["vpn"])
        self.assertIn("× VLESS", sys.stdout.getvalue())
        self.assertIn("ещё не подтверждено",sys.stdout.getvalue())
        self.assertIn("частично",ui.access(hub.request(self.root,"list")["clients"][0])[0])
        with patch("builtins.input", side_effect="2 2 3 1 0 0".split()):
            ui.card_menu(self.root, self.key)
        self.assertNotIn("access",self.card())
        self.assertNotIn("connection_rules", self.card())
        self.assertEqual(self.v.read_bytes(),old)

    def test_connection_matrix_latin_az_only_in_narrow_summary(self):
        import az_console_connections as connections
        rows = self.card()["connections"]["rows"]
        for width, heading in ((28, "AZ   VPN"), (80, "AntiZapret   Полный VPN")):
            with (self.subTest(width=width),
                  patch.object(ui.shutil, "get_terminal_size", return_value=os.terminal_size((width, 24)))):
                self.assertEqual(connections.summary(rows)[0].strip(), heading)

    def test_connection_matrix_one_confirmation_for_column_and_cell(self):
        wg = self.root / "etc/wireguard/antizapret.conf"
        wg.parent.mkdir()
        wg.write_text("# Client = one\n[Peer]\nPublicKey = fixture\n")
        original = self.v.read_bytes(), wg.read_bytes()
        other = next(c for c in hub.request(self.root, "list")["clients"] if c["id"] != self.key)
        plan = hub.request(self.root, "merge", self.key, other["id"])
        hub.request(self.root, "merge", self.key, other["id"], plan["confirm"])
        matrix = self.card()["connections"]
        self.assertEqual([r["id"] for r in matrix["rows"]], ["wg", "vless"])
        self.assertIsNone(matrix["rows"][0]["vpn"])
        # Disable the AZ column, re-enable VLESS AZ, disable VLESS VPN. WG VPN doesn't exist.
        with patch("builtins.input", side_effect="2 5 3 4 6 1 0 0".split()), \
                patch.object(hub, "request", wraps=hub.request) as calls:
            ui.card_menu(self.root, self.key)
        mutations = [c.args for c in calls.call_args_list if c.args[1] == "access"]
        arg = "matrix:" + matrix["revision"] + ":wg.az.off,vless.vpn.off"
        self.assertEqual([a[3] for a in mutations], [arg, arg])
        self.assertEqual([len(a) for a in mutations], [4, 5])
        card = self.card()
        self.assertEqual({p["source"]: p["disabled_modes"] for p in card["profiles"]},
                         {"wg/antizapret": ["az"], "vless": ["vpn"]})
        self.assertIn("Проверить изменения · 2", sys.stdout.getvalue())
        self.assertIn("Открытые соединения VLESS", sys.stdout.getvalue())
        with patch("builtins.input", side_effect="7 2 1 0 2 0 0 0 0".split()):
            ui.card_menu(self.root, self.key)
        self.assertIn("Пауза · WireGuard", sys.stdout.getvalue())
        self.assertIn("AntiZapret · выключен", sys.stdout.getvalue())
        self.assertIn("Полный VPN · выключен", sys.stdout.getvalue())
        self.assertEqual((self.v.read_bytes(), wg.read_bytes()), original)

    def test_connection_matrix_missing_cell_never_issues_without_wizard(self):
        import az_console_connections as connections
        import az_console_card as cards
        card = self.card()
        card["connections"]["rows"] = [dict(id="awg31", label="AWG 3.1", az=True, vpn=None)]
        services = {"vpn31": "AWG 3.1 · Полный VPN", "antizapret": "Лишний пункт"}
        with patch.object(ui, "protocols", return_value=services), patch.object(ui, "create_profile") as create, \
                patch.object(ui, "choose", side_effect=[2, 0, 0]) as choose:
            connections.edit(self.root, card)
            self.assertEqual(choose.call_args_list[1].args[1], ["AWG 3.1 · Полный VPN"])
            create.assert_not_called()
        with patch.object(connections, "add_profile", wraps=cards.add_profile) as add, \
                patch.object(ui, "choose", side_effect=[1, 2, 4, 0]):
            connections.edit(self.root, card)
            add.assert_not_called()
        self.assertNotIn("connection_rules", self.card())

    def test_connection_matrix_legacy_rights_and_stale_confirmation(self):
        import az_console_connections as connections
        plan = hub.request(self.root, "access", self.key, "mode-vpn-off")
        hub.request(self.root, "access", self.key, "mode-vpn-off", plan["confirm"])
        card = self.card()
        self.assertFalse(card["connections"]["rows"][0]["vpn"])
        with patch("builtins.input", side_effect="2 3 0 0".split()):
            connections.edit(self.root, card)
        self.assertEqual(self.card()["access"]["disabled_modes"], ["vpn"])

        def concurrent_edit(*_):
            arg = "Новое описание"
            plan = hub.request(self.root, "describe", self.key, arg)
            hub.request(self.root, "describe", self.key, arg, plan["confirm"])
            return True

        with patch.object(ui, "approve", side_effect=concurrent_edit) as approve:
            with self.assertRaisesRegex(ValueError, "изменилась"):
                connections.preview(self.root, card, {("vless", "vpn"): True})
            with self.assertRaisesRegex(ValueError, "изменилась"):
                connections.preview(self.root, card, {("vless", "vpn"): True})
            approve.assert_called_once()
        current = self.card()
        self.assertEqual(ui.disabled_modes(current, current["profiles"][0]), ["vpn"])
        self.assertEqual(self.card()["description"], "Новое описание")

    def test_connection_matrix_empty_card_returns_to_devices(self):
        plan = hub.request(self.root, "device-add", self.key, "Телефон")
        hub.request(self.root, "device-add", self.key, "Телефон", plan["confirm"])
        self.v.write_text('{"users":{}}')
        card = self.card()
        self.assertFalse(card["profiles"])
        self.assertTrue(card["devices"])
        with patch("builtins.input", side_effect="1 1 0 0 0".split()):
            ui.card_menu(self.root, self.key)
        text = sys.stdout.getvalue()
        self.assertNotIn("Профили и ключи · 0", text)
        self.assertNotIn("Нет доступных профилей", text)
        self.assertIn("К устройствам", text)
        self.assertNotIn("Подключения", text)
        self.assertNotIn("Режимы доступа", text)
        self.assertEqual(self.card()["devices"], card["devices"])

    def test_add_protocol_only_in_matrix_with_fallback_for_old_or_empty_cards(self):
        import az_console_card as cards
        import az_console_connections as connections
        card = self.card()
        with (patch.object(ui, "choose", side_effect=[3, 0]) as menu,
              patch.object(connections, "add_profile", return_value="") as add):
            connections.edit(self.root, card)
            self.assertIn("Добавить протокол", menu.call_args_list[0].args[1])
            self.assertNotIn("Профили и ключи", menu.call_args_list[0].args[1])
            self.assertEqual(menu.call_args_list[1].args[3], "К карточке")
            add.assert_called_once()
            self.assertEqual(add.call_args.args[1]["id"], self.key)
        old = {key: value for key, value in card.items() if key != "connections"}
        for current, can_add in ((old, True), (dict(card, connections={"rows": []}), True),
                                 (dict(old, missing=1), False), (card, False)):
            with (self.subTest(matrix=current.get("connections"), missing=current["missing"]),
                  patch.object(hub, "request", return_value=current),
                  patch.object(ui, "choose", return_value=0) as menu):
                cards.profiles(self.root, self.key)
                self.assertEqual("Добавить протокол" in menu.call_args.args[1], can_add)

    def test_connection_matrix_old_card_and_changed_identity(self):
        import az_console_card as cards
        card = self.card()
        old = card.copy()
        del old["connections"]
        with patch.object(hub, "request", return_value=old), patch.object(ui, "choose", return_value=0) as menu:
            ui.card_menu(self.root, self.key)
        options = menu.call_args.args[1]
        self.assertIn("Режимы доступа", options)
        self.assertIn("Управление клиентом", options)
        self.assertNotIn("Подключения", options)
        with patch.object(hub, "request", return_value=dict(card, client_id="replacement")), \
                self.assertRaisesRegex(ValueError, "изменилась"):
            cards.fresh(self.root, card)

    def test_telegram_binding_has_one_entry_and_returns_to_the_same_card(self):
        import az_console_card as cards
        import az_console_components as components
        for enabled in (False, True):
            with (self.subTest(enabled=enabled),
                  patch.object(components, "portal_installed", return_value=True),
                  patch("az_bot_clients.console_enabled", return_value=enabled),
                  patch.object(cards, "telegram_binding") as binding):
                steps = iter(["issue"] + (["telegram"] if enabled else []) + ["back", "back"])
                def select(title, options, *args, steps=steps, enabled=enabled, **kw):
                    step = next(steps)
                    entries = [i for i, label in enumerate(options, 1) if label == "Личный кабинет Telegram"]
                    self.assertEqual(len(entries), int(enabled and title.startswith("Выдать доступ")))
                    if step == "telegram":
                        return entries[0]
                    if step == "issue":
                        return options.index("Выдать доступ") + 1
                    return 0
                with patch.object(ui, "choose", side_effect=select):
                    ui.card_menu(self.root, self.key)
                self.assertEqual(binding.call_count, int(enabled))
                self.assertEqual(list(steps), [])

    def test_card_shortcuts_without_page_and_back_to_parent(self):
        import az_console_delivery as delivery
        with patch.object(delivery, "policy", return_value="") as policy, \
                patch("builtins.input", side_effect="2 4 1 0 1 1 0 0 0".split()):
            ui.card_menu(self.root, self.key)
        policy.assert_called_once()
        self.assertEqual(policy.call_args.args[2]["ref"], self.card()["profiles"][0]["ref"])
        text = sys.stdout.getvalue()
        self.assertNotIn("Создать страницу подключения", text)
        self.assertIn("К выдаче", text)
        self.assertIn("К карточке", text)
        self.assertFalse(self.card()["shared"])

    def test_card_merge_detach_and_stale_target(self):
        import az_console_card as cards
        wg = self.root / "etc/wireguard/antizapret.conf"
        wg.parent.mkdir()
        wg.write_text("# Client = one\n[Peer]\nPublicKey = fixture\n")
        original = self.v.read_bytes(),wg.read_bytes()
        with patch("builtins.input", side_effect="7 4 1 0 0 0".split()):
            ui.card_menu(self.root,self.key)
        self.assertEqual(sys.stdout.getvalue().count("Управление клиентом · one"), 2)
        self.assertEqual(len(self.card()["profiles"]),1)
        other = next(c for c in hub.request(self.root,"list")["clients"] if c["id"]!=self.key)
        def change(*args):
            plan = hub.request(self.root,"describe",other["id"],"new")
            hub.request(self.root,"describe",other["id"],"new",plan["confirm"])
            return True
        with patch("builtins.input",return_value="1"),patch.object(ui,"confirm",change),self.assertRaises(ValueError):
            cards.grouping(self.root,self.card(),"merge")
        self.assertEqual(len(self.card()["profiles"]),1)
        with patch("builtins.input",side_effect="7 4 1 1 0".split()):
            ui.card_menu(self.root,self.key)
        self.assertEqual(len(self.card()["profiles"]),2)
        self.assertEqual(self.card()["description"],"new")
        self.assertIn("★ one",sys.stdout.getvalue())
        with patch("builtins.input",side_effect="7 5 1 1 0".split()):
            ui.card_menu(self.root,self.key)
        self.assertEqual(len(hub.request(self.root,"list")["clients"]),2)
        self.assertEqual((self.v.read_bytes(),wg.read_bytes()),original)

    def test_card_device_limit_hwid_and_revoke(self):
        import az_console_card as cards
        binary = self.root / "usr/local/bin/az-vless"
        binary.parent.mkdir(parents=True)
        binary.touch(mode=0o755)
        with patch.object(ui, "choose", side_effect=lambda title, rows, *a, **k:
                          next(i for i, label in enumerate(rows, 1) if label.startswith("Лимит устройств")
                               or label == "Подтвердить")), patch("builtins.input", return_value="1"):
            cards.limits(self.root, self.card())
        with patch("builtins.input", side_effect=["1", "Phone", "1", "0"]):
            cards.devices(self.root,self.key)
        card = self.card()
        self.assertEqual(card["device_limit"],1)
        did, = card["devices"]
        original = json.loads(self.v.read_bytes())
        calls = []
        def issue(root,cmd,expected):
            data = json.loads(self.v.read_bytes())
            name = "azd"+did
            calls.append(cmd)
            if cmd[1] == "add":
                self.assertEqual(cmd,["az-vless","add",name,"--days","7"])
                data["users"][name] = dict(az="new",vpn="other",expires=0)
            else:
                self.assertEqual(expected,self.card()["devices"][did]["refs"][0])
                if cmd[1] == "device-binding":
                    data["users"][name]["device_binding"] = {"nonce":"f"*64}
                else:
                    self.assertEqual(cmd,["az-vless","delete",name])
                    del data["users"][name]
            self.v.write_text(json.dumps(data))
            return next((r["ref"] for r in hub.inspect(root)["records"] if r["name"]==name),None)
        with patch.object(hub,"device_command",issue),patch("builtins.input",side_effect=[
                "1","1","3","1","3","1","6","0","6","1"]):
            cards.device_menu(self.root,self.key,did)
        self.assertIn("Привязка устройства (HWID) · ожидается",sys.stdout.getvalue())
        self.assertIn("Добавить протокол устройству", sys.stdout.getvalue())
        self.assertEqual([cmd[1] for cmd in calls],["add","device-binding","delete"])
        self.assertFalse(self.card()["devices"])
        self.assertEqual(json.loads(self.v.read_bytes()),original)

    def test_router_device_uses_card_duration_without_extra_prompt(self):
        import az_console_card as cards
        did = "a"*12
        card = dict(self.card(), shared=True, follows_card=True)
        card["devices"] = {did:dict(label="Дом",refs=[])}
        with patch.object(cards.ui,"protocols",return_value={"ovpn":"OpenVPN"}), \
                patch.object(cards.ui,"choose",return_value=1) as choose, \
                patch.object(cards,"apply",return_value=None) as apply:
            cards.add_profile(self.root,card,did)
        choose.assert_called_once()
        self.assertIn("OpenVPN UDP · роутер",choose.call_args.args[1])
        self.assertEqual(apply.call_args.args[2:4],("device-issue",did+" ovpn 3650 default"))
        self.assertIn("Состав ранее выданных ссылок не изменится.", apply.call_args.args[5])

    def test_protocol_attachment_and_recheck(self):
        import az_console_card as cards
        path = self.root / "etc/amnezia/amneziawg/antizapret-awg.conf"
        path.parent.mkdir(parents=True)
        path.touch()
        binary = self.root / "usr/local/bin/awg-client"
        binary.parent.mkdir(parents=True)
        binary.touch(mode=0o755)
        old = self.v.read_bytes()
        def issue(cmd, **kwargs):
            self.assertEqual(cmd,[binary,"add","one","antizapret"])
            path.write_text("[Peer]\n# one\nPublicKey = wg\n")
        def changed(*args):
            plan = hub.request(self.root,"describe",self.key,"other")
            hub.request(self.root,"describe",self.key,"other",plan["confirm"])
            return True
        with patch.object(ui,"confirm",changed), patch.object(ui.subprocess,"run") as run, \
                patch("builtins.input",side_effect=["1","1","1"]),self.assertRaises(ValueError):
            cards.add_profile(self.root,self.card())
        run.assert_not_called()
        with patch.object(ui.subprocess,"run",issue),patch("builtins.input",side_effect="2 3 1 1 1 1 0 0".split()):
            ui.card_menu(self.root,self.key)
        self.assertEqual({p["service"] for p in self.card()["profiles"]},{"vless","antizapret"})
        self.assertEqual(self.v.read_bytes(),old)

    def test_uninstall_navigation_and_plan(self):
        with patch("builtins.input", side_effect=["7", "6", "0", "0", "0"]), patch.object(ui.subprocess, "run") as run:
            ui.console(self.tasks, self.root)
            run.assert_not_called()
        with patch("builtins.input", side_effect=["7", "6", "1", "", "0", "0", "0"]), patch.object(ui.subprocess, "run") as run:
            ui.console(self.tasks, self.root)
            run.assert_called_once_with(["/usr/bin/python3", "-IB", self.base / "az_schedule.py",
                                         "--uninstall", "--plan"], check=True)
        with patch("builtins.input", side_effect=["7", "6", "2", "", "0", "0"]), patch.object(ui.subprocess, "run") as run, \
                patch.object(sys.stdin, "isatty", return_value=False):
            ui.console(self.tasks, self.root)
            run.assert_not_called()
        self.assertIn("Удалить AZ Hub", sys.stdout.getvalue())
        self.assertIn("интерактивный терминал", sys.stdout.getvalue())

    def test_uninstall_cancel_and_exit_after_removal(self):
        launcher = self.base / "az_schedule.py"
        launcher.touch()
        with patch.object(sys.stdin, "isatty", return_value=True), patch.object(ui, "terminal", return_value=False):
            with patch("builtins.input", side_effect=["7", "6", "2", "", "0", "0"]), \
                    patch.object(ui.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
                ui.console(self.tasks, self.root)
                run.assert_called_once_with(["/usr/bin/python3", "-IB", launcher, "--uninstall"])
                self.assertEqual(sys.stdout.getvalue().count("Информация о сервере"), 2)
            def remove(cmd):
                self.assertEqual(cmd[-1], "--uninstall")
                launcher.unlink()
                return subprocess.CompletedProcess(cmd, 0)
            with patch("builtins.input", side_effect=["7", "6", "2"]), patch.object(ui.subprocess, "run", remove):
                ui.console(self.tasks, self.root)
            self.assertFalse(launcher.exists())

    def test_narrow_card_keeps_first_row_when_returning_from_stats(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        with os.fdopen(slave, "r") as stream, patch.object(sys, "stdin", stream), \
                patch.object(ui, "terminal", return_value=True), patch.object(ui, "keypress", return_value="back"), \
                patch.object(ui.shutil, "get_terminal_size", return_value=os.terminal_size((40,24))):
            ui.choose("lab", ["Протоколы"] + ["Пункт"] * 10, "\n".join(["Строка"]*6), default=7)
        self.assertIn("Протоколы", sys.stdout.getvalue())

    def test_connection_matrix_ssh_numbers_and_selection_survive_wrap(self):
        for width in (32, 80):
            master, slave = pty.openpty()
            self.addCleanup(os.close, master)
            with self.subTest(width=width), os.fdopen(slave, "r") as stream, patch.object(sys, "stdin", stream), \
                    patch.object(ui, "terminal", return_value=True), patch.dict(os.environ, NO_COLOR="1"), \
                    patch.object(ui, "keypress", side_effect=["down", " "]), \
                    patch.object(ui.shutil, "get_terminal_size", return_value=os.terminal_size((width, 16))):
                result = ui.choose("Подключения", ["✓ VLESS", "× VLESS", "Проверить"],
                                   paired=(1, "AntiZapret", "Полный VPN"), toggles=(1, 2))
                self.assertEqual(result, 2)
                frame = re.sub(r"\033\[[KJ]", "", sys.stdout.getvalue().split("\033[H")[-1])
                self.assertIn("›  2   × VLESS", frame)
                self.assertIn("Полный VPN", frame)
                self.assertTrue(all(len(line) <= width for line in frame.splitlines()))
                self.assertEqual(any("✓ VLESS" in s and "× VLESS" in s for s in frame.splitlines()), width == 80)

    def test_ssh_viewport_accounts_for_wrapped_actions_and_colours(self):
        labels = ["   1   Клиенты", "   2   Очень длинное имя клиента · Доступ открыт",
                  "   3   Telegram · администраторы и уведомления", "   0   Назад"]
        details = ["  AZ Hub", "  ─────", "  \033[32m● Службы работают\033[0m", ""]
        for width, height in ((32, 12), (36, 16), (40, 24), (80, 24)):
            for idx, label in enumerate(labels):
                lines, _, _ = ui.viewport(details, labels, idx, width, height, 0)
                self.assertIn(label, lines)
                used = sum(len(list(ui.screen_lines(line, width))) for line in lines)
                self.assertLessEqual(used + 3, height)
        self.assertEqual(list(ui.screen_lines("\033[32mab界c\033[0m", 4)),
                         ["\033[32mab界\033[0m", "\033[32mc\033[0m"])

    def test_ssh_short_header_and_multiline_actions(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        with os.fdopen(slave, "r") as stream, patch.object(sys, "stdin", stream), \
                patch.object(ui, "terminal", return_value=True), \
                patch.object(ui, "keypress", side_effect=["down", "enter"]), \
                patch.object(ui.shutil, "get_terminal_size", return_value=os.terminal_size((32, 12))), \
                patch.dict(os.environ, NO_COLOR="1"):
            result = ui.choose("202612141200 UTC · alpha", ["Клиенты", "Telegram · администраторы и уведомления"],
                               "Службы\nСтатистика")
        self.assertEqual(result, 2)
        frame = re.sub(r"\033\[[KJ]", "", sys.stdout.getvalue().split("\033[H")[-1])
        self.assertIn("202612141200 UTC · alpha", frame)
        self.assertIn("›  2   Telegram", frame)
        self.assertIn("администраторы", frame)
        self.assertLessEqual(len(frame.splitlines()) + 1, 12)
        self.assertTrue(all(len(line) <= 32 for line in frame.splitlines()))

    def test_long_plan_can_be_paged_without_confirming(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        text = "\n".join(f"Проверка {n}" for n in range(13))
        with os.fdopen(slave, "r") as stream, patch.object(sys, "stdin", stream), \
                patch.object(ui, "terminal", return_value=True), \
                patch.object(ui, "keypress", side_effect=["next", "]", "prev", "[", "\r"]), \
                patch.object(ui.shutil, "get_terminal_size", return_value=os.terminal_size((32, 12))):
            self.assertFalse(ui.confirm("План", text))
        frames = sys.stdout.getvalue().split("\033[H")[1:]
        self.assertIn("Проверка 0", frames[0])
        self.assertIn("Проверка 12", frames[2])
        self.assertEqual(frames[0], frames[-1])
        for frame in frames:
            self.assertIn("Отмена", frame)
            self.assertIn("PgUp", frame)

    def test_menu_screen_survives_navigation_and_interrupts(self):
        for end in ("q", EOFError, KeyboardInterrupt):
            with self.subTest(end=end), contextlib.redirect_stdout(io.StringIO()) as output, \
                    patch.object(ui, "terminal", return_value=True), \
                    patch.object(ui, "dashboard", return_value=""), \
                    patch.object(ui, "keypress", side_effect=["down", "up", end]):
                master, slave = pty.openpty()
                self.addCleanup(os.close, master)
                saved = termios.tcgetattr(slave)
                with os.fdopen(slave, "r") as stream, patch.object(sys, "stdin", stream):
                    if end == "q":
                        ui.console(self.tasks, self.root)
                    else:
                        with self.assertRaises(end):
                            ui.console(self.tasks, self.root)
                    self.assertEqual(termios.tcgetattr(slave), saved)
                data = output.getvalue()
                self.assertTrue(data.startswith("\033[?1049h"))
                self.assertTrue(data.endswith("\033[?1049l"))
                self.assertEqual(data.count("\033[?1049"), 2)
                self.assertEqual(data.count("\033[H"), 3)
                self.assertEqual(data.count("\033[J"), 3)
                self.assertNotIn("\033[2J", data)

    def test_doctor_is_scrollable_outside_menu(self):
        actions = iter(["Диагностика", "Общая диагностика", None, None])

        def choose(title, rows, *args, **kwargs):
            label = next(actions)
            if label is None:
                return 0
            items = rows.items() if isinstance(rows, dict) else enumerate(rows, 1)
            key, = [k for k, text in items if text == label]
            return key

        with patch.object(ui, "terminal", return_value=True), patch.object(ui, "dashboard", return_value=""), \
                patch.object(ui, "choose", side_effect=choose), patch("builtins.input", return_value=""), \
                patch.object(ui.subprocess, "run", side_effect=lambda *a, **kw: print("doctor")) as run:
            ui.console(self.tasks, self.root)
        run.assert_called_once_with([self.root / "usr/local/bin/awg-doctor"], check=True)
        self.assertIn("\033[?1049ldoctor\n\033[?1049h", sys.stdout.getvalue())

    def test_real_arrow_keys_and_terminal_restore(self):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        settings = termios.tcgetattr(slave)
        code = ("from az_console import choose,confirm;print('result',choose('demo',['one','two']));"
                "print('confirm',confirm('guard','safe'));print('exit',choose('end',['one']))")
        proc = subprocess.Popen([sys.executable, "-B", "-c", code], cwd=ROOT / "overlay/bin",
                                stdin=slave, stdout=slave, stderr=slave, env=dict(os.environ, TERM="xterm"))
        def read(marker):
            data = b""
            while marker not in data:
                self.assertTrue(select.select([master], [], [], 4)[0], data)
                data += os.read(master, 8192)
            return data
        try:
            self.assertIn(b"\x1b[",read(b"two"))
            os.write(master, b"\x1b[B\x1b[A\x1b[B\r")
            self.assertIn(b"result 2", read(b"guard"))
            os.write(master, b"\r")
            self.assertIn(b"confirm False", read(b"/   end"))
            os.write(master, b"\x1b[D")
            read(b"exit 0")
            self.assertEqual(proc.wait(timeout=3), 0)
            self.assertEqual(settings, termios.tcgetattr(slave))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def test_ovpn_status_v1_v2_v3_and_unavailable(self):
        log = self.root / "vpn-udp-status.log"
        with patch.multiple(awg_stats, OVPN_RUN=str(self.root), OVPN_STATUS_DIR=str(self.root)):
            self.assertIsNone(asyncio.run(bot.profile_status.ovpn_sessions("sam")))
            log.write_text("OpenVPN CLIENT LIST\nROUTING TABLE\n")
            self.assertEqual(asyncio.run(bot.profile_status.ovpn_sessions("sam")), [])
            with patch.object(awg_stats, "OVPN_READABLE_STATUS", False):
                self.assertIsNone(asyncio.run(bot.profile_status.ovpn_sessions("sam")))
            log.write_text("OpenVPN CLIENT LIST\nsam,1.2.3.4:5678,111,222,now\nROUTING TABLE\n")
            self.assertEqual(asyncio.run(bot.profile_status.ovpn_sessions("sam"))[0][3:], (222,111))
            for sep in (",","\t"):
                log.write_text(("HEADER,CLIENT_LIST,Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since\n"
                                "CLIENT_LIST,sam,1.2.3.4:5678,111,222,now\nEND\n").replace(",",sep))
                self.assertEqual(asyncio.run(bot.profile_status.ovpn_sessions("sam"))[0][3:], (222,111))
            for value, dot in ((None,"⚪"), ([], "⚪"), ([("udp","1.2.3.4","now",222,111)],"🟢")):
                c = self.card()
                c["profiles"][0].update(service="ovpn", source="openvpn", name="sam", label="OpenVPN", certificate_record="V")
                with patch.object(bot.profile_status, "ovpn_sessions", return_value=value):
                    body, _ = asyncio.run(bot.hub_card(c))
                    _, markup = asyncio.run(bot.hub_card(c, view="protocols"))
                self.assertTrue(markup.inline_keyboard[0][0].text.startswith(dot + " OpenVPN"))
                if value is None:
                    self.assertIn("неизвестна",body)

    def test_period_summary(self):
        now = int(time.time()) // 86400 * 86400
        with self.tasks.connect() as db, patch.object(az_reports, "counters", return_value=None):
            for i, count in enumerate([2,4]):
                az_reports.sample(db, now-120+i*60, {"ovpn":count,"wg":3,"vless":1})
        previous, today = [time.strftime("%Y-%m-%d",time.gmtime(now-n*86400)) for n in (2,1)]
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db, db:
            uid = self.card()["profiles"][0]["traffic_id"]
            db.executemany("INSERT INTO vless_daily VALUES(?, 'az', ?, ?, ?, 0)",
                           [(uid,previous,50,50),(uid,today,20,130)])
        report = az_reports.report(self.tasks,"daily",now,self.root)
        for label in ("+50%", "OpenVPN · сессии   3.0 / 4","RAM","Диск","one · 150 Б  ↓ 130 Б  ↑ 20 Б"):
            self.assertIn(label,report)
        import message_format
        telegram = az_reports.report(self.tasks, "daily", now, self.root, view=message_format)
        for label in ("+50%", "OpenVPN · сессии · 3 / 4", "Последний замер · ", "one · 150 Б  ↓ 130 Б  ↑ 20 Б"):
            self.assertIn(label, telegram)
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db, db:
            db.execute("DELETE FROM vless_daily WHERE day=?", (today,))
        self.assertNotIn("-100%", az_reports.report(self.tasks,"daily",now,self.root))

    def test_activity_and_disabled_module(self):
        card = self.card()
        profile = card["profiles"][0]
        self.assertEqual(ui.recent_activity(self.root, card), {})
        with contextlib.closing(sqlite3.connect(self.base / "stats.db")) as db, db:
            db.execute("INSERT INTO vless_daily VALUES(?, 'az', '2026-01-02', 20, 10, ?)",
                       (profile["traffic_id"], int(time.time())))
        self.assertTrue(ui.recent_activity(self.root, card)[profile["ref"]])
        binary = self.root / "usr/local/bin/awg-client"
        binary.parent.mkdir(parents=True)
        binary.touch(mode=0o755)
        layer = self.root / "etc/amnezia/amneziawg"
        layer.mkdir(parents=True)
        (layer / "antizapret-awg.conf").touch()
        self.assertIn("antizapret", ui.protocols(self.root))
        (layer / "services.env").write_text("LAYER2=0\n")
        self.assertNotIn("antizapret", ui.protocols(self.root))


if __name__ == "__main__":
    unittest.main()
