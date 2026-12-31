"""Client card navigation and explicit in-memory MTProxyL delivery over SSH."""
from contextlib import redirect_stdout
from importlib.util import find_spec
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_clients as hub
import az_console as ui
import az_console_card as cards
import az_console_files as files
import az_mt_users as mt

BINDING = "a" * 16
TICKET = "c" * 64
LINK = "https://t.me/proxy?server=proxy.test&port=4443&secret=" + "01" * 16
PLAN = dict(text="План для клиента\nБез перезапуска", confirm=TICKET)


def view(*actions, binding=BINDING, choices=()):
    return dict(text="Статус доступа", actions=actions, binding=binding, choices=choices)


class ProxyCard(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        state = self.root / "etc/antizapret-vless/state.json"
        state.parent.mkdir(parents=True)
        state.write_text(json.dumps(dict(users={"one": dict(az="a", vpn="b", expires=0)})))
        self.key = hub.request(self.root, "list")["clients"][0]["id"]
        self.card = hub.request(self.root, "show", self.key)
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.backend = self.enterContext(patch.object(mt, "console", autospec=True))

    def test_only_adopted_component_visible_and_back_via_connections(self):
        def navigate(*path):
            steps = iter(path)
            def choose(title, rows, hint, back, **kwargs):
                previous, pos = next(steps)
                self.assertEqual(back, previous)
                if title == self.card["name"]:
                    self.assertNotIn("Прокси Telegram", rows)
                    self.assertNotIn("MTProxyL", rows)
                if title.startswith("Подключения"):
                    self.assertEqual("Прокси Telegram" in rows, installed.return_value)
                return rows.index(pos) + 1 if pos else 0
            with patch.object(ui, "choose", side_effect=choose) as spy:
                ui.card_menu(self.root, self.key)
                self.assertEqual(spy.call_count, len(path))
                return spy.call_args_list

        with patch.object(mt, "available", return_value=False) as installed:
            navigate(("К списку", "Подключения"), ("К карточке", ""), ("К списку", ""))
            self.backend.assert_not_called()
            installed.return_value = True
            self.backend.return_value = view()
            calls = navigate(("К списку", "Подключения"), ("К карточке", "Прокси Telegram"),
                             ("К подключениям", "Обновить"), ("К подключениям", ""),
                             ("К карточке", ""), ("К списку", ""))
        self.assertEqual(self.backend.call_args_list, [call(self.root, self.key, "view", "", "")] * 2)
        for args in calls[2:4]:
            self.assertEqual(args.args[1], ["Обновить"])
        for args, label in ((calls[-2], "Прокси Telegram"), (calls[-1], "Подключения")):
            self.assertEqual(args.kwargs["default"], args.args[1].index(label) + 1)
        self.assertEqual(calls[-1].args[0], self.card["name"])

    def test_select_unbound_account_by_id_and_confirm_once(self):
        choices = [dict(id="f"*16, name="first"), dict(id=BINDING, name="second")]
        self.backend.side_effect = [view("bind", binding="", choices=choices), PLAN, view("link", "unbind")]
        with patch("builtins.input", side_effect=["1", "0", "1", "2", "1", "0"]):
            cards.mtproxyl(self.root, self.card)
        self.assertEqual(self.backend.call_args_list, [
            call(self.root, self.key, "view", "", ""),
            call(self.root, self.key, "bind", BINDING, ""),
            call(self.root, self.key, "bind", BINDING, TICKET)])
        text = self.out.getvalue()
        self.assertIn("К MTProxyL", text)
        self.assertIn("Показать ссылку", text)
        self.assertIn("Показать QR", text)
        self.assertIn("Отвязать от карточки", text)
        self.assertNotIn("Удалить пользователя", text)
        self.assertNotIn(BINDING, text)
        self.assertNotIn(TICKET, text)

    def test_changes_require_approval_and_never_request_credentials(self):
        for command in ("create", "disable", "enable", "unbind", "delete", "card-on", "card-off"):
            binding = "" if command == "create" else BINDING
            self.backend.reset_mock()
            self.backend.side_effect = [view(command, binding=binding), PLAN, PLAN, view()]
            with self.subTest(op=command), patch.object(ui, "choose", wraps=ui.choose) as choose, \
                    patch("builtins.input", side_effect=["1", "", "1", "1", "0"]):
                cards.mtproxyl(self.root, self.card)
                self.assertEqual(self.backend.call_args_list, [
                    call(self.root, self.key, "view", "", ""),
                    call(self.root, self.key, command, binding, ""),
                    call(self.root, self.key, command, binding, ""),
                    call(self.root, self.key, command, binding, TICKET)])
                self.assertEqual(choose.call_args.args[1], ["Обновить"])
                for step in (1, 3):
                    self.assertEqual(choose.call_args_list[step].args[2],
                                     PLAN["text"] + "\n\nПодтверждение действует 2 минуты.")
                    self.assertEqual(choose.call_args_list[step].kwargs["default"], 0)

    def test_policy_switch_confirm_and_return(self):
        self.backend.side_effect = [view("policy-on"), PLAN, view("policy-off")]
        with patch.object(ui, "choose", side_effect=[1, 0]) as choose, patch.object(ui, "approve", return_value=True):
            cards.mtproxyl(self.root, self.card)
        self.assertEqual([c.args[1][0] for c in choose.call_args_list],
                         ["Срок и блокировки карточки · выкл.", "Срок и блокировки карточки · вкл."])
        self.assertEqual(self.backend.call_args.args[2:], ("policy-on", BINDING, TICKET))

    def test_sharing_switch_shows_current_state_and_confirms_target(self):
        self.backend.side_effect = [view("card-on"), PLAN, view("card-off"), PLAN, view("card-on")]
        with patch.object(ui, "choose", side_effect=[1, 1, 0]) as choose, \
                patch.object(ui, "approve", return_value=True) as approve:
            cards.mtproxyl(self.root, self.card)
        self.assertEqual([c.args[1] for c in choose.call_args_list], [
            ["В доступе клиента · выкл.", "Обновить"],
            ["В доступе клиента · вкл.", "Обновить"],
            ["В доступе клиента · выкл.", "Обновить"]])
        self.assertTrue(all(c.args[3] == "К карточке" for c in choose.call_args_list))
        self.assertIn("Добавить в доступ клиента", approve.call_args_list[0].args[0])
        self.assertIn("Скрыть прокси", approve.call_args_list[1].args[0])
        self.assertEqual([c.args[2:] for c in self.backend.call_args_list], [
            ("view", "", ""), ("card-on", BINDING, ""), ("card-on", BINDING, TICKET),
            ("card-off", BINDING, ""), ("card-off", BINDING, TICKET)])

    def test_expired_or_invalid_ticket_never_applied(self):
        for plan in (PLAN, dict(text="invalid", confirm="")):
            self.backend.reset_mock()
            self.backend.side_effect = [view("delete"), plan]
            with self.subTest(valid=bool(plan["confirm"])), patch("builtins.input", side_effect=["1", "1"]), \
                    patch.object(ui.time, "monotonic", side_effect=[0, 125]), self.assertRaises(ValueError):
                cards.mtproxyl(self.root, self.card)
            self.assertEqual(self.backend.call_count, 2)

    def test_card_changes_during_approval_or_delivery(self):
        for command in ("delete", "link"):
            self.backend.reset_mock()
            self.backend.side_effect = [view(command), PLAN]
            stale = dict(self.card, client_id="different")
            states = [self.card] * (1 if command == "link" else 2) + [stale]
            with self.subTest(op=command), patch("builtins.input", side_effect=["1", "1"]), \
                    patch.object(hub, "request", side_effect=states), self.assertRaisesRegex(ValueError, "изменилась"):
                cards.mtproxyl(self.root, self.card)
            self.assertEqual(self.backend.call_count, len(states)-1)

    def test_qr_uses_exact_link_only_on_request_no_plaintext_or_file(self):
        ipv6 = LINK.replace("proxy.test", "2001:db8::1")
        self.backend.side_effect = [view("link"), {"link": ipv6}]
        with patch("builtins.input", side_effect=["2", "0"]), \
                patch.object(files, "qr", return_value=([[1]], b"png")) as qr, \
                patch.object(files, "display", return_value="") as display, patch.object(files, "save") as save:
            cards.mtproxyl(self.root, self.card)
        self.backend.assert_called_with(self.root, self.key, "link", BINDING, "")
        qr.assert_called_once_with(ipv6)
        display.assert_called_once_with([[1]], allow_save=False)
        save.assert_not_called()
        self.assertNotIn(ipv6, self.out.getvalue())
        with patch("shutil.get_terminal_size", return_value=(8, 8)):
            hint = files.display([[1]*20]*20, allow_save=False)
            self.assertIn("Для QR", hint)
            self.assertNotIn("PNG", hint)

    def test_plaintext_only_after_explicit_selection(self):
        self.backend.side_effect = [view("link"), {"link": LINK}]
        with patch("builtins.input", side_effect=["1", "", "0"]), patch.object(files, "qr") as qr:
            cards.mtproxyl(self.root, self.card)
        self.assertEqual(self.out.getvalue().count(LINK), 1)
        self.backend.assert_called_with(self.root, self.key, "link", BINDING, "")
        qr.assert_not_called()

    def test_terminal_qr_decodes_to_original_link(self):
        if not (find_spec("segno") or find_spec("qrcode")):
            self.skipTest("Нужна библиотека QR")
        with patch("shutil.get_terminal_size", return_value=(140, 70)), patch("builtins.input", return_value=""):
            self.assertEqual(cards.mt_delivery(LINK, qr=True), "")
        # Convert the actual half-block terminal output back into a monochrome image.
        lines = self.out.getvalue().splitlines()
        width = len(lines[0])
        self.assertGreater(width, 20)
        self.assertEqual(len(lines), (width+1)//2)
        pixels = [" ".join(str((" ▀▄█".index(c) >> shift) & 1) for c in line for _ in range(5))
                  for line in lines for shift in (0, 1)]
        if shutil.which("zbarimg"):
            pbm = f"P1\n{width*5} {width*5}\n" + "\n".join(row for row in pixels[:width] for _ in range(5))
            scan = subprocess.run(["zbarimg", "-q", "--raw", "-"], input=pbm.encode(), capture_output=True, check=True)
            self.assertEqual(scan.stdout.strip().decode(), LINK)

    def test_unsafe_response_and_low_level_errors_are_redacted(self):
        for error in (ValueError(LINK), OSError(LINK), RuntimeError(LINK), {"link": LINK + "\nunsafe"},
                      {"link": "https://evil.test/"},
                      {"link": LINK + "&port=90"}, {"link": LINK + "%1B%5B90m"},
                      {"link": LINK.replace("4443", "65536")}):
            self.backend.side_effect = [view("link"), error]
            with patch("builtins.input", side_effect=["1"]), self.assertRaises(ValueError) as caught:
                cards.mtproxyl(self.root, self.card)
            self.assertNotIn("https:", str(caught.exception) + self.out.getvalue())
        self.backend.side_effect = mt.Refused("Обновите план.")
        with self.assertRaisesRegex(ValueError, "Обновите план"):
            cards.mtproxyl(self.root, self.card)


if __name__ == "__main__":
    unittest.main()
