"""Exercise real keyboards with synthetic client records and no Telegram access."""
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import aiogram_stub

ROOT = Path(os.environ.get("AWG_REPO_ROOT", Path(__file__).resolve().parents[1]))
BOT = Path(sys.argv.pop(1)).parent if len(sys.argv) > 1 and sys.argv[1].endswith(".py") else ROOT / "bot"
sys.path[:0] = [str(BOT), str(ROOT / "overlay/bin")]
aiogram_stub.install()
os.environ.update(AWG_BOT_TOKEN="123456:AAstub", AWG_BOT_ADMINS="42", AWG_SERVICES_ENV="/nonexistent/paging/services.env")
import awg_bot as bot
import legacy_clients


def buttons(markup):
    rows = markup.inline_keyboard
    for row in rows:
        for b in row:
            assert len(b.callback_data.encode()) <= 64
    return [b.callback_data for row in rows for b in row]


class Lists(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        chat = SimpleNamespace(type="private", id=42)
        self.cb = SimpleNamespace(message=SimpleNamespace(chat=chat), from_user=chat, answer=AsyncMock())
        self.state = AsyncMock()
        self.state.get_data.return_value = {}
        self.items = [("vpn31", "test" + str(i)) for i in range(87)]

    def test_paging(self):
        seen = []
        for i in range(9):
            text, markup = legacy_clients.page(self.items, i, bot.SVC_TITLE)
            data = buttons(markup)
            self.assertIn("из 87", text)
            self.assertEqual(data[-4:-1], [f"clients:list:{p%9}" for p in (i-1,i,i+1)])
            seen.extend(data[:-4])
            self.assertEqual(len(data[:-4]), 10 if i < 8 else 7)
        self.assertEqual(seen, [f"cli:{s}:{n}" for s,n in self.items])
        for total in (0,10,11):
            _, markup = legacy_clients.page(self.items[:total], 0, bot.SVC_TITLE)
            self.assertEqual("clients:list:1" in buttons(markup), total > 10)

    async def test_old_buttons_and_wrapping(self):
        with (patch.object(bot, "is_admin", return_value=True),
              patch.object(bot, "standalone_vless", return_value=False),
              patch.object(bot, "hub_script", return_value=Path("/nonexistent/az_clients.py")),
              patch.object(bot, "legacy_client_list", return_value=self.items),
              patch.object(bot, "show", AsyncMock()) as show):
            for action, first in (("clients:list",0),("clients:list:-2",0),("clients:list:x",0),
                                  ("legacy:list:2",20),("clients:list:999",80)):
                self.cb.data = action
                await bot.on_cb(self.cb, self.state)
                data = buttons(show.await_args.args[2])
                self.assertEqual(data[0], f"cli:vpn31:test{first}")
                self.assertEqual(data[-1], "clients:menu")
            self.cb.data = data[0]
            await bot.on_cb(self.cb, self.state)
            self.assertEqual(buttons(show.await_args.args[2]), [
                "clinfo:vpn31:test80","cldl:vpn31:test80","cldel:vpn31:test80","clients:list"])

    async def test_mobile_button_preserves_navigation_and_delivery(self):
        for version, svc in (("2.0", "vpn"), ("3.1", "antizapret3"), ("3.1", "vpn31"),
                             ("3.0", "vpn3"), (None, "vanilla"), (None, "ovpn")):
            row = dict(name="demo", ref="a"*20, service=svc, version=version, label="VPN", certificate_record="V")
            with patch.object(bot.bot_jobs, "shared_read", AsyncMock(return_value={"profiles":[row]})), \
                    patch.object(bot, "show", AsyncMock()) as show:
                await bot.hub_menu(self.cb, self.state, "open:card:"+row["ref"])
                keys = buttons(show.await_args.args[2])
                self.assertEqual(keys[-1], "hub:protocols:card")
                self.assertNotIn(f"clmob:{svc}:demo", keys)
                if version in ("2.0", "3.1"):
                    self.assertIn("hub:files:card:"+row["ref"], keys)
                    await bot.hub_menu(self.cb, self.state, "files:card:"+row["ref"])
                    keys = buttons(show.await_args.args[2])
                    self.assertEqual(keys[-1], "hub:open:card:"+row["ref"])
                self.assertIn(f"cldl:{svc}:demo", keys)
                self.assertEqual(f"clmob:{svc}:demo" in keys, version in ("2.0", "3.1"))
        with (patch.object(bot, "is_admin", return_value=True),
              patch.object(bot, "standalone_vless", return_value=False),
              patch.object(bot, "send_profile", AsyncMock()) as send,
              patch.object(legacy_clients.vless_delivery, "finish_delivery", AsyncMock()) as finish):
            self.cb.data = "clmob:vpn31:demo"
            await bot.on_cb(self.cb, self.state)
            send.assert_awaited_once_with(42, "vpn31", "demo", mobile=True)
            finish.assert_awaited_once()

    async def test_keenetic_openvpn_delivery_and_back(self):
        row = dict(name="demo", ref="a"*20, service="ovpn", label="OpenVPN", certificate_record="V")
        with (patch.object(bot.bot_jobs, "shared_read", AsyncMock(return_value={"profiles":[row]})),
              patch.object(bot.registry_reader, "isolated", return_value=True),
              patch.object(bot, "show", AsyncMock()) as show):
            await bot.hub_menu(self.cb, self.state, "open:card:"+row["ref"])
            keys = buttons(show.await_args.args[2])
            self.assertNotIn("clkn:ovpn:demo", keys)
            self.assertIn("hub:files:card:"+row["ref"], keys)
            self.assertEqual(keys[-1], "hub:protocols:card")
            await bot.hub_menu(self.cb, self.state, "files:card:"+row["ref"])
            keys = buttons(show.await_args.args[2])
            self.assertEqual(keys, ["cldl:ovpn:demo", "clkn:ovpn:demo", "hub:open:card:"+row["ref"]])
            row["device"] = "phone"
            await bot.hub_menu(self.cb, self.state, "dopen:card:"+row["ref"])
            self.assertIn("hub:dfiles:card:"+row["ref"], buttons(show.await_args.args[2]))
            await bot.hub_menu(self.cb, self.state, "dfiles:card:"+row["ref"])
            self.assertEqual(buttons(show.await_args.args[2])[-1], "hub:dopen:card:"+row["ref"])
        with (patch.object(bot, "is_admin", return_value=True),
              patch.object(bot, "standalone_vless", return_value=False),
              patch.object(bot, "send_profile", AsyncMock()) as send,
              patch.object(legacy_clients.vless_delivery, "finish_delivery", AsyncMock()) as finish):
            self.cb.data = "clkn:ovpn:demo"
            await bot.on_cb(self.cb, self.state)
            send.assert_awaited_once_with(42, "ovpn", "demo", keenetic=True)
            finish.assert_awaited_once()

    async def test_router_buttons_keep_wg_mode(self):
        for svc, mode, action, flag in (("vanilla","vpn","clkv","vpn"), ("vanilla","az","clkn",True),
                                         ("antizapret31","","clkn",True)):
            row = dict(name="demo", ref="a"*20, service=svc, label="VPN", router_mode=mode, version="3.1")
            with (patch.object(bot.bot_jobs, "shared_read", AsyncMock(return_value={"profiles":[row]})),
                  patch.object(bot.registry_reader, "isolated", return_value=True),
                  patch.object(bot, "show", AsyncMock()) as show):
                await bot.hub_menu(self.cb, self.state, "open:card:"+row["ref"])
                keys = buttons(show.await_args.args[2])
                self.cb.data = f"{action}:{svc}:demo"
                self.assertNotIn(self.cb.data, keys)
                self.assertEqual(keys[-1], "hub:protocols:card")
                self.assertIn("hub:files:card:"+row["ref"], keys)
                await bot.hub_menu(self.cb, self.state, "files:card:"+row["ref"])
                keys = buttons(show.await_args.args[2])
                self.assertIn(self.cb.data, keys)
                self.assertEqual(keys[-1], "hub:open:card:"+row["ref"])
            with (patch.object(bot, "is_admin", return_value=True),
                  patch.object(bot, "standalone_vless", return_value=False),
                  patch.object(bot, "send_profile", AsyncMock()) as send,
                  patch.object(legacy_clients.vless_delivery, "finish_delivery", AsyncMock()) as finish):
                await bot.on_cb(self.cb, self.state)
                send.assert_awaited_once_with(42, svc, "demo", keenetic=flag)
                finish.assert_awaited_once()

    async def test_old_page_number_reaches_registry(self):
        with (patch.object(bot,"is_admin",return_value=True),
              patch.object(bot,"hub_script",return_value=Path(__file__)),
              patch.object(bot,"registry_screen",AsyncMock()) as screen,
              patch.object(bot,"legacy_client_list") as legacy):
            self.cb.data = "legacy:list:3"
            await bot.on_cb(self.cb, self.state)
            screen.assert_awaited_once_with(self.cb, self.state, "page:3")
            legacy.assert_not_called()

    async def test_detach_uses_full_identity_and_warns(self):
        row = dict(name="A&B", label="OpenVPN", ref="f"*64)
        call = AsyncMock(side_effect=[dict(profiles=[row]),dict(profiles=[row]),
            dict(profiles=[row], description="<private>", visible=False, pause_detached=True,
                 revoke_shared=True, confirm="signed")])
        with patch.object(bot, "hub_call", call), patch.object(bot, "show", AsyncMock()) as show:
            await bot.hub_menu(self.cb, self.state, "split:abc")
            data = buttons(show.await_args.args[2])
            self.assertEqual(data[-1], "hub:card:abc")
            await bot.hub_menu(self.cb, self.state, data[0].removeprefix("hub:"))
            call.assert_awaited_with("detach", "abc", row["ref"])
            text, markup = show.await_args.args[1:]
            for item in ("A&amp;B","&lt;private&gt;","на паузу","будут отключены"):
                self.assertIn(item, text)
            self.assertTrue(buttons(markup)[0].startswith("hub:apply:"))
            self.assertEqual(buttons(markup)[-1], "hub:card:abc")
            self.assertEqual(self.state.update_data.await_args.kwargs["hub_pending"][2:],
                             ("detach", "abc", row["ref"], "signed"))

    async def test_ambiguous_detach_has_no_confirmation(self):
        call = AsyncMock(return_value={"profiles":[{"ref":"a"*64},{"ref":"a"*63+"b"}]})
        with patch.object(bot,"hub_call",call):
            with self.assertRaisesRegex(ValueError,"изменился"):
                await bot.hub_menu(self.cb, self.state, "detach:abc:"+"a"*20)
        call.assert_awaited_once_with("show","abc")
        self.state.update_data.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
