"""Offline checks for the isolated geo socket, tickets and Telegram controls."""
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"overlay/bin"))
import az_bot_geo as service
import az_geo
import telegram_store
import aiogram_stub
aiogram_stub.install()
import bot_info
import bot_admins
import registry_reader


class GeoService(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root/"run/az-hub").mkdir(parents=True)
        base = self.root/"opt/antizapret-awg"
        base.mkdir(parents=True)
        env = base/"bot.env"
        env.write_text("AWG_BOT_ADMINS=42,43,44\n")
        env.chmod(0o600)
        self.roles = base/".bot-superadmins.json"
        telegram_store.write_json(self.roles, dict(owner=42, ids=[44]))
        for ctx in (patch.dict(os.environ, AZ_GEO_LOOKUP="1"),
                    patch.object(az_geo, "CONFIG", self.root/"etc/az-hub"),
                    patch.object(az_geo, "DATA", self.root/"var/lib/az-hub/geo")):
            ctx.start()
            self.addCleanup(ctx.stop)
        self.spawn = self.enterContext(patch.object(az_geo.subprocess, "run"))

    def call(self, actor, op, confirm=""):
        raw = json.dumps(dict(actor=actor, op=op, confirm=confirm)).encode()
        return service.respond(self.root, raw)

    def test_only_manager_and_fixed_actions(self):
        for actor in (43, 99, True, 0, "42", 2**52):
            for op in service.ACTIONS:
                with self.assertRaises((ValueError, PermissionError)):
                    self.call(actor, op)
        for op in ("setup", "update", "auto-hourly", "external", "off\n", ["local"], "../../run"):
            with self.assertRaises(ValueError):
                self.call(42, op)
        for raw in (b'{"actor":42,"op":"off","op":"local","confirm":""}',
                    b'{"actor":42,"op":"refresh","confirm":"","url":"unknown"}',
                    b" "*(service.MAX_REQUEST+1)):
            with self.assertRaises(ValueError):
                service.decode(raw)
        for op, ticket in (("local", "a"*64), ("https", "b"*63), ("https", 42)):
            with self.assertRaises(ValueError):
                self.call(42, op, ticket)
        self.spawn.assert_not_called()
        self.assertFalse(az_geo.CONFIG.exists())

    def test_shared_schedule_manual_refresh_and_recovery(self):
        for p in az_geo.PERIODS:
            self.call(44, "auto-"+p)
            self.assertEqual(az_geo.period(), p)
            self.assertIn(az_geo.PERIODS[p], self.call(42, "status")["text"])
        self.call(44, "auto-off")
        self.call(42, "refresh")
        cmd = self.spawn.call_args.args[0]
        self.assertIn("--unit=az-hub-geo-update", cmd)
        for option in ("CapabilityBoundingSet=", "ProtectSystem=strict", "NoNewPrivileges=yes",
                       "StateDirectory=az-hub/geo", "StateDirectoryMode=0700", "RestrictNamespaces=yes"):
            self.assertIn("--property=" + option, cmd)
        self.assertFalse(any("ReadWritePaths=" in arg for arg in cmd))
        self.assertEqual(cmd[-2:], [str(Path(az_geo.__file__).resolve()), "update"])
        self.spawn.reset_mock()
        recovery = az_geo.DATA.parent/"recovery/state.json"
        recovery.parent.mkdir(parents=True)
        recovery.touch()
        self.assertIn("восстановления", self.call(44, "refresh")["message"])
        self.call(42, "off")
        for op in ("auto-weekly", "refresh"):
            self.assertIn("только для локальной", self.call(44, op)["message"])
        (az_geo.CONFIG/"no-geo").touch()
        self.assertIn("запрет", self.call(42, "local")["message"])
        ticket = self.call(42, "https")["confirm"]
        self.assertIn("запрет", self.call(42, "https", ticket)["message"])
        self.assertEqual(az_geo.mode(), "off")
        self.spawn.assert_not_called()

    def test_local_mmdb_pair_without_mirror_or_fallback(self):
        from unittest.mock import MagicMock
        folder = az_geo.trusted_directory()
        folder.mkdir(parents=True, mode=0o700)
        mm = MagicMock()
        mm.open_database.side_effect = lambda p: MagicMock(**{
            "__enter__.return_value.metadata.return_value.database_type": Path(p).stem,
            "__enter__.return_value.get.return_value": {"country": {}, "autonomous_system_number": 123}})
        with patch.object(az_geo,"reader",return_value=mm), patch.object(az_geo,"get",side_effect=AssertionError):
            for name in az_geo.FILES:
                (folder/name).write_bytes(b"fixture")
                (folder/name).chmod(0o600)
            az_geo.update()
            saved = az_geo.generation()
            self.assertEqual(mm.open_database.call_count, 2)
            self.assertTrue(all((saved/name).read_bytes() == b"fixture" for name in az_geo.FILES))
            bad = folder/az_geo.FILES[0]
            bad.unlink()
            with self.assertRaises(FileNotFoundError):
                az_geo.update()
            bad.symlink_to(folder/az_geo.FILES[1])
            with self.assertRaises(ValueError):
                az_geo.update()
            self.assertEqual(saved, az_geo.generation())

    def test_confirmation_expiry_role_revision_and_replay(self):
        def prepare():
            return self.call(44, "https")["confirm"]
        first = prepare()
        self.assertEqual(az_geo.mode(), "local")
        with self.assertRaises((ValueError, OSError)):
            self.call(42, "https", first)
        self.call(42, "off")
        with self.assertRaises(ValueError):
            self.call(44, "https", first)
        ticket = prepare()
        with patch("az_bot_limits.time.monotonic", return_value=10**12), self.assertRaises(PermissionError):
            self.call(44, "https", ticket)
        ticket = prepare()
        telegram_store.write_json(self.roles, dict(owner=42, ids=[]))
        with self.assertRaises(PermissionError):
            self.call(44, "https", ticket)
        telegram_store.write_json(self.roles, dict(owner=42, ids=[44]))
        with self.assertRaises(ValueError):
            self.call(44, "https", ticket)
        self.assertEqual(az_geo.mode(), "off")
        ticket = prepare()
        self.assertIn("Внешний HTTPS", self.call(44, "https", ticket)["text"])
        with self.assertRaises((ValueError, OSError)):
            self.call(44, "https", ticket)
        self.spawn.assert_not_called()

    def test_cli_and_service_share_mode_and_period(self):
        for action in ("off", "local", "auto-daily", "auto-monthly", "auto-off", "status"):
            with patch.object(sys, "argv", ["az_geo.py", action]), patch("builtins.print") as output:
                az_geo.main()
            output.assert_called_once_with(self.call(44, "status")["text"])
        with patch.dict(os.environ, AZ_GEO_LOOKUP="0"):
            self.assertEqual(self.call(44, "status")["text"], "Выключено")
            self.assertIn("запрет", self.call(44, "local")["message"])

    def test_isolated_navigation_without_local_cli(self):
        async def exercise():
            data = {}
            state = SimpleNamespace(clear=AsyncMock(side_effect=data.clear), get_data=AsyncMock(return_value=data),
                                    update_data=AsyncMock(side_effect=data.update))
            show, run = AsyncMock(), Mock(side_effect=AssertionError)
            async def visit(action):
                await bot_info.geo_menu(SimpleNamespace(from_user=SimpleNamespace(id=42)), action,
                                        state=state, private_admin=lambda c: True, manager=lambda uid: True,
                                        run=run, show=show, stats_py=None)
                return [b.callback_data for row in show.await_args.args[2].inline_keyboard for b in row]
            def rpc(path, payload, timeout):
                self.assertEqual(path, "/run/az-hub-bot-ipc/geo.sock")
                return self.call(**payload)
            with (patch.dict(os.environ, AZ_HUB_BOT_ISOLATED="1"),
                  patch.object(bot_admins, "request_actor", return_value=42),
                  patch.object(registry_reader, "exchange", side_effect=rpc) as remote):
                self.assertIn("geo:period", await visit("status"))
                self.assertEqual((await visit("period"))[-1], "geo:status")
                self.assertIn("Автообновление · " + az_geo.PERIODS[az_geo.period()], show.await_args.args[1])
                key = (await visit("external"))[0][4:]
                self.assertLessEqual(len(key)+4, 64)
                await visit("status")
                await visit(key)
                await visit("https")
                self.assertEqual(az_geo.mode(), "local")
                self.assertNotIn("geo:refresh", await visit((await visit("external"))[0][4:]))
                self.assertEqual(az_geo.mode(), "https")
                remote.side_effect = OSError("private path")
                self.assertEqual(await visit("off"), ["geo:status", "info:server"])
                self.assertNotIn("private path", show.await_args.args[1])
                run.assert_not_called()
        asyncio.run(exercise())


if __name__ == "__main__":
    unittest.main()
