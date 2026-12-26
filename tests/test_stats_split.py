"""Statistics compatibility across the CLI, workers and staging databases."""
from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

BIN = Path(__file__).resolve().parents[1] / "overlay/bin"


class StatsSplit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def load(self, label):
        # The legacy admin scripts load by file name and may create several
        # instances in a single process. Paths must not leak via helper imports.
        base = self.root / label
        base.mkdir()
        (base / "services.env").write_text("AZ_IFACE=test0\nVPN_IFACE=test1\nLAYER3=0\n")
        (base / "test0.conf").write_text(f"[Peer]\n# {label}\nPublicKey = key\n")
        (base / "vpn-udp-status.log").write_text(
            "HEADER,CLIENT_LIST,Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since\n"
            f"CLIENT_LIST,{label},udp4:192.0.2.1:1111,5,8,2026-01-01 01:02:03\n")
        spec = importlib.util.spec_from_file_location("stats_" + label, BIN / "awg_stats.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, AWG_DIR=str(base), WG_DIR=str(base), AWG_OVPN_STATUS_DIR=str(base),
                        AWG_STATS_DB=str(base / "stats.db")):
            spec.loader.exec_module(module)
        module.OVPN_RUN = base / "no-sockets"
        module.OVPN_PKI = base / "no-pki"
        return module

    @staticmethod
    def dump(rx):
        return {"test0": f"interface\nkey\t-\t(none)\t-\t0\t{rx}\t2\t0\n", "test1": "interface\n"}

    def test_scoped_configs_and_idempotent_sampling(self):
        first, second = self.load("one"), self.load("two")
        for module, name, rx in ((second, "two", 7), (first, "one", 9)):
            activity = {}
            for _ in range(2):
                self.assertEqual(module.poll(self.dump(rx), fast=True, activity=activity), [])
            self.assertEqual(activity, {"wg": 0, "ovpn": 1})
            with closing(module.db()) as c:
                self.assertEqual(c.execute("""
                    SELECT name,origin,rx_life,tx_life FROM peers JOIN totals USING(pubkey)
                    ORDER BY origin""").fetchall(),
                    [(name, "awg2", rx, 2), (name, "openvpn", 5, 8)])

    def test_openvpn_error_rolls_back_wireguard_in_same_poll(self):
        module = self.load("rollback")
        module.init_db()
        with closing(module.db()) as c, c:
            c.execute("""CREATE TRIGGER fail_sample BEFORE INSERT ON samples
                         WHEN NEW.pubkey LIKE 'ovpn:%'
                         BEGIN SELECT RAISE(ABORT, 'refuse OpenVPN sample'); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "refuse OpenVPN sample"):
            module.poll(self.dump(9), fast=True)
        with closing(module.db()) as c, c:
            for table in ("peers", "totals", "daily", "samples", "ovpn_sessions"):
                self.assertEqual(c.execute(f"SELECT count(*) FROM {table}").fetchone(), (0,), table)
            c.execute("DROP TRIGGER fail_sample")
        module.poll(self.dump(9), fast=True)
        with closing(module.db()) as c:
            self.assertEqual(c.execute("SELECT sum(rx+tx) FROM daily").fetchone(), (24,))

    def test_server_memory_order_in_cli_and_telegram(self):
        module = self.load("server")
        view = Mock()
        with patch.object(module, "_mem", return_value=(4096, 1024)), \
                patch.object(module, "_cpu_pct", return_value=0), \
                patch.object(module, "telegram_inventory", return_value=(None, [])):
            self.assertIn("RAM 25% (1.0KB / 4.0KB)", module.server_info())
            module.server_info(view=view)
        self.assertEqual(view.server.call_args.args[1], (1024, 4096))

    def test_isolated_cli_writes_and_legacy_api_reads(self):
        module = self.load("cli")
        for path in BIN.glob("awg_stats*.py"):
            shutil.copyfile(path, self.root / path.name)
        env = dict(os.environ, AWG_STATS_DB=module.DB_PATH, AWG_DIR=module.AWG_DIR,
                   WG_DIR=module.WG_DIR, AWG_LOCK=str(self.root / "lock"))
        snapshot = {"invocation": "a" * 32, "users": {"cli": {"identity": "c" * 64, "active": True}},
                    "traffic": {"cli@az": {"uplink": 12, "downlink": 8}}}
        for _ in range(2):
            saved = subprocess.check_output(
                [sys.executable, "-IB", self.root / "awg_stats.py", "ingest-vless"],
                cwd=self.root, env=env, input=json.dumps(snapshot), text=True)
            self.assertEqual(saved.strip(), "saved")
        with closing(module.db()) as c:
            row, = module.vless_rows(c, "2000-01-01")
            self.assertIsInstance(row, module.VlessRow)
            self.assertEqual((row.up, row.down), (12, 8))
        self.assertIn("↓8B ↑12B (Σ 20B)", module.client("cli", "vless"))


if __name__ == "__main__":
    unittest.main()
