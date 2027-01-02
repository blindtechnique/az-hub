"""Statistics compatibility across the CLI, workers and staging databases."""
from contextlib import closing
import base64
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

    def test_denied_standby_handshake_is_not_a_session_or_unowned_traffic(self):
        stats = self.load("standby")
        status = Path(stats.AWG_DIR) / "vpn-udp-status.log"
        head = ("HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,"
                "Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Client ID\n")
        row = "CLIENT_LIST,standby,udp4:192.0.2.1:1111,,,3173,3088,now,123,7\n"
        for sep in (",", "\t"):
            status.write_text((head + row).replace(",", sep))
            activity = {}
            stats.poll(self.dump(1), fast=True, activity=activity)
            self.assertEqual(activity["ovpn"], 0)
            with closing(stats.db()) as db:
                for table in ("peers", "totals", "daily", "samples", "connections", "ovpn_started", "ovpn_owner"):
                    self.assertIsNone(db.execute(f"SELECT 1 FROM {table} WHERE pubkey LIKE 'ovpn:%'").fetchone())
                self.assertIsNone(db.execute("SELECT 1 FROM ovpn_sessions").fetchone())
        # A later admitted session includes its original bytes exactly once.
        for addr in ("10.29.0.2,", ",fd00::2"):
            status.write_text(head + row.replace(",,,", "," + addr + ","))
            activity = {}
            stats.poll(self.dump(1), fast=True, activity=activity)
            self.assertEqual(activity["ovpn"], 1)
        with closing(stats.db()) as db:
            self.assertEqual(db.execute("SELECT rx_life,tx_life FROM totals WHERE pubkey LIKE 'ovpn:%'").fetchall(),
                             [(3173, 3088)])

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

    def test_stock_without_layer_and_legacy_replace_do_not_overlap(self):
        stats = self.load("stock")
        base = Path(stats.AWG_DIR)
        (base/"services.env").unlink()
        wg = self.root/"wg"
        wg.mkdir()
        (wg/"antizapret.conf").write_text("# Client = one\n[Peer]\nPublicKey = fixture\n")
        stats.WG_DIR = str(wg)
        stats._have = lambda name: name in ("wg", "awg")
        stats.IFACES = stats._ifaces()
        self.assertEqual(stats.IFACES, [("antizapret", "wg", "vanilla"), ("vpn", "wg", "vanilla")])
        stats.parse_openvpn_status = lambda *a, **kw: []
        for n in (10, 10, 15, 15):
            stats.poll({"antizapret": f"interface\nfixture\t-\t(none)\t-\t0\t{n}\t4\t0\n",
                        "vpn": "interface\n"}, fast=True)
        with closing(stats.db()) as db:
            self.assertEqual(db.execute("SELECT name,origin,rx_life,tx_life FROM peers JOIN totals USING(pubkey)").fetchall(),
                             [("one", "vanilla", 15, 4)])
        exists = os.path.exists
        stats._have = lambda _: False
        with patch.object(os.path, "exists", side_effect=lambda p: str(p) == "/sys/class/net/antizapret" or exists(p)):
            stats.IFACES = stats._ifaces()
            with patch.object(stats, "dump_iface", return_value="") as dump:
                with self.assertRaisesRegex(ValueError, "счётчики antizapret"):
                    stats.poll(fast=True)
                dump.assert_called_once_with("antizapret", "wg")
        stats._have = lambda _: True
        (base/"vpn-awg.conf").touch()
        self.assertEqual([o for _, _, o in stats._ifaces()], ["awg2", "awg2", "vanilla", "vanilla"])
        (base/"vpn.conf").touch()
        self.assertEqual(stats._ifaces(), [("antizapret", "awg", "awg2"), ("vpn", "awg", "awg2")])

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

    def test_calls_restart_keeps_kernel_and_engine_bytes_separate(self):
        stats = self.load("counter")
        mod = stats._wg
        key = bytes(range(32))
        pk = base64.b64encode(key).decode()
        stats.IFACES = [("antizapret", "wg", "vanilla")]
        stats.parse_openvpn_status = lambda *a, **kw: []

        def dump(rx, tx, hs):
            return f"device\n{pk}\t-\t(none)\t-\t{hs}\t{rx}\t{tx}\t0\n"

        def poll(text):
            stats.poll({"antizapret": text}, fast=True)

        def resume(rx, tx, hs):
            saved = mod.CallCounters("antizapret", 10, self.root)
            peers = {key.hex(): dict(rx_bytes=str(rx), tx_bytes=str(tx), hs=str(hs))}
            saved.attach(peers)
            base = peers[key.hex()]

            def sample(up, down):
                r, t = int(base["rx_bytes"])+up, int(base["tx_bytes"])+down
                saved.checkpoint(peers, {key.hex(): dict(rx_bytes=r, tx_bytes=t, last_handshake_time_sec=51)})
                poll(dump(r, t, 51))
            return sample, saved

        # A stale handset. Previously the reset rule charged the 888 MB base twice.
        rx, tx = 110687964, 888305372
        poll(dump(rx, tx, 49))
        sample, first = resume(rx, tx, 49)
        sample(0, 315240)
        sample(0, 315240)
        with patch.object(mod.os, "replace", side_effect=OSError("interrupted")), self.assertRaises(OSError):
            sample(0, 750000)
        native = mod.CallCounters("antizapret", 10, self.root)
        self.assertEqual(native.kernel_dump(dump(rx, tx, 49)), dump(rx, 888620612, 51))
        poll(native.kernel_dump(dump(rx, tx, 49)))
        # Native traffic in the gap belongs exactly once to the same client.
        poll(native.kernel_dump(dump(rx+123, tx+1628, 52)))
        sample, _ = resume(rx+123, tx+1628, 52)
        sample(11, 148)
        sample(40, 351352)
        sample, _ = resume(rx+123, tx+1628, 52)
        sample(0, 0)
        sample(7, 444)
        expected = rx+123+40+7, tx+315240+1628+351352+444
        with closing(stats.db()) as db:
            self.assertEqual(db.execute("SELECT rx_life,tx_life FROM totals WHERE pubkey=?", (pk,)).fetchone(), expected)
            self.assertEqual(db.execute("SELECT sum(rx),sum(tx) FROM daily WHERE pubkey=?", (pk,)).fetchone(), expected)
        self.assertNotIn(pk, first.path.read_text())
        self.assertNotIn(key.hex(), first.path.read_text())
        # Same key on a TUN, a replacement device or another mode gets no extra offset.
        for dev, index in (("antizapret", 22), ("vpn", 10)):
            self.assertEqual(mod.CallCounters(dev, index, self.root).kernel_dump(dump(1, 2, 0)), dump(1, 2, 0))
        self.assertEqual(native.kernel_dump(dump(1, 2, 0)), dump(1, 2, 0))
        native.checkpoint({}, {})
        self.assertEqual(mod.CallCounters("antizapret", 10, self.root).kernel_dump(dump(rx, tx, 0)), dump(rx, tx, 0))

    def test_calls_skip_sample_when_device_changes_mid_dump(self):
        mod = self.load("race")._wg
        with patch.object(mod.Path, "read_text", side_effect=["14", "17"]), \
                patch.object(mod.subprocess, "run", return_value=Mock(returncode=0, stdout="unsafe")):
            self.assertEqual(mod.dump_iface("vpn", "wg"), "")
            self.assertEqual(mod.dump_iface("vpn-awg", "awg"), "unsafe")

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
