from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"overlay/bin"))
import az_access as access
import az_clients as hub
import az_quota as quota
import awg_stats as stats
import az_ovpn_events as events


class Budget(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/hub.STORE
        self.path.parent.mkdir(parents=True)
        self.pki = self.root/"etc/openvpn/easyrsa3/pki"
        self.pki.mkdir(parents=True)
        (self.pki/"ca.crt").write_text("issuer")
        self.index = self.pki/"index.txt"
        self.index.write_text("V\t350101000000Z\t\t01\tunknown\t/CN=alice\n")
        wg = self.root/"etc/wireguard/vpn.conf"
        wg.parent.mkdir(parents=True)
        wg.write_text("# Client = wire\n[Peer]\nPublicKey = AAA\nAllowedIPs = 10.77.1.5/32\n")
        self.state = self.root/"etc/antizapret-vless/state.json"
        self.state.parent.mkdir()
        self.state.write_text(json.dumps(dict(users=dict(proxy=dict(az="a",vpn="b",expires=0)))))
        for key,value in dict(DB_PATH=str(self.path.parent/"stats.db"),IFACES=[],OVPN_PKI=str(self.pki),
                              OVPN_RUN=str(self.root/"run"),OVPN_STATUS_DIR=str(self.root/"logs")).items():
            cm=patch.object(stats,key,value)
            cm.start()
            self.addCleanup(cm.stop)
        names=patch.object(stats,"load_names",return_value={})
        names.start()
        self.addCleanup(names.stop)
        stats.init_db()
        self.ids = {c["name"]:c["id"] for c in self.call("list")["clients"]}
        self.key = self.ids["alice"]

    def call(self,*args):
        return hub.request(self.root,*args)

    def apply(self,op,arg,key=None):
        args=(op,key or self.key,arg)
        return self.call(*args,self.call(*args)["confirm"])

    def show(self):
        return self.call("show",self.key)

    def poll(self,*entries):
        with patch.object(stats,"parse_openvpn_status",return_value=entries):
            stats.poll(fast=True)

    def session(self,port,rx,tx,start="100",cid="1",tunnel="vpn-udp"):
        return dict(cn="alice",remote="1.2.3.4:"+str(port),ip="1.2.3.4",rx=rx,tx=tx,since=start,cid=cid,tunnel=tunnel)

    def disconnect(self, **fields):
        event = dict(dev="vpn-udp", common_name="alice", trusted_ip="1.2.3.4", trusted_port="1001",
                     time_unix=str(int(time.time())-3), time_duration="2", tls_serial_hex_0="01",
                     bytes_received="120", bytes_sent="80")
        return dict(event, **fields)

    def test_restricted_spool_never_takes_event_data_or_ignores_failure(self):
        import os
        import az_job_limits
        command = az_job_limits.ovpn_finals_command(checkpoint=True)
        self.assertIn("--property=CapabilityBoundingSet=CAP_DAC_OVERRIDE", command)
        self.assertIn("--property=RestrictAddressFamilies=AF_UNIX", command)
        self.assertIn("--property=IPAddressDeny=any", command)
        self.assertIn("--property=ProtectSystem=strict", command)
        self.assertIn("--property=ReadWritePaths=/var/lib/az-hub/state /var/lib/az-hub-ovpn", command)
        self.assertIn("--property=ReadOnlyPaths=/opt/antizapret-awg", command)
        self.assertEqual(command[-1], "--checkpoint")
        self.assertNotIn("--checkpoint", az_job_limits.ovpn_finals_command(checkpoint=False))
        with (patch.dict(os.environ, AZ_HUB_RESTRICTED_WORKER="stats"),
              patch.object(stats, "DB_PATH", stats.OVPN_EVENTS_DB),
              patch.object(events, "STATE", self.root / "events"),
              patch.object(events, "pending", side_effect=AssertionError),
              patch.object(subprocess, "check_output", return_value=b"2\n") as call):
            self.assertEqual(stats.collect_ovpn_finals(), 0)
            call.assert_not_called()
            events.STATE.mkdir()
            self.assertEqual(stats.collect_ovpn_finals(checkpoint=True), 2)
            call.assert_called_once_with(command, timeout=9)
            call.side_effect = subprocess.CalledProcessError(1, command)
            with self.assertRaises(subprocess.CalledProcessError):
                stats.collect_ovpn_finals()

    def test_disconnect_spool_busy_commit_retry_and_duplicate(self):
        self.apply("budget", "1")
        folder = self.root / "events/vpn-udp"
        folder.mkdir(parents=True)
        path = folder / ".new.abcdefghijkl.done"
        event = self.disconnect()
        data = b"".join(event.get(k, "").encode() + b"\0" for k in events.FIELDS)
        path.write_bytes(data)
        with patch.object(events, "STATE", folder.parent), patch.object(stats, "OVPN_EVENTS_DB", stats.DB_PATH):
            with closing(stats.db()) as writer, writer:
                writer.execute("BEGIN IMMEDIATE")
                with patch.object(stats, "db", lambda: sqlite3.connect(stats.DB_PATH, timeout=0)):
                    with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                        stats.collect_ovpn_finals()
                self.assertEqual(path.read_bytes(), data)
            self.poll()
            self.assertFalse(path.exists())
            # A crash after COMMIT but before unlink must not charge twice.
            path.write_bytes(data)
            self.poll()
            self.refresh()
            self.assertFalse(path.exists())
            self.assertEqual(self.show()["budget"]["used"], 200)

    def test_disconnect_spool_skips_untrusted_data(self):
        folder = self.root / "events/vpn-tcp"
        folder.mkdir(parents=True)
        path = folder / ".new.abcdefghijkl.done"
        event = self.disconnect()
        data = b"".join(event.get(k, "").encode() + b"\0" for k in events.FIELDS)
        with patch.object(events, "STATE", folder.parent):
            for record in (b"incomplete", b"0"*9000, data):
                path.write_bytes(record)
                self.assertEqual(list(events.pending()), [])
                self.assertFalse(path.exists())
            path.symlink_to(self.index)
            self.assertFalse(list(events.pending()))
            self.assertTrue(self.index.is_file())
            partial = folder / ".new.123456789012"
            partial.write_bytes(data)
            self.assertFalse(list(events.pending()))
            self.assertTrue(partial.exists())
            with self.assertRaises(ValueError):
                list(events.pending(audit=True))
            self.assertTrue(partial.exists())
            partial.unlink()
            path.write_bytes(b"broken")
            with self.assertRaises(ValueError):
                list(events.pending(audit=True))
            self.assertEqual(path.read_bytes(), b"broken")

    def test_disconnect_backlog_before_quota_reset(self):
        self.apply("budget", "1")
        folder = self.root / "events/vpn-udp"
        folder.mkdir(parents=True)
        for i in range(300):
            event = self.disconnect(trusted_port=str(1001+i))
            (folder / f".new.{i:012d}.done").write_bytes(
                b"".join(event.get(k, "").encode() + b"\0" for k in events.FIELDS))
        original = quota.sample

        def checkpoint(root):
            # Route only the actual production command back to this fixture.
            with patch.object(quota.subprocess, "run") as run:
                original(Path("/"))
            argv = run.call_args.args[0]
            self.assertEqual(argv[-2:], ["quota-poll", "--checkpoint"])
            with patch.object(sys, "argv", argv[2:]):
                stats.main()

        with patch.object(events, "STATE", folder.parent), patch.multiple(
                stats, OVPN_EVENTS_DB=stats.DB_PATH, VLESS=str(self.root/"missing"),
                AWG_LOCK=str(self.root/"poll.lock")):
            self.assertEqual(len(list(events.pending(audit=True))), 300)
            self.assertEqual(len(list(events.pending())), 128)
            self.poll()
            self.assertEqual(len(list(folder.iterdir())), 172)
            with patch.object(quota, "sample", checkpoint):
                self.apply("budget", "reset")
            self.assertFalse(list(folder.iterdir()))
            self.poll()
            self.refresh()
            self.assertEqual(self.show()["budget"]["used"], 0)
            self.assertEqual(next(iter(self.show()["traffic"].values()))["total"], 60000)
            self.poll(self.session(5001, 25, 30))
            self.refresh()
            self.assertEqual(self.show()["budget"]["used"], 55)

    def test_disconnect_inventory_outage_and_last_certificate_revoked(self):
        folder = self.root / "events/vpn-udp"
        folder.mkdir(parents=True)
        path = folder / ".new.abcdefghijkl.done"
        event = self.disconnect()
        path.write_bytes(b"".join(event.get(k, "").encode() + b"\0" for k in events.FIELDS))
        with patch.object(events, "STATE", folder.parent):
            valid = self.index.read_text()
            self.index.unlink()
            self.assertEqual(stats.collect_ovpn_finals(), 0)
            self.assertTrue(path.exists())
            with self.assertRaises(OSError):
                stats.collect_ovpn_finals(checkpoint=True)
            self.assertTrue(path.exists())
            self.index.write_text(valid.replace("V\t", "R\t"))
            self.assertEqual(stats.collect_ovpn_finals(checkpoint=True), 1)
            self.assertFalse(path.exists())
            with closing(stats.db()) as db, db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM totals").fetchone()[0], 0)

    def test_disconnect_chain_preserves_panel_arguments_and_status_on_failure(self):
        original = self.root / "client-disconnect.sh"
        original.write_text('#!/bin/bash\nprintf "%s" "$1" > marker\nexit 17\n')
        original.chmod(0o755)
        with patch.object(events, "OUT", str(self.root / "missing")), patch.object(events, "ALIAS", str(self.root)):
            result = subprocess.run(["bash", "-c", events.wrapper(), "hook", "panel args"], cwd=self.root,
                                    capture_output=True)
        self.assertEqual(result.returncode, 17)
        self.assertEqual((self.root / "marker").read_text(), "panel args")

    def test_disconnect_configuration_preserves_foreign_files(self):
        with patch.object(events, "SYSTEM", self.root), patch.object(events, "SERVER", self.root):
            folder = self.root / "scripts"
            folder.mkdir()
            original = folder / "client-disconnect.sh"
            original.write_text("#!/bin/sh\nexit 0")
            original.chmod(0o755)
            cfg = self.root / "vpn-tcp.conf"
            cfg.write_text(f"cd {self.root}\nuser nobody\ndev vpn-tcp\nclient-disconnect other.sh\n")
            self.assertFalse(events.supported("vpn-tcp"))
            cfg.write_text(cfg.read_text().replace("other.sh", "scripts/client-disconnect.sh"))
            self.assertTrue(events.supported("vpn-tcp"))
            path = events.dropin("vpn-tcp")
            path.parent.mkdir()
            path.write_text("# foreign")
            for enable in (True, False):
                with self.assertRaises(ValueError):
                    events.configure(enable)
                self.assertEqual(path.read_text(), "# foreign")
            self.assertEqual(original.read_text(), "#!/bin/sh\nexit 0")

    def test_disconnect_only_and_parallel_device(self):
        self.apply("budget", "0.0000003")
        event = self.disconnect()
        self.poll(self.session(1002, 5, 6, start=event["time_unix"]))
        self.assertEqual(stats.ingest_ovpn_final(event), 200)
        self.assertEqual(stats.ingest_ovpn_final(event), 0)
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"], 211)
        self.assertFalse(hub.closed(self.show()))
        self.poll(self.session(1002, 10, 20, start=event["time_unix"]))
        self.assertEqual(stats.ingest_ovpn_final(dict(event, trusted_port="1002")), 170)
        self.refresh()
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"], 400)
        self.assertTrue(hub.closed(self.show()))
        info, = self.show()["traffic"].values()
        self.assertEqual((info["up"], info["down"]), (240,160))

    def test_live_disconnect_legacy_prefix_and_stale_status(self):
        event = self.disconnect()
        row = self.session(1001, 50, 20, start=event["time_unix"])
        self.poll(row)
        # A previous collector stored the entire OpenVPN 2.7 Real Address.
        with closing(stats.db()) as db, db:
            db.execute("UPDATE ovpn_sessions SET session=replace(session,'1.2.3.4:', 'udp4:1.2.3.4:')")
        self.assertEqual(stats.ingest_ovpn_final(event), 130)
        self.poll(dict(row, remote="udp4:"+row["remote"]))
        self.poll(row)
        self.assertEqual(stats.ingest_ovpn_final(event), 0)
        self.assertEqual(next(iter(self.show()["traffic"].values()))["total"], 200)
        with closing(stats.db()) as db, db:
            self.assertEqual(db.execute("SELECT count(*) FROM ovpn_sessions").fetchone()[0], 1)

    def test_disconnect_validation_and_certificate_reissue(self):
        event = self.disconnect()
        for bad in (dict(trusted_ip="bad"), dict(trusted_port=0), dict(dev="unrelated"),
                    dict(bytes_sent=-1), dict(time_unix=1), dict(tls_serial_hex_0="02"),
                    dict(time_duration=600), dict(common_name="other")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                stats.ingest_ovpn_final(dict(event, **bad))
        self.index.write_text(self.index.read_text().replace("V\t","R\t")+"V\t350101000000Z\t\t02\tunknown\t/CN=alice\n")
        with self.assertRaises(ValueError):
            stats.ingest_ovpn_final(event)
        self.assertEqual(stats.ingest_ovpn_final(dict(event, tls_serial_hex_0="00:02")), 200)
        self.assertFalse(self.show()["traffic"])

    def refresh(self):
        self.assertEqual(quota.refresh(self.root,self.path),[])

    def test_calendar_boundaries_and_reset_after_downtime(self):
        def stamp(date):
            return int(quota.datetime.fromisoformat(date+"T00:00:00+00:00").timestamp())
        for period,day,start,end in (
                ("day","2028-02-29","2028-02-29","2028-03-01"),
                ("week","2027-01-03","2026-12-28","2027-01-04"),
                ("month","2026-12-25","2026-12-01","2027-01-01")):
            self.assertEqual(quota.bounds(period,stamp(day)), (start,stamp(end)))
        self.apply("merge",self.ids["wire"])
        self.apply("merge",self.ids["proxy"])
        identity=next(r["traffic_id"] for r in self.show()["profiles"] if r["source"]=="vless")
        self.poll(self.session(1,100,100))
        with patch.object(quota.time,"time",return_value=stamp("2026-01-01")):
            self.apply("budget","1")
            self.apply("budget","period-month")
            self.apply("budget","+2")
            self.assertEqual(self.show()["budget"]["limit"],3*quota.GIB)
            stale = self.call("budget",self.key,"+1")["confirm"]
        with closing(stats.db()) as db, db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',1000,10)")
            db.execute("INSERT INTO daily VALUES('AAA','2026-03-01',23,20)")
            db.execute("UPDATE totals SET rx_life=rx_life+80 WHERE pubkey LIKE 'ovpn:%'")
            db.execute("INSERT OR REPLACE INTO daily SELECT pubkey,'2026-03-01',25,20 FROM ovpn_owner")
            db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)",(identity,"az","2026-02-28",100,200,0))
            db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)",(identity,"vpn","2026-03-02",2,3,0))
        with patch.object(quota.time,"time",return_value=stamp("2026-03-02")):
            with patch.object(quota,"sample",side_effect=ValueError("snapshot unavailable")):
                self.assertEqual(quota.refresh(self.root,self.path),["snapshot unavailable"])
            self.assertEqual(self.show()["budget"]["limit"],3*quota.GIB)
            self.refresh()
            self.refresh()
            q=self.show()["budget"]
            self.assertEqual((q["used"],q["limit"],q["next_reset"]),(93,quota.GIB,stamp("2026-04-01")))
            with self.assertRaises(ValueError):
                self.call("budget",self.key,"+1",stale)
            self.apply("budget","period-off")
            self.assertEqual(self.show()["budget"],dict(limit=quota.GIB,used=93,exhausted=False))

    def test_throttle_never_overrides_lower_rate_pause_or_expiry(self):
        import az_speed
        self.apply("budget","0.0000001")
        self.apply("budget","period-week")
        self.apply("budget","slow-2")
        self.poll(self.session(1,200,200))
        self.refresh()
        c=self.show()
        self.assertTrue(c["budget"]["slowed"])
        self.assertFalse(hub.closed(c))
        self.assertEqual(az_speed.desired(c),(2,2))
        self.assertEqual(az_speed.desired(dict(c,speed=dict(down=10,up=1))),(2,1))
        self.assertTrue(hub.closed(dict(c,access=dict(until=1,paused=False))))
        self.apply("access","pause")
        self.assertTrue(hub.closed(self.show()))
        self.apply("access","resume")
        self.apply("budget","block")
        self.assertTrue(hub.closed(self.show()))
        self.apply("budget","slow-3")
        self.apply("budget","+1")
        self.assertFalse(hub.closed(self.show()))
        self.assertEqual(az_speed.desired(self.show()),(0,0))
        self.apply("budget","reset")
        self.assertEqual(self.show()["budget"]["throttle"],3)
        self.apply("budget","0")
        self.assertFalse(hub.needs_speed(self.show()))

    def test_throttle_policy_merge_and_explicit_disable(self):
        self.apply("budget","1")
        self.apply("budget","period-day")
        self.apply("budget","2",self.ids["wire"])
        with self.assertRaisesRegex(ValueError,"период"):
            self.call("merge",self.key,self.ids["wire"])
        self.apply("budget","period-off")
        self.apply("budget","slow-2",self.ids["wire"])
        with self.assertRaisesRegex(ValueError,"исчерпания"):
            self.call("merge",self.key,self.ids["wire"])
        self.apply("budget","block",self.ids["wire"])
        self.apply("merge",self.ids["wire"])
        self.assertEqual(self.show()["budget"], dict(limit=quota.GIB,used=0,exhausted=False))

    def test_policy_validation(self):
        with self.assertRaises(ValueError):
            self.apply("budget","period-day")
        self.apply("budget","1")
        for value in ("slow-0","slow-10001","slow-1/2","period-year","period-"):
            with self.assertRaises(ValueError):
                self.call("budget",self.key,value)
        for extra in (dict(period="day"),dict(base_limit=1),dict(throttle=True),dict(throttle=-3)):
            with self.assertRaises(ValueError):
                quota.validate(dict(limit=1,used=0,marks={},vless={},**extra))

    def test_formats(self):
        legacy = "OpenVPN CLIENT LIST\nCommon Name,Real Address,Bytes Received,Bytes Sent,Connected Since\nalice,1.2.3.4:53,10,20,2026-01-02 00:00:00\nROUTING TABLE"
        self.assertEqual(next(stats.ovpn_rows("vpn",legacy))["rx"],10)
        text = ("HEADER,CLIENT_LIST,Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Client ID\n"
                "CLIENT_LIST,alice,[2001:db8::1]:54,20,30,time,123,7\nEND")
        for sample in (text,text.replace(",","\t")):
            row,=stats.ovpn_rows("vpn",sample)
            self.assertEqual((row["ip"],row["since"],row["cid"]),("2001:db8::1","123","7"))
        row, = stats.ovpn_rows("vpn-tcp",text.replace("[2001:", "tcp6-server:[2001:"))
        self.assertEqual(row["ip"], "2001:db8::1")

    def test_quota_poll_waits_for_writer_and_releases_before_vless(self):
        path = str(self.root / "writer.lock")
        contended = threading.Event()
        original = stats.state_lock

        def watch():
            try:
                return original()
            except stats.BusyError:
                contended.set()
                raise

        def record(*args, **kwargs):
            with original():
                return True

        with patch.object(stats, "AWG_LOCK", path), patch.object(stats, "VLESS", __file__), \
                patch.object(stats, "state_lock", watch), patch.object(stats, "refresh_vless", side_effect=record) as refresh, \
                patch.object(stats, "poll", return_value=[]) as poll, patch.object(sys, "argv", ["stats", "quota-poll"]), \
                ThreadPoolExecutor(1) as pool:
            with original():
                future = pool.submit(stats.main)
                self.assertTrue(contended.wait(2))
                poll.assert_not_called()
            future.result(timeout=5)
            poll.assert_called_once_with(fast=True)
            refresh.assert_called_once_with(quota=True)

    def test_snapshot_timeout_and_lock_errors_do_not_start_poll(self):
        with patch.object(sys, "argv", ["stats", "quota-poll"]), patch.object(stats, "poll") as poll, \
                patch.object(stats, "AWG_LOCK", str(self.root / "writer.lock")), \
                patch.object(stats, "state_lock", side_effect=stats.BusyError), \
                patch.object(stats.time, "monotonic", side_effect=[10, 10.01, 13]), \
                patch.object(stats.time, "sleep") as sleep:
            with self.assertRaises(stats.BusyError):
                stats.main()
            sleep.assert_called_once()
            poll.assert_not_called()
        with patch.object(stats, "state_lock", return_value=None) as lock:
            with self.assertRaises(OSError):
                stats.snapshot_lock(3)
            lock.assert_called_once()

    def test_move_serializes_both_timers_without_holding_the_xray_lock(self):
        wait = threading.Event()
        sleep = time.sleep

        def delayed(seconds):
            wait.set()
            sleep(seconds)

        for cmd in ("poll", "quota-poll"):
            with (self.subTest(cmd=cmd), patch.object(sys, "argv", ["stats", cmd]),
                  patch.object(stats, "AWG_LOCK", str(self.root / "writer.lock")),
                  patch.object(stats, "VLESS", str(self.root / "no-xray")),
                  patch.object(stats, "poll", return_value=[]) as poll,
                  patch.object(stats.time, "sleep", delayed), ThreadPoolExecutor(1) as pool):
                wait.clear()
                with stats.poll_window(transfer=True):
                    job = pool.submit(stats.main)
                    self.assertTrue(wait.wait(2))
                    poll.assert_not_called()
                    with stats.snapshot_lock(0):
                        pass
                job.result(timeout=5)
                poll.assert_called_once()

    def test_move_does_not_enter_during_a_stalled_poll(self):
        with patch.object(stats, "AWG_LOCK", str(self.root / "writer.lock")):
            with stats.poll_window(), patch.object(stats.time, "monotonic", side_effect=[10, 14]):
                with self.assertRaises(stats.BusyError), stats.poll_window(transfer=True):
                    self.fail("overlapping snapshot")
            # Reacquire the same gate after timeout, once the reader is gone.
            with stats.poll_window(transfer=True):
                pass

    def test_failed_snapshot_does_not_spend_confirmation(self):
        self.apply("budget", "1")
        args = ("budget", self.key, "+2")
        token = self.call(*args)["confirm"]
        before = self.path.read_bytes()
        with patch.object(quota, "sample", side_effect=ValueError("Нет свежего снимка")):
            with self.assertRaisesRegex(ValueError, "Нет свежего снимка"):
                self.call(*args, token)
        self.assertEqual(self.path.read_bytes(), before)
        self.call(*args, token)
        self.assertEqual(self.show()["budget"]["limit"], 3*quota.GIB)

    def test_concurrent_top_up_same_confirmation(self):
        self.apply("budget", "1")
        self.poll(self.session(1, 120, 80))
        args = ("budget", self.key, "+1.5")
        token = self.call(*args)["confirm"]
        barrier = threading.Barrier(2, timeout=5)

        def submit():
            barrier.wait()
            try:
                return self.call(*args, token)["saved"]
            except ValueError as exc:
                self.assertIn("Карточка изменилась", str(exc))
                return False

        with ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(submit) for _ in range(2)]
            self.assertCountEqual([job.result(timeout=10) for job in jobs], [True, False])
        with self.assertRaisesRegex(ValueError, "Карточка изменилась"):
            self.call(*args, token)
        self.assertEqual(self.show()["budget"], dict(limit=5*quota.GIB//2, used=200, exhausted=False))

    def test_top_up_and_billing_interleavings(self):
        # Use the actual registry locks and SQLite collector. Pause after a
        # snapshot is read, before its watermark can reach the registry.
        self.apply("budget", "1")
        self.poll(self.session(1, 120, 80))
        self.refresh()
        read = quota.totals

        def check_order(first):
            with self.subTest(first=first):
                before = self.show()["budget"]
                base = before["used"]
                args = ("budget", self.key, "+0.5")
                token = self.call(*args)["confirm"]
                self.poll(self.session(1, base, 100))
                ready, proceed, submitted = (threading.Event() for _ in range(3))

                def snapshot(*a, **kw):
                    result = read(*a, **kw)
                    if not ready.is_set():
                        ready.set()
                        self.assertTrue(proceed.wait(10))
                    return result

                def topup():
                    submitted.set()
                    return self.call(*args, token)

                with patch.object(quota, "totals", snapshot), ThreadPoolExecutor(2) as pool:
                    first_job = pool.submit(self.refresh if first == "billing" else topup)
                    try:
                        self.assertTrue(ready.wait(10))
                        # Another 150 bytes are committed while the lock is held.
                        self.poll(self.session(1, base + 90, 160))
                        if first == "billing":
                            second_job = pool.submit(topup)
                            self.assertTrue(submitted.wait(10))
                        else:
                            # Non-blocking refresh defers to the next tick.
                            self.refresh()
                    finally:
                        proceed.set()
                    first_job.result(timeout=10)
                    result = (second_job if first == "billing" else first_job).result(timeout=10)
                    self.assertTrue(result["saved"])
                for _ in range(2):
                    self.refresh()
                    self.assertEqual(self.show()["budget"], dict(
                        used=base + 250, limit=before["limit"] + quota.GIB // 2, exhausted=False))
                with self.assertRaisesRegex(ValueError, "Карточка изменилась"):
                    self.call(*args, token)

        for first in ("billing", "topup"):
            check_order(first)

    def test_merge_pending_bytes_and_unlimited_history(self):
        wire, proxy = self.ids["wire"], self.ids["proxy"]
        uid = self.call("show", proxy)["profiles"][0]["traffic_id"]
        with closing(stats.db()) as db, db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',1000,1000)")
            db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)", (uid, "az", "2026-01-02", 400, 500, 0))
        self.apply("budget", "3")
        self.apply("budget", "7", wire)
        self.poll(self.session(1, 70, 30))
        self.refresh()
        plan = self.call("merge", self.key, wire)
        self.poll(self.session(1, 120, 80))
        with closing(stats.db()) as db, db:
            db.execute("UPDATE totals SET tx_life=1500 WHERE pubkey='AAA'")
        self.call("merge", self.key, wire, plan["confirm"])
        self.assertNotIn(wire, hub.load(self.path))
        self.assertEqual(self.show()["budget"], dict(limit=3*quota.GIB, used=700, exhausted=False))
        # An unlimited primary inherits the active quota, but its prior
        # 900 bytes must never be charged to that quota.
        self.apply("merge", self.key, proxy)
        self.key = proxy
        self.refresh()
        self.assertEqual(self.show()["budget"], dict(limit=3*quota.GIB, used=700, exhausted=False))
        self.poll(self.session(1, 150, 100))
        with closing(stats.db()) as db, db:
            db.execute("UPDATE totals SET rx_life=1100 WHERE pubkey='AAA'")
            db.execute("UPDATE vless_daily SET down=down+150 WHERE identity=?", (uid,))
        for _ in range(2):
            self.refresh()
            self.assertEqual(self.show()["budget"]["used"], 1000)
        self.assertEqual(len(hub.load(self.path)[proxy]["budget"]["marks"]), 3)

    def test_recover_paid_disconnect_live_tail_and_unseen_session(self):
        self.apply("budget", "1")
        closed = self.disconnect()
        active = self.session(1002, 10, 10, start=closed["time_unix"])
        self.poll(active)
        with closing(sqlite3.connect(":memory:")) as archive:
            with closing(stats.db()) as db:
                db.backup(archive)
            self.poll(dict(active, rx=45, tx=25))
            self.assertEqual(stats.ingest_ovpn_final(closed), 200)
            self.apply("budget", "+1")
            self.assertEqual(self.show()["budget"]["used"], 270)
            groups = hub.load(self.path)
            self.assertNotIn("1.2.3.4", json.dumps(groups))
            self.assertNotIn("ovpn", self.show()["budget"])
            with closing(stats.db()) as db:
                archive.backup(db)

        def replay(_):
            self.poll(dict(active, rx=50, tx=35))

        args = (self.root, groups, hub.inspect(self.root, with_peer_keys=True), Path(stats.DB_PATH), replay)
        self.assertEqual(quota.reconcile_restore(*args), 1)
        self.assertEqual(quota.reconcile_restore(*args), 0)
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"], 285)
        self.assertEqual(stats.ingest_ovpn_final(closed), 0)
        self.assertEqual(stats.ingest_ovpn_final(dict(closed, trusted_port="1002")), 115)
        # A distinct event with exactly the same timestamp must still count.
        self.assertEqual(stats.ingest_ovpn_final(dict(closed, trusted_port="1003")), 200)
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"], 600)
        self.assertEqual(stats.ingest_ovpn_final(closed), 0)
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"], 600)

    def test_session_checkpoints_follow_metered_ref_and_expire(self):
        self.apply("budget", "1")
        stats.ingest_ovpn_final(self.disconnect())
        self.refresh()
        before = hub.load(self.path)[self.key]["budget"]["ovpn"]
        ref, = before
        self.apply("merge", self.ids["wire"])
        q = hub.load(self.path)[self.key]["budget"]
        self.assertEqual(before, q["ovpn"])
        for invalid in ([], {"other": {}}, {ref: {"0"*64: [1, -1, "", 2]}}, {ref: {"bad": []}}):
            with self.assertRaises(ValueError):
                quota.validate(dict(q, ovpn=invalid))
        with closing(stats.db()) as db, db:
            db.execute("UPDATE ovpn_sessions SET seen=0")
        self.refresh()
        self.assertNotIn("ovpn", hub.load(self.path)[self.key]["budget"])
        self.assertEqual(self.show()["budget"]["used"], 200)

    def test_recovered_offsets_are_per_credential_and_survive_reset(self):
        self.apply("merge", self.ids["proxy"])
        self.apply("budget", "1")
        uid = next(r["traffic_id"] for r in self.show()["profiles"] if r["source"] == "vless")
        self.poll(self.session(1, 120, 80))
        with closing(stats.db()) as db, db:
            db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)", (uid, "az", "2026-01-02", 400, 500, 0))
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"], 1100)
        # One credential is behind, the other has unbilled traffic.
        with closing(stats.db()) as db, db:
            db.execute("UPDATE totals SET rx_life=10,tx_life=20")
            db.execute("UPDATE vless_daily SET up=up+50")
        groups = hub.load(self.path)
        inventory = hub.inspect(self.root, with_peer_keys=True)
        args = (self.root, groups, inventory, Path(stats.DB_PATH), lambda _: None)
        self.assertEqual(quota.reconcile_restore(*args), 1)
        self.assertEqual(quota.reconcile_restore(*args), 0)
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"], 1150)
        with closing(stats.db()) as db, db:
            db.execute("UPDATE vless_daily SET up=100")
        self.assertEqual(quota.reconcile_restore(self.root, hub.load(self.path), *args[2:]), 1)
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"], 1150)
        self.apply("budget", "reset")
        with closing(stats.db()) as db, db:
            db.execute("UPDATE totals SET rx_life=rx_life+20")
            db.execute("UPDATE vless_daily SET down=down+40")
        for _ in range(2):
            self.refresh()
            self.assertEqual(self.show()["budget"]["used"], 60)

    def test_two_distinct_topups_and_return_from_unlimited(self):
        self.apply("budget", "1")
        self.poll(self.session(1, 150, 100))
        self.apply("budget", "+1")
        self.apply("budget", "+1")
        self.assertEqual(self.show()["budget"], dict(limit=3*quota.GIB, used=250, exhausted=False))
        self.apply("budget", "0")
        self.poll(self.session(1, 450, 450))
        self.refresh()
        self.apply("budget", "4")
        self.poll(self.session(1, 500, 500))
        for _ in range(2):
            self.refresh()
            self.assertEqual(self.show()["budget"], dict(limit=4*quota.GIB, used=350, exhausted=False))

    def test_merge_exhaustion_and_stale_topup(self):
        wire = self.ids["wire"]
        self.apply("budget", "1")
        self.apply("budget", "2", wire)
        self.poll(self.session(1, quota.GIB // 2, 0))
        with closing(stats.db()) as db, db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',?,1)", (quota.GIB // 2,))
        self.refresh()
        old = self.call("budget", self.key, "+1")["confirm"]
        self.apply("merge", wire)
        with self.assertRaisesRegex(ValueError, "Карточка изменилась"):
            self.call("budget", self.key, "+1", old)
        self.refresh()
        self.assertTrue(hub.closed(self.show()))
        self.apply("budget", "+1")
        self.refresh()
        self.assertEqual(self.show()["budget"], dict(used=quota.GIB + 1, limit=2*quota.GIB, exhausted=False))

    def test_sessions_and_reissue(self):
        one,two=self.session(1,100,200),self.session(2,50,5)
        self.poll(one,two)
        self.poll(two,one)
        self.poll(dict(one,rx=110),dict(two,tx=0))
        self.poll(self.session(1,200,300,cid="2"),self.session(1,3,4,tunnel="antizapret-tcp"))
        old,=self.show()["traffic"].values()
        self.assertEqual((old["up"],old["down"],old["today_up"]),(363,509,363))
        self.index.write_text(self.index.read_text().replace("V\t","R\t")+"V\t350101000000Z\t\t02\tunknown\t/CN=alice\n")
        self.poll(self.session(1,2,4))
        keys=[c["id"] for c in self.call("list")["clients"] if c["name"]=="alice" and c["id"]!=self.key]
        self.assertEqual(next(iter(self.call("show",keys[0])["traffic"].values()))["total"],6)
        self.assertEqual(next(iter(self.show()["traffic"].values()))["total"],872)

    def test_legacy_handover(self):
        self.poll(self.session(1,100,200))
        with closing(stats.db()) as db, db:
            for t in ("ovpn_sessions","ovpn_started","ovpn_owner"):
                db.execute("DELETE FROM "+t)
        self.poll(self.session(1,105,205))
        self.assertEqual(next(iter(self.show()["traffic"].values()))["total"],310)

    def test_all_protocols(self):
        self.apply("merge",self.ids["wire"])
        self.apply("merge",self.ids["proxy"])
        identity=next(r["traffic_id"] for r in self.show()["profiles"] if r["source"]=="vless")
        self.poll(self.session(1,100,100))
        with closing(stats.db()) as db, db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',100,200)")
            db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)",(identity,"az","2026-01-02",100,200,0))
        self.assertNotIn("budget",self.show())
        self.apply("budget","0,000001")
        self.assertEqual(self.show()["budget"]["used"],0)
        self.poll(self.session(1,400,200))
        with closing(stats.db()) as db, db:
            db.execute("UPDATE totals SET rx_life=300,tx_life=400 WHERE pubkey='AAA'")
            db.execute("INSERT INTO vless_daily VALUES(?,?,?,?,?,?)",(identity,"vpn","2026-01-03",150,150,0))
        self.refresh()
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"],1100)
        self.assertTrue(hub.closed(self.show()))
        self.apply("access","+7")
        self.assertTrue(hub.closed(self.show()))
        self.apply("access","pause")
        self.apply("budget","+1.5")
        self.assertTrue(hub.closed(self.show()))
        self.apply("access","resume")
        self.assertFalse(hub.closed(self.show()))
        self.apply("budget","0")
        self.poll(self.session(1,700,400))
        self.apply("budget","2")
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"],1100)
        self.apply("budget","reset")
        self.assertEqual(self.show()["budget"]["used"],0)
        self.assertEqual(sum(r["total"] for r in self.show()["traffic"].values()),2400)

    def test_isolated_grouping_quota_and_pause(self):
        import az_bot_profiles as worker
        import az_paths
        # STORE is resolved at import, but the worker checks the test root's marker.
        if hub.STORE.parent == az_paths.REL:
            code = az_paths.code(self.path.parent)
            code.mkdir(parents=True)
            (code / az_paths.MARKER).write_text("1\n")
        env = self.path.parent/"bot.env"
        env.write_text("AWG_BOT_ADMINS=42,43\n")
        env.chmod(0o600)
        def call(op, arg, confirm=""):
            request = dict(actor=43, op=op, key=self.key, arg=arg, confirm=confirm)
            return worker.change(self.root, json.dumps(request).encode())
        self.apply("budget", "1")
        self.poll(self.session(1,30,40))
        self.apply("budget", "2", self.ids["wire"])
        with closing(stats.db()) as db, db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',4,5)")
        self.refresh()
        plan = call("merge", self.ids["wire"])
        self.assertEqual(plan["budget_merge"]["used"], 79)
        self.assertNotIn("marks", plan["budget_merge"])
        call("merge", self.ids["wire"], plan["confirm"])
        wire = next(r["ref"][:20] for r in self.show()["profiles"] if r["source"]=="wg/vpn")
        plan = call("detach", wire)
        self.assertTrue(plan["pause_detached"])
        call("detach", wire, plan["confirm"])
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"], 79)
        self.assertTrue(hub.closed(next(c for c in self.call("list")["clients"] if c["name"]=="wire")))

    def test_merge_and_split(self):
        self.apply("budget","1")
        self.poll(self.session(1,30,40))
        self.apply("budget","2",self.ids["wire"])
        with closing(stats.db()) as db, db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',4,5)")
        self.apply("merge",self.ids["wire"])
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"],79)
        wire=next(r["ref"] for r in self.show()["profiles"] if r["source"]=="wg/vpn")
        self.apply("detach",wire)
        self.refresh()
        self.assertEqual(self.show()["budget"]["used"],79)
        self.assertTrue(hub.closed(next(c for c in self.call("list")["clients"] if c["name"]=="wire")))

    def test_missing_neighbour_keeps_quota_receipt_and_usage_but_not_meter_failure(self):
        self.key = self.ids["wire"]
        self.apply("budget", "1")
        groups = hub.load(self.path)
        ref = hub.fingerprint("awg31/vpn", "absent")
        groups[ref[:20]] = dict(refs=[ref], description="", public=[], access=dict(paused=True, until=0))
        hub.save(self.path, groups)
        with closing(stats.db()) as db, db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',5000,300)")
        for _ in range(2):
            report = access.sync(self.root, lambda *a, **k: "")
            card = self.show()
            self.assertEqual(card["budget"]["used"], 5300)
            self.assertEqual(card["quota_checked"], report["quota"]["time"])
            self.assertIn("access_checked", card)
        with patch.object(quota, "sample", side_effect=ValueError("snapshot unavailable")):
            failed = access.sync(self.root, lambda *a, **k: "")
        self.assertNotIn("missing_cards", failed)
        self.assertIn("access_warning", self.show())
        self.assertEqual(self.show()["budget"]["used"], 5300)

    def test_scheduled_meter_busy_error_replay_and_real_check_time(self):
        import fcntl
        self.key = self.ids["wire"]
        self.apply("budget", "0.0001")
        with closing(stats.db()) as db, db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',5000,300)")

        def tick(stamp):
            cycle = quota.Cycle()
            with patch.object(time, "time", return_value=stamp):
                report = access.sync(self.root, lambda *a, **k: "", cycle=cycle)
            return cycle, report

        now = int(time.time()) - 70
        rev = self.show()["revision"]
        first, _ = tick(now)
        self.assertTrue(first.urgent)
        self.assertEqual(self.show()["quota_checked"], now)
        self.assertEqual(self.show()["revision"], rev)
        import az_console_card
        self.assertIn(time.strftime("%d.%m.%Y %H:%M:%S UTC", time.gmtime(now)),
                      az_console_card.overview(self.show(), {}))
        saved = self.path.read_bytes()
        with self.path.with_suffix(".actions.lock").open("a") as busy:
            fcntl.flock(busy, fcntl.LOCK_EX)
            cycle, _ = tick(now+35)
            self.assertIsNone(cycle.receipt)
            self.assertFalse(cycle.urgent)
            # Even a renewed firewall heartbeat cannot certify a busy meter.
            self.assertEqual(self.show()["access_checked"], now+35)
            self.assertEqual(self.show()["quota_checked"], now)
        with patch.object(quota, "sample", side_effect=ValueError("snapshot unavailable")):
            cycle, report = tick(now+40)
        self.assertEqual(report["errors"], ["snapshot unavailable"])
        self.assertFalse(cycle.urgent)
        self.assertEqual(self.show()["quota_checked"], now)
        cycle, _ = tick(now+45)
        self.assertFalse(cycle.urgent)
        self.assertEqual(self.show()["quota_checked"], now+45)
        self.assertEqual(self.show()["budget"]["used"], 5300)
        self.assertEqual(self.path.read_bytes(), saved)
        self.apply("budget", "reset")
        self.assertNotIn("quota_checked", self.show())
        self.assertFalse(tick(now+50)[0].urgent)
        self.assertEqual(self.show()["budget"]["used"], 0)

    def test_near_limit_uses_observed_rate_once_and_preserves_throttle(self):
        big = dict(limit=10*quota.GIB, used=9*quota.GIB)
        self.assertTrue(quota.near_limit(big, quota.GIB, 10))
        self.assertFalse(quota.near_limit(big, quota.GIB, 60))
        self.assertFalse(quota.near_limit(big, 10**6, 2))
        small = dict(limit=64000, used=100, throttle=2)
        self.assertTrue(quota.near_limit(small, 8192, 10))
        for advance in (0, 100, -5000):
            self.assertFalse(quota.near_limit(small, advance, 2))
        self.assertFalse(quota.near_limit(dict(small, used=64000), 8192, 2))

    def test_one_scheduled_pass_for_250_cards_and_1000_peers(self):
        # Bound work independent of runner speed. Repeating the same snapshot
        # must not write a second registry or start one job per card.
        rows = [f"# Client = c{i}\n[Peer]\nPublicKey = fixture{i}\n"
                f"AllowedIPs = 10.77.{i//250}.{i%250+1}/32\n" for i in range(1000)]
        (self.root/"etc/wireguard/vpn.conf").write_text("".join(rows))
        refs = [hub.fingerprint("wg/vpn", f"fixture{i}") for i in range(1000)]
        groups = {r[:20]: dict(refs=refs[i:i+4], description="", public=[],
                               budget=dict(limit=65536, used=0, marks={}, vless={}))
                  for i, r in enumerate(refs) if i % 4 == 0}
        hub.save(self.path, groups)
        with closing(stats.db()) as db, db:
            db.executemany("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES(?,1800,248)",
                           [(f"fixture{i}",) for i in range(1000)])
        for first in (True, False):
            cycle = quota.Cycle()
            with patch.object(hub, "inspect", wraps=hub.inspect) as inspect, \
                    patch.object(hub, "save", wraps=hub.save) as save, \
                    patch.object(hub, "load", wraps=hub.load) as load, \
                    patch.object(quota, "sample") as sample, \
                    patch.object(quota, "totals", wraps=quota.totals) as totals:
                start = time.process_time()
                report = access.sync(self.root, lambda *a, **k: "", cycle=cycle)
                cpu = time.process_time() - start
            self.assertEqual(report["errors"], [])
            self.assertEqual(len(report["quota"]["cards"]), 250)
            self.assertLess(cpu, 1.5, "CPU budget per access pass without protocol subprocesses")
            self.assertEqual((inspect.call_count, totals.call_count, sample.call_count), (1, 1, 1))
            self.assertLessEqual(load.call_count, 2)
            self.assertEqual(save.call_count, int(first))
            self.assertEqual({g["budget"]["used"] for g in hub.load(self.path).values()}, {8192})
            with patch.object(access, "run") as run:
                access._early_checks(cycle)
                if first:
                    run.assert_called_once_with("systemctl", "restart", "--no-block", "az-hub-access.quota.timer")
                else:
                    run.assert_not_called()

    def test_missing_live_dump_cannot_certify_quota_or_rollover(self):
        with patch.object(stats, "IFACES", [("lo", "wg", "vanilla")]), \
                patch.object(stats, "dump_iface", return_value=""):
            with self.assertRaisesRegex(ValueError, "счётчики lo"):
                stats.poll(fast=True)

    def test_vless_hold_only_at_transition_no_restart_or_early_recharge(self):
        self.apply("merge", self.ids["proxy"])
        self.apply("budget", "0.0001")
        self.poll(self.session(1, 150000, 300))
        with patch.object(access, "check_vless", side_effect=access.AwaitingXray("pending")), \
                patch.object(access, "openvpn"):
            now = int(time.time())
            for delay in (0, 5, 11):
                cycle = quota.Cycle()
                with patch.object(time, "time", return_value=now+delay):
                    result = access.sync(self.root, lambda *a, **k: "", cycle=cycle)
                self.assertIn("waiting_since", result)
                self.assertEqual(cycle.vless_hold, delay < 8)
                self.assertEqual(cycle.urgent, delay < 8)
                with patch.object(access, "run") as run:
                    access._early_checks(cycle)
                    if delay < 8:
                        run.assert_any_call("systemctl", "start", "--no-block", "az-vless-sync.service")
                        run.assert_any_call("systemctl", "restart", "--no-block", "az-hub-access.quota.timer")
                        self.assertEqual(run.call_count, 2)
                    else:
                        run.assert_not_called()
                self.assertEqual(self.show()["budget"]["used"], 150300)

    def test_firewall_and_release(self):
        self.key=self.ids["wire"]
        self.apply("budget","0.000001")
        with closing(stats.db()) as db, db:
            db.execute("INSERT INTO totals(pubkey,rx_life,tx_life) VALUES('AAA',1000,100)")
        calls=[]
        def nft(*args,**kw):
            calls.append(kw.get("data",""))
            return ""
        self.assertFalse(access.sync(self.root,nft)["errors"])
        self.assertTrue(hub.closed(self.show()))
        self.assertIn("10.77.1.5 drop","".join(calls))
        self.apply("budget","+1")
        self.assertFalse(hub.closed(self.show()))

    def test_invalid(self):
        for value in ("-1","1e9","nan","2,3.4","++1","0.0000000001",""):
            with self.assertRaises(ValueError):
                self.call("budget",self.key,value)


if __name__=="__main__":
    unittest.main()
