import datetime
import hashlib
import json
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import ANY, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"overlay/bin"))
import az_access as access
import az_clients as hub


class Access(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root/hub.STORE
        self.put("etc/wireguard/vpn.conf", "# Client = one\n[Peer]\nPublicKey = AAA\nAllowedIPs = 10.77.1.5/32\n")
        self.put("etc/amnezia/amneziawg/services.env","AZ31_IFACE=custom31\n")
        self.put("etc/amnezia/amneziawg/custom31.conf",
                 "[Peer]\n# two\nPublicKey = BBB\nAllowedIPs = 10.88.2.6/32, fd00::6/128\n")
        a,b = hub.request(self.root,"list")["clients"]
        self.a,self.b = a["id"],b["id"]

    def put(self, rel, text):
        p = self.root/rel
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(text)
        return p

    def apply(self, value, op="access", key=None):
        args = (self.root,op,key or self.a,value)
        return hub.request(*args,hub.request(*args)["confirm"])

    def test_doctor_tracks_last_success_through_failure_and_recovery(self):
        def system(args, **kw):
            return subprocess.CompletedProcess(args, 0, stdout="success")
        def stopped(args, **kw):
            return subprocess.CompletedProcess(args, 3, stdout="failed")
        now = 1800000000
        self.assertIsNone(access.doctor(self.root, now, system))
        self.apply("pause")
        self.assertFalse(access.doctor(self.root, now, system)[0])
        with patch("time.time", return_value=now):
            access.sync(self.root, lambda *a, **k: "")
        good, text = access.doctor(self.root, now, system)
        self.assertTrue(good)
        self.assertIn("UTC", text)
        self.assertFalse(access.doctor(self.root, now + 301, system)[0])
        self.assertIn("таймер неактивен", access.doctor(self.root, now, stopped)[1])
        with patch("time.time", return_value=now+15), patch.object(access, "firewall", side_effect=ValueError("private")):
            failed = access.sync(self.root, lambda *a, **k: "")
        self.assertEqual(failed["last_success"], now)
        good, text = access.doctor(self.root, now+16, system)
        self.assertFalse(good)
        self.assertIn("UTC", text)
        self.assertNotIn("private", text)
        with patch("time.time", return_value=now+40):
            access.sync(self.root, lambda *a, **k: "")
        self.assertTrue(access.doctor(self.root, now+41, system)[0])

    def test_wait_for_xray_is_bounded_and_never_confirms_early(self):
        self.apply("pause")
        report = self.path.parent/"access-status.json"
        report.write_text(json.dumps(dict(managed=["vless"], cards={}, errors=[])))
        with patch.object(access, "check_vless", side_effect=access.AwaitingXray("sync")) as check:
            with patch("time.time", return_value=1800000000):
                result = access.sync(self.root, lambda *args, **kw: "")
                self.assertEqual(result["errors"], [])
                self.assertIn("waiting_since", result)
                self.assertIn("access_warning", hub.request(self.root,"show",self.a))
            with patch("time.time", return_value=1800000045):
                self.assertTrue(access.sync(self.root, lambda *args, **kw: "")["errors"])
                check.side_effect = None
                result = access.sync(self.root, lambda *args, **kw: "")
                self.assertNotIn("waiting_since", result)
                self.assertIn("access_checked", hub.request(self.root,"show",self.a))

    def vless_runtime(self):
        state = self.put("etc/antizapret-vless/state.json", json.dumps({
            "users": {"test": dict(az="first", vpn="second", expires=0, hub_access=dict(paused=True, until=0))}
        }))
        key = hub.fingerprint("vless", ["first", "second"])[:20]
        self.apply("pause", key=key)
        server = self.put("etc/antizapret-vless/server.json", '{"inbounds":[{"settings":{"clients":[]}}]}')
        self.put("etc/antizapret-vless/active.json",
                 json.dumps({"config": hashlib.sha256(server.read_bytes()).hexdigest()}))
        # Exercise the installed-system checks against the disposable root only.
        self.enterContext(patch.object(access, "Path", return_value=self.root))
        ctl = self.enterContext(patch.object(access, "run", return_value="active"))
        return state.with_name("pending.json"), key, ctl

    def test_scheduled_proxy_pauses_still_run_but_resume_waits_for_xray(self):
        import az_mt_policy
        pending, _, _ = self.vless_runtime()
        self.put("var/lib/az-hub/components/mt-policies.json", "{}")
        pending.touch()
        with patch.object(az_mt_policy, "sync", return_value=[]) as policy:
            result = access.scheduled_sync(self.root, lambda _: [])
            self.assertIn("waiting_since", result)
            self.assertFalse(result["errors"] or result["pending"])
            policy.assert_called_once_with(self.root, allow_resume=False, skip_resume=frozenset())
            pending.unlink()
            policy.reset_mock()
            result = access.scheduled_sync(self.root, lambda _: [])
            self.assertNotIn("waiting_since", result)
            policy.assert_called_once_with(self.root, allow_resume=True, skip_resume=frozenset())

    def test_planned_xray_restart_keeps_last_success_and_rechecks_after_commit(self):
        pending, key, ctl = self.vless_runtime()
        now = 1800000000
        with patch("time.time", return_value=now):
            self.assertFalse(access.sync(self.root)["errors"])
        pending.touch()
        ctl.side_effect = ValueError("service stopped")
        with patch("time.time", return_value=now+10):
            result = access.sync(self.root)
            self.assertFalse(result["errors"])
            self.assertEqual(result["last_success"], now)
            self.assertEqual(result["waiting_since"], now+10)
            self.assertIn("access_warning", access.status(self.path, key))
        with patch("time.time", return_value=now+55):
            stalled = access.sync(self.root)
            self.assertTrue(stalled["errors"])
            self.assertEqual(stalled["last_success"], now)
        pending.unlink()
        ctl.side_effect = None
        ctl.reset_mock()
        with patch("time.time", return_value=now+60):
            result = access.sync(self.root)
            self.assertFalse(result["errors"])
            self.assertNotIn("waiting_since", result)
            self.assertEqual(access.status(self.path, key), dict(access_checked=now+60))
        ctl.assert_any_call("systemctl", "is-active", "az-vless.service")

    def test_xray_restart_during_active_probe_and_unplanned_stop(self):
        pending, key, ctl = self.vless_runtime()

        def stop(*args):
            if args[-1] == "az-vless.service":
                pending.touch()
                raise ValueError("service stopped")

        ctl.side_effect = stop
        result = access.sync(self.root)
        self.assertFalse(result["errors"])
        self.assertIn("waiting_since", result)
        pending.unlink()
        ctl.side_effect = ValueError("service stopped")
        result = access.sync(self.root)
        self.assertTrue(result["errors"])
        self.assertNotIn("access_checked", access.status(self.path, key))

    def test_vless_wait_preserves_quota_and_firewall_failures(self):
        self.apply("pause")
        pending, _, ctl = self.vless_runtime()
        groups = hub.load(self.path)
        groups[self.a]["budget"] = dict(limit=1024, used=80, marks={}, vless={})
        hub.save(self.path, groups)
        pending.touch()
        with patch.object(hub.quota_module(), "refresh", return_value=["quota unavailable"]) as meter, \
                patch.object(access, "firewall", side_effect=ValueError("firewall unavailable")) as firewall:
            result = access.sync(self.root)
        meter.assert_called_once_with(self.root, self.path, cycle=ANY, previous=None)
        firewall.assert_called_once()
        ctl.assert_not_called()
        self.assertIn("waiting_since", result)
        self.assertEqual(result["errors"], ["quota unavailable", "wg — firewall unavailable"])
        self.assertEqual(hub.load(self.path)[self.a]["budget"]["used"], 80)

    def test_disconnect_marker_follows_binary(self):
        base = "opt/antizapret-vless/current/"
        binary = self.put(base+"xray", "verified")
        self.assertFalse(access.selective_disconnect(self.root))
        self.put(base+"disconnect.sha256", hashlib.sha256(binary.read_bytes()).hexdigest())
        self.assertTrue(access.selective_disconnect(self.root))
        binary.write_text("older")
        self.assertFalse(access.selective_disconnect(self.root))

    def test_deadlines_confirmation_and_pause(self):
        now = 1800000000
        with patch("time.time",return_value=now):
            token = hub.request(self.root,"access",self.a,"7")["confirm"]
            self.assertFalse(self.path.exists())
        with patch("time.time",return_value=now+50):
            end = hub.request(self.root,"access",self.a,"7",token)["access"]["until"]
            self.assertEqual(end,now+7*86400)
            self.apply("pause")
            self.assertTrue(hub.closed(hub.load(self.path)[self.a]))
            rule = self.apply("+3")["access"]
            self.assertTrue(rule["paused"])
            self.assertEqual(rule["until"],end+3*86400)
            self.apply("resume")
            self.assertFalse(hub.closed(hub.load(self.path)[self.a]))
            with self.assertRaises(ValueError):
                hub.request(self.root,"access",self.a,"7",token)
        with patch("time.time",return_value=end+5*86400):
            self.assertTrue(hub.closed(hub.load(self.path)[self.a]))
            self.assertEqual(self.apply("1")["access"]["until"],end+6*86400)
            rule = self.apply("2030-01-31")["access"]
            self.assertEqual(datetime.datetime.fromtimestamp(rule["until"],datetime.timezone.utc).day,1)
            self.apply("unlimited")
            self.assertNotIn("access",hub.load(self.path)[self.a])
        for bad in ("-1","0","999999","2029-02-29","pause\n","2020-01-01"):
            with self.assertRaises(ValueError):
                self.apply(bad)

    def test_merge_split_and_interfaces(self):
        self.apply("pause")
        with self.assertRaises(ValueError):
            self.apply(self.b,"merge")
        self.apply("pause",key=self.b)
        self.apply(self.b,"merge")
        card = hub.request(self.root,"show",self.a)
        self.apply(card["profiles"][1]["ref"],"detach")
        self.assertTrue(all(hub.closed(g) for g in hub.load(self.path).values()))
        calls = []
        def nft(*args,data=None):
            if data:
                calls.append(data)
            return ""
        self.assertFalse(access.sync(self.root,nft)["errors"])
        self.assertIn('iifname "custom31" ip saddr 10.88.2.6 drop',calls[0])
        self.assertIn('oifname "custom31" ip6 daddr fd00::6 drop',calls[0])
        self.assertIn('iifname "vpn" ip saddr 10.77.1.5 drop',calls[0])
        self.assertNotIn("flush",calls[0])
        self.assertIn("access_checked",hub.request(self.root,"show",self.a))

    def test_boot_rechecks_access_and_speed_together_until_ready(self):
        failure = {"errors": ["not ready"]}
        success = {"errors": []}
        with patch.dict(access.os.environ, INVOCATION_ID="lab"), \
                patch.object(access, "sync", side_effect=[failure, success, success]) as sync, \
                patch.object(hub, "speed_sync", side_effect=[[], ["Xray starting"], []]) as speed, \
                patch.object(access.subprocess, "run") as run, patch.object(access.time, "sleep") as sleep:
            run.return_value.stdout = "starting\n"
            self.assertEqual(hub.request(Path("/"), "access-sync"), success)
            self.assertEqual(sync.call_count, 3)
            self.assertEqual(speed.call_count, 3)
            self.assertEqual(sleep.call_count, 2)
            sleep.assert_called_with(2)

    def test_boot_retries_are_bounded_and_do_not_hide_errors(self):
        failure = {"errors": ["not ready"]}
        for state, attempts in (("starting", 11), ("running", 1), ("stopping", 1)):
            with self.subTest(state=state), patch.dict(access.os.environ, INVOCATION_ID="lab"), \
                    patch.object(access, "sync", return_value=failure) as sync, \
                    patch.object(hub, "speed_sync", return_value=["queue missing"]), \
                    patch.object(access.subprocess, "run") as run, patch.object(access.time, "sleep") as sleep:
                run.return_value.stdout = state + "\n"
                result = hub.request(Path("/"), "access-sync")
                self.assertEqual(sync.call_count, attempts)
                self.assertEqual(result, dict(failure, speed_warnings=["queue missing"]))
                self.assertEqual(sleep.call_count, attempts - 1)
        with patch.dict(access.os.environ, INVOCATION_ID=""), patch.object(access, "sync", return_value=failure), \
                patch.object(hub, "speed_sync", return_value=[]), patch.object(access.subprocess, "run") as run:
            self.assertEqual(hub.request(Path("/"), "access-sync"), failure)
            run.assert_not_called()

    def test_boot_guard_scoped_to_limited_peers_and_quota(self):
        import az_queues as queues
        interfaces = {}
        hub.inspect(self.root, interfaces=interfaces)
        key = hub.fingerprint("wg/vpn", "AAA")
        other = hub.fingerprint("awg31/antizapret", "BBB")
        groups = {"a": dict(refs=[key], speed=dict(down=2, up=2)),
                  "b": dict(refs=[other], budget=dict(throttle=3, used=999, limit=1000))}
        self.assertEqual(queues.boot_targets(groups, interfaces), {"a": [("vpn", 4, "10.77.1.5")]})
        groups["b"]["budget"]["used"] = 1000
        both = queues.boot_targets(groups, interfaces)
        self.assertEqual(both["b"], [("custom31", 4, "10.88.2.6"), ("custom31", 6, "fd00::6")])
        groups["a"].pop("speed")
        self.assertNotIn("a", queues.boot_targets(groups, interfaces))
        groups["b"]["refs"] = ["0"*64]
        self.assertEqual(queues.boot_targets(groups, interfaces), {})
        groups["a"]["speed"] = dict(down=8, up=4)
        dev, config = interfaces["wg/vpn"]
        interfaces["wg/vpn"] = (dev, config+"[Peer]\nPublicKey=ccc\nAllowedIPs=10.77.1.0/24\n")
        with self.assertRaises(ValueError):
            queues.boot_targets(groups, interfaces)

    def test_boot_release_is_scoped_retryable_and_respects_address_reuse(self):
        import az_queues as q
        import az_speed
        d = self.root / "run/az-hub/speed"
        marker = d / "boot.json"
        def inspect(_, interfaces):
            interfaces["wg/vpn"] = ("vpn", "[Peer]\nPublicKey = AAA\nAllowedIPs = 10.77.1.5/32\n"
                                         "[Peer]\nPublicKey = BBB\nAllowedIPs = 10.77.1.6/32\n")
        groups = {k:dict(refs=[hub.fingerprint("wg/vpn", k)], speed=dict(down=2, up=2))
                  for k in ("AAA", "BBB")}
        with patch.object(az_speed, "DIRECTORY", d), patch.object(hub, "inspect", inspect), patch.object(az_speed, "run") as nft:
            self.assertEqual(q.boot_start(groups), 2)
            self.assertFalse(access.doctor(self.root, 0)[0])
            self.assertIn("10.77.1.5", nft.call_args.kwargs["data"])
            state = json.loads(marker.read_text())
            table = state["table"]
            tables = "table inet "+table
            nft.side_effect = [tables, 'comment "foreign"']
            with self.assertRaises(ValueError):
                q.boot_release(set())
            owned = 'comment "'+state["tag"]+'"'
            nft.side_effect = [tables, owned, OSError()]
            with self.assertRaises(OSError):
                q.boot_release({"BBB"})
            self.assertEqual(json.loads(marker.read_text()), state)
            nft.side_effect = [tables, owned, ""]
            q.boot_release({"AAA", "BBB"}, {"BBB":[("vpn", 4, "10.77.1.6")]})
            self.assertNotIn("10.77.1.5", nft.call_args.kwargs["data"])
            self.assertIn("10.77.1.6", nft.call_args.kwargs["data"])
            self.assertEqual(list(json.loads(marker.read_text())["pending"]), ["BBB"])
            nft.side_effect = [tables, owned, ""]
            q.boot_release(set())
            nft.assert_called_with("nft", "delete", "table", "inet", table)
            self.assertFalse(marker.exists())

    def test_timer_and_isolated_cli(self):
        with patch.object(access,"run") as run:
            access.install_timer(self.root)
            self.assertIn("enable", run.call_args.args)
            extra = (self.root/"az-hub-access.quota.timer").read_text()
            self.assertIn("Unit=az-hub-access.service", extra)
            self.assertIn("PartOf=az-hub-access.timer", extra)
            self.assertIn("Requisite=az-hub-access.timer", extra)
            self.assertIn("OnActiveSec=5s", extra)
            self.assertIn("RemainAfterElapse=no", extra)
            self.assertNotIn("[Install]", extra)
            boot = (self.root/"az-hub-access.boot.service").read_text()
            self.assertIn("Before=network-pre.target", boot)
            self.assertIn("az_clients.py speed-boot", boot)
            self.assertIn("az-hub-access.timer", boot)
            unit = self.root/"az-hub-access.service"
            self.assertIn("az_clients.py access-sync",unit.read_text())
            unit.write_text("foreign")
            with self.assertRaises(ValueError):
                access.install_timer(self.root)
            self.assertEqual(unit.read_text(),"foreign")
        args = [sys.executable,"-IB",hub.__file__,"--root",str(self.root),"access",self.a,"pause"]
        token = json.loads(subprocess.check_output(args))["confirm"]
        result = json.loads(subprocess.check_output(args+["--confirm",token]))
        self.assertTrue(result["access"]["paused"])

    def test_temporary_grace_merge_and_renew(self):
        now = 1800000000
        with patch("time.time",return_value=now):
            self.apply("temporary:1h")
            self.apply(self.b,"merge")
            card = hub.request(self.root,"show",self.a)
            self.assertEqual(card["delete_at"],now+3600+259200)
            self.apply("pause")
        with patch("time.time",return_value=card["delete_at"]-1):
            self.assertTrue(hub.closed(hub.load(self.path)[self.a]))
            self.assertFalse(access.due(hub.load(self.path)[self.a],card["delete_at"]-1))
            self.apply("7")
            self.assertTrue(hub.load(self.path)[self.a]["access"]["paused"])
        with patch("time.time",return_value=card["delete_at"]):
            self.assertFalse(access.due(hub.load(self.path)[self.a],card["delete_at"]))
            self.apply("retain")
            self.assertNotIn("temporary",hub.load(self.path)[self.a])

    def test_prune_limits(self):
        import az_job_limits
        props = az_job_limits.properties("prune")
        self.assertIn("--property=NoNewPrivileges=yes", props)
        self.assertIn("--property=RestrictNamespaces=mnt net", props)
        caps, = [p for p in props if p.startswith("--property=CapabilityBoundingSet=")]
        self.assertIn("CAP_NET_ADMIN", caps)
        for cap in ("CAP_SYS_BOOT", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_SETFCAP"):
            self.assertNotIn(cap, caps)

    def test_prune_checks_identity_and_grace(self):
        self.apply("temporary:1",key=self.b)
        self.apply("1")
        end = hub.load(self.path)[self.b]["access"]["until"]
        path = self.root/"etc/amnezia/amneziawg/custom31.conf"
        def remove(root,svc,name,row):
            self.assertEqual((svc,name),("antizapret31","two"))
            path.write_text("")
        with patch("time.time",return_value=end+259199):
            self.assertEqual(access.prune(self.root,remove)["removed"],0)
        with patch("time.time",return_value=end+259200):
            original = path.read_text()
            path.write_text(original.replace("BBB","CCC"))
            self.assertTrue(access.prune(self.root,remove)["errors"])
            self.assertIn("CCC",path.read_text())
            path.write_text(original)
            self.assertEqual(access.prune(self.root,remove)["removed"],1)
            self.assertIn(self.a,hub.load(self.path))
            self.assertNotIn(self.b,hub.load(self.path))

    def test_missing_peer_is_local_but_shared_failures_and_old_reports_are_not(self):
        self.apply("7")
        self.apply("pause", key=self.b)
        groups = hub.load(self.path)
        groups[self.b]["refs"].append(hub.fingerprint("awg2/vpn", "missing"))
        hub.save(self.path, groups)
        saved = self.path.read_bytes()
        report = self.path.parent / "access-status.json"
        removed = "7" * 20
        report.write_text(json.dumps(dict(managed=["wg"], cards={}, pending=[removed],
                                          errors=[access.MISSING_PROFILES])))
        rules = []

        def nft(*args, data=None):
            if data:
                rules.append(data)
            return ""

        with patch.object(access, "firewall", side_effect=ValueError("nft failed")):
            failed = access.sync(self.root, nft)
        self.assertEqual(failed["pending"], [removed])
        self.assertIn("access_warning", access.status(self.path, self.a))
        self.assertNotIn("missing_cards", failed)
        done = access.sync(self.root, nft)
        self.assertEqual(done["pending"], [])
        self.assertEqual(done["missing_cards"], [self.b])
        self.assertIn("10.88.2.6 drop", rules[-1])
        self.assertNotIn("10.77.1.5 drop", rules[-1])
        self.assertEqual(access.status(self.path, removed), {})
        self.assertEqual(access.status(self.path, self.b)["access_warning"], access.MISSING_PROFILES)
        self.assertEqual(access.status(self.path, self.a), {"access_checked": done["time"]})
        self.assertEqual(self.path.read_bytes(), saved)
        def system(args, **kw):
            return subprocess.CompletedProcess(args, 0, stdout="success")
        healthy, message = access.doctor(self.root, done["time"], system)
        self.assertFalse(healthy)
        self.assertIn("частичная сверка", message)
        self.assertNotIn(self.b, message)
        with patch.object(sys, "argv", ["hub", "access-sync"]), patch("builtins.print") as output:
            for report_data, code in ((done, 0), (failed, 1)):
                with patch.object(hub, "request", return_value=report_data):
                    self.assertEqual(hub.main(), code)
                result = json.loads(output.call_args.args[0])
                self.assertNotIn("missing_cards", result)
                if code == 0:
                    self.assertEqual(result["warnings"], [access.MISSING_PROFILES])
                    self.assertEqual(result["missing_count"], 1)
                else:
                    self.assertIn("wg — nft failed", result["errors"])
        with patch("time.time", return_value=done["time"] + 65):
            self.assertIn("access_warning", access.status(self.path, self.a))
        groups[self.a]["access"]["paused"] = True
        self.assertIn("access_warning", access.status(self.path, self.a, groups[self.a]))
        for bad in (None, [], [removed], "broken", [self.b, {}]):
            old = dict(done, missing_cards=bad)
            if bad is None:
                del old["missing_cards"]
            report.write_text(json.dumps(old))
            self.assertIn("access_warning", access.status(self.path, self.a))
        # A corrupt inventory is not evidence that a specific peer alone is missing.
        self.put("etc/antizapret-vless/state.json", "{")
        self.assertNotIn("missing_cards", access.sync(self.root, nft))
        self.assertIn("access_warning", access.status(self.path, self.a))

    def test_isolation_waits_for_xray_then_only_skips_affected_proxy(self):
        import az_mt_policy
        self.apply("7", key=self.b)
        pending, old, _ = self.vless_runtime()
        groups = hub.load(self.path)
        groups[old]["refs"].append(hub.fingerprint("awg2/vpn", "old"))
        hub.save(self.path, groups)
        self.put("var/lib/az-hub/components/mt-policies.json", "{}")
        (self.path.parent / "access-status.json").write_text(json.dumps(
            dict(cards={}, errors=[], pending=[self.a])))
        pending.touch()
        with patch.object(access, "firewall"), patch.object(az_mt_policy, "sync", return_value=[]) as policy:
            wait = access.scheduled_sync(self.root, lambda _: [])
            self.assertEqual(wait["pending"], [self.a])
            self.assertIn("access_warning", access.status(self.path, self.b))
            self.assertFalse(policy.call_args.kwargs["allow_resume"])
            pending.unlink()
            result = access.scheduled_sync(self.root, lambda _: [])
            self.assertFalse(result["pending"])
            self.assertIn("access_checked", access.status(self.path, self.b))
            self.assertIn("access_warning", access.status(self.path, old))
            policy.assert_called_with(self.root, allow_resume=True, skip_resume=frozenset({old}))

    def test_only_complete_due_card_can_trigger_cleanup_beside_missing_card(self):
        self.apply("temporary:1h")
        self.apply("temporary:1", key=self.b)
        groups = hub.load(self.path)
        groups[self.a]["refs"].append(hub.fingerprint("awg2/vpn", "missing"))
        hub.save(self.path, groups)
        saved = self.path.read_bytes()
        peer = self.root / "etc/amnezia/amneziawg/custom31.conf"
        def remove(root, svc, name, row):
            self.assertEqual((svc, name), ("antizapret31", "two"))
            peer.write_text("")
        later = groups[self.b]["access"]["until"] + 3 * 86400
        with (patch.object(access, "Path", return_value=self.root),
              patch.object(access, "run") as scheduler, patch("time.time", return_value=later - 1) as now):
            access.sync(self.root, lambda *a, **k: "")
            scheduler.assert_not_called()
            now.return_value = later
            access.sync(self.root, lambda *a, **k: "")
            self.assertEqual(scheduler.call_args.args[0], "systemd-run")
        self.assertEqual(saved, self.path.read_bytes())
        with patch("time.time", return_value=later):
            self.assertEqual(access.prune(self.root, remove)["removed"], 1)
        self.assertEqual(hub.load(self.path), {self.a: groups[self.a]})

    def test_expired_peer_does_not_hide_unexpected_loss_or_reassign_names(self):
        self.apply(self.b, "merge")
        self.apply("pause")
        peer = self.root / "etc/amnezia/amneziawg/custom31.conf"
        original = peer.read_text()
        groups = hub.load(self.path)
        group = groups[self.a]
        ref = hub.fingerprint("awg31/antizapret", "BBB")
        rules = []

        def nft(*args, data=None):
            if data:
                rules.append(data)
            return ""

        peer.write_text("")
        self.assertIn("Не все профили найдены", access.sync(self.root, nft)["errors"])
        self.assertEqual(hub.request(self.root, "show", self.a)["missing"], 1)
        group["expired_awg"] = {ref: 1}
        hub.save(self.path, groups)
        self.assertFalse(access.sync(self.root, nft)["errors"])
        self.assertIn("10.77.1.5 drop", rules[-1])
        self.assertEqual(hub.request(self.root, "show", self.a)["missing"], 0)
        self.apply("kept", "describe")
        self.assertEqual(hub.load(self.path)[self.a]["expired_awg"], {ref: 1})
        peer.write_text(original.replace("BBB", "CCC"))
        cards = hub.cards(hub.inspect(self.root), hub.load(self.path))
        replacement = next(c for c in cards.values() if c["name"] == "two")
        self.assertNotEqual(replacement["id"], self.a)
        self.assertNotIn("access", replacement)
        self.assertFalse(access.sync(self.root, nft)["errors"])
        self.assertNotIn("10.88.2.6 drop", rules[-1])
        wg = self.root / "etc/wireguard/vpn.conf"
        survivor = wg.read_bytes()
        wg.unlink()
        self.assertIn("Не все профили найдены", access.sync(self.root, nft)["errors"])
        peer.write_text(original)
        self.assertIn("Не все профили найдены", access.sync(self.root, nft)["errors"])
        self.assertIn("10.88.2.6 drop", rules[-1])
        self.assertNotIn("expired_awg", hub.load(self.path)[self.a])
        wg.write_bytes(survivor)
        self.assertFalse(access.sync(self.root, nft)["errors"])
        peer.write_text("")
        self.assertIn("Не все профили найдены", access.sync(self.root, nft)["errors"])

    def test_longer_card_does_not_extend_individual_ttl(self):
        expiry = self.root / hub.STORE.parent / "expiry.tsv"
        expiry.parent.mkdir(parents=True, exist_ok=True)
        expiry.write_text("two\tantizapret31\t1800086400\n")
        with patch("time.time", return_value=1800000000):
            self.assertFalse(hub.request(self.root, "access", self.b, "1h")["warnings"])
            plan = hub.request(self.root, "access", self.b, "7")
            self.assertIn("отдельный срок", " ".join(plan["warnings"]))
            hub.request(self.root, "access", self.b, "7", plan["confirm"])
        self.assertEqual(expiry.read_text(), "two\tantizapret31\t1800086400\n")

    def test_expiry_of_last_peer_preserves_history_and_allows_only_due_prune(self):
        self.apply("temporary:1", key=self.b)
        groups = hub.load(self.path)
        g = groups[self.b]
        ref, = g["refs"]
        g["expired_awg"] = {ref: 1}
        g["devices"] = {"f"*12: dict(label="phone", refs=[])}
        hub.save(self.path, groups)
        before = self.path.read_bytes()
        p = self.root / "etc/amnezia/amneziawg/custom31.conf"
        p.write_text(p.read_text().replace("BBB", "CCC"))
        self.assertNotIn(self.b, hub.cards(hub.inspect(self.root), groups))
        self.assertFalse(access.sync(self.root, lambda *args: "")["errors"])
        self.assertEqual(access.prune(self.root)["removed"], 0)
        self.assertEqual(self.path.read_bytes(), before)
        with patch("time.time", return_value=g["access"]["until"]+259200):
            result = access.prune(self.root, lambda *args: self.fail("attempted to delete another key"))
        self.assertEqual(result, dict(removed=1, errors=[]))
        self.assertIn("CCC", p.read_text())

    def test_conflicts(self):
        self.apply("pause")
        def foreign(*args,data=None):
            self.assertIsNone(data)
            return "table inet az_hub_access\n"
        self.assertTrue(access.sync(self.root,foreign)["errors"])
        self.assertIn("access_warning",hub.request(self.root,"show",self.a))
        self.put("etc/wireguard/vpn.conf","# Client = one\n[Peer]\nPublicKey = AAA\nAllowedIPs = 0.0.0.0/0\n")
        self.assertTrue(access.sync(self.root,foreign)["errors"])

    def test_mode_policy_across_protocols_and_devices(self):
        # Add separate AZ and VPN peers alongside the two pre-existing peers.
        for i, path in enumerate(("wireguard/antizapret", "amnezia/amneziawg/antizapret-awg",
                                  "amnezia/amneziawg/vpn-awg", "amnezia/amneziawg/vpn-awg31")):
            peer = "# Client = one\n[Peer]" if not i else "[Peer]\n# one"
            self.put("etc/"+path+".conf",peer+f"\nPublicKey = key{i}\nAllowedIPs = 10.77.2.{i+1}/32\n")
        base = "etc/openvpn/server/"
        for mode, folder in (("antizapret","ccd"), ("vpn","ccd2")):
            self.put(base+folder+"/DEFAULT", "push route\n")
            for proto in ("tcp","udp"):
                unit = mode+"-"+proto
                self.put(base+unit+".conf",f"client-config-dir {folder}\nmanagement /run/openvpn-server/{unit}.sock unix\n")
        self.put("etc/openvpn/easyrsa3/pki/ca.crt","test issuer")
        index = self.put("etc/openvpn/easyrsa3/pki/index.txt","V\t360101000000Z\t\tFE\tunknown\t/CN=one\n")
        rows = hub.inspect(self.root)["records"]
        refs = [row["ref"] for row in rows]
        device_refs = [r["ref"] for r in rows if r["source"].startswith("awg31/")]
        self.assertEqual(len(device_refs),2)
        group = dict(refs=refs,description="",public=[],
                     devices={"a"*12:dict(label="phone",refs=device_refs)})
        self.path.parent.mkdir(parents=True,exist_ok=True)
        hub.save(self.path,{self.a:group})
        before = index.read_bytes()
        def verify(blocked, expected):
            with patch.object(access,"firewall") as firewall, patch.object(access,"disconnect") as kick:
                self.assertFalse(access.sync(self.root,lambda *a,**kw:"")["errors"])
                self.assertEqual({name for name,_,_ in firewall.call_args.args[0]},expected)
                self.assertEqual({args.args[0].name for args in kick.call_args_list},
                                 {f"{m}-{p}.sock" for m in blocked for p in ("tcp","udp")})
                for m,folder in (("antizapret","ccd"),("vpn","ccd2")):
                    self.assertEqual(access.owned(self.root/base/folder/"one"),m in blocked)
                    self.assertEqual((self.root/base/folder/"DEFAULT").read_text(),"push route\n")
                self.assertEqual(before,index.read_bytes())
        vpn = {"vpn","vpn-awg","vpn-awg31"}
        az = {"antizapret","antizapret-awg","custom31"}
        self.apply("mode-vpn-off")
        verify(["vpn"],vpn)
        self.apply("pause")
        verify(["vpn","antizapret"],vpn | az)
        self.apply("resume")
        self.apply("+7")
        verify(["vpn"],vpn)
        self.apply("mode-az-off")
        self.apply("mode-vpn-on")
        verify(["antizapret"],az)
        self.apply("mode-az-on")
        verify([],set())
        self.assertNotIn("disabled_modes",hub.load(self.path)[self.a]["access"])
        self.assertEqual(hub.effective(dict(access={"until":0,"paused":False,"disabled_modes":["vpn"]},
                                             budget={"limit":1,"used":2}))["disabled_modes"],["vpn"])

    def test_mode_replay_rejected_and_split_keeps_policy(self):
        self.apply(self.b,"merge")
        plan = hub.request(self.root,"access",self.a,"mode-vpn-off")
        self.apply("pause")
        with self.assertRaises(ValueError):
            hub.request(self.root,"access",self.a,"mode-vpn-off",plan["confirm"])
        self.apply("mode-vpn-off")
        with self.assertRaises(ValueError):
            self.apply("mode-vpn-off")
        card = hub.request(self.root,"show",self.a)
        self.apply(card["profiles"][1]["ref"],"detach")
        self.assertTrue(all(g["access"]["disabled_modes"]==["vpn"] for g in hub.load(self.path).values()))

    def test_openvpn_ownership(self):
        directory = self.root/"ccd"
        directory.mkdir()
        default = self.put("ccd/DEFAULT", "push route\n")
        foreign = self.put("ccd/first","disable\n")
        (directory/"link").symlink_to(foreign)
        for name in ("first","link"):
            with self.assertRaises(ValueError):
                access.ccd(directory,{name:"b"*64})
        access.ccd(directory,{"mine":"a"*64})
        mine = directory/"mine"
        self.assertTrue(access.owned(mine))
        access.ccd(directory,{})
        self.assertFalse(mine.exists())
        self.assertEqual(default.read_text(), "push route\n")
        access.ccd(directory,{"mine":"a"*64})
        mine.write_text("changed by operator")
        access.ccd(directory,{})
        self.assertEqual(mine.read_text(),"changed by operator")
        self.assertEqual(foreign.read_text(),"disable\n")
        self.assertTrue((directory/"link").is_symlink())


class AccessTimer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.units = self.root / "etc/systemd/system"
        self.units.mkdir(parents=True)
        self.policy = self.units / "az-hub-access.service.d/50-az-hub-code.conf"
        self.boot = self.units / "az-hub-access.boot.service.d/50-az-hub-code.conf"

    def test_existing_timer_gets_code_protection_once_and_can_roll_back(self):
        import awg_rollback as rollback
        import az_job_limits as jobs
        original = {self.units / f"{access.UNIT}.{ext}": body.encode()
                    for ext, body in access.timer_units().items()}
        for path, data in original.items():
            path.write_bytes(data)
        dest = self.root / "opt"
        with patch.object(rollback, "SYSTEM", self.units):
            targets = rollback.targets(dest)
        self.assertTrue({self.boot, self.policy}.issubset(targets))
        state = self.root / rollback.archive.STATE
        state.mkdir()
        with patch.object(rollback, "targets", return_value=[self.boot, self.policy]), \
                patch.object(access, "run") as run:
            rollback.capture(state, dest)
            access.install_timer(self.units)
            run.assert_any_call("systemctl", "daemon-reload")
            for path in (self.boot, self.policy):
                lines = path.read_text().splitlines()
                self.assertIn(jobs.code_paths(), lines)
                self.assertIn("CapabilityBoundingSet=~CAP_SYS_ADMIN", lines)
                self.assertIn("Environment=AZ_HUB_RESTRICTED_WORKER=access", lines)
            run.reset_mock()
            with patch.object(Path, "mkdir", side_effect=AssertionError("read-only /etc")):
                access.install_timer(self.units)
            self.assertTrue(all(c.args[1] in ("is-enabled", "is-active") for c in run.call_args_list))
            for entry in rollback.load(self.root, dest):
                rollback.put(*entry)
        self.assertFalse(self.boot.exists() or self.policy.exists())
        self.assertEqual(original, {p: p.read_bytes() for p in original})

    def test_legacy_timer_upgrade_preserves_service_and_rejects_foreign_timer(self):
        with patch.object(access, "run"):
            access.install_timer(self.units)
            published = self.policy.read_bytes()
            early = self.units/"az-hub-access.quota.timer"
            early.unlink()
            access.install_timer(self.units)
            self.assertTrue(early.exists())
            self.assertEqual(self.policy.read_bytes(), published)
            early.write_text("[Timer]\nOnActiveSec=1s\n")
            with self.assertRaises(ValueError):
                access.install_timer(self.units)

    def test_foreign_dropin_or_link_refused_before_any_changes(self):
        self.boot.parent.mkdir()
        self.boot.write_bytes(b"[Service]\nUser=other\n")
        with patch.object(access, "run") as run:
            with self.assertRaises(ValueError):
                access.install_timer(self.units)
            self.assertEqual(self.boot.read_bytes(), b"[Service]\nUser=other\n")
            self.boot.unlink()
            self.boot.parent.rmdir()
            self.boot.parent.symlink_to(self.root, target_is_directory=True)
            with self.assertRaises(ValueError):
                access.timer_edits(self.units)
            run.assert_not_called()
        self.assertFalse(self.policy.parent.exists() or (self.root / self.boot.name).exists())
        self.assertFalse((self.units / "az-hub-access.timer").exists())

    def test_new_scripts_refresh_only_intact_generated_policies(self):
        import az_job_limits as jobs
        old = "ReadOnlyPaths=-/opt/antizapret-awg/az_clients.py"
        with patch.object(access, "run"):
            with patch.object(jobs, "code_paths", return_value=old):
                access.install_timer(self.units)
            self.assertIn(old, self.policy.read_text().splitlines())
            access.install_timer(self.units)
            self.assertIn(jobs.code_paths(), self.policy.read_text().splitlines())
            changed = self.boot.read_bytes().replace(b"ReadOnlyPaths=", b"ReadWritePaths=")
            self.boot.write_bytes(changed)
            with self.assertRaises(ValueError):
                access.install_timer(self.units)
            self.assertEqual(self.boot.read_bytes(), changed)


if __name__ == "__main__":
    unittest.main()
