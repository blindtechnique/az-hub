"""VLESS speed ownership, control-plane and isolation regressions (offline)."""
import copy
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "vless"), str(ROOT / "overlay/bin")]
import az_vless_speed as vl
import az_queues as q
import manage as m
import network as net
import profiles as p
from test_vless import fixture


class Speed(unittest.TestCase):
    def setUp(self):
        self.c = dict(fixture(), xhttp_port=24444, tls_port=443)
        self.c["users"]["other"] = p.new_user()
        self.ref = m.device_ref(self.c["users"]["alice"])
        self.server = p.server(self.c)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.owner = Path(self.temp.name) / "owner"
        self.owner.write_text("{}")
        self.routes = []
        self.out = {}
        self.calls = []
        for obj, key, val in [(net, "OWNER", self.owner), (net, "run", lambda *a, **k: ""),
                              (net, "healthy", lambda c: True), (m, "api", self.api),
                              (m, "system", lambda *args: "invocation")]:
            pch = patch.object(obj, key, val)
            pch.start()
            self.addCleanup(pch.stop)

    def api(self, cmd, *args, data=None):
        self.calls.append(cmd)
        if cmd == "lso":
            return json.dumps(dict(outbounds=list(self.out.values())))
        if cmd == "ado":
            for item in json.loads(data)["outbounds"]:
                self.out[item["tag"]] = dict(tag=item["tag"], senderSettings=dict(via=item["sendThrough"]),
                                            proxySettings={"_TypedMessage_": "xray.proxy.freedom.Config"})
        elif cmd == "adrules":
            self.routes = json.loads(data)["routing"]["rules"]
        elif cmd == "lsrules":
            return json.dumps(dict(rules=[dict(tag=r["outboundTag"]) for r in self.routes]))
        else:
            self.fail(cmd)

    def apply(self, *refs, boot=False):
        m.speed_routes(self.c, self.server, dict(invocation="invocation"), refs, boot=boot)

    def test_prepare_separates_worker_namespace_access_from_local_cli(self):
        args = ["/usr/local/bin/az-vless", "speed-prepare", self.ref]
        with patch.dict(os.environ, {}, clear=True), patch.object(vl.subprocess, "run") as run:
            vl.prepare([self.ref])
            self.assertEqual(run.call_args.args[0], args)
            os.environ["AZ_HUB_RESTRICTED_WORKER"] = "limits"
            vl.prepare([self.ref])
            job = run.call_args.args[0]
            self.assertEqual(job[0], "/usr/bin/systemd-run")
            self.assertIn("--property=IPAddressDeny=any", job)
            self.assertEqual(job[-4:], ["--", *args])
            self.assertNotIn(self.ref, " ".join(job[:-4]))

    def test_exact_identity_all_transports_and_unchanged_default(self):
        original = copy.deepcopy(self.server)
        self.apply(self.ref)
        self.assertEqual(self.server, original)
        self.assertEqual(self.routes[:1]+self.routes[3:], original["routing"]["rules"])
        for rule in self.routes[1:3]:
            mode = rule["outboundTag"].split("-")[-1]
            self.assertEqual(rule["user"], ["regexp:^alice@"+mode+"$"])
            self.assertEqual(set(rule["inboundTag"]), {p.INBOUND, p.XHTTP, p.TLS})
            self.assertEqual(self.out[rule["outboundTag"]]["senderSettings"]["via"], p.addr(self.c, mode, 3))
        self.calls.clear()
        self.apply(self.ref)
        self.assertEqual(self.calls, [])

    def test_cake_tuning_only_on_slow_owned_vless_downloads(self):
        target = [[vl.DEV, 42, 4, "10.5.0.4"]]
        wg = ["vpn", 55, 4, "10.3.0.4"]
        self.assertEqual(q.download_rtt(target, 2), 300)
        for targets, rate in (([wg], 2), (target + [wg], 1), (target, 0), (target, 10), ([], 2)):
            self.assertEqual(q.download_rtt(targets, rate), 100)
        key = "a"*20
        endpoint = ("azhd"+key[:11], 45, "1337:", "az-hub:"+key+":down")
        state = {}
        with patch.object(q.speed, "run") as run, patch.object(q, "store") as store, patch.object(q.speed, "current") as check:
            q.tune_download(key, state, ("other", *endpoint[1:]), target, 2)
            run.assert_not_called()
            check.side_effect = ValueError()
            with self.assertRaises(ValueError):
                q.tune_download(key, state, endpoint, target, 2)
            run.assert_not_called()
            check.side_effect = None
            q.tune_download(key, state, endpoint, target, 2)
            q.tune_download(key, state, endpoint, target, 2)
            run.assert_called_once_with("tc", "qdisc", "change", "dev", endpoint[0], "root",
                                        "handle", "1337:", "cake", "rtt", "300ms")
            store.assert_called_once()
            q.tune_download(key, state, endpoint, target, 5)
            self.assertEqual(run.call_args.args[-1], "100ms")

    def test_reuse_name_never_inherits_retired_address(self):
        self.apply(self.ref)
        self.c["users"]["alice"] = p.new_user()
        with self.assertRaises(ValueError):
            self.apply(self.ref)
        self.apply()
        self.assertEqual(self.routes, self.server["routing"]["rules"])
        new = m.device_ref(self.c["users"]["alice"])
        self.apply(new)
        self.assertEqual(json.loads(self.owner.read_text())["speed_slots"], {self.ref: 3, new: 4})

    def test_boot_only_current_limited_pairs(self):
        with patch.object(m, "speed_refs", return_value={self.ref,"not-current"}):
            self.apply(boot=True)
        self.assertEqual(json.loads(self.owner.read_text())["speed_active"], {self.ref:"alice"})

    def test_accounting_write_keeps_live_selectors_on_mixed_card(self):
        etc = self.owner.parent
        (etc/"state.json").write_text(json.dumps(self.c))
        pending = copy.deepcopy(self.c)
        pending["users"]["alice"]["quota"] = {"down": 1234}
        (etc/"pending.json").write_text(json.dumps(pending))
        (etc/"active.json").write_text(json.dumps(dict(invocation="run")))
        (etc/"reserved.json").write_text(json.dumps([self.c["az"], self.c["vpn"]]))
        tag = "azvl-" + "a"*24
        alias = etc/"ifalias"
        alias.write_text(tag)
        self.owner.write_text(json.dumps(dict(
            phase="ready", inode=etc.stat().st_ino, tag=tag, speed_run="run",
            speed_slots={self.ref: 3}, speed_active={self.ref: "alice"})))
        ips = [p.addr(self.c, mode, 3) for mode in p.MODES]
        link = json.dumps([{"addr_info": [dict(local=ip, prefixlen=32) for ip in ips]}])
        card = dict(id="1"*20, profiles=[dict(source="vless", name="alice", ref=self.ref),
                                        dict(source="openvpn", ref="b"*64, certificate_record="V")])
        group = dict(refs=[r["ref"] for r in card["profiles"]])
        with (patch.multiple(vl, ETC=etc, OWNER=self.owner, NS=etc),
              patch.object(vl, "Path", return_value=alias),
              patch.object(vl, "configured", return_value=True),
              patch.object(vl.speed, "run", side_effect=["run", link]),
              patch.object(q, "index", return_value=5),
              patch("az_ovpn_speed.configured", return_value=True),
              patch("az_ovpn_speed.targets", return_value=[]),
              patch.object(vl, "prepare") as prep):
            _, targets, partial = q.live_subset(card, group, {}, {})
            self.assertFalse(partial)
            self.assertEqual(targets, sorted([vl.DEV, 5, 4, ip] for ip in ips))
            prep.assert_not_called()

    def test_pending_requires_same_name_and_both_keys_in_both_states(self):
        etc = self.owner.parent
        active = {self.ref: "alice", m.device_ref(self.c["users"]["other"]): "other"}
        with patch.object(vl, "ETC", etc):
            for file in ("pending.json","state.json"):
                for field in ("az", "vpn", "removed"):
                    with self.subTest(file=file, field=field):
                        for name in ("pending.json","state.json"):
                            data = copy.deepcopy(self.c)
                            if name == file:
                                if field == "removed":
                                    del data["users"]["alice"]
                                else:
                                    data["users"]["alice"][field] = p.new_user()[field]
                            (etc/name).write_text(json.dumps(data))
                        self.assertEqual(vl.confirmed_routes(active),
                                         {m.device_ref(self.c["users"]["other"]): "other"})

    def test_quota_throttling_keeps_access_except_for_manual_holds(self):
        registry = Path(self.temp.name) / "registry.json"
        user = self.c["users"]["alice"]
        group = dict(refs=[self.ref],budget=dict(limit=1,used=2))
        def sync():
            registry.write_text(json.dumps(dict(version=1,groups=dict(client=group))))
            m.project_access(self.c,registry)
        sync()
        self.assertTrue(user["hub_access"]["paused"])
        group["budget"]["throttle"] = 2
        sync()
        self.assertNotIn("hub_access",user)
        group["access"] = dict(until=900,paused=True)
        sync()
        self.assertTrue(user["hub_access"]["paused"])
        self.assertNotIn("hub_access",self.c["users"]["other"])

    def test_batch_uses_one_request_for_100_new_identities(self):
        rows = [dict(name="user"+str(i),ref=f"{i:064x}") for i in range(100)]
        state = (3,[],set(),{}, {})
        with patch.object(vl,"snapshot",return_value=state), patch.object(vl,"prepare") as prepare:
            vl.prepare_many(rows,{})
            prepare.assert_called_once_with({r["ref"] for r in rows})

    def test_speed_lock_waits_for_periodic_sync(self):
        with tempfile.TemporaryFile() as lock:
            with patch.object(m.fcntl, "flock", side_effect=[BlockingIOError(), None]) as acquire, \
                    patch.object(m.time, "sleep") as pause:
                m.speed_lock(lock)
                self.assertEqual(acquire.call_count, 2)
                acquire.assert_called_with(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                pause.assert_called_once()
            with patch.object(m.fcntl, "flock", side_effect=BlockingIOError), \
                    patch.object(m.time, "sleep") as pause, self.assertRaises(BlockingIOError):
                m.speed_lock(lock, timeout=0)
            pause.assert_not_called()

    def test_busy_batch_waits_once_and_retries_on_next_sync(self):
        rows = [dict(name="user"+str(i),ref=f"{i:064x}") for i in range(100)]
        state = (3,[],set(),{}, {})
        for error in (subprocess.CalledProcessError(os.EX_TEMPFAIL, "prepare"),
                      subprocess.TimeoutExpired("prepare", 17)):
            cache = {}
            with patch.object(vl, "snapshot", return_value=state), \
                    patch.object(vl.subprocess, "run", side_effect=error) as run:
                with self.assertRaises(BlockingIOError):
                    vl.prepare_many(rows, cache)
                cache.pop("vless", None)
                for row in rows:
                    with self.assertRaises(BlockingIOError):
                        vl.targets([row], cache)
                self.assertEqual(run.call_count, 1)
                run.side_effect = None
                vl.prepare_many(rows, {})
                self.assertEqual(run.call_count, 2)

    def test_new_limit_only_retries_explicit_lock_contention(self):
        busy = subprocess.CalledProcessError(os.EX_TEMPFAIL, "prepare")
        for error in (busy, subprocess.TimeoutExpired("prepare", 17),
                      subprocess.CalledProcessError(1, "prepare"), OSError("no process")):
            with self.subTest(error=error), patch.object(vl.subprocess, "run") as run:
                run.side_effect = [error, None]
                verify = Mock()
                if error is busy:
                    vl.prepare([self.ref], retry_busy=verify)
                    verify.assert_called_once_with()
                    self.assertEqual(run.call_count, 2)
                    self.assertEqual(run.call_args_list[0], run.call_args_list[1])
                else:
                    with self.assertRaises((ValueError, BlockingIOError)):
                        vl.prepare([self.ref], retry_busy=verify)
                    verify.assert_not_called()
                    run.assert_called_once()

    def test_new_limit_stops_on_second_busy_or_revoked_permission(self):
        busy = subprocess.CalledProcessError(os.EX_TEMPFAIL, "prepare")
        with patch.object(vl.subprocess, "run", side_effect=[busy, busy, None]) as run:
            with self.assertRaises(BlockingIOError):
                vl.prepare([self.ref], retry_busy=lambda: None)
            self.assertEqual(run.call_count, 2)
        with patch.object(vl.subprocess, "run", side_effect=busy) as run:
            with self.assertRaises(PermissionError):
                vl.prepare([self.ref], retry_busy=Mock(side_effect=PermissionError))
            run.assert_called_once()

    def test_full_pool_stops_before_new_rules(self):
        slots = {str(i): i for i in range(3,255)}
        snap = (5, [], set(), slots, {})
        with patch.object(vl, "prepare") as prep:
            for preview in (True, False):
                with self.assertRaisesRegex(ValueError, "252"):
                    vl.targets([dict(ref=self.ref, name="alice")], {"vless":snap}, preview=preview)
            prep.assert_not_called()

    def test_recover_interrupted_batch_without_touching_previous_owner(self):
        c = self.c
        original = dict(tag="lab", revision=net.revision(c), speed_slots={"old":3})
        self.owner.write_text(json.dumps(original))
        journal = net.speed_journal()
        journal.write_text(json.dumps(dict(tag="lab", start=4, end=5, tables=dict(rules="ok", fence="ok"))))
        old = [p.addr(c, m, 3) for m in p.MODES]
        new = [p.addr(c, m, 4) for m in p.MODES]
        rows = [dict(local=a, prefixlen=32, label=net.SPEED_LABEL) for a in old+new]
        writes = []
        def kernel(*args, **kw):
            if "addr" in args and "show" in args:
                return json.dumps([dict(addr_info=rows)])
            if "set" in args:
                return json.dumps(dict(nftables=[dict(set=dict(elem=old+new))]))
            if "-t" in args:
                return "ok"
            writes.append(kw.get("data") or args[-3])
        with patch.object(net, "owned", return_value=(True,)*4), patch.object(net, "run", kernel):
            rows[-1]["label"] = "foreign"
            with self.assertRaisesRegex(ValueError, "Посторонний"):
                net.recover_speed(c)
            self.assertFalse(writes)
            self.assertTrue(journal.exists())
            rows[-1]["label"] = net.SPEED_LABEL
            net.recover_speed(c)
            net.recover_speed(c)
        self.assertEqual(writes, [net.speed_elements("delete", sorted(new)), *(a+"/32" for a in new)])
        self.assertEqual(json.loads(self.owner.read_bytes()), original)

    def test_foreign_outbound_never_used(self):
        self.out["azhub-3-vpn"] = dict(tag="azhub-3-vpn",senderSettings=dict(via="10.0.0.1"))
        with self.assertRaises(ValueError):
            self.apply(self.ref)
        self.assertNotIn("adrules", self.calls)
        self.assertNotIn("speed_active", json.loads(self.owner.read_text()))

    def test_refuse_exhaustion_and_unknown_network(self):
        for slots in ({str(k): k for k in range(3,255)}, {"bad": 2}):
            with self.assertRaises(ValueError):
                net.speed_addresses(self.c, dict(speed_slots=slots), ["new"])
        with patch.object(net, "healthy", return_value=False), self.assertRaises(ValueError):
            self.apply(self.ref)
        self.assertEqual(self.calls, [])

    def test_firewall_failure_removes_only_new_aliases(self):
        calls = []
        def kernel(*args, **kw):
            calls.append(args)
            if args[:2] == ("nft", "-f"):
                raise ValueError()
            return ""
        with patch.object(net, "run", kernel), self.assertRaises(ValueError):
            self.apply(self.ref)
        self.assertEqual([a[-3] for a in calls if "del" in a], [p.addr(self.c, m, 3)+"/32" for m in ("az","vpn")])
        self.assertEqual(self.owner.read_text(), "{}")

    def test_preview_has_no_side_effect_and_no_unowned_addresses(self):
        pools = [ipaddress.ip_network(self.c[m]) for m in ("az","vpn")]
        rows = [dict(source="vless",name="alice",ref=self.ref)]
        snap = (5,pools,set(),{self.ref:3},{})
        with patch.object(vl, "snapshot", return_value=snap), patch.object(vl, "prepare") as prep:
            self.assertEqual(vl.targets(rows, {}, preview=True), [])
            prep.assert_not_called()
            with self.assertRaises(ValueError):
                vl.targets(rows, {})
            prep.assert_called_once_with({self.ref})
            snap[-1][self.ref] = "alice"
            with self.assertRaises(ValueError):
                vl.targets(rows, {})
            snap[2].update(str(n[3]) for n in pools)
            with patch.object(vl, "configured", return_value=True):
                expected = sorted([vl.DEV,5,4,str(n[3])] for n in pools)
                self.assertEqual(q.selectors(dict(profiles=rows),{},{}),expected)


if __name__ == "__main__":
    unittest.main()
