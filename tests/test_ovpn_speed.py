"""Exercise OpenVPN ownership with no network or access to the host's queues."""
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_clients as hub
import az_ovpn_speed as ov
import az_queues as queues
import az_speed as speed


class OpenVPNSpeed(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dev = "vpn-udp"
        for module, name, value in [(speed,"DIRECTORY",self.root/"speed"), (ov,"SERVER",self.root),
                                    (ov,"DISABLED",self.root/"disabled"), (ov,"RUNTIME",self.root/"hooks"), (ov,"SYSTEM",self.root/"units")]:
            p = patch.object(module, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.conf = self.root / (self.dev + ".conf")
        self.conf.write_text(f"""dev {self.dev}
cd {self.root}
user nobody
topology subnet
script-security 2
server 10.28.0.0 255.255.248.0
management /run/openvpn-server/vpn-udp.sock unix
""")
        self.client = dict(source="openvpn", name="first", serial="00ABCD", certificate_record="V", ref="a"*64)
        self.data = dict(ix=11, pid=40, owners={"10.28.0.3":["first",43981], "10.28.0.4":["second",2]})
        queues.store(ov.state_file(self.dev), self.data)

    def test_mixed_card_never_offers_partial_limit(self):
        card = dict(id="1"*20, profiles=[dict(source="wg/az"), self.client, dict(source="vless")])
        with (patch("az_vless_speed.configured", return_value=True),
              patch.object(ov, "configured", return_value=False) as ready):
            self.assertFalse(queues.eligible(card))
            info = speed.details(Path("/"), card, None)
            self.assertNotIn("speed", info)
            self.assertIn("OpenVPN", info["speed_unavailable"])
            with self.assertRaisesRegex(ValueError, "OpenVPN"):
                speed.change(Path("/"), card, "20", "", {}, {}, self.fail)
            ready.return_value = True
            self.assertEqual(speed.details(Path("/"), card, None), dict(speed=dict(down=0, up=0)))
            self.client["certificate_record"] = "E"
            self.assertIn("сертификата", speed.details(Path("/"), card, None)["speed_unavailable"])

    def test_revocation_preserves_history_but_does_not_require_a_lease(self):
        old = dict(self.client, certificate_record="R")
        active = dict(source="vless", ref="b"*64)
        card = dict(id="1"*20, profiles=[old, active], revision="now")
        with (patch.object(ov, "configured", return_value=False) as ready,
              patch.object(ov, "targets", side_effect=AssertionError),
              patch("az_vless_speed.configured", return_value=True),
              patch("az_vless_speed.targets", return_value=[["azvl-host", 7, 4, "10.29.240.2"]])):
            plan = speed.change(Path("/"), card, "20", "", {}, {}, self.fail)
            self.assertEqual(plan["profiles"], [old["ref"], active["ref"]])
            binding, targets, partial = queues.live_subset(card, dict(refs=plan["profiles"]), {}, {})
            self.assertEqual(speed.identity(binding), speed.identity(card))
            self.assertEqual(len(targets), 1)
            self.assertFalse(partial)
            ready.assert_not_called()
            self.assertFalse(queues.eligible(dict(card, profiles=[old])))
            self.assertFalse(queues.eligible(dict(card, missing=1)))
            for state in ("E", None, "V"):
                old["certificate_record"] = state
                self.assertFalse(queues.eligible(card))

    def test_dco_keeps_status_arguments_instance_and_learn_address(self):
        prefix = ov.DCO_COMMAND.replace("%i", self.dev)
        for hook in ("", " --learn-address " + str(ov.HOOK)):
            args = f"{prefix} --config {self.dev}.conf{hook}"
            line = "{ path=/usr/bin/python3 ; argv[]=" + args + " ; }"
            live = ov.RELAY_BINARY + " --status " + args.split(" --status ", 1)[1]
            with (patch.object(ov.subprocess, "check_output", return_value=line) as output,
                  patch.object(speed, "run", return_value="42"),
                  patch.object(Path, "read_bytes", return_value=live.replace(" ", "\0").encode()) as cmd):
                self.assertEqual(ov.program(self.dev), ov.DCO_COMMAND)
                self.assertEqual(ov.process(self.dev), (42, bool(hook)))
                self.assertIn(prefix, ov.override(ov.program(self.dev)).replace("%i", self.dev))
                for wrong in ("--status-version 3", "--status-version 2 --custom"):
                    output.return_value = line.replace("--status-version 2", wrong)
                    cmd.return_value = live.replace("--status-version 2", wrong).replace(" ", "\0").encode()
                    with self.assertRaises(ValueError):
                        ov.program(self.dev)
                    with self.assertRaises(ValueError):
                        ov.process(self.dev)

    def test_bot_explains_known_reasons_only(self):
        import az_bot_reader as reader
        card = dict(profiles=[], names=[], speed_unavailable=queues.OPENVPN_SETUP)
        self.assertIn("OpenVPN", reader.card_view(card)["speed_unavailable"])
        card["speed_unavailable"] += " private detail"
        self.assertNotIn("private detail", reader.card_view(card)["speed_unavailable"])

    def test_listener_upgrade_and_rollback(self):
        unit = ov.UNIT + ".socket"
        listener = ov.SYSTEM / unit
        listener.parent.mkdir()
        hook = self.root / "hook"
        command = f"openvpn --config {self.dev}.conf --learn-address {hook} ;"
        with (patch.object(ov, "HOOK", hook), patch.object(ov.os, "geteuid", return_value=0),
              patch.object(ov, "program", return_value="openvpn"),
              patch.object(ov.subprocess, "check_output", return_value=command),
              patch.object(ov.subprocess, "run") as query,
              patch.object(ov, "systemctl") as ctl):
            listener.write_text(ov.OLD_LISTENER + "# custom")
            with self.assertRaisesRegex(ValueError, "Чужая настройка"):
                ov.configure("enable", quiet=True)
            ctl.assert_not_called()
            self.assertFalse(hook.exists())
            listener.write_text(ov.OLD_LISTENER)
            worker = ov.SYSTEM / (ov.UNIT + "@.service")
            worker.write_text(ov.OLD_WORKER + "# custom")
            with self.assertRaisesRegex(ValueError, "Чужая настройка"):
                ov.configure("enable", quiet=True)
            worker.write_text(ov.OLD_WORKER)
            # Fake ownership only on runners without root.
            import os
            stat = Path.stat
            def owned(path, *args, **kwargs):
                info = stat(path, *args, **kwargs)
                if path.is_relative_to(self.root) and info.st_uid != 0:
                    return os.stat_result((*info[:4], 0, *info[5:]))
                return info
            with patch.object(Path, "stat", owned):
                for code, action in ((0, "restart"), (1, "stop")):
                    query.return_value.returncode = code
                    def fail_acl(op, *args):
                        if op == "enable":
                            raise ValueError("ACL")
                    ctl.reset_mock()
                    ctl.side_effect = fail_acl
                    with self.assertRaisesRegex(ValueError, "ACL"):
                        ov.configure("enable", quiet=True)
                    self.assertEqual(listener.read_text(), ov.OLD_LISTENER)
                    ctl.assert_any_call(action, unit)
                    if code:
                        ctl.assert_any_call("disable", unit)
                    self.assertFalse(hook.exists())
                    self.assertEqual(worker.read_text(), ov.OLD_WORKER)
                ctl.side_effect = None
                ov.configure("enable", quiet=True)
                self.assertEqual(listener.read_text(), ov.LISTENER)
                self.assertEqual(worker.read_text(), ov.WORKER)
                self.assertNotIn("ReadWritePaths=/run\n", ov.WORKER)
                self.assertIn("RuntimeDirectoryPreserve=yes", ov.WORKER)
                self.assertEqual([x for x in ov.WORKER.splitlines() if x.startswith("CapabilityBoundingSet=")],
                                 ["CapabilityBoundingSet=CAP_NET_ADMIN"])
                self.assertIn("SocketUser=root", ov.LISTENER)
                self.assertIn("u:nobody:-w-", ov.LISTENER)
                ctl.reset_mock()
                # A second installation must not interrupt the running listener.
                ov.configure("enable", quiet=True)
                self.assertNotIn("try-restart", [c.args[0] for c in ctl.call_args_list])

    def test_setup_only_restarts_running_instances_without_hook(self):
        state = {self.dev: (15, False), "antizapret-tcp": (0, False), "vpn-tcp": (16, True)}
        for dev in state:
            (ov.SERVER / (dev+".conf")).touch()
        def restart(action, unit):
            self.assertEqual((action, unit), ("try-restart", "openvpn-server@"+self.dev))
            state[self.dev] = (25, True)
        with (patch.object(ov, "program", return_value="openvpn"),
              patch.object(ov, "process", side_effect=state.get),
              patch.object(ov, "configure"), patch.object(ov, "SOCKET") as sock,
              patch.object(ov, "systemctl", side_effect=restart) as ctl,
              patch("builtins.print") as out):
            sock.is_socket.return_value = True
            ov.setup()
            self.assertIn("прервёт", out.call_args_list[0].args[0])
            self.assertTrue(out.call_args_list[0].kwargs["flush"])
            ov.setup()
            ctl.assert_called_once()

    def test_manual_opt_out_survives_upgrade_until_reenabled(self):
        flag = self.root / "disabled"
        with (patch.object(ov, "DISABLED", flag), patch.object(ov, "SETUP_LOCK", self.root/"lock"),
              patch.object(ov.os, "geteuid", return_value=0), patch.object(ov, "configure") as config,
              patch.object(ov, "program", return_value="openvpn") as program,
              patch.object(ov, "process", return_value=(0, False)), patch.object(ov, "SOCKET"),
              patch("builtins.print")):
            ov.manual("disable")
            ov.setup()
            program.assert_not_called()
            self.assertEqual(flag.read_text(), ov.OPT_OUT)
            ov.manual("enable")
            self.assertFalse(flag.exists())
            ov.setup()
            config.assert_called_with("enable", quiet=True)

    def test_upgrade_uses_installed_worker_and_logs_setup_failure(self):
        with patch.object(ov.subprocess, "run") as run, patch("builtins.print") as out:
            run.return_value.returncode = 1
            ov.after_update(ov.BASE)
            run.assert_called_once_with(["/usr/bin/python3", "-IB", ov.BASE / "az_ovpn_speed.py", "--install"])
            self.assertIn("--ovpn-speed status", out.call_args.args[0])

    def test_setup_checks_foreign_config_before_writing(self):
        with self.conf.open("a") as out:
            out.write("learn-address /custom/program\n")
        with patch.object(ov, "configure") as config, patch.object(ov, "systemctl") as ctl:
            with self.assertRaisesRegex(ValueError, "Нестандартный"):
                ov.setup()
            config.assert_not_called()
            ctl.assert_not_called()

    def test_failed_activation_restores_stock_service(self):
        path = ov.dropin(self.dev)
        path.parent.mkdir(parents=True)
        path.write_text(ov.override("openvpn"))
        unit = "openvpn-server@"+self.dev
        with (patch.object(ov, "program", return_value="openvpn"),
              patch.object(ov, "process", return_value=(14, False)),
              patch.object(ov, "configure"), patch.object(ov, "SOCKET") as sock,
              patch.object(ov, "systemctl", side_effect=[ValueError("restart"), None, None]) as ctl,
              patch("builtins.print")):
            sock.is_socket.return_value = True
            with self.assertRaisesRegex(ValueError, "restart"):
                ov.setup()
        self.assertFalse(path.exists())
        self.assertEqual([c.args for c in ctl.call_args_list], [
            ("try-restart", unit), ("daemon-reload",), ("start", unit)])

    def test_require_known_config_and_preserve_custom_hook(self):
        self.assertEqual(ov.network(self.dev), ipaddress.IPv4Network("10.28.0.0/21"))
        with self.conf.open("a") as out:
            out.write("learn-address /some/other/script\n")
        with self.assertRaises(ValueError):
            ov.network(self.dev)
        self.assertFalse(ov.dropin(self.dev).exists())

    def test_no_claim_by_name_or_serial_alone(self):
        cache = {}
        with (patch.object(ov, "active", return_value=40), patch.object(ov, "configured", return_value=True),
              patch.object(queues, "index", return_value=11)):
            self.assertEqual(ov.targets(self.client,cache), [[self.dev,11,4,"10.28.0.3"]])
            for changes in (dict(serial="02"), dict(name="second"), dict(name="reissued")):
                self.assertEqual(ov.targets(dict(self.client, **changes),cache), [])
            with self.assertRaises(ValueError):
                ov.targets(dict(self.client, certificate_record="R"),cache)
        self.assertEqual(ov.serial("00:ab:cd"), ov.serial("ABCD"))
        self.assertEqual(ov.state(self.dev, 12, 40)["owners"], {})
        self.assertEqual(ov.state(self.dev, 11, 41)["owners"], {})

    def test_stale_snapshot_cannot_erase_new_lease(self):
        snapshot = {self.dev:(self.data, set())}
        path = ov.state_file(self.dev)
        newer = dict(self.data, changed=800)
        queues.store(path, newer)
        ov.prune(snapshot)
        self.assertEqual(json.loads(path.read_bytes()), newer)
        ov.prune({self.dev:(newer, {("second", "10.28.0.4")})})
        self.assertEqual(json.loads(path.read_bytes())["owners"], {"10.28.0.4":["second",2]})

    def test_partial_status_is_not_an_empty_server(self):
        header = "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\n"
        row = "CLIENT_LIST\tfirst\t192.0.2.1:8000\t10.28.0.3\n"
        for text in ("END\n", header+row, header.replace("Virtual Address","test")+"END\n"):
            with self.assertRaises(ValueError):
                ov.live_pairs(text)
        self.assertEqual(ov.live_pairs(header+row+"END\n"), {("first","10.28.0.3")})

    def test_unverified_process_cannot_rebind_address(self):
        with patch.object(ov,"active",return_value=0):
            with self.assertRaises(ValueError):
                ov.event(1,self.dev,"update","10.28.0.3","other","11","10.28.0.3")
        self.assertEqual(ov.state(self.dev,11,40),self.data)

    def test_same_interface_reassignment_only_touches_previous_and_new_owner(self):
        import os
        dev = self.dev
        owners = {"a"*20:"first", "b"*20:"second", "c"*20:"unrelated"}
        groups = {k:dict(speed=dict(down=8,up=4)) for k in owners}
        cards = {k:dict(profiles=[dict(self.client, name=n, serial=s)]) for (k,n),s in zip(
            owners.items(), ["abcd","02","03"])}
        with (patch.object(ov, "active", return_value=os.getppid()), patch.object(queues,"index",return_value=11),
              patch.object(hub,"load",return_value=groups), patch.object(hub,"inspect",return_value={}),
              patch.object(hub,"cards",return_value=cards), patch.object(queues,"sync",return_value=[]) as sync):
            path = ov.state_file(dev)
            queues.store(path, dict(self.data,pid=os.getppid()))
            ov.event(os.getpid(),dev,"update","10.28.0.3","second","02","10.28.0.3")
            self.assertEqual(sync.call_args.kwargs["only"], {"a"*20, "b"*20})
            self.assertEqual(sync.call_args.kwargs["lease"], (dev, 11, "10.28.0.3", ["second", 2]))
            self.assertEqual(json.loads(path.read_bytes())["owners"]["10.28.0.3"],["second",2])
            ov.event(os.getpid(),dev,"delete","10.28.0.3","","","")
            self.assertNotIn("10.28.0.3",json.loads(path.read_bytes())["owners"])

    def test_lease_change_preserves_verified_vless_and_other_sessions(self):
        key = "a"*20
        card = dict(id=key, profiles=[self.client, dict(source="vless", ref="b"*64)])
        group = dict(speed=dict(down=8, up=4), refs=[r["ref"] for r in card["profiles"]])
        keep = [[speed.VLESS_DEV, 8, 4, "10.29.240.3"], [speed.VLESS_DEV, 8, 4, "10.28.240.3"],
                [self.dev, 11, 4, "10.28.0.7"]]
        addr = [self.dev, 11, 4, "10.28.0.3"]
        path = queues.file(key)
        queues.store(path, dict(profiles=speed.identity(card), selectors=sorted(keep)))

        def update(binding, targets):
            self.assertEqual(speed.identity(binding), speed.identity(card))
            self.assertTrue(all(t in targets for t in keep))
            queues.store(path, dict(json.loads(path.read_bytes()), selectors=targets))
            return True

        def event(owner):
            return queues.sync({key:group}, {key:card}, {}, only={key},
                               lease=(self.dev, 11, addr[-1], owner))

        with (patch.object(queues, "index", return_value=11),
              patch.object(queues, "healthy", return_value=True),
              patch.object(queues, "live_subset", side_effect=AssertionError("full sync in lease worker")),
              patch.object(queues, "detach", side_effect=AssertionError("unrelated filters removed")),
              patch.object(queues, "update_addresses", side_effect=update)):
            for owner, expected in ((["first",43981], keep+[addr]), (None, keep),
                                    (["first",43981], keep+[addr]), (["first",2], keep)):
                self.assertEqual(event(owner), [])
                self.assertEqual(json.loads(path.read_bytes())["selectors"], sorted(expected))
            group["refs"] = ["c"*64]
            self.assertEqual(event(["first",43981]), [key])
            self.assertEqual(json.loads(path.read_bytes())["selectors"], sorted(keep))

    def test_partial_previous_card_does_not_block_unrelated_new_owner(self):
        import os
        key = "a"*20
        addr = "10.28.0.3"
        groups = {key: dict(speed=dict(down=8, up=4))}
        cards = {key: dict(profiles=[self.client], missing=1)}
        with (patch.object(ov, "active", return_value=os.getppid()), patch.object(queues, "index", return_value=11),
              patch.object(hub, "load", return_value=groups), patch.object(hub, "inspect", return_value={}),
              patch.object(hub, "cards", return_value=cards), patch.object(queues, "sync", return_value=[key])):
            queues.store(ov.state_file(self.dev), dict(self.data, pid=os.getppid()))
            self.assertTrue(ov.event(os.getpid(), self.dev, "update", addr, "other", "ff", addr))
            self.assertFalse(ov.event(os.getpid(), self.dev, "update", addr, "first", "abcd", addr))

    def test_worker_outage_is_scoped_to_limited_certificate_and_address(self):
        import subprocess
        key = "a"*20
        cards = {key:dict(profiles=[self.client])}
        group = dict(budget=dict(limit=100, used=90, throttle=2))
        ov.RUNTIME.mkdir()
        script = self.root / "learn"
        script.write_text(ov.CLIENT.replace("/run/az-hub-ovpn-speed", str(ov.RUNTIME)))

        def hook(name="first", serial="ab:cd", action="add"):
            env = dict(dev=self.dev, tls_serial_hex_0=serial, ifconfig_pool_remote_ip="10.28.0.9")
            return subprocess.run([sys.executable, "-IB", script, action, "10.28.0.9", name],
                                  env=env, check=False).returncode

        ov.refresh_limits({key:group}, cards)
        self.assertEqual(hook(), 0)
        group["budget"]["used"] = 100
        ov.refresh_limits({key:group}, cards)
        self.assertEqual(hook(), 1)
        self.assertEqual(hook(action="update"), 1)
        self.assertEqual(hook(action="delete"), 0)
        self.assertEqual(hook(name="second"), 0)
        self.assertEqual(hook(serial="01"), 0)
        ov.refresh_limits({}, cards)
        self.assertEqual(hook(), 0)
        (ov.RUNTIME / "vpn-udp-10.28.0.9").touch()
        self.assertEqual(hook(), 1)

    def test_only_exact_previous_hook_can_be_upgraded(self):
        with patch.object(ov, "HOOK", self.root / "hook"):
            ov.HOOK.write_text("custom")
            self.assertFalse(ov.old_hook(ov.HOOK))
            ov.write_hook(ov.CLIENT.encode())
            self.assertEqual(ov.HOOK.read_text(), ov.CLIENT)
            self.assertEqual(ov.HOOK.stat().st_mode & 0o777, 0o755)
            self.assertFalse(ov.old_hook(ov.HOOK))

    def test_custom_service_rejected_before_edits(self):
        with patch.object(ov.subprocess,"check_output",return_value="argv[]=openvpn --config vpn-udp.conf --custom ;"):
            with self.assertRaises(ValueError):
                ov.program(self.dev)
        self.assertFalse(ov.dropin(self.dev).exists())


if __name__ == "__main__":
    unittest.main()
