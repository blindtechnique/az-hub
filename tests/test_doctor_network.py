"""Network/incident reports through the installed frontend interfaces. No public traffic."""

import asyncio
from contextlib import redirect_stdout
import fcntl
import io
import json
from pathlib import Path
import sys
import tempfile
import zipfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

import test_doctor_guided as guided
import az_diagnosis_net as net
import az_diagnosis_operations as ops
import az_diagnosis_compare as compare
import az_diagnosis_repair as repair
import az_diagnosis_ip as addresses
import az_bot_doctor as worker
import az_console_doctor as cli
import doctor_guided as bot


def rules(source="10.29.0.0/16"):
    def addr(key):
        return {"payload": {"protocol": "ip", "field": key}}

    def match(key, value):
        return {"match": {"left": addr(key), "op": "==", "right": value}}

    head = dict(family="ip", table="antizapret")
    return json.dumps(
        {
            "nftables": [
                {"chain": dict(head, name="mapping_hook", hook="prerouting", type="nat", prio=-100)},
                {
                    "rule": dict(
                        head,
                        chain="mapping_hook",
                        handle=7,
                        expr=[
                            match("saddr", source),
                            match("daddr", "10.30.0.0/15"),
                            {"dnat": {"addr": {"map": {"key": addr("daddr"), "data": "@mapping"}}}},
                        ],
                    )
                },
                {"map": dict(head, name="mapping", type="ipv4_addr", map="ipv4_addr")},
            ]
        }
    )


def redirect(subnet, host):
    return "".join(
        f"-A PREROUTING -s {subnet} -p {p} -m {p} --dport 53 -j DNAT --to-destination {host}\n"
        for p in ("tcp", "udp")
    )


class Network(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.write("root/antizapret/setup", "VPN_DNS=2\nALTERNATIVE_FAKE_IP=n\nPASSWORD=SECRET")
        self.nat = redirect("10.29.0.0/16", "127.1.1.1") + "-A POSTROUTING -s 10.28.0.0/15 -o ens3 -j MASQUERADE\n"
        self.nft = rules()
        self.routes = "[]"
        self.sockets = "udp UNCONN 0 0 0.0.0.0:4000 0.0.0.0:*\n"

        def output(root, cmd, *args):
            return {"nft": self.nft, "iptables-save": self.nat, "ip": self.routes, "ss": self.sockets}[cmd]

        self.enterContext(patch.object(net, "output", side_effect=output))
        self.enterContext(patch("socket.getaddrinfo", side_effect=AssertionError))
        self.enterContext(patch("subprocess.run", side_effect=AssertionError))
        self.write(
            "etc/wireguard/antizapret.conf", "Address = 10.29.2.1/24\nListenPort = 4000\n[Peer]\nPrivateKey=SECRET"
        )
        self.write("var/lib/az-hub/server-id", "51835bd5-5a76-45e8-b556-56872663630d")
        self.write("etc/az-hub/page.json", json.dumps(dict(base="https://private.example:443/a-private-link")))

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)

    def test_dns2_old_and_new_bases_and_dns1(self):
        inv = net.inspect(self.root)
        self.assertEqual(inv.sources, dict(az="dnat", vpn="nat", fake="map"))
        self.assertEqual(str(inv.nets["vpn"]), "10.28.0.0/16")
        self.assertFalse(inv.warnings)
        self.assertNotIn("vpn", inv.checks)
        self.nft = rules("10.28.0.0/15")
        self.assertEqual(net.inspect(self.root).sources["vpn"], "pair")
        self.nat += redirect("10.28.0.0/16", "127.2.2.2")
        self.assertTrue(any("перехват" in w for w in net.inspect(self.root).warnings))
        self.write("root/antizapret/setup", "VPN_DNS=1")
        inv = net.inspect(self.root)
        self.assertEqual(inv.sources["vpn"], "dnat")
        self.assertIn("vpn", inv.checks)
        with patch.object(net, "upstream_pools", return_value=None):
            self.assertEqual(net.inspect(self.root).sources["vpn"], "dnat")

    def test_dns2_from_shipped_bundle_without_a_vless_installation(self):
        bundle = self.root / "components.pyz"
        with zipfile.ZipFile(bundle, "w") as archive:
            for file in ("profiles.py", "upstream.py"):
                archive.write(Path(__file__).resolve().parents[1] / "vless" / file, "vless/" + file)
        with patch.dict(sys.modules), patch.object(net, "__file__", str(self.root / "az_diagnosis_net.py")):
            for name in ("upstream", "profiles"):
                sys.modules.pop(name, None)
            self.assertEqual(net.inspect(self.root).sources["vpn"], "nat")
            self.assertIn("components.pyz", sys.modules["upstream"].__file__)
            bundle.chmod(0o666)
            self.assertNotIn("vpn", net.inspect(self.root).nets)

    def test_partial_and_ambiguous_nat_never_establish_a_pool(self):
        original = self.nat
        for extra in (
            "-A POSTROUTING -s 10.28.0.0/15 -o ens2 -j MASQUERADE",
            redirect("10.28.0.0/16", "127.2.2.2").splitlines()[0],
            redirect("10.29.0.0/16", "127.2.2.2"),
        ):
            self.nat = original + extra
            inv = net.inspect(self.root)
            self.assertNotIn("vpn", inv.nets)
            self.assertTrue(inv.warnings)
        self.nft = "{}"
        self.assertNotIn("vpn", net.inspect(self.root).nets)

    def test_protocol_aware_conflicts_and_shared_443(self):
        self.write(
            "etc/antizapret-vless/state.json",
            json.dumps(
                dict(
                    az="10.29.4.0/24",
                    vpn="10.28.4.0/24",
                    fake="10.30.0.0/15",
                    port=443,
                    host="private.example",
                    xhttp_port=4000,
                    tls_port=8443,
                    shared_443="on",
                    base="https://private.example:8443/az",
                )
            ),
        )
        self.write(
            "etc/az-hub/page.json", json.dumps(dict(managed=True, base="https://private.example:8443/connect"))
        )
        self.sockets += "".join(f"tcp LISTEN 0 0 *:{p} *:*\n" for p in (443, 4000, 8443))
        self.assertFalse(net.inspect(self.root).warnings)
        self.write("etc/az-hub/page.json", json.dumps(dict(managed=True, base="https://private.example/connect")))
        self.assertFalse(net.inspect(self.root).warnings)
        self.write("etc/amnezia/amneziawg/antizapret-awg.conf", "Address = 10.29.2.1/24\nListenPort = 4000")
        self.write("etc/openvpn/server/vpn-udp.conf", "server 10.28.0.0 255.255.248.0\nport 1194\n")
        self.write("opt/mtproxyl/settings.conf", "PROXY_PORT=443")
        self.routes = '[{"dev":"other","dst":"10.29.2.0/24"}]'
        result = net.inspect(self.root)
        text = "\n".join(net.lines(result))
        for word in ("Пересечение", "UDP 4000", "TCP 443", "другого интерфейса", "10.28.0.0/21"):
            self.assertIn(word, text)
        for word in ("SECRET", "private.example", "a-private-link"):
            self.assertNotIn(word, text)

    def test_disabled_openvpn_reserves_no_route_or_port(self):
        self.write("etc/openvpn/server/antizapret-tcp.conf", "server 10.29.8.0 255.255.248.0\nport 443\n")
        self.write("opt/mtproxyl/settings.conf", "PROXY_PORT=443")
        self.write(
            "var/lib/az-hub/components/mt-users.json",
            json.dumps({"proxy": {"grants": {"page": {"host": "local.example"}}}}),
        )
        self.sockets += "tcp LISTEN 0 0 *:443 *:*\n"
        self.routes = '[{"dev":"other","dst":"10.29.8.0/21"}]'
        status = SimpleNamespace(returncode=0, stdout="UnitFileState=disabled\nActiveState=inactive\n")
        with patch.object(net.route, "command", return_value=status):
            result = net.inspect(self.root)
            self.assertIn("at", result.off)
            self.assertIn("выключен", "\n".join(net.lines(result)))
            self.assertFalse(result.warnings)
            self.assertEqual(compare.decode(compare.snapshot(self.root)["snapshot"])["off"], ["at"])
            status.stdout = "UnitFileState=enabled\nActiveState=inactive\n"
            self.assertTrue(net.inspect(self.root).warnings)

    def test_copy_compare_and_redaction(self):
        token = compare.snapshot(self.root)["snapshot"]
        value = compare.decode(token)
        self.assertLess(len(token), 3000)
        self.assertNotIn("private", repr(value))
        self.assertNotIn("SECRET", repr(value))
        with self.assertRaisesRegex(compare.Refused, "идентификатор"):
            compare.compare(self.root, token)
        self.write("var/lib/az-hub/server-id", "11111111-2222-4333-8444-555555555555")
        self.write("etc/az-hub/page.json", json.dumps(dict(base="https://second.example/connect")))
        self.write("etc/wireguard/antizapret.conf", "Address=10.29.1.1/24\nListenPort=4002")
        self.write("etc/wireguard/vpn.conf", "Address=10.29.2.1/24\nListenPort=4000")
        self.routes = '[{"dev":"other","dst":"10.29.2.0/24"}]'
        text = compare.compare(self.root, token)["text"]
        for word in (
            "маршрут другого интерфейса",
            "занят под",
            "пересечение на цели",
            "другой адрес",
            "не проверен",
        ):
            self.assertIn(word, text)
        self.assertNotIn(".example", text)

    def test_expired_and_mismatched_certs_and_primary_awg(self):
        for result, text, label in (
            (0, "", "valid"),
            (2, "certificate has expired", "expired"),
            (2, "hostname mismatch", "mismatch"),
            (1, "SECRET", "invalid"),
        ):
            self.assertEqual(compare.verify_status(SimpleNamespace(returncode=result, stderr=text)), label)
        self.write("etc/amnezia/amneziawg/obfuscation3.env", "AWG_RandomTrailers=on")
        self.write("etc/amnezia/amneziawg/antizapret-awg3.conf", "Address = 10.29.9.1/24\nListenPort = 9876")
        self.assertIn("AWG 3.1 AZ", "\n".join(net.lines(net.inspect(self.root))))
        self.assertEqual(compare.decode(compare.snapshot(self.root)["snapshot"])["awg3"], "3.1")

    def test_invalid_snapshots_cannot_inject_or_operate(self):
        source = compare.collect(self.root)
        variants = [
            dict(source, time=int(time.time()) - 86500),
            dict(source, dns="command"),
            dict(source, node="ADVISORY"),
            dict(source, ports=[["tcp", True]]),
            dict(source, nets={"az": "127.0.0.0/8"}),
            dict(source, url="https://secret"),
            dict(source, hosts={"page": ["dns", "a" * 20, "hidden"]}),
        ]
        with patch.object(compare, "collect", side_effect=AssertionError):
            for token in [
                "AZD1.",
                "secret",
                "a" * 3001,
                True,
                compare.encode(source) + "0",
                *(compare.encode(row) for row in variants),
            ]:
                with self.assertRaises(compare.Refused) as exc:
                    compare.compare(self.root, token)
                self.assertNotIn("secret", str(exc.exception))

    def test_ip_forecast_distinguishes_files_feed_and_proxy(self):
        modes = dict(
            ip={"AWG 3.1 AZ", "VLESS", "MTProxyL", "страница"}, dns={"адрес INCY", "подписка VLESS"}, unknown=set()
        )
        text = "\n".join(addresses.advice(modes, {"AWG 3.1 AZ"}))
        for word in ("обновите группу", "заново импортируйте", "добавьте прокси", "Новая ссылка · страница"):
            self.assertIn(word, text)
        self.assertNotIn("обновите группу", "\n".join(addresses.advice(modes, set())))


class Screens(unittest.TestCase):
    def setUp(self):
        self.lab = guided.Guided()
        self.lab.setUp()
        self.addCleanup(self.lab.doCleanups)
        self.addCleanup(self.lab.tearDown)
        self.root = self.lab.root

    def request(self, op, actor=42, **fields):
        return worker.respond(self.root, guided.encode(op=op, actor=actor, **fields))

    def test_larger_envelope_only_for_snapshot_comparison(self):
        old = compare.collect(self.root)
        old["node"] = "a" * 20
        old["ports"] = [["xhttp", 12340 + n] for n in range(40)]
        token = compare.encode(old)
        self.assertGreater(len(token), worker.MAX_REQUEST)
        self.assertIn("Сравнение VPS", self.request("doctor_compare", snapshot=token)["text"])
        with self.assertRaises(ValueError):
            self.request("doctor_operations", snapshot=token)
        with self.assertRaises(ValueError):
            self.request("doctor_compare", snapshot="X" * worker.MAX_COMPARE)

    def test_scopes_and_recheck(self):
        self.assertIn("DNS", self.request("doctor_network", 43, page=0)["text"])
        for op in ("doctor_operations", "doctor_snapshot", "doctor_compare", "doctor_reserve"):
            with self.assertRaises(PermissionError):
                self.request(op, 43)
            with self.assertRaises(ValueError):
                self.request(op, 42, apply=True)
            with patch.object(guided.components, "manager", side_effect=[[1], [2]]):
                with self.assertRaises(PermissionError):
                    self.request(op, 44, **({"snapshot": "invalid"} if op == "doctor_compare" else {}))
        for bad in (True, -1, "1", 100):
            with self.assertRaises(ValueError):
                self.request("doctor_network", page=bad)
        self.assertEqual(self.request("doctor_compare", snapshot="bad")["error"], "validation")
        for key in (bot.COMPARE, bot.SNAPSHOT, bot.PASTE, bot.OPERATIONS, bot.RESERVE):
            self.assertTrue(guided.fixture.bot.requires_manager(key))

    def test_forecast_uses_only_bound_proxy_and_transport_host_kinds(self):
        bob = next(r for r in self.lab.cards if r["name"] == "bob")
        state = json.loads(self.lab.vless.read_bytes())
        state.update(host="192.0.2.77", port=443, base="https://feed.example.org/private-link", tls_port=4443)
        self.lab.vless.write_text(json.dumps(state))
        self.lab.saved[self.lab.vless] = self.lab.vless.read_bytes()
        self.lab.write(
            "var/lib/az-hub/components/mt-users.json",
            json.dumps(
                {
                    "PRIVATE": dict(client=bob["client_id"], grants=dict(page=dict(host="192.0.2.77"))),
                    "OTHER": dict(client="missing", grants=dict(menu=dict(host="other.example.org"))),
                }
            ),
        )
        text = self.request("ip_change", page=0)["text"]
        self.assertIn("REALITY · IP · XHTTP TLS · домен", text)
        self.assertIn("Заново добавьте прокси", text)
        self.assertEqual(text.count("MTProxyL"), 1)
        for word in ("PRIVATE", "OTHER", ".org", "192.0.2.77", "private-link"):
            self.assertNotIn(word, text)

    def test_resume_private_and_ambiguous_migration(self):
        self.lab.write("var/backups/az-hub/.resume-42.tar.gz", "HIDDEN")
        self.lab.write("var/backups/az-hub/.resume-42.tar.boot", "old")
        self.lab.write("proc/sys/kernel/random/boot_id", "new")
        own = self.request("doctor_operations")
        self.assertIn("Продолжить AZ-Hub", own["text"])
        self.assertTrue(own["resume"])
        self.assertFalse(self.request("doctor_operations", 44)["resume"])
        self.lab.write(ops.RECOVERY, json.dumps(dict(phase="migrate", applying=True, secret="HIDDEN")))
        text = self.request("doctor_operations")["text"]
        self.assertNotIn("Продолжить AZ-Hub", text)
        self.assertFalse(repair.services(self.root)["options"])
        self.assertIn("Не запускайте повторно", text)
        self.assertNotIn(ops.RESUME, text)
        self.assertNotIn("HIDDEN", text)
        self.assertNotIn("Продолжить", self.request("doctor_operations", 44)["text"])
        self.assertIn("Операции", self.lab.fix()["message"])
        self.assertFalse(self.lab.operations)

    def test_reboot_and_busy_lock(self):
        self.lab.write(ops.RECOVERY, json.dumps(dict(phase="reboot", boot="old")))
        self.lab.write("proc/sys/kernel/random/boot_id", "old")
        self.assertIn("ручную перезагрузку", ops.report(self.root)["text"])
        self.lab.write("proc/sys/kernel/random/boot_id", "new")
        self.assertIn(ops.RESUME, ops.report(self.root)["text"])
        with (self.root / "run/az-hub-recover.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertTrue(ops.blocked(self.root))
            self.assertNotIn(ops.RESUME, ops.report(self.root)["text"])

    def test_install_stage_does_not_display_logs_or_allow_a_concurrent_fix(self):
        path = "var/lib/az-hub/components/result.json"
        self.lab.write(path, json.dumps(dict(state="running", message="Устанавливается AmneziaWG 3.1")))
        self.assertIn("AmneziaWG 3.1", ops.report(self.root)["text"])
        self.assertFalse(repair.services(self.root)["options"])
        self.lab.write(path, json.dumps(dict(state="running", message="SECRET")))
        status = SimpleNamespace(returncode=0, stdout="failed")
        with patch.object(net.route, "command", return_value=status):
            report = ops.report(self.root)["text"]
            self.assertIn("Установщик остановлен", report)
            self.assertNotIn("SECRET", report)
            self.assertFalse(ops.blocked(self.root))

    def test_backup_and_calls_locks_hide_recovery_commands(self):
        for rel in ("var/lib/az-hub/components/whatsapp.lock", "run/az-hub-backup.lock"):
            self.lab.write(rel, "")
            with (self.root / rel).open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                self.lab.write("var/lib/az-hub/components/whatsapp-pending.json", "SECRET")
                text = ops.report(self.root)["text"]
                self.assertIn("операция выполняется", text)
                self.assertNotIn("--recover", text)
                self.assertNotIn("SECRET", text)

    def test_interrupted_updates_order_and_no_raw_text(self):
        self.lab.write(ops.UPDATE, '{"step":"tools", "backup":"SECRET"}')
        self.lab.write(ops.AWG, "SECRET")
        self.lab.write(ops.BASE, "SECRET")
        self.lab.write("var/lib/az-hub-base-update/status.json", '{"message":"SECRET"}')
        self.lab.write("var/lib/az-hub/components/whatsapp-pending.json", "SECRET")
        text = ops.report(self.root)["text"]
        self.assertIn("программы и бот", text)
        self.assertIn("Сначала завершите восстановление AWG", text)
        self.assertNotIn("update/recover.py", text)
        self.assertNotIn("SECRET", text)
        self.assertIn("az_calls.py --recover", text)

    def checkpoint(self, active=False):
        plan = repair.preview(self.root, "az")
        before = dict(
            unit=repair.UNITS["az"],
            state="inactive",
            substate="dead",
            enabled=True,
            inactive=[repair.UNITS["az"]],
            digest=plan["digest"],
            timestamp=int(time.time()),
        )
        self.lab.write(repair.BACKUP, json.dumps(before))
        if active:
            before.update(instances=dict(az="b" * 32))
            self.lab.unit.update(InvocationID="b" * 32, ActiveState="active", SubState="running", MainPID="33")
        self.lab.write(repair.PENDING, json.dumps(before))

    def test_confirm_completion_never_restarts_or_stops(self):
        self.checkpoint(True)
        self.assertTrue(self.request("doctor_services")["options"][0]["finish"])
        plan = self.lab.fix()
        self.assertTrue(plan["finish"])
        self.assertIn("экземпляр", plan["text"])
        self.assertIn("Проверка завершена", self.lab.fix(ticket=plan["confirm"])["text"])
        self.assertFalse((self.root / repair.PENDING).exists())
        self.assertTrue((self.root / repair.BACKUP).is_file())
        with self.assertRaises(FileNotFoundError):
            self.lab.fix(ticket=plan["confirm"])
        self.assertFalse(self.lab.operations)

    def test_changed_process_and_broken_checkpoint_stay_blocked(self):
        self.checkpoint(True)
        plan = self.lab.fix()
        self.lab.unit.update(InvocationID="c" * 32)
        self.assertTrue(self.lab.fix(ticket=plan["confirm"]).get("error"))
        self.assertFalse(self.request("doctor_services")["options"])
        self.lab.write(repair.PENDING, '{"unit":"SECRET"}')
        self.assertNotIn("SECRET", self.lab.fix()["message"])
        self.assertTrue((self.root / repair.PENDING).is_file())
        self.assertFalse(self.lab.operations)

    def test_cli_completion_after_return_to_initial_state_and_cancel(self):
        self.checkpoint()
        with patch.object(cli.ui, "approve", return_value=False):
            self.assertIn("Отменено", cli.fix(self.root, "az"))
        self.assertTrue((self.root / repair.PENDING).is_file())
        with patch.object(cli.ui, "approve", return_value=True):
            self.assertIn("Проверка завершена", cli.fix(self.root, "az"))
        self.assertFalse((self.root / repair.PENDING).exists())
        self.assertFalse(self.lab.operations)

    def test_cli_and_bot_snapshot_one_time_input(self):
        token = self.request("doctor_snapshot")["snapshot"]
        out = io.StringIO()
        with (
            patch.object(cli.ui, "choose", side_effect=[7, 8, 1, 2, 0, 9, 11, 0]),
            patch("builtins.input", side_effect=["", "", token, "", "", ""]),
            redirect_stdout(out),
        ):
            cli.menu(self.root)
        for word in ("DNS и конфликты", "AZD1.", "Сравнение VPS", "Операции и восстановление", "Готовность резерва"):
            self.assertIn(word, out.getvalue())

        class State:
            async def clear(self):
                self.data = {}

            async def set_state(self, value):
                self.flow = value

            async def get_data(self):
                return self.data

            async def set_data(self, value):
                self.data = value

        state, show = State(), AsyncMock()
        user = SimpleNamespace(id=42)
        callback = SimpleNamespace(from_user=user, message=SimpleNamespace(chat=user))

        def callbacks(markup):
            values = [button.callback_data for row in markup.inline_keyboard for button in row]
            self.assertTrue(all(0 < len(value.encode()) <= 64 for value in values))
            return values

        async def open_screen(action):
            await guided.fixture.bot._dispatch_callback(callback, state, action)
            return show.await_args.args[1:]

        async def visit():
            self.lab.write("var/backups/az-hub/.resume-42.tar.gz", "HIDDEN")
            self.lab.write("var/backups/az-hub/.resume-42.tar.boot", "old")
            self.lab.write("proc/sys/kernel/random/boot_id", "new")
            _, markup = await open_screen(bot.OPERATIONS)
            self.assertIn("archive:load:resume", callbacks(markup))
            self.lab.write(ops.RECOVERY, '{"phase":"migrate","applying":true}')
            _, markup = await open_screen(bot.OPERATIONS)
            self.assertNotIn("archive:load:resume", callbacks(markup))
            for screen, title in (
                (bot.NETWORK, "DNS и конфликты"),
                (bot.OPERATIONS, "Операции и восстановление"),
                (bot.RESERVE, "Готовность резерва"),
                (bot.COMPARE, "Сравнить два VPS"),
                (bot.SNAPSHOT, "AZD1."),
                (bot.PASTE, "Вставьте строку"),
            ):
                text, markup = await open_screen(screen)
                self.assertIn(title, text)
                self.assertNotIn(token, repr(callbacks(markup)))
            m = SimpleNamespace(from_user=user, chat=user, text=token, answer=AsyncMock())
            await guided.fixture.bot.doctor_input(m, state)
            self.assertIn("Сравнение VPS", m.answer.await_args.args[0])
            self.assertFalse(state.data)
            self.assertNotIn(token, repr(m.answer.await_args))
            await open_screen(bot.PASTE)
            with patch.object(guided.fixture.bot, "manager", return_value=False):
                await guided.fixture.bot.doctor_input(m, state)
                self.assertNotIn("Сравнение VPS", m.answer.await_args.args[0])
            self.assertFalse(state.data)

        def exchange(path, payload, _timeout):
            return worker.respond(self.root, guided.encode(**payload))

        with (
            patch.object(bot.registry_reader, "exchange", side_effect=exchange),
            patch.object(bot.registry_reader, "isolated", return_value=True),
            patch.object(bot.bot_admins, "request_actor", return_value=42),
            patch.object(guided.fixture.bot, "manager", return_value=True),
            patch.object(guided.fixture.bot, "private_admin", return_value=True),
            patch.object(guided.fixture.bot, "show", show),
        ):
            asyncio.run(visit())


if __name__ == "__main__":
    unittest.main()
