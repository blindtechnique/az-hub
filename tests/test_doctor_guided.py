"""Doctor across real registry, IPC, Telegram stub and console. No network or host units."""
import asyncio
from contextlib import redirect_stdout
import io
import ipaddress as ip
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

import test_bot_components as fixture
import az_approval
import az_audit
import az_bot_components as components
import az_bot_doctor as worker
import az_clients as hub
import az_console as ui
import az_console_doctor as cli
import az_diagnosis as doctor
import az_diagnosis_repair as repair
import az_diagnosis_route as route
import az_share
import doctor_guided as bot


def encode(**params):
    return json.dumps(params).encode()


class Guided(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.write(components.BASE / "bot.env", "AWG_BOT_ADMINS=42,43,44\n")
        self.roles = self.write(components.BASE / ".bot-superadmins.json", '{"owner":42,"ids":[44]}')
        self.wg = self.write("etc/wireguard/antizapret.conf", "# Client = alice\n[Peer]\nPublicKey = fixture\n")
        self.vless = self.write("etc/antizapret-vless/state.json",
                                json.dumps(dict(users={"bob": dict(az="a", vpn="b", expires=0)})))
        self.saved = {file: file.read_bytes() for file in (self.wg, self.vless)}
        self.write("etc/wireguard/ips", "10.30.0.0/15,203.0.113.0/24")
        self.write("root/antizapret/setup", "ALTERNATIVE_FAKE_IP=n\nVPN_DNS=1\nANTIZAPRET_WARP=3\n")
        self.write("etc/knot-resolver/proxy.rpz", "*.example.org CNAME .\nexcept.example.org CNAME rpz-passthru.\n")
        self.write("etc/knot-resolver/warp.rpz", "")
        self.vendor = self.write("usr/lib/systemd/system/kresd@.service", "# fixture")
        (self.root / "run").mkdir(exist_ok=True)
        self.cards = hub.request(self.root, "list")["clients"]
        self.inputs = [dict(key=r["id"], ref=r["profiles"][0]["ref"][:20], case="internet", mode="az")
                       for r in self.cards]
        self.fields, self.other = self.inputs
        self.unit = dict(Id="kresd@1.service", LoadState="loaded", ActiveState="inactive", SubState="dead",
                         CanStart="yes", CanStop="yes", UnitFileState="enabled", NeedDaemonReload="no",
                         StateChangeTimestampMonotonic="1", FragmentPath="/usr/lib/systemd/system/kresd@.service")
        self.operations = []
        def systemctl(root, *args):
            self.assertEqual(root, self.root)
            self.assertEqual(args[:2], ("systemctl", "show"))
            self.assertIn(args[-1], repair.SERVICES.values())
            if args[-1] != self.unit["Id"]:
                return SimpleNamespace(returncode=4, stdout=f"Id={args[-1]}\nLoadState=not-found\nActiveState=inactive")
            output = "\n".join(f"{key}={value}" for key, value in self.unit.items())
            return SimpleNamespace(returncode=0, stdout=output)
        self.enterContext(patch.object(repair, "command", side_effect=systemctl))
        self.enterContext(patch.object(repair, "control", side_effect=self.control))
        self.healthy = self.enterContext(patch.object(repair, "dns_ok", side_effect=lambda *_: self.unit["ActiveState"] == "active"))
        self.enterContext(patch.object(repair.time, "sleep"))
        self.enterContext(patch.object(repair, "status", side_effect=lambda r, u: "остановлена" if u == "kresd@1.service" else "работает"))

    def tearDown(self):
        for file, raw in self.saved.items():
            self.assertEqual(raw, file.read_bytes())

    def write(self, name, data):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(data)
        file.chmod(0o600)
        return file

    def control(self, root, item, verb):
        self.assertEqual((root, item), (self.root, "az"))
        self.assertTrue((root / repair.PENDING).is_file())
        self.operations.append(verb)
        if verb == "start":
            self.unit.update(InvocationID="a" * 32, MainPID="100", ActiveState="active", SubState="running")
        elif verb == "stop":
            self.unit.update(InvocationID="", MainPID="0", ActiveState="inactive", SubState="dead")

    def fix(self, actor=42, ticket="", **changes):
        request = dict(actor=actor, op="doctor_fix", confirm=ticket, fix="az")
        return components.broker(self.root, encode(**dict(request, **changes)))

    def test_domain_rules_real_profile_route_and_warp(self):
        fake = ip.IPv4Address("10.30.0.8")
        real = ip.IPv4Address("192.0.2.1")
        def element(root, name, address):
            return real if name == "mapping" else True
        with (patch.object(route, "lookup", return_value=("", [fake])),
              patch.object(route, "element", side_effect=element),
              patch.object(route, "command", return_value=SimpleNamespace(returncode=0, stdout='[{"dev":"warp-antizapret"}]'))):
            text = doctor.diagnosis(self.root, dict(self.other, case="address", target="www.Example.org."))["text"]
        for phrase in ("Fake IP", "10.30.0.0/15", "192.0.2.1", "ведёт в WARP", "обратный трафик"):
            self.assertIn(phrase, text)
        self.assertNotIn("Example.org", text)
        self.assertFalse(route.zone(self.root, "except.example.org", "proxy.rpz"))
        self.assertTrue(route.zone(self.root, "other.example.org", "proxy.rpz"))
        self.assertFalse(route.zone(self.root, "notexample.org", "proxy.rpz"))
        self.assertEqual(route.target("пример.рф"), "xn--e1afmkfd.xn--p1ai")
        with patch.object(route, "lookup", side_effect=AssertionError):
            for addr, expected in (("203.0.113.1", "Через туннель"), ("192.0.2.5", "напрямую"),
                                   ("2001:db8::1", "IPv6")):
                self.assertIn(expected, doctor.diagnosis(self.root, dict(self.other, case="address", target=addr))["text"])
        self.assertEqual(self.operations, [])

    def test_templates_match_installer_and_reject_edits(self):
        import units
        import page_setup
        with patch.object(units, "entry_ports", return_value=[]):
            templates = units.units({})
        self.write("etc/antizapret-vless/server.json", "{}")
        for item, name in (("page", "/run/az-hub-page.sock"), ("feed", "127.0.0.1:18089"), ("vless", "")):
            unit = repair.UNITS[item]
            body = page_setup.SOCKET_UNIT.decode() if item == "page" else templates[unit]
            path = self.write("etc/systemd/system/" + unit, body)
            self.unit.update(Id=unit, FragmentPath="/etc/systemd/system/" + unit)
            if item == "vless":
                dep = repair.SERVICES["xray_dns"]
                self.write("etc/systemd/system/" + dep, templates[dep])
                with patch.dict(self.unit, Id=dep, FragmentPath="/etc/systemd/system/" + dep, UnitFileState="static"):
                    self.assertEqual(repair.stable(self.root, "xray_dns")["sha256"], repair.TEMPLATES["xray_dns"])
                with patch.object(repair, "inspect", side_effect=[self.unit.copy(), dict(
                        self.unit, Id=dep, FragmentPath="/etc/systemd/system/" + dep, UnitFileState="static")]):
                    self.assertEqual(repair.stable(self.root, item)["sha256"], repair.TEMPLATES[item])
            else:
                self.assertEqual(repair.stable(self.root, item)["sha256"], repair.TEMPLATES[item])
            running = dict(ActiveState="active", SubState="listening" if name else "running", Listen=name, MainPID="2")
            self.assertTrue(repair.healthy(self.root, item, running))
            self.assertFalse(repair.healthy(self.root, item, dict(running, Listen="", MainPID="0")))
            path.write_text(body + "# changed\n")
            with self.assertRaises(doctor.Refused):
                repair.stable(self.root, item)

    def test_subscription_checks_exact_grant_and_hwid_without_url(self):
        card, row = doctor.selected(self.root, self.other)
        card["shared"] = True
        row["hwid"] = "bound"
        grant = dict(standalone=True, token="hidden", items=[])
        group = dict(refs=[row["ref"]], share=grant)
        with patch.object(hub, "load", return_value={card["id"]: group}):
            lines, services = doctor.subscription(self.root, card, row, "az")
            self.assertEqual(services, [])
            self.assertIn("нет в выданной", " ".join(lines))
            grant["items"].append(dict(ref=row["ref"], fmt="vless", mode="az", digest="digest", label="test"))
            with (patch.object(az_share, "settings", return_value=("private", "title", {})),
                  patch.object(az_share, "source", return_value=("digest", {"choices": [["", "", "az"]]}, 0))):
                lines, services = doctor.subscription(self.root, card, row, "az")
                self.assertEqual(services, ["page", "feed"])
                self.assertIn("Happ", " ".join(lines))
                self.assertNotIn("hidden", " ".join(lines))
                grant["items"][0]["digest"] = "other"
                lines, services = doctor.subscription(self.root, card, row, "az")
                self.assertEqual(services, [])
                self.assertIn("изменились", " ".join(lines))

    def test_xray_private_dns_pair_is_protected_and_recovered_together(self):
        import units
        with patch.object(units, "entry_ports", return_value=[]):
            templates = units.units({})
        self.write("etc/antizapret-vless/server.json", "{}")
        pair = {}
        for item, policy in (("vless", "enabled"), ("xray_dns", "static")):
            name = repair.SERVICES[item]
            self.write("etc/systemd/system/" + name, templates[name])
            pair[item] = dict(self.unit, Id=name, UnitFileState=policy, FragmentPath="/etc/systemd/system/" + name)
        pair["vless"]["ConsistsOf"] = repair.SERVICES["xray_dns"]
        pair["xray_dns"]["RequiredBy"] = repair.SERVICES["vless"]
        def transition(_root, item, verb):
            self.assertEqual(item, "vless")
            self.operations.append(verb)
            for idx, state in enumerate(pair.values()):
                if verb == "start":
                    state.update(InvocationID=str(idx + 1) * 32, ActiveState="active", SubState="running", MainPID="2")
                else:
                    state.update(ActiveState="inactive", SubState="dead", MainPID="0")
        item = "vless"
        with (patch.object(repair, "inspect", side_effect=lambda r, key: pair[key].copy()),
              patch.object(repair, "control", side_effect=transition), patch.object(repair, "healthy", return_value=False)):
            with patch.dict(pair["xray_dns"], ActiveState="active"):
                with self.assertRaises(doctor.Refused):
                    repair.preview(self.root, item)
            plan = repair.preview(self.root, item)
            self.assertIn("обе службы", plan["text"])
            with self.assertRaisesRegex(doctor.Refused, "Откат подтверждён"):
                repair.apply(self.root, item, plan["digest"], lambda: None)
            self.assertEqual(self.operations, ["start", "stop"])
            self.assertTrue(all(info["ActiveState"] == "inactive" for info in pair.values()))
            self.assertFalse((self.root / repair.PENDING).exists())

    def test_calls_network_coverage_and_dns_discrepancy(self):
        self.write("var/lib/az-hub/components/whatsapp.json",
                   json.dumps(dict(version=1, devices=["vless"], nets=["192.0.2.0/24"])))
        self.assertIn("не подтверждают", doctor.diagnosis(self.root, dict(self.other, case="calls"))["text"])
        with patch.object(route, "lookup", return_value=("", [ip.IPv4Address("192.0.2.2")])):
            text = doctor.diagnosis(self.root, dict(self.other, case="site", target="www.example.org"))["text"]
            self.assertIn("расходится", text)
            self.assertIn("напрямую", text)

    def test_calls_vless_needs_current_engine_and_actual_inputs(self):
        import az_calls
        import az_calls_linux as linux
        saved = dict(devices=["vless"], nets=[])
        config = self.write("etc/antizapret-vless/server.json", json.dumps(dict(inbounds=[
            dict(tag="clients-xhttp", protocol="vless", streamSettings=dict(network="xhttp", security="reality"))
        ])))
        with patch.object(az_calls, "read", return_value=saved), \
                patch.object(route, "profile_routes", return_value=("", [])), \
                patch.object(linux, "properties", return_value={}), patch.object(linux, "running"), \
                patch.object(linux, "config", return_value=config), \
                patch.object(linux, "sha", return_value=linux.HASHES["xray"]) as digest:
            def status():
                return doctor.calls(Path("/"), {}, "az", saved["devices"])[0]
            self.assertTrue(status().endswith("работает · XHTTP REALITY."))
            digest.return_value = "previous"
            self.assertNotIn("работает", status())
            digest.return_value = linux.HASHES["xray"]
            config.write_text("{}")
            self.assertNotIn("работает", status())

    def test_calls_stock_dco_is_not_proof_of_call_processing(self):
        import az_calls
        import az_calls_linux as linux
        saved = dict(devices=["antizapret-udp"], module="ovpn-14.ko", nets=[])
        with patch.object(az_calls, "read", return_value=saved), \
                patch.object(route, "profile_routes", return_value=("", [])), \
                patch.object(linux, "properties", return_value={}), patch.object(linux, "running"), \
                patch.object(linux, "dco_status", return_value=(True, 1)), \
                patch.object(linux, "dco_ready", return_value=False) as ready:
            lines = doctor.calls(Path("/"), {}, "az", saved["devices"])
            ready.assert_called_once_with(saved["module"])
            self.assertIn("модуль звонков DCO не активен", lines[0])
            self.assertIn("DCO включён", lines[1])
            ready.return_value = True
            self.assertIn("компонент звонков работает", doctor.calls(Path("/"), {}, "az", saved["devices"])[0])

    def test_wireguard_and_openvpn_and_missing_route(self):
        raw = b"[Interface]\nPrivateKey = secret\n[Peer]\nAllowedIPs = 192.0.2.0/24,10.30.0.0/15\n"
        with patch.object(az_share, "source", return_value=("hash", raw, 0)):
            text = doctor.diagnosis(self.root, dict(self.fields, case="address", target="192.0.2.6"))["text"]
            self.assertIn("AllowedIPs", text)
            self.assertIn("192.0.2.0/24", text)
            self.assertNotIn("secret", text)
        self.write("etc/openvpn/server/ccd/DEFAULT", 'push "route 10.30.0.0 255.254.0.0"\n')
        with patch.object(az_share, "source", return_value=("hash", b"client\n", 0)):
            _, nets = route.profile_routes(self.root, dict(source="openvpn", name="alice"), "az")
            self.assertEqual(nets, [ip.ip_network("10.30.0.0/15")])
        self.assertIn("неизвестен", doctor.diagnosis(self.root, dict(self.fields, case="address", target="192.0.2.2"))["text"])

    def test_dns_wire_validation(self):
        query = b"AB" + bytes.fromhex("01000001000000000000") + b"\x04test\0\0\1\0\1"
        response = b"AB" + bytes.fromhex("81800001000100000000") + query[12:]
        response += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + b"\x0a\x1e\x00\x02"
        self.assertEqual(route.answer(response, query), ("", [ip.IPv4Address("10.30.0.2")]))
        for data in (response[:-1], b"ZZ" + response[2:], response[:13], response[:2] + b"\x83" + response[3:]):
            with self.assertRaises(ValueError):
                route.answer(data, query)
        self.assertEqual(route.lookup(Path("/"), "192.0.2.1", "example.org")[1], [])

    def test_ip_change_local_files_mixed_address_modes_and_links(self):
        import az_diagnosis_ip as addresses
        self.write("root/antizapret/client/wireguard/antizapret/antizapret-alice.conf",
                   "PrivateKey = PRIVATE\n[Peer]\nEndpoint = 192.0.2.77:1234\n")
        self.write("root/antizapret/client/amneziawg/antizapret/antizapret-alice-am.conf",
                   "[Peer]\nEndpoint = awg.example.org:1234\n")
        self.write("etc/openvpn/easyrsa3/pki/index.txt", "V\t301001000000Z\t\tFF\tunknown\t/CN=carol\n")
        self.write("etc/openvpn/easyrsa3/pki/ca.crt", "local")
        self.write("root/antizapret/client/openvpn/antizapret-udp/antizapret-carol-udp.ovpn",
                   "remote 192.0.2.77 1194 udp\nremote fallback.example.org 1194 udp\n<key>PRIVATE</key>")
        state = json.loads(self.vless.read_bytes())
        state.update(host="192.0.2.77", port=443, base="https://feed.example.org/private-link", tls_port=4443)
        self.vless.write_text(json.dumps(state))
        self.saved[self.vless] = self.vless.read_bytes()
        bob = next(r for r in self.cards if r["name"] == "bob")
        group = dict(refs=[bob["profiles"][0]["ref"]], share=dict(standalone=True, token="secret-link"))
        self.write("etc/az-hub/page.json", '{"base":"https://192.0.2.77/connect"}')
        with (patch.object(hub, "load", return_value={bob["id"]: group}),
              patch("socket.getaddrinfo", side_effect=AssertionError),
              patch("subprocess.run", side_effect=AssertionError)):
            result = worker.respond(self.root, encode(actor=44, op="ip_change", page=0))
        self.assertFalse(result["more"])
        text = result["text"]
        for title in ("alice", "bob", "carol", "IP · WG AZ", "домен · AWG 1.5 AZ", "IP · VLESS, страница",
                      "домен · VLESS, подписка VLESS", "IP · OpenVPN AZ", "домен · OpenVPN AZ",
                      "проверить вручную · OpenVPN VPN", "обновите DNS", "нужна новая ссылка"):
            self.assertIn(title, text)
        for hidden in ("PRIVATE", "192.0.2.77", ".org", "secret-link", "private-link"):
            self.assertNotIn(hidden, text)
        self.assertEqual(self.operations, [])
        self.assertEqual(addresses.endpoints(b"Endpoint = [2001:db8::1]:43", "awg"), {"ip"})
        self.assertEqual(addresses.endpoints(b"Endpoint = host:0", "wg"), {"unknown"})
        row = dict(name="peer", service="antizapret31")
        self.write(hub.STORE.parent / "clients/antizapret31/antizapret31-peer-am.conf",
                   "Endpoint = wg.example.net:5600\n")
        self.assertEqual(addresses.local_file(self.root, row, "awg", "az"), {"dns"})
        row.update(ref="ref", source="awg31/antizapret")
        card = dict(profiles=[row])
        item = dict(ref="ref", fmt="awg", mode="az", file="hidden")
        group = dict(share=dict(items=[item], standalone=True),
                     wg_delivery=dict(ref=dict(apps=[], conf=False, incy=True)))
        self.assertTrue(addresses.page_uses_incy(card, group))
        item["issued_policy"] = dict(apps=["amnezia"], conf=False, incy=False)
        self.assertFalse(addresses.page_uses_incy(card, group))

    def test_ip_change_manager_only_paging_and_cli(self):
        import az_diagnosis_ip as addresses
        for uid in (43, 777):
            with self.assertRaises(PermissionError):
                worker.respond(self.root, encode(actor=uid, op="ip_change", page=0))
        for value in (True, "0", -1, 100000):
            with self.assertRaises(ValueError):
                worker.respond(self.root, encode(actor=42, op="ip_change", page=value))
        with self.assertRaises(ValueError):
            worker.respond(self.root, encode(actor=42, op="ip_change", page=0, apply=True))
        with patch.object(components, "manager", side_effect=[[1], [2]]), self.assertRaises(PermissionError):
            worker.respond(self.root, encode(actor=44, op="ip_change", page=0))
        out = io.StringIO()
        with patch.object(addresses, "PAGE", 1), redirect_stdout(out), patch("builtins.input", side_effect=["4","1","2","","0"]):
            first = worker.respond(self.root, encode(actor=42, op="ip_change", page=0))
            last = worker.respond(self.root, encode(actor=42, op="ip_change", page=1))
            self.assertTrue(first["more"])
            self.assertFalse(last["more"])
            self.assertNotIn("bob", first["text"])
            self.assertNotIn("alice", last["text"])
            cli.menu(self.root)
        self.assertEqual(out.getvalue().count("alice"), 2)
        self.assertIn("bob", out.getvalue())
        self.assertEqual(self.operations, [])

    def test_read_only_ipc_cases_roles_and_bad_input(self):
        self.assertEqual(bot.CASES, doctor.CASES)
        choices = worker.respond(self.root, encode(actor=43, op="doctor_profiles", key=self.other["key"]))
        self.assertEqual([o["mode"] for o in choices["options"]], ["az", "vpn"])
        for case in doctor.CASES:
            data = dict(self.fields, actor=43, op="diagnose", case=case)
            if case in ("address", "site"):
                data.update(target="example.org")
            result = worker.respond(self.root, encode(**data))
            self.assertIn(doctor.CASES[case], result["text"])
            self.assertNotIn("fix", result)
            self.assertNotIn("options", result)
            if case != "subscription":
                self.assertIn("DNS AntiZapret · остановлена", result["text"])
        data = dict(self.fields, actor=43, op="diagnose", case="site")
        for value in ("https://example.org/token", "a@b.c", "-f", "127.1", "x.y:22", "1.1.1.1%eth0",
                      "a\nb.example", "a" * 64 + ".com", None):
            result = worker.respond(self.root, encode(**data, target=value))
            self.assertEqual(result["error"], "validation")
        for wrong in (dict(mode="vpn"), dict(ref=self.other["ref"]), dict(key="bad")):
            res = worker.respond(self.root, encode(**dict(data, target="example.org", **wrong)))
            self.assertEqual(res["error"], "validation")
        with self.assertRaises(PermissionError):
            worker.respond(self.root, encode(op="doctor_profiles", actor=999, key=self.fields["key"]))
        with self.assertRaises(ValueError):
            worker.respond(self.root, encode(**data, target="example.org", fix="az"))
        with patch.object(worker, "grant", side_effect=[[1], [2]]), self.assertRaises(PermissionError):
            worker.respond(self.root, encode(op="doctor_profiles", actor=43, key=self.fields["key"]))
        self.assertFalse((self.root / repair.STORE).exists())
        self.assertFalse(self.operations)

    def test_profile_reports_keep_rights_warnings_separate_from_server_repairs(self):
        import az_access
        key = self.fields["key"]
        ref = self.cards[0]["profiles"][0]["ref"]
        other = self.cards[1]["profiles"][0]["ref"]
        path = self.root / hub.STORE
        groups = {key: dict(refs=[ref], description="", public=[],
                            access=dict(paused=False, until=253402300799, disabled_modes=["vpn"])),
                  self.other["key"]: dict(refs=[other, hub.fingerprint("awg2/vpn", "legacy")],
                                          description="", public=[], access=dict(paused=True, until=0))}
        hub.save(path, groups)
        self.write("etc/antizapret-vless/server.json", '{"inbounds":[{"settings":{"clients":[]}}]}')
        state = json.loads(self.vless.read_bytes())
        state["users"]["bob"]["hub_access"] = groups[self.other["key"]]["access"]
        self.vless.write_text(json.dumps(state))
        self.saved[self.vless] = self.vless.read_bytes()
        self.saved[path] = path.read_bytes()
        self.assertIn("прав на сервере не подтверждено", doctor.diagnosis(self.root, self.fields)["text"])
        offer = self.fix()
        az_access.sync(self.root, lambda *a, **kw: "")
        self.assertNotIn("прав на сервере не подтверждено", doctor.diagnosis(self.root, self.fields)["text"])
        self.assertIn("Доступ приостановлен", doctor.diagnosis(self.root, self.other)["text"])
        self.assertIn("без записи на сервере", doctor.diagnosis(self.root, self.other)["text"])
        self.assertIn("DNS отвечает", self.fix(ticket=offer["confirm"])["text"])
        self.assertEqual(self.operations, ["start"])

    def test_telegram_ipc_approval_role_and_replay(self):
        for user in (43, 99):
            with self.assertRaises(PermissionError):
                self.fix(user)
        for changes in (self.fields, dict(fix="sshd.service"), dict(fix="xray_dns"), dict(fix=[]),
                        dict(target="test"), dict(unit="other"), dict(mode="both")):
            with self.assertRaises(ValueError):
                self.fix(**changes)
        self.assertEqual(self.fix(fix="page")["error"], "validation")
        offer = self.fix(44)
        self.roles.write_text('{"owner":42,"ids":[]}')
        with self.assertRaises(PermissionError):
            self.fix(44, offer["confirm"])
        az_approval.configure(self.root, "components:on")
        expired = self.fix()
        with patch("az_bot_limits.time.monotonic", return_value=10**12):
            denied = self.fix(ticket=expired["confirm"])
        self.assertEqual(denied["error"], "validation")
        self.assertIn("истекло", denied["message"])
        self.assertNotIn(expired["confirm"], denied["message"])
        p = self.fix()
        denied = self.fix(ticket=p["confirm"])
        self.assertEqual(denied["error"], "validation")
        self.assertIn("подтверждение в консоли", denied["message"])
        self.assertNotIn(p["approval"], denied["message"])
        with self.assertRaises(ValueError):
            self.fix(ticket=p["confirm"], fix="vpn")
        self.assertFalse(self.operations)
        with patch("builtins.input", return_value=p["approval"]), redirect_stdout(io.StringIO()):
            az_approval.cli(self.root, p["approval"])
        self.assertIn("DNS отвечает", self.fix(ticket=p["confirm"])["text"])
        self.assertEqual(self.operations, ["start"])
        with self.assertRaises(OSError):
            self.fix(ticket=p["confirm"])
        self.assertEqual((self.root / repair.BACKUP).stat().st_mode & 0o777, 0o600)
        self.assertFalse((self.root / repair.PENDING).exists())

    def test_only_exact_stock_knot_override_and_fresh_plan(self):
        path = self.write(repair.KNOT_OVERRIDE.lstrip("/"),
                          "[Unit]\nBefore=antizapret.service\n\n[Service]\n"
                          "LimitNPROC=infinity\nTasksMax=infinity\nLimitNOFILE=infinity")
        data = path.read_bytes()
        self.unit["DropInPaths"] = repair.KNOT_OVERRIDE
        plan = self.fix()
        path.write_bytes(data+b"\nExecStartPost=/bin/false\n")
        self.assertEqual(self.fix(ticket=plan["confirm"])["error"], "validation")
        self.assertEqual(self.fix()["error"], "validation")
        path.write_bytes(data)
        path.chmod(0o666)
        self.assertEqual(self.fix()["error"], "validation")
        path.chmod(0o644)
        with patch.dict(self.unit, DropInPaths=repair.KNOT_OVERRIDE+" /etc/another.conf"):
            self.assertEqual(self.fix()["error"], "validation")
        copy = path.with_suffix(".copy")
        path.rename(copy)
        path.symlink_to(copy)
        self.assertEqual(self.fix()["error"], "validation")
        path.unlink()
        copy.rename(path)
        self.assertFalse(self.operations)
        self.assertIn("DNS отвечает", self.fix(ticket=self.fix()["confirm"])["text"])
        self.assertEqual(self.operations, ["start"])

    def test_forwarding_probe_is_bounded_and_optional(self):
        f = self.write("proc/sys/net/ipv4/ip_forward", "0\n")
        original = route.small
        def bounded(path, limit=4194304):
            if path == f:
                self.assertLessEqual(limit, 64)
            return original(path, limit)
        with patch.object(route, "small", side_effect=bounded):
            self.assertIn("Пересылка IPv4 на сервере выключена", doctor.read(self.root, dict(self.fields, op="diagnose"))["text"])
        def denied(path, *args):
            if path == f:
                raise OSError(12, "simulated procfs error")
            return original(path, *args)
        with patch.object(route, "small", side_effect=denied):
            self.assertIn("Не удалось проверить пересылку IPv4", doctor.read(self.root, dict(self.fields, op="diagnose"))["text"])

    def test_stale_changed_file_and_protected_units(self):
        for prop, value in (("ActiveState", "active"), ("UnitFileState", "disabled"), ("DropInPaths", "/etc/unsafe"),
                            ("NeedDaemonReload", "yes"), ("Job", "23"), ("FragmentPath", "/tmp/file")):
            with patch.dict(self.unit, {prop: value}):
                self.assertEqual(self.fix()["error"], "validation")
        stamp = self.fix()["confirm"]
        self.vendor.write_text("# changed")
        self.assertEqual(self.fix(ticket=stamp)["error"], "validation")
        stamp = self.fix()["confirm"]
        self.unit["StateChangeTimestampMonotonic"] = "2"
        self.assertEqual(self.fix(ticket=stamp)["error"], "validation")
        stamp = self.fix()["confirm"]
        self.assertFalse(self.operations)
        self.wg.write_text("# removed")
        try:
            self.assertIn("DNS отвечает", self.fix(ticket=stamp)["text"])
        finally:
            self.wg.write_bytes(self.saved[self.wg])
        self.assertEqual(self.operations, ["start"])

    def test_reload_hint_once_and_recheck_before_confirmation(self):
        ticket = self.fix()["confirm"]
        with patch.dict(self.unit, NeedDaemonReload="yes"):
            result = self.fix(ticket=ticket)
            self.assertEqual(result["error"], "validation")
            self.assertIn("systemctl daemon-reload", result["message"])
            with patch.object(ui, "choose", return_value=0) as menu:
                cli.services(self.root)
            self.assertEqual(menu.call_args.args[1], ["Проверить ещё раз"])
            self.assertIn("systemctl daemon-reload", menu.call_args.args[2])

        def info(root, item):
            if item == "az":
                return self.unit.copy()
            return dict(self.unit, Id=repair.SERVICES[item], NeedDaemonReload="yes",
                        ActiveState="active" if item == "page" else "inactive",
                        SubState="listening", Listen="/run/az-hub-page.sock")
        with patch.object(repair, "properties", side_effect=info):
            report = repair.services(self.root)
            self.assertEqual([o["fix"] for o in report["options"]], ["az"])
            self.assertIn("Страница подключения · работает · настройки изменились", report["text"])
            self.assertEqual(report["text"].count("systemctl daemon-reload"), 1)
            self.assertNotIn("сторонних переопределений", report["text"])
        self.assertFalse(self.operations)
        self.assertFalse((self.root / repair.PENDING).exists())

    def test_xray_timer_is_read_only_and_wait_requires_active_sync(self):
        xray = dict(self.unit, Id=repair.UNITS["vless"], UnitFileState="disabled")
        timer = dict(Id="az-vless-sync.timer", LoadState="loaded", ActiveState="active",
                     Triggers="az-vless-sync.service", NeedDaemonReload="no")

        def info(root, item):
            if item == "vless":
                return xray.copy()
            if item == "xray_dns":
                return dict(LoadState="loaded", ActiveState="active", SubState="running", MainPID="2")
            return dict(LoadState="not-found", ActiveState="inactive")

        def show(root, tool, verb, fields, name):
            self.assertEqual((tool, verb, name), ("systemctl", "show", "az-vless-sync.timer"))
            self.assertIn("Triggers", fields)
            return SimpleNamespace(returncode=4 if timer["LoadState"] == "not-found" else 0,
                                   stdout="\n".join(f"{k}={v}" for k, v in timer.items()))

        with patch.object(repair, "properties", side_effect=info), patch.object(repair, "command", side_effect=show):
            report = worker.respond(self.root, encode(op="doctor_services", actor=42))
            self.assertFalse(report["options"])
            self.assertIn("таймер az-vless-sync.timer", report["text"])
            self.assertIn("Подождите 15 секунд", report["text"])
            with patch.object(ui, "choose", return_value=0) as menu:
                cli.services(self.root)
            self.assertEqual(menu.call_args.args[2], report["text"])
            self.assertIn("az-vless-sync.timer", self.fix(fix="vless")["message"])
            with self.assertRaises(ValueError):
                self.fix(fix="az-vless-sync.timer")
            with patch.dict(xray, ActiveState="active", SubState="running", MainPID="1"):
                text = repair.services(self.root)["text"]
                self.assertIn("Xray · работает", text)
                self.assertIn("таймер az-vless-sync.timer", text)
                self.assertNotIn("Подождите", text)
            for changes, phrase in ((dict(ActiveState="inactive"), "не активен"),
                                    (dict(LoadState="not-found"), "не найден"),
                                    (dict(Triggers="private.service"), "не подтверждён"),
                                    (dict(NeedDaemonReload="yes"), "systemctl daemon-reload"),
                                    (dict(Id="private.timer"), "Не удалось проверить")):
                with self.subTest(changes=changes), patch.dict(timer, changes):
                    report = repair.services(self.root)
                    self.assertIn(phrase, report["text"])
                    self.assertNotIn("private", report["text"])
                    self.assertNotIn("Подождите", report["text"])
                    self.assertFalse(report["options"])
        self.assertFalse(self.operations)

    def test_unhealthy_rolls_back_only_own_instance(self):
        self.healthy.side_effect = None
        self.healthy.return_value = False
        offer = self.fix()
        self.assertIn("Откат подтверждён", self.fix(ticket=offer["confirm"])["message"])
        self.assertEqual(self.operations, ["start", "stop"])
        self.assertFalse((self.root / repair.PENDING).exists())
        self.operations.clear()
        def replace(*_):
            self.unit["InvocationID"] = "other"
            return False
        with patch.object(repair, "healthy", side_effect=replace):
            self.assertIn("не подтверждён", self.fix(ticket=self.fix()["confirm"])["message"])
        self.assertEqual(self.operations, ["start"])
        self.assertTrue((self.root / repair.PENDING).exists())
        with self.assertRaisesRegex(doctor.Refused, "не подтверждён"):
            repair.stable(self.root, "az")
        blocked = repair.services(self.root)
        self.assertEqual(blocked["text"].count(repair.RECOVER), 1)
        self.assertFalse(blocked["options"])

    def test_limits_and_revoked_permission_rollback(self):
        row = dict(source="wg/antizapret")
        for block in (dict(access={"paused": True}), dict(access={"until": 1}),
                      dict(budget={"exhausted": True}), dict(access={"disabled_modes": ["az"]})):
            self.assertTrue(doctor.access_problem(block, row, "az"))
        item = "az"
        plan = repair.preview(self.root, item)
        with self.assertRaisesRegex(doctor.Refused, "Откат подтверждён"):
            repair.apply(self.root, item, plan["digest"], Mock(side_effect=[None, None, None, PermissionError()]))
        self.assertEqual(self.operations, ["start", "stop"])

    def test_page_start_without_cards_and_refuse_external_start(self):
        import page_setup
        unit = repair.UNITS["page"]
        path = self.write("etc/systemd/system/" + unit, page_setup.SOCKET_UNIT.decode())
        self.saved[path] = path.read_bytes()
        self.unit.update(Id=unit, FragmentPath="/etc/systemd/system/" + unit)
        self.wg.write_text("# no peers")
        self.vless.write_text('{"users":{}}')
        self.saved.update({file: file.read_bytes() for file in (self.wg, self.vless)})
        self.assertFalse(hub.request(self.root, "list")["clients"])
        original = self.unit.copy()
        running = dict(ActiveState="active", SubState="listening", InvocationID="f" * 32,
                       Listen="/run/az-hub-page.sock (Stream)")

        def start(root, item, verb):
            self.assertEqual((root, item, verb), (self.root, "page", "start"))
            self.unit.update(running)
        with patch.object(repair, "control", side_effect=start) as control:
            read = lambda: worker.respond(self.root, encode(op="doctor_services", actor=42))
            self.assertEqual([o["fix"] for o in read()["options"]], ["page"])
            ticket = self.fix(fix="page")["confirm"]
            self.unit.update(running)
            self.assertEqual(self.fix(ticket=ticket, fix="page")["error"], "validation")
            control.assert_not_called()
            self.unit = original
            offer = self.fix(fix="page")
            self.assertIn(unit, offer["text"])
            self.assertIn("сокет слушает", self.fix(ticket=offer["confirm"], fix="page")["text"])
            control.assert_called_once()
            self.assertIn("Страница подключения · работает", read()["text"])
            self.assertFalse(read()["options"])
            self.assertFalse((self.root / repair.PENDING).exists())

    def test_services_independent_of_registry_and_no_raw_systemd_output(self):
        def read(actor=43, **extra):
            return worker.respond(self.root, encode(op="doctor_services", actor=actor, **extra))

        with self.assertRaises(PermissionError):
            read(999)
        with self.assertRaises(ValueError):
            read(key=self.fields["key"])
        with self.assertRaises(ValueError):
            read(fix="az")
        with patch.object(worker, "grant", side_effect=[[1], [2]]), self.assertRaises(PermissionError):
            read()
        # Two eligible units, no page, active Xray with a broken dependency and a
        # unit whose details must not leak into Telegram.
        def info(root, item):
            if item == "feed":
                raise OSError("private")
            if item == "page":
                return dict(LoadState="not-found", ActiveState="inactive")
            if item in ("vless", "xray_dns"):
                return dict(LoadState="loaded", ActiveState="active", SubState="running",
                            MainPID="3" if item == "vless" else "0")
            return dict(self.unit, Id=repair.UNITS[item])
        with (patch.object(repair, "properties", side_effect=info),
              patch.object(hub, "request", side_effect=AssertionError),
              patch.object(hub, "load", side_effect=AssertionError)):
            result = read()
            self.assertEqual([o["fix"] for o in result["options"]], ["az", "vpn"])
            self.assertIn("не установлена", result["text"])
            self.assertIn("локальный DNS Xray", result["text"])
            self.assertNotIn("private", result["text"])
            with patch.dict(self.unit, UnitFileState="disabled"):
                self.assertFalse(read()["options"])
            with patch.object(route, "settings", return_value={"VPN_DNS": "2"}):
                self.assertEqual([o["fix"] for o in read()["options"]], ["az"])
                self.assertEqual(self.fix(fix="vpn")["error"], "validation")
        self.assertFalse(self.operations)
        self.assertFalse((self.root / repair.STORE).exists())

    def test_reboot_reports_require_current_admin_and_no_client_or_kernel(self):
        for op in ("doctor_reboot", "doctor_calls", "doctor_load"):
            with self.assertRaises(PermissionError):
                worker.respond(self.root, encode(op=op, actor=999))
            for extra in (dict(key="alice"), dict(kernel="7.0.0-56-generic"), dict(confirm=True)):
                with self.assertRaises(ValueError):
                    worker.respond(self.root, encode(op=op, actor=43, **extra))
            with patch.object(worker, "grant", side_effect=[1, 2]):
                with self.assertRaises(PermissionError):
                    worker.respond(self.root, encode(op=op, actor=43))
        with (patch.object(ui, "choose", side_effect=[5, 6, 10, 0]),
              patch.object(doctor, "read", return_value={"text": "OK"}) as read,
              patch("builtins.input", side_effect=["2", "1", "", "", ""]),
              patch.object(hub, "request", side_effect=AssertionError), redirect_stdout(io.StringIO())):
            cli.menu(self.root)
        self.assertEqual([c.args[1]["op"] for c in read.call_args_list],
                         ["doctor_reboot", "doctor_calls", "doctor_calls", "doctor_calls", "doctor_load"])
        self.assertFalse(self.operations)

    def test_console_preview_cancel_confirm_and_cli_compatibility(self):
        with (patch.object(hub, "request", side_effect=AssertionError),
              patch.object(ui, "choose", side_effect=[2, 1, 1, 1, 0, 0]) as menus,
              patch.object(ui, "approve", side_effect=[False, True]) as approve,
              patch("builtins.input", return_value=""), redirect_stdout(io.StringIO()) as out):
            cli.menu(self.root)
        self.assertEqual(menus.call_args_list[0].args[1][1], "Службы сервера")
        self.assertIn("остановлена", menus.call_args_list[1].args[2])
        self.assertIn("работает", menus.call_args_list[3].args[2])
        self.assertEqual(menus.call_args_list[3].args[1], ["Проверить ещё раз"])
        self.assertEqual(approve.call_count, 2)
        self.assertIn("Отменено", out.getvalue())
        self.assertIn("DNS отвечает", out.getvalue())
        self.assertEqual(self.operations, ["start"])
        self.assert_service_audit(0)

        with (patch.object(ui, "choose", side_effect=[3, 4, 1, 1, 0, 0, 0, 1, 0]),
              patch.object(ui, "approve", side_effect=AssertionError),
              patch.object(cli.subprocess, "run") as legacy, patch("builtins.input", return_value=""),
              redirect_stdout(io.StringIO()) as out):
            cli.menu(self.root)
        self.assertIn("alice", out.getvalue())
        legacy.assert_called_once_with([self.root / "usr/local/bin/awg-doctor"], check=True)
        self.assertEqual(self.operations, ["start"])

    def assert_service_audit(self, actor):
        rows = az_audit.page(self.root, 0)["rows"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][1:4], [actor, az_audit.LABELS["doctor_fix"], repair.UNITS["az"]])
        for card in self.cards:
            self.assertFalse(az_audit.page(self.root, 0, card["id"])["rows"])
        for unit in repair.UNITS.values():
            self.assertEqual(az_audit.safe_target("doctor_fix", unit), unit)
        self.assertFalse(az_audit.safe_target("doctor_fix", "something-private"))

    def test_telegram_screens_ipc_no_address_storage_and_same_message(self):
        class State:
            data = {}
            async def clear(self):
                self.data = {}
            async def set_state(self, value):
                self.flow = value
            async def get_data(self):
                return self.data
            async def set_data(self, data):
                self.data = data

        def exchange(path, payload, _timeout):
            if path == bot.SOCKET:
                return worker.respond(self.root, encode(**payload))
            self.assertEqual(path, bot.registry_reader.COMPONENT_SOCKET)
            return components.broker(self.root, encode(**payload))

        actor = SimpleNamespace(id=42)
        callback = SimpleNamespace(from_user=actor, message=SimpleNamespace(chat=actor))
        state = State()
        show = AsyncMock()
        async def open_screen(action):
            await fixture.bot._dispatch_callback(callback, state, action)
            return show.await_args.args[1:]
        def button(markup, pattern):
            return next(button.callback_data for row in markup.inline_keyboard for button in row if pattern in button.text)

        async def visit():
            with patch.object(fixture.bot, "has_client_menu", return_value=False):
                self.assertEqual(button(fixture.bot.main_menu(42), "Диагностика"), bot.HOME)
            _, home = await open_screen(bot.HOME)
            self.assertEqual(home.inline_keyboard[0][0].callback_data, "doctor:run")
            self.assertFalse(fixture.bot.requires_manager(bot.SERVICES))
            self.assertEqual(button(home, "Готовность к перезагрузке"), bot.REBOOT)
            self.assertEqual(button(home, "Звонки WhatsApp"), bot.CALLS)
            with (patch.object(hub, "request", side_effect=AssertionError),
                  patch.object(bot.registry_reader, "snapshot", side_effect=AssertionError)):
                title, markup = await open_screen(button(home, "Нагрузка сервера"))
                self.assertIn("Нагрузка сервера", title)
                self.assertEqual(button(markup, "Проверить ещё раз"), bot.LOAD)
                self.assertEqual(button(markup, "Назад"), bot.HOME)
                for entry, other in ((bot.REBOOT, bot.CALLS), (bot.CALLS, bot.REBOOT)):
                    self.assertFalse(fixture.bot.requires_manager(entry))
                    title, markup = await open_screen(entry)
                    self.assertIn("установленном сервере", title)
                    self.assertEqual(button(markup, "Проверить ещё раз"), entry)
                    self.assertEqual(button(markup, "Назад"), bot.HOME)
                    self.assertEqual(button(markup, bot.SYSTEM_REPORTS[other][0]), other)
                    self.assertFalse(state.data)
            self.assertEqual(button(home, "Службы сервера"), bot.SERVICES)
            with (patch.object(bot.registry_reader, "snapshot", side_effect=AssertionError),
                  patch.object(hub, "request", side_effect=AssertionError)):
                with patch.dict(self.unit, NeedDaemonReload="yes"):
                    title, markup = await open_screen(bot.SERVICES)
                    self.assertIn("systemctl daemon-reload", title)
                    self.assertEqual(button(markup, "Проверить ещё раз"), bot.SERVICES)
                    self.assertFalse(any("План запуска" in b.text for r in markup.inline_keyboard for b in r))
                title, services = await open_screen("dx:begin:repair")
                self.assertIn("DNS AntiZapret · остановлена", title)
                self.assertNotIn("alice", title)
                self.assertNotIn("клиент", title)
                preview = button(services, "План запуска")
                self.assertTrue(fixture.bot.requires_manager(preview))
                text, confirm = await open_screen(preview)
                self.assertIn("2 минуты", text)
                old = button(confirm, "Подтвердить")
                self.assertTrue(fixture.bot.requires_manager(old))
                self.assertEqual(button(confirm, "Отмена"), bot.SERVICES)
                await open_screen(button(confirm, "Отмена"))
                self.assertIn("устарел", (await open_screen(old))[0])
                self.assertFalse(self.operations)
            ip_callback = button(home, "Смена IP сервера")
            self.assertIn("alice", (await open_screen(ip_callback))[0])
            with patch.object(fixture.bot, "manager", return_value=False):
                _, restricted = await open_screen(bot.HOME)
                title, status = await open_screen(button(restricted, "Службы сервера"))
                self.assertIn("остановлена", title)
                self.assertFalse(any("План запуска" in b.text for r in status.inline_keyboard for b in r))
                self.assertFalse(any("Смена IP" in b.text for r in restricted.inline_keyboard for b in r))
                self.assertNotIn("alice", (await open_screen(ip_callback))[0])
            _, cases = await open_screen(button(home, "Проверить подключение"))
            _, clients = await open_screen(button(cases, "интернета"))
            _, options = await open_screen(button(clients, "alice"))
            text, markup = await open_screen(button(options, "AntiZapret"))
            self.assertIn("остановлена", text)
            self.assertEqual(len(markup.inline_keyboard), 1)
            self.assertIn("Назад", markup.inline_keyboard[0][0].text)
            self.assertIn("устарел", (await open_screen(preview))[0])
            self.assertFalse(self.operations)
            _, clients = await open_screen(button(cases, "Куда"))
            self.assertEqual(button(clients, "Назад"), bot.WHY)
            _, options = await open_screen(button(clients, "alice"))
            await open_screen(button(options, "AntiZapret"))
            message = SimpleNamespace(from_user=actor, chat=actor, text="example.org", answer=AsyncMock())
            await fixture.bot.doctor_input(message, state)
            message.answer.assert_awaited_once()
            edit = message.answer.return_value.edit_text
            edit.assert_awaited_once()
            markup = edit.await_args.kwargs["reply_markup"]
            self.assertNotIn(message.text, repr(state.data))
            self.assertEqual(len(markup.inline_keyboard), 1)
            self.assertIn("Назад", markup.inline_keyboard[0][0].text)
            _, services = await open_screen(bot.SERVICES)
            self.assertEqual(button(services, "Назад"), bot.HOME)
            _, confirm = await open_screen(button(services, "План запуска"))
            ticket = (self.root / "run/az-hub/components/42").read_text()
            for value in (message.text, self.fields["key"], self.fields["ref"], "alice"):
                self.assertNotIn(value, ticket)
                self.assertNotIn(value, repr(state.data))
            run = button(confirm, "Подтвердить")
            show.reset_mock()
            self.assertIn("DNS отвечает", (await open_screen(run))[0])
            self.assertEqual(show.await_count, 2)
            self.assertTrue(all(call.args[0] is callback for call in show.await_args_list))
            self.assertEqual(button(show.await_args.args[2], "Назад"), bot.SERVICES)
            await open_screen(run)
            self.assertEqual(self.operations, ["start"])
            self.assert_service_audit(42)
            _, overview = await open_screen(bot.SERVICES)
            self.assertFalse(any("План запуска" in b.text for r in overview.inline_keyboard for b in r))

        with (patch.object(bot.registry_reader, "exchange", side_effect=exchange),
              patch.object(bot.registry_reader, "isolated", return_value=True),
              patch.object(bot.registry_reader, "snapshot", AsyncMock(return_value=dict(clients=self.cards))),
              patch.object(bot.bot_admins, "request_actor", return_value=42),
              patch.object(fixture.bot, "manager", return_value=True),
              patch.object(fixture.bot, "private_admin", return_value=True),
              patch.object(fixture.bot, "show", show)):
            asyncio.run(visit())


if __name__ == "__main__":
    unittest.main()
