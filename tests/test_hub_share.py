"""Disposable credentials only. Exercise the same registry used by the bot and CLI."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay/bin"))
import az_clients as hub
import az_guide
import az_share as share


def ssl(*args, data=b""):
    return subprocess.run(["openssl", *map(str, args)], input=data, check=True, capture_output=True).stdout


def publish_vless_access(root):
    """Simulate the worker catching up with a card after a new VLESS attachment."""
    import manage
    directory = root / "etc/antizapret-vless"
    config = json.loads((directory / "state.json").read_bytes())
    manage.project_access(config, root / hub.STORE)
    feed = manage.build(config, [config["fake"]], None, verify=False)[manage.FEED]
    (directory / "state.json").write_text(json.dumps(config))
    (directory / "feed.json").write_bytes(feed)


class Grants(unittest.TestCase):
    def put(self, path, content):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf8")
        return p

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.put("etc/antizapret-vless/state.json",json.dumps(dict(base="https://example.org/az",users={})))
        self.put("etc/antizapret-vless/feed.json","{}")
        der = ssl("genpkey","-algorithm","X25519","-outform","DER")
        public = ssl("pkey","-inform","DER","-pubout","-outform","DER",data=der)
        self.pub = base64.b64encode(public[-32:]).decode()
        self.raw = ("[Interface]\nPrivateKey = "+base64.b64encode(der[-32:]).decode()+
                    "\n[Peer]\nAllowedIPs = 10.29.0.0/16\n")
        self.server = self.put("etc/wireguard/antizapret.conf","# Client = alex\n[Peer]\nPublicKey = "+self.pub+"\n")
        self.wg = self.put("root/antizapret/client/wireguard/antizapret/antizapret-alex-(host)-wg.conf",self.raw)
        self.id = self.cards()[0]["id"]

    def cards(self):
        return hub.request(self.root,"list")["clients"]

    def call(self,op,arg="",confirm=""):
        return hub.request(self.root,op,self.id,arg,confirm)

    def apply(self,op,arg=""):
        return self.call(op,arg,self.call(op,arg)["confirm"])

    def issue(self,keys=None):
        return self.apply("share",keys or ",".join(self.call("options")["options"]))["url"].split("/")[-1]

    def get(self,token):
        return share.resolve(self.root,token)

    def page(self,token):
        return json.loads(self.get(token)[1])

    def test_permission_lost_before_reusing_previous_address(self):
        from unittest.mock import Mock
        token = self.issue()
        args = "card"
        old = self.page(token)
        path = self.root / hub.STORE
        saved = {p: p.read_bytes() for p in (path, self.wg, self.server)}
        preview = self.call("share-keep", args)
        check = Mock(side_effect=[None, PermissionError("revoked")])
        with self.assertRaisesRegex(PermissionError, "revoked"):
            hub.request(self.root, "share-keep", self.id, args, preview["confirm"], authorize=check)
        self.assertEqual(check.call_count, 2)
        self.assertEqual(self.page(token), old)
        self.assertEqual(saved, {p: p.read_bytes() for p in saved})

    def test_reconciled_neighbour_preserves_existing_limited_grant_and_config(self):
        import az_access
        self.apply("access", "7")
        self.apply("access", "mode-vpn-off")
        token = self.issue()
        before = self.page(token)
        path = self.root / hub.STORE
        groups = hub.load(path)
        old = hub.fingerprint("awg31/vpn", "absent")
        groups[old[:20]] = dict(refs=[old], description="", public=[],
                                access=dict(paused=True, until=0))
        hub.save(path, groups)
        saved = {p: p.read_bytes() for p in (path, self.wg, self.server)}
        result = az_access.sync(self.root, lambda *a, **k: "")
        self.assertEqual(result["missing_cards"], [old[:20]])
        self.assertIn("access_checked", self.call("show"))
        self.assertEqual(self.page(token), before)
        self.assertEqual({p: p.read_bytes() for p in saved}, saved)

    def test_pending_proxy_does_not_hide_vpn_summary_or_prevent_revocation(self):
        self.issue()
        options = self.call("options")
        self.put("var/lib/az-hub/components/mt-users.pending", "{}")
        pending = self.call("options")
        self.assertTrue(pending["proxy_unavailable"])
        self.assertEqual(pending["summary"], options["summary"])
        self.assertNotEqual(pending["selection_revision"], options["selection_revision"])
        with self.assertRaises(ValueError):
            self.call("share", "card")
        self.assertTrue(self.apply("unshare")["saved"])

    def test_equal_legacy_selection_needs_explicit_card_sync_and_proxy_review(self):
        old = self.issue()
        with patch.object(share, "proxy_rights", return_value=(True, False, "first")):
            options = self.call("options")
            self.assertTrue(options["needs_sync"])
            self.assertNotIn("Прокси для Telegram", options["summary"])
            plan = self.call("share", "card")
            self.assertIn("Прокси для Telegram", plan["summary"])
        with patch.object(share, "proxy_rights", return_value=(True, False, "changed")):
            with self.assertRaises(ValueError):
                self.call("share-keep", "card", plan["keep_confirm"])
            self.assertFalse(self.call("options")["follows_card"])
            self.assertTrue(self.apply("share-keep", "card")["url"].endswith(old))
        with patch.object(share, "proxy_rights", return_value=(True, True, "changed")):
            options = self.call("options")
            self.assertEqual(options["hidden"], 0)
            self.assertFalse(options["needs_sync"])
            self.assertIn("Прокси для Telegram", options["summary"])

    def test_page_only_cli_confirms_share_and_records_audit(self):
        import sqlite3
        from contextlib import closing
        with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1] / "vless"), *sys.path]):
            import page_setup
        tools = self.root / "opt/antizapret-awg"
        tools.mkdir(parents=True, exist_ok=True)
        for path, (data, _) in page_setup.files({"managed": False}).items():
            if path.parent == page_setup.TOOLS:
                (tools / path.name).write_bytes(data)
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://example.org/connect")))
        cli = [sys.executable, "-IB", tools / "az_clients.py", "--root", self.root]
        options = json.loads(subprocess.check_output([*cli, "options", self.id]))["options"]
        self.assertTrue(options)
        cmd = [*cli, "share", self.id, ",".join(options)]
        token = json.loads(subprocess.check_output(cmd))["confirm"]
        result = json.loads(subprocess.check_output([*cmd, "--confirm", token]))
        self.assertEqual(result["url"], self.call("link")["url"])
        with closing(sqlite3.connect(self.root / "var/lib/az-hub-audit/actions.db")) as db:
            self.assertEqual(db.execute("SELECT actor,action,status FROM actions").fetchall(),
                             [(0, "share", "ok")])

    def test_console_page_address_and_export_policy(self):
        import az_console as ui
        import az_console_delivery as delivery
        import az_console_files as files
        import contextlib
        import io
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://example.org/connect")))
        def perform(fn, keys):
            with contextlib.redirect_stdout(io.StringIO()) as out, patch("builtins.input", side_effect=keys.split()):
                card = self.call("show")
                fn(self.root, card, *([card["profiles"][0]] if fn == files.local_file else []))
            self.assertNotIn("https://", out.getvalue())
            self.assertNotIn("PrivateKey", out.getvalue())

        perform(delivery.page, "1 0 0")
        self.assertFalse(self.call("show")["shared"])
        perform(delivery.page, "1 1 0")
        self.assertTrue(self.call("show")["follows_card"])
        address = self.call("link")["url"]
        token = address.split("/")[-1]
        resolve = lambda value: share.resolve(self.root, value, standalone=True)
        self.assertTrue(resolve(token))
        perform(delivery.page, "2 0 0")
        self.assertEqual(self.call("link")["url"], address)
        perform(delivery.page, "2 1 0")
        self.assertIsNone(resolve(token))
        new = self.call("link")["url"].split("/")[-1]
        self.assertTrue(resolve(new))
        perform(delivery.applications, "1 2 3 0 0")
        self.assertTrue(resolve(new))
        perform(delivery.applications, "1 2 3 1 0")
        self.assertIsNone(resolve(new))
        perform(files.local_file, "1 1 0")
        path, = (self.root / "root").glob("az-hub-*/*.conf")
        self.assertEqual(path.read_bytes(), self.wg.read_bytes())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        self.assertIsNone(resolve(new))
        with contextlib.redirect_stdout(io.StringIO()) as out, patch("builtins.input", side_effect="1 1 1 1 0".split()):
            ui.card_menu(self.root, self.id)
        self.assertIn("Страница подключения", out.getvalue())
        self.assertIn("Ссылка отозвана", out.getvalue())
        self.assertFalse(self.call("show")["shared"])

    def test_router_grant_cannot_be_enabled_by_stale_approval(self):
        token = self.issue("card")
        before = self.wg.read_bytes()
        self.apply("router-policy", "off")
        plan = self.call("router-policy", "on")
        self.apply("access", "mode-az-off")
        self.assertTrue(self.call("show")["router_disabled"])
        state = (self.root / hub.STORE).read_bytes()
        for digest in ("", plan["confirm"]):
            with self.assertRaisesRegex(ValueError, "выключены"):
                self.call("router-policy", "on", digest)
        self.assertEqual((self.root / hub.STORE).read_bytes(), state)
        self.apply("access", "mode-az-on")
        self.assertFalse(self.call("show")["router_files"])
        self.assertTrue(self.call("link")["url"].endswith(token))
        self.assertEqual(self.wg.read_bytes(), before)

    def test_console_openvpn_alone_has_router_menu_and_can_cancel_without_publication(self):
        import az_console as ui
        self.openvpn_files()
        self.id = next(c["id"] for c in self.cards() if c["id"] != self.id)
        card = self.call("show")
        self.assertTrue(card["router_capable"])
        self.assertTrue(card["router_files"])
        # Card → Connections → Apps → Router → cancel → Apps → Connections → card.
        with patch.object(ui, "choose", side_effect=[2, 4, 1, 1, 0, 0, 0, 0]) as choose:
            ui.card_menu(self.root, self.id)
        menus = [call.args for call in choose.call_args_list]
        self.assertEqual(menus[0][1][1], "Подключения")
        self.assertIn("роутер", menus[1][1][3])
        self.assertEqual(menus[2][1], ["Роутер"])
        self.assertEqual(menus[3][1], ["✓  Файлы для роутеров", "Сохранить"])
        self.assertEqual(menus[4][1][0], "·  Файлы для роутеров")
        self.assertEqual(menus[5], menus[2])
        self.assertEqual(menus[6][0], menus[1][0])
        self.assertEqual(menus[7][0], menus[0][0])
        self.assertTrue(self.call("show")["router_files"])
        self.assertFalse(self.call("show")["shared"])

    def test_console_page_creates_after_restoring_disabled_apps_and_profile_returns(self):
        import az_console_delivery as delivery
        import az_console_files as files
        import contextlib
        import io
        self.put("etc/az-hub/page.json", json.dumps(dict(enabled=True, base="https://example.org/connect")))
        ref = self.call("show")["profiles"][0]["ref"]
        self.apply("wg-policy", ref + "::off")
        self.assertFalse(self.call("options")["options"])
        # A page with no options points back to the card's one editor.
        with (contextlib.redirect_stdout(io.StringIO()) as out,
              patch("builtins.input", side_effect="0 1 0 1 1 2 3 1 0 1 1 0".split())):
            self.assertEqual(delivery.page(self.root, self.call("show")), "")
            self.assertIn("настройки приложений в «Подключениях»", out.getvalue())
            self.assertEqual(delivery.applications(self.root, self.call("show")), "")
            self.assertIn("Права выдачи сохранены.", out.getvalue())
            self.assertEqual(delivery.page(self.root, self.call("show")), "Страница сохранена.")
        address = self.call("link")["url"]
        token = address.rsplit("/", 1)[1]
        self.assertTrue(share.resolve(self.root, token, standalone=True))
        self.assertNotIn(token, out.getvalue())
        # Administrative files no longer expose a second editor. The card's
        # application menu can still restrict a previously published profile.
        card = self.call("show")
        with (contextlib.redirect_stdout(io.StringIO()) as out,
              patch("builtins.input", side_effect="0 1 2 3 1 0".split())):
            files.profile(self.root, card, card["profiles"][0], "WG", "")
            self.assertEqual(delivery.applications(self.root, card), "")
            self.assertIn("Права выдачи сохранены.", out.getvalue())
        self.assertNotIn("Приложения на странице подключения", out.getvalue())
        self.assertIn("Изменения увидят все, у кого есть ссылка", out.getvalue())
        self.assertNotIn("Карточка изменилась", out.getvalue())
        self.assertFalse(self.call("wg-policy", ref)["conf"])
        self.assertIsNone(share.resolve(self.root, token, standalone=True))
        self.assertEqual(self.call("link")["url"], address)

    def test_console_old_awg_grant_expands_only_on_confirmed_sync(self):
        import az_console_delivery as delivery
        import contextlib
        import io
        token, _, conf = self.legacy_awg_page()
        original = conf.read_bytes()
        address = self.call("link")["url"]

        def bundle():
            self.assertEqual(self.call("link")["url"], address)
            item, = json.loads(share.resolve(self.root, token, standalone=True)[1])["bundles"]
            return item

        def perform(keys):
            with (contextlib.redirect_stdout(io.StringIO()) as out,
                  patch("client_testa.new_initial", return_value=b"packet"),
                  patch("builtins.input", side_effect=keys.split())):
                result = delivery.page(self.root, self.call("show"))
            self.assertNotIn(token, out.getvalue())
            self.assertNotIn("PrivateKey", out.getvalue())
            return out.getvalue() + result

        options = self.call("options")
        self.assertTrue(options["retain_grants"])
        self.assertTrue(options["sync_apps"])
        self.assertFalse(options["shared_incy_awg"])
        self.assertNotIn("file", bundle())
        self.assertTrue(options["needs_sync"])
        self.assertFalse(options["follows_card"])
        preview = self.call("options", "preview")
        self.assertIn("AmneziaVPN", str(preview["summary"]))
        self.assertIn("Скачивание файлов · нет", preview["summary"])
        self.assertNotIn(token, str(preview))
        self.assertNotIn("INCY", str(preview["summary"]))
        import az_console_card
        with (contextlib.redirect_stdout(io.StringIO()) as out,
              patch.object(az_console_card, "telegram_enabled", return_value=False),
              patch("builtins.input", side_effect=["2", "0", "0"])):
            self.assertEqual(az_console_card.visible_delivery(self.root, self.call("show")), "")
        self.assertIn("Сравнить с карточкой", out.getvalue())
        self.assertNotIn(token, out.getvalue())
        self.assertNotIn("file", bundle())
        # Viewing and cancelling a sync must preserve the older AmneziaVPN-only grant.
        output = perform("0")
        self.assertNotIn("Приложения AWG для этой ссылки", output)
        self.assertNotIn("Изменить подключения", output)
        self.assertIn("AmneziaVPN", output)
        self.assertNotIn("file", bundle())
        self.assertIn("Применить настройки клиента", perform("2 0 0"))
        self.assertNotIn("file", bundle())
        self.assertTrue(self.call("options")["sync_apps"])
        output = perform("2 1")
        self.assertIn("Адрес сохранён", output)
        self.assertIn("file", bundle())
        self.assertFalse(self.call("options")["sync_apps"])
        self.assertTrue(self.call("show")["follows_card"])
        self.assertNotIn("Применить настройки клиента", perform("0"))
        after = self.call("options", "preview")
        self.assertIn("Скачивание файлов · .conf", after["summary"])
        self.assertFalse(after["needs_sync"])
        self.assertEqual(conf.read_bytes(), original)

    def test_optional_link_limit_and_disjoint_rule_need_explicit_sync(self):
        token, _, _ = self.legacy_awg_page()
        options = self.call("options")
        key, = options["selected"]
        row, = [r for r in self.call("show")["profiles"] if r.get("wg_delivery")]
        before = self.call("wg-policy", row["ref"])
        with self.assertRaises(ValueError):
            self.call("share",key+":only-awg")
        self.apply("share-keep",key+":both")
        self.assertEqual(self.call("options")["restrict_apps"], ["amnezia", "awg"])
        self.apply("share-keep",key+":only-amnezia")
        self.assertEqual(self.call("options")["restrict_apps"], [])
        self.assertEqual(self.call("wg-policy",row["ref"])["apps"],before["apps"])
        self.apply("wg-policy",row["ref"]+":awg:on")
        opts = self.call("options")
        self.assertFalse(opts["selected"])
        self.assertTrue(opts["sync_apps"])
        self.assertEqual(opts["sync_selection"], [key])
        self.assertIsNone(share.resolve(self.root, token, standalone=True))
        with self.assertRaises(ValueError):
            self.call("share", key+":retain")
        self.apply("share-keep",key+":both")
        self.assertTrue(self.call("options")["shared_incy_awg"])
        self.assertTrue(self.call("link")["url"].endswith(token))

    def test_console_stale_selection_and_changed_key(self):
        import az_console_delivery as delivery
        import az_console_files as files
        old = self.call("show")
        token = self.issue()
        with patch("az_console.choose", side_effect=[1, 2, 1]), self.assertRaises(ValueError):
            delivery.page(self.root, old)
        self.assertTrue(self.call("link")["url"].endswith(token))
        card = self.call("show")
        self.wg.write_text(self.raw.replace("PrivateKey", "NotTheKey"))
        with self.assertRaises(ValueError):
            files.local_file(self.root, card, card["profiles"][0])
        self.assertFalse(list((self.root / "root").glob("az-hub-*")))

    def test_pause_keeps_original_page_and_download(self):
        token = self.issue()
        group = hub.load(self.root/hub.STORE)[self.id]
        download = next(iter(share.downloads(group["share"]["items"][0], False)))
        before = self.get(download)
        self.apply("access", "30")
        self.assertGreater(self.page(token)["bundles"][0]["expires"], 0)
        self.apply("access", "pause")
        for value in (token, download):
            with self.assertRaises(ValueError):
                self.get(value)
        self.apply("access", "resume")
        self.assertEqual(self.get(download), before)
        self.assertTrue(self.page(token)["bundles"])

    def test_existing_grant_uses_card_balance_without_expanding_access(self):
        import sqlite3
        token = self.issue()
        original = self.page(token)["bundles"]
        path = self.root / hub.STORE
        groups = hub.load(path)
        group = groups[self.id]
        # A second device belongs to the card, but this older grant contains
        # only the original WG file. Its traffic counts; its key stays private.
        other_key = base64.b64encode(bytes(range(32))).decode()
        self.put("etc/wireguard/vpn.conf", "# Client = tablet\n[Peer]\nPublicKey = "+other_key+"\n")
        group["refs"].append(hub.fingerprint("wg/vpn",other_key))
        hub.save(path, groups)
        with sqlite3.connect(path.parent / "stats.db") as db:
            db.execute("CREATE TABLE totals(pubkey TEXT,rx_life INTEGER,tx_life INTEGER)")
            db.executemany("INSERT INTO totals VALUES(?,?,?)",
                           [(self.pub, 200, 320), (other_key, 100, 300), ("unrelated", 9000, 1000)])
        self.assertEqual(self.page(token)["account"], dict(until=0,limit=0,used=920))
        self.assertEqual(self.page(token)["bundles"],original)
        group["access"] = dict(until=2_000_000_000,paused=False)
        group["budget"] = dict(limit=10240,used=612,marks={},vless={})
        hub.save(path, groups)
        page = self.page(token)
        self.assertEqual(page["account"], dict(until=2_000_000_000,limit=10240,used=612))
        self.assertEqual(page["bundles"], [dict(b,expires=2_000_000_000) for b in original])
        group["budget"].update(used=10240,throttle=2,period="day",next_reset=2_000_000_000,base_limit=10240)
        hub.save(path, groups)
        slowed = self.page(token)
        self.assertEqual(slowed["account"]["throttle"], 2)
        self.assertEqual(slowed["account"]["next_reset"], 2_000_000_000)
        self.assertEqual(slowed["bundles"], page["bundles"])
        del group["budget"]["throttle"]
        hub.save(path, groups)
        for value in (token, original[0]["file"]):
            with self.assertRaises(ValueError):
                self.get(value)

    def test_legacy_page_account_requires_its_original_token(self):
        import socket
        import threading
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vless"))
        self.addCleanup(sys.path.pop, 0)
        import feed
        self.issue()
        path = self.root / hub.STORE
        groups = hub.load(path)
        group = groups[self.id]
        group["budget"] = dict(limit=10240,used=824,marks={},vless={})
        hub.save(path, groups)
        token = "e" * 64
        pages = {"/"+token: dict(_ref=group["refs"][0], expires=0)}
        def lookup(key):
            reader, writer = socket.socketpair()
            with reader, patch.object(feed, "REGISTRY", path), patch.object(sys, "path", list(sys.path)):
                worker = threading.Thread(target=feed.share_worker, args=(writer,False,None,False,pages))
                worker.start()
                reader.sendall(b"@" + key.encode())
                reply = reader.makefile("rb")
                with reply:
                    body = reply.read()
                worker.join()
                return body
        self.assertEqual(json.loads(lookup(token)),dict(limit=10240, used=824, until=0))
        self.assertEqual(lookup("a"*64), b"")
        group["access"] = dict(until=0,paused=True)
        hub.save(path, groups)
        self.assertEqual(lookup(token), b"closed")

    def test_attach_keeps_shared_scope_and_description(self):
        self.apply("describe","private")
        token = self.issue()
        before = self.page(token)
        arg = json.dumps(["alex","vanilla"])
        with self.assertRaises(ValueError):
            self.call("attach",arg)
        arg = json.dumps(["alex","vless"])
        plan = self.call("attach",arg)
        state = self.root / "etc/antizapret-vless/state.json"
        data = json.loads(state.read_bytes())
        data.setdefault("users",{})["alex"] = dict(az="a",vpn="b",expires=0)
        state.write_text(json.dumps(data))
        self.call("attach",arg,plan["confirm"])
        self.assertEqual(self.page(token),before)
        card, = self.cards()
        self.assertEqual(card["description"],"private")
        self.assertEqual(len(card["profiles"]),2)
        with self.assertRaises(ValueError):
            self.call("attach",arg,plan["confirm"])

    def test_access_modes_preserve_mixed_page(self):
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"vless"))
        import manage as m
        import profiles as p
        arg = json.dumps(["alex","vless"])
        plan = self.call("attach",arg)
        u = p.new_user()
        c = dict(version=1, host="vpn.example", sni="tls.example", port=38443, base="https://example.org/az",
                 fake="198.18.0.0/15", az="172.29.240.0/24", vpn="172.28.240.0/24",
                 transit="192.168.240.0/30", sid="a"*16, users={"alex":u})
        key = ssl("genpkey","-algorithm","X25519","-outform","DER")
        for field, raw in (("private",key),("public",ssl("pkey","-inform","DER","-pubout","-outform","DER",data=key))):
            c[field] = base64.urlsafe_b64encode(raw[-32:]).decode().rstrip("=")
        def save():
            self.put("etc/antizapret-vless/state.json",json.dumps(c))
            self.put("etc/antizapret-vless/feed.json",m.build(c,[c["fake"]],None,verify=False)[m.FEED].decode())
        save()
        self.call("attach",arg,plan["confirm"])
        # A first attached VLESS now starts with AntiZapret only. Do not
        # expose a broader feed while the local VLESS projection catches up.
        matrix = self.call("show")["connections"]
        row, = [r for r in matrix["rows"] if r["id"] == "vless"]
        self.assertTrue(row["az"])
        self.assertFalse(row["vpn"])
        self.assertFalse(any("+" in s for s in self.call("options")["options"].values()))
        m.project_access(c, self.root / hub.STORE)
        save()
        original = self.issue("card")
        def published_modes():
            return {entry["mode"] for entry in self.page(original)["guide"] if entry["proto"] == "vless"}
        self.assertEqual(published_modes(), {"az"})
        revision = self.call("show")["connections"]["revision"]
        self.apply("access", f"matrix:{revision}:vless.vpn.on")
        m.project_access(c, self.root / hub.STORE)
        save()
        self.assertEqual(published_modes(), {"az", "vpn"})
        self.apply("unshare")
        options = self.call("options")
        items = options["options"]
        scope_ids, = options["vless_groups"]
        self.assertEqual(set(scope_ids), {k for k,label in items.items() if "VLESS" in label})
        with self.assertRaises(ValueError):
            self.call("share", ",".join(scope_ids))
        token = self.issue(",".join(k for k,label in items.items() if "WireGuard" in label or "+" in label))
        before = self.page(token)
        self.assertEqual(len(before["bundles"]),2)
        for mode, other in (("vpn","az"),("az","vpn")):
            self.apply("access", "mode-"+mode+"-off")
            stale = self.call("options")
            self.assertEqual([s for s in stale["visible"] if "VLESS" in s],
                             ["alex · VLESS · " + share.MODES[other]])
            self.assertFalse(any("+" in s for s in stale["options"].values()))
            # While Xray catches up, keep the already issued narrow links only.
            early = self.page(token)
            self.assertEqual(len(early["bundles"]), 2 if other == "az" else 1)
            vl, = [b for b in early["bundles"] if "choices" in b]
            self.assertEqual({r[2] for r in vl["choices"]+vl["combined"]}, {other})
            self.assertEqual({o["mode"] for o in early["guide"] if o["proto"] == "vless"}, {other})
            original_vl, = [b for b in before["bundles"] if "choices" in b]
            for field in ("combined", "choices"):
                self.assertEqual(vl[field], [r for r in original_vl[field] if r[2] == other])
            self.assertTrue(all(set(modes) == {other} for modes in vl["files"].values()))
            denied = {url for r in original_vl["combined"] if r[2] != other for _, _, url in r[4]}
            self.assertFalse(any(url in str(early) for url in denied))
            m.project_access(c,self.root/hub.STORE)
            save()
            page = self.page(token)
            self.assertEqual(len(page["bundles"]),2 if other == "az" else 1)
            opts = self.call("options")
            self.assertTrue(any("+" in s for s in opts["current"]))
            self.assertEqual([s for s in opts["visible"] if "VLESS" in s],
                             ["alex · VLESS · " + share.MODES[other]])
            self.assertFalse(any("+" in s for s in opts["options"].values()))
            self.assertEqual([opts["options"][k] for k in opts["selected"] if "VLESS" in opts["options"][k]],
                             ["alex · VLESS · " + share.MODES[other]])
            self.assertEqual(len(opts["visible"]), len(page["bundles"]))
            vl, = [b for b in page["bundles"] if "choices" in b]
            self.assertEqual({r[2] for r in vl["choices"]+vl["combined"]},{other})
            self.assertEqual({o["mode"] for o in page["guide"] if o["proto"] == "vless"}, {other})
            self.apply("access", "mode-"+mode+"-on")
            m.project_access(c,self.root/hub.STORE)
            save()
            self.assertEqual(before,self.page(token))

    def test_narrowed_vless_bundle_rejects_stale_file_maps(self):
        combined = [["happ", "all", "az", "sub", [["tls", "az", "https://example.org/az/good"]]]]
        narrow = dict(combined=combined, amneziaFiles={"good": "key"}, files={"happ-tls-az": {"az": "json"}})
        self.assertEqual(share.vless_mode(narrow, "both", ["vpn"]), "az")
        for invalid in [dict(files={"happ-tls-both": {"vpn": "bad"}}),
                        dict(combined=[["happ", "all", "az", "sub", [["tls", "vpn", "good"]]]]),
                        dict(amneziaFiles={"bad": "vpn-key"})]:
            with self.subTest(invalid=invalid):
                self.assertIsNone(share.vless_mode(dict(narrow, **invalid), "both", ["vpn"]))

    def test_vless_bundle_uses_issued_scope_after_app_restriction(self):
        row = dict(name="alex", source="vless", ref="ref")
        # With only sing-box allowed, two different grants can both show only AZ.
        pages = {"/"+scope: dict(_ref="ref", _scope=scope, client="alex", expires=0,
                                 choices=[] if scope=="vpn" else [["singbox","tcp","az","scoped"]])
                 for scope in ("az","both","vpn")}
        row.update(service="vless", label="VLESS")
        options = share.choices(self.root, dict(profiles=[row]), pages, [])
        self.assertEqual([s["mode"] for s in options.values()], ["az"])
        for scope in pages:
            digest, content, _ = share.source(self.root, row, "vless", scope[1:], pages)
            self.assertEqual(digest, hub.fingerprint(scope))
            self.assertEqual(content, pages[scope])

    def test_advice_only_names_effective_representations_and_their_exact_modes(self):
        private = "a"*64
        bundle = dict(combined=[["happ", "all", "both", "https://example.org/"+private, []]],
                      amneziaKeys=[["tls", "az", private]])
        allowed = az_guide.page([bundle, dict(format="keenetic", mode="vpn", file=private)], [])
        self.assertEqual({(o["app"], o["mode"]) for o in allowed},
                         {("happ", "az"), ("happ", "vpn"), ("incy", "az"), ("incy", "vpn"),
                          ("amnezia", "az")})
        self.assertNotIn(private, str(allowed))
        self.assertNotIn("https:", str(allowed))
        self.assertEqual({o["app"] for o in az_guide.page([dict(bundle, hwid=True)], [])}, {"happ"})
        key_only = dict(amneziaKeys=bundle["amneziaKeys"])
        single, = az_guide.page([key_only], [])
        self.assertEqual((single["app"], single["mode"], single["kind"]), ("amnezia", "az", "tls"))
        only = dict(format="awg", version="3.1", incyOnly=True, mode="az")
        self.assertFalse(az_guide.page([only], []))
        mixed = az_guide.page([only, bundle], [(0, "az"), (1, "vpn")])
        self.assertEqual({(o["proto"], o["mode"]) for o in mixed if o["app"] == "unified"},
                         {("awg31", "az"), ("vless", "vpn")})

    def test_help_and_admin_preview_close_without_losing_the_grant(self):
        import az_console_delivery
        token = self.issue("card")
        original = self.page(token)
        path = self.root / hub.STORE
        groups = hub.load(path)
        for field, rule, cause in (("access", dict(until=0, paused=True), "приостановлен"),
                                   ("access", dict(until=1, paused=False), "истёк"),
                                   ("budget", dict(limit=1024, used=1024, marks={}, vless={}), "квота")):
            with self.subTest(cause=cause):
                hub.save(path, {**groups, self.id: dict(groups[self.id], **{field: rule})})
                current = self.call("options")
                self.assertIn(cause, current["blocked_reason"])
                self.assertIn(cause, az_console_delivery.page_summary(current))
                self.assertFalse(current["summary"])
                with self.assertRaises(ValueError):
                    self.get(token)
        hub.save(path, groups)
        self.assertEqual(self.page(token), original)

    def test_wg_sibling_is_never_an_incy_profile(self):
        ref = self.call("show")["profiles"][0]["ref"]
        with self.assertRaises(ValueError):
            self.call("wg-policy", ref + ":incy:off:v2")
        self.put("root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf", self.raw)
        token = self.issue("card")
        initial = self.page(token)
        first = {b["format"]: b["file"] for b in initial["bundles"]}
        self.assertEqual(self.call("wg-policy", ref)["supported"], ["awg", "incy", "wg"])
        self.apply("wg-policy", ref + ":incy:off:v2")
        page = self.page(token)
        self.assertEqual(page["incy"], initial["incy"])
        awg, = page["bundles"]
        self.assertEqual(awg["format"], "am")
        self.assertTrue(awg["incyOnly"])
        suggestion, = page["guide"]
        self.assertEqual((suggestion["app"], suggestion["proto"], suggestion["mode"]), ("unified", "awg15", "az"))
        self.assertFalse(awg.get("qr"))
        self.assertFalse(awg.get("file") or awg.get("routers") or awg.get("amnezia"))
        for key in first.values():
            self.assertIsNone(self.get(key))
        conf, = json.loads(self.get(page["incy"])[1])["profiles"]
        self.assertEqual(conf["type"], "amneziawg")
        self.apply("wg-policy", ref + ":wg:on:v2")
        restored, = self.page(token)["bundles"]
        self.assertEqual(restored["file"], first["wg"])
        self.assertIsNone(self.get(first["am"]))
        self.assertIsNone(self.get(page["incy"]))
        self.assertNotIn("incy", self.page(token))
        self.assertEqual([o["app"] for o in self.page(token)["guide"]], ["wg"])

    def test_keep_url_with_explicit_grant_and_revoke_excluded_files(self):
        self.put("root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf", self.raw)
        opts = self.call("options")["options"]
        wg = next(k for k, label in opts.items() if "WireGuard" in label)
        both = ",".join(opts)
        with self.assertRaises(ValueError):
            self.call("share-keep", both)
        token = self.issue(wg)
        original = self.page(token)["bundles"][0]["file"]
        plan = self.call("share", both)
        self.assertNotEqual(plan["confirm"], plan["keep_confirm"])
        for op, arg, digest in (("share-keep", both, plan["confirm"]),
                                ("share", both, plan["keep_confirm"]),
                                ("share-keep", wg, plan["keep_confirm"])):
            with self.assertRaises(ValueError):
                self.call(op, arg, digest)
        self.assertEqual(len(self.page(token)["bundles"]), 1)
        result = self.call("share-keep", both, plan["keep_confirm"])
        self.assertEqual(result["url"], "https://example.org/az/" + token)
        files = {item["format"]:item["file"] for item in self.page(token)["bundles"]}
        self.assertEqual(files["wg"], original)
        self.assertIsNotNone(self.get(files["am"]))
        self.apply("share-keep", wg)
        self.assertIsNone(self.get(files["am"]))
        self.assertIsNotNone(self.get(original))
        stale = self.call("share-keep", both)
        new = self.issue(wg)
        self.assertIsNone(self.get(token))
        self.assertIsNone(self.get(original))
        with self.assertRaises(ValueError):
            self.call("share-keep", both, stale["confirm"])
        self.assertEqual(len(self.page(new)["bundles"]), 1)

    def test_keep_standalone_page_cannot_override_pause_or_change_namespace(self):
        key, = self.call("options")["options"]
        token = self.issue(key)
        cfg = self.put("etc/az-hub/page.json", '{"base":"https://example.org/connect","enabled":true}')
        self.assertIsNone(self.call("share", key)["keep_confirm"])
        with self.assertRaises(ValueError):
            self.call("share-keep", key)
        addr = self.apply("share", key)["url"]
        self.assertNotIn(token, addr)
        self.assertEqual(self.apply("share-keep", key)["url"], addr)
        self.apply("access", "pause")
        with self.assertRaises(ValueError):
            self.call("share-keep", key)
        self.apply("access", "resume")
        cfg.write_text('{"base":"https://example.org/connect","enabled":false}')
        with self.assertRaises(ValueError):
            self.call("share-keep", key)

    def test_router_ban_survives_merge_from_either_side_and_detach(self):
        self.put("etc/wireguard/vpn.conf",self.server.read_text())
        self.put("root/antizapret/client/wireguard/vpn/vpn-alex.conf",self.raw.replace("10.29.0.0/16","0.0.0.0/0"))
        peer = next(c["id"] for c in self.cards() if c["id"] != self.id)
        digest = hub.request(self.root, "router-policy", peer, "off")["confirm"]
        hub.request(self.root, "router-policy", peer, "off", digest)
        self.apply("merge", peer)
        self.assertFalse(self.call("router-policy")["router_files"])
        self.apply("detach", self.cards()[0]["profiles"][-1]["ref"])
        self.assertEqual(len(self.cards()), 2)
        for card in self.cards():
            self.assertFalse(hub.request(self.root, "router-policy", card["id"])["router_files"])
        self.apply("merge", next(c["id"] for c in self.cards() if c["id"] != self.id))
        self.assertFalse(self.call("router-policy")["router_files"])

    def test_selection_replacement_and_detach(self):
        self.put("root/antizapret/client/amneziawg/antizapret/antizapret-alex-am.conf",self.raw)
        opts = self.call("options")["options"]
        self.assertEqual(len(opts),2)
        self.apply("describe","private")
        token = self.issue(next(k for k,v in opts.items() if "WireGuard" in v))
        page = self.page(token)
        self.assertNotIn("private",str(page))
        item, = page["bundles"]
        self.assertEqual(item["format"],"wg")
        file = item["file"]
        self.assertNotIn(token,str(self.cards()))
        self.assertEqual(self.get(file)[1],self.wg.read_bytes())
        self.assertTrue(self.call("link")["url"].endswith(token))
        self.apply("publish")
        self.assertEqual(self.page(token)["description"],"private")
        stale = self.call("unshare")["confirm"]
        newer = self.issue()
        self.assertIsNone(self.get(token))
        self.assertIsNone(self.get(file))
        with self.assertRaises(ValueError):
            self.call("unshare","",stale)
        self.assertEqual(len(self.page(newer)["bundles"]),2)
        self.put("etc/wireguard/vpn.conf",self.server.read_text())
        self.put("root/antizapret/client/wireguard/vpn/vpn-alex.conf",self.raw.replace("10.29.0.0/16","0.0.0.0/0"))
        self.assertEqual(len(self.page(newer)["bundles"]),2)
        self.apply("merge",next(c["id"] for c in self.cards() if c["id"]!=self.id))
        self.assertIsNone(self.get(newer))
        combined = self.issue()
        self.assertEqual(len(self.page(combined)["bundles"]),3)
        self.apply("detach",self.cards()[0]["profiles"][-1]["ref"])
        self.assertIsNone(self.get(combined))

    def test_reselect_only_present_profiles_of_partial_card(self):
        vpn = self.put("etc/wireguard/vpn.conf",self.server.read_text())
        self.put("root/antizapret/client/wireguard/vpn/vpn-alex.conf",self.raw.replace("10.29.0.0/16","0.0.0.0/0"))
        self.apply("merge",next(c["id"] for c in self.cards() if c["id"] != self.id))
        token = self.issue()
        options = self.call("options")["options"]
        missing = next(k for k,label in options.items() if "Полный VPN" in label)
        store = self.root / hub.STORE
        before = store.read_bytes()
        vpn.unlink()
        self.assertEqual(self.cards()[0]["missing"],1)
        available = self.call("options")["options"]
        self.assertEqual(set(available),set(options)-{missing})
        self.assertEqual(self.call("options")["visible"], list(available.values()))
        with self.assertRaises(ValueError):
            self.call("share",missing)
        kept, = available
        self.call("share",kept)
        self.assertEqual(store.read_bytes(),before)
        self.assertTrue(self.call("link")["url"].endswith(token))
        replacement = self.issue(kept)
        self.assertIsNone(self.get(token))
        vpn.write_text(self.server.read_text())
        self.assertEqual([b["mode"] for b in self.page(replacement)["bundles"]],["az"])

    def test_changed_file_identity_and_revoke(self):
        original = self.wg.read_bytes()
        token = self.issue()
        file = self.page(token)["bundles"][0]["file"]
        self.wg.write_text(self.raw+"\n")
        self.assertIsNone(self.get(file))
        self.assertIsNone(self.get(token))
        self.wg.write_text(self.raw.replace("10.29.0.0/16","0.0.0.0/1,128.0.0.0/1"))
        self.assertFalse(self.call("options")["options"])
        self.wg.unlink()
        self.wg.symlink_to(self.put("other",self.raw))
        self.assertIsNone(self.get(file))
        self.wg.unlink()
        self.wg.write_bytes(original)
        old = self.server.read_bytes()
        self.server.write_text(self.server.read_text().replace(self.pub,"changed"))
        self.assertIsNone(self.get(file))
        self.server.write_bytes(old)
        self.apply("unshare")
        self.assertIsNone(self.get(file))
        self.assertIsNone(self.get(token))
        with self.assertRaises(ValueError):
            self.get("../etc/shadow")

    def test_delivery_on_merged_card_with_missing_peer(self):
        extra = self.put("etc/wireguard/vpn.conf",self.server.read_text())
        self.put("root/antizapret/client/wireguard/vpn/vpn-alex.conf",self.raw.replace("10.29.0.0/16","0.0.0.0/0"))
        self.apply("merge",next(c["id"] for c in self.cards() if c["id"] != self.id))
        token = self.issue()
        files = {bundle["mode"]:bundle["file"] for bundle in self.page(token)["bundles"]}
        server = extra.read_bytes()
        extra.unlink()
        card, = self.cards()
        self.assertEqual(card["missing"], 1)
        ref = card["profiles"][0]["ref"]
        rule = ref + ":wg:off"
        self.assertEqual(self.call("wg-policy",ref)["supported"],["wg"])
        plan = self.call("wg-policy",rule)
        self.assertEqual((plan["before"],plan["after"]),(["wg"],[]))
        self.assertTrue(self.get(files["az"]))
        self.call("wg-policy",rule,plan["confirm"])
        self.assertTrue(self.call("link")["url"].endswith(token))
        self.assertIsNone(self.get(files["az"]))
        self.assertIsNone(self.get(token))
        for method in ("GET","HEAD"):
            self.assertEqual(self.http_status(files["az"], method),404)
        self.assertEqual(self.wg.read_text(),self.raw)
        with self.assertRaises(ValueError):
            self.call("wg-policy",rule,plan["confirm"])
        extra.write_bytes(server)
        self.assertEqual([b["mode"] for b in self.page(token)["bundles"]],["vpn"])
        self.assertTrue(self.get(files["vpn"]))
        self.assertEqual(self.http_status(files["vpn"],"GET"),200)
        self.assertIsNone(self.get(files["az"]))
        self.apply("detach",ref)
        separated = next(card for card in self.cards() if card["profiles"][0]["ref"] == ref)
        self.assertFalse(hub.request(self.root,"wg-policy",separated["id"],ref)["conf"])
        self.apply("merge",separated["id"])
        self.assertFalse(self.call("wg-policy",ref)["conf"])

    def test_one_missing_of_three_preserves_other_download(self):
        extra = self.put("etc/wireguard/vpn.conf",self.server.read_text())
        self.put("root/antizapret/client/wireguard/vpn/vpn-alex.conf",self.raw)
        third = ssl("genpkey","-algorithm","X25519","-outform","DER")
        pub = ssl("pkey","-inform","DER","-pubout","-outform","DER",data=third)
        with self.server.open("a") as out:
            out.write("# Client = tablet\n[Peer]\nPublicKey = "+base64.b64encode(pub[-32:]).decode()+"\n")
        raw = self.raw.splitlines()
        raw[1] = "PrivateKey = "+base64.b64encode(third[-32:]).decode()
        self.put("root/antizapret/client/wireguard/antizapret/antizapret-tablet.conf","\n".join(raw)+"\n")
        peers = [card["id"] for card in self.cards() if card["id"] != self.id]
        self.assertEqual(len(peers),2)
        for peer in peers:
            self.apply("merge",peer)
        token = self.issue()
        before = {b["file"] for b in self.page(token)["bundles"]}
        self.assertEqual(len(before),3)
        extra.unlink()
        options = self.call("options")["options"]
        self.assertEqual(len(options),2)
        row = next(r for r in self.cards()[0]["profiles"] if r["name"] == "alex")
        self.apply("wg-policy",row["ref"]+":wg:off")
        remaining, = self.page(token)["bundles"]
        self.assertIn(remaining["file"],before)
        self.assertIn(b"PrivateKey = "+base64.b64encode(third[-32:]),self.get(remaining["file"])[1])
        for blocked in before - {remaining["file"]}:
            self.assertEqual(self.http_status(blocked,"GET"),404)

    def test_missing_peer_identified_by_credential(self):
        import sqlite3
        token = self.issue()
        group = hub.load(self.root/hub.STORE)[self.id]
        old = hub.fingerprint("awg2/antizapret",self.pub)
        group["refs"].append(old)
        hub.save(self.root/hub.STORE,{self.id:group})
        with sqlite3.connect(self.root/hub.STORE.parent/"stats.db") as db:
            db.execute("CREATE TABLE peers(name TEXT,pubkey TEXT)")
            db.execute("INSERT INTO peers VALUES('alex','another-credential')")
        self.assertEqual(self.call("show")["missing_labels"],[])
        with sqlite3.connect(self.root/hub.STORE.parent/"stats.db") as db:
            db.execute("INSERT INTO peers VALUES('alex',?)",(self.pub,))
        self.assertEqual(self.call("show")["missing_labels"],["AWG 2.0 · AntiZapret"])
        self.assertTrue(self.call("link")["url"].endswith(token))

    def http_status(self, token, method):
        import socket
        import threading
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"vless"))
        try:
            import feed
        finally:
            sys.path.pop(0)
        client, server = socket.socketpair()
        reader, writer = socket.socketpair()
        resolve = share.resolve
        with client, server, reader, patch.object(sys,"path",list(sys.path)), patch.object(share,"resolve",side_effect=lambda _,*a,**kw:resolve(self.root,*a,**kw)):
            worker = threading.Thread(target=feed.share_worker,args=(writer,))
            worker.start()
            client.sendall(f"{method} /{token} HTTP/1.0\r\n\r\n".encode())
            feed.Feed(server,("127.0.0.1",0),{"_share_channel":reader})
            worker.join(timeout=8)
            self.assertFalse(worker.is_alive())
            return int(client.recv(256).split()[1])

    def test_revoke_missing_peer_before_restore(self):
        token = self.issue()
        saved = self.server.read_bytes()
        self.server.unlink()
        self.assertIsNone(self.get(token))
        self.apply("unshare")
        self.server.write_bytes(saved)
        self.assertIsNone(self.get(token))

    def legacy_awg_page(self):
        self.put("etc/az-hub/page.json",json.dumps(dict(enabled=True,base="https://example.org/connect")))
        self.put("etc/amnezia/amneziawg/obfuscation3.env","AWG_RandomTrailers=on\n")
        self.put("etc/amnezia/amneziawg/antizapret-awg3.conf","[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
        raw = self.raw.replace("[Peer]", "S3 = 15\nS4 = 20\nRandomTrailers = true\n[Peer]\nEndpoint = vpn.example:444\nPublicKey = "+self.pub)
        conf = self.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf",raw)
        self.id = next(c["id"] for c in self.cards() if c["id"] != self.id)
        ref = self.call("show")["profiles"][0]["ref"]
        self.apply("wg-policy",ref+":amnezia:off")
        with patch("client_testa.new_initial",return_value=b"old"):
            token = self.issue()
        # Even if the current policy is later relaxed, this URL remains capped.
        self.apply("wg-policy",ref+":awg,amnezia,incy:on:v2")
        path = self.root/hub.STORE
        groups = hub.load(path)
        item, = groups[self.id]["share"]["items"]
        del item["variants"]["testa"]
        hub.save(path, groups)
        return token, path, conf

    def test_isolated_startup_repairs_only_quic(self):
        import configparser
        repo = Path(__file__).resolve().parents[1]
        name = "az-hub-quic-repair.service"
        bot = configparser.ConfigParser()
        bot.read(repo/"bot/az-hub-bot-isolated.service")
        self.assertIn(name,bot["Unit"]["Wants"].split())
        for field in ("Requires","After"):
            self.assertNotIn(name,bot["Unit"].get(field,"").split())
        service = configparser.ConfigParser(strict=False)
        service.read(repo/"overlay/systemd"/name)
        unit = service["Service"]
        self.assertEqual(unit["Type"],"oneshot")
        self.assertTrue(unit.getboolean("PrivateNetwork"))
        self.assertEqual(unit["StandardInput"],"data")
        request = json.loads(unit["StandardInputText"])
        self.assertEqual(request,{"op":"repair-quic"})
        token, path, conf = self.legacy_awg_page()
        original = conf.read_bytes()
        before = hub.load(path)
        def get(key):
            return share.resolve(self.root,key,standalone=True)
        old, = json.loads(get(token)[1])["bundles"]
        old_files = {k:get(k) for k in old["amnezia"].values()}
        with patch("client_testa.new_initial",return_value=b"new"):
            self.assertEqual(hub.request(self.root,**request),{"repaired":1})
            saved = path.stat().st_ino, path.read_bytes()
            self.assertEqual(hub.request(self.root,**request),{"repaired":0})
            self.assertEqual(saved,(path.stat().st_ino, path.read_bytes()))
        page, = json.loads(get(token)[1])["bundles"]
        self.assertFalse(page["qr"])
        self.assertNotIn("file",page)
        self.assertTrue(get(page["amnezia"]["testa"])[1].startswith(b"vpn://"))
        self.assertEqual(old_files,{k:get(k) for k in old_files})
        self.assertIsNone(self.get(token))
        after = hub.load(path)
        item, = after[self.id]["share"]["items"]
        raw = item["variants"].pop("testa")["token"]
        self.assertIsNone(get(raw))
        self.assertEqual(after,before)
        self.assertEqual(conf.read_bytes(),original)

    def test_quic_repair_skips_changed_source_incomplete_or_revoked_grant(self):
        token, path, conf = self.legacy_awg_page()
        def unchanged():
            before = path.read_bytes()
            with patch.object(share,"alternatives",side_effect=AssertionError):
                self.assertEqual(hub.request(self.root,"repair-quic")["repaired"],0)
            self.assertEqual(path.read_bytes(),before)
        original = conf.read_bytes()
        conf.write_bytes(original+b"# updated\n")
        unchanged()
        conf.write_bytes(original)
        for missing in ("variants","file","digest","ref"):
            groups = hub.load(path)
            item, = groups[self.id]["share"]["items"]
            del item[missing]
            self.assertEqual(share.repair_quic(self.root, groups, hub.inspect(self.root)),0)
        self.apply("unshare")
        unchanged()
        self.assertIsNone(share.resolve(self.root,token,standalone=True))

    def awg2_page(self, *, custom=False):
        self.put("etc/az-hub/page.json", '{"enabled":true,"base":"https://example.org/connect"}')
        self.put("etc/amnezia/amneziawg/antizapret-awg.conf", "[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
        self.put("etc/amnezia/amneziawg/services.env", "MTU=1340\nMTU3=1380\nAWG_MIMIC3_HOST=example.org\n")
        self.put("etc/amnezia/amneziawg/obfuscation.env", "AWG_Jc=4\nAWG_Jmin=9\nAWG_Jmax=90\nAWG_I1='<r 16>'\n")
        self.put("etc/amnezia/amneziawg/obfuscation3.env", "AWG_Jc=2\nAWG_Jmin=3\nAWG_Jmax=55\n")
        fields = ("# awg-client-preset = testc\nJc = 0\nJmin = 16\nJmax = 120\nI1 = <r 64>\nMTU = 1280\n"
                  if custom else "Jc = 4\nJmin = 9\nJmax = 90\nI1 = <r 16>\nMTU = 1340\n")
        content = self.raw.replace("[Peer]", fields+"DNS = 10.29.8.1\nS3 = 16\nS4 = 20\n"
                                   "[Peer]\nEndpoint = example.org:444\nPublicKey = "+self.pub)
        path = self.put("opt/antizapret-awg/clients/antizapret/antizapret-alex-am.conf", content)
        self.id = next(c["id"] for c in self.cards() if c["id"] != self.id)
        return path

    def test_awg2_page_issued_file_and_app_use_same_variant(self):
        import importlib
        export = importlib.import_module("awg-export")
        path = self.awg2_page()
        original = path.read_bytes()
        token = self.issue("card")
        def get(key):
            return share.resolve(self.root, key, standalone=True)
        item, = json.loads(get(token)[1])["bundles"]
        self.assertEqual((item["version"], item["issued"]), ("2.0", "default"))
        self.assertEqual(set(item["variants"]), {"testa", "testb", "testc"})
        self.assertEqual(get(item["file"])[1], original)
        for key, link in item["variants"].items():
            raw = get(link)[1]
            self.assertEqual(get(link)[1], raw)
            self.assertIn(b"# awg-client-preset = " + key.encode(), raw)
            self.assertEqual(raw.split(b"[Peer]")[1], original.split(b"[Peer]")[1])
            self.assertIn(original.splitlines()[1], raw)
            self.assertIn(b"DNS = 10.29.8.1\nS3 = 16\nS4 = 20", raw)
            self.assertIn(b"MTU = 1280", raw)
            app = export.decode_vpn_uri(get(item["amnezia"][key])[1].decode())["containers"][0]["awg"]
            self.assertEqual(json.loads(app["last_config"])["config"].encode(), raw)
        ref = self.call("show")["profiles"][0]["ref"]
        self.apply("wg-policy", ref + ":amnezia:off")
        limited, = json.loads(get(token)[1])["bundles"]
        self.assertNotIn("file", limited)
        self.assertFalse(limited["qr"])
        self.assertEqual(limited["amnezia"], item["amnezia"])
        self.assertTrue(all(get(link) is None for link in item["variants"].values()))
        self.apply("unshare")
        self.assertTrue(all(get(link) is None for link in item["amnezia"].values()))
        self.assertEqual(path.read_bytes(), original)

    def test_awg2_existing_link_keeps_issued_file_without_new_variants(self):
        path = self.awg2_page(custom=True)
        raw = path.read_bytes()
        token = self.issue()
        registry = self.root / hub.STORE
        groups = hub.load(registry)
        item, = groups[self.id]["share"]["items"]
        del item["variants"]["testa"]
        hub.save(registry, groups)
        partial = registry.read_bytes()
        self.assertEqual(hub.request(self.root, "repair-quic")["repaired"], 0)
        self.assertEqual(registry.read_bytes(), partial)
        del item["variants"]
        hub.save(registry, groups)
        path.write_bytes(raw + b"# changed\n")
        self.assertEqual(hub.request(self.root, "repair-quic")["repaired"], 0)
        path.write_bytes(raw)
        for empty in (False, True):
            if empty:
                item["variants"] = {}
                hub.save(registry, groups)
            saved = registry.read_bytes()
            self.assertEqual(hub.request(self.root, "repair-quic")["repaired"], 0)
            self.assertEqual(registry.read_bytes(), saved)
            bundle, = json.loads(share.resolve(self.root, token, standalone=True)[1])["bundles"]
            self.assertNotIn("issued", bundle)
            self.assertFalse(bundle["variants"])
            self.assertEqual(bundle["file"], item["file"])
            self.assertEqual(share.resolve(self.root, item["file"], standalone=True)[1], raw)
        variants = share.alternatives(self.root, {"version":"2.0"}, raw)
        self.assertEqual(set(variants), {"default", "testa", "testb"})
        normal = share.variant(raw, "default", variants["default"]["params"])
        for line in (b"MTU = 1340", b"Jc = 4", b"I1 = <r 16>"):
            self.assertIn(line, normal.splitlines())
        self.assertNotIn(b"awg-client-preset", normal)
        self.assertEqual(path.read_bytes(), raw)
        self.assertFalse(share.alternatives(self.root, {"version":"1.5"}, raw))
        self.assertFalse(share.alternatives(self.root, {"version":"3.0"}, raw))

    def test_awg_presets_and_expiry(self):
        self.put("etc/amnezia/amneziawg/obfuscation3.env","AWG_RandomTrailers=on\n")
        self.put("etc/amnezia/amneziawg/antizapret-awg3.conf","[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
        conf = self.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf",self.raw)
        self.id = next(c["id"] for c in self.cards() if c["id"]!=self.id)
        with patch("client_testa.new_initial",return_value=b"packet"):
            token = self.issue()
        item, = self.page(token)["bundles"]
        self.assertEqual(len(item["variants"]),3)
        # Simulate the old bot venv silently omitting QUIC. Keep every other grant.
        store = self.root / hub.STORE
        groups = hub.load(store)
        del groups[self.id]["share"]["items"][0]["variants"]["testa"]
        hub.save(store, groups)
        with patch("client_testa.new_initial",return_value=b"replacement"):
            self.assertEqual(hub.request(self.root,"repair-quic")["repaired"],1)
            saved = store.read_bytes()
            self.assertEqual(hub.request(self.root,"repair-quic")["repaired"],0)
            self.assertEqual(store.read_bytes(),saved)
        repaired, = self.page(token)["bundles"]
        self.assertEqual(repaired["file"],item["file"])
        for k in ("testb","testc"):
            self.assertEqual(repaired["variants"][k],item["variants"][k])
        item = repaired
        self.assertEqual(item["issued"], "default")
        for key, suffix in (("testa","quic"), ("testb","dns"), ("testc","random")):
            value = item["variants"][key]
            filename, raw = self.get(value)
            self.assertTrue(filename.endswith("-"+suffix+".conf"))
            self.assertIn(self.raw.splitlines()[1].encode(),raw)
            self.assertIn(b"AllowedIPs = 10.29.0.0/16",raw)
            self.assertEqual(self.get(value)[1],raw)
        self.assertEqual(conf.read_text(),self.raw)
        self.put("opt/antizapret-awg/expiry.tsv","alex\tantizapret3\t1\n")
        self.assertIsNone(self.get(token))
        self.assertIsNone(self.get(value))

    def test_awg31_issued_quic_is_the_base_not_a_second_peer_or_variant(self):
        self.put("etc/amnezia/amneziawg/obfuscation3.env",
                 "AWG_RandomTrailers=on\nAWG_Jc=4\nAWG_Jmin=8\nAWG_Jmax=90\n")
        self.put("etc/amnezia/amneziawg/services.env", "MTU3=1380\n")
        server = self.put("etc/amnezia/amneziawg/antizapret-awg3.conf",
                          "[Peer]\n# alex\nPublicKey = " + self.pub + "\n")
        issued = self.raw.replace("[Peer]", "# awg-client-preset = testa\nMTU = 1280\nI1 = <b 0x0102>\n[Peer]")
        path = self.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf", issued)
        self.id = next(c["id"] for c in self.cards() if c["id"] != self.id)
        with patch("client_testa.new_initial", side_effect=AssertionError):
            token = self.issue()
            item, = self.page(token)["bundles"]
        self.assertEqual(item["issued"], "testa")
        self.assertEqual(set(item["variants"]), {"default", "testb", "testc"})
        self.assertEqual(self.get(item["file"])[1], issued.encode())
        self.assertIn(b"MTU = 1380", self.get(item["variants"]["default"])[1])
        self.assertEqual(server.read_text().count("[Peer]"), 1)
        self.assertEqual(path.read_text(), issued)
        self.apply("unshare")
        for value in (token, item["file"], *item["variants"].values()):
            self.assertIsNone(self.get(value))

    def test_amnezia_matches_each_selected_file(self):
        import importlib
        export = importlib.import_module("awg-export")
        self.put("etc/az-hub/page.json",json.dumps(dict(enabled=True,base="https://example.org/connect")))
        self.put("etc/amnezia/amneziawg/obfuscation3.env","AWG_RandomTrailers=on\n")
        self.put("etc/amnezia/amneziawg/antizapret-awg3.conf","[Peer]\n# alex\nPublicKey = "+self.pub+"\n")
        text = self.raw.replace("[Peer]", "S3 = 15\nS4 = 20\nRandomTrailers = true\n[Peer]\nEndpoint = vpn.example:444\nPublicKey = "+self.pub)
        self.put("opt/antizapret-awg/clients/antizapret3/antizapret3-alex-am.conf",text)
        self.id = next(c["id"] for c in self.cards() if c["id"]!=self.id)
        with patch("client_testa.new_initial",return_value=b"packet"):
            token = self.issue()
        def get(key):
            return share.resolve(self.root,key,standalone=True)
        page = get(token)[1]
        self.assertNotIn(b"vpn://",page)
        bundle, = json.loads(page)["bundles"]
        self.assertEqual(set(bundle["amnezia"]),{"","testa","testb","testc"})
        for preset,link in bundle["amnezia"].items():
            self.assertIsNone(self.get(link))
            uri = get(link)[1].decode()
            raw = get(bundle["variants"][preset] if preset else bundle["file"])[1]
            awg = export.decode_vpn_uri(uri)["containers"][0]["awg"]
            self.assertEqual(json.loads(awg["last_config"])["config"].encode(),raw)
        ref = self.call("show")["profiles"][0]["ref"]
        files = [bundle["file"], *bundle["variants"].values()]
        self.apply("wg-policy",ref+":amnezia:off")
        restricted, = json.loads(get(token)[1])["bundles"]
        self.assertIs(restricted["qr"],False)
        self.assertFalse("file" in restricted)
        self.assertEqual(restricted["amnezia"],bundle["amnezia"])
        self.assertTrue(all(get(k) is None for k in files))
        self.assertTrue(all(get(k)[1].startswith(b"vpn://") for k in restricted["amnezia"].values()))
        with patch("client_testa.new_initial",return_value=b"packet"):
            token = self.issue()
        self.apply("wg-policy",ref+":awg,amnezia:on")
        capped, = json.loads(get(token)[1])["bundles"]
        self.assertNotIn("file",capped)
        self.assertFalse(capped["qr"])
        item, = hub.load(self.root / hub.STORE)[self.id]["share"]["items"]
        self.assertIsNone(get(item["file"]))
        original_page = token
        opts = self.call("options")
        self.assertEqual(opts["awg_apps"], "amnezia")
        self.assertFalse(opts["shared_incy_awg"])
        ids = opts["awg_options"]
        for app in ("amnezia","awg"):
            option = ",".join(ids) + ":" + app
            with patch("client_testa.new_initial",return_value=b"packet"):
                token = self.apply("share",option)["url"].rsplit("/",1)[1]
            self.assertIsNone(get(original_page))
            bundle, = json.loads(get(token)[1])["bundles"]
            item, = hub.load(self.root / hub.STORE)[self.id]["share"]["items"]
            for raw_token in (item["file"], *(v["token"] for v in item["variants"].values())):
                key_token = hub.fingerprint("amnezia",raw_token)
                allowed, denied = (key_token,raw_token) if app=="amnezia" else (raw_token,key_token)
                self.assertIsNone(get(denied))
                self.assertNotIn(denied,json.dumps(bundle))
                self.assertTrue(get(allowed)[1])
            self.assertEqual("file" in bundle,app=="awg")
            self.assertEqual("amnezia" in bundle,app=="amnezia")
            original_page = token
        self.apply("unshare")
        self.assertIsNone(get(link))

    def openvpn_files(self):
        index = self.put("etc/openvpn/easyrsa3/pki/index.txt","V\t20990101000000Z\t\t01\tunknown\t/CN=alex\n")
        ca = index.with_name("ca.crt")
        cakey, key = self.root/"cakey", self.root/"key"
        req = ["req","-new","-newkey","rsa:2048","-nodes","-subj","/CN=alex"]
        ssl(*req[:-1],"/CN=Test CA","-x509","-keyout",cakey,"-out",ca,"-days","1")
        csr = ssl(*req,"-keyout",key)
        cert = ssl("x509","-req","-CA",ca,"-CAkey",cakey,"-set_serial","1","-days","1",data=csr)
        config = f"client\n<ca>\n{ca.read_text()}</ca>\n<cert>\n{cert.decode()}</cert>\n<key>\n{key.read_text()}</key>\n"
        path = self.put("root/antizapret/client/openvpn/antizapret/antizapret-alex.ovpn",config)
        return index, path

    def test_matrix_blocks_only_one_openvpn_mode_including_its_router_download(self):
        _, az = self.openvpn_files()
        az.write_text(az.read_text() + "dev tun\nremote vpn.example 1194 udp\n")
        self.put("root/antizapret/client/openvpn/antizapret-udp/antizapret-alex-udp.ovpn", az.read_text())
        vpn = self.put("root/antizapret/client/openvpn/vpn/vpn-alex.ovpn",
                       az.read_text() + "redirect-gateway def1\n")
        self.id = next(c["id"] for c in self.cards() if c["id"] != self.id)
        token = self.issue()
        original = self.page(token)
        bundles = {item["mode"]: item for item in original["bundles"]}
        direct, router = bundles["az"]["file"], bundles["az"]["keenetic"]
        before = self.get(router)
        self.assertTrue(before)
        for state in ("off", "on"):
            revision = self.call("show")["connections"]["revision"]
            self.apply("access", f"matrix:{revision}:openvpn.az.{state}")
            self.assertEqual(self.get(bundles["vpn"]["file"])[1], vpn.read_bytes())
            if state == "off":
                self.assertEqual(self.page(token)["bundles"], [bundles["vpn"]])
                self.assertIsNone(self.get(direct))
                self.assertIsNone(self.get(router))
        self.assertEqual(self.get(router), before)
        self.assertEqual(self.get(direct)[1], az.read_bytes())
        self.assertEqual(self.page(token), original)

    def test_openvpn_certificate_and_revocation(self):
        index, path = self.openvpn_files()
        self.id = next(c["id"] for c in self.cards() if c["id"]!=self.id)
        token = self.issue()
        file = self.page(token)["bundles"][0]["file"]
        self.assertEqual(self.page(token)["account"]["until"],0)
        self.assertEqual(self.page(token)["bundles"][0]["expires"],0)
        self.apply("access", "30")
        page = self.page(token)
        self.assertGreater(page["account"]["until"],0)
        self.assertEqual(page["bundles"][0]["expires"],page["account"]["until"])
        self.assertEqual(self.get(file),("az-ovpn-alex.ovpn",path.read_bytes()))
        index.write_text(index.read_text().replace("V\t","R\t"))
        self.assertIsNone(self.get(token))
        self.assertIsNone(self.get(file))


if __name__ == "__main__":
    unittest.main()
