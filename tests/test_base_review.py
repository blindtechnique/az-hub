"""AntiZapret review never applies upstream code or infers the installed revision."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_setup_runner as runner


class Review(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.setup = self.root / "root/antizapret/setup"
        self.setup.parent.mkdir(parents=True)
        self.setup.write_text("ALTERNATIVE_CLIENT_IP=y\nALTERNATIVE_FAKE_IP=n\nSECRET=hidden\n")
        self.target = "a" * 40
        self.sha = "b" * 40
        self.base = {"setup.sh": b"read -e -i 1380 WARP_MTU\n", runner.UNIT: b"[Service]\n"}
        self.new = dict(self.base)
        self.truncated = False
        self.calls = []
        mock = patch.object(runner, "_github", side_effect=self.remote)
        mock.start()
        self.addCleanup(mock.stop)

    def remote(self, endpoint):
        self.calls.append(endpoint)
        if endpoint == "commits/main":
            return {"sha": self.sha, "commit": {"tree": {"sha": self.target}}}
        for oid, files in ((runner.BASE_TREE, self.base), (runner.REVIEWED_TREE, self.base), (self.target, self.new)):
            if endpoint == f"git/trees/{oid}?recursive=1":
                return dict(sha=oid, truncated=self.truncated,
                            tree=[dict(type="blob", mode="100644", sha=runner._blob_id(data), path=path)
                                  for path, data in files.items()])
            for data in files.values():
                blob = runner._blob_id(data)
                if endpoint == "git/blobs/" + blob:
                    return dict(sha=blob, encoding="base64", content=base64.b64encode(data).decode())
        self.fail(endpoint)

    def check_review(self, state="unverified"):
        report = runner.review_base(self.root)
        self.assertEqual(report["state"], state)
        self.assertFalse(report["apply"])
        self.assertNotIn("hidden", json.dumps(report))
        return report, "\n".join(runner.review_lines(report))

    def test_new_question_default_and_command_not_executed(self):
        marker = self.root / "executed"
        self.new["setup.sh"] = f"touch {marker}\nread -e -i 1280 WARP_MTU\nread NEW_FIELD\n".encode()
        with patch.object(subprocess, "run", side_effect=AssertionError):
            data, output = self.check_review()
        self.assertFalse(marker.exists())
        self.assertIn("может нарушить маршрутизацию", output)
        self.assertEqual(data["changes"]["questions"], {"added": 1, "removed": 0, "warp_mtu": True})
        self.assertIn("MTU WARP", output)
        self.assertNotIn("touch", output)

    def test_identical_questions_cannot_approve_code_changes(self):
        self.new["setup.sh"] += b"\nreboot\n"
        self.new["setup/etc/knot-resolver/kresd.conf"] = b"changed"
        self.new["../<unsafe>"] = b"ignored"
        self.new[runner.WATCHDOG] = b"new"
        data, output = self.check_review()
        self.assertEqual(data["changes"]["count"], 4)
        self.assertNotIn("questions", data["changes"])
        self.assertIn("сторож WARP", output)
        self.assertNotIn("unsafe", output)

    def test_list_changes_are_silent_but_do_not_approve_a_commit(self):
        import az_base_update
        self.assertEqual(runner.REVIEWED_COMMIT, az_base_update.NEW)
        folder = "setup/root/antizapret/download/"
        self.base[folder + "include-hosts.txt"] = b"old"
        self.base[folder + "remove-hosts.txt"] = b"old"
        self.new[folder + "include-hosts.txt"] = b"new"
        self.new[folder + "telegram-ips.txt"] = b"new"
        data, text = self.check_review()
        self.assertEqual(data["changes"]["count"], 0)
        self.assertIn("Код AntiZapret не изменился", text)
        self.assertNotIn(self.sha[:12], text)
        self.assertEqual(runner.code_change(runner.REVIEWED_COMMIT), (self.sha, False))
        self.new["setup/root/antizapret/parse.sh"] = b"new"
        self.assertEqual(runner.code_change(runner.REVIEWED_COMMIT), (self.sha, True))
        self.assertEqual(self.check_review()[0]["changes"]["count"], 1)
        self.truncated = True
        with self.assertRaises(ValueError):
            runner.code_change(runner.REVIEWED_COMMIT)

    def test_previous_unreviewed_commit_and_non_list_files(self):
        old = "c" * 40
        previous = dict(sha=old, commit=dict(tree=dict(sha=runner.BASE_TREE)))
        with patch.object(runner, "_github", side_effect=lambda url: previous if url == "commits/"+old else self.remote(url)):
            self.new["setup/root/antizapret/download/include-warp-hosts.txt"] = b"change"
            self.assertEqual(runner.code_change(old), (self.sha, False))
            self.new["setup/root/antizapret/download/update.sh"] = b"script"
            self.assertEqual(runner.code_change(old), (self.sha, True))
        for mode in ("100755", "120000"):
            entry = {"setup/root/antizapret/download/include-hosts.txt": (old, mode, "blob")}
            self.assertEqual(runner._code_files(entry), entry)

    def test_documentation_and_lists_do_not_mask_code_or_approve_a_revision(self):
        self.base.update({"README.md": b"old", "Keenetic.md": b"removed"})
        self.new.update({"README.md": b"new", "TP-Link.md": b"added", "docs/ru/router.md": b"guide"})
        for path in (None, "setup/root/antizapret/download/include-hosts.txt"):
            if path:
                self.new[path] = b"example.org"
            self.assertEqual(runner.code_change(runner.REVIEWED_COMMIT), (self.sha, False))
            report, text = self.check_review()
            self.assertEqual(report["changes"], {"count": 0, "sections": []})
            self.assertIn("Код AntiZapret не изменился", text)
            self.assertNotIn(self.sha[:12], text)
        self.new[runner.PARSER] = b"changed filter"
        self.assertEqual(runner.code_change(runner.REVIEWED_COMMIT), (self.sha, True))
        self.assertEqual(self.check_review()[0]["changes"], {"count": 1, "sections": ["обработка списков"]})

    def test_documentation_filter_is_limited_to_regular_document_files(self):
        for path in ("README.md", "docs/guide.md", "setup/root/antizapret/download/include-hosts.txt"):
            for mode, kind in (("100755", "blob"), ("120000", "blob"), ("160000", "commit")):
                entry = {path: (self.sha, mode, kind)}
                self.assertEqual(runner._code_files(entry), entry)
        for path in ("README.md.sh", "docs/setup.sh", "setup/root/antizapret/config/deny-ips.txt",
                     "setup/root/antizapret/download/update.sh", "setup/etc/systemd/system/extra.service"):
            entry = {path: (self.sha, "100644", "blob")}
            self.assertEqual(runner._code_files(entry), entry)

    def test_poll_recognizes_new_review_without_fetching_previous_revision(self):
        import az_base_update as base
        self.sha, self.target = base.NEW, runner.REVIEWED_TREE
        self.assertEqual(runner.code_change(base.REDIRECT_REV), (self.sha, False))
        self.assertEqual(self.calls, ["commits/main"])

    def test_sample_distinguishes_redirect_from_routes_with_local_dco_settings(self):
        import az_base_update as base
        paths = []
        for name in runner.OVPN_SAMPLES:
            path = self.root / name.removeprefix("setup/")
            path.parent.mkdir(parents=True, exist_ok=True)
            self.base[name] = base.IPV6_ADDRESS + base.IPV6_ONLY + base.OVPN_CIPHERS
            self.new[name] = base.IPV6_ADDRESS + base.IPV6_ROUTES + base.OVPN_CIPHERS
            path.write_bytes(base.IPV6_MARKER + base.IPV6_ADDRESS + base.IPV6_ONLY + base.OVPN_DCO_ON)
            paths.append(path)
        unit = self.root / runner.UNIT.removeprefix("setup/")
        unit.parent.mkdir(parents=True, exist_ok=True)
        unit.write_bytes(self.base[runner.UNIT])
        self.assertTrue(self.check_review()[0]["matches_base"])
        paths[0].write_bytes(base.IPV6_MARKER + base.IPV6_ADDRESS + base.IPV6_ROUTES + base.OVPN_DCO_ON)
        self.assertTrue(self.check_review()[0]["mixed"])
        paths[1].write_bytes(base.IPV6_ADDRESS + base.IPV6_ROUTES + base.OVPN_DCO_OFF)
        self.assertTrue(self.check_review()[0]["matches"])
        paths[1].write_bytes(paths[1].read_bytes().replace(b"::/3", b"::/2", 1))
        self.assertFalse(self.check_review()[0]["matches"])

    def test_poll_skips_over_reviewed_commit_and_subsequent_list_refresh(self):
        # The previous poll predates the reviewed code. The current head
        # includes that code plus newer lists and documentation.
        original = {"setup.sh": ("1"*40, "100644", "blob")}
        reviewed = {**original, runner.PARSER: ("2"*40, "100644", "blob")}
        latest = {**reviewed, "README.md": ("3"*40, "100644", "blob"),
                  "setup/root/antizapret/download/include-hosts.txt": ("4"*40, "100644", "blob")}
        trees = {runner.BASE_TREE: original, runner.REVIEWED_TREE: reviewed, self.target: latest}
        with patch.object(runner, "_tree", side_effect=trees.__getitem__):
            self.assertEqual(runner.code_change(runner.BASE_COMMIT), (self.sha, False))
            latest[runner.PARSER] = ("5"*40, "100644", "blob")
            self.assertEqual(runner.code_change(runner.BASE_COMMIT), (self.sha, True))

    def test_same_files_do_not_approve_unknown_commit(self):
        self.target = runner.BASE_TREE
        _, text = self.check_review()
        self.assertIn("ревизия другая", text)
        self.sha = runner.BASE_COMMIT
        self.check_review("reference")

    def test_failure_is_closed(self):
        self.truncated = True
        self.check_review("unavailable")
        self.truncated = False
        self.sha = runner.BASE_COMMIT
        self.check_review("unavailable")
        self.target = "../../other"
        self.calls.clear()
        self.check_review("unavailable")
        self.assertEqual(self.calls, ["commits/main"])
        with patch.object(runner, "_github", side_effect=subprocess.TimeoutExpired("curl", 9)):
            self.check_review("unavailable")

    def test_stock_choices_and_watchdog_are_local_only(self):
        path = self.root / "etc/amnezia/amneziawg/services.env"
        path.parent.mkdir(parents=True)
        path.write_text("BASE_ALTERNATIVE_FAKE_IP=y\n")
        wd = self.root / runner.WATCHDOG.removeprefix("setup/")
        wd.write_text("watch")
        unit = self.root / runner.UNIT.removeprefix("setup/")
        unit.parent.mkdir(parents=True)
        unit.write_text("ExecStartPost=/root/antizapret/watchdog.sh\n")
        _, output = self.check_review()
        self.assertIn("отличается от сохранённого", output)
        self.assertIn("есть в службе", output)
        self.assertIn("CLIENT IP · альтернативный", output)
        self.assertIn("FAKE IP · стандартный", output)
        wd.unlink()
        self.assertFalse(self.check_review()[0]["settings"]["watchdog"])

    def test_list_refresh_can_mix_revisions_without_a_full_upgrade(self):
        for name in runner.SAMPLES:
            self.base[name] = b"old"
            self.new[name] = b"new"
            path = self.root / name.removeprefix("setup/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"old")
        self.assertTrue(self.check_review()[0]["matches_base"])
        (self.setup.parent / "parse.sh").write_bytes(b"new")
        self.setup.write_text("WARP_MTU=1360\n")
        data, output = self.check_review()
        self.assertTrue(data["mixed"])
        self.assertIn("обеих ревизий", output)
        self.assertIn("1360", output)
        self.assertFalse(data["matches"])
        for name in runner.SAMPLES:
            (self.root / name.removeprefix("setup/")).write_bytes(b"new")
        self.assertTrue(self.check_review()[0]["matches"])
        (self.setup.parent / "client.sh").write_bytes(b"custom")
        self.assertFalse(self.check_review()[0]["mixed"])

    def test_repeat_does_not_create_false_baseline(self):
        report, _ = self.check_review()
        with patch.object(runner, "review_base", return_value=report), \
                patch.object(runner, "_write", side_effect=AssertionError), \
                patch.object(runner, "_remote_head", side_effect=AssertionError):
            for _ in range(2):
                info = runner.check_updates(antizapret_only=True)["antizapret"]
                self.assertFalse(info["known"])
                self.assertFalse(info["changed"])
                self.assertEqual(info["local"], "")

    def test_stock_fake_ip_changes_only_the_expected_defaults(self):
        raw = b'p.add_argument("--fake-cidr",default="198.18.0.0/15",help="198.18.0.0/15")\n'
        for client, prefix in (("y", b"172.30."), ("n", b"10.30.")):
            local = raw.replace(b"198.18.", prefix)
            settings = dict(ALTERNATIVE_CLIENT_IP=client, ALTERNATIVE_FAKE_IP="n")
            self.assertEqual(runner._proxy_blob(local, settings), runner._blob_id(raw))
            self.assertNotEqual(runner._proxy_blob(local + b"extra", settings), runner._blob_id(raw))
            self.assertNotEqual(runner._proxy_blob(local, {}), runner._blob_id(raw))
            settings["ALTERNATIVE_FAKE_IP"] = "y"
            self.assertNotEqual(runner._proxy_blob(local, settings), runner._blob_id(raw))

    def test_pinned_source_matches_installer(self):
        import az_base_update as base
        install = (ROOT / "overlay/bin/az_install_base.sh").read_text()
        self.assertIn(f'local ref="{runner.BASE_COMMIT}"', install)
        self.assertIn(f'local tree="{runner.BASE_TREE}"', install)
        self.assertEqual(base.OLD, runner.BASE_COMMIT)
        self.assertEqual(base.NEW, runner.REVIEWED_COMMIT)
        self.assertEqual(set(runner.PROTECTED_PARSERS),
                         {base.EARLIER_LOCAL_PARSE, base.PREVIOUS_LOCAL_PARSE, base.LOCAL[base.PARSE],
                          base.PRIOR_GUARDED_INITIAL, base.PRIOR_GUARDED_PARSE,
                          base.IPV6_LOCAL_PARSE, base.IPV6_GUARDED_PARSE,
                          base.GUARDED_INITIAL_PARSE, base.GUARDED_PARSE})
        for old, new in ((base.PRIOR_GUARDED_INITIAL, base.GUARDED_INITIAL_PARSE),
                         (base.PRIOR_GUARDED_PARSE, base.IPV6_GUARDED_PARSE),
                         (base.IPV6_LOCAL_PARSE, base.IPV6_GUARDED_PARSE)):
            self.assertEqual(runner.PROTECTED_PARSERS[old], runner.PROTECTED_PARSERS[new])
        self.assertEqual(runner.PROTECTED_PARSERS[base.GUARDED_PARSE],
                         runner.PROTECTED_PARSERS[base.LOCAL[base.PARSE]])
        self.assertEqual(runner.MANAGED_CONNECT, base.LOCAL[base.CONNECT])
        self.assertEqual(runner.CONNECT, "setup/" + base.CONNECT)


class OpenVPNTransition(unittest.TestCase):
    def test_stock_dco_toggle_preserves_mode_and_rejects_other_cipher_edits(self):
        import az_base_update as base
        name = base.OVPN + "antizapret-tcp.conf"
        common = b'port 50443\ntun-mtu 1420\nduplicate-cn\npush "block-outside-dns"\n'
        old = b"mode server\n" + common + base.OVPN_CIPHERS
        new = common + base.IPV6_ADDRESS + base.IPV6_ROUTES + base.OVPN_CIPHERS
        local = old.removesuffix(base.OVPN_CIPHERS).replace(b"1420", b"1416").replace(b"duplicate-cn", b"#duplicate-cn")
        with patch.dict(base.PINS, {name: (base.digest(old), base.digest(new))}):
            for tail in (base.OVPN_DCO_ON, base.OVPN_DCO_OFF):
                current = local + tail
                result = base.ovpn_upgrade(name, current, new)
                self.assertEqual(base.ovpn_settings(result), base.ovpn_settings(current))
                self.assertTrue(result.endswith(tail))
                self.assertFalse(base.needs_update(name, result))
                self.assertEqual(base.ovpn_generation(name, new.removesuffix(base.OVPN_CIPHERS) + tail), "stock")
            self.assertNotEqual(base.ovpn_settings(local + base.OVPN_DCO_ON),
                                base.ovpn_settings(local + base.OVPN_DCO_OFF))
            for tail in (b'data-ciphers "AES-128-GCM"\n', base.OVPN_DCO_ON + b"disable-dco\n",
                         base.OVPN_DCO_OFF + b"disable-dco\n", base.OVPN_CIPHERS + base.OVPN_DCO_ON,
                         base.OVPN_DCO_ON + b"route-nopull\n"):
                with self.subTest(tail=tail), self.assertRaises(base.Stop):
                    base.needs_update(name, local + tail)

    def test_only_reviewed_ipv6_changes_and_local_installer_options(self):
        import az_base_update as base
        for mode, port in (("antizapret", b"50443"), ("vpn", b"50080")):
            name = base.OVPN + mode + "-udp.conf"
            prefix = b"port " + port + b"\ntun-mtu 1420\nserver 10.29.0.0 255.255.248.0\n"
            prefix += b'push "dhcp-option DNS 10.29.0.1"\npush "block-outside-dns"\n'
            old = b"mode server\n" + prefix + (base.VPN_ROUTE if mode == "vpn" else b"") + b"user nobody\n"
            new = prefix + base.IPV6_ADDRESS + (base.VPN_DUAL if mode == "vpn" else base.IPV6_ROUTES)
            new += b"user nobody\ngroup nogroup\n"
            with self.subTest(mode=mode), patch.dict(base.PINS, {name: (base.digest(old), base.digest(new))}):
                current = old.replace(port, b"4444").replace(b"10.", b"172.").replace(b"1420", b"1360")
                result = base.ovpn_upgrade(name, current, new)
                self.assertEqual(base.ovpn_settings(result), base.ovpn_settings(current))
                self.assertEqual(result.count(base.IPV6_MARKER), 1)
                self.assertEqual(result.count(b'redirect-gateway'), int(mode == "vpn"))
                self.assertEqual(result.count(b'push "route-ipv6 '), 4 if mode == "antizapret" else 0)
                self.assertIn(b"172.29.0.1", result)
                self.assertIn(b"tun-mtu 1360", result)
                self.assertIn(b"port 4444", result)
                self.assertFalse(base.needs_update(name, result))
                self.assertFalse(base.needs_update(name, new))
                for bad in (current + b"local modification\n", result + base.IPV6_MARKER,
                            current.replace(b"block-outside-dns", b"redirect-gateway def1")):
                    with self.assertRaises(base.Stop):
                        base.needs_update(name, bad)

    def test_redirect_to_explicit_routes_preserves_dco_marker_and_local_settings(self):
        import az_base_update as base
        prefix = (b'port 50443\ntun-mtu 1420\nserver 10.29.0.0 255.255.248.0\n'
                  b'push "dhcp-option DNS 10.29.0.1"\npush "block-outside-dns"\n')
        target = prefix + base.IPV6_ADDRESS + base.IPV6_ROUTES + base.OVPN_CIPHERS
        previous = target.replace(base.IPV6_ROUTES, base.IPV6_ONLY)
        for name in base.AZ_SERVERS:
            with patch.dict(base.PINS, {name: ("unused", base.digest(target))}):
                for marker in (b"", base.IPV6_MARKER):
                    for tail in (base.OVPN_CIPHERS, base.OVPN_DCO_ON, base.OVPN_DCO_OFF):
                        local = prefix.replace(b"10.", b"172.").replace(b"50443", b"4111").replace(b"1420", b"1360")
                        before = local + marker + base.IPV6_ADDRESS + base.IPV6_ONLY + tail
                        self.assertEqual(base.ovpn_template(name, before), previous)
                        self.assertTrue(base.needs_update(name, before))
                        result = base.ovpn_upgrade(name, before, target)
                        self.assertEqual(result, before.replace(base.IPV6_ONLY, base.IPV6_ROUTES))
                        self.assertEqual(base.ovpn_template(name, result), target)
                        self.assertFalse(base.needs_update(name, result))
                        with self.assertRaises(base.Stop):
                            base.ovpn_upgrade(name, result, target)
                for bad in (previous + base.IPV6_ONLY, previous.replace(b"!ipv4", b"ipv4"),
                            target.replace(b"fc00::/7", b"fc00::/8"), target + base.IPV6_ONLY,
                            target.replace(b"3000::/4", b"2000::/4")):
                    with self.assertRaises(base.Stop):
                        base.needs_update(name, bad)

    def test_activation_explains_deferred_changes(self):
        import az_base_update as base
        message = base.activation({base.CONNECT, base.DNS})
        self.assertIn("при следующем запуске OpenVPN", message)
        self.assertIn("DNS", message)
        self.assertNotIn("перезагруз", base.activation({base.CONNECT}))
        self.assertNotIn("OpenVPN", base.activation({base.PARSE}))
        self.assertIn("при следующем запуске OpenVPN", base.activation(set(base.AZ_SERVERS)))


class Transaction(unittest.TestCase):
    def test_plan_warns_even_when_transition_is_unavailable(self):
        stamp, lines = self.base.plan(self.root)
        self.assertIsNone(stamp)
        self.assertIn("может нарушить маршрутизацию", "\n".join(lines))
        self.assertIn("FAKE IP", lines[-1])

    def setUp(self):
        import az_base_update as base
        self.base = base
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.state = self.root/base.STATE
        self.state.mkdir(mode=0o700, parents=True)
        self.original = {}
        self.meta = {}
        self.after = {}
        for name in base.PINS:
            path = self.root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            if name != base.WATCHDOG:
                path.write_bytes(b"original")
                path.chmod(0o750)
            self.original[name], self.meta[name] = base.snapshot(path)
            self.after[name] = ("new "+name).encode()
        base.stage(self.root, self.state, self.original, self.meta, self.after, "kit")

    def change(self, name):
        self.base.replace(self.root, name, self.meta[name], self.after[name])

    def test_previous_dns_guard_upgrades_only_the_reviewed_body(self):
        base = self.base
        prefix = b"#!/bin/bash\npython3 - <<'AZ_DNS_GUARD' || exit 1\n"
        suffix = b"\nmain(sys.argv[1])\nAZ_DNS_GUARD\necho keep-warp\n"
        previous = prefix + b"old" + suffix
        updated = prefix + base.dns_helper() + suffix
        (self.root/base.AZ/"setup").write_text("setup")
        base.register(self.root, "install")
        for old, new in (("PRIOR_GUARDED_INITIAL", "GUARDED_INITIAL_PARSE"),
                         ("PRIOR_GUARDED_PARSE", "IPV6_GUARDED_PARSE")):
            with (self.subTest(variant=old), patch.object(base, old, base.digest(previous)),
                  patch.object(base, new, base.digest(updated)), patch.object(base, "fetch") as fetch):
                self.assertEqual(base.verified_parser(previous), updated)
                self.assertEqual(base.verified_parser(updated), updated)
                with self.assertRaises(base.Stop):
                    base.verified_parser(previous + b"# local edit\n")
                with patch.object(base, "dns_helper", return_value=b"changed"), self.assertRaises(base.Stop):
                    base.verified_parser(previous)
                if new == "IPV6_GUARDED_PARSE":
                    self.assertTrue(base.needs_update(base.PARSE, previous, guarded=True))
                    # Updating only the guard still leaves the older WARP code.
                    self.assertTrue(base.needs_update(base.PARSE, updated, guarded=True))
                fetch.assert_not_called()

    def test_early_recovery_accepts_only_known_guard_definitions(self):
        base = self.base
        units = self.root / "etc/systemd/system"
        units.mkdir(parents=True, exist_ok=True)
        guard = units / base.WATCH
        with patch.object(base, "reload_units"):
            base.guard(self.root, True)
            text = guard.read_text()
            self.assertIn("NoNewPrivileges=yes", text)
            protection = "ReadOnlyPaths=-/opt/antizapret-awg\n"
            self.assertIn(protection, text)
            self.assertNotIn("CAP_NET_ADMIN", text)
            legacy = text[:text.index("NoNewPrivileges=")] + text[text.index("ExecStart="):]
            for old in (legacy, text.replace(protection, "")):
                guard.write_text(old)
                base.guard(self.root, True)
                self.assertEqual(guard.read_text(), text)
            guard.write_text(text.replace("ReadOnlyPaths=", "ReadWritePaths="))
            with self.assertRaises(base.Stop):
                base.guard(self.root, True)
            guard.write_text(legacy + "Environment=FOREIGN=1\n")
            with self.assertRaises(base.Stop):
                base.guard(self.root, False)
            self.assertTrue(guard.exists())

    @unittest.skipUnless(sys.platform == "linux", "process interruption on Linux")
    def test_kill_after_first_write_and_during_rollback(self):
        import os
        import signal

        def interrupted(action, *args):
            pid = os.fork()
            if pid == 0:
                try:
                    action(*args)
                finally:
                    os._exit(1)
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), -signal.SIGKILL)

        original = self.base.replace
        def kill_after_write(*args):
            original(*args)
            os.kill(os.getpid(), signal.SIGKILL)

        for count in (1, 3, list(self.base.PINS).index(self.base.CONNECT) + 1, len(self.base.PINS)):
            with self.subTest(count=count):
                if count != 1:
                    self.base.stage(self.root, self.state, self.original, self.meta, self.after, "kit")
                for name in list(self.base.PINS)[:count-1]:
                    self.change(name)
                with patch.object(self.base, "replace", side_effect=kill_after_write):
                    interrupted(self.change, list(self.base.PINS)[count-1])
                    interrupted(self.base.rollback, self.root)
                self.assertTrue((self.state/"pending.json").exists())
                self.base.rollback(self.root)
                self.assertFalse((self.state/"pending.json").exists())
                for key in self.meta:
                    self.assertEqual(self.base.snapshot(self.root/key), (self.original[key], self.meta[key]))

    def test_interrupted_apply_and_repeated_recovery(self):
        for name in list(self.base.PINS)[:3]:
            self.change(name)
        self.base.rollback(self.root)
        self.base.rollback(self.root)
        self.assertIn("Откат выполнен", self.base.status(self.root))
        for name in self.meta:
            self.assertEqual(self.base.snapshot(self.root/name), (self.original[name], self.meta[name]))

    def test_rollback_of_previous_target_only_with_recognized_journal(self):
        base = self.base
        self.change(base.PARSE)
        pending = self.state/"pending.json"
        record = json.loads(pending.read_bytes())
        base.save(self.state, pending.name, dict(record, target="a"*40))
        with self.assertRaises(base.Stop):
            base.rollback(self.root)
        self.assertEqual((self.root/base.PARSE).read_bytes(), self.after[base.PARSE])
        for revision in (base.PREVIOUS, base.REDIRECT_REV, base.IPV6_REV):
            with self.subTest(revision=revision):
                if not pending.exists():
                    base.stage(self.root, self.state, self.original, self.meta, self.after, "kit")
                    self.change(base.PARSE)
                base.save(self.state, pending.name, dict(record, target=revision))
                base.rollback(self.root)
                self.assertFalse(pending.exists())
                self.assertEqual(base.snapshot(self.root/base.PARSE), (self.original[base.PARSE], self.meta[base.PARSE]))

    def test_already_merged_dns_is_left_alone(self):
        base = self.base
        dns = b"local antizapret_dns = 3\npolicy.PASS = function(state, _)\n\treturn nil\nend\nview:addr(local_rule)\n"
        block = b"local function upstream(dns)\nreturn dns\nend\n"
        dns += block + b"local alternative_dns = 8 -- Alternative DNS\n"
        with (patch.object(base, "fetch", side_effect=AssertionError),
              patch.object(base.sp, "run", side_effect=AssertionError),
              patch.object(base, "NEW_RESOLVERS", base.digest(block))):
            self.assertEqual(base.prepare(self.root, {base.DNS: dns}, self.state), {base.DNS: dns})
            for bad in (dns.replace(b"return dns", b"return 1"), dns.replace(b" = 8", b" = 7"), dns + block):
                with self.assertRaises(base.Stop):
                    base.needs_update(base.DNS, bad)

    def test_dns_migration_only_reassigns_stock_opennic(self):
        base = self.base
        old_block = b"local function upstream(dns)\nreturn old\nend\n"
        new_block = old_block.replace(b"old", b"new")
        previous = (b"local antizapret_dns = 6\nlocal vpn_dns = 2\nlocal proxy_dns = vpn_dns\n"
                    b"local alternative_dns = 7 -- Alternative DNS\n" + old_block + base.PASS_RULE
                    + b"\nview:addr(local_rule)\nnet.listen('10.0.0.1')\n")
        expected = previous.replace(old_block, new_block).replace(b" = 7", b" = 8")
        with (patch.object(base, "OLD_RESOLVERS", base.digest(old_block)),
              patch.object(base, "NEW_RESOLVERS", base.digest(new_block)),
              patch.object(base, "fetch", side_effect=AssertionError)):
            self.assertEqual(base.upgrade_dns(self.root, self.state, previous, expected), expected)
            for bad in (previous.replace(b" = 6", b" = 7"), previous.replace(b" = 7", b" = 2"),
                        previous + b"local rule = upstream(7)\n"):
                with self.assertRaises(base.Stop):
                    base.needs_update(base.DNS, bad)

    def test_foreign_edit_and_bad_copy_keep_journal(self):
        self.change(self.base.CLIENT)
        path = self.root/self.base.CLIENT
        path.write_bytes(b"concurrent")
        with self.assertRaises(ValueError):
            self.base.rollback(self.root)
        self.assertEqual(path.read_bytes(), b"concurrent")
        path.write_bytes(self.after[self.base.CLIENT])
        (self.state/"1").write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            self.base.rollback(self.root)
        self.assertTrue((self.state/"pending.json").is_file())
        self.assertEqual(path.read_bytes(), self.after[self.base.CLIENT])

    def test_never_follow_links_or_unverified_cache(self):
        path = self.root/self.base.WATCHDOG
        path.symlink_to(self.root/self.base.CLIENT)
        with self.assertRaises(ValueError):
            self.change(self.base.WATCHDOG)
        cache = self.root/"var/cache/az-hub-base"
        cache.mkdir(parents=True)
        (cache/self.base.PINS[self.base.CLIENT][1]).write_bytes(b"unverified")
        with self.assertRaises(ValueError):
            self.base.fetch(self.root, self.base.CLIENT, 1)

    def test_dns_additions_preserve_custom_views_and_warp(self):
        block = b"local function upstream(dns)\nreturn dns\nend\n"
        old = block + b"one\ntwo\nthree\nfour\n"
        new = old.replace(b"one", b"one\n" + self.base.PASS_RULE)
        current = old.replace(b"four", b"view:addr('172.29.90.0/24')")
        with (patch.object(self.base, "NEW_RESOLVERS", self.base.digest(block)),
              patch.object(self.base, "fetch", side_effect=[new, old])):
            data = self.base.prepare(self.root, {self.base.DNS:current}, self.state)
        self.assertEqual(data[self.base.DNS], current.replace(b"one", b"one\n" + self.base.PASS_RULE))
        setup = self.root/self.base.AZ/"setup"
        setup.write_text("WARP_MTU=1360\nALTERNATIVE_CLIENT_IP=y\nALTERNATIVE_FAKE_IP=y\n")
        warp = self.root/"etc/wireguard/warp.conf"
        warp.parent.mkdir(parents=True)
        warp.write_text("MTU = 1360\n")
        before = self.base.protected(self.root)
        warp.write_text("MTU = 1280\n")
        self.assertNotEqual(before, self.base.protected(self.root))
        self.assertEqual(setup.read_text().splitlines()[0], "WARP_MTU=1360")

    def test_resolver_bindings_cannot_be_shadowed(self):
        block = b"local function upstream(dns)\nreturn dns\nend\n"
        old = block + b"one\nnet.listen('127.1.1.1', 53)\n"
        new = old.replace(b"one", b"one\n" + self.base.PASS_RULE + b"\nnet.listen('127.2.2.2', 53)")
        with (patch.object(self.base, "NEW_RESOLVERS", self.base.digest(block)),
              patch.object(self.base, "fetch", side_effect=[new, old])):
            with self.assertRaisesRegex(ValueError, "правила DNS"):
                self.base.prepare(self.root, {self.base.DNS:old}, self.state)

    def test_client_dns_pins_routes_profiles_and_openvpn_push(self):
        def put(name, data):
            path = self.root/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data)
            return path
        put("etc/wireguard/antizapret.conf","Address = 10.29.8.1/24\n")
        profile = put("opt/antizapret-awg/clients/antizapret3/a.conf",
                      "DNS = 10.29.8.1, 10.29.8.1\nAllowedIPs = 10.29.8.1/32\n")
        server = put("etc/openvpn/server/antizapret-udp.conf",
                     'server 10.29.0.0 255.255.248.0\npush "dhcp-option DNS 10.29.0.1"\n')
        resolver = (b"view:addr('10.29.8.0/21', kres.str2ip('10.29.8.1'))\n"
                    b"view:addr('10.29.0.0/21', kres.str2ip('10.29.0.1'))\n")
        keep = self.base.protected(self.root)
        self.assertIn("внутренних адресов 2", self.base.client_dns(self.root,resolver,keep))
        with self.assertRaisesRegex(ValueError, "Knot"):
            self.base.client_dns(self.root, resolver.splitlines()[1], self.base.protected(self.root))
        server.write_text('push "dhcp-option DNS 1.1.1.1"\n')
        copy = self.base.protected(self.root)
        self.base.client_dns(self.root, resolver, copy)
        self.assertNotEqual(keep,copy)
        profile.write_text("DNS = 10.29.8.1\nAllowedIPs = 198.18.0.0/15\n")
        with self.assertRaisesRegex(ValueError, "AllowedIPs"):
            self.base.client_dns(self.root, resolver, copy)
        profile.write_text("DNS = 10.29.8.1\nAllowedIPs = 0.0.0.0/0\n")
        self.base.client_dns(self.root, resolver, copy)

    def test_management_requires_confirmation_and_fresh_review(self):
        base = self.base
        (self.state/"pending.json").unlink()
        (self.root/"run").mkdir()
        (self.root/base.AZ/"setup").write_text("setup")
        receipt = self.root/base.RECEIPT
        with patch.object(base, "_review") as review:
            self.assertIsNone(base.plan(self.root)[0])
            review.assert_not_called()
        with patch.object(base.os, "geteuid", return_value=0), patch.object(sys.stdin, "isatty", return_value=True), \
                patch.object(base, "identity", return_value=b"installation "), patch.object(base, "_review") as review, \
                patch("builtins.input", side_effect=["нет", "ПРИНЯТЬ"]), patch("builtins.print"):
            review.side_effect = [("plan", []), ("plan", []), ("changed", [])]
            with self.assertRaisesRegex(base.Stop, "Отменено"):
                base.cli(self.root, "adopt")
            with self.assertRaisesRegex(base.Stop, "устарел"):
                base.cli(self.root, "adopt")
        self.assertFalse(receipt.exists())
        base.register(self.root, "install")
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
        (self.root/base.AZ).rename(self.root/"old")
        receipt.parent.mkdir()
        receipt.write_bytes((self.root/"old"/receipt.name).read_bytes())
        self.assertIn("adopt", base.plan(self.root)[1][0])
        receipt.write_bytes(b"invalid")
        self.assertIsNone(base.plan(self.root)[0])

    def test_setup_mismatch_stops_before_download(self):
        setup = self.root/self.base.AZ/"setup"
        setup.write_text("ALTERNATIVE_CLIENT_IP=y\nALTERNATIVE_FAKE_IP=n\nWARP_MTU=1320\n")
        saved = self.root/"etc/amnezia/amneziawg/services.env"
        saved.parent.mkdir(parents=True)
        saved.write_text("BASE_ALTERNATIVE_CLIENT_IP=n\n")
        self.base.register(self.root, "install")
        with self.assertRaisesRegex(ValueError, "Подсети"):
            self.base.inspect(self.root)


if __name__ == "__main__":
    unittest.main()
