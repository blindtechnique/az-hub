"""Exercise the interactive installer in a PTY without touching host services."""
import contextlib
import io
import os
import sys
from pathlib import Path
import pty
import shutil
import socket
import subprocess
import tempfile
import unittest
import unittest.mock


ROOT = Path(__file__).resolve().parents[1]


sys.path.insert(0, str(ROOT / "overlay/bin"))
import az_install_checks as checks
import az_install_plan as planner


class StateFormat(unittest.TestCase):
    def test_interrupted_publish_keeps_both_files(self):
        with tempfile.TemporaryDirectory() as root:
            target, draft = Path(root) / "state", Path(root) / "draft"
            target.write_bytes(b"AWG_VER=2\n")
            draft.write_text(checks.render_state("medium", "tls", "", "", "chrome",
                                                 "0", "", "1320", "test.example", "both"))
            with unittest.mock.patch("az_install_state.os.replace", side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    planner.main("publish", str(target), str(draft))
            self.assertEqual(target.read_bytes(), b"AWG_VER=2\n")
            self.assertEqual(set(Path(root).iterdir()), {target, draft})
            planner.main("publish", str(target), str(draft))
            self.assertEqual(target.read_bytes(), draft.read_bytes())
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)

    def test_saved_settings_are_literals(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "state"
            path.write_text("# existing\nAWG_VER=2\nAWG_MTU='1510'\nAWG_HOST=\"old.example\"\n"
                            "AWG_BOT_TOKEN='123:old_token'\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                planner.main("layer", str(path), "", "high", "", "", "", "")
            self.assertEqual(out.getvalue().splitlines(),
                             ["2", "high", "", "", "", "chrome", "1510", "old.example", "0", "", "end"])
            path.write_text("AWG_TEMPLATE=$(echo web)\n")
            with self.assertRaises(ValueError):
                planner.main("layer", str(path), "", "", "", "", "", "")

    def test_piped_input_preserves_next_answer(self):
        with tempfile.TemporaryDirectory() as root:
            script = 'python3 -EBs overlay/bin/az_install_plan.py draft "$1" 3 "" "" "" "" "" ' \
                     '0 0 0 "" 0 0 0 "" "" "" "" "" "" || exit 2\nread -r next; echo "$next"'
            run = subprocess.run(["bash", "-c", script, "_", root + "/state"], cwd=ROOT, capture_output=True,
                                 input="3\n4\n3\n2\n4\n60\n1288\n1\n\n\nnext-answer\n", text=True, timeout=5)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stdout.splitlines(), ["3", "medium", "web", "high", "", "firefox", "1288",
                                                      "", "", "", "", "", "ask", "", "", "end", "next-answer"])

    def test_contract_install_state(self):
        args = ["state", "high", "tls", "low", "dns", "chrome", "1",
                "42,77", "1320", "node.example", "both"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(checks.main(args), 0)
        self.assertEqual(out.getvalue(), (
            "AWG_PRESET='high'\nAWG_TEMPLATE='tls'\nAWG_PRESET3='low'\nAWG_TEMPLATE3='dns'\n"
            "AWG_FP='chrome'\nAWG_BOT_INSTALL='1'\nAWG_BOT_TOKEN=''\nAWG_BOT_ADMINS='42,77'\n"
            "AWG_MTU='1320'\nAWG_HOST='node.example'\nAWG_VER='both'\n"))
        for index, value in ((1, "x'"), (6, "2"), (7, "42,,77"), (8, "$(id)"),
                             (9, "-example"), (10, "4")):
            invalid = args.copy()
            invalid[index] = value
            with self.subTest(index=index), contextlib.redirect_stdout(io.StringIO()) as output, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(checks.main(invalid), 2)
                self.assertEqual(output.getvalue(), "")

    def test_contract_kernel_headers(self):
        images = ["ii linux-image-aws linux-image-unsigned-7.0.0-1-aws, linux-modules",
                  "ii linux-image-generic linux-image-6.8.0-2-generic",
                  "rc linux-image-old linux-image-6.8.0-2-aws",
                  "ii linux-image-6.8.0-1-aws linux-image-6.8.0-1-aws"]
        args = ["headers", "ubuntu", "6.8.0-1-aws", "aws", "amd64"]
        with unittest.mock.patch("sys.stdin", io.StringIO("\n".join(images * 2))), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(checks.main(args), 0)
            self.assertEqual(out.getvalue(), "linux-headers-aws\n")
        self.assertEqual(checks.header_packages(*args[1:], []), ["linux-headers-aws"])
        for family in ("cloud-amd64", "rt-amd64", "amd64"):
            self.assertEqual(checks.header_packages("debian", "6.12-" + family, family, "amd64", []),
                             ["linux-headers-" + family])
        with unittest.mock.patch("sys.stdin", io.StringIO()):
            self.assertEqual(checks.main(["headers", "debian", "6.12-other", "other", "amd64"]), 1)

    def test_contract_install_arguments(self):
        self.assertEqual(checks.main(["domain", ""]), 0)
        self.assertEqual(checks.main(["domain", "x..y"]), 2)
        self.assertEqual(checks.main(["state"]), 2)
        args = ["cli", "low", "", "tls", "", "safari", "1,65535", ""]
        self.assertEqual(checks.main(args), 0)
        for index, value in ((1, "bad"), (4, "bad"), (5, "bad"), (6, "1,1"),
                             (6, "0,2"), (6, "3,65536"), (7, "42,1")):
            invalid = args.copy()
            invalid[index] = value
            with self.subTest(value=value), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(checks.main(invalid), 2)


class Components(unittest.TestCase):
    def setUp(self, *, wizard=False):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        if wizard:
            shutil.copytree(ROOT / "overlay", self.root / "overlay", ignore=shutil.ignore_patterns("__pycache__"))
        else:
            folder = Path("overlay/bin")
            (self.root / folder).mkdir(parents=True)
            for name in ("az_install_checks", "az_install_state", "az_install", "az_prompt",
                         "az_install_plan", "component_bundle"):
                path = folder / (name + ".py")
                (self.root / path).write_bytes((ROOT / path).read_bytes())
        (self.root / "patches").mkdir()
        (self.root / "patches/antizapret-awg-integration.sh").touch()
        (self.root / "vless").mkdir()
        (self.root / "vless/manage.py").touch()
        (self.root / "vless/page_setup.py").write_text(
            "import sys\nassert sys.argv[1:] in ([], ['--first'])\n"
        )
        (self.root / "vless/setup_vless.py").write_text(
            "import os, sys\nwith open(os.environ['TRACE'], 'a') as f: print(sys.argv[1], file=f)\n"
            "sys.exit(int(os.getenv('VLESS_RC', '0')))\n"
        )
        # Keep the actual loader, argument parser, menus and VLESS dispatch.
        # Redirect every module before any of the privileged steps can run.
        def sandbox(path):
            src = (ROOT / path).read_text().replace('$(id -u)', '0')
            for prefix in ('/etc/', '/opt/', '/usr/local/', '/root/', '/var/lib/az-hub/'):
                src = src.replace(prefix, str(self.root) + prefix)
            return src.replace("/run/az-hub-", str(self.root / "az-hub-"))

        for module in (ROOT / "overlay/bin").glob("az_install_*.sh"):
            path = module.relative_to(ROOT)
            (self.root / path).write_text(sandbox(path).replace("collect_choices() {", "real_choices() {"))
        src = sandbox("install.sh").removesuffix("\nmain\n")
        self.assertTrue(src.rstrip().endswith('}'))
        (self.root / "install.sh").write_text(src + """
base_installed() { return 0; }
layer_installed() { test -e "$REPO_DIR/awg"; }
collect_choices() {
    echo "choose $CLI_AWG_VER" >>"$TRACE"
    if [ "${REAL_CHOICES:-0}" = 1 ]; then real_choices "$@"; fi
}
awg_layer() { publish_choices; echo awg >>"$TRACE"; return "${AWG_RC:-0}"; }
menu_existing() { echo existing >>"$TRACE"; exit 0; }
update_layer() { echo update >>"$TRACE"; }
plan_entry() { echo plan >>"$TRACE"; echo "$REPO_BRANCH" > "$TRACE.channel"; }
main
""")

    def launch(self, answers, *args, rc=0, **env):
        trace = self.root / "trace"
        trace.write_text("")
        master, slave = pty.openpty()
        try:
            if answers is not None:
                os.write(master, answers.encode())
            run = subprocess.run(
                ["bash", "install.sh", *args], cwd=self.root, start_new_session=True,
                stdin=slave if answers is not None else subprocess.DEVNULL,
                env={**os.environ, "TRACE":str(trace), "AWG_REPO_BRANCH":"alpha", **env},
                capture_output=True, text=True, timeout=6,
            )
        finally:
            os.close(slave)
            os.close(master)
        self.assertEqual(run.returncode, rc, run.stdout + run.stderr)
        return trace.read_text().splitlines()

    def test_base_requires_both_confirmations_before_packages(self):
        guard = self.root / "overlay/bin/base_network.py"
        guard.parent.mkdir(parents=True, exist_ok=True)
        guard.with_name("az_base_install.py").write_text("print('none')\n")
        guard.write_text("import sys\nassert sys.stdin.isatty() and sys.argv[1:] == ['preview']\nprint('a'*64)\n")
        script = self.root / "install.sh"
        script.write_text(script.read_text().removesuffix("main\n") + """
base_installed() { return 1; }
preflight_base() { :; }
apt-get() { echo packages >>"$TRACE"; exit 91; }
main
""")
        for ref in ("main", "b" * 40, "--help"):
            with self.subTest(ref=ref):
                self.assertEqual(self.launch("да\ny\n", "--install-base", rc=2, ANTIZAPRET_REF=ref), [])
        for answers in ("\n", "no\n", "typo\nn\n", "y\n\n"):
            with self.subTest(answers=answers):
                self.assertEqual(self.launch(answers, "--install-base", rc=2), [])
        self.assertEqual(self.launch("да\ny\n", "--install-base", rc=91), ["packages"])

    def test_real_plan_matches_preset_on_existing_base(self):
        # Let both paths run the real awg_layer. Stop at the mocked integration boundary.
        launcher = self.root / "install.sh"
        launcher.write_text(launcher.read_text().split('\nawg_layer() { publish_choices;')[0] + "\nmain\n")
        trace = self.root / "trace"
        integration = self.root / "patches/antizapret-awg-integration.sh"
        integration.write_text('echo "$*" >>"$TRACE"\n[[ " $* " == *" --plan "* ]] || exit 17\n')
        (self.root / "awg").touch()
        etc = self.root / "etc/amnezia/amneziawg"
        etc.mkdir(parents=True)
        config = self.root / "root/antizapret/setup.cfg"
        config.parent.mkdir(parents=True)
        config.write_bytes(b"VPN_SUBNET=10.63.92.0/24\nDNS=10.63.92.5\n")
        ports = etc / "services.env"
        ports.write_bytes(b"AZ_PORT=31111\nVPN_PORT=32222\n")
        client = etc / "client.conf"
        client.write_bytes(b"[Peer]\nEndpoint = example.org:31111\n")
        originals = {p: p.read_bytes() for p in (config, ports, client)}
        state = self.root / "opt/antizapret-awg/install-state.env"
        state.parent.mkdir(parents=True)
        old = checks.render_state("low", "web", "high", "tls", "safari", "0", "", "1280", "my.example", "2")
        state.write_text(old)
        args = ("--preset", "medium", "--template", "dns", "--no-bot")
        plan = self.launch(None, "--plan", *args, REAL_CHOICES="1")
        self.assertEqual(state.read_text(), old)
        actual = self.launch(None, *args, rc=17, REAL_CHOICES="1")
        self.assertEqual(plan[0].replace(" --plan", ""), actual[-1])
        self.assertEqual(trace.read_text().splitlines()[-1], "--awg 2 --reconfigure --preset medium --template dns "
                         "--fp safari --mtu 1280 --host my.example --preset3 high --template3 tls")
        self.assertEqual(state.read_text(), old)
        self.assertEqual(originals, {p: p.read_bytes() for p in originals})

    def test_install_channel(self):
        def channel(explicit=""):
            self.assertEqual(self.launch(None, "--plan", AWG_REPO_BRANCH=explicit), ["plan"])
            return (self.root / "trace.channel").read_text().strip()

        self.assertEqual(channel(), "alpha")
        saved = self.root / "opt/antizapret-awg/.layer-branch"
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.with_name(".hub-channel").write_text("main\n")
        self.assertEqual(channel(), "main")
        saved.write_text("alpha\n")
        self.assertEqual(channel(), "alpha")
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=self.root, check=True)
        self.assertEqual(channel(), "main")
        self.assertEqual(channel("alpha"), "alpha")
        for args in (("-c", "user.name=Lab", "-c", "user.email=lab@example.invalid",
                      "-c", "commit.gpgsign=false", "commit", "-qm", "test", "--allow-empty"),
                     ("tag", "v1.5.0"), ("checkout", "-q", "--detach", "v1.5.0")):
            subprocess.run(["git", *args], cwd=self.root, check=True)
        self.assertEqual(channel(), "main")
        self.assertEqual(channel("alpha"), "alpha")
        self.assertEqual(subprocess.check_output(["git", "branch", "--show-current"], cwd=self.root), b"")
        subprocess.run(["git", "switch", "-qc", "alpha"], cwd=self.root, check=True)
        self.assertEqual(channel(), "alpha")

    def test_invalid_args_stop_before_plan_or_install(self):
        for args in (("--awg", "3.2"), ("--awg", "3.2", "--plan"),
                     ("--awg3-mtu", "1279"), ("--awg3-mtu", "1421"), ("--awg3-mtu", "13x0"),
                     ("--awg", "2", "--awg3-mtu", "1280"), ("--awg3-mtu",),
                     ("--awg-ports", "1234,5555,2345"), ("--awg3-ports", ""),
                     ("--awg3-ports", "1234,65536", "--plan"),
                     ("--awg-ports", "1234,2345", "--awg3-ports", "3456,2345"),
                     ("--preset", "medum"), ("--template3", "qiuc"), ("--fp", "ff"),
                     ("--update", "--remove-bot")):
            with self.subTest(args=args):
                self.assertEqual(self.launch(None, *args, rc=2), [])
        self.assertEqual(self.launch(None, "--awg", "2.0"), ["choose 2", "awg"])

    def test_awg_parameter_contract(self):
        for flag, value in (("--awg-ports", "01,2"), ("--awg3-ports", "65536,2"),
                            ("--awg3-ports", "10,10"), ("--awg-ports", "10,20\n"),
                            ("--fp", "unknown"), ("--template3", "авто")):
            with self.subTest(flag=flag, value=value):
                self.assertEqual(self.launch(None, flag, value, "--plan", rc=2), [])
        (self.root / "awg").touch()
        self.assertEqual(self.launch(None, "--plan", "--awg", "both", "--preset", "router",
                                     "--fp", "firefox", "--template3", "web",
                                     "--awg-ports", "1,65535", "--awg3-ports", "2,65534"), ["plan"])

    def test_new_udp_ports(self):
        for flag in ("--awg-ports", "--awg3-ports"):
            self.assertEqual(self.launch(None, flag, "51443,34567", "--plan", rc=2), [])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
                busy.bind(("127.0.0.1", 0))
                port = busy.getsockname()[1]
                other = 34568 if port == 34567 else 34567
                self.assertEqual(self.launch(None, flag, f"{port},{other}", rc=2), [])
                self.assertEqual(self.launch(None, flag, f"{other},{port}", "--plan", rc=2), [])
                self.assertEqual(busy.getsockname()[1], port)

    def test_typos_retry_or_cancel(self):
        self.assertEqual(self.launch("2\nn\n" + "9\n" * 5, REAL_CHOICES="1", rc=2), ["choose 3"])
        state = self.root / "opt/antizapret-awg/install-state.env"
        self.assertFalse(state.exists())
        self.assertEqual(self.launch("3\nn\n3\n1 2\n99\n4\n3\n2\n4\n1501\n1288\n1\n\n\n\n\nn\n",
                                     REAL_CHOICES="1"), ["choose both", "awg"])
        self.assertIn("AWG_MTU='1288'", state.read_text())
        self.assertIn("AWG_PRESET3='high'", state.read_text())

    def test_custom_host_is_data(self):
        for host in ("https://bad.example/", "example.org';exit 0;#", "a..b"):
            with self.subTest(host=host):
                self.assertEqual(self.launch("1\nn\n3\n0\n1\n1\n2\n"+host+"\nn\n",
                                             REAL_CHOICES="1", rc=2), ["choose 2"])
                self.assertFalse((self.root / "opt/antizapret-awg/install-state.env").exists())

    def test_all_combinations(self):
        for number, version in enumerate(("2", "3", "both"), 1):
            with self.subTest(version=version):
                awg = ["choose " + version, "awg"]
                self.assertEqual(self.launch(f"{number}\nнет\n"), awg)
                self.assertEqual(self.launch(f"{number}\nда\n"), awg + ["install"])
        self.assertEqual(self.launch("4\n"), ["install"])

    def test_defaults_cancel_and_invalid_choice(self):
        self.assertEqual(self.launch("\n\n"), ["choose both", "awg", "install"])
        self.assertEqual(self.launch("9\n0\n"), [])

    def test_only_31_collects_its_own_preset(self):
        # Select 3.1 + VLESS, high preset, Web, Firefox, no 2.0 MTU prompt, default domain, no bot.
        self.assertEqual(self.launch("2\ny\n4\n3\n2\n1\n\n\nn\n", REAL_CHOICES="1"),
                         ["choose 3", "awg", "install"])
        state = (self.root / "opt/antizapret-awg/install-state.env").read_text()
        for field in ("AWG_VER='3'", "AWG_PRESET3='high'", "AWG_TEMPLATE='web'",
                      "AWG_FP='firefox'", "AWG_MTU='1320'", "AWG_BOT_INSTALL='0'"):
            self.assertIn(field, state)
        self.assertNotIn("VLESS", state)

    def test_failures_do_not_start_or_repeat_other_component(self):
        self.assertEqual(self.launch("2\ny\n", AWG_RC="7", rc=7), ["choose 3", "awg"])
        self.assertEqual(self.launch("1\ny\n", VLESS_RC="8", rc=8),
                         ["choose 2", "awg", "install"])

    def test_installed(self):
        ctl = self.root / "usr/local/bin/az-vless"
        ctl.parent.mkdir(parents=True)
        ctl.touch(mode=0o755)
        self.assertEqual(self.launch("\n"), ["settings"])
        self.assertEqual(self.launch("2\n"), ["choose 3", "awg"])
        (self.root / "awg").touch()
        self.assertEqual(self.launch(""), ["existing"])

    def test_unattended_and_explicit_commands(self):
        self.assertEqual(self.launch(None), ["choose ", "awg"])
        self.assertEqual(self.launch("", "--awg", "3.1"), ["choose 3", "awg"])
        self.assertEqual(self.launch("", "--plan"), ["plan"])
        self.assertEqual(self.launch("", "--update"), ["update"])
        self.assertEqual(self.launch("", "--vless"), ["install"])


if __name__ == "__main__":
    unittest.main()
