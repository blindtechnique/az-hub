"""Exercise the interactive installer in a PTY without touching host services."""
import os
from pathlib import Path
import pty
import socket
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class Components(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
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
        src = (ROOT / "install.sh").read_text()
        # Keep the argument parser, menu, terminal reads and VLESS dispatch.
        # Redirect all host paths and replace the privileged installation steps.
        src = src.replace('$(id -u)', '0')
        for prefix in ('/etc/', '/opt/', '/usr/local/', '/root/'):
            src = src.replace(prefix, str(self.root) + prefix)
        src = src.replace("/run/az-hub-install.", str(self.root / "az-hub-install."))
        src = src.removesuffix("\nmain\n")
        self.assertTrue(src.rstrip().endswith('}'))
        src = src.replace("collect_choices() {", "real_choices() {")
        (self.root / "install.sh").write_text(src + """
base_installed() { return 0; }
layer_installed() { test -e "$REPO_DIR/awg"; }
ask_port() { PORT_ANSWER=auto; }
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
        guard.parent.mkdir(parents=True)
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

    def test_install_channel(self):
        def channel(explicit=""):
            self.assertEqual(self.launch(None, "--plan", AWG_REPO_BRANCH=explicit), ["plan"])
            return (self.root / "trace.channel").read_text().strip()

        self.assertEqual(channel(), "alpha")
        saved = self.root / "opt/antizapret-awg/.layer-branch"
        saved.parent.mkdir(parents=True, exist_ok=True)
        saved.write_text("alpha\n")
        self.assertEqual(channel(), "alpha")
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=self.root, check=True)
        self.assertEqual(channel(), "main")
        self.assertEqual(channel("alpha"), "alpha")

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
        self.assertEqual(self.launch("3\nn\n3\n1 2\n99\n4\n3\n2\n4\n1501\n1288\n1\nn\n",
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
        self.assertEqual(self.launch("2\ny\n4\n3\n2\n1\nn\n", REAL_CHOICES="1"),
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
