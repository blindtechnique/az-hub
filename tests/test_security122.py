"""Only fixtures. Do not start system services or install packages."""
import importlib.util
import os
from pathlib import Path
import subprocess as sp
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class Security(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_foreign_dkms_and_repeated_install(self):
        spec = importlib.util.spec_from_file_location("dkms", ROOT/"patches/kmod-udp-tunnel-sig.py")
        dkms = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dkms)
        dkms.CONF = self.root / "amneziawg.conf"
        dkms.HOOK = self.root / "build.py"
        for foreign in [dkms.CONF, dkms.HOOK]:
            foreign.write_text("custom policy")
            with self.assertRaises(SystemExit):
                dkms.install()
            self.assertEqual(foreign.read_text(), "custom policy")
            foreign.unlink()
        dkms.install()
        current = dkms.CONF.read_bytes(), dkms.HOOK.read_bytes()
        dkms.install()
        self.assertEqual((dkms.CONF.read_bytes(), dkms.HOOK.read_bytes()), current)
        self.assertIn("--build $kernelver", dkms.CONF.read_text())

    def test_invalid_key_generation_preserves_both_configs(self):
        # No real tools or key material. Exercise the exact installer functions.
        source = (ROOT / "patches/antizapret-awg-integration.sh").read_text()
        for func in ("build_iface", "build_iface3"):
            section = source.split(func + "() {", 1)[1].split("\n}", 1)[0]
            script = """set -euo pipefail
AWG_DIR=$PWD
MTU=1320
MTU3=1320
err() { :; }
log() { :; }
awg() {
    case $1 in
        pubkey) [[ $(cat) == good ]] ;;
        genkey) printf '%s' "$GEN" ;;
    esac
}
""" + func + "() {" + section + "\n}\n" + func + " test 10.1.1 5555 missing.conf\n"
            conf = self.root / "test.conf"
            for value in ("", "bad"):
                conf.write_text("[Interface]\nPrivateKey = invalid\n[Peer]\nPublicKey = protected\n")
                before = conf.read_bytes()
                run = sp.run(["bash", "-c", script], cwd=self.root, env=dict(os.environ, GEN=value))
                self.assertEqual(run.returncode, 1)
                self.assertEqual(conf.read_bytes(), before)
                self.assertFalse((self.root / "test.conf.new").exists())

    def test_token_input_and_legacy_cli(self):
        source = (ROOT / "install.sh").read_text().split('\n[ "$(id -u)" = 0 ]')[0]
        self.assertIn("read -rs CLI_BOT_TOKEN", source)
        script = self.root / "install.sh"
        (self.root / "patches").mkdir()
        (self.root / "patches/antizapret-awg-integration.sh").touch()
        script.write_text(source + '\n[[ $CLI_BOT_TOKEN == 123456:offline && $CLI_BOT_ADMINS == 42 ]]\n')
        token = "123456:offline"
        for args, data, status in (
            (["--install-bot", token, "42"], "", 0),
            (["--install-bot", "--bot-token", token, "--bot-admins", "42"], "", 0),
            (["--install-bot", "--bot-token-stdin", "--bot-admins", "42"], token, 0),
            (["--install-bot", "--bot-token-stdin", "--bot-admins", "42"], token+"\n", 0),
            (["--install-bot", "--bot-token-stdin"], "bad\n", 2),
            (["--install-bot", "--bot-token-stdin"], "", 2),
            (["--install-bot", "--bot-token"], "", 2),
            (["--bot-token-stdin"], token, 2),
            (["--install-bot", token, "42", "--bot-token-stdin"], token, 2),
        ):
            p = sp.run(["bash", script, *args], input=data, capture_output=True,
                       env={**os.environ, "AWG_NO_BOOTSTRAP": "1"}, text=True, timeout=5)
            self.assertNotIn(token, p.stdout + p.stderr)
            self.assertEqual(p.returncode, status, p.stderr)
            if status == 0:
                self.assertEqual("списке процессов" in p.stderr, token in args)


if __name__ == "__main__":
    unittest.main()
