"""Use local JSON pipe peers. Never start SSH or contact a guest."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import move_card as cli

POPEN = subprocess.Popen
SECRET = "never-echo-this-private-data"
CLIENT = "3b7be566-5831-499c-bd99-0ae9ef41b5fe"
PEER = r"""
import json, sys, time
role, mode, secret = sys.argv[1:]
print(secret, file=sys.stderr, flush=True)
for line in sys.stdin.buffer:
    request = json.loads(line)
    op = request["op"]
    if mode == "timeout":
        time.sleep(20)
    if mode == "eof":
        break
    if mode == "bad":
        print(secret)
        break
    if mode == "large":
        print(secret * 1000)
        break
    if mode == "error":
        print(json.dumps({"ok": False, "error": "public error", "payload": secret}))
        break
    if op == "status":
        result = dict(phase="ready", server=role, tx="")
    elif op == "certificates" and role == "source":
        result = dict(rows=[dict(name=secret, ref="a" * 64, serial="AC")], compatibility="b" * 64)
    elif op == "reserve" and role == "destination":
        assert request["message"]["rows"][0]["name"] == secret
        result = {}
    elif op == "read" and role == "source":
        result = dict(group=dict(refs=["first"], devices={"one": {}}, budget=dict(used=75)),
                      telegram={"binding": True}, signature=secret, config=secret)
    elif op in ("check", "receive") and role == "destination" or op == "prepare" and role == "source":
        assert request["message"]["payload"]["config"] == secret
        result = {}
    elif op in ("withdraw", "finish") and role == "source":
        result = {}
    else:
        sys.exit(4)
    print(json.dumps(dict(ok=True, result=result)))
"""


class MoveTransport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="move test ")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        key, known = root / "identity", root / "known hosts"
        key.touch()
        known.touch()
        self.args = ["--identity", str(key), "--known-hosts", str(known), "--source", "24361",
                     "--destination", "24362", "--client", CLIENT]

    def run_cli(self, *extra, mode="normal"):
        procs, calls = [], []

        def fake(command, **kwargs):
            self.assertIs(kwargs["stderr"], subprocess.DEVNULL)
            self.assertEqual(command[-2:], ["root@127.0.0.1", "/usr/bin/python3 -IBu /opt/az-hub-move/az_move.py"])
            self.assertTrue({"BatchMode=yes", "StrictHostKeyChecking=yes", "IdentityAgent=none",
                             "ProxyCommand=none", "GlobalKnownHostsFile=/dev/null", "/dev/null"} <= set(command))
            self.assertNotIn(SECRET, " ".join(command))
            role = "source" if "24361" in command else "destination"
            if role == "destination":
                self.assertIsNone(procs[0].poll())
                if mode == "spawn":
                    raise OSError(SECRET)
            kwargs.pop("env")
            p = POPEN([sys.executable, "-IBu", "-c", PEER, role, mode, SECRET], **kwargs)
            procs.append(p)
            return p

        original = cli.Node.__call__

        def trace(node, op, **kwargs):
            calls.append(op)
            return original(node, op, **kwargs)

        out, err = StringIO(), StringIO()
        with patch.object(cli.subprocess, "Popen", fake), patch.object(cli.Node, "__call__", trace), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli.main([*self.args, *extra])
        self.assertEqual(len(procs), 1 if mode == "spawn" else 2)
        for p in procs:
            self.assertIsNotNone(p.poll())
            self.assertTrue(p.stdin.closed and p.stdout.closed)
        self.assertNotIn(SECRET, out.getvalue() + err.getvalue())
        self.assertEqual(code, int(bool(err.getvalue())))
        if code:
            self.assertFalse(out.getvalue())
        return (json.loads(out.getvalue()) if not code else None), err.getvalue(), calls

    def test_plan_and_explicit_confirmation(self):
        plan, err, calls = self.run_cli()
        self.assertFalse(err)
        self.assertEqual(calls, ["status", "status", "read", "check"])
        self.assertEqual(plan["client"], CLIENT)
        self.assertEqual(plan["used"], 75)
        self.assertRegex(plan["confirm"], r"^[0-9a-f]{64}$")
        result, err, calls = self.run_cli("--apply", plan["confirm"])
        self.assertFalse(err)
        self.assertEqual(result["status"], "completed")
        self.assertEqual(calls[-4:], ["prepare", "withdraw", "receive", "finish"])
        _, err, calls = self.run_cli("--apply", "0" * 64)
        self.assertTrue(err)
        self.assertNotIn("withdraw", calls)

    def test_reservation_is_explicit_and_never_activates_or_prints_names(self):
        plan, err, calls = self.run_cli("--reserve-openvpn")
        self.assertFalse(err)
        self.assertEqual(calls, ["status", "status", "certificates", "reserve"])
        self.assertEqual(plan["openvpn"], 1)
        self.assertEqual(plan["status"], "reserved")

    def test_reject_bad_inputs_before_ssh(self):
        with patch.object(cli.subprocess, "Popen") as start:
            for args in (["--destination", "24361"], ["--source", "0"], ["--source", "65536"],
                         ["--source", "remote:22"], ["--client", SECRET], ["--apply", ""],
                         ["--apply", SECRET], ["--reserve-openvpn", "--apply", "0" * 64], ["--identity", "absent"], ["--unknown", SECRET]):
                err = StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as exc:
                    cli.main([*self.args, *args])
                self.assertEqual(exc.exception.code, 2)
                self.assertNotIn(SECRET, err.getvalue())
            start.assert_not_called()

    def test_protocol_errors_and_disconnect_never_echo_or_retry(self):
        with patch.object(cli, "LIMIT", 1024):
            for mode in ("error", "bad", "large", "eof", "spawn"):
                with self.subTest(mode=mode):
                    _, err, calls = self.run_cli(mode=mode)
                    self.assertTrue(err)
                    if mode == "error":
                        self.assertIn("public error", err)
                    self.assertEqual(calls, [] if mode == "spawn" else ["status"])

    def test_timeout_closes_peers_without_replaying(self):
        with patch.object(cli, "RPC_TIMEOUT", .15):
            _, err, calls = self.run_cli(mode="timeout")
        self.assertTrue(err)
        self.assertEqual(calls, ["status"])


if __name__ == "__main__":
    unittest.main()
