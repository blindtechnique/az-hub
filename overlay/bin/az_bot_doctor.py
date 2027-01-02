"""Privileged diagnostics for the isolated Telegram frontend."""
import json
import os
from pathlib import Path
import pwd
import re
import socket
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from az_bot_limits import grant
from az_bot_reader import Payload, features, serve_request, unique_fields

MAX_REQUEST = 1024
MAX_COMPARE = 3328
MANAGER_REPORTS = ("ip_change", "doctor_operations", "doctor_compare", "doctor_snapshot", "doctor_reserve")
DOCTOR = "/usr/local/bin/awg-doctor"
SELFTEST = "/opt/antizapret-awg/awg-selftest.py"
DOMAIN = re.compile(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z][a-z0-9-]{0,62}")


def decode(raw: bytes) -> tuple[int, str, str]:
    if not 0 < len(raw) <= MAX_REQUEST:
        raise ValueError
    req = json.loads(raw.decode(), object_pairs_hook=unique_fields)
    if type(req) is not dict or req.keys() != {"actor", "op", "domain"}:
        raise ValueError
    actor, op, domain = req["actor"], req["op"], req["domain"]
    if type(actor) is not int or not 0 < actor < 2**52 or type(domain) is not str:
        raise ValueError
    if op not in ("run", "deep", "selftest", "vless", "probe"):
        raise ValueError
    if op == "probe":
        if len(domain) > 253 or not DOMAIN.fullmatch(domain):
            raise ValueError
    elif domain:
        raise ValueError
    return actor, op, domain


def respond(root: Path, raw: bytes) -> Payload:
    if not 0 < len(raw) <= MAX_COMPARE:
        raise ValueError
    data = json.loads(raw.decode(), object_pairs_hook=unique_fields)
    if len(raw) > MAX_REQUEST and (not isinstance(data, dict) or data.get("op") != "doctor_compare"):
        raise ValueError
    if isinstance(data, dict) and data.get("op") in (
            "diagnose", "doctor_profiles", "doctor_services", "doctor_reboot", "doctor_calls", "doctor_load",
            "doctor_network", *MANAGER_REPORTS):
        import az_diagnosis
        from az_bot_components import manager
        uid = data.pop("actor", None)
        if type(uid) is not int or not 0 < uid < 2**52:
            raise ValueError
        authorize = manager if data["op"] in MANAGER_REPORTS else grant
        initial = authorize(root, uid)
        try:
            report: Payload = az_diagnosis.read(root, data, actor=uid)
        except az_diagnosis.Refused as exc:
            report = dict(error="validation", message=str(exc))
        if authorize(root, uid) != initial:
            raise PermissionError
        return report
    actor, op, domain = decode(raw)
    epoch = grant(root, actor)
    meta = features(root)
    if op in ("deep", "selftest") and meta["standalone"]:
        raise PermissionError
    args = [DOCTOR, "--json"]
    if op == "deep":
        args.append("--deep")
    if op == "selftest":
        if not meta["selftest"]:
            raise ValueError
        python = root / "opt/antizapret-awg/venv/bin/python"
        args = [str(python) if python.is_file() else "/usr/bin/python3", SELFTEST, "--all"]
    if op in ("vless", "probe"):
        if not meta["vless"]:
            raise ValueError
        args = [DOCTOR, "--vless-only", "--json"]
        if domain:
            args.extend(["--vless-domain", domain])
    if grant(root, actor) != epoch:
        raise PermissionError
    if (os.environ.get("AZ_HUB_RESTRICTED_WORKER") == "doctor" and op != "selftest"
            and (op == "deep" or meta["vless"])):
        from az_job_limits import doctor_command
        args = doctor_command(args)
    proc = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, timeout=120 if op == "selftest" else 240,
                          text=True, env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                                          "HOME": "/root", "AZ_DOCTOR_ISOLATED": "1"})
    if grant(root, actor) != epoch:
        raise PermissionError
    # Failed checks still produce a valid report. Never forward a traceback or raw stderr.
    if op == "selftest":
        if not proc.stdout.strip() and proc.returncode:
            raise ValueError
        return dict(text=proc.stdout)
    data = json.loads(proc.stdout)
    if not isinstance(data, dict) or not isinstance(data.get("checks"), list):
        raise ValueError
    checks = [dict(status=c["status"], text=c["text"]) for c in data["checks"]
              if isinstance(c, dict) and isinstance(c.get("text"), str)
              and c.get("status") in ("SECTION", "OK", "INFO", "WARN", "FAIL")]
    if not checks:
        raise ValueError
    if op == "run" and proc.returncode == 0:
        # Keep the interactive report available even if the notification
        # snapshot cannot be written. Never publish a partial/deep report.
        try:
            sys.path.insert(0, str(HERE/"bot" if (HERE/"bot").is_dir() else HERE.parents[1]/"bot"))
            import notify_sources
            notify_sources.publish_doctor(root, data)
        except (ImportError, OSError, ValueError):
            print("Не удалось сохранить результат для уведомлений Доктора", file=sys.stderr)
    return dict(checks=checks, problems=data.get("problems") if type(data.get("problems")) is int else 0)


if __name__ == "__main__":
    with socket.socket(fileno=0) as accepted:
        serve_request(accepted, pwd.getpwnam("az-hub-bot").pw_uid, Path("/"), respond, MAX_COMPARE)
