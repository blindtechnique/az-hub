"""Xray control-plane and traffic snapshots. No persistent locks or release paths."""
from collections.abc import Callable, Mapping
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from access_policy import Config, Sample
import network as net
import profiles as p
from subscription_links import encode

Accounts = dict[str, tuple[str, str | None]]
ReadAccounts = Callable[[str], Accounts]
Api = Callable[..., str]


def ready(timeout: float, *, probe: Callable[..., bool], counters: Callable[..., dict[str, int]],
          monotonic: Callable[[], float], sleep: Callable[[float], None]) -> dict[str, int]:
    """Wait for a live Stats API, including probe execution in the deadline."""
    deadline = monotonic() + timeout
    while (left := deadline - monotonic()) > 0:
        try:
            if probe(timeout=min(1.0, left)):
                left = deadline - monotonic()
                if left <= 0:
                    break
                result = counters(timeout=min(2.0, left))
                if monotonic() <= deadline:
                    return result
                break
        except (ValueError, subprocess.TimeoutExpired):
            pass
        if (left := deadline - monotonic()) > 0:
            sleep(min(.25, left))
    raise ValueError("Xray не ответил на локальный Stats API")


def accounts(server: Config, tag: str = p.INBOUND) -> Accounts:
    inbound, = [i for i in server["inbounds"] if i["tag"] == tag]
    return {u["email"]: (u["id"], u.get("flow") or None) for u in inbound["settings"]["clients"]}


def running_accounts(tag: str, api: Api) -> Accounts:
    # Never log API output. It contains credentials for both profiles.
    rows = json.loads(api("inbounduser", "-tag=" + tag)).get("users") or []
    result = {u["email"]: (u["account"]["id"], u["account"].get("flow") or None) for u in rows}
    p.require(len(result) == len(rows), "Повтор учётной записи Xray")
    return result


def verify_accounts(server: Config, running_accounts: ReadAccounts) -> None:
    for inbound in server["inbounds"]:
        tag = inbound["tag"]
        p.require(running_accounts(tag) == accounts(server, tag),
                  f"Список клиентов Xray на входе {tag} расходится с server.json")


def reconcile(server: Config, *, running_accounts: ReadAccounts, api: Api) -> None:
    changed = []
    # Withdraw on every transport before granting on any of them.
    for inbound in server["inbounds"]:
        tag = inbound["tag"]
        wanted, current = accounts(server, tag), running_accounts(tag)
        if current == wanted:
            continue
        remove = [name for name in current if current[name] != wanted.get(name)]
        add = [u for u in inbound["settings"]["clients"] if current.get(u["email"]) != wanted[u["email"]]]
        for i in range(0, len(remove), 100):
            api("rmu", "-tag=" + tag, "--", *remove[i:i + 100])
        changed.append((tag, inbound["port"], wanted, add))
    for tag, port, wanted, add in changed:
        if add:
            inbound = dict(tag=tag, protocol="vless", port=port, settings=dict(decryption="none", clients=add))
            api("adu", "stdin:", data=json.dumps(dict(inbounds=[inbound])))
        p.require(running_accounts(tag) == wanted, f"Xray не подтвердил состав клиентов на входе {tag}")


def decode_counters(raw: Config) -> dict[str, int]:
    return {r["name"]: int(r.get("value", 0)) for r in raw.get("stat") or []}


def identity(user: Config) -> str:
    return hashlib.sha256(encode([user[m] for m in p.MODES])).hexdigest()


def traffic_snapshot(c: Config, invocation: str, raw: Mapping[str, int]) -> Config:
    # Xray keys its counters by email. Reissuing the same name can reuse
    # the counter, but must not transfer the previous owner's lifetime total.
    users = {}
    for name, user in c["users"].items():
        users[name] = dict(identity=identity(user), active=p.active(user))
    traffic: dict[str, dict[str, int]] = {}
    for key, value in raw.items():
        match = re.fullmatch(r"user>>>(" + p.NAME + r"@(az|vpn))>>>traffic>>>(uplink|downlink)", key)
        if match:
            traffic.setdefault(match[1], {})[match[3]] = value
    return dict(invocation=invocation, users=users, traffic=traffic)


def record_traffic(c: Config, retiring: bool, *, core: str, binary: Path, stats: Path) -> Sample:
    # Called under the VLESS lock. Only quota snapshots allow a short
    # wait for AWG. Never reset Xray counters or pass credentials to the writer.
    def query(*args: str | Path) -> str:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL, timeout=3).strip()

    def invocation() -> str:
        return query("systemctl", "show", "--property=InvocationID", "--value", core)

    run = invocation()
    p.require(re.fullmatch("[0-9a-f]{32}", run) and int(run, 16), "Нет запуска Xray")
    raw = json.loads(query("ip", "netns", "exec", net.NS, binary, "api", "statsquery",
                           "--server=127.0.0.1:10085"))
    p.require(invocation() == run, "Xray перезапустился во время опроса")
    values = decode_counters(raw)
    snapshot = traffic_snapshot(c, run, values)
    if retiring:
        for user in snapshot["users"].values():
            user["active"] = False
    result = subprocess.run([sys.executable, "-I", stats, "ingest-vless"], input=encode(snapshot),
                            capture_output=True, timeout=4)
    p.require(result.returncode == 0 and result.stdout.strip() == b"saved",
              "Не удалось сохранить статистику VLESS. Проверьте версию слоя AWG и доступ к базе")
    return run, values
