"""Resolve authenticated VLESS pairs to verified local queue selectors."""
import json
import ipaddress
import os
import re
import subprocess
from pathlib import Path

import az_speed as speed

ETC = Path("/etc/antizapret-vless")
OWNER = Path("/run/az-vless.owner")
NS = Path("/run/netns/az-vless")
DEV = speed.VLESS_DEV


def configured():
    try:
        return ("RoutingService" in json.loads((ETC / "server.json").read_bytes())["api"]["services"]
                and OWNER.is_file())
    except (OSError, ValueError, TypeError, KeyError):
        return False


def prepare(refs, *, retry_busy=None):
    from az_job_limits import vless_command
    command = vless_command(["speed-prepare", *sorted(refs)])
    while True:
        try:
            subprocess.run(command, capture_output=True, timeout=17, check=True)
            return
        except (OSError, subprocess.SubprocessError) as exc:
            # Only EX_TEMPFAIL from the lock wait precedes all route changes.
            # A timeout may leave a running systemd job. Never replay it.
            busy = isinstance(exc, subprocess.CalledProcessError) and exc.returncode == os.EX_TEMPFAIL
            if busy and retry_busy is not None:
                retry_busy()
                retry_busy = None
                continue
            if busy or isinstance(exc, subprocess.TimeoutExpired):
                raise BlockingIOError("Не удалось дождаться подготовки адресов VLESS") from exc
            raise ValueError("Не удалось подготовить адреса VLESS. Проверьте az-vless doctor.") from exc


def prepare_once(refs, cache):
    # One lock wait per reconciliation, even when it falls back to individual cards.
    if cache.get("vless_busy"):
        raise BlockingIOError("Подготовка адресов VLESS отложена")
    try:
        prepare(refs)
    except BlockingIOError:
        cache["vless_busy"] = True
        raise


def confirmed_routes(active):
    """Keep live selectors across accounting writes, never across a key change."""
    try:
        pending = (ETC / "pending.json").read_bytes()
    except FileNotFoundError:
        return active
    # A traffic checkpoint also creates pending.json. Dropping every route
    # here removes working redirects from mixed cards until the next timer.
    from az_clients import fingerprint
    for data in (pending, (ETC / "state.json").read_bytes()):
        users = json.loads(data)["users"]
        if not isinstance(users, dict):
            raise ValueError("Некорректный список профилей VLESS")
        active = {ref: name for ref, name in active.items()
                  if name in users and fingerprint("vless", [users[name]["az"], users[name]["vpn"]]) == ref}
    return active


def snapshot():
    from az_job_limits import vless_addresses
    from az_queues import index

    owner = json.loads(OWNER.read_bytes())
    marker = json.loads((ETC / "active.json").read_bytes())
    run = speed.run("systemctl", "show", "-p", "InvocationID", "--value", "az-vless.service").strip()
    ix = index(DEV)
    if (owner["phase"] != "ready" or NS.stat().st_ino != owner["inode"]
            or not re.fullmatch("azvl-[0-9a-f]{24}", owner["tag"])
            or Path("/sys/class/net", DEV, "ifalias").read_text().strip() != owner["tag"]
            or not run or run != marker["invocation"]):
        raise ValueError("Изменился запуск или сеть VLESS")
    link, = json.loads(speed.run(*vless_addresses()))
    addresses = {a["local"] for a in link["addr_info"] if a["prefixlen"] == 32}
    net = json.loads((ETC / "reserved.json").read_bytes())
    pools = [ipaddress.IPv4Network(n) for n in net]
    slots = owner.get("speed_slots", {})
    if (len(pools) != 2 or pools[0].overlaps(pools[1]) or any(n.prefixlen != 24 for n in pools)
            or len(set(slots.values())) != len(slots) or index(DEV) != ix):
        raise ValueError("Некорректные адреса скорости VLESS")
    active = owner.get("speed_active", {}) if owner.get("speed_run") == run else {}
    return ix, pools, addresses, slots, confirmed_routes(active)


def prepare_many(rows, cache):
    """Prepare a restored set in one Xray routing update, preserving existing slot ownership."""
    if len(rows) < 2:
        return
    cache["vless"] = snapshot()
    _, _, _, slots, active = cache["vless"]
    missing = {row["ref"] for row in rows if active.get(row["ref"]) != row["name"]}
    requested = (missing & slots.keys()) | set(sorted(missing - slots.keys())[:max(0,252-len(slots))])
    if requested:
        prepare_once(requested, cache)
        cache["vless"] = snapshot()


def targets(rows, cache, *, preview=False):
    if "vless" not in cache:
        cache["vless"] = snapshot()
    ix, pools, addresses, slots, active = cache["vless"]
    refs = {r["ref"] for r in rows}
    if len(refs | slots.keys()) > 252:
        raise ValueError("Исчерпан пул из 252 адресов скорости VLESS. Действующие назначения сохранены.")
    if not preview and any(active.get(r["ref"]) != r["name"] for r in rows):
        prepare_once(refs, cache)
        ix, pools, addresses, slots, active = cache["vless"] = snapshot()
    result = []
    for row in rows:
        ref = row["ref"]
        if active.get(ref) != row["name"]:
            if preview:
                continue
            raise ValueError("Нет подтверждения маршрута VLESS")
        n = slots[ref]
        if type(n) != int or not 3 <= n <= 254:
            raise ValueError("Некорректный адрес VLESS")
        for pool in pools:
            addr = str(pool[n])
            if addr not in addresses:
                raise ValueError("Отсутствует адрес VLESS")
            result.append([DEV, ix, 4, addr])
    return result
