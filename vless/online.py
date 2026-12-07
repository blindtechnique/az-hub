"""Read authenticated source addresses and retain at most the last observation."""
import ipaddress
import json
from pathlib import Path
import subprocess
import sys


STATS = Path("/opt/antizapret-awg/awg_stats.py")


def locations(addresses):
    if not addresses or not STATS.is_file():
        return {}
    try:
        result = subprocess.run([sys.executable, "-I", str(STATS), "geo-batch"],
                                input=json.dumps(addresses), text=True, capture_output=True,
                                timeout=3, check=True)
        values = json.loads(result.stdout)
        return values if isinstance(values, dict) else {}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}


def query(namespace, binary, email):
    result = subprocess.run(["ip", "netns", "exec", namespace, binary, "api",
                             "statsonlineiplist", "--server=127.0.0.1:10085", "-email=" + email],
                            capture_output=True, timeout=2)
    if result.returncode:
        if b"code = NotFound" in result.stderr + result.stdout:
            return {}
        raise ValueError("Недоступна статистика адресов Xray")
    response = json.loads(result.stdout)
    if response.get("name") != f"user>>>{email}>>>online" or not isinstance(response.get("ips", {}), dict):
        raise ValueError("Неизвестный ответ Xray")
    return response.get("ips", {})


def current(read, name):
    seen = {}
    active = False
    for mode in ("az", "vpn"):
        sources = read(name + "@" + mode)
        active |= bool(sources)
        for raw, stamp in sources.items():
            try:
                ip = ipaddress.ip_address(raw)
                stamp = int(stamp)
            except (TypeError, ValueError):
                continue
            ip = getattr(ip, "ipv4_mapped", None) or ip
            if not ip.is_global or ip.is_multicast:
                continue
            item = seen.setdefault(str(ip), dict(ip=str(ip), modes=[], last=0))
            if mode not in item["modes"]:
                item["modes"].append(mode)
            item["last"] = max(item["last"], stamp)
    rows = sorted(seen.values(), key=lambda item: item["last"], reverse=True)[:5]
    return dict(online=active, addresses=rows, total=len(seen))


def observe(read, users):
    """Bound the periodic poll. A failed probe must never erase a known address."""
    from concurrent.futures import ThreadPoolExecutor

    def one(pair):
        name, identity = pair
        try:
            rows = current(read, name)["addresses"]
            return identity, rows[0]["ip"] if rows else ""
        except (OSError, ValueError, TypeError, subprocess.SubprocessError):
            return identity, ""

    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(pool.map(one, list(users.items())[:8]))


def client(read, name, identity=None):
    result = current(read, name)
    rows = list(result["addresses"])
    if identity and STATS.is_file():
        try:
            observed = {identity: rows[0]["ip"] if rows else ""}
            proc = subprocess.run([sys.executable, "-I", str(STATS), "last-vless"],
                                  input=json.dumps(observed), text=True, capture_output=True,
                                  timeout=2, check=True)
            last = json.loads(proc.stdout)
            if last and not result["online"]:
                result["last_seen"] = last
                rows.append(last)
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    geo = locations([item["ip"] for item in rows])
    for item in rows:
        place = geo.get(item["ip"], {})
        item.update(provider=place.get("isp", ""), city=place.get("city", ""))
    return result
