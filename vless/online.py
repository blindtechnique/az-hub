"""Read recent authenticated source addresses on demand. No client IP history."""
import ipaddress
import json
from pathlib import Path
import subprocess


GEO = Path("/var/lib/az-vless/geo")


def update_geo():
    """Fetch whole monthly databases. Never send a client address to a lookup service."""
    import datetime
    import gzip
    import tempfile
    import urllib.error
    import urllib.request
    try:
        import maxminddb
    except ImportError as exc:
        raise ValueError("Установите python3-maxminddb") from exc
    GEO.mkdir(mode=0o700, parents=True, exist_ok=True)
    month = datetime.date.today().replace(day=1)
    with tempfile.TemporaryDirectory(dir=GEO) as staging:
        for kind in ("asn", "city"):
            path = Path(staging, kind + ".mmdb")
            for date in (month, month - datetime.timedelta(days=1)):
                url = f"https://download.db-ip.com/free/dbip-{kind}-lite-{date:%Y-%m}.mmdb.gz"
                try:
                    request = urllib.request.Request(url, headers={
                        "User-Agent": "AZ-Hub/1.0 (+https://github.com/blindtechnique/az-hub)"})
                    response = urllib.request.urlopen(request, timeout=45)
                except urllib.error.HTTPError as exc:
                    if exc.code == 404 and date == month:
                        continue
                    raise
                try:
                    with response, gzip.GzipFile(fileobj=response) as src, path.open("wb") as out:
                        if not response.geturl().startswith("https://"):
                            raise ValueError("Нужен HTTPS для загрузки DB-IP")
                        while chunk := src.read(1024 * 1024):
                            if out.tell() + len(chunk) > 512 * 1024 * 1024:
                                raise ValueError("Слишком большая база DB-IP")
                            out.write(chunk)
                except EOFError as exc:
                    raise ValueError("Неполная загрузка базы DB-IP " + kind) from exc
                break
            try:
                with maxminddb.open_database(str(path)) as reader:
                    if kind not in reader.metadata().database_type.lower():
                        raise ValueError(kind)
                    reader.get("1.1.1.1")
            except Exception as exc:
                raise ValueError("Повреждена база DB-IP " + kind) from exc
        for path in Path(staging).iterdir():
            path.replace(GEO / path.name)
    print("Обновлены локальные базы DB-IP Lite (https://db-ip.com/)")


def record(database, address):
    try:
        import maxminddb
        with maxminddb.open_database(str(GEO / database)) as reader:
            value = reader.get(address)
            return value if isinstance(value, dict) else {}
    except Exception:
        # Optional readers (native or Python) use different corruption exceptions.
        # A broken database must never hide the authenticated address.
        return {}


def location(address):
    provider = record("asn.mmdb", address).get("autonomous_system_organization")
    city = record("city.mmdb", address).get("city")
    names = city.get("names") if isinstance(city, dict) else None
    label = (names.get("ru") or names.get("en")) if isinstance(names, dict) else None
    return provider if isinstance(provider, str) else "", label if isinstance(label, str) else ""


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


def client(read, name):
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
    for item in rows:
        item["provider"], item["city"] = location(item["ip"])
    return dict(online=active, addresses=rows, total=len(seen))
