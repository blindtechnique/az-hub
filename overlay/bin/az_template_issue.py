"""One confirmed issue of new credentials. No adoption, lookup-by-name binding or implicit sharing."""
from contextlib import contextmanager, nullcontext
import fcntl
from pathlib import Path
import re
import sqlite3
import subprocess
from typing import Any, Iterator

import az_clients as hub
import az_identity
import az_templates as templates
from az_templates import Data, Error, Permit, check

STOCK = ("vanilla", "ovpn")
FAILED = "Создание не подтверждено. Проверьте карточку и журнал перед повтором."
OCCUPIED = "Такое имя уже занято. Откройте карточку или выберите другое имя."


@contextmanager
def locked(path: Path) -> Iterator[None]:
    with path.open("a") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def services(options: dict[str, str], spec: Data) -> tuple[dict[str, str], list[str]]:
    """Resolve the actual AWG layer. 3.1 may be primary or installed in parallel."""
    result: dict[str, str] = {}
    missing: list[str] = []
    for protocol, label in templates.PROTOCOLS.items():
        modes = spec["modes"].get(protocol)
        if not modes:
            continue
        service = {"wg": "vanilla", "openvpn": "ovpn", "vless": "vless"}.get(protocol)
        if service:
            if service not in options:
                missing.append(label)
            result[service] = protocol
            continue
        wanted = [prefix for mode, prefix in (("az", "antizapret"), ("vpn", "vpn")) if modes in (mode, "both")]
        suffix = {"awg2": "", "awg3": "3", "awg31": "31"}[protocol]
        if protocol == "awg31" and not all(s + "31" in options for s in wanted):
            if all("3.1" in options.get(s + "3", "") for s in wanted):
                suffix = "3"
        for prefix in wanted:
            svc = prefix + suffix
            if svc not in options or (protocol == "awg3" and "3.0" not in options[svc]):
                missing.append(label + (" · AZ" if prefix == "antizapret" else " · VPN"))
            result[svc] = protocol
    return result, missing


def preflight(root: Path, name: str, data: Data) -> tuple[Data, dict[str, str], str]:
    import az_console
    check(isinstance(name, str) and re.fullmatch("[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}", name)
          and not re.fullmatch("azd[0-9a-f]{12}", name), "Проверьте имя нового клиента.")
    spec = templates.resolve(templates.saved(root), data)
    plan, missing = services(az_console.protocols(root), spec)
    check(not missing, "Нет подключений на сервере · " + ", ".join(missing))
    inventory = hub.inspect(root)
    check(not inventory["issues"], "Проверьте источники профилей перед созданием.")
    stock = set(plan).intersection(STOCK)
    if stock:
        check(not name.startswith(("vpn-", "antizapret-")), "Выберите имя без префикса vpn- или antizapret-.")
    for row in inventory["records"]:
        current = (row["name"] or "").casefold()
        check(current != name.casefold(), OCCUPIED)
        if hub.service(row) in stock:
            current = current.removeprefix("antizapret-").removeprefix("vpn-")
            check(current != name.casefold(), OCCUPIED)
    hub.load(root / hub.STORE)
    return spec, plan, hub.fingerprint("template-new", name, templates.packed(data), plan)


def issue(root: Path, name: str, svc: str, duration: str, preset: str, *,
          mobile: bool = False, policy: str = "", mode: str = "az") -> str | None:
    if root != Path("/"):
        raise ValueError("Выпуск доступен только на установленной системе")
    if svc in STOCK:
        args = ["4", name] if svc == "vanilla" else ["1", name, duration]
        subprocess.run(["/root/antizapret/client.sh", *args], check=True, timeout=300,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return None
    if svc == "vless":
        cmd = ["az-vless", "add", name, "--days", duration]
        if policy:
            cmd.extend(["--initial-page-policy", policy])
        if mode != "az":
            cmd.extend(["--initial-mode", mode])
    else:
        cmd = ["awg-client", "add", name, svc]
        if duration and duration != "0":
            cmd.extend(["--ttl", duration])
        if preset != "default":
            cmd.extend(["--client-preset", preset])
        if mobile:
            cmd.append("--mobile")
    return hub.device_command(root, cmd)


def vless_policy(spec: Data) -> str:
    apps = spec["vless"]
    names = ",".join(a for a in ("happ", "v2rayng", "singbox") if a in apps)
    return names + (":on" if "json" in apps else ":off") + ":amnezia=" + ("on" if "amnezia" in apps else "off")


def fresh(inventory: Data, groups: Data, name: str, svc: str) -> list[Data]:
    check(not inventory["issues"])
    rows = [p for p in inventory["records"] if p["name"] == name and hub.service(p) == svc]
    if svc == "vanilla":
        check(sorted(r["source"] for r in rows) == ["wg/antizapret", "wg/vpn"])
    else:
        check(len(rows) == 1 and rows[0].get("certificate_record", "V") == "V")
    owned = {ref for g in groups.values() for ref in g["refs"]}
    check(all(r["ref"] not in owned and r["ref"][:20] not in groups for r in rows))
    return rows


def refs(rows: list[Data]) -> list[str]:
    return sorted(row["ref"] for row in rows)


def prepare_speed(root: Path, name: str, expected: list[str], authorize: Permit) -> None:
    """Wait for VLESS outside the registry write lock and shared network lock."""
    import az_vless_speed
    check(root == Path("/"))

    def recheck() -> None:
        rows = fresh(hub.inspect(root), hub.load(root / hub.STORE), name, "vless")
        check(refs(rows) == expected)
        authorize()

    recheck()
    az_vless_speed.prepare(expected, retry_busy=recheck)


def rollback(root: Path, name: str, receipts: dict[str, list[str]]) -> bool:
    # Never compensate an ambiguous command by deleting whatever has that name.
    complete = True
    for svc, expected in reversed(list(receipts.items())):
        try:
            rows = fresh(hub.inspect(root), hub.load(root / hub.STORE), name, svc)
            check(refs(rows) == expected)
            hub.access_module().remove_one(root, svc, name, rows[0])
        except (ValueError, OSError, subprocess.SubprocessError, sqlite3.Error):
            # A different owner or an unavailable source needs manual inspection.
            complete = False
    return complete


def commit(root: Path, name: str, spec: Data, plan: dict[str, str], receipts: dict[str, list[str]],
           authorize: Permit) -> Data:
    path = root / hub.STORE
    groups = hub.load(path)
    interfaces: Data = {}
    inventory = hub.inspect(root, interfaces=interfaces, with_peer_keys=True)
    rows: list[Data] = []
    rules: Data = {}
    delivery: Data = {}
    for svc, proto in plan.items():
        current = fresh(inventory, groups, name, svc)
        check(refs(current) == receipts[svc])
        rows.extend(current)
        modes = spec["modes"][proto]
        for row in current:
            origin = row["source"].partition("/")[0]
            if modes != "both":
                rules[origin] = {"vpn" if modes == "az" else "az": False}
            if origin.startswith("awg"):
                apps = spec["awg"]
                delivery[row["ref"]] = dict(apps=(["awg"] if "conf" in apps else []) +
                                             (["amnezia"] if "amnezia" in apps else []),
                                             incy="incy" in apps, conf="conf" in apps)
    check(refs(rows) == refs([p for p in inventory["records"] if (p["name"] or "").casefold() == name.casefold()]))
    key = rows[0]["ref"][:20]
    group = groups[key] = az_identity.issued([r["ref"] for r in rows])
    group["router_policy"] = dict(files=spec["router"], devices=[])
    if rules:
        group["connections"] = rules
    if delivery:
        group["wg_delivery"] = delivery
    card = hub.cards(inventory, groups, only=key)[key]
    check(not card["missing"] and refs(card["profiles"]) == refs(rows))
    if spec["days"]:
        term = ("temporary:" if spec["temporary"] else "") + str(spec["days"])
        access = hub.access_module()
        token = access.change(root, groups, card, term, "")["confirm"]
        access.change(root, groups, card, term, token)
    if spec["quota"] != "0":
        quota = hub.quota_module()
        token = quota.change(root, groups, inventory, card, spec["quota"], "")["confirm"]
        quota.change(root, groups, inventory, card, spec["quota"], token)

    def publish() -> None:
        authorize()
        hub.save(path, groups)

    if spec["speed"] != "0":
        import az_queues
        speed = hub.speed_module()
        with az_queues.network_lock() if root == Path("/") else nullcontext():
            token = speed.change(root, card, spec["speed"], "", groups, interfaces, publish)["confirm"]
            authorize()
            speed.change(root, card, spec["speed"], token, groups, interfaces, publish)
    else:
        publish()
    return dict(id=key, saved=True, delivery=dict(refs=sorted(row["ref"][:20] for row in rows)),
                services=list(plan), proxy=spec["proxy"], client_id=group["client_id"],
                receipt=refs(rows), generation=group.get("generation"))


def create(root: Path, arg: str, digest: str, authorize: Permit | None) -> Any:
    body = templates.unpack(arg)
    check(body.keys() == {"name", "draft"})
    name, data = body["name"], body["draft"]
    spec, plan, stamp = preflight(root, name, data)
    if not digest:
        return dict(text="Создать · " + name + "\n" + templates.describe(spec)), stamp
    if authorize is None:
        raise PermissionError
    check(stamp == digest, templates.STALE)
    authorize()
    if spec["quota"] != "0":
        hub.quota_module().sample(root)
    path = root / hub.STORE
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    receipts: dict[str, list[str]] = {}
    with locked(path.with_suffix(".actions.lock")), (
            locked(root / "run/antizapret-client.lock") if set(plan).intersection(STOCK) else nullcontext()):
        check(preflight(root, name, data)[2] == digest, templates.STALE)
        hub.access_module().ensure_timer(root)
        prior = set(refs(hub.inspect(root)["records"]))
        failure = FAILED
        try:
            for svc, proto in plan.items():
                # Direct protocol tools do not all take the registry lock.
                current = hub.inspect(root)
                check(not current["issues"] and not any(
                    (p["name"] or "").casefold() == name.casefold() and hub.service(p) == svc
                    for p in current["records"]), OCCUPIED)
                authorize()
                receipt = issue(root, name, svc, {"ovpn": "3650", "vless": "0"}.get(svc, ""), "default",
                                mobile=proto.startswith("awg") and spec["mobile"],
                                policy=vless_policy(spec) if svc == "vless" else "",
                                mode=spec["modes"][proto])
                rows = fresh(hub.inspect(root), hub.load(path), name, svc)
                check(prior.isdisjoint(refs(rows)) and (svc in STOCK or receipt == rows[0]["ref"]))
                receipts[svc] = refs(rows)
            if spec["speed"] != "0" and "vless" in receipts:
                try:
                    prepare_speed(root, name, receipts["vless"], authorize)
                except BlockingIOError:
                    failure = "Не дождались подготовки лимита VLESS. Создание клиента отменено."
                    raise
            with locked(path.with_suffix(".lock")):
                result = commit(root, name, spec, plan, receipts, authorize)
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as exc:
            if not rollback(root, name, receipts):
                raise Error("Откат не подтверждён. Сверьте новые ключи и карточку до повторной выдачи.") from exc
            raise Error(failure) from exc
    if root == Path("/"):
        hub.access_module().wake_limited()
        if spec["speed"] != "0":
            hub.speed_sync(root)
    authorize()
    return result
